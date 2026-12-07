//! The node's JSON-RPC types and conversions (celo-reth's `rpc.rs`, celo-kona `main`, MIT):
//! celo-alloy's transactions, receipts and requests in op-reth's eth API. A CIP-64 receipt carries
//! its base fee in its fee currency and its effective gas price in that currency too; every
//! receipt carries OP's L1 fields.
//!
//! megarpc serves its own APIs; the node's eth API is reth's engine launcher's, and what the
//! in-process consensus client reads.

use std::fmt::Debug;

use alloy_consensus::transaction::Recovered;
use alloy_consensus::{ReceiptWithBloom, Transaction};
use alloy_eips::Encodable2718;
use alloy_primitives::U256;
use alloy_rpc_types_eth::Log;
use celo_alloy_consensus::{CeloCip64Receipt, CeloCip64ReceiptWithBloom, CeloReceiptEnvelope, TxCip64};
use celo_alloy_rpc_types::{
    CeloTransaction as CeloRpcTransaction, CeloTransactionInfo, CeloTransactionReceipt, CeloTransactionRequest,
    check_cip64_compatibility, cip64_effective_gas_price,
};
use op_alloy::consensus::OpTransaction;
use op_alloy::consensus::transaction::{OpDepositInfo, OpTransactionInfo};
use op_revm::{OpTx, OpTxEnvelope};
use reth_chainspec::{ChainSpecProvider, EthChainSpec, EthereumHardforks, Hardforks};
use reth_evm::{BlockExecutorFactory, ConfigureEvm, EvmEnvFor, TxEnvFor};
use reth_node_api::{FullNodeComponents, HeaderTy, NodeTypes};
use reth_node_builder::rpc::{EthApiBuilder, EthApiCtx, RpcNodeCoreFor};
use reth_optimism_evm::ConfigurePostExecEvm;
use reth_optimism_forks::OpHardforks;
use reth_optimism_rpc::eth::receipt::OpReceiptFieldsBuilder;
use reth_optimism_rpc::{OpEthApi, OpEthApiError, SequencerClient};
use reth_primitives_traits::{SealedBlock, SealedHeaderFor, SignedTransaction};
use reth_rpc_convert::transaction::{ConvertReceiptInput, ReceiptConverter, TxEnvConverter};
use reth_rpc_convert::{CallFeesError, EthTxEnvError, RpcConvert, RpcConverter, RpcTypes, TryIntoTxEnv};
use reth_rpc_eth_api::FullEthApiServer;
use reth_rpc_eth_api::helpers::pending_block::BuildPendingEnv;
use reth_rpc_eth_types::receipt::build_receipt;
use reth_rpc_traits::TxInfoMapper;
use reth_storage_api::{BlockReader, ReceiptProvider};
use reth_storage_errors::provider::ProviderError;

use super::primitives::{CeloBlock, CeloPrimitives, CeloReceipt};

/// Celo's RPC types (celo-alloy's).
#[derive(Clone, Copy, Debug, Default)]
pub struct CeloRpcTypes;

impl RpcTypes for CeloRpcTypes {
    type Header = alloy_rpc_types_eth::Header;
    type Receipt = CeloTransactionReceipt;
    type Log = Log;
    type TransactionRequest = CeloTransactionRequest;
    type TransactionResponse = CeloRpcTransaction;
}

/// The transaction `eth_call`, `eth_estimateGas` and the tracing APIs simulate (celo-reth's
/// `celo_tx_env`): op-reth's, or a CIP-64 transaction for a request naming a fee currency. Such a
/// request's fee caps are in its currency, so reth's native fee checks don't see them: its cap and
/// tip become the transaction's (a cap without a tip tips nothing, as on op-geth), and the
/// handler compares them with the base fee in the currency.
#[derive(Clone, Copy, Debug, Default)]
pub struct CeloTxEnvConverter;

impl<Evm> TxEnvConverter<CeloTransactionRequest, Evm> for CeloTxEnvConverter
where
    Evm: ConfigureEvm<
            BlockExecutorFactory: BlockExecutorFactory<EvmTypes = op_revm::OpEvmTypes, EvmEnv = alloy_op_evm::OpEvmEnv>,
        >,
{
    type Error = OpEthApiError;

    fn convert_tx_env(
        &self,
        request: CeloTransactionRequest,
        evm_env: &EvmEnvFor<Evm>,
    ) -> Result<TxEnvFor<Evm>, Self::Error> {
        let fee_currency = request.fee_currency;
        check_cip64_compatibility(request.inner.as_ref(), fee_currency)
            .map_err(|conflict| reth_rpc_eth_types::EthApiError::InvalidParams(conflict.message().to_string()))?;
        let mut eth = request.inner.as_ref().clone();
        let Some(currency) = fee_currency else {
            let tx: Recovered<evm2::ethereum::TxEnvelope> = eth.try_into_tx_env(evm_env)?;
            let (tx, signer) = tx.into_parts();
            return Ok(Recovered::new_unchecked(OpTxEnvelope::simulated(OpTx::Eth(tx)), signer));
        };
        let (cap, tip) = (eth.max_fee_per_gas.take(), eth.max_priority_fee_per_gas.take());
        if cap.unwrap_or_default() < tip.unwrap_or_default() {
            return Err(EthTxEnvError::from(CallFeesError::TipAboveFeeCap).into());
        }
        let tx: Recovered<evm2::ethereum::TxEnvelope> = eth.try_into_tx_env(evm_env)?;
        let (tx, signer) = tx.into_parts();
        let cip64 = TxCip64 {
            chain_id: tx.chain_id().unwrap_or(evm_env.version.chain_id),
            nonce: tx.nonce(),
            gas_limit: tx.gas_limit(),
            max_fee_per_gas: cap.unwrap_or_default(),
            max_priority_fee_per_gas: tip.or(cap.map(|_| 0)).unwrap_or_default(),
            to: tx.kind(),
            value: tx.value(),
            access_list: tx.access_list().cloned().unwrap_or_default(),
            fee_currency: Some(currency),
            input: tx.input().clone(),
        };
        Ok(Recovered::new_unchecked(OpTxEnvelope::simulated(OpTx::Cip64(cip64)), signer))
    }
}

/// Celo's receipts as the RPC serves them (celo-reth's `CeloReceiptConverter`).
#[derive(Clone, Debug)]
pub struct CeloReceiptConverter<Provider> {
    provider: Provider,
}

impl<Provider> CeloReceiptConverter<Provider> {
    pub const fn new(provider: Provider) -> Self {
        Self { provider }
    }
}

impl<Provider> ReceiptConverter<CeloPrimitives> for CeloReceiptConverter<Provider>
where
    Provider: BlockReader<Block = CeloBlock> + ChainSpecProvider<ChainSpec: OpHardforks> + Debug + 'static,
{
    type RpcReceipt = CeloTransactionReceipt;
    type RpcLog = Log;
    type Error = OpEthApiError;

    fn convert_log(
        &self,
        log: Log,
        _receipt: &CeloReceipt,
        _header: &SealedHeaderFor<CeloPrimitives>,
    ) -> Result<Self::RpcLog, Self::Error> {
        Ok(log)
    }

    fn convert_receipts(
        &self,
        inputs: Vec<ConvertReceiptInput<'_, CeloPrimitives>>,
    ) -> Result<Vec<Self::RpcReceipt>, Self::Error> {
        let Some(number) = inputs.first().map(|input| input.meta.block_number) else { return Ok(Vec::new()) };
        let block = self
            .provider
            .block_by_number(number)?
            .ok_or(reth_rpc_eth_types::EthApiError::HeaderNotFound(number.into()))?;
        self.convert_receipts_with_block(inputs, &SealedBlock::new_unhashed(block))
    }

    fn convert_receipts_with_block(
        &self,
        inputs: Vec<ConvertReceiptInput<'_, CeloPrimitives>>,
        block: &SealedBlock<CeloBlock>,
    ) -> Result<Vec<Self::RpcReceipt>, Self::Error> {
        let spec = self.provider.chain_spec();
        let mut l1_block_info = match reth_optimism_evm::extract_l1_info(block.body()) {
            Ok(info) => info,
            // (the genesis block has no L1 info deposit)
            Err(_) if alloy_consensus::BlockHeader::number(block.header()) == spec.genesis().number.unwrap_or_default() => {
                return Ok(Vec::new());
            }
            Err(err) => return Err(err.into()),
        };
        inputs
            .into_iter()
            .map(|input| {
                l1_block_info.clear_tx_l1_cost();
                rpc_receipt(&*spec, input, &mut l1_block_info)
            })
            .collect()
    }
}

/// One receipt's RPC form.
fn rpc_receipt(
    spec: &impl OpHardforks,
    input: ConvertReceiptInput<'_, CeloPrimitives>,
    l1_block_info: &mut op_revm::L1BlockInfo,
) -> Result<CeloTransactionReceipt, OpEthApiError> {
    let timestamp = input.meta.timestamp;
    let block_number = input.meta.block_number;
    let tx = *input.tx.inner();
    let mut receipt = build_receipt(input, None, |receipt, next_log_index, meta| {
        let with_logs = |receipt: alloy_consensus::Receipt<alloy_primitives::Log>| {
            let logs_bloom = alloy_primitives::logs_bloom(receipt.logs.iter());
            let alloy_consensus::Receipt { status, cumulative_gas_used, logs } = receipt;
            let logs = Log::collect_for_receipt(next_log_index, meta, logs);
            ReceiptWithBloom { receipt: alloy_consensus::Receipt { status, cumulative_gas_used, logs }, logs_bloom }
        };
        match receipt {
            CeloReceipt::Legacy(r) => CeloReceiptEnvelope::Legacy(with_logs(r)),
            CeloReceipt::Eip2930(r) => CeloReceiptEnvelope::Eip2930(with_logs(r)),
            CeloReceipt::Eip1559(r) => CeloReceiptEnvelope::Eip1559(with_logs(r)),
            CeloReceipt::Eip7702(r) => CeloReceiptEnvelope::Eip7702(with_logs(r)),
            CeloReceipt::Cip64(r) => {
                let ReceiptWithBloom { receipt, logs_bloom } = with_logs(r.inner);
                CeloReceiptEnvelope::Cip64(CeloCip64ReceiptWithBloom {
                    receipt: CeloCip64Receipt { inner: receipt, base_fee: r.base_fee },
                    logs_bloom,
                })
            }
            CeloReceipt::Deposit(d) => {
                let ReceiptWithBloom { receipt, logs_bloom } = with_logs(d.inner);
                CeloReceiptEnvelope::Deposit(op_alloy::consensus::OpDepositReceiptWithBloom {
                    receipt: op_alloy::consensus::OpDepositReceipt {
                        inner: receipt,
                        deposit_nonce: d.deposit_nonce,
                        deposit_receipt_version: d.deposit_receipt_version,
                    },
                    logs_bloom,
                })
            }
        }
    });
    // a CIP-64 transaction's price is in its currency, from the currency's base fee
    if let CeloReceiptEnvelope::Cip64(cip64) = &receipt.inner
        && let Some(base_fee) = cip64.receipt.base_fee
    {
        receipt.effective_gas_price =
            cip64_effective_gas_price(tx.max_fee_per_gas(), tx.max_priority_fee_per_gas().unwrap_or(0), base_fee);
    }
    // from Jovian, a receipt's blob gas is the transaction's DA footprint (op-reth's)
    if spec.is_jovian_active_at_timestamp(timestamp) {
        let size = op_revm::estimate_tx_compressed_size(tx.encoded_2718().as_ref());
        receipt.blob_gas_used = Some(
            size.saturating_div(1_000_000)
                .saturating_mul(l1_block_info.da_footprint_gas_scalar.unwrap_or_default().into()),
        );
    }
    // a deposit creates at its sender's nonce, which its receipt keeps
    if receipt.contract_address.is_some()
        && let CeloReceiptEnvelope::Deposit(deposit) = &receipt.inner
        && let Some(nonce) = deposit.receipt.deposit_nonce
    {
        receipt.contract_address = Some(receipt.from.create(nonce));
    }
    let op = OpReceiptFieldsBuilder::new(timestamp, block_number).l1_block_info(spec, tx, l1_block_info)?.build();
    Ok(CeloTransactionReceipt { inner: receipt, l1_block_info: op.l1_block_info })
}

/// A transaction's RPC info (celo-reth's `CeloTxInfoMapper`): OP's deposit fields, and a CIP-64
/// transaction's base fee in its currency, from their receipts.
#[derive(Clone)]
pub struct CeloTxInfoMapper<Provider> {
    provider: Provider,
}

impl<Provider> Debug for CeloTxInfoMapper<Provider> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CeloTxInfoMapper").finish()
    }
}

impl<Provider> CeloTxInfoMapper<Provider> {
    pub const fn new(provider: Provider) -> Self {
        Self { provider }
    }
}

impl<T, Provider> TxInfoMapper<T> for CeloTxInfoMapper<Provider>
where
    T: SignedTransaction + OpTransaction,
    Provider: ReceiptProvider<Receipt = CeloReceipt>,
{
    type Out = CeloTransactionInfo;
    type Err = ProviderError;

    fn try_map(&self, tx: &T, info: alloy_consensus::transaction::TransactionInfo) -> Result<Self::Out, Self::Err> {
        let cip64 = tx.ty() == celo_alloy_consensus::CeloTxType::Cip64 as u8;
        let (deposit, base_fee) = if tx.is_deposit() || cip64 {
            match self.provider.receipt_by_hash(*tx.tx_hash())? {
                Some(CeloReceipt::Deposit(d)) => (
                    OpDepositInfo { deposit_nonce: d.deposit_nonce, deposit_receipt_version: d.deposit_receipt_version },
                    None,
                ),
                Some(CeloReceipt::Cip64(c)) => (OpDepositInfo::default(), c.base_fee),
                _ => (OpDepositInfo::default(), None),
            }
        } else {
            (OpDepositInfo::default(), None)
        };
        Ok(CeloTransactionInfo { inner: OpTransactionInfo::new(info, deposit), cip64_fc_base_fee: base_fee })
    }
}

/// The eth API's conversions for Celo.
pub type CeloRpcConvert<N> = RpcConverter<
    CeloRpcTypes,
    <N as FullNodeComponents>::Evm,
    CeloReceiptConverter<<N as reth_node_api::FullNodeTypes>::Provider>,
    (),
    CeloTxInfoMapper<<N as reth_node_api::FullNodeTypes>::Provider>,
    (),
    (),
    CeloTxEnvConverter,
>;

/// Builds op-reth's eth API over Celo's types (celo-reth's `CeloEthApiBuilder`).
#[derive(Clone, Debug, Default)]
pub struct CeloEthApiBuilder {
    /// Where submitted transactions are forwarded: Celo's sequencer.
    pub sequencer: Option<String>,
}

impl<N> EthApiBuilder<N> for CeloEthApiBuilder
where
    N: FullNodeComponents<
            Evm: ConfigurePostExecEvm<NextBlockEnvCtx: BuildPendingEnv<HeaderTy<N::Types>> + Unpin>,
            Types: NodeTypes<ChainSpec: Hardforks + EthereumHardforks + OpHardforks, Primitives = CeloPrimitives>,
        >,
    N::Provider: BlockReader<Block = CeloBlock> + ChainSpecProvider<ChainSpec: OpHardforks> + Clone + Debug + 'static,
    CeloRpcConvert<N>: RpcConvert<Network = CeloRpcTypes>,
    OpEthApi<RpcNodeCoreFor<N>, CeloRpcConvert<N>>: FullEthApiServer<Provider = N::Provider, Pool = N::Pool>,
{
    type EthApi = OpEthApi<RpcNodeCoreFor<N>, CeloRpcConvert<N>>;

    async fn build_eth_api(self, ctx: EthApiCtx<'_, N>) -> eyre::Result<Self::EthApi> {
        let converter = RpcConverter::new(CeloReceiptConverter::new(ctx.components.provider().clone()))
            .with_mapper(CeloTxInfoMapper::new(ctx.components.provider().clone()))
            .with_tx_env_converter(CeloTxEnvConverter);
        let eth_api = ctx.eth_api_builder().with_rpc_converter(converter).build_inner();
        let sequencer = match self.sequencer {
            Some(url) => Some(
                SequencerClient::new_with_headers(&url, Vec::new())
                    .await
                    .map_err(|e| eyre::eyre!("Celo's sequencer client for {url}: {e}"))?,
            ),
            None => None,
        };
        // (forwarded transactions stay in the pool, as celo-reth keeps them; megarpc's pool keeps
        // none)
        Ok(OpEthApi::new(eth_api, sequencer, U256::ZERO, true, None))
    }
}
