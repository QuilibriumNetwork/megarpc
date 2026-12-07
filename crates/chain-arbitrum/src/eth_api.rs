//! The node's own JSON-RPC types (reth's engine launcher builds its eth API; megarpc serves its
//! own): Ethereum's, with Arbitrum's transactions and receipts.

use alloy_consensus::{EthereumTxEnvelope, ReceiptWithBloom, TxEip4844};
use alloy_network::TxSigner;
use alloy_primitives::Signature;
use alloy_rpc_types_eth::{Header, Log, Transaction, TransactionReceipt, TransactionRequest};
use reth_chainspec::ChainSpecProvider;
use reth_node_api::{FullNodeComponents, NodeTypes};
use reth_node_builder::rpc::RpcNodeCoreFor;
use reth_node_builder::rpc::{EthApiBuilder, EthApiCtx};
use reth_primitives_traits::TransactionMeta;
use reth_rpc::eth::core::EthApi;
use reth_rpc_convert::{RpcConverter, RpcTypes, SignTxRequestError, SignableTxRequest, TryIntoSimTx};
use reth_rpc_eth_types::receipt::EthReceiptConverter;

use crate::node::ArbNode;
use crate::primitives::ArbReceipt;
use crate::spec::ArbChainSpec;
use crate::tx::{ArbTxEnvelope, ArbTxType};

/// Arbitrum's RPC types.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArbNetwork;

/// A receipt as the RPC serves it: its logs with their block and transaction.
pub type ArbRpcReceipt = alloy_consensus::EthereumReceipt<ArbTxType, Log>;

impl RpcTypes for ArbNetwork {
    type Header = Header;
    type Receipt = TransactionReceipt<ReceiptWithBloom<ArbRpcReceipt>>;
    type Log = Log;
    type TransactionResponse = Transaction<ArbTxEnvelope>;
    type TransactionRequest = TransactionRequest;
}

/// Signs a request as an Ethereum transaction.
impl SignableTxRequest<ArbTxEnvelope> for TransactionRequest {
    async fn try_build_and_sign(
        self,
        signer: impl TxSigner<Signature> + Send,
    ) -> Result<ArbTxEnvelope, SignTxRequestError> {
        let tx = <Self as SignableTxRequest<EthereumTxEnvelope<TxEip4844>>>::try_build_and_sign(self, signer).await?;
        Ok(tx.into())
    }
}

/// Simulates a request as an Ethereum transaction.
impl TryIntoSimTx<ArbTxEnvelope> for TransactionRequest {
    fn try_into_sim_tx(self) -> Result<ArbTxEnvelope, alloy_consensus::error::ValueError<Self>> {
        let tx = <Self as TryIntoSimTx<EthereumTxEnvelope<TxEip4844>>>::try_into_sim_tx(self)?;
        Ok(tx.into())
    }
}

/// A receipt's RPC form: its logs placed in the block.
fn rpc_receipt(receipt: ArbReceipt, next_log_index: usize, meta: TransactionMeta) -> ReceiptWithBloom<ArbRpcReceipt> {
    let mut log_index = next_log_index;
    receipt
        .map_logs(|log| {
            let index = log_index;
            log_index += 1;
            Log {
                inner: log,
                block_hash: Some(meta.block_hash),
                block_number: Some(meta.block_number),
                block_timestamp: Some(meta.timestamp),
                transaction_hash: Some(meta.tx_hash),
                transaction_index: Some(meta.index),
                log_index: Some(index as u64),
                removed: false,
            }
        })
        .into()
}

type ReceiptBuilderFn = fn(ArbReceipt, usize, TransactionMeta) -> ReceiptWithBloom<ArbRpcReceipt>;

/// The eth API's conversions for Arbitrum.
pub type ArbRpcConverter<N> = RpcConverter<
    ArbNetwork,
    <N as FullNodeComponents>::Evm,
    EthReceiptConverter<ArbChainSpec, ReceiptBuilderFn>,
    (),
    (),
    (),
    (),
    crate::tx_env::ArbTxEnvConverter,
>;

/// Builds reth's eth API over Arbitrum's types.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArbEthApiBuilder;

impl<N> EthApiBuilder<N> for ArbEthApiBuilder
where
    N: FullNodeComponents<Types = ArbNode, Evm = crate::config::ArbEvmConfig>,
    N::Provider: ChainSpecProvider<ChainSpec = <ArbNode as NodeTypes>::ChainSpec>,
{
    type EthApi = EthApi<RpcNodeCoreFor<N>, ArbRpcConverter<N>>;

    async fn build_eth_api(self, ctx: EthApiCtx<'_, N>) -> eyre::Result<Self::EthApi> {
        let spec = ctx.components.provider().chain_spec();
        let receipts = EthReceiptConverter::new(spec).with_builder(rpc_receipt as ReceiptBuilderFn);
        let converter: ArbRpcConverter<N> =
            RpcConverter::new(receipts).with_tx_env_converter(crate::tx_env::ArbTxEnvConverter);
        Ok(ctx.eth_api_builder().map_converter(|_| converter).build())
    }
}
