//! The node's own JSON-RPC types (reth's engine launcher builds its eth API; megarpc serves its
//! own): Ethereum's, with Polygon's transactions and receipts.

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

use crate::node::PolygonNode;
use crate::primitives::{PolygonReceipt, PolygonTxEnvelope, PolygonTxType};
use crate::spec::PolygonChainSpec;

/// Polygon's RPC types.
#[derive(Clone, Copy, Debug, Default)]
pub struct PolygonNetwork;

/// A receipt as the RPC serves it: its logs with their block and transaction.
pub type PolygonRpcReceipt = alloy_consensus::EthereumReceipt<PolygonTxType, Log>;

impl RpcTypes for PolygonNetwork {
    type Header = Header;
    type Receipt = TransactionReceipt<ReceiptWithBloom<PolygonRpcReceipt>>;
    type Log = Log;
    type TransactionResponse = Transaction<PolygonTxEnvelope>;
    type TransactionRequest = TransactionRequest;
}

/// Signs a request as an Ethereum transaction.
impl SignableTxRequest<PolygonTxEnvelope> for TransactionRequest {
    async fn try_build_and_sign(
        self,
        signer: impl TxSigner<Signature> + Send,
    ) -> Result<PolygonTxEnvelope, SignTxRequestError> {
        let tx = <Self as SignableTxRequest<EthereumTxEnvelope<TxEip4844>>>::try_build_and_sign(self, signer).await?;
        Ok(tx.into())
    }
}

/// Simulates a request as an Ethereum transaction.
impl TryIntoSimTx<PolygonTxEnvelope> for TransactionRequest {
    fn try_into_sim_tx(self) -> Result<PolygonTxEnvelope, alloy_consensus::error::ValueError<Self>> {
        let tx = <Self as TryIntoSimTx<EthereumTxEnvelope<TxEip4844>>>::try_into_sim_tx(self)?;
        Ok(tx.into())
    }
}

/// A receipt's RPC form: its logs placed in the block.
fn rpc_receipt(
    receipt: PolygonReceipt,
    next_log_index: usize,
    meta: TransactionMeta,
) -> ReceiptWithBloom<PolygonRpcReceipt> {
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

type ReceiptBuilderFn = fn(PolygonReceipt, usize, TransactionMeta) -> ReceiptWithBloom<PolygonRpcReceipt>;

/// The eth API's conversions for Polygon.
pub type PolygonRpcConverter<N> = RpcConverter<
    PolygonNetwork,
    <N as FullNodeComponents>::Evm,
    EthReceiptConverter<PolygonChainSpec, ReceiptBuilderFn>,
>;

/// Builds reth's eth API over Polygon's types.
#[derive(Clone, Copy, Debug, Default)]
pub struct PolygonEthApiBuilder;

impl<N> EthApiBuilder<N> for PolygonEthApiBuilder
where
    N: FullNodeComponents<Types = PolygonNode, Evm = crate::config::PolygonEvmConfig>,
    N::Provider: ChainSpecProvider<ChainSpec = <PolygonNode as NodeTypes>::ChainSpec>,
{
    type EthApi = EthApi<RpcNodeCoreFor<N>, PolygonRpcConverter<N>>;

    async fn build_eth_api(self, ctx: EthApiCtx<'_, N>) -> eyre::Result<Self::EthApi> {
        let spec = ctx.components.provider().chain_spec();
        let receipts = EthReceiptConverter::new(spec).with_builder(rpc_receipt as ReceiptBuilderFn);
        let converter: PolygonRpcConverter<N> = RpcConverter::new(receipts);
        Ok(ctx.eth_api_builder().map_converter(|_| converter).build())
    }
}
