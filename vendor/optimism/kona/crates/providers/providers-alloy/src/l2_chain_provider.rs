//! Providers that use alloy provider types on the backend.

#[cfg(feature = "metrics")]
use crate::Metrics;
use alloy_primitives::{B256, Bytes};
use alloy_provider::{Provider, RootProvider};
use alloy_transport::{RpcError, TransportErrorKind};
use async_trait::async_trait;
use kona_derive::{L2ChainProvider, PipelineError, PipelineErrorKind, ResetError};
use kona_genesis::{RollupConfig, SystemConfig};
use kona_protocol::{BatchValidationProvider, L2BlockInfo, to_system_config};
use lru::LruCache;
use op_alloy_consensus::OpBlock;
use op_alloy_network::Optimism;
use std::{num::NonZeroUsize, sync::Arc};

/// The [`AlloyL2ChainProvider`] is a concrete implementation of the [`L2ChainProvider`] trait,
/// providing data over Ethereum JSON-RPC using an alloy provider as the backend.
///
/// Responses are used as returned, without checking hashes or roots against the request, so point
/// it only at an execution client you control, as op-node does with its engine client.
#[derive(Debug, Clone)]
pub struct AlloyL2ChainProvider {
    /// The inner Ethereum JSON-RPC provider.
    inner: RootProvider<Optimism>,
    /// The rollup configuration.
    rollup_config: Arc<RollupConfig>,
    /// The `block_by_hash` LRU cache. Blocks are cached by hash only: a height does not identify
    /// a block across a reorg, so `block_by_number` always asks the RPC.
    block_by_hash_cache: LruCache<B256, Arc<OpBlock>>,
    /// megarpc: the chain's L1-triggered upgrade group (Celo's `CGTv2`), if it has one.
    upgrade: Option<Arc<dyn kona_derive::TriggeredUpgrade>>,
}

impl AlloyL2ChainProvider {
    /// Creates a new [`AlloyL2ChainProvider`] with the given alloy provider and [`RollupConfig`].
    ///
    /// ## Panics
    /// - Panics if `cache_size` is zero.
    pub fn new(
        inner: RootProvider<Optimism>,
        rollup_config: Arc<RollupConfig>,
        cache_size: usize,
    ) -> Self {
        Self {
            inner,
            rollup_config,
            block_by_hash_cache: LruCache::new(NonZeroUsize::new(cache_size).unwrap()),
            upgrade: None,
        }
    }

    /// megarpc: sets the chain's L1-triggered upgrade group (Celo's `CGTv2`).
    pub fn with_upgrade(mut self, upgrade: Option<Arc<dyn kona_derive::TriggeredUpgrade>>) -> Self {
        self.upgrade = upgrade;
        self
    }

    /// Fetches the [`OpBlock`] with the given hash, caching the result.
    async fn block_by_hash(
        &mut self,
        hash: B256,
    ) -> Result<Arc<OpBlock>, AlloyL2ChainProviderError> {
        if let Some(block) = self.block_by_hash_cache.get(&hash) {
            return Ok(Arc::clone(block));
        }

        kona_macros::inc!(gauge, Metrics::L2_CHAIN_PROVIDER_REQUESTS, "method" => "l2_block_by_hash");

        if self.is_mantle() {
            let (block, _) = self
                .fetch_mantle_block("eth_getBlockByHash", serde_json::json!(hash))
                .await?
                .ok_or(AlloyL2ChainProviderError::BlockHashNotFound(hash))?;
            let block = Arc::new(block);
            self.block_by_hash_cache.put(hash, Arc::clone(&block));
            return Ok(block);
        }

        let block = self
            .inner
            .get_block_by_hash(hash)
            .full()
            .await
            .map_err(|e| {
                kona_macros::inc!(gauge, Metrics::L2_CHAIN_PROVIDER_ERRORS, "method" => "l2_block_by_hash");
                AlloyL2ChainProviderError::Transport(e)
            })?
            .ok_or(AlloyL2ChainProviderError::BlockHashNotFound(hash))?;

        let block =
            Arc::new(block.into_consensus().map_transactions(|t| t.inner.inner.into_inner()));
        self.block_by_hash_cache.put(hash, Arc::clone(&block));
        Ok(block)
    }

    /// Returns the chain ID.
    pub async fn chain_id(&mut self) -> Result<u64, RpcError<TransportErrorKind>> {
        self.inner.get_chain_id().await
    }

    /// Returns the latest L2 block number.
    pub async fn latest_block_number(&mut self) -> Result<u64, RpcError<TransportErrorKind>> {
        self.inner.get_block_number().await
    }
}

/// An error for the [`AlloyL2ChainProvider`].
#[derive(Debug, thiserror::Error)]
pub enum AlloyL2ChainProviderError {
    /// Transport error
    #[error(transparent)]
    Transport(#[from] RpcError<TransportErrorKind>),
    /// Failed to find a block.
    #[error("Failed to fetch block {0}")]
    BlockNotFound(u64),
    /// Failed to find a block by hash.
    #[error("Failed to fetch block {0}")]
    BlockHashNotFound(B256),
    /// Failed to construct [`L2BlockInfo`] from the block and genesis.
    #[error("Failed to construct L2BlockInfo from block {0} and genesis")]
    L2BlockInfoConstruction(u64),
    /// Failed to construct [`L2BlockInfo`] from the block with the given hash and genesis.
    #[error("Failed to construct L2BlockInfo from block {0} and genesis")]
    L2BlockInfoConstructionByHash(B256),
    /// Failed to convert the block into a [`SystemConfig`].
    #[error("Failed to convert block {0} into SystemConfig")]
    SystemConfigConversion(B256),
    /// megarpc: the block's transactions aren't all OP's (Celo's CIP-64), so a reader of its
    /// whole transaction list can't have them.
    #[error("block {0} holds transactions OP's types can't read")]
    IncompleteBlock(u64),
}

impl From<AlloyL2ChainProviderError> for PipelineErrorKind {
    fn from(e: AlloyL2ChainProviderError) -> Self {
        match e {
            AlloyL2ChainProviderError::Transport(e) => {
                Self::Temporary(PipelineError::Provider(format!("Transport error: {e}")))
            }
            AlloyL2ChainProviderError::BlockNotFound(_) => {
                Self::Temporary(PipelineError::Provider("Block not found".to_string()))
            }
            // A hash that resolves to nothing was reorged out; retrying will never succeed.
            AlloyL2ChainProviderError::BlockHashNotFound(hash) => {
                ResetError::BlockNotFound(hash.into()).reset()
            }
            AlloyL2ChainProviderError::L2BlockInfoConstruction(_)
            | AlloyL2ChainProviderError::L2BlockInfoConstructionByHash(_) => Self::Temporary(
                PipelineError::Provider("L2 block info construction failed".to_string()),
            ),
            AlloyL2ChainProviderError::SystemConfigConversion(_) => Self::Temporary(
                PipelineError::Provider("system config conversion failed".to_string()),
            ),
            // (fails closed: no verdict on a batch without the block's whole transaction list)
            AlloyL2ChainProviderError::IncompleteBlock(number) => Self::Temporary(PipelineError::Provider(
                format!("block {number}'s transactions can't all be read to check a batch against it"),
            )),
        }
    }
}

#[async_trait]
impl BatchValidationProvider for AlloyL2ChainProvider {
    type Error = AlloyL2ChainProviderError;

    async fn l2_block_info_by_number(&mut self, number: u64) -> Result<L2BlockInfo, Self::Error> {
        let (block, _) = self
            .fetch_block_by_number(number)
            .await
            .map_err(|_| AlloyL2ChainProviderError::BlockNotFound(number))?;
        L2BlockInfo::from_block_and_genesis(&block, &self.rollup_config.genesis)
            .map_err(|_| AlloyL2ChainProviderError::L2BlockInfoConstruction(number))
    }

    async fn l2_block_info_by_hash(&mut self, hash: B256) -> Result<L2BlockInfo, Self::Error> {
        let block = self.block_by_hash(hash).await?;
        L2BlockInfo::from_block_and_genesis(&block, &self.rollup_config.genesis)
            .map_err(|_| AlloyL2ChainProviderError::L2BlockInfoConstructionByHash(hash))
    }

    /// The block's full transaction list: one that left out transactions OP's types can't hold
    /// (megarpc: Celo's CIP-64, see [`kona_protocol::op_block_lossy`]) fails closed.
    async fn block_by_number(&mut self, number: u64) -> Result<Arc<OpBlock>, Self::Error> {
        let (block, complete) = self.fetch_block_by_number(number).await?;
        if !complete {
            return Err(AlloyL2ChainProviderError::IncompleteBlock(number));
        }
        Ok(block)
    }
}

/// megarpc: a Mantle block from its RPC JSON, with whether its transactions are complete. OP's
/// types read a Mantle deposit without its `BVM_ETH` amounts (`ethValue`, `ethTxValue`), so the
/// block's transactions root is checked against the deposits in Mantle's encoding with them; the
/// block derivation gets holds them as OP deposits (batch checks compare its other
/// transactions; its L1 info is the first deposit's input).
fn mantle_block(mut value: serde_json::Value) -> Result<(OpBlock, bool), String> {
    use alloy_eips::Encodable2718;
    use alloy_primitives::U256;
    use alloy_provider::network::Network;
    use op_alloy_consensus::OpTxEnvelope;

    let txs = value.get_mut("transactions").map(serde_json::Value::take);
    let withdrawals = match value.get_mut("withdrawals").map(serde_json::Value::take) {
        Some(w) if !w.is_null() => Some(
            serde_json::from_value::<alloy_eips::eip4895::Withdrawals>(w)
                .map_err(|e| format!("withdrawals: {e}"))?,
        ),
        _ => None,
    };
    let header: <Optimism as Network>::HeaderResponse =
        serde_json::from_value(value).map_err(|e| format!("header: {e}"))?;
    let Some(serde_json::Value::Array(txs)) = txs else {
        return Err("the block has no transaction list".to_string());
    };
    let quantity = |tx: &serde_json::Value, key: &str| -> Result<Option<U256>, String> {
        tx.get(key).and_then(serde_json::Value::as_str).map_or(Ok(None), |q| {
            U256::from_str_radix(q.trim_start_matches("0x"), 16)
                .map(Some)
                .map_err(|e| format!("{key}: {e}"))
        })
    };
    let mut transactions = Vec::with_capacity(txs.len());
    let mut encodings = Vec::with_capacity(txs.len());
    for tx in txs {
        let amounts = (quantity(&tx, "ethValue")?, quantity(&tx, "ethTxValue")?);
        let rpc: <Optimism as Network>::TransactionResponse =
            serde_json::from_value(tx).map_err(|e| format!("transaction: {e}"))?;
        let envelope: OpTxEnvelope = rpc.inner.inner.into_inner();
        let encoded = match &envelope {
            OpTxEnvelope::Deposit(deposit) => kona_protocol::mantle::encode_mantle_deposit(
                deposit.inner(),
                amounts.0.unwrap_or_default(),
                amounts.1,
            ),
            other => other.encoded_2718().into(),
        };
        encodings.push(encoded);
        transactions.push(envelope);
    }
    let root = alloy_consensus::proofs::ordered_trie_root_with_encoder(&encodings, |b: &Bytes, buf| {
        buf.extend_from_slice(b)
    });
    let complete = root == header.inner.transactions_root;
    let block = OpBlock {
        header: header.inner,
        body: alloy_consensus::BlockBody { transactions, ommers: Vec::new(), withdrawals },
    };
    Ok((block, complete))
}

impl AlloyL2ChainProvider {
    /// megarpc: whether the chain is Mantle's (its blocks read by [`mantle_block`]).
    fn is_mantle(&self) -> bool {
        kona_protocol::mantle::is_mantle(self.rollup_config.l2_chain_id.id())
    }

    /// megarpc: a Mantle block by number or hash (`by`, the RPC method's first parameter).
    async fn fetch_mantle_block(
        &self,
        method: &'static str,
        by: serde_json::Value,
    ) -> Result<Option<(OpBlock, bool)>, AlloyL2ChainProviderError> {
        let value: Option<serde_json::Value> =
            self.inner.raw_request(method.into(), (by, true)).await?;
        value
            .map(mantle_block)
            .transpose()
            .map_err(|e| AlloyL2ChainProviderError::Transport(RpcError::local_usage_str(&e)))
    }

    /// The block by number, as the RPC serves it, and whether its transactions are complete.
    async fn fetch_block_by_number(
        &mut self,
        number: u64,
    ) -> Result<(Arc<OpBlock>, bool), AlloyL2ChainProviderError> {
        kona_macros::inc!(gauge, Metrics::L2_CHAIN_PROVIDER_REQUESTS, "method" => "l2_block_ref_by_number");

        if self.is_mantle() {
            let (block, complete) = self
                .fetch_mantle_block("eth_getBlockByNumber", serde_json::json!(format!("{number:#x}")))
                .await?
                .ok_or(AlloyL2ChainProviderError::BlockNotFound(number))?;
            let block = Arc::new(block);
            self.block_by_hash_cache.put(block.header.hash_slow(), Arc::clone(&block));
            return Ok((block, complete));
        }

        let block = Arc::new(
            self.inner
                .get_block_by_number(number.into())
                .full()
                .await
                .map_err(|e| {
                    kona_macros::inc!(gauge, Metrics::L2_CHAIN_PROVIDER_ERRORS, "method" => "l2_block_ref_by_number");
                    AlloyL2ChainProviderError::Transport(e)
                })?
                .ok_or(AlloyL2ChainProviderError::BlockNotFound(number))?
                .into_consensus()
                .map_transactions(|t| t.inner.inner.into_inner()),
        );

        self.block_by_hash_cache.put(block.header.hash_slow(), Arc::clone(&block));
        let complete = kona_protocol::is_complete(&block);
        Ok((block, complete))
    }
}

#[async_trait]
impl L2ChainProvider for AlloyL2ChainProvider {
    type Error = AlloyL2ChainProviderError;

    async fn system_config_by_l2_hash(
        &mut self,
        hash: B256,
        rollup_config: Arc<RollupConfig>,
    ) -> Result<SystemConfig, <Self as BatchValidationProvider>::Error> {
        let block = self.block_by_hash(hash).await?;
        let mut config = to_system_config(&block, &rollup_config)
            .map_err(|_| AlloyL2ChainProviderError::SystemConfigConversion(hash))?;
        kona_derive::recover_system_config(
            &mut config,
            &block,
            rollup_config.genesis.l2.number,
            self.upgrade.as_deref(),
        )
        .map_err(|_| AlloyL2ChainProviderError::SystemConfigConversion(hash))?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_rpc_client::RpcClient;
    use alloy_rpc_types_eth::{Block as RpcBlock, BlockTransactions, Header as RpcHeader};
    use httpmock::prelude::*;

    /// A JSON-RPC response serving `header` as a full block with no transactions.
    fn block_response(header: alloy_consensus::Header) -> String {
        let rpc_header = RpcHeader::new(header);
        let block: <Optimism as alloy_provider::Network>::BlockResponse =
            RpcBlock::new(rpc_header, BlockTransactions::Full(vec![]));
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": serde_json::to_value(block).unwrap(),
        })
        .to_string()
    }

    #[tokio::test]
    async fn block_by_number_follows_a_replaced_block() {
        // A height does not identify a block across a reorg. Once the block at a height is
        // replaced, by-number lookups must return the replacement, as op-node's uncached
        // PayloadByNumber does, or span-batch overlap checks compare against the stale block.
        let old = alloy_consensus::Header { gas_limit: 1, ..Default::default() };
        let new = alloy_consensus::Header { gas_limit: 2, ..Default::default() };
        assert_ne!(old.hash_slow(), new.hash_slow());

        let server = MockServer::start();
        let mut old_mock = server.mock(|when, then| {
            when.method(POST).body_includes("eth_getBlockByNumber");
            then.status(200)
                .header("content-type", "application/json")
                .body(block_response(old.clone()));
        });
        let mut provider = AlloyL2ChainProvider::new(
            RootProvider::<Optimism>::new(RpcClient::new_http(server.base_url().parse().unwrap())),
            Arc::new(RollupConfig::default()),
            8,
        );
        assert_eq!(provider.block_by_number(0).await.unwrap().header.hash_slow(), old.hash_slow());

        old_mock.delete();
        server.mock(|when, then| {
            when.method(POST).body_includes("eth_getBlockByNumber");
            then.status(200)
                .header("content-type", "application/json")
                .body(block_response(new.clone()));
        });
        assert_eq!(provider.block_by_number(0).await.unwrap().header.hash_slow(), new.hash_slow());
    }

    /// megarpc: a Mantle block with a deposit carrying `BVM_ETH` reads complete, its deposits as
    /// OP's; without the deposit's `ethValue` its transactions root no longer matches.
    #[test]
    fn mantle_blocks_read_with_their_deposit_amounts() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/mantle-sepolia-9524813.json")).unwrap();
        let (block, complete) = mantle_block(json.clone()).unwrap();
        assert!(complete);
        assert_eq!(block.header.number, 9_524_813);
        assert_eq!(block.body.transactions.len(), 2);
        assert!(block.body.transactions.iter().all(|tx| tx.is_deposit()));
        // the block hashes as the chain's, and OP's encoding of the deposits wouldn't match its root
        assert_eq!(
            block.header.hash_slow(),
            json["hash"].as_str().unwrap().parse::<B256>().unwrap()
        );
        assert!(!kona_protocol::is_complete(&block));

        let mut stripped = json;
        stripped["transactions"][1]["ethValue"] = serde_json::json!("0x0");
        let (_, complete) = mantle_block(stripped).unwrap();
        assert!(!complete);
    }
}

