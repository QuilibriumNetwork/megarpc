//! Contains the [`EthereumDataSource`], which is a concrete implementation of the
//! [`DataAvailabilityProvider`] trait for the Ethereum protocol.

use crate::{
    BlobProvider, BlobSource, CalldataSource, ChainProvider, DataAvailabilityProvider,
    PipelineResult,
};
use alloc::{boxed::Box, fmt::Debug};
use alloy_primitives::{Address, Bytes};
use async_trait::async_trait;
use kona_genesis::RollupConfig;
use kona_protocol::BlockInfo;

/// A factory for creating an Ethereum data source provider.
#[derive(Debug, Clone)]
pub struct EthereumDataSource<C, B>
where
    C: ChainProvider + Send + Clone,
    B: BlobProvider + Send + Clone,
{
    /// The ecotone timestamp.
    pub ecotone_timestamp: Option<u64>,
    /// The blob source.
    pub blob_source: BlobSource<C, B>,
    /// The calldata source.
    pub calldata_source: CalldataSource<C>,
    /// megarpc: Mantle's Mantle DA era source, on Mantle's chains.
    pub mantle_da: Option<crate::sources::MantleDaSource<C>>,
}

impl<C, B> EthereumDataSource<C, B>
where
    C: ChainProvider + Send + Clone + Debug,
    B: BlobProvider + Send + Clone + Debug,
{
    /// Instantiates a new [`EthereumDataSource`].
    pub const fn new(
        blob_source: BlobSource<C, B>,
        calldata_source: CalldataSource<C>,
        cfg: &RollupConfig,
    ) -> Self {
        Self { ecotone_timestamp: cfg.hardforks.ecotone_time, blob_source, calldata_source, mantle_da: None }
    }

    /// megarpc: sets where Mantle's batches before its blob era are read from (Mantle DA's
    /// stores and `EigenDA`'s calldata batches; see [`crate::sources::MantleDaRetriever`]). A no-op
    /// on other chains.
    pub fn with_mantle_da(
        mut self,
        retriever: Option<alloc::sync::Arc<dyn crate::sources::MantleDaRetriever>>,
    ) -> Self {
        if let Some(source) = &mut self.mantle_da {
            source.retriever.clone_from(&retriever);
            self.calldata_source.mantle_eigenda.clone_from(&retriever);
            self.blob_source.mantle_eigenda = retriever;
        }
        self
    }

    /// megarpc: sets the chain's batch authentication (Celo's Espresso) on the blob source, which
    /// is where celo-kona applies it (its chains start at Ecotone, so the calldata source is unused).
    pub const fn with_batch_auth(mut self, config: Option<crate::sources::BatchAuthConfig>) -> Self {
        self.blob_source.batch_auth = config;
        self
    }

    /// Instantiates a new [`EthereumDataSource`] from parts.
    pub fn new_from_parts(provider: C, blobs: B, cfg: &RollupConfig) -> Self {
        let mut blob_source = BlobSource::new(provider.clone(), blobs, cfg.batch_inbox_address);
        // megarpc: Mantle's blob format from Everest
        blob_source.mantle = kona_protocol::mantle::everest_time(cfg.l2_chain_id.id())
            .filter(|_| kona_protocol::mantle::is_mantle(cfg.l2_chain_id.id()))
            .map(|everest| crate::sources::MantleBlobs { everest, switched: false });
        // megarpc: Mantle's Mantle DA era
        let mantle_da = kona_protocol::mantle_da::mantle_da_eras(cfg.l2_chain_id.id())
            .map(|eras| crate::sources::MantleDaSource::new(provider.clone(), eras));
        Self {
            ecotone_timestamp: cfg.hardforks.ecotone_time,
            blob_source,
            calldata_source: CalldataSource::new(provider, cfg.batch_inbox_address),
            mantle_da,
        }
    }
}

#[async_trait]
impl<C, B> DataAvailabilityProvider for EthereumDataSource<C, B>
where
    C: ChainProvider + Send + Sync + Clone + Debug,
    B: BlobProvider + Send + Sync + Clone + Debug,
{
    type Item = Bytes;

    async fn next(
        &mut self,
        block_ref: &BlockInfo,
        batcher_address: Address,
    ) -> PipelineResult<Self::Item> {
        let ecotone_enabled =
            self.ecotone_timestamp.map(|e| block_ref.timestamp >= e).unwrap_or(false);
        // megarpc: Mantle's Mantle DA era (op-node v1.1.1), before its EigenDA era
        if let Some(mantle_da) = &mut self.mantle_da
            && mantle_da.covers(block_ref)
        {
            return mantle_da.next(block_ref, batcher_address).await;
        }
        // megarpc: Mantle's sources (op-node's `OpenData` on Mantle): the standard blob source
        // from Arsia (its Ecotone) once switched, else Mantle's format from Everest, else calldata;
        // chosen when a block is opened
        if let Some(mantle) = self.blob_source.mantle {
            if !self.blob_source.open {
                let standard = ecotone_enabled && mantle.switched;
                if !standard && block_ref.timestamp < mantle.everest {
                    return self.calldata_source.next(block_ref, batcher_address).await;
                }
                self.blob_source.mantle_open = !standard;
            }
            return self.blob_source.next(block_ref, batcher_address).await;
        }
        if ecotone_enabled {
            self.blob_source.next(block_ref, batcher_address).await
        } else {
            self.calldata_source.next(block_ref, batcher_address).await
        }
    }

    fn clear(&mut self) {
        self.blob_source.clear();
        self.calldata_source.clear();
        if let Some(mantle_da) = &mut self.mantle_da {
            mantle_da.clear();
        }
    }

    fn reset(&mut self) {
        if let Some(mantle) = &mut self.blob_source.mantle {
            mantle.switched = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BlobData, MantleBlobs,
        test_utils::{TestBlobProvider, TestChainProvider},
    };
    use alloc::vec;
    use alloy_consensus::TxEnvelope;
    use alloy_eips::eip2718::Decodable2718;
    use alloy_primitives::{Address, address};
    use kona_genesis::{HardForkConfig, RollupConfig, SystemConfig};
    use kona_protocol::BlockInfo;

    fn default_test_blob_source() -> BlobSource<TestChainProvider, TestBlobProvider> {
        let chain_provider = TestChainProvider::default();
        let blob_fetcher = TestBlobProvider::default();
        let batcher_address = Address::default();
        BlobSource::new(chain_provider, blob_fetcher, batcher_address)
    }

    #[tokio::test]
    async fn test_clear_ethereum_data_source() {
        let chain = TestChainProvider::default();
        let blob = TestBlobProvider::default();
        let cfg = RollupConfig::default();
        let mut calldata = CalldataSource::new(chain.clone(), Address::ZERO);
        calldata.calldata.insert(0, Default::default());
        calldata.open = true;
        let mut blob = BlobSource::new(chain, blob, Address::ZERO);
        blob.data = vec![Default::default()];
        blob.open = true;
        let mut data_source = EthereumDataSource::new(blob, calldata, &cfg);

        data_source.clear();
        assert!(data_source.blob_source.data.is_empty());
        assert!(!data_source.blob_source.open);
        assert!(data_source.calldata_source.calldata.is_empty());
        assert!(!data_source.calldata_source.open);
    }

    #[tokio::test]
    async fn test_open_blob_source() {
        let chain = TestChainProvider::default();
        let mut blob = default_test_blob_source();
        blob.open = true;
        blob.data.push(BlobData { data: None, calldata: Some(Bytes::default()) });
        let calldata = CalldataSource::new(chain.clone(), Address::ZERO);
        let cfg = RollupConfig {
            hardforks: HardForkConfig { ecotone_time: Some(0), ..Default::default() },
            ..Default::default()
        };

        // Should successfully retrieve a blob batch from the block
        let mut data_source = EthereumDataSource::new(blob, calldata, &cfg);
        let data = data_source.next(&BlockInfo::default(), Address::ZERO).await.unwrap();
        assert_eq!(data, Bytes::default());
    }

    #[tokio::test]
    async fn test_open_ethereum_calldata_source_pre_ecotone() {
        let mut chain = TestChainProvider::default();
        let blob = TestBlobProvider::default();
        let batcher_address = address!("6887246668a3b87F54DeB3b94Ba47a6f63F32985");
        let batch_inbox = address!("FF00000000000000000000000000000000000010");
        let block_ref = BlockInfo { number: 10, ..Default::default() };

        let mut cfg = RollupConfig::default();
        cfg.genesis.system_config = Some(SystemConfig { batcher_address, ..Default::default() });
        cfg.batch_inbox_address = batch_inbox;

        // load a test batcher transaction
        let raw_batcher_tx = include_bytes!("../../testdata/raw_batcher_tx.hex");
        let tx = TxEnvelope::decode_2718(&mut raw_batcher_tx.as_ref()).unwrap();
        chain.insert_block_with_transactions(10, block_ref, vec![tx]);

        // Should successfully retrieve a calldata batch from the block
        let mut data_source = EthereumDataSource::new_from_parts(chain, blob, &cfg);
        let calldata_batch = data_source.next(&block_ref, batcher_address).await.unwrap();
        assert_eq!(calldata_batch.len(), 119823);
    }

    /// megarpc: Mantle's sources: calldata before Everest, Mantle's blob format from it, the
    /// standard blob source from Arsia (OP's Ecotone on Mantle) once switched, until a reset.
    #[tokio::test]
    async fn test_mantle_source_choice() {
        use crate::sources::blobs::tests::{short_blob, valid_blob_hashes, valid_blob_txs};
        let batcher_address = address!("A83C816D4f9b2783761a22BA6FADB0eB0606D7B2");
        let cfg = RollupConfig {
            l2_chain_id: 5000.into(),
            batch_inbox_address: address!("11E9CA82A3a762b4B5bd264d4173a242e7a77064"),
            hardforks: HardForkConfig { ecotone_time: Some(2_000_000_000), ..Default::default() },
            ..Default::default()
        };
        let everest = kona_protocol::mantle::everest_time(5000).unwrap();
        let mut chain = TestChainProvider::default();
        let mut blobs = TestBlobProvider::default();
        let block = |number: u64, timestamp: u64| BlockInfo { number, timestamp, ..Default::default() };
        // (L1 blocks past the Mantle DA era, which the receipts decide)
        let [n1, n2, n3, n4] = [22_079_300, 22_079_400, 24_280_401, 24_280_402];
        for (number, timestamp) in [(n1, everest - 1), (n2, everest), (n3, 2_000_000_000), (n4, 2_000_000_012)] {
            chain.insert_block_with_transactions(number, block(number, timestamp), valid_blob_txs());
        }
        // standard frame data: Mantle's format reads it blob by blob and switches
        for (i, hash) in valid_blob_hashes().into_iter().enumerate() {
            blobs.insert_blob(hash, short_blob(if i == 0 { &[0, 5, 6] } else { &[] }));
        }
        let mut source = EthereumDataSource::new_from_parts(chain, blobs, &cfg);
        assert_eq!(source.blob_source.mantle, Some(MantleBlobs { everest, switched: false }));
        let drain = async |source: &mut EthereumDataSource<_, _>, b: BlockInfo| {
            let mut n = 0;
            while source.next(&b, batcher_address).await.is_ok() {
                n += 1;
            }
            source.clear();
            n
        };
        // before Everest: calldata (the blob transaction carries none)
        assert_eq!(drain(&mut source, block(n1, everest - 1)).await, 1);
        assert!(!source.blob_source.mantle.unwrap().switched);
        // from Everest: Mantle's format, which these blobs aren't in
        assert_eq!(drain(&mut source, block(n2, everest)).await, 5);
        assert!(source.blob_source.mantle.unwrap().switched && source.blob_source.mantle_open);
        // from Arsia, switched: the standard source
        assert_eq!(drain(&mut source, block(n3, 2_000_000_000)).await, 5);
        assert!(!source.blob_source.mantle_open);
        // a reset tries Mantle's format again
        source.reset();
        assert!(!source.blob_source.mantle.unwrap().switched);
        assert_eq!(drain(&mut source, block(n4, 2_000_000_012)).await, 5);
        assert!(source.blob_source.mantle.unwrap().switched);
        // the Mantle DA era reads the block's receipts (none here: no store confirmed)
        let mut da = TestChainProvider::default();
        da.insert_receipts(alloy_primitives::B256::ZERO, alloc::vec::Vec::new());
        let mut source = EthereumDataSource::new_from_parts(da, TestBlobProvider::default(), &cfg);
        assert_eq!(drain(&mut source, block(22_079_283, everest - 10_000)).await, 0);
        // a retriever reaches all three sources
        let retriever: alloc::sync::Arc<dyn crate::sources::MantleDaRetriever> =
            alloc::sync::Arc::new(crate::sources::mantle_da::tests::MapRetriever::default());
        let source = source.with_mantle_da(Some(retriever));
        assert!(source.mantle_da.as_ref().unwrap().retriever.is_some());
        assert!(source.calldata_source.mantle_eigenda.is_some() && source.blob_source.mantle_eigenda.is_some());
        // other chains have no Mantle DA era
        let op = RollupConfig { l2_chain_id: 10.into(), ..Default::default() };
        let source = EthereumDataSource::new_from_parts(TestChainProvider::default(), TestBlobProvider::default(), &op)
            .with_mantle_da(None);
        assert!(source.mantle_da.is_none());
    }
}
