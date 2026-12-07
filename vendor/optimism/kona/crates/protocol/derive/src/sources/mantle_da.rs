//! megarpc: Mantle's batches before its blob era (mantle-v2 v1.1.1's op-node, MIT; see
//! [`kona_protocol::mantle_da`]): the Mantle DA era's frames, from the data store its blocks
//! confirm ([`MantleDaSource`]), and the EigenDA calldata era's (`0xed` batches,
//! [`eigenda_calldata_frames`]), from a [`MantleDaRetriever`].
//!
//! Neither era's data is in the L1 chain, and neither is served publicly any more: without a
//! retriever the Mantle DA era fails (a temporary error, so no block is derived without its batch)
//! and an EigenDA calldata batch is passed on as it is, as Mantle's later op-node does, so frames
//! are read from it only if it holds frames (it doesn't: Mantle's node starts derivation after
//! that era).

#![allow(clippy::doc_markdown)] // (product names: EigenDA, DataLayr)

use crate::{
    ChainProvider, DataAvailabilityProvider, PipelineError, PipelineErrorKind, PipelineResult,
};
use alloc::{boxed::Box, collections::VecDeque, format, string::String, sync::Arc, vec, vec::Vec};
use alloy_primitives::{Address, B256, Bytes};
use async_trait::async_trait;
use kona_protocol::{
    BlockInfo,
    mantle_da::{CalldataFrame, FrameRef, MantleDaEras},
};

/// Where Mantle's batches before its blob era are read from.
#[async_trait]
pub trait MantleDaRetriever: core::fmt::Debug + Send + Sync {
    /// The data Mantle DA's store `id` holds (an RLP list of frame data), or `None` for a store
    /// to skip (op-node v1.1.1: one the DA indexer has no data for while it has confirmed a later
    /// one).
    async fn data_store(&self, id: u32) -> Result<Option<Bytes>, String>;

    /// The frame data Mantle's DA indexer holds for an EigenDA calldata batch (an RLP list), by
    /// its transaction's hash; `None` when there is no indexer to ask.
    async fn indexed_batch(&self, tx_hash: B256) -> Result<Option<Bytes>, String>;

    /// The payload of the EigenDA blob a reference names: by its commitment from an eigenda
    /// proxy, else by its batch header hash and index from EigenDA V1's disperser (its padding
    /// removed, [`kona_protocol::mantle_da::eigenda_v1_payload`]).
    async fn eigenda_blob(&self, frame_ref: &FrameRef) -> Result<Bytes, String>;
}

const fn unavailable(message: String) -> PipelineErrorKind {
    PipelineError::Provider(message).temp()
}

/// The frame data an EigenDA calldata batch gives (op-node v1.1.1's `dataFromEigenDa`): the DA
/// indexer's, if there is one (nothing if it isn't an RLP list); else the `CalldataFrame` after
/// the version byte: its inline frame, or the referenced blob's payload cut to its length, as an
/// RLP list (nothing if it isn't one). A `CalldataFrame` that doesn't decode, or data that can't be
/// fetched, is a temporary error.
pub async fn eigenda_calldata_frames(
    retriever: &dyn MantleDaRetriever,
    tx_hash: B256,
    data: &[u8],
) -> PipelineResult<Vec<Bytes>> {
    if let Some(indexed) = retriever.indexed_batch(tx_hash).await.map_err(unavailable)? {
        return Ok(kona_protocol::mantle::mantle_blob_frames(&indexed).unwrap_or_default());
    }
    let frame = kona_protocol::mantle_da::decode_calldata_frame(data.get(1..).unwrap_or_default())
        .map_err(|e| unavailable(format!("EigenDA calldata batch {tx_hash}: {e}")))?;
    match frame {
        CalldataFrame::Frame(frame) => Ok(vec![frame]),
        CalldataFrame::FrameRef(frame_ref) => {
            let payload = retriever.eigenda_blob(&frame_ref).await.map_err(unavailable)?;
            Ok(kona_protocol::mantle_da::eigenda_blob_frames(&payload, frame_ref.blob_length)
                .unwrap_or_default())
        }
    }
}

/// Whether batch data is an EigenDA calldata batch (its first byte `0xed`).
pub fn is_eigenda_calldata(data: &[u8]) -> bool {
    data.first() == Some(&kona_protocol::mantle_da::EIGENDA_DERIVATION_VERSION)
}

/// Replaces each EigenDA calldata batch in `items` by the frame data it gives, keeping the order;
/// `hash` gives an item's transaction hash.
pub(crate) async fn resolve_eigenda_items(
    retriever: &dyn MantleDaRetriever,
    items: Vec<(B256, Bytes)>,
) -> PipelineResult<Vec<Bytes>> {
    let mut out = Vec::with_capacity(items.len());
    for (hash, data) in items {
        if is_eigenda_calldata(&data) {
            out.extend(eigenda_calldata_frames(retriever, hash, &data).await?);
        } else {
            out.push(data);
        }
    }
    Ok(out)
}

/// The Mantle DA era's source (op-node v1.1.1's `dataFromMantleDa`): a block's frames are those of
/// the first store its `ConfirmDataStore` logs name whose data decodes; a store to skip gives
/// none. The batcher's address isn't consulted, as op-node doesn't.
#[derive(Debug, Clone)]
pub struct MantleDaSource<C: ChainProvider + Send> {
    /// The L1 chain.
    pub chain_provider: C,
    /// The chain's eras.
    pub eras: MantleDaEras,
    /// Where the stores' data is read from.
    pub retriever: Option<Arc<dyn MantleDaRetriever>>,
    data: VecDeque<Bytes>,
    open: bool,
}

impl<C: ChainProvider + Send> MantleDaSource<C> {
    /// A source for the chain with `eras`.
    pub fn new(chain_provider: C, eras: MantleDaEras) -> Self {
        Self { chain_provider, eras, retriever: None, data: VecDeque::new(), open: false }
    }

    /// Whether `block` is in the Mantle DA era.
    pub const fn covers(&self, block: &BlockInfo) -> bool {
        block.number < self.eras.eigenda_from_l1
    }

    async fn load(&mut self, block_ref: &BlockInfo) -> PipelineResult<()> {
        if self.open {
            return Ok(());
        }
        let receipts =
            self.chain_provider.receipts_by_hash(block_ref.hash).await.map_err(Into::into)?;
        let stores = kona_protocol::mantle_da::confirmed_data_stores(
            receipts.iter().flat_map(|r| r.logs.iter()),
            self.eras.data_layr_service_manager,
        );
        let mut data = VecDeque::new();
        for id in stores {
            let Some(retriever) = &self.retriever else {
                return Err(unavailable(format!(
                    "L1 block {} confirms Mantle DA store {id}: deriving Mantle's blocks before its EigenDA era needs a Mantle DA source",
                    block_ref.number
                )));
            };
            match retriever.data_store(id).await.map_err(unavailable)? {
                None => break,
                Some(store) => {
                    if let Some(frames) = kona_protocol::mantle::mantle_blob_frames(&store) {
                        data = frames.into();
                        break;
                    }
                }
            }
        }
        self.data = data;
        self.open = true;
        Ok(())
    }
}

#[async_trait]
impl<C: ChainProvider + Send + Sync> DataAvailabilityProvider for MantleDaSource<C> {
    type Item = Bytes;

    async fn next(&mut self, block_ref: &BlockInfo, _batcher: Address) -> PipelineResult<Bytes> {
        self.load(block_ref).await?;
        self.data.pop_front().ok_or(PipelineError::Eof.temp())
    }

    fn clear(&mut self) {
        self.data.clear();
        self.open = false;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_utils::TestChainProvider;
    use alloc::collections::BTreeMap;
    use alloy_consensus::Receipt;
    use alloy_primitives::{Log, LogData, U256};

    /// A retriever answering from maps (`None`: an error).
    #[derive(Debug, Default)]
    pub(crate) struct MapRetriever {
        pub stores: BTreeMap<u32, Option<Bytes>>,
        pub indexed: Option<BTreeMap<B256, Bytes>>,
        pub blobs: BTreeMap<Bytes, Bytes>,
    }

    #[async_trait]
    impl MantleDaRetriever for MapRetriever {
        async fn data_store(&self, id: u32) -> Result<Option<Bytes>, String> {
            self.stores.get(&id).cloned().ok_or_else(|| format!("no store {id}"))
        }
        async fn indexed_batch(&self, tx_hash: B256) -> Result<Option<Bytes>, String> {
            self.indexed.as_ref().map_or(Ok(None), |map| {
                map.get(&tx_hash).cloned().map(Some).ok_or_else(|| "not indexed".into())
            })
        }
        async fn eigenda_blob(&self, frame_ref: &FrameRef) -> Result<Bytes, String> {
            let key = if frame_ref.commitment.is_empty() { &frame_ref.batch_header_hash } else { &frame_ref.commitment };
            self.blobs.get(key).cloned().ok_or_else(|| "no blob".into())
        }
    }

    pub(crate) fn frames_rlp(frames: &[&[u8]]) -> Bytes {
        let frames: Vec<Bytes> = frames.iter().map(|f| Bytes::copy_from_slice(f)).collect();
        alloy_rlp::encode(&frames).into()
    }

    fn confirm(manager: Address, next_store: u32) -> Log {
        let mut data = U256::from(next_store).to_be_bytes::<32>().to_vec();
        data.extend_from_slice(&[7; 32]);
        Log {
            address: manager,
            data: LogData::new_unchecked(
                vec![kona_protocol::mantle_da::CONFIRM_DATA_STORE_TOPIC],
                data.into(),
            ),
        }
    }

    fn da_source(logs: Vec<Log>, retriever: Option<MapRetriever>) -> (MantleDaSource<TestChainProvider>, BlockInfo) {
        let eras = kona_protocol::mantle_da::mantle_da_eras(5003).unwrap();
        let block = BlockInfo { number: 5_571_670, hash: B256::repeat_byte(1), ..Default::default() };
        let mut chain = TestChainProvider::default();
        chain.insert_receipts(block.hash, vec![Receipt { status: true.into(), cumulative_gas_used: 0, logs }]);
        let mut source = MantleDaSource::new(chain, eras);
        source.retriever = retriever.map(|r| Arc::new(r) as Arc<dyn MantleDaRetriever>);
        (source, block)
    }

    async fn drain(source: &mut MantleDaSource<TestChainProvider>, block: &BlockInfo) -> PipelineResult<Vec<Bytes>> {
        let mut out = Vec::new();
        loop {
            match source.next(block, Address::ZERO).await {
                Ok(item) => out.push(item),
                Err(PipelineErrorKind::Temporary(PipelineError::Eof)) => return Ok(out),
                Err(e) => return Err(e),
            }
        }
    }

    #[tokio::test]
    async fn a_confirmed_stores_frames() {
        let manager = kona_protocol::mantle_da::mantle_da_eras(5003).unwrap().data_layr_service_manager;
        let mut retriever = MapRetriever::default();
        // store 9: not an RLP list, so the next confirmation's store 10 gives the frames
        retriever.stores.insert(9, Some(Bytes::from_static(&[0xff])));
        retriever.stores.insert(10, Some(frames_rlp(&[&[0, 1], &[0, 2]])));
        let other = confirm(Address::repeat_byte(9), 3);
        let (mut source, block) = da_source(vec![other, confirm(manager, 10), confirm(manager, 11)], Some(retriever));
        assert_eq!(drain(&mut source, &block).await.unwrap(), [Bytes::from_static(&[0, 1]), Bytes::from_static(&[0, 2])]);
    }

    #[tokio::test]
    async fn skipped_stores_and_blocks_without_confirmations_give_nothing() {
        let manager = kona_protocol::mantle_da::mantle_da_eras(5003).unwrap().data_layr_service_manager;
        let mut retriever = MapRetriever::default();
        retriever.stores.insert(4, None);
        retriever.stores.insert(5, Some(frames_rlp(&[&[0, 9]])));
        let (mut source, block) = da_source(vec![confirm(manager, 5), confirm(manager, 6)], Some(retriever));
        assert!(drain(&mut source, &block).await.unwrap().is_empty());
        // no confirmation: nothing, and no source needed
        let (mut source, block) = da_source(Vec::new(), None);
        assert!(drain(&mut source, &block).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn without_a_source_or_its_data_the_era_waits() {
        let manager = kona_protocol::mantle_da::mantle_da_eras(5003).unwrap().data_layr_service_manager;
        let (mut source, block) = da_source(vec![confirm(manager, 5)], None);
        assert!(matches!(drain(&mut source, &block).await, Err(PipelineErrorKind::Temporary(PipelineError::Provider(_)))));
        let (mut source, block) = da_source(vec![confirm(manager, 5)], Some(MapRetriever::default()));
        assert!(matches!(drain(&mut source, &block).await, Err(PipelineErrorKind::Temporary(PipelineError::Provider(_)))));
    }

    #[tokio::test]
    async fn eigenda_calldata_batches() {
        let mut retriever = MapRetriever::default();
        // an inline frame
        let inline = [0xed, 0x0a, 2, 0, 7];
        assert_eq!(
            eigenda_calldata_frames(&retriever, B256::ZERO, &inline).await.unwrap(),
            [Bytes::from_static(&[0, 7])]
        );
        // a reference by commitment, its payload cut to its length
        let frames = frames_rlp(&[&[0, 1, 2]]);
        let mut payload = frames.to_vec();
        payload.extend_from_slice(&[0; 9]);
        retriever.blobs.insert(Bytes::from_static(&[1, 0, 0, 5]), payload.into());
        // FrameRef { blob_length (5), commitment (101) }, in CalldataFrame's frame_ref (2)
        let mut body = vec![0x28, frames.len() as u8];
        body.extend_from_slice(&[0xaa, 0x06, 4, 1, 0, 0, 5]);
        let mut reference = vec![0xed, 0x12, body.len() as u8];
        reference.extend_from_slice(&body);
        assert_eq!(
            eigenda_calldata_frames(&retriever, B256::ZERO, &reference).await.unwrap(),
            [Bytes::from_static(&[0, 1, 2])]
        );
        // the indexer, when there is one, answers instead
        retriever.indexed = Some(BTreeMap::from([(B256::ZERO, frames_rlp(&[&[0, 4]]))]));
        assert_eq!(
            eigenda_calldata_frames(&retriever, B256::ZERO, &reference).await.unwrap(),
            [Bytes::from_static(&[0, 4])]
        );
        // a blob it can't fetch, or a reference that doesn't decode, waits
        retriever.indexed = None;
        retriever.blobs.clear();
        assert!(eigenda_calldata_frames(&retriever, B256::ZERO, &reference).await.is_err());
        assert!(eigenda_calldata_frames(&retriever, B256::ZERO, &[0xed, 0x0a, 9]).await.is_err());
        // other batches pass through
        let items = vec![(B256::ZERO, Bytes::from_static(&[0, 5])), (B256::ZERO, Bytes::copy_from_slice(&inline))];
        assert_eq!(
            resolve_eigenda_items(&retriever, items).await.unwrap(),
            [Bytes::from_static(&[0, 5]), Bytes::from_static(&[0, 7])]
        );
    }
}
