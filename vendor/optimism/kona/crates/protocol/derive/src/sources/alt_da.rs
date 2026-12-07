//! megarpc: an alt-DA layer over a data source, as `op-node`'s alt-DA data source wraps its
//! Ethereum one: each item the batcher posted goes through an [`AltDaResolver`], which turns a
//! commitment into the batch data it stands for (and passes other items through), skips it,
//! asks for a retry, or halts derivation. Celo's batches are `EigenDA` commitments (see megarpc's
//! `crates/eigenda`). Without a resolver the layer is the inner source.

use crate::{DataAvailabilityProvider, PipelineError, PipelineResult};
use alloc::{boxed::Box, fmt::Debug, string::String, sync::Arc};
use alloy_primitives::{Address, Bytes};
use async_trait::async_trait;
use kona_protocol::BlockInfo;

/// What an alt-DA resolver makes of one item of batcher data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AltDaOutcome {
    /// Batch data for the pipeline.
    Data(Bytes),
    /// No batch data: the item is skipped (a skipped or dropped commitment).
    Skip,
    /// A temporary failure: the same item is resolved again on the next call.
    Retry(String),
    /// Derivation can't continue.
    Halt(String),
}

/// Resolves batcher data posted in L1 block `inclusion_block`.
#[async_trait]
pub trait AltDaResolver: Debug + Send + Sync {
    /// What `data`, an item the batcher posted in L1 block `inclusion_block`, stands for.
    async fn resolve(&self, data: &Bytes, inclusion_block: u64) -> AltDaOutcome;
}

/// A data source with an optional alt-DA layer.
#[derive(Debug, Clone)]
pub struct AltDaSource<D> {
    /// The source of the batcher's items.
    pub inner: D,
    /// The alt-DA layer, if the chain has one.
    pub resolver: Option<Arc<dyn AltDaResolver>>,
    /// An item whose resolution is to be retried.
    pending: Option<Bytes>,
}

impl<D> AltDaSource<D> {
    /// The layer over `inner`.
    pub const fn new(inner: D, resolver: Option<Arc<dyn AltDaResolver>>) -> Self {
        Self { inner, resolver, pending: None }
    }
}

#[async_trait]
impl<D> DataAvailabilityProvider for AltDaSource<D>
where
    D: DataAvailabilityProvider + Send + Sync + Debug,
{
    type Item = Bytes;

    async fn next(&mut self, block_ref: &BlockInfo, batcher_address: Address) -> PipelineResult<Bytes> {
        let Some(resolver) = self.resolver.clone() else {
            return self.inner.next(block_ref, batcher_address).await.map(Into::into);
        };
        loop {
            let data = match self.pending.take() {
                Some(data) => data,
                None => self.inner.next(block_ref, batcher_address).await?.into(),
            };
            match resolver.resolve(&data, block_ref.number).await {
                AltDaOutcome::Data(batch) => return Ok(batch),
                AltDaOutcome::Skip => {}
                AltDaOutcome::Retry(why) => {
                    self.pending = Some(data);
                    return Err(PipelineError::Provider(why).temp());
                }
                AltDaOutcome::Halt(why) => return Err(PipelineError::Provider(why).crit()),
            }
        }
    }

    fn clear(&mut self) {
        self.pending = None;
        self.inner.clear();
    }

    fn reset(&mut self) {
        self.inner.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::TestDAP;
    use alloc::vec;
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// Retries the first item once, skips items starting with 2, doubles the rest.
    #[derive(Debug, Default)]
    struct Resolver(AtomicUsize);

    #[async_trait]
    impl AltDaResolver for Resolver {
        async fn resolve(&self, data: &Bytes, _: u64) -> AltDaOutcome {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                return AltDaOutcome::Retry("not yet".into());
            }
            if data[0] == 2 {
                return AltDaOutcome::Skip;
            }
            AltDaOutcome::Data(Bytes::from(vec![data[0] * 2]))
        }
    }

    #[tokio::test]
    async fn items_resolve_retry_and_skip() {
        // (popped from the end)
        let items = vec![Ok(Bytes::from(vec![3u8])), Ok(Bytes::from(vec![2u8])), Ok(Bytes::from(vec![1u8]))];
        let mut source = AltDaSource::new(TestDAP { results: items }, Some(Arc::new(Resolver::default())));
        let block = BlockInfo::default();
        // the first item's retry keeps it
        assert!(source.next(&block, Address::ZERO).await.is_err());
        assert_eq!(source.next(&block, Address::ZERO).await.unwrap(), Bytes::from(vec![2u8]));
        // the second is skipped
        assert_eq!(source.next(&block, Address::ZERO).await.unwrap(), Bytes::from(vec![6u8]));
    }
}
