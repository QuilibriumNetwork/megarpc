#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/ethereum-optimism/optimism/develop/rust/kona/assets/square.png",
    html_favicon_url = "https://raw.githubusercontent.com/ethereum-optimism/optimism/develop/rust/kona/assets/favicon.ico",
    issue_tracker_base_url = "https://github.com/ethereum-optimism/optimism/issues/"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(feature = "metrics"), no_std)]

extern crate alloc;

#[macro_use]
extern crate tracing;

mod attributes;
pub use attributes::{
    DeriveExtensions, StatefulAttributesBuilder, TriggeredUpgrade, append_group, recover_system_config,
    triggered_amount,
};

mod errors;
pub use errors::{
    BatchDecompressionError, BlobDecodingError, BlobProviderError, BuilderError,
    PipelineEncodingError, PipelineError, PipelineErrorKind, ResetError,
};

mod pipeline;
pub use pipeline::{
    AttributesQueueStage, BatchProviderStage, BatchStreamStage, ChannelProviderStage,
    ChannelReaderStage, DerivationPipeline, FrameQueueStage, L1RetrievalStage, PipelineBuilder,
    PolledAttributesQueueStage,
};

mod sources;
pub use sources::{
    AltDaOutcome, AltDaResolver, AltDaSource, BATCH_AUTH_ENFORCEMENT_DELAY_SECS, BATCH_AUTH_LOOKBACK_WINDOW,
    BATCH_INFO_AUTHENTICATED_TOPIC, BatchAuthCache, BatchAuthConfig, BlobData, BlobSource, CalldataSource,
    EthereumDataSource, MantleBlobs, MantleDaRetriever, MantleDaSource, auth_events, authenticated_batches,
    blob_batch_hash, calldata_batch_hash, eigenda_calldata_frames, is_batch_authorized, is_eigenda_calldata,
};

mod stages;
pub use stages::{
    AttributesQueue, BatchProvider, BatchQueue, BatchStream, BatchStreamProvider, BatchValidator,
    ChannelAssembler, ChannelBank, ChannelProvider, ChannelReader, ChannelReaderProvider,
    FrameQueue, FrameQueueProvider, L1Retrieval, L1RetrievalProvider, NextBatchProvider,
    NextFrameProvider, PollingTraversal,
};

mod traits;
pub use traits::{
    AttributesBuilder, AttributesProvider, BatchValidationProviderDerive, BlobProvider,
    ChainProvider, DataAvailabilityProvider, L2ChainProvider, NextAttributes, OriginAdvancer,
    OriginProvider, Pipeline, ResetProvider, SignalReceiver, Stage,
};

mod types;
pub use types::{ActivationSignal, PipelineResult, ResetSignal, Signal, StepResult};

mod metrics;
pub use metrics::Metrics;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;
