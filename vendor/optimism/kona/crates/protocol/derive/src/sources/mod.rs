//! The data source module.
//!
//! Data sources are data providers for the kona derivation pipeline.
//! They implement the [`DataAvailabilityProvider`](crate::traits::DataAvailabilityProvider) trait,
//! providing a way to iterate over data for a given (L2)
//! [`BlockInfo`](kona_protocol::BlockInfo).

mod blob_data;
pub use blob_data::BlobData;

mod ethereum;
pub use ethereum::EthereumDataSource;

mod blobs;
pub use blobs::{BlobSource, MantleBlobs};

mod calldata;
pub use calldata::CalldataSource;

mod alt_da;
pub use alt_da::{AltDaOutcome, AltDaResolver, AltDaSource};

mod mantle_da;
pub use mantle_da::{MantleDaRetriever, MantleDaSource, eigenda_calldata_frames, is_eigenda_calldata};

mod batch_auth;
pub use batch_auth::{
    BATCH_AUTH_ENFORCEMENT_DELAY_SECS, BATCH_AUTH_LOOKBACK_WINDOW, BATCH_INFO_AUTHENTICATED_TOPIC, BatchAuthCache,
    BatchAuthConfig, auth_events, authenticated_batches, blob_batch_hash, calldata_batch_hash, is_batch_authorized,
};
