#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;
// Allow macro-generated code inside this crate to use `::base_precompile_storage::` paths.
extern crate self as base_precompile_storage;

mod error;
pub use error::{BasePrecompileError, DelegateCallNotAllowed, IntoPrecompileResult, Result};

mod neutral;
pub use neutral::{
    AccountInfo, IntoEnginePrecompileResult, PrecompileError, PrecompileHalt, PrecompileOutput,
    PrecompileResult, PrecompileStatus, into_evm2,
};

// megarpc: evm2 in place of revm and alloy-evm (re-exported for `#[contract]`'s expansion).
pub use evm2;
pub mod engine;
pub use engine::{
    DynPrecompile, EvmInternals, Journal, PrecompileInput, PrecompileLookup, PrecompilesMap,
};
pub mod gas;
pub use gas::{GasParams, JournalCheckpoint};

mod packing;
pub use packing::{
    FieldLocation, PackedSlot, Word, calc_element_loc, calc_element_offset, calc_element_slot,
    calc_packed_slot_count,
};

mod provider;
pub use provider::{
    ContractStorage, FromWord, Handler, Layout, LayoutCtx, Packable, PrecompileStorageProvider,
    Storable, StorableType, StorageFeatures, StorageKey, StorageOps, sealed,
    validate_loaded_code_presence,
};

mod registration;
pub use registration::NativePrecompile;

mod storage_ctx;
pub use storage_ctx::{CheckpointGuard, StorageCtx};

mod types;
pub use types::{
    ArrayHandler, BytesLikeHandler, HandlerCache, Mapping, MappingHandler, Slot, VecHandler,
};

mod evm;
pub use evm::EvmPrecompileStorageProvider;

mod journal;
pub use journal::JournalStorageProvider;

#[cfg(any(test, feature = "test-utils"))]
mod hashmap;
#[cfg(any(test, feature = "test-utils"))]
pub use hashmap::{AccountInfo as TestAccountInfo, HashMapStorageProvider};
#[cfg(any(test, feature = "test-utils"))]
pub use hashmap::setup_storage;
