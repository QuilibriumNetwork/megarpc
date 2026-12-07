//! Optimism-specific constants, types, and helpers.
//!
//! megarpc: op-revm ported from revm to evm2. OP's EVM rules (deposits, the L1 data fee, the
//! operator fee, the fee vaults and the per-fork precompile sets) are evm2 transaction handlers,
//! hooks and precompile maps; see [`handler`], [`precompiles`] and [`evm`].
#![cfg_attr(not(test), warn(unused_crate_dependencies))]

pub mod constants;
pub mod evm;
pub mod fast_lz;
pub mod handler;
pub mod l1block;
pub mod precompiles;
pub mod spec;
pub mod transaction;

pub use evm::{ChainState, OpEvm, OpEvmExt, OpEvmTypes, OpTxResult, OpTxResultExt, op_evm};
pub use handler::{OpTxHandlerHooks, op_tx_registry};
pub use l1block::L1BlockInfo;
pub use precompiles::op_precompiles;
pub use spec::*;
pub use transaction::{
    DEPOSIT_TRANSACTION_TYPE, DepositTransactionParts, MantleDeposit, OpTx, OpTxEnvelope, encoded_tx_da_footprint,
    error::OpTransactionError, estimate_tx_compressed_size, tx_da_footprint,
};
