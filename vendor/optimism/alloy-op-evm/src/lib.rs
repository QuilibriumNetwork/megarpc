//! OP block execution (megarpc: alloy-op-evm ported to reth v2.11's evm2-based execution traits).
//!
//! Upstream implements alloy-evm's `Evm`, `BlockExecutor` and `BlockExecutorFactory` on revm. Here
//! the EVM is [`op_revm::OpEvm`] (op-revm on evm2), and [`OpBlockExecutor`] and
//! [`OpBlockExecutorFactory`] implement reth-evm's traits, which since reth v2.9 are evm2's.

pub mod block;
pub use block::{
    OpBlockExecutionCtx, OpBlockExecutionError, OpBlockExecutor, OpBlockExecutorFactory,
    OpTransactionResultWithState, is_invalid_payload_error,
    receipt_builder::{OpAlloyReceiptBuilder, OpReceiptBuilder},
};

pub mod env;
#[cfg(feature = "engine")]
pub use env::evm_env_for_op_payload;
pub use env::{
    NextEvmEnvAttributes, OpEvmEnv, evm_env_for_op_block, evm_env_for_op_next_block, spec,
    spec_by_timestamp_after_bedrock,
};

pub mod error;
pub use error::OpTxError;

pub mod post_exec;
pub use post_exec::{PostExecAdjustment, PostExecExecutorExt, PostExecMode, PreRefundGasUsed};

pub use op_revm::{OpEvm, OpEvmExt, OpEvmTypes, OpSpecId, OpTxEnvelope, OpTxResult};

use evm2::{Inspector, evm::DynDatabase};

/// Creates OP EVMs: op-revm's transaction handlers and precompiles for the environment's spec
/// (upstream's `OpEvmFactory`).
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct OpEvmFactory;

impl OpEvmFactory {
    /// Creates an EVM over `db` for `env`.
    pub fn create_evm<'a>(&self, db: impl DynDatabase + 'a, env: OpEvmEnv) -> OpEvm<'a> {
        op_revm::op_evm(env.spec, env.version, env.block, db, OpEvmExt::default())
    }

    /// Creates an EVM over `db` for `env`, inspected by `inspector`.
    pub fn create_evm_with_inspector<'a, I: Inspector<OpEvmTypes> + 'a>(
        &self,
        db: impl DynDatabase + 'a,
        env: OpEvmEnv,
        inspector: I,
    ) -> OpEvm<'a> {
        let mut evm = self.create_evm(db, env);
        evm.set_inspector(inspector);
        evm
    }
}
