//! The OP EVM: evm2 running the [`OpEvmTypes`] family (megarpc: replaces upstream's revm
//! `OpEvm`).

use crate::{
    L1BlockInfo, OpSpecId, handler::op_tx_registry, precompiles::op_precompiles,
    transaction::OpTxEnvelope,
};
use evm2::{
    BaseEvmConfigSelector, Evm, EvmTypesHost, ExecutionConfig, Version, env::BlockEnv,
    evm::DynDatabase,
};

/// The OP EVM.
pub type OpEvm<'a> = Evm<'a, OpEvmTypes>;

/// A transaction result of the OP EVM.
pub type OpTxResult = evm2::TxResult<OpEvmTypes>;

/// The evm2 type family of the OP EVM.
///
/// Transactions are [`OpTxEnvelope`]s; OP's deposit, fee and vault rules live in its transaction
/// handlers ([`crate::handler`]), its precompile sets in [`crate::precompiles`], and the L1 block
/// info its fees are computed from in [`OpEvmExt`].
#[derive(Clone, Copy, Debug)]
pub struct OpEvmTypes(());

impl EvmTypesHost for OpEvmTypes {
    /// OP forks run the instruction table of the Ethereum spec they map onto.
    type ConfigSelector = BaseEvmConfigSelector;
    /// OP's hardforks, each mapped to the Ethereum spec whose rules it inherits.
    type SpecId = OpSpecId;
    /// OP's transaction envelope.
    type Tx = OpTxEnvelope;
    /// The L1 block info.
    type EvmExt = OpEvmExt;
    /// No extra message data.
    type MessageExt = ();
    /// No extra message result data.
    type MessageResultExt = ();
    /// No extra transaction environment data.
    type TxEnvExt = ();
    /// Whether a deposit failed.
    type TxResultExt = OpTxResultExt;
    /// No extra block environment data.
    type BlockEnvExt = ();
    /// The EVM itself hosts the interpreter.
    type Host<'a> = Evm<'a, Self>;
}

/// Per-EVM OP state: the L1 block info of the block being executed (upstream's `chain` context).
///
/// It is read from the L1 block predeploy when the block's first non-deposit transaction runs,
/// after the block's L1 attributes deposit, and kept for the rest of the block.
#[derive(Clone, Debug, Default)]
pub struct OpEvmExt {
    /// The L1 block info, for the L2 block [`L1BlockInfo::l2_block`].
    pub l1_block_info: L1BlockInfo,
    /// The state of a chain that runs OP's EVM with rules of its own, which its transaction
    /// handlers keep here (megarpc addition: Celo's fee-currency context). OP's never touch it.
    pub chain: Option<Box<dyn ChainState>>,
}

impl OpEvmExt {
    /// Creates the extension with known L1 block info (as `OpBlockExecutor` installs it before a
    /// block's transactions run).
    pub const fn new(l1_block_info: L1BlockInfo) -> Self {
        Self { l1_block_info, chain: None }
    }

    /// The chain state, if it is a `S`.
    pub fn chain<S: ChainState>(&self) -> Option<&S> {
        self.chain.as_deref().and_then(|state| state.as_any().downcast_ref())
    }

    /// The chain state, mutably, if it is a `S`.
    pub fn chain_mut<S: ChainState>(&mut self) -> Option<&mut S> {
        self.chain.as_deref_mut().and_then(|state| state.as_any_mut().downcast_mut())
    }
}

/// The per-EVM state of a chain built on OP's EVM (megarpc addition), opaque to OP: see
/// [`OpEvmExt::chain`].
pub trait ChainState: core::fmt::Debug + Send + Sync + 'static {
    /// A copy, for cloned EVM extensions.
    fn clone_box(&self) -> Box<dyn ChainState>;
    /// For downcasting.
    fn as_any(&self) -> &dyn core::any::Any;
    /// For downcasting, mutably.
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any;
}

impl Clone for Box<dyn ChainState> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

/// OP data in a transaction result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpTxResultExt {
    /// Whether this is a failed deposit (upstream's `OpHaltReason::FailedDeposit`): a deposit that
    /// halted, or was invalid, from Regolith on. Its state changes are discarded except the
    /// sender's nonce bump and mint, and it uses its whole gas limit.
    pub failed_deposit: bool,
    /// A CIP-64 transaction's base fee in its fee currency, which its receipt carries (megarpc
    /// addition, for Celo; native-fee CIP-64 transactions carry the native base fee).
    pub cip64_base_fee: Option<u128>,
}

/// Creates an OP EVM for `spec` on `db`, with OP's transaction handlers and precompiles (upstream's
/// `DefaultOp` context and `OpBuilder`).
pub fn op_evm<'a>(
    spec: OpSpecId,
    version: Version,
    block: BlockEnv<OpEvmTypes>,
    db: impl DynDatabase + 'a,
    ext: OpEvmExt,
) -> OpEvm<'a> {
    Evm::new_with_execution_config_and_ext(
        ExecutionConfig::for_spec_and_version(spec, version),
        spec,
        block,
        op_tx_registry(spec),
        db,
        op_precompiles(spec),
        ext,
    )
}
