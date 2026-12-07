//! Executing Base blocks: OP's executor (alloy-op-evm and op-revm, ported to evm2) on Base's
//! schedule ([`crate::chainspec`]), with Base's precompiles and Denim's BaseTime install.
//!
//! Base's precompile tables (base/base v1.5.6's `crates/common/precompiles/src/provider.rs`) are
//! OP's to Jovian; from Azul, Jovian's with Osaka's MODEXP and P256 verification (not OP Karst's
//! lower bn254 pairing bound).
//!
//! From Beryl, Base's natives sit beside the table: the B-20 factory, policy and activation
//! registries, and the B-20 tokens (looked up by address); from Cobalt, `TxContext` and
//! `NonceManager`. They are base/base's `base-common-precompiles` (vendored, MIT) over an evm2
//! binding of its storage provider (`vendor/base/precompile-storage`'s `engine`). As in base/base,
//! the installed natives are warm from a transaction's start (EIP-2929) and the tokens aren't.

use std::borrow::Cow;
use std::sync::Arc;

use alloy_consensus::{Transaction, TxReceipt, transaction::TxHashRef};
use alloy_eips::{Encodable2718, Typed2718};
use alloy_op_evm::{
    OpAlloyReceiptBuilder, OpBlockExecutionCtx, OpBlockExecutor, OpBlockExecutorFactory, OpEvmFactory, OpReceiptBuilder,
};
use alloy_op_hardforks::{OpChainHardforks, OpHardforks};
use op_alloy::consensus::OpTransaction;
use op_revm::OpTxEnvelope;
use reth_evm::FromRecoveredTx;
use alloy_primitives::Address;
use base_precompile_storage::{EvmInternals, PrecompileInput, PrecompilesMap};
use evm2::evm::precompile::{PrecompileOutput, PrecompileProvider};
use evm2::interpreter::{GasTracker, Message};
use evm2::precompiles::{MODEXP_OSAKA, P256VERIFY_OSAKA, PrecompileError, PrecompileId, Precompiles};
use op_revm::{OpEvm, OpEvmTypes, OpSpecId};
use reth_evm::{BlockExecutionError, BlockExecutor, BlockExecutorFactory};

use crate::chainspec::{BaseChain, BaseFork};

/// Base's static precompile table at a block's time.
pub fn base_precompiles(chain: &BaseChain, spec: OpSpecId, timestamp: u64) -> Precompiles<OpEvmTypes> {
    if !chain.is_active(BaseFork::Azul, timestamp) {
        return op_revm::op_precompiles(spec);
    }
    let mut map = op_revm::precompiles::op_precompile_map(OpSpecId::JOVIAN);
    map.extend([MODEXP_OSAKA(), P256VERIFY_OSAKA()]);
    map.shrink_to_fit();
    Precompiles::new(Cow::Owned(map))
}

/// Base's precompiles: the static table and, from Beryl, the natives.
#[derive(Debug)]
pub struct BasePrecompiles {
    table: Precompiles<OpEvmTypes>,
    natives: PrecompilesMap,
}

impl BasePrecompiles {
    pub fn new(chain: &BaseChain, spec: OpSpecId, timestamp: u64) -> Self {
        let upgrade = chain.upgrade_at(timestamp);
        let natives = base_common_precompiles::BasePrecompiles::new_with_spec(upgrade)
            .with_activation_admin_address(chain.activation_admin())
            .install();
        Self { table: base_precompiles(chain, spec, timestamp), natives }
    }
}

impl PrecompileProvider<OpEvmTypes> for BasePrecompiles {
    fn addresses(&self) -> Vec<Address> {
        let mut addresses = self.table.addresses();
        addresses.extend(self.natives.addresses().copied());
        addresses
    }

    fn warm_addresses(&self, warm: &mut evm2::evm::PrewarmSet) {
        self.table.warm_addresses(warm);
        for address in self.natives.addresses() {
            warm.warm(address);
        }
    }

    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        let mut ids = self.table.precompile_ids();
        for address in self.natives.addresses() {
            if let Some(native) = self.natives.get(address) {
                ids.push((*address, PrecompileId::Custom(native.id().to_owned().into())));
            }
        }
        ids
    }

    fn contains(&self, address: &Address) -> bool {
        self.table.contains(address) || self.natives.contains(address)
    }

    fn move_precompiles(&mut self, moves: &[(Address, Address)]) -> Result<(), evm2::precompiles::MovePrecompileError> {
        self.table.move_precompiles(moves)
    }

    fn execute(
        &mut self,
        evm: &mut evm2::Evm<'_, OpEvmTypes>,
        message: &Message<OpEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<Result<PrecompileOutput, PrecompileError>> {
        if let Some(result) = self.table.execute(evm, message, gas) {
            return Some(result);
        }
        let native = self.natives.get(&message.call_target)?;
        // (alloy-evm's `PrecompileInput`, as its precompile provider fills it from the call)
        let data = evm.message_input(message).to_vec();
        let input = PrecompileInput {
            data: &data,
            gas: gas.remaining(),
            reservoir: 0,
            caller: message.caller,
            value: message.value,
            target_address: message.destination,
            is_static: message.is_static(),
            bytecode_address: message.call_target,
            internals: EvmInternals::new(evm),
        };
        Some(base_precompile_storage::into_evm2(native.call(input), gas))
    }
}

/// Creates Base block executors: OP's, over EVMs with Base's precompiles. `R` and `Spec` are OP's
/// receipt builder and fork schedule (alloy's for replays, op-reth's in the node).
#[derive(Clone, Debug)]
pub struct BaseBlockExecutorFactory<R = OpAlloyReceiptBuilder, Spec = OpChainHardforks> {
    op: OpBlockExecutorFactory<R, Spec>,
    chain: Arc<BaseChain>,
}

impl BaseBlockExecutorFactory {
    pub fn new(chain: Arc<BaseChain>) -> Self {
        let op = OpBlockExecutorFactory::new(OpAlloyReceiptBuilder::default(), chain.op_forks(), OpEvmFactory::default());
        Self { op, chain }
    }
}

impl<R, Spec> BaseBlockExecutorFactory<R, Spec> {
    /// Base's executors over `op`, whose fork schedule must be `chain`'s.
    pub fn with_op(op: OpBlockExecutorFactory<R, Spec>, chain: Arc<BaseChain>) -> Self {
        Self { op, chain }
    }

    pub fn chain(&self) -> &Arc<BaseChain> {
        &self.chain
    }

    pub fn op(&self) -> &OpBlockExecutorFactory<R, Spec> {
        &self.op
    }
}

/// OP's executor, with BaseTime installed at Denim before the block's transactions.
pub struct BaseBlockExecutor<'a, R: OpReceiptBuilder, Spec> {
    inner: OpBlockExecutor<'a, &'a R, &'a Spec>,
    denim: bool,
}

type Inner<'a, R, Spec> = OpBlockExecutor<'a, &'a R, &'a Spec>;


impl<'a, R, Spec> BlockExecutor for BaseBlockExecutor<'a, R, Spec>
where
    R: OpReceiptBuilder<Transaction: Transaction + Typed2718 + Encodable2718 + TxHashRef + OpTransaction>,
    Spec: OpHardforks,
    OpTxEnvelope: FromRecoveredTx<R::Transaction>,
{
    type Transaction = <Inner<'a, R, Spec> as BlockExecutor>::Transaction;
    type Receipt = <Inner<'a, R, Spec> as BlockExecutor>::Receipt;
    type Evm = OpEvm<'a>;
    type TransactionResultWithState = <Inner<'a, R, Spec> as BlockExecutor>::TransactionResultWithState;
    type BlockAccessList = <Inner<'a, R, Spec> as BlockExecutor>::BlockAccessList;

    fn evm(&self) -> &Self::Evm {
        self.inner.evm()
    }

    fn evm_mut(&mut self) -> &mut Self::Evm {
        self.inner.evm_mut()
    }

    fn set_state_hook(&mut self, hook: impl FnMut(reth_evm::StateUpdate) + Send + 'static) -> bool {
        self.inner.set_state_hook(hook)
    }

    fn convert_block_access_list(
        block_access_list: &alloy_eips::eip7928::BlockAccessList,
    ) -> Result<Self::BlockAccessList, BlockExecutionError> {
        <Inner<'a, R, Spec> as BlockExecutor>::convert_block_access_list(block_access_list)
    }

    fn set_block_access_list(&mut self, block_access_list: Arc<Self::BlockAccessList>) {
        self.inner.set_block_access_list(block_access_list);
    }

    fn set_block_access_index(&mut self, index: alloy_eips::eip7928::BlockAccessIndex) {
        self.inner.set_block_access_index(index);
    }

    fn enable_block_access_list_builder(&mut self) {
        self.inner.enable_block_access_list_builder();
    }

    fn take_block_access_list(&mut self) -> Option<alloy_eips::eip7928::BlockAccessList> {
        self.inner.take_block_access_list()
    }

    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        self.inner.apply_pre_execution_changes()?;
        // (after OP's system calls and Canyon's deployer, as Base orders them)
        if let Some(state) =
            crate::base_time::install(&mut self.inner.evm, self.denim).map_err(BlockExecutionError::other)?
        {
            self.inner.commit_irregular_state(&state);
        }
        Ok(())
    }

    fn into_state(self) -> reth_evm::BundleState {
        self.inner.into_state()
    }

    fn validate_transaction_gas_limit(&mut self, gas_limit: u64) -> Result<(), BlockExecutionError> {
        self.inner.validate_transaction_gas_limit(gas_limit)
    }

    fn execute_transaction_without_commit(
        &mut self,
        tx: impl reth_evm::ExecutorTx<Self>,
    ) -> Result<Self::TransactionResultWithState, BlockExecutionError> {
        let (tx_env, tx) = tx.into_parts();
        self.inner.execute_transaction_without_commit((tx_env, tx))
    }

    fn commit_transaction(
        &mut self,
        output: Self::TransactionResultWithState,
    ) -> Result<reth_evm::GasOutput, BlockExecutionError> {
        self.inner.commit_transaction(output)
    }

    fn receipts(&self) -> &[Self::Receipt] {
        self.inner.receipts()
    }

    fn finish_with_block_access_list(
        self,
    ) -> Result<(reth_evm::BlockExecutionOutput<Self::Receipt>, Option<alloy_eips::eip7928::BlockAccessList>), BlockExecutionError>
    {
        self.inner.finish_with_block_access_list()
    }
}

/// OP's post-exec (SDM) hooks, which op-reth's payload builder drives; Base schedules no SDM, so
/// they stay disabled.
impl<R, Spec> alloy_op_evm::PostExecExecutorExt for BaseBlockExecutor<'_, R, Spec>
where
    R: OpReceiptBuilder,
    Spec: OpHardforks,
{
    fn post_exec_entries(&self) -> &[op_alloy::consensus::SDMGasEntry] {
        alloy_op_evm::PostExecExecutorExt::post_exec_entries(&self.inner)
    }

    fn take_post_exec_entries(&mut self) -> Vec<op_alloy::consensus::SDMGasEntry> {
        alloy_op_evm::PostExecExecutorExt::take_post_exec_entries(&mut self.inner)
    }

    fn resume_at_tx_index(&mut self, first_tx_index: u64) -> Result<(), BlockExecutionError> {
        alloy_op_evm::PostExecExecutorExt::resume_at_tx_index(&mut self.inner, first_tx_index)
    }
}

impl<R, Spec> BlockExecutorFactory for BaseBlockExecutorFactory<R, Spec>
where
    R: OpReceiptBuilder<
        Transaction: Transaction
                         + Typed2718
                         + Encodable2718
                         + TxHashRef
                         + OpTransaction
                         + core::fmt::Debug
                         + Clone
                         + Send
                         + Sync
                         + 'static,
        Receipt: TxReceipt,
    >,
    Spec: OpHardforks,
    OpTxEnvelope: FromRecoveredTx<R::Transaction>,
{
    type EvmFactory = OpEvmFactory;
    type EvmTypes = OpEvmTypes;
    type Transaction = R::Transaction;
    type Receipt = R::Receipt;
    type Evm<'a> = OpEvm<'a>;
    type EvmEnv = alloy_op_evm::OpEvmEnv;
    type ExecutionCtx<'a>
        = OpBlockExecutionCtx
    where
        Self: 'a;
    type Executor<'a>
        = BaseBlockExecutor<'a, R, Spec>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, evm: OpEvm<'a>, ctx: OpBlockExecutionCtx) -> BaseBlockExecutor<'a, R, Spec>
    where
        Self: 'a,
    {
        let timestamp: u64 = evm.block().timestamp.saturating_to();
        let denim = self.chain.is_active(BaseFork::Denim, timestamp);
        BaseBlockExecutor { inner: self.op.create_executor(evm, ctx), denim }
    }

    fn evm_factory(&self) -> &OpEvmFactory {
        self.op.evm_factory()
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: alloy_op_evm::OpEvmEnv) -> OpEvm<'a>
    where
        DB: evm2::evm::DynDatabase + 'a,
    {
        let timestamp: u64 = env.block.timestamp.saturating_to();
        let spec = env.spec;
        let mut evm = self.op.evm_with_env(db, env);
        evm.set_precompiles(BasePrecompiles::new(&self.chain, spec, timestamp));
        evm
    }
}
