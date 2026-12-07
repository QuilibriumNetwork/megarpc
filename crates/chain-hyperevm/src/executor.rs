//! HyperEVM's block executor: Ethereum's (Cancun, on evm2) with, per block, the scheduled code
//! installations, the system transactions before the user ones (outside the block's gas, receipts
//! and roots), the read precompiles answered from the record, V2's repricing, mainnet's early
//! BLOCKHASH placeholders and its self-destruct state patches.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use alloy_consensus::TxLegacy;
use alloy_consensus::transaction::Recovered;
use alloy_eips::eip7928::{BlockAccessIndex, BlockAccessList};
use alloy_primitives::{Address, B256, Log, U256, keccak256};
use evm2::block::BlockExecutor as _;
use evm2::block::ethereum::EthTransactionResultWithState;
use evm2::bytecode::Bytecode;
use evm2::ethereum::TxEnvelope;
use evm2::evm::{AccountInfo, Bal, DynDatabase, PendingState};
use evm2::interpreter::Host as _;
use evm2::{BaseEvmTypes, EvmFeatures, ExecutionConfig};
use reth_ethereum_primitives::{Receipt, TransactionSigned};
use reth_evm::{
    BlockExecutionError, BlockExecutionOutput, BlockExecutor, BlockExecutorFactory, ExecutorTx, GasOutput,
    InternalBlockExecutionError, RecoveredTx, StateUpdate,
};
use reth_evm_ethereum::{EthBlockExecutionCtx, EthEvmEnv, EvmFactory, RethEvmFactory, RethReceiptBuilder};

use crate::precompiles::{HyperPrecompiles, ReadPrecompiles};
use crate::record::{BlockRecord, RecordReceipt};
use crate::spec::{HYPE_SYSTEM, Network, placeholder_block_hash};

fn fail(message: impl std::fmt::Display) -> BlockExecutionError {
    BlockExecutionError::Internal(InternalBlockExecutionError::Other(message.to_string().into()))
}

/// A testnet token contract whose system transactions in this block window are sent by the `from`
/// of the transfer they log, not by the token's system address.
const TESTNET_LOGGED_SENDER_CONTRACT: Address = alloy_primitives::address!("2b3370ee501b4a559b57d449569354196457d8ab");
const TESTNET_LOGGED_SENDER_FROM: u64 = 55_231_857;
const TESTNET_LOGGED_SENDER_TO: u64 = 55_432_000;
/// `Transfer(address,address,uint256)`.
const TRANSFER_TOPIC: B256 = alloy_primitives::b256!("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");

/// A spot token's system address: `0x20`, eleven zero bytes, then its index.
pub fn token_system_address(index: u64) -> Address {
    let mut a = [0u8; 20];
    a[0] = 0x20;
    a[12..].copy_from_slice(&index.to_be_bytes());
    Address::from(a)
}

/// The info API's links of token contracts to spot token indexes, with testnet's two fixed ones on
/// top.
#[derive(Clone, Debug, Default)]
pub struct TokenLinks(pub HashMap<Address, u64>);

impl TokenLinks {
    pub fn for_network(network: &Network, mut api: HashMap<Address, u64>) -> Self {
        if !network.is_mainnet() {
            api.insert(alloy_primitives::address!("d9cbec81df392a88aeff575e962d149d57f4d6bc"), 0);
            api.insert(TESTNET_LOGGED_SENDER_CONTRACT, 0);
        }
        Self(api)
    }
}

/// A system transaction to execute, its sender resolved.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SystemTx {
    pub sender: Address,
    pub tx: TxLegacy,
}

/// The sender of a system transaction entry.
pub fn system_sender(
    network: &Network,
    block: u64,
    entry: &crate::record::SystemTx,
    links: &TokenLinks,
) -> Result<Address, String> {
    if let Some(from) = entry.from {
        return Ok(from);
    }
    let to = entry.tx.to.to().copied();
    if !network.is_mainnet()
        && (TESTNET_LOGGED_SENDER_FROM..TESTNET_LOGGED_SENDER_TO).contains(&block)
        && to == Some(TESTNET_LOGGED_SENDER_CONTRACT)
        && let Some(log) = entry.receipt.as_ref().and_then(|r| {
            r.logs.iter().find(|l| l.address == TESTNET_LOGGED_SENDER_CONTRACT && l.topics().first() == Some(&TRANSFER_TOPIC) && l.topics().len() >= 2)
        })
    {
        return Ok(Address::from_word(log.topics()[1]));
    }
    if entry.tx.input.is_empty() {
        return Ok(HYPE_SYSTEM);
    }
    let to = to.ok_or("a system transaction creating a contract")?;
    links
        .0
        .get(&to)
        .map(|i| token_system_address(*i))
        .ok_or_else(|| format!("no token is linked to {to}: the system transaction's sender can't be derived"))
}

/// What executing a block needs of its record beyond the header and user transactions.
#[derive(Clone, Debug, Default)]
pub struct HyperBlockInput {
    /// The system transactions to execute (those with a recorded receipt), in order.
    pub system_txs: Vec<SystemTx>,
    pub reads: Arc<ReadPrecompiles>,
    /// The record's receipts of those system transactions, which the computed ones must match;
    /// `None` where no record holds them (a block rebuilt from an RPC).
    pub recorded: Option<Vec<RecordReceipt>>,
}

impl HyperBlockInput {
    /// From a record.
    pub fn from_record(network: &Network, record: &BlockRecord, links: &TokenLinks) -> Result<Self, String> {
        let number = record.header.number;
        let mut system_txs = Vec::new();
        let mut recorded = Vec::new();
        for entry in &record.system_txs {
            let Some(receipt) = &entry.receipt else { continue };
            let sender = system_sender(network, number, entry, links)?;
            system_txs.push(SystemTx { sender, tx: entry.tx.clone() });
            recorded.push(receipt.clone());
        }
        Ok(Self { system_txs, reads: Arc::new(ReadPrecompiles::for_block(number, record)), recorded: Some(recorded) })
    }
}

/// A system transaction's outcome, as the executor computed it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SystemReceipt {
    pub sender: Address,
    pub success: bool,
    pub gas_used: u64,
    /// The running sum over the block's system transactions.
    pub cumulative_gas_used: u64,
    pub logs: Vec<Log>,
}

/// A state patch's correction of the patched account's balance: what putting it back as it was
/// before the transaction added to it, which no transfer accounts for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PatchDelta {
    /// The user transaction's index in the block.
    pub tx_index: usize,
    pub address: Address,
    pub delta: alloy_primitives::I256,
}

/// What a block's execution adds to its body and receipts (none of it is in a root): its system
/// transactions with their outcomes, and its state patches' balance corrections.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BlockOutcome {
    pub number: u64,
    pub hash: B256,
    pub parent_hash: B256,
    pub system: Vec<(SystemTx, SystemReceipt)>,
    pub patches: Vec<PatchDelta>,
}

/// Where executed blocks' outcomes go.
pub type OutcomeSink = Arc<dyn Fn(BlockOutcome) + Send + Sync>;

/// Collects executed blocks' outcomes (tests and replays).
#[derive(Clone, Debug, Default)]
pub struct CollectedOutcomes(pub Arc<Mutex<Vec<BlockOutcome>>>);

impl CollectedOutcomes {
    pub fn sink(&self) -> OutcomeSink {
        let collected = self.0.clone();
        Arc::new(move |outcome| collected.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(outcome))
    }

    /// The outcomes collected so far, taken.
    pub fn take(&self) -> Vec<BlockOutcome> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }
}

/// Compares a block's computed system receipts with its record's: type, status and logs, and
/// cumulative gas when the record holds it (its values strictly increase; copies re-exported by
/// other nodes carry 0).
pub fn check_system_receipts(recorded: &[RecordReceipt], computed: &[SystemReceipt]) -> Result<(), String> {
    if recorded.len() != computed.len() {
        return Err(format!("{} system receipts (record {})", computed.len(), recorded.len()));
    }
    let with_gas = recorded.windows(2).all(|w| w[0].cumulative_gas_used < w[1].cumulative_gas_used)
        && recorded.first().is_none_or(|r| r.cumulative_gas_used > 0);
    for (i, (ours, theirs)) in computed.iter().zip(recorded).enumerate() {
        if theirs.tx_type != alloy_consensus::TxType::Legacy {
            return Err(format!("system tx {i}: recorded type {:?}", theirs.tx_type));
        }
        if ours.success != theirs.success {
            return Err(format!("system tx {i}: success {} (record {})", ours.success, theirs.success));
        }
        if ours.logs != theirs.logs {
            return Err(format!("system tx {i}: logs differ"));
        }
        if with_gas && ours.cumulative_gas_used != theirs.cumulative_gas_used {
            return Err(format!(
                "system tx {i}: cumulative gas {} (record {})",
                ours.cumulative_gas_used, theirs.cumulative_gas_used
            ));
        }
    }
    Ok(())
}

/// A block's execution context.
#[derive(Clone, Debug)]
pub struct HyperExecutionCtx {
    /// The block's hash (zero where it has none yet).
    pub hash: B256,
    pub parent_hash: B256,
    pub number: u64,
    pub input: Arc<HyperBlockInput>,
}

/// HyperEVM's block executor.
pub struct HyperBlockExecutor<'a> {
    /// reth's Ethereum executor; its `inner` is evm2's, which this drives directly.
    eth: reth_evm_ethereum::EthBlockExecutor<'a, BaseEvmTypes, RethReceiptBuilder>,
    network: Network,
    ctx: HyperExecutionCtx,
    /// The next user transaction's index in the block.
    user_index: usize,
    system: Vec<(SystemTx, SystemReceipt)>,
    patches: Vec<PatchDelta>,
    sink: Option<OutcomeSink>,
}

impl std::fmt::Debug for HyperBlockExecutor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyperBlockExecutor").field("number", &self.ctx.number).finish_non_exhaustive()
    }
}

impl HyperBlockExecutor<'_> {
    fn commit_account(&mut self, address: Address, before: Option<AccountInfo>, after: AccountInfo) {
        let mut state = PendingState::default();
        state.insert_account(address, before, Some(after));
        self.eth.inner.commit_pending_state(&state);
    }

    /// The scheduled code installations before the block's transactions.
    fn install(&mut self) -> Result<(), BlockExecutionError> {
        let Some((address, code)) = self.network.installation(self.ctx.number) else { return Ok(()) };
        let before = self.eth.inner.evm.read_account_info(&address).map_err(|e| fail(format!("state: {e}")))?;
        let mut after = before.clone().unwrap_or_else(AccountInfo::empty);
        after.code_hash = keccak256(&code);
        after.code = Some(Bytecode::new_raw(code));
        self.commit_account(address, before, after);
        Ok(())
    }

    /// The system transactions, before every user transaction: BASEFEE 0, no EIP-3607, no base-fee
    /// check, no fee; their state committed without a receipt or block gas.
    fn execute_system_txs(&mut self) -> Result<Vec<SystemReceipt>, BlockExecutionError> {
        let input = self.ctx.input.clone();
        let txs = &input.system_txs;
        if txs.is_empty() {
            return Ok(Vec::new());
        }
        let user_block = *self.eth.inner.evm.block();
        let user_config = self.eth.inner.evm.execution_config().clone();
        let spec = self.eth.inner.evm.spec_id();
        let mut block = user_block;
        block.basefee = U256::ZERO;
        let mut version = *user_config.version();
        version.features.remove(EvmFeatures::EIP3607);
        version.features.remove(EvmFeatures::BASE_FEE_CHECK);
        self.eth.inner.evm.set_block_and_execution_config_within_spec(block, ExecutionConfig::for_spec_and_version(spec, version));

        let mut receipts = Vec::with_capacity(txs.len());
        let mut cumulative = 0u64;
        let mut result = Ok(());
        for s in txs {
            let tx = Recovered::new_unchecked(TxEnvelope::Legacy(s.tx.clone()), s.sender);
            let executed = match self.eth.inner.evm.transact(&tx) {
                Ok(e) => e.detach(),
                Err(e) => {
                    result = Err(fail(format!(
                        "block {}: system transaction from {} (nonce {}): {e}",
                        self.ctx.number, s.sender, s.tx.nonce
                    )));
                    break;
                }
            };
            self.eth.inner.commit_pending_state(&executed.pending_state);
            let gas_used = executed.result.tx_gas_used();
            cumulative += gas_used;
            receipts.push(SystemReceipt {
                sender: s.sender,
                success: executed.result.status,
                gas_used,
                cumulative_gas_used: cumulative,
                logs: executed.result.logs.clone(),
            });
        }
        self.eth.inner.evm.set_block_and_execution_config_within_spec(user_block, user_config);
        result.map(|()| receipts)
    }
}

impl<'a> BlockExecutor for HyperBlockExecutor<'a> {
    type Transaction = TransactionSigned;
    type Receipt = Receipt;
    type Evm = evm2::Evm<'a, BaseEvmTypes>;
    type TransactionResultWithState = EthTransactionResultWithState<BaseEvmTypes, alloy_consensus::TxType>;
    type BlockAccessList = Bal;

    fn evm(&self) -> &Self::Evm {
        &self.eth.inner.evm
    }

    fn evm_mut(&mut self) -> &mut Self::Evm {
        &mut self.eth.inner.evm
    }

    fn set_state_hook(&mut self, hook: impl FnMut(StateUpdate) + Send + 'static) -> bool {
        self.eth.inner.set_state_hook(hook)
    }

    fn convert_block_access_list(block_access_list: &BlockAccessList) -> Result<Bal, BlockExecutionError> {
        Bal::try_from(block_access_list.as_slice()).map_err(BlockExecutionError::other)
    }

    fn set_block_access_list(&mut self, block_access_list: Arc<Bal>) {
        self.eth.inner.set_block_access_list(block_access_list);
    }

    fn set_block_access_index(&mut self, index: BlockAccessIndex) {
        self.eth.inner.set_block_access_index(index);
    }

    fn enable_block_access_list_builder(&mut self) {
        self.eth.inner.enable_block_access_list_builder();
    }

    fn take_block_access_list(&mut self) -> Option<BlockAccessList> {
        self.eth.inner.take_block_access_list().map(Into::into)
    }

    /// The scheduled code installations and the system transactions, their receipts checked against
    /// the record's (and before them the placeholders BLOCKHASH reads in early mainnet blocks).
    /// Ethereum's pre-execution system calls (EIP-4788's beacon root, EIP-2935's history) aren't
    /// made: HyperEVM has none.
    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        let n = self.ctx.number;
        if self.network.blockhash_placeholders(n) {
            for k in n.saturating_sub(256)..n {
                self.eth.inner.evm.overlay_db_mut().insert_block_hash(&U256::from(k), &placeholder_block_hash(k));
            }
        }
        self.install()?;
        let receipts = self.execute_system_txs()?;
        if let Some(recorded) = &self.ctx.input.recorded {
            check_system_receipts(recorded, &receipts).map_err(|e| fail(format!("block {n}: {e}")))?;
        }
        self.system = self.ctx.input.system_txs.iter().cloned().zip(receipts).collect();
        Ok(())
    }

    fn into_state(self) -> reth_evm::BundleState {
        self.eth.inner.into_state()
    }

    fn validate_transaction_gas_limit(&mut self, gas_limit: u64) -> Result<(), BlockExecutionError> {
        self.eth.inner.validate_transaction_gas_limit(gas_limit)
    }

    fn execute_transaction_without_commit(
        &mut self,
        transaction: impl ExecutorTx<Self>,
    ) -> Result<Self::TransactionResultWithState, BlockExecutionError> {
        let (tx_env, tx) = transaction.into_parts();
        let signed: &TransactionSigned = tx.tx();
        self.eth.inner.execute_transaction_without_commit((tx_env, signed))
    }

    /// Commits a user transaction, then applies mainnet's state patch for it, if any: the patched
    /// account is put back as it was before the transaction.
    fn commit_transaction(&mut self, output: Self::TransactionResultWithState) -> Result<GasOutput, BlockExecutionError> {
        let index = self.user_index;
        self.user_index += 1;
        let Some(address) = self.network.state_patch(self.ctx.number, index) else {
            return self.eth.inner.commit_transaction(output);
        };
        let restore = output.result().pending_state.account_changes_for(&address).map(|c| {
            let slots: Vec<(U256, U256, U256)> =
                c.storage.changed_slots().map(|(k, v)| (*k, v.current, v.original)).collect();
            (c.original.cloned(), c.current.cloned(), slots)
        });
        let gas = self.eth.inner.commit_transaction(output)?;
        if let Some((original, current, slots)) = restore {
            let balance = |a: &Option<AccountInfo>| a.as_ref().map_or(U256::ZERO, |a| a.balance);
            let delta = alloy_primitives::I256::from_raw(balance(&original))
                - alloy_primitives::I256::from_raw(balance(&current));
            if !delta.is_zero() {
                self.patches.push(PatchDelta { tx_index: index, address, delta });
            }
            let mut state = PendingState::default();
            state.insert_account(address, current, original);
            for (key, now, before) in slots {
                state.insert_storage(address, key, now, before);
            }
            self.eth.inner.commit_pending_state(&state);
        }
        Ok(gas)
    }

    fn receipts(&self) -> &[Receipt] {
        &self.eth.inner.receipts
    }

    fn finish_with_block_access_list(
        self,
    ) -> Result<(BlockExecutionOutput<Receipt>, Option<BlockAccessList>), BlockExecutionError> {
        let Self { eth, ctx, system, patches, sink, .. } = self;
        let (output, bal) = eth.inner.finish_with_block_access_list()?;
        if let Some(sink) = sink {
            sink(BlockOutcome { number: ctx.number, hash: ctx.hash, parent_hash: ctx.parent_hash, system, patches });
        }
        Ok((output.into(), bal.map(Into::into)))
    }
}

/// Creates HyperEVM block executors over reth's Ethereum EVMs.
#[derive(Clone)]
pub struct HyperBlockExecutorFactory {
    network: Network,
    chain_spec: Arc<reth_chainspec::ChainSpec>,
    evm_factory: RethEvmFactory,
    sink: Option<OutcomeSink>,
}

impl std::fmt::Debug for HyperBlockExecutorFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyperBlockExecutorFactory").field("network", &self.network).finish_non_exhaustive()
    }
}

impl HyperBlockExecutorFactory {
    pub fn new(network: Network) -> Self {
        Self {
            network,
            chain_spec: crate::spec::chain_spec(network.chain_id),
            evm_factory: RethEvmFactory::default(),
            sink: None,
        }
    }

    /// Hands each executed block's outcome to `sink`.
    pub fn with_outcomes(mut self, sink: OutcomeSink) -> Self {
        self.sink = Some(sink);
        self
    }

    pub const fn network(&self) -> &Network {
        &self.network
    }

    pub fn chain_spec(&self) -> &Arc<reth_chainspec::ChainSpec> {
        &self.chain_spec
    }
}

impl BlockExecutorFactory for HyperBlockExecutorFactory {
    type EvmFactory = RethEvmFactory;
    type EvmTypes = BaseEvmTypes;
    type Transaction = TransactionSigned;
    type Receipt = Receipt;
    type Evm<'a> = evm2::Evm<'a, BaseEvmTypes>;
    type EvmEnv = EthEvmEnv<BaseEvmTypes>;
    type ExecutionCtx<'a>
        = HyperExecutionCtx
    where
        Self: 'a;
    type Executor<'a>
        = HyperBlockExecutor<'a>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, mut evm: Self::Evm<'a>, ctx: HyperExecutionCtx) -> HyperBlockExecutor<'a>
    where
        Self: 'a,
    {
        evm.set_precompiles(HyperPrecompiles::new(&self.network, ctx.number, ctx.input.reads.clone()));
        // Cancun's rules; no pre-execution system call is made (see apply_pre_execution_changes)
        let eth_ctx = EthBlockExecutionCtx {
            tx_count_hint: None,
            parent_hash: ctx.parent_hash,
            parent_beacon_block_root: None,
            ommers: &[],
            withdrawals: None,
            extra_data: Default::default(),
            slot_number: None,
        };
        HyperBlockExecutor {
            eth: reth_evm_ethereum::EthBlockExecutor::new(evm, eth_ctx, self.chain_spec.as_ref(), RethReceiptBuilder::default()),
            network: self.network,
            ctx,
            user_index: 0,
            system: Vec::new(),
            patches: Vec::new(),
            sink: self.sink.clone(),
        }
    }

    fn evm_factory(&self) -> &RethEvmFactory {
        &self.evm_factory
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: EthEvmEnv<BaseEvmTypes>) -> evm2::Evm<'a, BaseEvmTypes>
    where
        DB: DynDatabase + 'a,
    {
        let factory = &self.evm_factory;
        let mut evm = evm2::Evm::new_with_execution_config(
            factory.execution_config(env.spec, env.version),
            env.spec,
            env.block,
            factory.tx_registry(env.spec),
            db,
            factory.precompiles(env.spec),
        );
        factory.configure_evm(&mut evm);
        evm
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;

    use super::*;

    #[test]
    fn token_system_addresses() {
        assert_eq!(token_system_address(200), address!("20000000000000000000000000000000000000c8"));
        assert_eq!(token_system_address(299), address!("200000000000000000000000000000000000012b"));
    }

    #[test]
    fn senders_follow_the_rules_in_order() {
        let m = Network::MAINNET;
        let links = TokenLinks::for_network(&m, [(address!("27ec642013bcb3d80ca3706599d3cda04f6f4452"), 299)].into());
        let entry = |to: Address, input: &[u8], from: Option<Address>| crate::record::SystemTx {
            tx: TxLegacy { chain_id: Some(999), to: to.into(), input: input.to_vec().into(), ..Default::default() },
            receipt: None,
            from,
        };
        let named = address!("6b9e773128f453f5c2c60935ee2de2cbc5390a24");
        assert_eq!(system_sender(&m, 1, &entry(Address::ZERO, b"x", Some(named)), &links), Ok(named));
        assert_eq!(system_sender(&m, 1, &entry(address!("9a7ca0a981b9d4e3256f4adf3b91eb98de493c0d"), b"", None), &links), Ok(HYPE_SYSTEM));
        assert_eq!(
            system_sender(&m, 1, &entry(address!("27ec642013bcb3d80ca3706599d3cda04f6f4452"), &[0xa9, 0x05, 0x9c, 0xbb], None), &links),
            Ok(address!("200000000000000000000000000000000000012b"))
        );
        assert!(system_sender(&m, 1, &entry(address!("b88339cb7199b77e23db6e890353e22632ba630f"), &[1], None), &links).is_err());
        // testnet's fixed links
        let t = Network::TESTNET;
        let links = TokenLinks::for_network(&t, HashMap::new());
        assert_eq!(
            system_sender(&t, 70_000_000, &entry(address!("d9cbec81df392a88aeff575e962d149d57f4d6bc"), &[1], None), &links),
            Ok(token_system_address(0))
        );
    }
}
