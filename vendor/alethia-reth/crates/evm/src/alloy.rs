//! Anchor and zk gas extension traits of the Taiko EVM.
use alloy_primitives::Address;
use evm2::DatabaseError;
use tracing::debug;

// Re-export from primitives so downstream consumers can use the lighter crate.
pub use alethia_reth_primitives::addresses::TAIKO_GOLDEN_TOUCH_ADDRESS;

use crate::{
    evm::TaikoEvm,
    handler::get_treasury_address,
    zk_gas::meter::{ZkGasMeter, ZkGasOutcome},
};

/// Maximum transaction gas limit enforced once Osaka/Unzen semantics are active, which Taiko also
/// applies to the EIP-2935 and EIP-4788 system calls.
pub const MAX_SYSTEM_CALL_GAS_LIMIT: u64 = 16_777_216;

/// EVM extension trait for the anchor transaction's execution context.
pub trait TaikoAnchorEvm {
    /// Enables or disables on-the-fly anchor context derivation for replay-style execution.
    ///
    /// The block executor disables it before executing a block: it installs the authoritative
    /// context through [`Self::apply_anchor_pre_execution`], and executing an anchor without that
    /// initialization must keep failing loudly rather than silently falling back to derived
    /// replay semantics.
    fn set_anchor_ctx_derivation_enabled(&mut self, enabled: bool);

    /// Installs the authoritative anchor context for the block about to execute: the anchor is
    /// the transaction from the golden touch account, at its current nonce, to the network
    /// treasury, and `base_fee_share_pctg` percent of every other transaction's base fee goes to
    /// the coinbase.
    ///
    /// Both participants are read through the EVM's state overlay so that witness generation
    /// sees the same pre-execution dependencies that stateless validation will read later. The
    /// reads warm nothing, so the anchor transaction still pays normal cold-access costs, and
    /// they commit no state.
    fn apply_anchor_pre_execution(&mut self, base_fee_share_pctg: u64) -> Result<(), DatabaseError>;
}

impl TaikoAnchorEvm for TaikoEvm<'_> {
    /// Enables or disables on-the-fly anchor context derivation for replay-style execution.
    fn set_anchor_ctx_derivation_enabled(&mut self, enabled: bool) {
        self.ext_mut().derive_anchor_ctx = enabled;
    }

    /// Installs the authoritative anchor context, reading the golden touch nonce from state.
    fn apply_anchor_pre_execution(&mut self, base_fee_share_pctg: u64) -> Result<(), DatabaseError> {
        let golden_touch = Address::from(TAIKO_GOLDEN_TOUCH_ADDRESS);
        let caller_nonce = self.read_account_info(&golden_touch)?.map_or(0, |account| account.nonce);
        self.read_account_info(&get_treasury_address(self.version().chain_id))?;
        debug!(target: "taiko_evm", "Anchor pre-execution: base_fee_share_pctg = {}, caller_nonce = {}", base_fee_share_pctg, caller_nonce);

        // Set the Anchor transaction information for the later EVM execution.
        self.ext_mut().with_extra_execution_context(base_fee_share_pctg, golden_touch, caller_nonce);
        Ok(())
    }
}

/// EVM extension trait for reading and mutating the zk gas meter state.
pub trait TaikoZkGasEvm {
    /// Returns a reference to the active zk gas meter, if metering is enabled.
    ///
    /// Returns `None` when the active spec/chain combination has no zk gas schedule
    /// (pre-Unzen specs).
    fn meter(&self) -> Option<&ZkGasMeter<'static>>;

    /// Enables or disables the automatic in-flight zk gas reset at the start of every transact.
    ///
    /// Enabled by default: RPC-style consumers reuse one EVM across transacts
    /// (`eth_estimateGas` re-runs the same transaction; `eth_callBundle` and the intra-block
    /// replay helpers execute a transaction sequence), and each run must meter from zero
    /// instead of inheriting earlier runs' usage. The block executor disables it because it
    /// drives the meter through its own reset/intrinsic-charge/commit bracket, which an entry
    /// reset would corrupt by wiping the intrinsic charged before execution.
    fn set_per_transact_zk_gas_reset_enabled(&mut self, enabled: bool);

    /// Discards any in-flight zk gas recorded for the current transaction.
    fn reset_transaction_zk_gas(&mut self);

    /// Commits the current transaction's zk gas into the block total and returns the new total.
    fn commit_transaction_zk_gas(&mut self) -> Result<Option<u64>, ZkGasOutcome>;

    /// Returns `true` when committing the current transaction's zk gas would exceed the block
    /// budget, i.e. when [`Self::commit_transaction_zk_gas`] would fail. Always `false` when no
    /// meter is installed (pre-Unzen specs).
    fn transaction_zk_gas_commit_would_exceed(&self) -> bool;

    /// Returns the finalized block zk gas that has already been committed.
    fn block_zk_gas_used(&self) -> Option<u64>;

    /// Reserves finalized block zk gas without executing a transaction.
    ///
    /// Returns the new finalized block total, or `None` when no meter is installed.
    fn reserve_block_zk_gas(&mut self, amount: u64) -> Result<Option<u64>, ZkGasOutcome>;

    /// Charges the fixed per-transaction intrinsic zk gas defined by the active schedule.
    ///
    /// Returns `Ok(())` when the EVM has no meter installed (pre-Unzen specs).
    fn charge_tx_intrinsic_zk_gas(&mut self) -> Result<(), ZkGasOutcome>;
}

impl TaikoZkGasEvm for TaikoEvm<'_> {
    /// Returns the active zk gas meter.
    fn meter(&self) -> Option<&ZkGasMeter<'static>> {
        self.ext().zk_gas_meter()
    }

    /// Enables or disables the automatic in-flight zk gas reset at the start of every transact.
    fn set_per_transact_zk_gas_reset_enabled(&mut self, enabled: bool) {
        self.ext_mut().reset_zk_gas_per_transact = enabled;
    }

    /// Discards any in-flight zk gas recorded for the current transaction.
    fn reset_transaction_zk_gas(&mut self) {
        if let Some(meter) = self.ext_mut().zk_gas_meter_mut() {
            meter.reset_transaction();
        }
    }

    /// Commits the current transaction's zk gas into the block total and returns the new total.
    fn commit_transaction_zk_gas(&mut self) -> Result<Option<u64>, ZkGasOutcome> {
        let Some(meter) = self.ext_mut().zk_gas_meter_mut() else {
            return Ok(None);
        };
        meter.commit_transaction()?;
        Ok(Some(meter.block_zk_gas_used()))
    }

    /// Returns whether committing the current transaction's zk gas would exceed the budget.
    fn transaction_zk_gas_commit_would_exceed(&self) -> bool {
        self.meter().is_some_and(|m| m.commit_would_exceed_block_limit())
    }

    /// Returns the finalized block zk gas that has already been committed.
    fn block_zk_gas_used(&self) -> Option<u64> {
        self.meter().map(|m| m.block_zk_gas_used())
    }

    /// Reserves finalized block zk gas through the active meter.
    fn reserve_block_zk_gas(&mut self, amount: u64) -> Result<Option<u64>, ZkGasOutcome> {
        let Some(meter) = self.ext_mut().zk_gas_meter_mut() else {
            return Ok(None);
        };
        meter.reserve_block_budget(amount)?;
        Ok(Some(meter.block_zk_gas_used()))
    }

    /// Charges the fixed per-transaction intrinsic zk gas through the meter.
    fn charge_tx_intrinsic_zk_gas(&mut self) -> Result<(), ZkGasOutcome> {
        let Some(meter) = self.ext_mut().zk_gas_meter_mut() else {
            return Ok(());
        };
        meter.charge_tx_intrinsic()
    }
}

#[cfg(test)]
mod tests {
    use alloy_consensus::{TxLegacy, transaction::Recovered};
    use alloy_primitives::{TxKind, U256};
    use evm2::{
        env::BlockEnv,
        ethereum::TxEnvelope,
        evm::{AccountInfo, InMemoryDB},
        registry::HandlerError,
    };

    use super::*;
    use crate::{
        evm::TaikoEvmTypes,
        factory::{TaikoEvmEnv, TaikoEvmFactory},
        spec::TaikoSpecId,
    };

    /// Golden-touch dust balance observed on mainnet: non-zero, but far below the anchor's
    /// upfront cost of `gas_limit * gas_price` (`1_000_000 * 10_000_000 = 1e13` wei).
    const GOLDEN_TOUCH_DUST_BALANCE: u64 = 316_794_861_226;

    /// Basefee used by the replay tests, matching the anchor's gas price (wei).
    const REPLAY_BASEFEE: u64 = 10_000_000;

    /// Builds a [`TaikoEvmEnv`] the way RPC replay paths do: block context only, no anchor
    /// pre-execution step ever happens on the resulting EVM.
    fn replay_env(chain_id: u64) -> TaikoEvmEnv {
        let block = BlockEnv::<TaikoEvmTypes> {
            basefee: U256::from(REPLAY_BASEFEE),
            gas_limit: U256::from(30_000_000),
            ..Default::default()
        };
        TaikoEvmEnv::new(TaikoSpecId::default(), block, chain_id)
    }

    /// Builds an anchor-shaped transaction: golden touch calling the treasury at the given
    /// nonce, paying exactly the basefee.
    fn anchor_tx(treasury: Address, nonce: u64) -> Recovered<TxEnvelope> {
        Recovered::new_unchecked(
            TxEnvelope::Legacy(TxLegacy {
                nonce,
                gas_price: u128::from(REPLAY_BASEFEE),
                gas_limit: 1_000_000,
                to: TxKind::Call(treasury),
                ..Default::default()
            }),
            Address::from(TAIKO_GOLDEN_TOUCH_ADDRESS),
        )
    }

    /// Builds a plain funded-user transfer paying exactly the basefee.
    fn user_tx(caller: Address, nonce: u64) -> Recovered<TxEnvelope> {
        Recovered::new_unchecked(
            TxEnvelope::Legacy(TxLegacy {
                nonce,
                gas_price: u128::from(REPLAY_BASEFEE),
                gas_limit: 21_000,
                to: TxKind::Call(Address::with_last_byte(0xB0)),
                ..Default::default()
            }),
            caller,
        )
    }

    /// Seeds a database with the golden-touch account at the given nonce plus an empty
    /// treasury account, mirroring on-chain pre-block state.
    fn replay_db(golden_touch_nonce: u64, treasury: Address) -> InMemoryDB {
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &Address::from(TAIKO_GOLDEN_TOUCH_ADDRESS),
            AccountInfo::default().with_nonce(golden_touch_nonce).with_balance(U256::from(GOLDEN_TOUCH_DUST_BALANCE)),
        );
        db.insert_account_info(&treasury, AccountInfo::default());
        db
    }

    /// Returns `address`'s account as the EVM's accepted state holds it.
    fn account(evm: &mut TaikoEvm<'_>, address: Address) -> Option<AccountInfo> {
        evm.read_account_info(&address).expect("in-memory reads cannot fail")
    }

    #[test]
    fn anchor_pre_execution_records_witness_accounts_without_warming_next_tx() {
        let golden_touch = Address::from(TAIKO_GOLDEN_TOUCH_ADDRESS);
        let chain_id = 167_000;
        let treasury = get_treasury_address(chain_id);

        let mut evm = TaikoEvmFactory.create_evm(replay_db(7, treasury), replay_env(chain_id));
        evm.apply_anchor_pre_execution(25).expect("anchor pre-execution should succeed");

        let ctx = evm.ext().extra_execution_ctx().expect("anchor context must be installed");
        assert_eq!((ctx.base_fee_share_pctg(), ctx.anchor_caller_nonce()), (25, 7));
        assert!(ctx.is_from_anchor_system_call());

        let cached = &evm.overlay_db().cache.accounts;
        assert!(cached.contains_key(&golden_touch), "golden touch must be read for witness generation");
        assert!(cached.contains_key(&treasury), "treasury must be read for witness generation");
        assert_eq!(evm.state().loaded_accounts().count(), 0, "pre-execution must warm no account");

        // The anchor pays the same cold-access costs as on an EVM without the pre-execution step.
        let with_pre_execution = evm.transact(&anchor_tx(treasury, 7)).expect("anchor executes").commit();
        let mut replay_evm = TaikoEvmFactory.create_evm(replay_db(7, treasury), replay_env(chain_id));
        let replayed = replay_evm.transact(&anchor_tx(treasury, 7)).expect("anchor replays").commit();
        assert_eq!(with_pre_execution.tx_gas_used(), replayed.tx_gas_used());
    }

    #[test]
    fn errored_transaction_clears_the_transaction_state_for_the_next_transaction() {
        // Payload building and derived-block execution skip invalid transactions and keep
        // executing on the same EVM, so an errored transaction must leave the transaction state
        // as clean as a successful one.
        let broke_caller = Address::with_last_byte(0xBC);
        let mut evm = TaikoEvmFactory.create_evm(InMemoryDB::default(), replay_env(167_000));

        let tx = Recovered::new_unchecked(
            TxEnvelope::Legacy(TxLegacy {
                // Send value from an unfunded account: validation loads the caller and only then
                // errors, so the failed transaction has state to leak. A pre-state error (e.g. a
                // chain-id mismatch) would not exercise this.
                value: U256::from(1),
                gas_limit: 21_000,
                to: TxKind::Call(Address::ZERO),
                ..Default::default()
            }),
            broke_caller,
        );
        evm.transact(&tx).expect_err("transaction from an unfunded caller must error");

        assert_eq!(
            evm.state().loaded_accounts().count(),
            0,
            "an errored transaction must clear its state before the next transaction runs"
        );
    }

    #[test]
    fn replayed_anchor_transaction_executes_without_prior_pre_execution() {
        // RPC trace/replay paths (`debug_trace*`, `trace_*`) create the EVM straight from the
        // factory and never run the anchor pre-execution step, so the anchor exemption must be
        // derivable from the transaction itself plus database state.
        let chain_id = 167_000;
        let golden_touch = Address::from(TAIKO_GOLDEN_TOUCH_ADDRESS);
        let treasury = get_treasury_address(chain_id);

        let mut evm = TaikoEvmFactory.create_evm(replay_db(7, treasury), replay_env(chain_id));

        let result = evm
            .transact(&anchor_tx(treasury, 7))
            .expect("anchor must execute during replay without a prior anchor pre-execution step")
            .commit();
        assert!(result.is_success(), "anchor replay must succeed: {result:?}");

        let golden_touch_state = account(&mut evm, golden_touch).expect("golden touch must exist");
        assert_eq!(
            golden_touch_state.balance,
            U256::from(GOLDEN_TOUCH_DUST_BALANCE),
            "anchor must not pay fees during replay"
        );
        assert_eq!(golden_touch_state.nonce, 8, "anchor must bump the golden touch nonce");
    }

    #[test]
    fn derived_anchor_context_only_exempts_the_snapshot_nonce() {
        // The derived context snapshots the golden-touch nonce before the anchor runs. A
        // crafted golden-touch -> treasury transaction later in the same block is a normal
        // transaction under consensus, so the replay must apply the balance check to it.
        let chain_id = 167_000;
        let treasury = get_treasury_address(chain_id);

        let mut evm = TaikoEvmFactory.create_evm(replay_db(7, treasury), replay_env(chain_id));

        let _ = evm.transact(&anchor_tx(treasury, 7)).expect("anchor must execute during replay").commit();

        let err = evm
            .transact(&anchor_tx(treasury, 8))
            .expect_err("a follow-up golden-touch tx must not inherit the anchor exemption");
        assert!(
            matches!(err, HandlerError::InsufficientFunds { .. }),
            "expected a balance-check failure, got: {err:?}"
        );
    }

    #[test]
    fn derived_anchor_context_does_not_apply_base_fee_sharing() {
        // The basefee-share percentage comes from block extra data, which only the
        // authoritative anchor pre-execution step knows. A derived replay context must keep the
        // pre-existing replay behavior of not redistributing basefee income.
        let chain_id = 167_000;
        let treasury = get_treasury_address(chain_id);
        let alice = Address::with_last_byte(0xA1);

        let mut db = replay_db(7, treasury);
        db.insert_account_info(&alice, AccountInfo::default().with_balance(U256::from(10).pow(U256::from(18))));
        let mut evm = TaikoEvmFactory.create_evm(db, replay_env(chain_id));

        let _ = evm.transact(&anchor_tx(treasury, 7)).expect("anchor must execute during replay").commit();

        let result = evm.transact(&user_tx(alice, 0)).expect("funded user tx must execute").commit();
        assert!(result.is_success(), "user tx must succeed: {result:?}");
        assert!(
            account(&mut evm, treasury).is_none_or(|account| account.balance.is_zero()),
            "derived context must not route basefee income to the treasury"
        );
    }

    #[test]
    fn fresh_replay_evm_still_exempts_crafted_golden_touch_tx_after_anchor() {
        // KNOWN LIMITATION, deliberately pinned: reth's tracing helpers create a fresh EVM per
        // transaction (`debug_traceBlock*`) or for the traced target (`debug_traceTransaction`),
        // sharing only the database between instances. A fresh EVM created after the real
        // anchor committed sees the advanced golden-touch nonce and re-derives the anchor
        // context from it, so a deliberately crafted golden-touch -> treasury transaction
        // placed later in the block is wrongly exempted here, while consensus executes it as a
        // fee-paying normal transaction. Real anchors are unaffected in every topology: the
        // anchor pre-execution step commits no state, so a block-start EVM always sees the
        // pre-anchor nonce.
        //
        // Closing this requires the block-start golden-touch nonce (block-position metadata)
        // to be carried through the EVM environment. When that lands, this test must flip to
        // assert that the balance check applies to the crafted transaction again.
        let chain_id = 167_000;
        let golden_touch = Address::from(TAIKO_GOLDEN_TOUCH_ADDRESS);
        let treasury = get_treasury_address(chain_id);

        // EVM #1 replays the real anchor (nonce 7) and commits it, advancing the golden-touch
        // nonce to 8 in its accepted state.
        let mut evm = TaikoEvmFactory.create_evm(replay_db(7, treasury), replay_env(chain_id));
        let _ = evm.transact(&anchor_tx(treasury, 7)).expect("anchor must execute during replay").commit();
        let mut db = replay_db(7, treasury);
        db.cache.merge(evm.overlay_db().cache.clone());

        // EVM #2 mirrors tracing a later crafted golden-touch -> treasury transaction: a fresh
        // instance over the same state. The snapshot protection covered by
        // `derived_anchor_context_only_exempts_the_snapshot_nonce` does not carry over.
        let mut fresh_evm = TaikoEvmFactory.create_evm(db, replay_env(chain_id));
        let result = fresh_evm
            .transact(&anchor_tx(treasury, 8))
            .expect("fresh EVM wrongly exempts the crafted tx (see known limitation above)")
            .commit();
        assert!(result.is_success(), "crafted tx executes: {result:?}");
        assert_eq!(
            account(&mut fresh_evm, golden_touch).expect("golden touch state").balance,
            U256::from(GOLDEN_TOUCH_DUST_BALANCE),
            "fresh EVM grants the fee exemption; consensus would charge gas fees here"
        );
    }

    #[test]
    fn anchor_pre_execution_context_shares_base_fee_for_regular_transactions() {
        // The authoritative context installed by the anchor pre-execution step must keep
        // sharing basefee income between coinbase and treasury for non-anchor transactions.
        let chain_id = 167_000;
        let treasury = get_treasury_address(chain_id);
        let alice = Address::with_last_byte(0xA1);

        let mut db = replay_db(7, treasury);
        db.insert_account_info(&alice, AccountInfo::default().with_balance(U256::from(10).pow(U256::from(18))));
        let mut evm = TaikoEvmFactory.create_evm(db, replay_env(chain_id));

        evm.apply_anchor_pre_execution(25).expect("anchor pre-execution must succeed");

        let result = evm.transact(&user_tx(alice, 0)).expect("funded user tx must execute").commit();
        assert!(result.is_success(), "user tx must succeed: {result:?}");

        let base_fee_income = U256::from(21_000u64) * U256::from(REPLAY_BASEFEE);
        let coinbase_share = base_fee_income * U256::from(25u64) / U256::from(100u64);
        assert_eq!(
            account(&mut evm, treasury).expect("treasury must be rewarded").balance,
            base_fee_income - coinbase_share,
            "treasury must receive the non-coinbase share of the basefee income"
        );
    }
}
