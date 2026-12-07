//! Taiko EVM type family and its per-EVM extension state.
use alloy_primitives::{Address, U256};
use evm2::{EvmTypesHost, ethereum::TxEnvelope};

use crate::{
    spec::TaikoSpecId,
    zk_gas::{meter::ZkGasMeter, runtime::TaikoConfigSelector, schedule::ZkGasSchedule},
};

/// The Taiko EVM: evm2 running the [`TaikoEvmTypes`] family.
pub type TaikoEvm<'a> = evm2::Evm<'a, TaikoEvmTypes>;

/// The evm2 type family of the Taiko EVM.
///
/// Transactions are evm2's Ethereum envelopes. Taiko's anchor and fee-sharing rules live in its
/// transaction handlers ([`crate::handler`]), its zk gas metering in its instruction table and
/// precompile provider ([`crate::zk_gas`]), and the state both need in [`TaikoEvmExt`].
#[derive(Clone, Copy, Debug)]
pub struct TaikoEvmTypes(());

impl EvmTypesHost for TaikoEvmTypes {
    /// Pre-Unzen forks run the base Shanghai table, Unzen the metered Osaka table.
    type ConfigSelector = TaikoConfigSelector;
    /// Taiko's hardforks, each mapped to the Ethereum spec whose rules it inherits.
    type SpecId = TaikoSpecId;
    /// evm2's Ethereum transaction envelope.
    type Tx = TxEnvelope;
    /// Taiko's anchor context and zk gas meter.
    type EvmExt = TaikoEvmExt;
    /// No extra message data.
    type MessageExt = ();
    /// No extra message result data.
    type MessageResultExt = ();
    /// No extra transaction environment data.
    type TxEnvExt = ();
    /// No extra transaction result data.
    type TxResultExt = ();
    /// No extra block environment data.
    type BlockEnvExt = ();
    /// The EVM itself hosts the interpreter.
    type Host<'a> = evm2::Evm<'a, Self>;
}

/// Per-EVM Taiko execution state.
#[derive(Debug)]
pub struct TaikoEvmExt {
    /// Context of the block's anchor transaction, installed by the block executor before the
    /// block's transactions run, or derived from state for replay-style execution.
    pub(crate) extra_execution_ctx: Option<TaikoEvmExtraExecutionCtx>,
    /// zk gas meter; `None` before Unzen.
    pub(crate) zk_gas_meter: Option<ZkGasMeter<'static>>,
    /// Whether a transaction shaped like the anchor may derive the anchor context from state.
    /// The block executor disables it, see [`crate::alloy::TaikoAnchorEvm`].
    pub(crate) derive_anchor_ctx: bool,
    /// Whether each transaction starts by discarding in-flight zk gas. The block executor
    /// disables it, see [`crate::alloy::TaikoZkGasEvm`].
    pub(crate) reset_zk_gas_per_transact: bool,
    /// Balance of the executing anchor transaction's sender, which its pre-execution checks see
    /// lifted so that it buys no gas; restored before the anchor executes.
    pub(crate) anchor_balance: Option<U256>,
}

impl Default for TaikoEvmExt {
    /// Returns an unmetered extension.
    fn default() -> Self {
        Self::new(None)
    }
}

impl TaikoEvmExt {
    /// Creates the extension, with a zk gas meter for `schedule` when the fork defines one.
    pub fn new(schedule: Option<&'static ZkGasSchedule>) -> Self {
        Self {
            extra_execution_ctx: None,
            zk_gas_meter: schedule.map(ZkGasMeter::new),
            derive_anchor_ctx: true,
            reset_zk_gas_per_transact: true,
            anchor_balance: None,
        }
    }

    /// Returns the anchor context, if one is installed.
    pub fn extra_execution_ctx(&self) -> Option<&TaikoEvmExtraExecutionCtx> {
        self.extra_execution_ctx.as_ref()
    }

    /// Returns the zk gas meter, if the fork defines a zk gas schedule.
    pub fn zk_gas_meter(&self) -> Option<&ZkGasMeter<'static>> {
        self.zk_gas_meter.as_ref()
    }

    /// Returns the zk gas meter mutably, if the fork defines a zk gas schedule.
    pub fn zk_gas_meter_mut(&mut self) -> Option<&mut ZkGasMeter<'static>> {
        self.zk_gas_meter.as_mut()
    }

    #[inline]
    /// Set extra execution context derived from the anchor pre-execution step.
    pub fn with_extra_execution_context(
        &mut self,
        base_fee_share_pctg: u64,
        anchor_caller_address: Address,
        anchor_caller_nonce: u64,
    ) {
        self.extra_execution_ctx =
            Some(TaikoEvmExtraExecutionCtx::new(base_fee_share_pctg, anchor_caller_address, anchor_caller_nonce));
    }
}

/// Extra context for Taiko EVM execution, used to provide additional
/// context for Anchor transaction pre-execution checks and base fee sharing.
#[derive(Debug, Clone, Default)]
pub struct TaikoEvmExtraExecutionCtx {
    /// Base-fee share percentage paid to coinbase.
    base_fee_share_pctg: u64,
    /// Anchor caller address used to detect anchor transactions.
    anchor_caller_address: Address,
    /// Anchor caller nonce used to detect anchor transactions.
    anchor_caller_nonce: u64,
    /// Whether this context was installed by the authoritative anchor pre-execution step of the
    /// block executor. A `false` value marks a context derived on the fly for replay-style
    /// execution (RPC tracing), where the basefee-share percentage from block extra data is
    /// unknown and basefee sharing must therefore stay disabled.
    from_anchor_system_call: bool,
}

impl TaikoEvmExtraExecutionCtx {
    /// Creates the authoritative context installed by the anchor pre-execution step.
    pub fn new(base_fee_share_pctg: u64, anchor_caller_address: Address, anchor_caller_nonce: u64) -> Self {
        Self { base_fee_share_pctg, anchor_caller_address, anchor_caller_nonce, from_anchor_system_call: true }
    }

    /// Creates a context derived from database state for replay-style execution paths that
    /// never run the anchor pre-execution step (RPC tracing and transaction replay).
    ///
    /// The derived context carries the anchor caller identity needed for the anchor
    /// exemptions, but no basefee-share percentage: that value comes from block extra data,
    /// which replay paths do not have. [`Self::is_from_anchor_system_call`] returns `false` so
    /// fee-sharing logic can tell the two apart.
    pub fn derived(anchor_caller_address: Address, anchor_caller_nonce: u64) -> Self {
        Self { base_fee_share_pctg: 0, anchor_caller_address, anchor_caller_nonce, from_anchor_system_call: false }
    }

    /// Returns the base fee share percentage.
    #[inline]
    pub fn base_fee_share_pctg(&self) -> u64 {
        self.base_fee_share_pctg
    }

    /// Returns the anchor caller address.
    #[inline]
    pub fn anchor_caller_address(&self) -> Address {
        self.anchor_caller_address
    }

    /// Returns the anchor caller nonce.
    #[inline]
    pub fn anchor_caller_nonce(&self) -> u64 {
        self.anchor_caller_nonce
    }

    /// Returns whether this context was installed by the authoritative anchor pre-execution step
    /// (as opposed to being derived from database state for replay-style execution).
    #[inline]
    pub fn is_from_anchor_system_call(&self) -> bool {
        self.from_anchor_system_call
    }
}

#[cfg(test)]
mod test {
    use alloy_consensus::{TxLegacy, transaction::Recovered};
    use alloy_primitives::TxKind;
    use evm2::evm::{AccountInfo, InMemoryDB};

    use crate::{
        alloy::TAIKO_GOLDEN_TOUCH_ADDRESS,
        factory::{TaikoEvmEnv, TaikoEvmFactory},
    };

    use super::*;

    #[test]
    fn test_transact_one_with_extra_execution_context() {
        let golden_touch_address = Address::from(TAIKO_GOLDEN_TOUCH_ADDRESS);
        let nonce = 1_u64;
        let mut db = InMemoryDB::default();
        db.insert_account_info(&golden_touch_address, AccountInfo::default().with_nonce(nonce));

        let mut taiko_evm = TaikoEvmFactory.create_evm(db, TaikoEvmEnv::default());

        let tx = |nonce, gas_price, to| {
            Recovered::new_unchecked(
                TxEnvelope::Legacy(TxLegacy { nonce, gas_price, gas_limit: 1_000_000, to, ..Default::default() }),
                golden_touch_address,
            )
        };
        assert!(taiko_evm.transact(&tx(nonce - 1, 0, TxKind::Call(Address::ZERO))).is_err());
        assert!(taiko_evm.transact(&tx(nonce, 1, TxKind::Call(golden_touch_address))).is_err());
    }
}
