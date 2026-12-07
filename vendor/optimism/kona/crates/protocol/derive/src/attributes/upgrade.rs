//! megarpc: upgrade groups that an L1 event triggers (Celo's `CGTv2`), after celo-kona's `cgt_v2.rs`
//! (celo-org/celo-kona `main`, MIT), and the extensions a chain adds to derivation.
//!
//! An origin's receipts may trigger a group of upgrade deposits: the first L2 block of that origin
//! then carries the group after its other deposits, its gas limit grows by the group's allowance
//! and it takes no batch transactions (a batch with transactions for it is dropped with the rest
//! of its channel). The chain's implementation ([`TriggeredUpgrade`]) recognizes the event and
//! builds the group; the recovery of a block's system config subtracts the allowance again.

use crate::{
    AltDaResolver, BatchAuthConfig, BuilderError, ChainProvider, PipelineError, PipelineErrorKind,
    PipelineResult,
};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use alloy_consensus::Receipt;
use alloy_eips::BlockNumHash;
use alloy_primitives::{B256, Bytes, U256};
use kona_genesis::SystemConfig;
use kona_protocol::L2BlockInfo;
use op_alloy_consensus::{OpBlock, OpTxEnvelope};

/// A chain's L1-triggered upgrade group.
pub trait TriggeredUpgrade: core::fmt::Debug + Send + Sync {
    /// Whether the chain has the upgrade configured at all (otherwise nothing is read).
    fn configured(&self) -> bool;

    /// The amount an origin's receipts trigger the group with, if they do; an error for receipts
    /// the trigger can't be read from.
    fn trigger(&self, receipts: &[Receipt], origin: B256) -> Result<Option<U256>, String>;

    /// The group's deposits for `amount`, encoded.
    fn deposits(&self, amount: U256) -> Result<Vec<Bytes>, String>;

    /// The gas the group adds to the block's gas limit.
    fn gas_limit(&self) -> Result<u64, String>;

    /// Whether a transaction is the group's first (it marks the activation block).
    fn is_activation(&self, tx: &OpTxEnvelope) -> bool;
}

/// What a chain adds to derivation (megarpc's additions to kona).
#[derive(Debug, Clone, Default)]
pub struct DeriveExtensions {
    /// The alt-DA layer that resolves commitments (Celo's `EigenDA`).
    pub alt_da: Option<Arc<dyn AltDaResolver>>,
    /// Batch authentication by L1 events (Celo's Espresso).
    pub batch_auth: Option<BatchAuthConfig>,
    /// An L1-triggered upgrade group (Celo's `CGTv2`).
    pub upgrade: Option<Arc<dyn TriggeredUpgrade>>,
    /// Where Mantle's batches before its blob era are read from (Mantle DA, `EigenDA`'s calldata
    /// batches).
    pub mantle_da: Option<Arc<dyn crate::sources::MantleDaRetriever>>,
}

fn invalid(message: impl Into<String>) -> PipelineErrorKind {
    PipelineError::AttributesBuilder(BuilderError::Custom(message.into())).crit()
}

/// The amount the group is triggered with for the L2 block after `parent` in `epoch`: only for the
/// first L2 block of an origin whose receipts trigger it.
pub async fn triggered_amount<P: ChainProvider + Send>(
    provider: &mut P,
    upgrade: &dyn TriggeredUpgrade,
    parent: L2BlockInfo,
    epoch: BlockNumHash,
) -> PipelineResult<Option<U256>> {
    if parent.l1_origin == epoch || !upgrade.configured() {
        return Ok(None);
    }
    let header = provider.header_by_hash(epoch.hash).await.map_err(Into::into)?;
    if header.hash_slow() != epoch.hash || header.number != epoch.number {
        return Err(invalid("upgrade origin header hash or number mismatch"));
    }
    if parent.l1_origin.number.checked_add(1) != Some(epoch.number)
        || header.parent_hash != parent.l1_origin.hash
    {
        return Err(invalid("upgrade origin is not the next epoch"));
    }
    let receipts = provider.receipts_by_hash(epoch.hash).await.map_err(Into::into)?;
    upgrade.trigger(&receipts, epoch.hash).map_err(invalid)
}

/// Appends the group to an origin's first block's attributes (after every other deposit).
pub fn append_group(
    upgrade: &dyn TriggeredUpgrade,
    amount: U256,
    attributes: &mut op_alloy_rpc_types_engine::OpPayloadAttributes,
) -> PipelineResult<()> {
    let group = upgrade.deposits(amount).map_err(invalid)?;
    attributes.transactions.get_or_insert_default().extend(group);
    let gas = attributes.gas_limit.ok_or_else(|| invalid("upgrade attributes missing gas limit"))?;
    let upgrade_gas = upgrade.gas_limit().map_err(invalid)?;
    attributes.gas_limit =
        Some(gas.checked_add(upgrade_gas).ok_or_else(|| invalid("upgrade gas limit overflow"))?);
    attributes.no_tx_pool = Some(true);
    Ok(())
}

/// The system config recovered from an activation block (not the genesis): its gas limit less the
/// group's allowance.
pub fn recover_system_config(
    config: &mut SystemConfig,
    block: &OpBlock,
    genesis_number: u64,
    upgrade: Option<&dyn TriggeredUpgrade>,
) -> Result<(), String> {
    let Some(upgrade) = upgrade else { return Ok(()) };
    if block.header.number == genesis_number
        || !block.body.transactions.iter().any(|tx| upgrade.is_activation(tx))
    {
        return Ok(());
    }
    let upgrade_gas = upgrade.gas_limit()?;
    config.gas_limit = config.gas_limit.checked_sub(upgrade_gas).ok_or_else(|| {
        format!("gas limit {} below the upgrade's allowance {upgrade_gas}", config.gas_limit)
    })?;
    Ok(())
}
