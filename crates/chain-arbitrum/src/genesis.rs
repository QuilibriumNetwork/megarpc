//! Genesis state for chains born on Nitro (Nitro v2.0.8 `arbosState.InitializeArbosState` and
//! `MakeGenesisBlock`): ArbOS's state initialized for the chain's config, its precompiles' code
//! (`INVALID`, so calls reach them), and the genesis header ArbOS's fields go in. A local dev
//! chain uses it; Arbitrum One's Nitro genesis is imported instead.

use std::collections::BTreeMap;

use alloy_consensus::{EMPTY_OMMER_ROOT_HASH, Header};
use alloy_genesis::{Genesis, GenesisAccount};
use alloy_primitives::{Address, B64, B256, Bytes, U256, address};

use crate::arbos::collections::AddressSet;
use crate::arbos::pricing::{BATCH_POSTER_ADDRESS, GETH_BLOCK_GAS_LIMIT, TX_DATA_NON_ZERO_GAS};
use crate::arbos::storage::{Move, Queue};
use crate::arbos::{ARBOS_STATE, ArbError, ArbosState, Ctx, Host, Res, Space};
use crate::spec::ArbChainSpec;

/// Nitro's local development chain id.
pub const DEV_CHAIN_ID: u64 = 412_346;
/// The dev chain's owner and funded account: the well-known first test key
/// (`0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80`).
pub const DEV_ACCOUNT: Address = address!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
pub const DEV_BALANCE: U256 = U256::from_limbs([0, 0x0000_0000_0010_0000, 0, 0]);

/// `InitialBaseFeeWei`: 0.1 gwei.
pub const INITIAL_BASE_FEE_WEI: u64 = 100_000_000;
const INITIAL_SPEED_LIMIT_PER_SECOND_V0: u64 = 1_000_000;
const INITIAL_PER_BLOCK_GAS_LIMIT_V0: u64 = 20_000_000;
const INITIAL_PRICING_INERTIA: u64 = 102;
const INITIAL_BACKLOG_TOLERANCE: u64 = 10;
const INITIAL_L1_INERTIA: u64 = 10;
const INITIAL_PER_UNIT_REWARD: u64 = 10;
const INITIAL_PRICE_PER_UNIT_WEI: u64 = 50_000_000_000;

/// The Arbitrum parameters of a chain's config that its genesis reads.
#[derive(Clone, Debug)]
pub struct NitroConfig {
    pub chain_id: u64,
    pub initial_arbos_version: u64,
    pub initial_chain_owner: Address,
    pub genesis_block_num: u64,
}

/// ArbOS's root fields and subspaces (`arbosState`).
mod layout {
    pub(super) const VERSION: u64 = 0;
    pub(super) const UPGRADE_VERSION: u64 = 1;
    pub(super) const UPGRADE_TIMESTAMP: u64 = 2;
    pub(super) const NETWORK_FEE_ACCOUNT: u64 = 3;
    pub(super) const CHAIN_ID: u64 = 4;
    pub(super) const GENESIS_BLOCK_NUM: u64 = 5;
    pub(super) const L1_PRICING: u8 = 0;
    pub(super) const RETRYABLES: u8 = 2;
    pub(super) const CHAIN_OWNERS: u8 = 4;
}

/// `InitializeArbosState`: ArbOS's state at version 1, then upgraded to the config's.
pub fn initialize_arbos_state(ctx: &mut Ctx<'_>, config: &NitroConfig) -> Res<ArbosState> {
    let root = Space::root();
    if root.u64_at(ctx, layout::VERSION)? != 0 {
        return Err(ArbError::Fatal("ArbOS state already initialized".into()));
    }
    let desired = config.initial_arbos_version;
    if desired == 0 {
        return Err(ArbError::Fatal("cannot initialize to ArbOS version 0".into()));
    }
    let owner = config.initial_chain_owner;
    root.set_u64_at(ctx, layout::VERSION, 1)?;
    root.set_u64_at(ctx, layout::UPGRADE_VERSION, 0)?;
    root.set_u64_at(ctx, layout::UPGRADE_TIMESTAMP, 0)?;
    root.set_address_at(ctx, layout::NETWORK_FEE_ACCOUNT, if desired >= 2 { owner } else { Address::ZERO })?;
    root.set_uint_at(ctx, layout::CHAIN_ID, U256::from(config.chain_id))?;
    root.set_u64_at(ctx, layout::GENESIS_BLOCK_NUM, config.genesis_block_num)?;

    let state = ArbosState::open(ctx)?;
    // L1 pricing: the batch poster table with the sequencer in it, and its starting parameters.
    let l1 = state.l1_pricing();
    AddressSet::initialize(&root.sub(&[layout::L1_PRICING]).sub(&[0]).sub(&[0]), ctx)?;
    l1.posters.add_poster(ctx, BATCH_POSTER_ADDRESS, BATCH_POSTER_ADDRESS)?;
    l1.set_pay_rewards_to(ctx, if desired >= 2 { owner } else { BATCH_POSTER_ADDRESS })?;
    l1.set_equilibration_units(ctx, U256::from(60 * TX_DATA_NON_ZERO_GAS * 100_000))?;
    l1.set_inertia(ctx, INITIAL_L1_INERTIA)?;
    l1.set_per_unit_reward(ctx, INITIAL_PER_UNIT_REWARD)?;
    l1.set_price_per_unit(ctx, U256::from(INITIAL_PRICE_PER_UNIT_WEI))?;
    // L2 pricing.
    let l2 = state.l2_pricing();
    l2.set_speed_limit(ctx, INITIAL_SPEED_LIMIT_PER_SECOND_V0)?;
    l2.set_per_block_gas_limit(ctx, INITIAL_PER_BLOCK_GAS_LIMIT_V0)?;
    l2.set_base_fee(ctx, U256::from(INITIAL_BASE_FEE_WEI))?;
    l2.set_gas_backlog(ctx, 0)?;
    l2.set_pricing_inertia(ctx, INITIAL_PRICING_INERTIA)?;
    l2.set_backlog_tolerance(ctx, INITIAL_BACKLOG_TOLERANCE)?;
    l2.set_min_base_fee(ctx, U256::from(INITIAL_BASE_FEE_WEI))?;
    // Retryables' timeout queue; the address table, outbox and blockhashes start empty.
    Queue::initialize(&root.sub(&[layout::RETRYABLES]).sub(&[0]), ctx)?;
    // The chain's owner.
    let owners = root.sub(&[layout::CHAIN_OWNERS]);
    AddressSet::initialize(&owners, ctx)?;
    AddressSet::open(owners).add(ctx, owner)?;

    let mut state = ArbosState::open(ctx)?;
    if desired > 1 {
        state.upgrade_to(ctx, desired, true)?;
    }
    Ok(state)
}

/// A host over memory, for building a genesis.
#[derive(Debug, Default)]
pub struct MemoryHost {
    pub storage: BTreeMap<B256, B256>,
    pub balances: BTreeMap<Address, U256>,
    /// Code an upgrade installed (precompiles that arrive with a version).
    pub code: BTreeMap<Address, Bytes>,
}

impl Host for MemoryHost {
    fn sload(&mut self, slot: B256) -> Res<B256> {
        Ok(self.storage.get(&slot).copied().unwrap_or_default())
    }

    fn sstore(&mut self, slot: B256, value: B256) -> Res<()> {
        if value.is_zero() {
            self.storage.remove(&slot);
        } else {
            self.storage.insert(slot, value);
        }
        Ok(())
    }

    fn balance(&mut self, address: Address) -> Res<U256> {
        Ok(self.balances.get(&address).copied().unwrap_or_default())
    }

    fn add_balance(&mut self, address: Address, amount: U256) -> Res<()> {
        *self.balances.entry(address).or_default() += amount;
        Ok(())
    }

    fn sub_balance(&mut self, address: Address, amount: U256) -> Res<()> {
        let balance = self.balances.entry(address).or_default();
        *balance = balance.checked_sub(amount).ok_or_else(|| ArbError::InsufficientBalance(address.to_string()))?;
        Ok(())
    }

    fn emit(&mut self, _address: Address, _topics: Vec<B256>, _data: Bytes) {}

    fn record_moves(&mut self, _moves: Vec<Move>) {}

    fn code(&mut self, address: Address) -> Res<Bytes> {
        Ok(self.code.get(&address).cloned().unwrap_or_default())
    }

    fn set_code(&mut self, address: Address, code: Bytes) -> Res<()> {
        self.code.insert(address, code);
        Ok(())
    }
}

/// The genesis accounts: ArbOS's state (nonce 1, so it isn't empty), its precompiles' code, and
/// `funded`.
pub fn genesis_alloc(config: &NitroConfig, funded: &[(Address, U256)]) -> Res<BTreeMap<Address, GenesisAccount>> {
    let mut host = MemoryHost::default();
    initialize_arbos_state(&mut Ctx::system(&mut host), config)?;
    let code = std::mem::take(&mut host.code);
    let mut alloc = BTreeMap::new();
    alloc.insert(
        ARBOS_STATE,
        GenesisAccount::default().with_nonce(Some(1)).with_storage(Some(host.storage.into_iter().collect())),
    );
    for (address, _) in crate::evm::precompiles::ADDRESSES {
        alloc.insert(address, GenesisAccount::default().with_code(Some(Bytes::from_static(&[0xfe]))));
    }
    // Precompiles a version brings, installed by its upgrade step.
    for (address, code) in code {
        alloc.insert(address, GenesisAccount::default().with_code(Some(code)));
    }
    for (address, balance) in funded {
        alloc.entry(*address).or_insert_with(GenesisAccount::default).balance = *balance;
    }
    Ok(alloc)
}

/// `MakeGenesisBlock`: the genesis header, ArbOS's fields in it.
pub fn genesis_header(config: &NitroConfig, parent_hash: B256, timestamp: u64, state_root: B256) -> Header {
    let mut mix = [0u8; 32];
    mix[16..24].copy_from_slice(&config.initial_arbos_version.to_be_bytes());
    Header {
        parent_hash,
        ommers_hash: EMPTY_OMMER_ROOT_HASH,
        state_root,
        number: config.genesis_block_num,
        nonce: B64::from(1u64.to_be_bytes()),
        timestamp,
        extra_data: Bytes::copy_from_slice(&[0u8; 32]),
        gas_limit: GETH_BLOCK_GAS_LIMIT,
        base_fee_per_gas: Some(INITIAL_BASE_FEE_WEI),
        difficulty: U256::from(1),
        mix_hash: B256::from(mix),
        ..Default::default()
    }
}

/// The dev chain: ArbOS 6 owned by [`DEV_ACCOUNT`], which is funded.
pub fn dev_config() -> NitroConfig {
    NitroConfig {
        chain_id: DEV_CHAIN_ID,
        initial_arbos_version: 6,
        initial_chain_owner: DEV_ACCOUNT,
        genesis_block_num: 0,
    }
}

pub fn dev_spec() -> ArbChainSpec {
    let config = dev_config();
    let alloc = genesis_alloc(&config, &[(DEV_ACCOUNT, DEV_BALANCE)]).expect("the dev genesis initializes");
    let root = reth_trie_common::root::state_root_ref_unhashed(&alloc);
    let header = genesis_header(&config, B256::ZERO, 0, root);
    let genesis = Genesis {
        config: alloy_genesis::ChainConfig { chain_id: DEV_CHAIN_ID, ..Default::default() },
        alloc,
        gas_limit: GETH_BLOCK_GAS_LIMIT,
        base_fee_per_gas: Some(u128::from(INITIAL_BASE_FEE_WEI)),
        difficulty: U256::from(1),
        nonce: 1,
        extra_data: header.extra_data.clone(),
        mix_hash: header.mix_hash,
        ..Default::default()
    };
    ArbChainSpec::nitro_born(DEV_CHAIN_ID, genesis, header)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_state_opens_at_its_version_with_its_owner() {
        let mut host = MemoryHost::default();
        let config = dev_config();
        {
            let mut ctx = Ctx::system(&mut host);
            let state = initialize_arbos_state(&mut ctx, &config).unwrap();
            assert_eq!(state.version, 6);
            assert!(state.chain_owners().is_member(&mut ctx, DEV_ACCOUNT).unwrap());
            assert_eq!(state.network_fee_account(&mut ctx).unwrap(), DEV_ACCOUNT);
            assert_eq!(state.l2_pricing().base_fee(&mut ctx).unwrap(), U256::from(INITIAL_BASE_FEE_WEI));
            assert_eq!(state.l2_pricing().speed_limit(&mut ctx).unwrap(), 7_000_000);
            assert_eq!(state.l1_pricing().per_batch_gas_cost(&mut ctx).unwrap(), 100_000);
            assert!(state.l1_pricing().posters.contains(&mut ctx, BATCH_POSTER_ADDRESS).unwrap());
            assert_eq!(state.chain_id(&mut ctx).unwrap(), U256::from(DEV_CHAIN_ID));
            assert!(initialize_arbos_state(&mut ctx, &config).is_err());
        }
        let spec = dev_spec();
        assert_eq!(crate::executor::arbos_version_of(&spec.inner.genesis_header), 6);
    }
}
