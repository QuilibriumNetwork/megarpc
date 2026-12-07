//! ArbOS's state (Nitro v2.0.8 `arbos/arbosState`): fixed values at the root's first offsets
//! and seven subspaces.

use alloy_primitives::{Address, U256};

use super::collections::{AddressSet, AddressTable, Blockhashes, MerkleAccumulator};
use super::pricing::{
    INITIAL_PER_BATCH_GAS_COST_V6, INITIAL_PER_BLOCK_GAS_LIMIT_V6, INITIAL_SPEED_LIMIT_PER_SECOND_V6, L1Pricing,
    L2Pricing,
};
use super::retryables::Retryables;
use super::storage::{ArbError, Ctx, Res, Space};

const VERSION: u64 = 0;
const UPGRADE_VERSION: u64 = 1;
const UPGRADE_TIMESTAMP: u64 = 2;
const NETWORK_FEE_ACCOUNT: u64 = 3;
const CHAIN_ID: u64 = 4;
const GENESIS_BLOCK_NUM: u64 = 5;
const INFRA_FEE_ACCOUNT: u64 = 6;
/// ArbOS ≥ 20: the brotli level transactions' L1 data is priced at, set to 1 by the upgrade to
/// ArbOS 20 (0 → 1 across block 190,301,731).
const BROTLI_COMPRESSION_LEVEL: u64 = 7;
/// ArbOS 41 on: when native-token management starts (Unix seconds; 0 for never).
const NATIVE_TOKEN_ENABLED_FROM: u64 = 8;
/// ArbOS 60 on: when adding transaction filterers may start (0 for never), where filtered funds go
/// (zero for the network fee account), and whether sequencer blocks collect tips.
const TRANSACTION_FILTERING_FROM: u64 = 9;
const FILTERED_FUNDS_RECIPIENT: u64 = 10;
const COLLECT_TIPS: u64 = 11;

/// What the upgrade to ArbOS 50 sets the per-transaction gas limit to.
const ARBOS_50_PER_TX_GAS_LIMIT: u64 = 32_000_000;

/// What the upgrade to ArbOS 11 sets the per-batch gas cost to.
const ARBOS_11_PER_BATCH_GAS_COST: i64 = 210_000;

const L1_PRICING: u8 = 0;
const L2_PRICING: u8 = 1;
const RETRYABLES: u8 = 2;
const ADDRESS_TABLE: u8 = 3;
const CHAIN_OWNERS: u8 = 4;
const SEND_MERKLE: u8 = 5;
const BLOCKHASHES: u8 = 6;
/// Subspace 7 is ArbOS's chain config, 8 Stylus's programs.
/// ArbOS 40 on: a word of feature bits (bit 0: EIP-7623's calldata floor).
const FEATURES: u8 = 9;
/// ArbOS 41 on: who may mint and burn the native token.
const NATIVE_TOKEN_OWNERS: u8 = 10;
/// ArbOS 60 on: who may list transactions to filter.
const TRANSACTION_FILTERERS: u8 = 11;

/// ArbOS 60 on: the account whose storage lists filtered transactions, given nonce 1 whenever ArbOS
/// opens its state from 60.
pub const FILTERED_TRANSACTIONS_ADDRESS: Address =
    alloy_primitives::address!("0xA4B0500000000000000000000000000000000001");

/// The EIP-2935 history-storage account and its Arbitrum code (the geth fork's
/// `HistoryStorageCodeArbitrum`, LGPL-3.0): ArbSys's L2 block number in place of NUMBER and a
/// window of 393,168 blocks.
pub const HISTORY_STORAGE_ADDRESS: Address = alloy_primitives::address!("0x0000F90827F1C53a10cb7A02335B175320002935");
pub const HISTORY_STORAGE_CODE: &[u8] = &alloy_primitives::hex!(
    "3373fffffffffffffffffffffffffffffffffffffffe1460605760203603605c575f3563a3b1b31d5f5260205f6004601c60645afa15605c575f51600181038211605c57816205ffd0910311605c576205ffd09006545f5260205ff35b5f5ffd5b5f356205ffd0600163a3b1b31d5f5260205f6004601c60645afa15605c575f5103065500"
);

/// The newest ArbOS version this implementation knows.
pub const MAX_ARBOS_VERSION: u64 = 61;

/// A transaction hash's entry in the filtered-transaction list.
pub fn filtered_slot(tx_hash: alloy_primitives::B256) -> alloy_primitives::B256 {
    let mut slot = alloy_primitives::keccak256(&tx_hash[..31]).0;
    slot[31] = tx_hash[31];
    alloy_primitives::B256::from(slot)
}

/// ArbOS's state, opened at a version.
#[derive(Debug, Clone)]
pub struct ArbosState {
    pub version: u64,
    root: Space,
}

impl ArbosState {
    pub fn open(ctx: &mut Ctx<'_>) -> Res<Self> {
        let root = Space::root();
        let version = root.u64_at(ctx, VERSION)?;
        if version == 0 {
            return Err(ArbError::Fatal("ArbOS uninitialized".into()));
        }
        Ok(Self { version, root })
    }

    pub fn l1_pricing(&self) -> L1Pricing {
        L1Pricing::open(self.root.sub(&[L1_PRICING]))
    }

    pub fn l2_pricing(&self) -> L2Pricing {
        L2Pricing { space: self.root.sub(&[L2_PRICING]) }
    }

    pub fn retryables(&self) -> Retryables {
        Retryables::open(self.root.sub(&[RETRYABLES]), self.version)
    }

    pub fn address_table(&self) -> AddressTable {
        AddressTable::open(self.root.sub(&[ADDRESS_TABLE]))
    }

    pub fn chain_owners(&self) -> AddressSet {
        AddressSet::open(self.root.sub(&[CHAIN_OWNERS]))
    }

    pub fn send_merkle(&self) -> MerkleAccumulator {
        MerkleAccumulator::open(self.root.sub(&[SEND_MERKLE]))
    }

    /// Stylus's programs (ArbOS 30 on).
    pub fn programs(&self) -> super::programs::Programs {
        super::programs::Programs::open(&self.root)
    }

    pub fn blockhashes(&self) -> Blockhashes {
        Blockhashes::open(self.root.sub(&[BLOCKHASHES]))
    }

    /// ArbOS 41 on: who may mint and burn the native token (`ArbNativeTokenManager`).
    pub fn native_token_owners(&self) -> AddressSet {
        AddressSet::open(self.root.sub(&[NATIVE_TOKEN_OWNERS]))
    }

    pub fn native_token_enabled_from(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.root.u64_at(ctx, NATIVE_TOKEN_ENABLED_FROM)
    }

    pub fn set_native_token_enabled_from(&self, ctx: &mut Ctx<'_>, timestamp: u64) -> Res<()> {
        self.root.set_u64_at(ctx, NATIVE_TOKEN_ENABLED_FROM, timestamp)
    }

    /// ArbOS 40 on: the feature bits (one storage read).
    pub fn features(&self, ctx: &mut Ctx<'_>) -> Res<U256> {
        self.root.sub(&[FEATURES]).uint_at(ctx, 0)
    }

    pub fn set_features(&self, ctx: &mut Ctx<'_>, features: U256) -> Res<()> {
        self.root.sub(&[FEATURES]).set_uint_at(ctx, 0, features)
    }

    /// ArbOS 60 on: who may list transactions to filter.
    pub fn transaction_filterers(&self) -> AddressSet {
        AddressSet::open(self.root.sub(&[TRANSACTION_FILTERERS]))
    }

    pub fn transaction_filtering_from(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.root.u64_at(ctx, TRANSACTION_FILTERING_FROM)
    }

    pub fn set_transaction_filtering_from(&self, ctx: &mut Ctx<'_>, timestamp: u64) -> Res<()> {
        self.root.set_u64_at(ctx, TRANSACTION_FILTERING_FROM, timestamp)
    }

    /// The filtered-funds recipient as stored (zero when unset).
    pub fn filtered_funds_recipient(&self, ctx: &mut Ctx<'_>) -> Res<Address> {
        self.root.address_at(ctx, FILTERED_FUNDS_RECIPIENT)
    }

    pub fn set_filtered_funds_recipient(&self, ctx: &mut Ctx<'_>, recipient: Address) -> Res<()> {
        self.root.set_address_at(ctx, FILTERED_FUNDS_RECIPIENT, recipient)
    }

    /// Where a filtered transaction's funds go: the recipient, or the network fee account.
    pub fn effective_filtered_funds_recipient(&self, ctx: &mut Ctx<'_>) -> Res<Address> {
        match self.filtered_funds_recipient(ctx)? {
            Address::ZERO => self.network_fee_account(ctx),
            recipient => Ok(recipient),
        }
    }

    /// The owner's tip switch (root offset 11), set or not.
    pub fn collect_tips_set(&self, ctx: &mut Ctx<'_>) -> Res<bool> {
        Ok(self.root.u64_at(ctx, COLLECT_TIPS)? != 0)
    }

    pub fn set_collect_tips(&self, ctx: &mut Ctx<'_>, on: bool) -> Res<()> {
        self.root.set_u64_at(ctx, COLLECT_TIPS, u64::from(on))
    }

    /// Whether a block whose coinbase is `coinbase` collects tips now: a sequencer block from ArbOS
    /// 60 with the switch on (ArbOS 9's sequencer blocks did too).
    pub fn collects_tips(&self, ctx: &mut Ctx<'_>, coinbase: Address) -> Res<bool> {
        let sequencer = coinbase == super::pricing::BATCH_POSTER_ADDRESS;
        Ok(match self.version {
            9 => sequencer,
            v if v >= 60 => sequencer && self.collect_tips_set(ctx)?,
            _ => false,
        })
    }

    /// Whether `tx_hash` is on the filtered-transaction list: never below ArbOS 60.
    pub fn is_filtered(&self, ctx: &mut Ctx<'_>, tx_hash: alloy_primitives::B256) -> Res<bool> {
        if self.version < 60 {
            return Ok(false);
        }
        let value = ctx.host.account_sload(FILTERED_TRANSACTIONS_ADDRESS, filtered_slot(tx_hash))?;
        Ok(value == alloy_primitives::B256::with_last_byte(1))
    }

    /// Whether EIP-7623's calldata floor is on: bit 0 of the features, from ArbOS 40.
    pub fn calldata_price_increase(&self, ctx: &mut Ctx<'_>) -> Res<bool> {
        Ok(self.version >= 40 && self.features(ctx)?.bit(0))
    }

    pub fn network_fee_account(&self, ctx: &mut Ctx<'_>) -> Res<Address> {
        self.root.address_at(ctx, NETWORK_FEE_ACCOUNT)
    }

    pub fn set_network_fee_account(&self, ctx: &mut Ctx<'_>, account: Address) -> Res<()> {
        self.root.set_address_at(ctx, NETWORK_FEE_ACCOUNT, account)
    }

    pub fn infra_fee_account(&self, ctx: &mut Ctx<'_>) -> Res<Address> {
        self.root.address_at(ctx, INFRA_FEE_ACCOUNT)
    }

    pub fn set_infra_fee_account(&self, ctx: &mut Ctx<'_>, account: Address) -> Res<()> {
        self.root.set_address_at(ctx, INFRA_FEE_ACCOUNT, account)
    }

    /// The level poster costs compress at: ArbOS's setting from 20, 0 before.
    pub fn brotli_compression_level(&self, ctx: &mut Ctx<'_>) -> Res<u32> {
        if self.version < 20 {
            return Ok(0);
        }
        Ok(u32::try_from(self.root.u64_at(ctx, BROTLI_COMPRESSION_LEVEL)?).unwrap_or(u32::MAX))
    }

    pub fn set_brotli_compression_level(&self, ctx: &mut Ctx<'_>, level: u64) -> Res<()> {
        self.root.set_u64_at(ctx, BROTLI_COMPRESSION_LEVEL, level)
    }

    pub fn chain_id(&self, ctx: &mut Ctx<'_>) -> Res<U256> {
        self.root.uint_at(ctx, CHAIN_ID)
    }

    pub fn genesis_block_num(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.root.u64_at(ctx, GENESIS_BLOCK_NUM)
    }

    pub fn upgrade(&self, ctx: &mut Ctx<'_>) -> Res<(u64, u64)> {
        Ok((self.root.u64_at(ctx, UPGRADE_VERSION)?, self.root.u64_at(ctx, UPGRADE_TIMESTAMP)?))
    }

    pub fn schedule_upgrade(&self, ctx: &mut Ctx<'_>, version: u64, timestamp: u64) -> Res<()> {
        self.root.set_u64_at(ctx, UPGRADE_VERSION, version)?;
        self.root.set_u64_at(ctx, UPGRADE_TIMESTAMP, timestamp)
    }

    /// `UpgradeArbosVersionIfNecessary`, at each block's start.
    pub fn upgrade_if_necessary(&mut self, ctx: &mut Ctx<'_>, now: u64) -> Res<()> {
        let (to, at) = self.upgrade(ctx)?;
        if self.version < to && now >= at {
            self.upgrade_to(ctx, to, false)?;
        }
        Ok(())
    }

    /// `UpgradeArbosVersion`: each version's state changes in turn.
    pub fn upgrade_to(&mut self, ctx: &mut Ctx<'_>, to: u64, first_time: bool) -> Res<()> {
        while self.version < to {
            match self.version {
                1 => self.l1_pricing().set_last_surplus(ctx, alloy_primitives::I256::ZERO, 1)?,
                2 => {
                    self.l1_pricing().set_per_batch_gas_cost(ctx, 0)?;
                    self.l1_pricing().set_amortized_cost_cap_bips(ctx, u64::MAX)?;
                }
                3..=8 => {}
                // The pool's balance becomes its fees.
                9 => {
                    let pool = ctx.host.balance(super::pricing::L1_PRICER_FUNDS_POOL_ADDRESS)?;
                    self.l1_pricing().set_l1_fees_available(ctx, pool)?;
                }
                // The per-batch gas cost becomes 210,000 and the chain owners list is emptied, its
                // index left as it was.
                10 => {
                    self.l1_pricing().set_per_batch_gas_cost(ctx, ARBOS_11_PER_BATCH_GAS_COST)?;
                    self.chain_owners().clear_list(ctx)?;
                }
                // Arbitrum One went from 11 to 20 at once; the brotli level becomes 1.
                11..=18 => {}
                19 => self.set_brotli_compression_level(ctx, 1)?,
                20..=28 => {}
                // The step to 30: Stylus's state.
                29 => self.programs().upgrade(ctx, 30)?,
                30 => self.programs().upgrade(ctx, 31)?,
                31..=38 => {}
                // The step to 40: the EIP-2935 history account, and the max WASM size becomes a
                // stored Stylus parameter.
                39 => {
                    ctx.host.set_nonce(HISTORY_STORAGE_ADDRESS, 1)?;
                    ctx.host.set_code(
                        HISTORY_STORAGE_ADDRESS,
                        alloy_primitives::Bytes::from_static(HISTORY_STORAGE_CODE),
                    )?;
                    self.programs().upgrade(ctx, 40)?;
                }
                40..=48 | 51..=57 => {}
                // The step to 50: Stylus's parameters, then the per-transaction gas limit.
                49 => {
                    self.programs().upgrade(ctx, 50)?;
                    self.l2_pricing().set_per_tx_gas_limit(ctx, ARBOS_50_PER_TX_GAS_LIMIT)?;
                }
                50 | 60 => {}
                // The steps to 59 and 60: Stylus's parameters, and from 60 the transaction
                // filterers' set (its size written, zero).
                58 => self.programs().upgrade(ctx, 59)?,
                59 => {
                    self.programs().upgrade(ctx, 60)?;
                    AddressSet::initialize(&self.root.sub(&[TRANSACTION_FILTERERS]), ctx)?;
                }
                v => {
                    return Err(ArbError::Fatal(format!(
                        "ArbOS {v} → {} isn't implemented yet (from Nitro v2.0.9 once it is Apache-2.0)",
                        v + 1
                    )));
                }
            }
            self.version += 1;
            // The precompiles that arrive with this version get INVALID as their code, so calls
            // reach them.
            for &address in crate::precompiles::arriving_at(self.version) {
                ctx.host.set_code(address, alloy_primitives::Bytes::from_static(&[0xfe]))?;
            }
        }
        if first_time && to >= 6 {
            self.l1_pricing().set_per_batch_gas_cost(ctx, INITIAL_PER_BATCH_GAS_COST_V6)?;
            self.l1_pricing()
                .set_equilibration_units(ctx, U256::from(super::pricing::TX_DATA_NON_ZERO_GAS * 10_000_000))?;
            self.l2_pricing().set_speed_limit(ctx, INITIAL_SPEED_LIMIT_PER_SECOND_V6)?;
            self.l2_pricing().set_per_block_gas_limit(ctx, INITIAL_PER_BLOCK_GAS_LIMIT_V6)?;
        }
        self.root.set_u64_at(ctx, VERSION, self.version)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{b256, keccak256};

    use super::*;

    #[test]
    fn arbos_40_and_41_state_layout() {
        assert_eq!(HISTORY_STORAGE_CODE.len(), 133);
        assert_eq!(
            keccak256(HISTORY_STORAGE_CODE),
            b256!("0xceef1f6ad6c0cb7eb8fb15678abf11da3ce0d3a7c7106aa900c5930e556a43ff")
        );
        let root = Space::root();
        assert_eq!(
            root.offset(NATIVE_TOKEN_ENABLED_FROM),
            b256!("0x15fed0451499512d95f3ec5a41c878b9de55f21878b5b4e190d4667ec709b408")
        );
        assert_eq!(
            root.sub(&[FEATURES]).offset(0),
            b256!("0xefc8dd7022cc6868c21a903d9f02794bd02dbc621457d359f75e9f68bc7b1100")
        );
        let owners = root.sub(&[NATIVE_TOKEN_OWNERS]);
        assert_eq!(owners.offset(0), b256!("0x23a75394800fe3109c38dbafb88ebedb71e631a6ede000a9bf894836f5a4af00"));
    }
}
