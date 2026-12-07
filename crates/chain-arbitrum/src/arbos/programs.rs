//! Stylus's ArbOS state (ArbOS 30 on): the programs space, root subspace 8, with the parameter
//! word, each program's entry and module hash by code hash, the data pricer, the cache managers and
//! the activation gas; and the shared rules over them.

use alloy_primitives::{Address, B256, U256};

use super::collections::AddressSet;
use super::storage::{Ctx, Res, Space, word};

/// The programs space's id under ArbOS's root.
pub const PROGRAMS: u8 = 8;
const PARAMS: u8 = 0;
const ENTRIES: u8 = 1;
const MODULE_HASHES: u8 = 2;
const DATA_PRICER: u8 = 3;
const CACHE_MANAGERS: u8 = 4;
const ACTIVATION_GAS: u8 = 5;

/// Arbitrum's start (Unix seconds): times are kept as hours since it.
pub const ARBITRUM_START_TIME: u64 = 1_421_388_000;
/// The page ramp `ArbWasm.pageRamp()` reports: a constant, not stored.
pub const PAGE_RAMP: u64 = 620_674_314;
/// The flat charge for reading the parameter word in a metered context.
pub const PARAMS_READ_GAS: u64 = 100;
/// The fixed part of an activation.
pub const ACTIVATION_FIXED_GAS: u64 = 1_659_168;
/// Maximum decompressed WASM below ArbOS 40 (afterwards a parameter).
pub const MAX_WASM_SIZE_BEFORE_40: u32 = 131_072;

/// The Stylus parameters, packed big-endian into the params space's slot 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StylusParams {
    pub version: u16,
    /// Ink a gas buys (24 bits).
    pub ink_price: u32,
    pub max_stack_depth: u32,
    pub free_pages: u16,
    pub page_gas: u16,
    pub page_limit: u16,
    /// In units of 128 gas.
    pub min_init_gas: u8,
    /// In units of 32 gas.
    pub min_cached_init_gas: u8,
    /// In units of 2%.
    pub init_cost_scalar: u8,
    /// In units of 2%.
    pub cached_cost_scalar: u8,
    pub expiry_days: u16,
    pub keepalive_days: u16,
    /// The recent-programs cache's capacity.
    pub block_cache_size: u16,
    /// Decompressed bytes: stored from ArbOS 40, 131,072 before.
    pub max_wasm_size: u32,
    /// Stored from ArbOS 60, 0 before.
    pub max_fragment_count: u8,
}

impl StylusParams {
    /// What the step to ArbOS 30 writes.
    pub const fn initial() -> Self {
        Self {
            version: 1,
            ink_price: 10_000,
            max_stack_depth: 262_144,
            free_pages: 2,
            page_gas: 1_000,
            page_limit: 128,
            min_init_gas: 72,
            min_cached_init_gas: 11,
            init_cost_scalar: 50,
            cached_cost_scalar: 50,
            expiry_days: 365,
            keepalive_days: 31,
            block_cache_size: 32,
            max_wasm_size: MAX_WASM_SIZE_BEFORE_40,
            max_fragment_count: 0,
        }
    }

    /// The word as ArbOS at version `arbos` reads it.
    pub fn decode(word: B256, arbos: u64) -> Self {
        let b = word.0;
        let be = |range: std::ops::Range<usize>| b[range].iter().fold(0u64, |acc, x| (acc << 8) | u64::from(*x));
        Self {
            version: be(0..2) as u16,
            ink_price: be(2..5) as u32,
            max_stack_depth: be(5..9) as u32,
            free_pages: be(9..11) as u16,
            page_gas: be(11..13) as u16,
            page_limit: be(13..15) as u16,
            min_init_gas: b[15],
            min_cached_init_gas: b[16],
            init_cost_scalar: b[17],
            cached_cost_scalar: b[18],
            expiry_days: be(19..21) as u16,
            keepalive_days: be(21..23) as u16,
            block_cache_size: be(23..25) as u16,
            max_wasm_size: if arbos >= 40 { be(25..29) as u32 } else { MAX_WASM_SIZE_BEFORE_40 },
            max_fragment_count: if arbos >= 60 { b[29] } else { 0 },
        }
    }

    /// The word ArbOS at version `arbos` writes: 25 bytes below 40, 29 to 59, 30 from 60.
    pub fn encode(&self, arbos: u64) -> B256 {
        let mut b = [0u8; 32];
        b[0..2].copy_from_slice(&self.version.to_be_bytes());
        b[2..5].copy_from_slice(&self.ink_price.to_be_bytes()[1..]);
        b[5..9].copy_from_slice(&self.max_stack_depth.to_be_bytes());
        b[9..11].copy_from_slice(&self.free_pages.to_be_bytes());
        b[11..13].copy_from_slice(&self.page_gas.to_be_bytes());
        b[13..15].copy_from_slice(&self.page_limit.to_be_bytes());
        b[15] = self.min_init_gas;
        b[16] = self.min_cached_init_gas;
        b[17] = self.init_cost_scalar;
        b[18] = self.cached_cost_scalar;
        b[19..21].copy_from_slice(&self.expiry_days.to_be_bytes());
        b[21..23].copy_from_slice(&self.keepalive_days.to_be_bytes());
        b[23..25].copy_from_slice(&self.block_cache_size.to_be_bytes());
        if arbos >= 40 {
            b[25..29].copy_from_slice(&self.max_wasm_size.to_be_bytes());
        }
        if arbos >= 60 {
            b[29] = self.max_fragment_count;
        }
        B256::from(b)
    }

    /// A program's init gas, uncached.
    pub fn init_gas(&self, entry: &ProgramEntry) -> u64 {
        let scaled = u64::from(entry.init_cost).saturating_mul(u64::from(self.init_cost_scalar) * 2);
        (u64::from(self.min_init_gas) * 128).saturating_add(scaled.div_ceil(100))
    }

    /// A program's init gas when cached.
    pub fn cached_gas(&self, entry: &ProgramEntry) -> u64 {
        let scaled = u64::from(entry.cached_init_cost).saturating_mul(u64::from(self.cached_cost_scalar) * 2);
        (u64::from(self.min_cached_init_gas) * 32).saturating_add(scaled.div_ceil(100))
    }
}

/// A program's entry, by code hash.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProgramEntry {
    /// The Stylus version it was activated with; 0 for never.
    pub version: u16,
    pub init_cost: u16,
    pub cached_init_cost: u16,
    /// WASM pages.
    pub footprint: u16,
    /// Whole hours since Arbitrum's start (24 bits).
    pub activated_at: u32,
    /// KiB, rounded up (24 bits).
    pub asm_kb: u32,
    pub cached: bool,
}

impl ProgramEntry {
    pub fn decode(word: B256) -> Self {
        let b = word.0;
        let be = |range: std::ops::Range<usize>| b[range].iter().fold(0u32, |acc, x| (acc << 8) | u32::from(*x));
        Self {
            version: be(0..2) as u16,
            init_cost: be(2..4) as u16,
            cached_init_cost: be(4..6) as u16,
            footprint: be(6..8) as u16,
            activated_at: be(8..11),
            asm_kb: be(11..14),
            cached: b[14] != 0,
        }
    }

    pub fn encode(&self) -> B256 {
        let mut b = [0u8; 32];
        b[0..2].copy_from_slice(&self.version.to_be_bytes());
        b[2..4].copy_from_slice(&self.init_cost.to_be_bytes());
        b[4..6].copy_from_slice(&self.cached_init_cost.to_be_bytes());
        b[6..8].copy_from_slice(&self.footprint.to_be_bytes());
        b[8..11].copy_from_slice(&self.activated_at.to_be_bytes()[1..]);
        b[11..14].copy_from_slice(&self.asm_kb.to_be_bytes()[1..]);
        b[14] = u8::from(self.cached);
        B256::from(b)
    }

    /// Seconds since its activation.
    pub fn age(&self, now: u64) -> u64 {
        now.saturating_sub(ARBITRUM_START_TIME + 3_600 * u64::from(self.activated_at))
    }

    /// Whether it has expired: strictly older than the expiry.
    pub fn expired(&self, now: u64, params: &StylusParams) -> bool {
        self.age(now) > u64::from(params.expiry_days) * 86_400
    }
}

/// Hours since Arbitrum's start time.
pub fn hours(now: u64) -> u32 {
    (now.saturating_sub(ARBITRUM_START_TIME) / 3_600) as u32
}

/// Why a program can't run: the ArbWasm errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inactive {
    NotActivated,
    NeedsUpgrade { version: u16, stylus_version: u16 },
    Expired { age: u64 },
}

/// Whether `entry` is an active program under `params` at `now`.
pub fn check_active(entry: &ProgramEntry, params: &StylusParams, now: u64) -> Result<(), Inactive> {
    if entry.version == 0 {
        return Err(Inactive::NotActivated);
    }
    if entry.version != params.version {
        return Err(Inactive::NeedsUpgrade { version: entry.version, stylus_version: params.version });
    }
    if entry.expired(now, params) {
        return Err(Inactive::Expired { age: entry.age(now) });
    }
    Ok(())
}

/// The programs space.
#[derive(Clone, Debug)]
pub struct Programs {
    space: Space,
}

impl Programs {
    pub fn open(root: &Space) -> Self {
        Self { space: root.sub(&[PROGRAMS]) }
    }

    fn params_slot(&self) -> B256 {
        self.space.sub(&[PARAMS]).offset(0)
    }

    /// The parameters, at a flat 100 gas when metered.
    pub fn params(&self, ctx: &mut Ctx<'_>, arbos: u64) -> Res<StylusParams> {
        ctx.burner.burn(PARAMS_READ_GAS)?;
        let word = ctx.host.sload(self.params_slot())?;
        Ok(StylusParams::decode(word, arbos))
    }

    /// Writes the parameters for version `arbos`'s layout (one write).
    pub fn set_params(&self, ctx: &mut Ctx<'_>, params: &StylusParams, arbos: u64) -> Res<()> {
        ctx.write(self.params_slot(), params.encode(arbos))
    }

    pub fn entry(&self, ctx: &mut Ctx<'_>, codehash: B256) -> Res<ProgramEntry> {
        Ok(ProgramEntry::decode(self.space.sub(&[ENTRIES]).get(ctx, codehash)?))
    }

    pub fn set_entry(&self, ctx: &mut Ctx<'_>, codehash: B256, entry: &ProgramEntry) -> Res<()> {
        self.space.sub(&[ENTRIES]).set(ctx, codehash, entry.encode())
    }

    pub fn module_hash(&self, ctx: &mut Ctx<'_>, codehash: B256) -> Res<B256> {
        self.space.sub(&[MODULE_HASHES]).get(ctx, codehash)
    }

    pub fn set_module_hash(&self, ctx: &mut Ctx<'_>, codehash: B256, module_hash: B256) -> Res<()> {
        self.space.sub(&[MODULE_HASHES]).set(ctx, codehash, module_hash)
    }

    pub fn data_pricer(&self) -> DataPricer {
        DataPricer { space: self.space.sub(&[DATA_PRICER]) }
    }

    pub fn cache_managers(&self) -> AddressSet {
        AddressSet::open(self.space.sub(&[CACHE_MANAGERS]))
    }

    /// The activation gas: read only from ArbOS 59, 0 before.
    pub fn activation_gas(&self, ctx: &mut Ctx<'_>, arbos: u64) -> Res<u64> {
        if arbos < 59 {
            return Ok(0);
        }
        self.space.sub(&[ACTIVATION_GAS]).u64_at(ctx, 0)
    }

    pub fn set_activation_gas(&self, ctx: &mut Ctx<'_>, gas: u64) -> Res<()> {
        self.space.sub(&[ACTIVATION_GAS]).set_u64_at(ctx, 0, gas)
    }

    /// The step to ArbOS 30: the parameters, the data pricer and an empty cache-manager set. (The
    /// upgrade installs 0x71's and 0x72's code itself.)
    pub fn initialize(&self, ctx: &mut Ctx<'_>) -> Res<()> {
        self.set_params(ctx, &StylusParams::initial(), 30)?;
        self.data_pricer().initialize(ctx)?;
        AddressSet::initialize(&self.space.sub(&[CACHE_MANAGERS]), ctx)
    }

    /// The Stylus side of the upgrade step to ArbOS `to`; unmetered.
    pub fn upgrade(&self, ctx: &mut Ctx<'_>, to: u64) -> Res<()> {
        let require = |params: &StylusParams, version: u16| {
            if params.version == version {
                Ok(())
            } else {
                Err(super::ArbError::Fatal(format!(
                    "the upgrade to ArbOS {to} wants Stylus version {version}, not {}",
                    params.version
                )))
            }
        };
        match to {
            30 => self.initialize(ctx)?,
            31 => {
                let mut params = self.params(ctx, 30)?;
                require(&params, 1)?;
                params.version = 2;
                params.min_init_gas = 69;
                self.set_params(ctx, &params, 31)?;
            }
            40 => {
                let mut params = self.params(ctx, 39)?;
                require(&params, 2)?;
                params.max_wasm_size = MAX_WASM_SIZE_BEFORE_40;
                self.set_params(ctx, &params, 40)?;
            }
            50 => {
                let mut params = self.params(ctx, 49)?;
                params.max_stack_depth = params.max_stack_depth.min(22_000);
                self.set_params(ctx, &params, 50)?;
            }
            59 => {
                let mut params = self.params(ctx, 58)?;
                require(&params, 2)?;
                params.version = 3;
                self.set_params(ctx, &params, 59)?;
            }
            60 => {
                let mut params = self.params(ctx, 59)?;
                params.max_wasm_size = 262_144;
                params.max_fragment_count = 4;
                self.set_params(ctx, &params, 60)?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// The data pricer: five slots of right-aligned integers.
#[derive(Clone, Debug)]
pub struct DataPricer {
    space: Space,
}

const DEMAND: u64 = 0;
const BYTES_PER_SECOND: u64 = 1;
const LAST_UPDATE_TIME: u64 = 2;
const MIN_PRICE: u64 = 3;
const INERTIA: u64 = 4;

impl DataPricer {
    fn initialize(&self, ctx: &mut Ctx<'_>) -> Res<()> {
        self.space.set_u64_at(ctx, DEMAND, 0)?;
        self.space.set_u64_at(ctx, BYTES_PER_SECOND, 34_865)?;
        self.space.set_u64_at(ctx, LAST_UPDATE_TIME, ARBITRUM_START_TIME)?;
        self.space.set_u64_at(ctx, MIN_PRICE, 82_928_201)?;
        self.space.set_u64_at(ctx, INERTIA, 21_360_419)
    }

    /// The data fee for `bytes` at `now`, its demand updated: reads, then the writes.
    pub fn update(&self, ctx: &mut Ctx<'_>, bytes: u32, now: u64) -> Res<U256> {
        let demand = self.space.u64_at(ctx, DEMAND)?;
        let bytes_per_second = self.space.u64_at(ctx, BYTES_PER_SECOND)?;
        let last = self.space.u64_at(ctx, LAST_UPDATE_TIME)?;
        let min_price = self.space.u64_at(ctx, MIN_PRICE)?;
        let inertia = self.space.u64_at(ctx, INERTIA)?;
        let (fee, new_demand) = data_fee(demand, bytes_per_second, last, min_price, inertia, bytes, now);
        self.space.set_u64_at(ctx, DEMAND, new_demand)?;
        self.space.set_u64_at(ctx, LAST_UPDATE_TIME, now)?;
        Ok(U256::from(fee))
    }
}

const M32: u64 = u32::MAX as u64;

/// The data pricer's fee and the demand it leaves.
pub fn data_fee(
    demand: u64,
    bytes_per_second: u64,
    last: u64,
    min_price: u64,
    inertia: u64,
    bytes: u32,
    now: u64,
) -> (u64, u64) {
    let elapsed = now.wrapping_sub(last).min(M32);
    let worked_off = bytes_per_second.saturating_mul(elapsed).min(M32);
    let new_demand = (demand.saturating_sub(worked_off) + u64::from(bytes)).min(M32);
    let x = (10_000u128 * u128::from(new_demand) / u128::from(inertia.max(1))) as u64;
    let price = (u128::from(min_price) * u128::from(exp_approx(x))).min(u128::from(u64::MAX)) as u64;
    let fee = (u128::from(price / 10_000) * u128::from(bytes)).min(u128::from(u64::MAX)) as u64;
    (fee, new_demand)
}

/// A 12-term series for e^(x / 10,000), times 10,000.
pub fn exp_approx(x: u64) -> u64 {
    const B: u64 = 10_000;
    let mut r = B + x / 12;
    for i in (1..=11u64).rev() {
        let product = (u128::from(r) * u128::from(x)).min(u128::from(u64::MAX)) as u64;
        r = B + product / (i * B);
    }
    r.min(i64::MAX as u64)
}

/// The memory charge's exponential table, `X(0..=128)`.
const MEMORY_EXPONENTS: [u64; 129] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 3, 3, 4, 5, 5, 6, 7, 8, 9, 11, 12, 14, 17, 19, 22, 25, 29, 33, 38, 43, 50, 57, 65, 75,
    85, 98, 112, 128, 147, 168, 193, 221, 253, 289, 331, 379, 434, 497, 569, 651, 745, 853, 976, 1117, 1279, 1463,
    1675, 1917, 2194, 2511, 2874, 3290, 3765, 4309, 4932, 5645, 6461, 7395, 8464, 9687, 11087, 12689, 14523, 16621,
    19024, 21773, 24919, 28521, 32642, 37359, 42758, 48938, 56010, 64104, 73368, 83971, 96106, 109994, 125890, 144082,
    164904, 188735, 216010, 247226, 282953, 323844, 370643, 424206, 485509, 555672, 635973, 727880, 833067, 953456,
    1091243, 1248941, 1429429, 1636000, 1872423, 2143012, 2452704, 2807151, 3212820, 3677113, 4208502, 4816684,
    5512756, 6309419, 7221210, 8264766, 9459129, 10826093, 12390601, 14181199, 16230562, 18576084, 21260563, 24332984,
    27849408, 31873999,
];

fn memory_exponent(pages: u16) -> u64 {
    MEMORY_EXPONENTS.get(usize::from(pages)).copied().unwrap_or(u64::MAX)
}

/// The gas for opening `pages` more with `open` open and `ever` the transaction's peak, and the new
/// open count and peak.
pub fn memory_charge(params: &StylusParams, open: u16, ever: u16, pages: u16) -> (u64, u16, u16) {
    let new_open = open.saturating_add(pages);
    let new_ever = ever.max(new_open);
    if new_ever <= params.free_pages {
        return (0, new_open, new_ever);
    }
    let above = |n: u16| n.saturating_sub(params.free_pages);
    let added = u128::from(above(new_open) - above(open));
    let exponential = u128::from(memory_exponent(new_ever).wrapping_sub(memory_exponent(ever)));
    let cost = (u128::from(params.page_gas) * added + exponential).min(u128::from(u64::MAX)) as u64;
    (cost, new_open, new_ever)
}

/// The left-padded address key of a set or map.
pub fn address_key(address: Address) -> B256 {
    address.into_word()
}

/// A whole-word u64.
pub fn u64_word(v: u64) -> B256 {
    word(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::b256;

    #[test]
    fn the_parameter_words_decode_as_on_arbitrum_one() {
        let at_31 = b256!("0x000200271000040000000203e80080450b3232016d001f002000000000000000");
        let p = StylusParams::decode(at_31, 31);
        assert_eq!(
            (p.version, p.ink_price, p.max_stack_depth, p.min_init_gas, p.max_wasm_size),
            (2, 10_000, 262_144, 69, 131_072)
        );
        assert_eq!(p.encode(31), at_31);
        let mut initial = StylusParams::initial();
        initial.version = 2;
        initial.min_init_gas = 69;
        assert_eq!(initial.encode(31), at_31, "the steps to 30 and 31");
        let at_61 = b256!("0x0003002710000055f0000203e80080450b3232016d001f002000040000040000");
        let p = StylusParams::decode(at_61, 61);
        assert_eq!((p.version, p.max_stack_depth, p.max_wasm_size, p.max_fragment_count), (3, 22_000, 262_144, 4));
        assert_eq!(p.encode(61), at_61);
    }

    #[test]
    fn entries_and_init_gas() {
        let e = ProgramEntry::decode(b256!("0x00020eb7052300010149db0002d9000000000000000000000000000000000000"));
        assert_eq!(
            (e.version, e.init_cost, e.cached_init_cost, e.footprint, e.activated_at, e.asm_kb, e.cached),
            (2, 3_767, 1_315, 1, 84_443, 729, false)
        );
        assert_eq!(e.encode(), b256!("0x00020eb7052300010149db0002d9000000000000000000000000000000000000"));
        assert_eq!(hours(1_725_383_343), 84_443);
        let params =
            StylusParams::decode(b256!("0x0003002710000055f0000203e80080450b3232016d001f002000040000040000"), 61);
        let e = ProgramEntry { init_cost: 36_895, cached_init_cost: 16_581, ..Default::default() };
        assert_eq!((params.init_gas(&e), params.cached_gas(&e)), (45_727, 16_933));
    }

    #[test]
    fn the_data_fee_matches_arbitrum_ones_events() {
        assert_eq!([0, 349, 638, 1_316].map(exp_approx), [10_000, 10_355, 10_658, 11_406]);
        let fee = |d, t0, t, b| data_fee(d, 34_865, t0, 82_928_201, 21_360_419, b, t);
        assert_eq!(fee(0, 1_421_388_000, 1_725_383_343, 746_291), (64_085_614_188_232, 746_291));
        assert_eq!(fee(1_637_830, 1_787_268_112, 1_787_268_157, 2_742_705), (259_426_722_725_730, 2_811_610));
        assert_eq!(fee(1_207_726, 1_790_850_000, 1_793_141_669, 1_362_944), (120_463_636_434_944, 1_362_944));
    }

    #[test]
    fn memory_charges() {
        let p = StylusParams::initial();
        assert_eq!(memory_charge(&p, 0, 0, 1).0, 0);
        assert_eq!(memory_charge(&p, 0, 0, 17).0, 15_008);
        assert_eq!(memory_charge(&p, 0, 17, 17).0, 15_000);
    }
}
