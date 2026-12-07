//! ArbOS's storage (Nitro v2.0.8 `arbos/storage`, `arbos/burn`): its state lives in the storage
//! of [`ARBOS_STATE`], in nested spaces. A space has a key (the root's is empty; a subspace's is
//! `keccak(parent key ‖ id)`), and its slot at `k` is `keccak(key ‖ k[0..31])[0..31] ‖ k[31]`, so
//! consecutive offsets stay in one region of the trie. Reads cost 800 gas and writes 20,000 (5,000
//! for zero) when a precompile call pays for them; ArbOS's own work burns from a system burner
//! that only counts.

use alloy_primitives::{Address, B256, Bytes, I256, U256, address, keccak256};

/// The account whose storage holds ArbOS's state.
pub const ARBOS_STATE: Address = address!("0xA4B05FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

pub const STORAGE_READ_COST: u64 = 800;
pub const STORAGE_WRITE_COST: u64 = 20_000;
pub const STORAGE_WRITE_ZERO_COST: u64 = 5_000;

/// Why an ArbOS operation stopped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArbError {
    /// A precompile call ran out of gas.
    #[error("out of gas")]
    OutOfGas,
    /// A read-only call tried to write.
    #[error("write protection")]
    WriteProtection,
    /// A balance couldn't cover a transfer or burn.
    #[error("insufficient balance: {0}")]
    InsufficientBalance(String),
    /// A precompile call reverted, with this output.
    #[error("revert")]
    Revert(Bytes),
    /// An ArbOS operation failed (a Go `error`): a precompile call fails taking its gas.
    #[error("{0}")]
    State(String),
    /// The state's database failed: execution can't go on.
    #[error("database: {0}")]
    Database(String),
    /// A precompile's arguments didn't decode: the call reverts taking its gas.
    #[error("bad input")]
    BadInput,
    /// A failure that takes all the call's gas at every ArbOS version (an unauthorized cache
    /// manager, a failed Stylus compilation).
    #[error("{0}")]
    ConsumeAll(String),
    /// An ArbOS invariant broke: the block can't be produced.
    #[error("ArbOS: {0}")]
    Fatal(String),
}

pub type Res<T> = Result<T, ArbError>;

/// What ArbOS runs against: its own storage, balances and logs.
pub trait Host {
    fn sload(&mut self, slot: B256) -> Res<B256>;
    fn sstore(&mut self, slot: B256, value: B256) -> Res<()>;
    fn balance(&mut self, address: Address) -> Res<U256>;
    fn add_balance(&mut self, address: Address, amount: U256) -> Res<()>;
    /// Takes `amount` from `address`, failing if it hasn't that much.
    fn sub_balance(&mut self, address: Address, amount: U256) -> Res<()>;
    fn emit(&mut self, address: Address, topics: Vec<B256>, data: Bytes);
    /// An L2 block's hash (`GetHash`).
    fn l2_block_hash(&mut self, _number: u64) -> Res<B256> {
        Err(ArbError::Database("no block hashes".into()))
    }
    /// An account's code, not warming it (`StateDB.GetCode`).
    fn code(&mut self, _address: Address) -> Res<Bytes> {
        Err(ArbError::Database("no code".into()))
    }
    /// An account's code hash without warming it (`StateDB.GetCodeHash`): zero for an absent
    /// account.
    fn code_hash(&mut self, address: Address) -> Res<B256> {
        let code = self.code(address)?;
        Ok(if code.is_empty() { B256::ZERO } else { alloy_primitives::keccak256(&code) })
    }
    /// Whether an account is in the transaction's access list.
    fn is_warm(&mut self, _address: Address) -> Res<bool> {
        Err(ArbError::Database("no access list".into()))
    }
    /// Adds an account to the access list (journaled).
    fn warm(&mut self, _address: Address) -> Res<()> {
        Err(ArbError::Database("no access list".into()))
    }
    /// The WebAssembly pages the transaction's Stylus frames hold open.
    fn stylus_open_pages(&mut self) -> u16 {
        0
    }
    /// Whether an account self-destructed earlier in the transaction.
    fn self_destructed(&mut self, _address: Address) -> Res<bool> {
        Ok(false)
    }
    /// Sets an account's code (`StateDB.SetCode`; an upgrade installing a precompile's).
    fn set_code(&mut self, _address: Address, _code: Bytes) -> Res<()> {
        Err(ArbError::Database("no code".into()))
    }

    /// Another account's storage (ArbOS 60's filtered-transaction list), unmetered.
    fn account_sload(&mut self, _address: Address, _slot: B256) -> Res<B256> {
        Err(ArbError::Fatal("this host can't read other accounts' storage".into()))
    }

    fn account_sstore(&mut self, _address: Address, _slot: B256, _value: B256) -> Res<()> {
        Err(ArbError::Fatal("this host can't write other accounts' storage".into()))
    }

    /// An account's nonce.
    fn nonce(&mut self, _address: Address) -> Res<u64> {
        Err(ArbError::Fatal("this host can't read nonces".into()))
    }

    /// Sets an account's nonce (the upgrade to ArbOS 40's history account).
    fn set_nonce(&mut self, _address: Address, _nonce: u64) -> Res<()> {
        Err(ArbError::Fatal("this host can't set nonces".into()))
    }
    /// Balance movements the system made, for the indexer.
    fn record_moves(&mut self, _moves: Vec<Move>) {}

    /// A precompile call's charge of `amount` to resource `kind` (ArbOS 60's per-resource gas,
    /// `crate::multigas`).
    fn multigas(&mut self, _kind: usize, _amount: u64) {}

    /// Drops what the running precompile call's frame recorded: its gas is all computation, or
    /// none of it counts.
    fn multigas_clear(&mut self) {}
}

/// Gas accounting for ArbOS's storage work (`burn.Burner`): a precompile call's gas, or the
/// system's (unlimited, only counted).
#[derive(Debug, Clone, Copy)]
pub struct Burner {
    pub burned: u64,
    /// The gas a precompile call has left; `None` for the system.
    pub gas_left: Option<u64>,
    pub read_only: bool,
}

impl Burner {
    pub const fn system() -> Self {
        Self { burned: 0, gas_left: None, read_only: false }
    }

    pub const fn system_read_only() -> Self {
        Self { burned: 0, gas_left: None, read_only: true }
    }

    pub const fn call(gas: u64, read_only: bool) -> Self {
        Self { burned: 0, gas_left: Some(gas), read_only }
    }

    pub fn burn(&mut self, gas: u64) -> Res<()> {
        if let Some(left) = &mut self.gas_left {
            if *left < gas {
                *left = 0;
                return Err(ArbError::OutOfGas);
            }
            *left -= gas;
        }
        self.burned = self.burned.saturating_add(gas);
        Ok(())
    }

    /// `HandleError`: fatal for the system, an error for a call.
    pub fn handle(&self, reason: String) -> ArbError {
        if self.gas_left.is_none() { ArbError::Fatal(reason) } else { ArbError::State(reason) }
    }
}

/// A native balance movement ArbOS made: from `None` mints, to `None` burns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Move {
    pub from: Option<Address>,
    pub to: Option<Address>,
    pub amount: U256,
}

/// A host, the burner its storage work burns from, and the balance movements it made. A system
/// context hands its movements to the host when it's dropped ([`Host::record_moves`]); a
/// precompile call's aren't recorded, as its frame may still be rolled back.
pub struct Ctx<'a> {
    pub host: &'a mut dyn Host,
    pub burner: Burner,
    pub moves: Vec<Move>,
    record: bool,
}

impl<'a> Ctx<'a> {
    /// The system's context: unmetered, its movements recorded.
    pub fn system(host: &'a mut dyn Host) -> Self {
        Self { host, burner: Burner::system(), moves: Vec::new(), record: true }
    }

    /// A context whose movements aren't recorded.
    pub fn new(host: &'a mut dyn Host, burner: Burner) -> Self {
        Self { host, burner, moves: Vec::new(), record: false }
    }

    /// Burns `gas`, a charge to resource `kind` (recorded for a precompile call).
    pub fn burn(&mut self, kind: usize, gas: u64) -> Res<()> {
        self.burner.burn(gas)?;
        if self.burner.gas_left.is_some() {
            self.host.multigas(kind, gas);
        }
        Ok(())
    }

    pub fn read(&mut self, slot: B256) -> Res<B256> {
        self.burn(crate::multigas::STORAGE_ACCESS_READ, STORAGE_READ_COST)?;
        self.host.sload(slot)
    }

    pub fn write(&mut self, slot: B256, value: B256) -> Res<()> {
        if self.burner.read_only {
            return Err(ArbError::WriteProtection);
        }
        self.burn(
            crate::multigas::STORAGE_ACCESS_WRITE,
            if value.is_zero() { STORAGE_WRITE_ZERO_COST } else { STORAGE_WRITE_COST },
        )?;
        self.host.sstore(slot, value)
    }

    /// Another account's slot (ArbOS 60's filtered-transaction list), charged as ArbOS's own.
    pub fn read_account(&mut self, address: Address, slot: B256) -> Res<B256> {
        self.burn(crate::multigas::STORAGE_ACCESS_READ, STORAGE_READ_COST)?;
        self.host.account_sload(address, slot)
    }

    pub fn write_account(&mut self, address: Address, slot: B256, value: B256) -> Res<()> {
        if self.burner.read_only {
            return Err(ArbError::WriteProtection);
        }
        self.burn(
            crate::multigas::STORAGE_ACCESS_WRITE,
            if value.is_zero() { STORAGE_WRITE_ZERO_COST } else { STORAGE_WRITE_COST },
        )?;
        self.host.account_sstore(address, slot, value)
    }

    /// Keccak, charged 30 + 6 per word (`Storage.Keccak`).
    pub fn keccak(&mut self, parts: &[&[u8]]) -> Res<B256> {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        self.burner.burn(30 + 6 * len.div_ceil(32) as u64)?;
        Ok(keccak256(parts.concat()))
    }

    /// `util.TransferBalance`: from `None` mints, to `None` burns.
    pub fn transfer(&mut self, from: Option<Address>, to: Option<Address>, amount: U256) -> Res<()> {
        if let Some(from) = from {
            self.host.sub_balance(from, amount)?;
        }
        if let Some(to) = to {
            self.host.add_balance(to, amount)?;
        }
        if !amount.is_zero() {
            self.moves.push(Move { from, to, amount });
        }
        Ok(())
    }

    pub fn mint(&mut self, to: Address, amount: U256) -> Res<()> {
        self.transfer(None, Some(to), amount)
    }
}

impl Drop for Ctx<'_> {
    fn drop(&mut self) {
        if self.record && !self.moves.is_empty() {
            self.host.record_moves(std::mem::take(&mut self.moves));
        }
    }
}

/// A big-endian word holding `v`.
pub fn word(v: u64) -> B256 {
    B256::from(U256::from(v))
}

/// A storage space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Space {
    key: Vec<u8>,
}

impl Space {
    /// ArbOS's root space.
    pub const fn root() -> Self {
        Self { key: Vec::new() }
    }

    /// The subspace `id`.
    pub fn sub(&self, id: &[u8]) -> Self {
        Self { key: keccak256([self.key.as_slice(), id].concat()).to_vec() }
    }

    /// The slot holding key `k` (`mapAddress`).
    pub fn slot(&self, k: B256) -> B256 {
        let mut out = [0u8; 32];
        out[..31].copy_from_slice(&keccak256([self.key.as_slice(), &k[..31]].concat())[..31]);
        out[31] = k[31];
        B256::from(out)
    }

    pub fn offset(&self, offset: u64) -> B256 {
        self.slot(word(offset))
    }

    pub fn get(&self, ctx: &mut Ctx<'_>, k: B256) -> Res<B256> {
        ctx.read(self.slot(k))
    }

    pub fn set(&self, ctx: &mut Ctx<'_>, k: B256, value: B256) -> Res<()> {
        ctx.write(self.slot(k), value)
    }

    pub fn get_at(&self, ctx: &mut Ctx<'_>, offset: u64) -> Res<B256> {
        ctx.read(self.offset(offset))
    }

    pub fn set_at(&self, ctx: &mut Ctx<'_>, offset: u64, value: B256) -> Res<()> {
        ctx.write(self.offset(offset), value)
    }

    pub fn clear_at(&self, ctx: &mut Ctx<'_>, offset: u64) -> Res<()> {
        self.set_at(ctx, offset, B256::ZERO)
    }

    /// The value at `k`, replaced with `value`.
    pub fn swap(&self, ctx: &mut Ctx<'_>, k: B256, value: B256) -> Res<B256> {
        let old = self.get(ctx, k)?;
        self.set(ctx, k, value)?;
        Ok(old)
    }

    // Typed values at offsets (`StorageBacked*`).

    pub fn u64_at(&self, ctx: &mut Ctx<'_>, offset: u64) -> Res<u64> {
        let raw = U256::from_be_bytes(self.get_at(ctx, offset)?.0);
        u64::try_from(raw).map_err(|_| ArbError::Fatal(format!("a non-uint64 value at ArbOS offset {offset}")))
    }

    pub fn set_u64_at(&self, ctx: &mut Ctx<'_>, offset: u64, value: u64) -> Res<()> {
        self.set_at(ctx, offset, word(value))
    }

    pub fn increment_at(&self, ctx: &mut Ctx<'_>, offset: u64) -> Res<u64> {
        let next =
            self.u64_at(ctx, offset)?.checked_add(1).ok_or_else(|| ArbError::Fatal("ArbOS uint64 overflow".into()))?;
        self.set_u64_at(ctx, offset, next)?;
        Ok(next)
    }

    pub fn decrement_at(&self, ctx: &mut Ctx<'_>, offset: u64) -> Res<u64> {
        let next =
            self.u64_at(ctx, offset)?.checked_sub(1).ok_or_else(|| ArbError::Fatal("ArbOS uint64 underflow".into()))?;
        self.set_u64_at(ctx, offset, next)?;
        Ok(next)
    }

    /// An int64 stored as its uint64 cast (`StorageBackedInt64`).
    pub fn i64_at(&self, ctx: &mut Ctx<'_>, offset: u64) -> Res<i64> {
        Ok(self.u64_at(ctx, offset)? as i64)
    }

    pub fn set_i64_at(&self, ctx: &mut Ctx<'_>, offset: u64, value: i64) -> Res<()> {
        self.set_u64_at(ctx, offset, value as u64)
    }

    pub fn uint_at(&self, ctx: &mut Ctx<'_>, offset: u64) -> Res<U256> {
        Ok(U256::from_be_bytes(self.get_at(ctx, offset)?.0))
    }

    pub fn set_uint_at(&self, ctx: &mut Ctx<'_>, offset: u64, value: U256) -> Res<()> {
        self.set_at(ctx, offset, B256::from(value))
    }

    /// A signed 256-bit value in two's complement (`StorageBackedBigInt`).
    pub fn int_at(&self, ctx: &mut Ctx<'_>, offset: u64) -> Res<I256> {
        Ok(I256::from_raw(U256::from_be_bytes(self.get_at(ctx, offset)?.0)))
    }

    /// `SetChecked`: two's complement (every 256-bit signed value fits).
    pub fn set_int_checked_at(&self, ctx: &mut Ctx<'_>, offset: u64, value: I256) -> Res<()> {
        self.set_at(ctx, offset, B256::from(value.into_raw()))
    }

    /// `SetSaturatingWithWarning`: two's complement, clamped to [-2^255, 2^255).
    pub fn set_int_saturating_at(&self, ctx: &mut Ctx<'_>, offset: u64, value: I256) -> Res<()> {
        self.set_at(ctx, offset, B256::from(value.into_raw()))
    }

    /// `Set_preVersion7`: before ArbOS 7 a negative value was stored as its magnitude.
    pub fn set_int_pre_v7_at(&self, ctx: &mut Ctx<'_>, offset: u64, value: I256) -> Res<()> {
        self.set_at(ctx, offset, B256::from(value.unsigned_abs()))
    }

    pub fn address_at(&self, ctx: &mut Ctx<'_>, offset: u64) -> Res<Address> {
        Ok(Address::from_word(self.get_at(ctx, offset)?))
    }

    pub fn set_address_at(&self, ctx: &mut Ctx<'_>, offset: u64, value: Address) -> Res<()> {
        self.set_at(ctx, offset, value.into_word())
    }

    /// An address or nil, nil stored as 2^255 (`StorageBackedAddressOrNil`).
    pub fn address_or_nil_at(&self, ctx: &mut Ctx<'_>, offset: u64) -> Res<Option<Address>> {
        let raw = self.get_at(ctx, offset)?;
        Ok((raw != NIL_ADDRESS).then(|| Address::from_word(raw)))
    }

    pub fn set_address_or_nil_at(&self, ctx: &mut Ctx<'_>, offset: u64, value: Option<Address>) -> Res<()> {
        self.set_at(ctx, offset, value.map_or(NIL_ADDRESS, |a| a.into_word()))
    }

    // Bytes in a space: the length at offset 0, then 32-byte words from offset 1, the last one
    // right-aligned (`SetBytes`, `GetBytes`).

    pub fn bytes(&self, ctx: &mut Ctx<'_>) -> Res<Vec<u8>> {
        let mut left = self.u64_at(ctx, 0)?;
        let mut out = Vec::with_capacity(left as usize);
        let mut offset = 1;
        while left >= 32 {
            out.extend_from_slice(self.get_at(ctx, offset)?.as_slice());
            left -= 32;
            offset += 1;
        }
        let last = self.get_at(ctx, offset)?;
        out.extend_from_slice(&last[32 - left as usize..]);
        Ok(out)
    }

    pub fn bytes_len(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.u64_at(ctx, 0)
    }

    pub fn set_bytes(&self, ctx: &mut Ctx<'_>, mut b: &[u8]) -> Res<()> {
        self.clear_bytes(ctx)?;
        self.set_u64_at(ctx, 0, b.len() as u64)?;
        let mut offset = 1;
        while b.len() >= 32 {
            self.set_at(ctx, offset, B256::from_slice(&b[..32]))?;
            b = &b[32..];
            offset += 1;
        }
        let mut last = [0u8; 32];
        last[32 - b.len()..].copy_from_slice(b);
        self.set_at(ctx, offset, B256::from(last))
    }

    pub fn clear_bytes(&self, ctx: &mut Ctx<'_>) -> Res<()> {
        let mut left = self.u64_at(ctx, 0)?;
        let mut offset = 1;
        while left > 0 {
            self.clear_at(ctx, offset)?;
            offset += 1;
            left = left.saturating_sub(32);
        }
        self.clear_at(ctx, 0)
    }
}

/// How a nil address is stored: 2^255.
pub const NIL_ADDRESS: B256 = {
    let mut b = [0u8; 32];
    b[0] = 0x80;
    B256::new(b)
};

/// A queue in a space (`storage.Queue`): the next put and get offsets at 0 and 1, both starting
/// at 2, the entries from offset 2.
#[derive(Debug, Clone)]
pub struct Queue {
    pub space: Space,
}

impl Queue {
    pub fn initialize(space: &Space, ctx: &mut Ctx<'_>) -> Res<()> {
        space.set_u64_at(ctx, 0, 2)?;
        space.set_u64_at(ctx, 1, 2)
    }

    pub fn size(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        let put = self.space.u64_at(ctx, 0)?;
        let get = self.space.u64_at(ctx, 1)?;
        Ok(put - get)
    }

    pub fn is_empty(&self, ctx: &mut Ctx<'_>) -> Res<bool> {
        Ok(self.size(ctx)? == 0)
    }

    pub fn peek(&self, ctx: &mut Ctx<'_>) -> Res<Option<B256>> {
        if self.is_empty(ctx)? {
            return Ok(None);
        }
        let next = self.space.u64_at(ctx, 1)?;
        self.space.get_at(ctx, next).map(Some)
    }

    pub fn get(&self, ctx: &mut Ctx<'_>) -> Res<Option<B256>> {
        if self.is_empty(ctx)? {
            return Ok(None);
        }
        let next = self.space.increment_at(ctx, 1)?;
        self.space.swap(ctx, word(next - 1), B256::ZERO).map(Some)
    }

    pub fn put(&self, ctx: &mut Ctx<'_>, value: B256) -> Res<()> {
        let next = self.space.increment_at(ctx, 0)?;
        self.space.set_at(ctx, next - 1, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_slot_is_mainnets() {
        // Checked against Arbitrum One: the ArbOS version (6 at genesis, 61 today) lives here.
        assert_eq!(
            Space::root().offset(0),
            "0x15fed0451499512d95f3ec5a41c878b9de55f21878b5b4e190d4667ec709b400".parse::<B256>().unwrap()
        );
    }

    #[test]
    fn nil_is_two_to_the_255() {
        assert_eq!(U256::from_be_bytes(NIL_ADDRESS.0), U256::from(1) << 255);
    }
}
