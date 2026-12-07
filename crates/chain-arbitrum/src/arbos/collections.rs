//! ArbOS's small structures (Nitro v2.0.8): an address set, the address table, the L1
//! blockhash ring and the send merkle accumulator.

use alloy_primitives::{Address, B256, U256, keccak256};

use super::math::log2_ceil;
use super::storage::{ArbError, Ctx, Res, Space, word};

/// A set of addresses (`addressSet`): the size at 0, members from offset 1, and each member's
/// index under its address in subspace `0`.
#[derive(Debug, Clone)]
pub struct AddressSet {
    space: Space,
    by_address: Space,
}

impl AddressSet {
    pub fn open(space: Space) -> Self {
        let by_address = space.sub(&[0]);
        Self { space, by_address }
    }

    pub fn initialize(space: &Space, ctx: &mut Ctx<'_>) -> Res<()> {
        space.set_u64_at(ctx, 0, 0)
    }

    pub fn size(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, 0)
    }

    pub fn is_member(&self, ctx: &mut Ctx<'_>, address: Address) -> Res<bool> {
        Ok(!self.by_address.get(ctx, address.into_word())?.is_zero())
    }

    pub fn members(&self, ctx: &mut Ctx<'_>, max: u64) -> Res<Vec<Address>> {
        let size = self.size(ctx)?.min(max);
        (1..=size).map(|i| self.space.address_at(ctx, i)).collect()
    }

    pub fn add(&self, ctx: &mut Ctx<'_>, address: Address) -> Res<()> {
        if self.is_member(ctx, address)? {
            return Ok(());
        }
        let size = self.size(ctx)?;
        self.by_address.set(ctx, address.into_word(), word(1 + size))?;
        self.space.set_address_at(ctx, 1 + size, address)?;
        self.space.increment_at(ctx, 0)?;
        Ok(())
    }

    /// `ArbOwnerPublic.rectifyChainOwner` (ArbOS ≥ 11). A member whose index doesn't lead back to
    /// it in the list loses its index and is added again at the list's end; a member in place (its
    /// index within the list and its slot holding it) and a non-member are errors. Reads: the
    /// membership, the index, the slot it names, the size; then the index is cleared and the member
    /// added as any other.
    pub fn rectify_mapping(&self, ctx: &mut Ctx<'_>, address: Address) -> Res<()> {
        let key = address.into_word();
        if !self.is_member(ctx, address)? {
            return Err(ArbError::State("not a member".into()));
        }
        let index = self.by_address.get(ctx, key)?;
        let index = u64::try_from(U256::from_be_bytes(index.0)).unwrap_or(u64::MAX);
        let held = self.space.address_at(ctx, index)?;
        let size = self.size(ctx)?;
        if held == address && index <= size {
            return Err(ArbError::State("already correctly mapped".into()));
        }
        self.by_address.set(ctx, key, B256::ZERO)?;
        self.add(ctx, address)
    }

    /// Empties the list (each member's slot and the size), leaving the index: what the upgrade to
    /// ArbOS 11 wrote to the chain owners set on Arbitrum One.
    pub fn clear_list(&self, ctx: &mut Ctx<'_>) -> Res<()> {
        let size = self.size(ctx)?;
        for i in 1..=size {
            self.space.clear_at(ctx, i)?;
        }
        self.space.set_u64_at(ctx, 0, 0)
    }

    /// Removes a member, the last one moving into its slot. From ArbOS 11 the moved member's index
    /// follows it; v2.0.8 left it pointing at the slot it moved from.
    pub fn remove(&self, ctx: &mut Ctx<'_>, address: Address, arbos_version: u64) -> Res<()> {
        let slot = U256::from_be_bytes(self.by_address.get(ctx, address.into_word())?.0);
        let slot = u64::try_from(slot).unwrap_or(0);
        if slot == 0 {
            return Ok(());
        }
        self.by_address.set(ctx, address.into_word(), B256::ZERO)?;
        let size = self.size(ctx)?;
        if slot < size {
            let last = self.space.get_at(ctx, size)?;
            self.space.set_at(ctx, slot, last)?;
            if arbos_version >= 11 {
                self.by_address.set(ctx, last, word(slot))?;
            }
        }
        self.space.clear_at(ctx, size)?;
        self.space.decrement_at(ctx, 0)?;
        Ok(())
    }
}

/// The address table (`addressTable`): the count at 0, address n at offset n (1-based), and each
/// address's number under it in the subspace with the empty id.
#[derive(Debug, Clone)]
pub struct AddressTable {
    space: Space,
    by_address: Space,
}

impl AddressTable {
    pub fn open(space: Space) -> Self {
        let by_address = space.sub(&[]);
        Self { space, by_address }
    }

    pub fn register(&self, ctx: &mut Ctx<'_>, address: Address) -> Res<u64> {
        let existing = U256::from_be_bytes(self.by_address.get(ctx, address.into_word())?.0);
        if !existing.is_zero() {
            return Ok(u64::try_from(existing).unwrap_or(u64::MAX) - 1);
        }
        let count = self.space.increment_at(ctx, 0)?;
        self.space.set_at(ctx, count, address.into_word())?;
        self.by_address.set(ctx, address.into_word(), word(count))?;
        Ok(count - 1)
    }

    pub fn lookup(&self, ctx: &mut Ctx<'_>, address: Address) -> Res<Option<u64>> {
        let n = U256::from_be_bytes(self.by_address.get(ctx, address.into_word())?.0);
        Ok((!n.is_zero()).then(|| u64::try_from(n).unwrap_or(u64::MAX) - 1))
    }

    pub fn size(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, 0)
    }

    pub fn lookup_index(&self, ctx: &mut Ctx<'_>, index: u64) -> Res<Option<Address>> {
        if index >= self.size(ctx)? {
            return Ok(None);
        }
        self.space.address_at(ctx, index + 1).map(Some)
    }
}

/// The last 256 L1 block hashes (`blockhash`): offset 0 holds the next L1 block number to record
/// (one past the latest), the hash of block n at offset 1 + n % 256.
#[derive(Debug, Clone)]
pub struct Blockhashes {
    space: Space,
}

impl Blockhashes {
    pub const fn open(space: Space) -> Self {
        Self { space }
    }

    /// The next L1 block number (`L1BlockNumber`), what NUMBER returns.
    pub fn l1_block_number(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, 0)
    }

    pub fn block_hash(&self, ctx: &mut Ctx<'_>, number: u64) -> Res<Option<B256>> {
        let current = self.l1_block_number(ctx)?;
        if number >= current || number + 256 < current {
            return Ok(None);
        }
        self.space.get_at(ctx, 1 + number % 256).map(Some)
    }

    pub fn record_new_l1_block(&self, ctx: &mut Ctx<'_>, number: u64, hash: B256, arbos_version: u64) -> Res<()> {
        let mut next = self.l1_block_number(ctx)?;
        if number < next {
            return Ok(());
        }
        if next + 256 < number {
            next = number - 256;
        }
        while next + 1 < number {
            next += 1;
            // Skipped blocks get a filler hash; from ArbOS 8 it covers the block number.
            let mut number_bytes = [0u8; 8];
            if arbos_version >= 8 {
                number_bytes = next.to_le_bytes();
            }
            let fill = ctx.keccak(&[hash.as_slice(), &number_bytes])?;
            self.space.set_at(ctx, 1 + next % 256, fill)?;
        }
        self.space.set_at(ctx, 1 + number % 256, hash)?;
        self.space.set_u64_at(ctx, 0, number + 1)
    }
}

/// The send merkle accumulator (`merkleAccumulator`): its size at 0 and the partial roots of
/// each level from offset 2.
#[derive(Debug, Clone)]
pub struct MerkleAccumulator {
    space: Space,
}

/// A node `Append` completed (for the `SendMerkleUpdate` events).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleNode {
    pub level: u64,
    pub num_leaves: u64,
    pub hash: B256,
}

impl MerkleAccumulator {
    pub const fn open(space: Space) -> Self {
        Self { space }
    }

    pub fn size(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, 0)
    }

    fn partial(&self, ctx: &mut Ctx<'_>, level: u64) -> Res<B256> {
        self.space.get_at(ctx, 2 + level)
    }

    fn set_partial(&self, ctx: &mut Ctx<'_>, level: u64, value: B256) -> Res<()> {
        self.space.set_at(ctx, 2 + level, value)
    }

    pub fn append(&self, ctx: &mut Ctx<'_>, item: B256) -> Res<Vec<MerkleNode>> {
        let size = self.space.increment_at(ctx, 0)?;
        let mut events = Vec::new();
        let mut level = 0;
        // The leaf's hash is the plain Keccak of the item (not charged).
        let mut so_far = keccak256(item);
        loop {
            if level == log2_ceil(size - 1) {
                self.set_partial(ctx, level, so_far)?;
                return Ok(events);
            }
            let this = self.partial(ctx, level)?;
            if this.is_zero() {
                self.set_partial(ctx, level, so_far)?;
                return Ok(events);
            }
            so_far = ctx.keccak(&[this.as_slice(), so_far.as_slice()])?;
            self.set_partial(ctx, level, B256::ZERO)?;
            level += 1;
            events.push(MerkleNode { level, num_leaves: size - 1, hash: so_far });
        }
    }

    /// Each level's partial (`GetPartials`).
    pub fn partials(&self, ctx: &mut Ctx<'_>) -> Res<Vec<B256>> {
        let size = self.size(ctx)?;
        (0..log2_ceil(size)).map(|level| self.partial(ctx, level)).collect()
    }

    pub fn root(&self, ctx: &mut Ctx<'_>) -> Res<B256> {
        let size = self.size(ctx)?;
        if size == 0 {
            return Ok(B256::ZERO);
        }
        let mut so_far: Option<B256> = None;
        let mut capacity_in_hash = 0u64;
        let mut capacity = 1u64;
        for level in 0..log2_ceil(size) {
            let partial = self.partial(ctx, level)?;
            if !partial.is_zero() {
                match so_far {
                    None => {
                        so_far = Some(partial);
                        capacity_in_hash = capacity;
                    }
                    Some(mut hash) => {
                        while capacity_in_hash < capacity {
                            hash = ctx.keccak(&[hash.as_slice(), &[0u8; 32]])?;
                            capacity_in_hash *= 2;
                        }
                        so_far = Some(ctx.keccak(&[partial.as_slice(), hash.as_slice()])?);
                        capacity_in_hash = 2 * capacity;
                    }
                }
            }
            capacity *= 2;
        }
        Ok(so_far.unwrap_or_default())
    }
}
