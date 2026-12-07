//! geth's flat state ("snapshot") in a geth database: accounts under `a ‖ keccak(address)` as
//! slim RLP (nonce, balance, storage root and code hash, the last two empty when empty), slots
//! under `o ‖ keccak(address) ‖ keccak(slot)` as the RLP of their trimmed value, code under
//! `c ‖ keccak(code)`, and `SnapshotRoot` naming the state root the flat state is of.

use std::path::Path;

use alloy_primitives::{B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use alloy_rlp::{Decodable, Header};
use alloy_trie::EMPTY_ROOT_HASH;
use eyre::{WrapErr, bail, eyre};

use super::db::{Merged, SnapshotDb};

pub const ACCOUNT_PREFIX: u8 = b'a';
pub const STORAGE_PREFIX: u8 = b'o';
pub const CODE_PREFIX: u8 = b'c';
pub const SNAPSHOT_ROOT_KEY: &[u8] = b"SnapshotRoot";
/// The generator's progress (`journalGenerator`: wiping, done, marker and counts).
pub const SNAPSHOT_GENERATOR_KEY: &[u8] = b"SnapshotGenerator";

/// An account as geth's flat state holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlimAccount {
    pub nonce: u64,
    pub balance: U256,
    pub storage_root: B256,
    pub code_hash: B256,
}

fn hash_or(bytes: &[u8], empty: B256) -> eyre::Result<B256> {
    match bytes.len() {
        0 => Ok(empty),
        32 => Ok(B256::from_slice(bytes)),
        n => bail!("a {n}-byte hash in a slim account"),
    }
}

impl SlimAccount {
    pub fn decode(mut data: &[u8]) -> eyre::Result<Self> {
        let header = Header::decode(&mut data)?;
        if !header.list {
            bail!("a slim account isn't a list");
        }
        let nonce = u64::decode(&mut data)?;
        let balance = U256::decode(&mut data)?;
        let root = alloy_primitives::Bytes::decode(&mut data)?;
        let code = alloy_primitives::Bytes::decode(&mut data)?;
        Ok(Self {
            nonce,
            balance,
            storage_root: hash_or(&root, EMPTY_ROOT_HASH)?,
            code_hash: hash_or(&code, KECCAK256_EMPTY)?,
        })
    }

    /// The account as the flat state holds it.
    pub fn encode(&self) -> Vec<u8> {
        use alloy_rlp::Encodable;
        let or_empty = |hash: B256, empty: B256| {
            if hash == empty { Bytes::new() } else { Bytes::copy_from_slice(hash.as_slice()) }
        };
        let mut payload = Vec::new();
        self.nonce.encode(&mut payload);
        self.balance.encode(&mut payload);
        or_empty(self.storage_root, EMPTY_ROOT_HASH).encode(&mut payload);
        or_empty(self.code_hash, KECCAK256_EMPTY).encode(&mut payload);
        let mut out = Vec::new();
        Header { list: true, payload_length: payload.len() }.encode(&mut out);
        out.extend(payload);
        out
    }

    pub fn has_storage(&self) -> bool {
        self.storage_root != EMPTY_ROOT_HASH
    }

    pub fn has_code(&self) -> bool {
        self.code_hash != KECCAK256_EMPTY
    }
}

/// A slot's value: the RLP string of its trimmed big-endian bytes.
pub fn slot_value(mut data: &[u8]) -> eyre::Result<U256> {
    let bytes = alloy_primitives::Bytes::decode(&mut data)?;
    if bytes.len() > 32 {
        bail!("a {}-byte slot value", bytes.len());
    }
    Ok(U256::from_be_slice(&bytes))
}

/// The state root geth's flat state is of.
pub fn snapshot_root(db: &SnapshotDb) -> eyre::Result<B256> {
    let value = db.get(SNAPSHOT_ROOT_KEY)?.ok_or_else(|| eyre!("the database has no flat state (no SnapshotRoot)"))?;
    if value.len() != 32 {
        bail!("SnapshotRoot isn't a hash");
    }
    Ok(B256::from_slice(&value))
}

/// Whether the generator finished: a flat state still being generated lacks the accounts past
/// its marker. No progress record means one that never ran in the background (complete).
pub fn generator_done(db: &SnapshotDb) -> eyre::Result<bool> {
    let Some(value) = db.get(SNAPSHOT_GENERATOR_KEY)? else { return Ok(true) };
    let mut data = value.as_slice();
    let header = Header::decode(&mut data)?;
    if !header.list {
        bail!("the generator's progress isn't a list");
    }
    let _wiping = bool::decode(&mut data)?;
    Ok(bool::decode(&mut data)?)
}

/// A geth database's flat state.
#[derive(Debug)]
pub struct FlatState {
    db: SnapshotDb,
}

impl FlatState {
    /// Opens the database in `dir` (`l2chaindata`), holding only the flat state's writes from
    /// its log.
    pub fn open(dir: &Path) -> eyre::Result<Self> {
        let keep = |key: &[u8]| match key.first() {
            Some(&ACCOUNT_PREFIX | &CODE_PREFIX) => key.len() == 33,
            Some(&STORAGE_PREFIX) => key.len() == 65,
            _ => key.starts_with(b"Snapshot"),
        };
        let db = SnapshotDb::open(dir, keep).wrap_err_with(|| format!("opening {}", dir.display()))?;
        Ok(Self { db })
    }

    /// The root the flat state is of, once it is complete.
    pub fn root(&self) -> eyre::Result<B256> {
        if !generator_done(&self.db)? {
            bail!("the database's flat state was still being generated: it lacks accounts");
        }
        snapshot_root(&self.db)
    }

    /// The accounts, in hashed order, each with its slots.
    pub fn accounts(&self) -> eyre::Result<Accounts<'_>> {
        Ok(Accounts {
            accounts: self.db.range(&[ACCOUNT_PREFIX], &[ACCOUNT_PREFIX + 1])?,
            slots: self.db.range(&[STORAGE_PREFIX], &[STORAGE_PREFIX + 1])?,
            pending: None,
            orphan_slots: 0,
            odd_keys: 0,
        })
    }

    /// The code hashing to `hash` (under `c ‖ hash`, or under the bare hash as older geth kept
    /// it).
    pub fn code(&self, hash: B256) -> eyre::Result<Bytes> {
        let mut key = vec![CODE_PREFIX];
        key.extend_from_slice(hash.as_slice());
        let code = match self.db.get(&key)? {
            Some(code) => code,
            None => self.db.get(hash.as_slice())?.ok_or_else(|| eyre!("no code with hash {hash}"))?,
        };
        if keccak256(&code) != hash {
            bail!("the code under {hash} doesn't hash to it");
        }
        Ok(code.into())
    }
}

/// The flat state's accounts and slots, walked together.
pub struct Accounts<'d> {
    accounts: Merged<'d>,
    slots: Merged<'d>,
    /// A slot read past the current account's.
    pending: Option<(B256, B256, U256)>,
    /// Slots of accounts the flat state doesn't have, skipped.
    pub orphan_slots: u64,
    /// Keys under the prefixes that aren't the flat state's shape, skipped (other than hashes:
    /// trie nodes, keyed by their 32-byte hash, share the prefixes' first bytes).
    pub odd_keys: u64,
}

impl std::fmt::Debug for Accounts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Accounts").field("orphan_slots", &self.orphan_slots).finish_non_exhaustive()
    }
}

impl Accounts<'_> {
    /// The next account: its hashed address and itself.
    pub fn next_account(&mut self) -> eyre::Result<Option<(B256, SlimAccount)>> {
        while let Some((key, value)) = self.accounts.next_live()? {
            if key.len() != 33 {
                self.odd_keys += u64::from(key.len() != 32);
                continue;
            }
            let hash = B256::from_slice(&key[1..]);
            let account = SlimAccount::decode(&value).wrap_err_with(|| format!("account {hash}"))?;
            return Ok(Some((hash, account)));
        }
        Ok(None)
    }

    fn next_raw_slot(&mut self) -> eyre::Result<Option<(B256, B256, U256)>> {
        if let Some(slot) = self.pending.take() {
            return Ok(Some(slot));
        }
        while let Some((key, value)) = self.slots.next_live()? {
            if key.len() != 65 {
                self.odd_keys += u64::from(key.len() != 32);
                continue;
            }
            let value = slot_value(&value)?;
            return Ok(Some((B256::from_slice(&key[1..33]), B256::from_slice(&key[33..]), value)));
        }
        Ok(None)
    }

    /// The next of `account`'s slots (`account` the one [`Self::next_account`] last gave):
    /// hashed slot and value. Slots of accounts before it with no account are skipped.
    pub fn next_slot(&mut self, account: B256) -> eyre::Result<Option<(B256, U256)>> {
        while let Some((owner, slot, value)) = self.next_raw_slot()? {
            if owner < account {
                self.orphan_slots += 1;
                continue;
            }
            if owner > account {
                self.pending = Some((owner, slot, value));
                return Ok(None);
            }
            if value.is_zero() {
                continue;
            }
            return Ok(Some((slot, value)));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use alloy_rlp::Encodable;

    use super::*;

    #[test]
    fn slim_accounts_and_slots_decode() {
        // [nonce 5, balance 1000, root empty, code hash empty]
        let mut payload = Vec::new();
        5u64.encode(&mut payload);
        U256::from(1000).encode(&mut payload);
        alloy_primitives::Bytes::new().encode(&mut payload);
        alloy_primitives::Bytes::new().encode(&mut payload);
        let mut data = Vec::new();
        Header { list: true, payload_length: payload.len() }.encode(&mut data);
        data.extend(payload);
        let account = SlimAccount::decode(&data).unwrap();
        assert_eq!((account.nonce, account.balance), (5, U256::from(1000)));
        assert!(!account.has_storage() && !account.has_code());
        let mut value = Vec::new();
        alloy_primitives::Bytes::from_static(&[0x01, 0x00]).encode(&mut value);
        assert_eq!(slot_value(&value).unwrap(), U256::from(256));
    }
}
