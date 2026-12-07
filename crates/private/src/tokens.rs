//! Anonymous tokens: issuance into per-epoch trees, published roots, and spending.
//!
//! Issuance is authenticated (an API key inside a sealed request) and metered per key per day;
//! spending is anonymous: a spend names only a nullifier and a published root, and proves in zero
//! knowledge that it holds one of that root's tokens (`megarpc-pq-token`). A nullifier is
//! accepted once.

use std::collections::HashMap;
use std::path::Path;

use megarpc_private_proto::token::{self, Digest, Path as TreePath, SpendProof, TREE_CAPACITY, Tree};
use megarpc_private_proto::wire::{RootEntry, Roots};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest as _, Sha256};

use crate::{Error, Result};

/// Issuance settings.
#[derive(Clone, Debug)]
pub struct IssuanceSettings {
    pub api_keys: Vec<String>,
    pub batch: u16,
    pub epoch_secs: u64,
    pub validity_secs: u64,
    pub daily_limit: u64,
}

struct Open {
    epoch: u64,
    opened_at: u64,
    tree: Tree,
}

pub struct Tokens {
    db: Mutex<Connection>,
    settings: IssuanceSettings,
    key_hashes: Vec<[u8; 32]>,
    open: Mutex<Open>,
    /// Closed epochs' trees, for paths.
    closed: Mutex<HashMap<u64, Tree>>,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens").field("batch", &self.settings.batch).finish_non_exhaustive()
    }
}

fn sql(e: rusqlite::Error) -> Error {
    Error::Storage(e.to_string())
}

fn hash_key(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

/// Equal in time independent of where they differ.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Tokens {
    pub fn open(path: &Path, settings: IssuanceSettings, now: u64) -> Result<Self> {
        let db = Connection::open(path).map_err(sql)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS epochs (epoch INTEGER PRIMARY KEY, opened_at INTEGER NOT NULL,
                 closed_at INTEGER, root BLOB);
             CREATE TABLE IF NOT EXISTS leaves (epoch INTEGER NOT NULL, idx INTEGER NOT NULL, leaf BLOB NOT NULL,
                 PRIMARY KEY (epoch, idx));
             CREATE TABLE IF NOT EXISTS spent (nullifier BLOB PRIMARY KEY, epoch INTEGER NOT NULL,
                 spent_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS issued (key_hash BLOB NOT NULL, day INTEGER NOT NULL,
                 count INTEGER NOT NULL, PRIMARY KEY (key_hash, day));",
        )
        .map_err(sql)?;
        let open: Option<(u64, u64)> = db
            .query_row(
                "SELECT epoch, opened_at FROM epochs WHERE closed_at IS NULL ORDER BY epoch DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sql)?;
        let open = match open {
            Some((epoch, opened_at)) => Open { epoch, opened_at, tree: load_tree(&db, epoch)? },
            None => {
                let epoch: u64 =
                    db.query_row("SELECT COALESCE(MAX(epoch), 0) + 1 FROM epochs", [], |r| r.get(0)).map_err(sql)?;
                db.execute("INSERT INTO epochs (epoch, opened_at) VALUES (?1, ?2)", params![epoch, now])
                    .map_err(sql)?;
                Open { epoch, opened_at: now, tree: Tree::new() }
            }
        };
        let key_hashes = settings.api_keys.iter().map(|k| hash_key(k)).collect();
        Ok(Self {
            db: Mutex::new(db),
            settings,
            key_hashes,
            open: Mutex::new(open),
            closed: Mutex::new(HashMap::new()),
        })
    }

    fn authorize(&self, api_key: &str) -> Result<[u8; 32]> {
        let h = hash_key(api_key);
        // compare against every key, so timing doesn't tell which matched
        let found = self.key_hashes.iter().fold(false, |acc, k| acc | same(k, &h));
        if found { Ok(h) } else { Err(Error::Unauthorized) }
    }

    /// Closes the open epoch if its time is up (publishing its root) and opens the next. Lock
    /// order: `open`, then `db`, then `closed`, never holding `db` while taking `closed`.
    fn close_if_due(&self, open: &mut Open, now: u64, force: bool) -> Result<()> {
        if !force && open.opened_at + self.settings.epoch_secs > now {
            return Ok(());
        }
        if open.tree.is_empty() {
            // nothing to publish: keep the epoch, restart its clock
            self.db
                .lock()
                .execute("UPDATE epochs SET opened_at = ?2 WHERE epoch = ?1", params![open.epoch, now])
                .map_err(sql)?;
            open.opened_at = now;
            return Ok(());
        }
        let root = open.tree.root();
        let next = open.epoch + 1;
        {
            let db = self.db.lock();
            let tx = db.unchecked_transaction().map_err(sql)?;
            tx.execute(
                "UPDATE epochs SET closed_at = ?2, root = ?3 WHERE epoch = ?1",
                params![open.epoch, now, root.to_bytes().to_vec()],
            )
            .map_err(sql)?;
            tx.execute("INSERT INTO epochs (epoch, opened_at) VALUES (?1, ?2)", params![next, now]).map_err(sql)?;
            tx.commit().map_err(sql)?;
        }
        let closed = std::mem::replace(open, Open { epoch: next, opened_at: now, tree: Tree::new() });
        tracing::info!(epoch = closed.epoch, tokens = closed.tree.len(), "issuance epoch closed");
        self.closed.lock().insert(closed.epoch, closed.tree);
        Ok(())
    }

    /// Publishes the open epoch's root now (tests; an operator rotating early).
    pub fn close_now(&self, now: u64) -> Result<()> {
        let mut open = self.open.lock();
        self.close_if_due(&mut open, now, true)
    }

    /// Issues a batch of tokens for `leaves`.
    pub fn issue(&self, api_key: &str, leaves: &[Digest], now: u64) -> Result<(u64, Vec<u32>)> {
        let key = self.authorize(api_key)?;
        if leaves.len() != usize::from(self.settings.batch) {
            return Err(Error::BadRequest("an issuance request carries exactly one batch of leaves"));
        }
        let day = now / 86_400;
        {
            let db = self.db.lock();
            let used: u64 = db
                .query_row(
                    "SELECT count FROM issued WHERE key_hash = ?1 AND day = ?2",
                    params![key.to_vec(), day],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sql)?
                .unwrap_or(0);
            if used + leaves.len() as u64 > self.settings.daily_limit {
                return Err(Error::Quota);
            }
        }
        let mut open = self.open.lock();
        self.close_if_due(&mut open, now, false)?;
        if open.tree.len() + leaves.len() > TREE_CAPACITY {
            self.close_if_due(&mut open, now, true)?;
        }
        let db = self.db.lock();
        let tx = db.unchecked_transaction().map_err(sql)?;
        let mut indices = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            let index = open.tree.push(*leaf)?;
            tx.execute(
                "INSERT INTO leaves (epoch, idx, leaf) VALUES (?1, ?2, ?3)",
                params![open.epoch, index, leaf.to_bytes().to_vec()],
            )
            .map_err(sql)?;
            indices.push(index);
        }
        tx.execute(
            "INSERT INTO issued (key_hash, day, count) VALUES (?1, ?2, ?3)
             ON CONFLICT (key_hash, day) DO UPDATE SET count = count + excluded.count",
            params![key.to_vec(), day, leaves.len() as u64],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok((open.epoch, indices))
    }

    /// Paths for leaves of a closed epoch.
    pub fn paths(&self, api_key: &str, epoch: u64, indices: &[u32], now: u64) -> Result<Vec<TreePath>> {
        self.authorize(api_key)?;
        {
            let mut open = self.open.lock();
            self.close_if_due(&mut open, now, false)?;
            if epoch == open.epoch {
                return Err(Error::IssuanceOpen);
            }
        }
        if !self.closed.lock().contains_key(&epoch) {
            let tree = load_tree(&self.db.lock(), epoch)?;
            if tree.is_empty() {
                return Err(Error::BadRequest("no such epoch"));
            }
            self.closed.lock().insert(epoch, tree);
        }
        let closed = self.closed.lock();
        let tree = &closed[&epoch];
        indices.iter().map(|&i| tree.path(i).map_err(Error::from)).collect()
    }

    /// The roots tokens can be spent against now.
    pub fn roots(&self, now: u64) -> Result<Roots> {
        {
            let mut open = self.open.lock();
            self.close_if_due(&mut open, now, false)?;
        }
        let db = self.db.lock();
        let mut stmt = db
            .prepare("SELECT epoch, root, closed_at FROM epochs WHERE closed_at IS NOT NULL AND closed_at + ?1 > ?2 ORDER BY epoch")
            .map_err(sql)?;
        let rows = stmt
            .query_map(params![self.settings.validity_secs, now], |r| {
                Ok((r.get::<_, u64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, u64>(2)?))
            })
            .map_err(sql)?;
        let mut roots = Vec::new();
        for row in rows {
            let (epoch, root, closed_at) = row.map_err(sql)?;
            roots.push(RootEntry {
                epoch,
                root: Digest::from_bytes(&root)?,
                closed_at,
                expires_at: closed_at + self.settings.validity_secs,
            });
        }
        Ok(Roots { roots })
    }

    /// Spends a token: its root must be published and current, its proof valid and its
    /// nullifier unused.
    pub fn spend(&self, spend: &SpendProof, now: u64) -> Result<()> {
        let roots = self.roots(now)?;
        let epoch = roots.roots.iter().find(|r| r.root == spend.root).ok_or(Error::TokenRootUnknown)?.epoch;
        token::verify(spend).map_err(|e| Error::TokenInvalid(e.to_string()))?;
        let db = self.db.lock();
        let inserted = db
            .execute(
                "INSERT OR IGNORE INTO spent (nullifier, epoch, spent_at) VALUES (?1, ?2, ?3)",
                params![spend.nullifier.to_bytes().to_vec(), epoch, now],
            )
            .map_err(sql)?;
        if inserted == 0 {
            return Err(Error::TokenSpent);
        }
        Ok(())
    }

    /// Forgets nullifiers of epochs whose roots have expired (their tokens can't be spent).
    pub fn prune(&self, now: u64) -> Result<usize> {
        let db = self.db.lock();
        db.execute(
            "DELETE FROM spent WHERE epoch IN
                 (SELECT epoch FROM epochs WHERE closed_at IS NOT NULL AND closed_at + ?1 <= ?2)",
            params![self.settings.validity_secs, now],
        )
        .map_err(sql)
    }

    pub fn batch(&self) -> u16 {
        self.settings.batch
    }

    pub fn settings(&self) -> &IssuanceSettings {
        &self.settings
    }
}

fn load_tree(db: &Connection, epoch: u64) -> Result<Tree> {
    let mut stmt = db.prepare("SELECT leaf FROM leaves WHERE epoch = ?1 ORDER BY idx").map_err(sql)?;
    let leaves = stmt.query_map(params![epoch], |r| r.get::<_, Vec<u8>>(0)).map_err(sql)?;
    let mut tree = Tree::new();
    for leaf in leaves {
        tree.push(Digest::from_bytes(&leaf.map_err(sql)?)?)?;
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use megarpc_private_proto::token::Secret;

    use super::*;

    fn settings() -> IssuanceSettings {
        IssuanceSettings {
            api_keys: vec!["key-a".to_owned()],
            batch: 4,
            epoch_secs: 600,
            validity_secs: 3600,
            daily_limit: 8,
        }
    }

    #[test]
    fn issued_tokens_spend_once_against_published_roots() {
        let dir = tempfile::tempdir().unwrap();
        let tokens = Tokens::open(&dir.path().join("t.db"), settings(), 1000).unwrap();
        let secrets: Vec<Secret> = (0..4u8).map(|i| Secret::from_randomness([i; 32])).collect();
        let leaves: Vec<Digest> = secrets.iter().map(Secret::leaf).collect();
        assert!(matches!(tokens.issue("wrong", &leaves, 1000), Err(Error::Unauthorized)));
        assert!(matches!(tokens.issue("key-a", &leaves[..3], 1000), Err(Error::BadRequest(_))));
        let (epoch, indices) = tokens.issue("key-a", &leaves, 1000).unwrap();
        assert_eq!(indices, vec![0, 1, 2, 3]);
        // paths wait for the epoch to close; its root isn't published before
        assert!(matches!(tokens.paths("key-a", epoch, &indices, 1100), Err(Error::IssuanceOpen)));
        assert!(tokens.roots(1100).unwrap().roots.is_empty());
        let paths = tokens.paths("key-a", epoch, &indices, 1700).unwrap();
        let roots = tokens.roots(1700).unwrap();
        assert_eq!(roots.roots.len(), 1);
        let root = roots.roots[0].root;
        assert_eq!(paths[2].root_from(&leaves[2]).unwrap(), root);

        let spend = token::prove(&secrets[2], &paths[2], &root, [9; 32]).unwrap();
        tokens.spend(&spend, 1800).unwrap();
        assert!(matches!(tokens.spend(&spend, 1801), Err(Error::TokenSpent)), "a nullifier spends once");
        // a proof against a root megarpc didn't publish
        let own = Tree::from_leaves([secrets[0].leaf()]).unwrap();
        let forged = token::prove(&secrets[0], &own.path(0).unwrap(), &own.root(), [8; 32]).unwrap();
        assert!(matches!(tokens.spend(&forged, 1802), Err(Error::TokenRootUnknown)));
        // after the root expires nothing spends against it, and its nullifiers can go
        let late = token::prove(&secrets[1], &paths[1], &root, [7; 32]).unwrap();
        assert!(matches!(tokens.spend(&late, 1700 + 3600), Err(Error::TokenRootUnknown)));
        assert_eq!(tokens.prune(1700 + 3600).unwrap(), 1);
        // the daily limit
        tokens.issue("key-a", &leaves, 1900).unwrap();
        assert!(matches!(tokens.issue("key-a", &leaves, 1901), Err(Error::Quota)));
    }

    #[test]
    fn issuance_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        let leaves: Vec<Digest> = (0..4u8).map(|i| Secret::from_randomness([i; 32]).leaf()).collect();
        let (epoch, _) = {
            let tokens = Tokens::open(&path, settings(), 1000).unwrap();
            tokens.issue("key-a", &leaves, 1000).unwrap()
        };
        let tokens = Tokens::open(&path, settings(), 1200).unwrap();
        let (again, indices) = tokens.issue("key-a", &leaves, 1200).unwrap();
        assert_eq!((again, indices[0]), (epoch, 4), "the open epoch's tree was reloaded");
        tokens.close_now(1300).unwrap();
        assert_eq!(
            tokens.roots(1300).unwrap().roots[0].root,
            Tree::from_leaves(leaves.iter().chain(&leaves).copied()).unwrap().root()
        );
    }
}
