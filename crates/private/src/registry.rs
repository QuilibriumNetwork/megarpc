//! Registrations: queries a client uploads once under a pseudonym and has answered many times.
//!
//! A registration is the one link the design accepts: megarpc can tell that a pseudonym's lookups
//! concern the same (unknown) records. It lasts a fixed time and a fixed number of lookups, costs
//! a token to make, and its queries arrive in fixed-size chunks that can resume after a dropped
//! connection.

use std::path::Path;

use megarpc_private_proto::tables::TableKind;
use megarpc_private_proto::wire::{ItemSpec, Pseudonym, UPLOAD_CHUNK};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};

use crate::{Error, Result};

/// Items a registration holds at most: an account and its holdings row, or a tail's rows (the
/// largest tier's).
pub const MAX_ITEMS: usize = 64;

pub struct Registry {
    db: Mutex<Connection>,
    ttl_secs: u64,
    lookups: u64,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry").field("ttl_secs", &self.ttl_secs).finish_non_exhaustive()
    }
}

fn sql(e: rusqlite::Error) -> Error {
    Error::Storage(e.to_string())
}

fn table_code(t: TableKind) -> u8 {
    match t {
        TableKind::Accounts => 0,
        TableKind::Holdings => 1,
    }
}

fn table_from(code: u8) -> Result<TableKind> {
    match code {
        0 => Ok(TableKind::Accounts),
        1 => Ok(TableKind::Holdings),
        _ => Err(Error::Storage("unknown table code".to_owned())),
    }
}

/// An item's row: table, epoch, bucket, generation and (once uploaded) query.
type ItemRow = (u8, u64, u32, u32, Option<Vec<u8>>);

/// A registered item ready to answer.
#[derive(Clone, Debug)]
pub struct Registered {
    pub chain_id: u64,
    pub item: ItemSpec,
    pub query: Vec<u8>,
}

impl Registry {
    pub fn open(path: &Path, ttl_secs: u64, lookups: u64) -> Result<Self> {
        let db = Connection::open(path).map_err(sql)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS registrations (pseudonym BLOB PRIMARY KEY, chain_id INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL, lookups_left INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS items (pseudonym BLOB NOT NULL, item INTEGER NOT NULL, tbl INTEGER NOT NULL,
                 epoch INTEGER NOT NULL, bucket INTEGER NOT NULL, generation INTEGER NOT NULL,
                 query_len INTEGER NOT NULL, chunks INTEGER NOT NULL, query BLOB,
                 PRIMARY KEY (pseudonym, item));
             CREATE TABLE IF NOT EXISTS chunks (pseudonym BLOB NOT NULL, item INTEGER NOT NULL, chunk INTEGER NOT NULL,
                 data BLOB NOT NULL, PRIMARY KEY (pseudonym, item, chunk));",
        )
        .map_err(sql)?;
        Ok(Self { db: Mutex::new(db), ttl_secs, lookups })
    }

    /// Registers `items` (with their queries' lengths) under `pseudonym`.
    pub fn register(
        &self,
        pseudonym: &Pseudonym,
        chain_id: u64,
        items: &[(ItemSpec, usize)],
        now: u64,
    ) -> Result<(u64, u64)> {
        if items.is_empty() || items.len() > MAX_ITEMS {
            return Err(Error::BadRequest("a registration holds 1 to 64 items"));
        }
        let expires_at = now + self.ttl_secs;
        let db = self.db.lock();
        let tx = db.unchecked_transaction().map_err(sql)?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO registrations (pseudonym, chain_id, expires_at, lookups_left) VALUES (?1, ?2, ?3, ?4)",
                params![pseudonym.to_vec(), chain_id, expires_at, self.lookups],
            )
            .map_err(sql)?;
        if inserted == 0 {
            return Err(Error::BadRequest("that pseudonym is in use: pick a fresh one"));
        }
        for (i, (spec, len)) in items.iter().enumerate() {
            tx.execute(
                "INSERT INTO items (pseudonym, item, tbl, epoch, bucket, generation, query_len, chunks)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    pseudonym.to_vec(),
                    i as u32,
                    table_code(spec.table),
                    spec.epoch,
                    spec.bucket,
                    spec.generation,
                    *len as u64,
                    len.div_ceil(UPLOAD_CHUNK) as u32
                ],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)?;
        Ok((expires_at, self.lookups))
    }

    fn live(db: &Connection, pseudonym: &Pseudonym, now: u64) -> Result<(u64, u64)> {
        let row: Option<(u64, u64, u64)> = db
            .query_row(
                "SELECT chain_id, expires_at, lookups_left FROM registrations WHERE pseudonym = ?1",
                params![pseudonym.to_vec()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sql)?;
        match row {
            Some((chain_id, expires_at, left)) if expires_at > now => Ok((chain_id, left)),
            _ => Err(Error::UnknownPseudonym),
        }
    }

    /// Stores chunk `chunk` of item `item`'s query; returns the chunks received and whether the
    /// query is whole.
    pub fn upload(&self, pseudonym: &Pseudonym, item: u16, chunk: u32, data: &[u8], now: u64) -> Result<(u32, bool)> {
        if data.len() != UPLOAD_CHUNK {
            return Err(Error::BadRequest("every chunk is exactly one upload chunk long"));
        }
        let db = self.db.lock();
        Self::live(&db, pseudonym, now)?;
        let (chunks, query_len, done): (u32, u64, bool) = db
            .query_row(
                "SELECT chunks, query_len, query IS NOT NULL FROM items WHERE pseudonym = ?1 AND item = ?2",
                params![pseudonym.to_vec(), item],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sql)?
            .ok_or(Error::BadRequest("no such item"))?;
        if done {
            return Ok((chunks, true));
        }
        if chunk >= chunks {
            return Err(Error::BadRequest("no such chunk"));
        }
        let tx = db.unchecked_transaction().map_err(sql)?;
        tx.execute(
            "INSERT OR IGNORE INTO chunks (pseudonym, item, chunk, data) VALUES (?1, ?2, ?3, ?4)",
            params![pseudonym.to_vec(), item, chunk, data],
        )
        .map_err(sql)?;
        let received: u32 = tx
            .query_row(
                "SELECT COUNT(*) FROM chunks WHERE pseudonym = ?1 AND item = ?2",
                params![pseudonym.to_vec(), item],
                |r| r.get(0),
            )
            .map_err(sql)?;
        let complete = received == chunks;
        if complete {
            let mut query = Vec::with_capacity(chunks as usize * UPLOAD_CHUNK);
            {
                let mut stmt = tx
                    .prepare("SELECT data FROM chunks WHERE pseudonym = ?1 AND item = ?2 ORDER BY chunk")
                    .map_err(sql)?;
                let rows =
                    stmt.query_map(params![pseudonym.to_vec(), item], |r| r.get::<_, Vec<u8>>(0)).map_err(sql)?;
                for row in rows {
                    query.extend(row.map_err(sql)?);
                }
            }
            query.truncate(query_len as usize);
            tx.execute(
                "UPDATE items SET query = ?3 WHERE pseudonym = ?1 AND item = ?2",
                params![pseudonym.to_vec(), item, query],
            )
            .map_err(sql)?;
            tx.execute("DELETE FROM chunks WHERE pseudonym = ?1 AND item = ?2", params![pseudonym.to_vec(), item])
                .map_err(sql)?;
        }
        tx.commit().map_err(sql)?;
        Ok((received, complete))
    }

    /// Item `item`'s query, counting one lookup against the registration.
    pub fn take(&self, pseudonym: &Pseudonym, item: u16, now: u64) -> Result<Registered> {
        let db = self.db.lock();
        let (chain_id, left) = Self::live(&db, pseudonym, now)?;
        if left == 0 {
            return Err(Error::Quota);
        }
        let row: Option<ItemRow> = db
            .query_row(
                "SELECT tbl, epoch, bucket, generation, query FROM items WHERE pseudonym = ?1 AND item = ?2",
                params![pseudonym.to_vec(), item],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(sql)?;
        let (tbl, epoch, bucket, generation, query) = row.ok_or(Error::BadRequest("no such item"))?;
        let query = query.ok_or(Error::Incomplete)?;
        db.execute(
            "UPDATE registrations SET lookups_left = lookups_left - 1 WHERE pseudonym = ?1",
            params![pseudonym.to_vec()],
        )
        .map_err(sql)?;
        Ok(Registered { chain_id, item: ItemSpec { table: table_from(tbl)?, epoch, bucket, generation }, query })
    }

    pub fn unregister(&self, pseudonym: &Pseudonym) -> Result<()> {
        let db = self.db.lock();
        let p = pseudonym.to_vec();
        db.execute("DELETE FROM chunks WHERE pseudonym = ?1", params![p]).map_err(sql)?;
        db.execute("DELETE FROM items WHERE pseudonym = ?1", params![p]).map_err(sql)?;
        db.execute("DELETE FROM registrations WHERE pseudonym = ?1", params![p]).map_err(sql)?;
        Ok(())
    }

    /// Drops expired registrations.
    pub fn prune(&self, now: u64) -> Result<usize> {
        let db = self.db.lock();
        let expired = "SELECT pseudonym FROM registrations WHERE expires_at <= ?1";
        db.execute(&format!("DELETE FROM chunks WHERE pseudonym IN ({expired})"), params![now]).map_err(sql)?;
        db.execute(&format!("DELETE FROM items WHERE pseudonym IN ({expired})"), params![now]).map_err(sql)?;
        db.execute("DELETE FROM registrations WHERE expires_at <= ?1", params![now]).map_err(sql)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(bucket: u32) -> ItemSpec {
        ItemSpec { table: TableKind::Accounts, epoch: 1, bucket, generation: 0 }
    }

    #[test]
    fn queries_arrive_in_chunks_and_answer_until_the_quota_or_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let reg = Registry::open(&dir.path().join("r.db"), 100, 2).unwrap();
        let p = [1u8; 32];
        let len = UPLOAD_CHUNK + 10;
        let query: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        reg.register(&p, 1, &[(spec(3), len)], 1000).unwrap();
        assert!(reg.register(&p, 1, &[(spec(3), len)], 1000).is_err(), "a pseudonym registers once");
        assert!(matches!(reg.take(&p, 0, 1000), Err(Error::Incomplete)));
        // chunks out of order, one resent
        let mut second = query[UPLOAD_CHUNK..].to_vec();
        second.resize(UPLOAD_CHUNK, 0);
        assert_eq!(reg.upload(&p, 0, 1, &second, 1001).unwrap(), (1, false));
        assert_eq!(reg.upload(&p, 0, 1, &second, 1001).unwrap(), (1, false));
        assert!(reg.upload(&p, 0, 0, &query[..10], 1001).is_err(), "short chunks are refused");
        assert_eq!(reg.upload(&p, 0, 0, &query[..UPLOAD_CHUNK], 1002).unwrap(), (2, true));
        let r = reg.take(&p, 0, 1003).unwrap();
        assert_eq!((r.chain_id, r.item, r.query), (1, spec(3), query));
        reg.take(&p, 0, 1004).unwrap();
        assert!(matches!(reg.take(&p, 0, 1005), Err(Error::Quota)));
        // expiry
        let q = [2u8; 32];
        reg.register(&q, 1, &[(spec(1), 5)], 1000).unwrap();
        assert!(matches!(reg.take(&q, 0, 1100), Err(Error::UnknownPseudonym)));
        assert_eq!(reg.prune(1100).unwrap(), 2);
        reg.unregister(&p).unwrap();
        assert!(matches!(reg.take(&p, 0, 1006), Err(Error::UnknownPseudonym)));
    }
}
