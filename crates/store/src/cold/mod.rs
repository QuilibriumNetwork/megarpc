//! The cold store: per-chain history on SQLite.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, B256, U256};
use megarpc_types::{
    ChainId, IndexedBlock, NftMetadata, Provenance, TokenMetadata, TokenType, Transfer, TransferDirection,
    TransferKind, TransferQuery,
};
use parking_lot::Mutex;
use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params, params_from_iter};

use crate::{Result, StoreError};

const MIGRATIONS: &[(&str, &str)] = &[("001_initial", include_str!("../../migrations/001_initial.sql"))];
const MAX_IDLE_READERS: usize = 8;

/// One page of transfer history and how many transfers match in total.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransferPage {
    pub transfers: Vec<Transfer>,
    pub total: u64,
}

pub struct ColdStore {
    chain_id: ChainId,
    path: PathBuf,
    writer: Mutex<Connection>,
    readers: Mutex<Vec<Connection>>,
}

impl std::fmt::Debug for ColdStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColdStore").field("chain_id", &self.chain_id).field("path", &self.path).finish()
    }
}

impl ColdStore {
    pub fn open(path: impl AsRef<Path>, chain_id: ChainId) -> Result<Self> {
        let path = path.as_ref().to_owned();
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)
                .map_err(|e| StoreError::Invalid(format!("creating {}: {e}", dir.display())))?;
        }
        let mut writer = Connection::open(&path)?;
        writer.pragma_update(None, "journal_mode", "wal")?;
        // NORMAL can lose the newest commit on power loss; the hot store's
        // revert data replays it on the next open.
        writer.pragma_update(None, "synchronous", "normal")?;
        writer.busy_timeout(std::time::Duration::from_secs(5))?;
        migrate(&mut writer)?;
        Ok(Self { chain_id, path, writer: Mutex::new(writer), readers: Mutex::new(Vec::new()) })
    }

    /// Opens a store another process may be writing, only to read it.
    pub fn open_read_only(path: impl AsRef<Path>, chain_id: ChainId) -> Result<Self> {
        let path = path.as_ref().to_owned();
        let conn =
            Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(Self { chain_id, path, writer: Mutex::new(conn), readers: Mutex::new(Vec::new()) })
    }

    pub fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    /// The bytes of each resolved token's symbol and name.
    pub fn token_text_bytes(&self) -> Result<Vec<(Address, usize, usize)>> {
        self.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT address, length(CAST(symbol AS BLOB)), length(CAST(name AS BLOB)) FROM tokens
                 WHERE resolved_at > 0",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<i64>>(2)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (address, symbol, name) = row?;
                if address.len() == 20 {
                    let bytes = |n: Option<i64>| n.unwrap_or(0).max(0) as usize;
                    out.push((Address::from_slice(&address), bytes(symbol), bytes(name)));
                }
            }
            Ok(out)
        })
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = match self.readers.lock().pop() {
            Some(conn) => conn,
            None => {
                let conn = Connection::open_with_flags(
                    &self.path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                conn.busy_timeout(std::time::Duration::from_secs(5))?;
                conn
            }
        };
        let out = f(&conn);
        let mut idle = self.readers.lock();
        if idle.len() < MAX_IDLE_READERS {
            idle.push(conn);
        }
        out
    }

    /// The last block whose history is committed here.
    pub fn cursor(&self) -> Result<Option<(u64, B256)>> {
        let conn = self.writer.lock();
        Ok(conn
            .query_row("SELECT block_number, block_hash FROM cursor WHERE id = 0", [], |r| {
                Ok((r.get::<_, i64>(0)? as u64, b256(r, 1)?))
            })
            .optional()?)
    }

    /// The hash of the block recorded at `number`, if any.
    pub fn indexed_block_hash(&self, number: u64) -> Result<Option<B256>> {
        let conn = self.writer.lock();
        Ok(conn
            .query_row("SELECT block_hash FROM indexed_blocks WHERE block_number = ?1", [number as i64], |r| b256(r, 0))
            .optional()?)
    }

    /// Writes blocks' transfers and records, and moves the cursor, in one
    /// transaction. Rewriting a block that's already present is a no-op.
    pub fn write_blocks(&self, blocks: &[IndexedBlock], cursor: (u64, B256)) -> Result<()> {
        let mut conn = self.writer.lock();
        let tx = conn.transaction()?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT OR IGNORE INTO transfers (block_number, tx_index, kind, log_index, sub_index, block_hash,
                 tx_hash, from_address, to_address, token_address, token_id, value, token_type, timestamp, provenance)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )?;
            let mut record = tx.prepare_cached(
                "INSERT INTO indexed_blocks (block_number, block_hash, parent_hash, timestamp, transfer_count, indexed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (block_number) DO UPDATE SET block_hash = excluded.block_hash,
                 parent_hash = excluded.parent_hash, timestamp = excluded.timestamp,
                 transfer_count = excluded.transfer_count, indexed_at = excluded.indexed_at",
            )?;
            let now = unix_now();
            for block in blocks {
                if block.chain_id != self.chain_id {
                    return Err(StoreError::Invalid(format!(
                        "block for chain {} given to chain {}'s store",
                        block.chain_id, self.chain_id
                    )));
                }
                for t in &block.transfers {
                    insert.execute(params![
                        t.block_number as i64,
                        t.tx_index,
                        t.kind as u8,
                        t.log_index,
                        t.sub_index,
                        t.block_hash.as_slice(),
                        t.tx_hash.as_slice(),
                        t.from.as_slice(),
                        t.to.as_slice(),
                        t.token_address.as_slice(),
                        t.token_id.map(|id| id.to_be_bytes::<32>().to_vec()),
                        t.value.to_be_bytes::<32>().as_slice(),
                        t.token_type as u8,
                        t.timestamp as i64,
                        t.provenance as u8,
                    ])?;
                }
                record.execute(params![
                    block.number as i64,
                    block.hash.as_slice(),
                    block.parent_hash.as_slice(),
                    block.timestamp as i64,
                    block.transfers.len() as i64,
                    now,
                ])?;
            }
            set_cursor(&tx, cursor)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Adds transfers found after a block was indexed (internal native
    /// transfers) to its history, if the block at `number` is still `hash`.
    /// Returns false, writing nothing, if it isn't. Adding the same transfers
    /// again is a no-op.
    pub fn add_transfers(&self, number: u64, hash: B256, transfers: &[Transfer]) -> Result<bool> {
        let mut conn = self.writer.lock();
        let tx = conn.transaction()?;
        let indexed: Option<B256> = tx
            .query_row("SELECT block_hash FROM indexed_blocks WHERE block_number = ?1", [number as i64], |r| b256(r, 0))
            .optional()?;
        if indexed != Some(hash) {
            return Ok(false);
        }
        let mut added = 0i64;
        {
            let mut insert = tx.prepare_cached(
                "INSERT OR IGNORE INTO transfers (block_number, tx_index, kind, log_index, sub_index, block_hash,
                 tx_hash, from_address, to_address, token_address, token_id, value, token_type, timestamp, provenance)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )?;
            for t in transfers {
                if t.chain_id != self.chain_id || t.block_number != number || t.block_hash != hash {
                    return Err(StoreError::Invalid(format!(
                        "transfer for chain {} block {} given for chain {} block {number}",
                        t.chain_id, t.block_number, self.chain_id
                    )));
                }
                added += insert.execute(params![
                    t.block_number as i64,
                    t.tx_index,
                    t.kind as u8,
                    t.log_index,
                    t.sub_index,
                    t.block_hash.as_slice(),
                    t.tx_hash.as_slice(),
                    t.from.as_slice(),
                    t.to.as_slice(),
                    t.token_address.as_slice(),
                    t.token_id.map(|id| id.to_be_bytes::<32>().to_vec()),
                    t.value.to_be_bytes::<32>().as_slice(),
                    t.token_type as u8,
                    t.timestamp as i64,
                    t.provenance as u8,
                ])? as i64;
            }
        }
        tx.execute(
            "UPDATE indexed_blocks SET transfer_count = transfer_count + ?2 WHERE block_number = ?1",
            params![number as i64, added],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Removes blocks' history and moves the cursor, in one transaction.
    pub fn delete_blocks(&self, numbers: &[u64], cursor: (u64, B256)) -> Result<()> {
        let mut conn = self.writer.lock();
        let tx = conn.transaction()?;
        for &n in numbers {
            tx.execute("DELETE FROM transfers WHERE block_number = ?1", [n as i64])?;
            tx.execute("DELETE FROM indexed_blocks WHERE block_number = ?1", [n as i64])?;
        }
        set_cursor(&tx, cursor)?;
        tx.commit()?;
        Ok(())
    }

    /// Removes the history of every block above `number`. Used to repair a
    /// crash between a hot-store revert and the matching cold-store delete.
    pub fn delete_above(&self, number: u64, cursor: (u64, B256)) -> Result<()> {
        let mut conn = self.writer.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM transfers WHERE block_number > ?1", [number as i64])?;
        tx.execute("DELETE FROM indexed_blocks WHERE block_number > ?1", [number as i64])?;
        set_cursor(&tx, cursor)?;
        tx.commit()?;
        Ok(())
    }

    /// Removes the history of blocks older than `timestamp` (a pruned node's window), up to the
    /// block below the cursor, a chunk of blocks per transaction. Returns how many transfers went.
    pub fn prune_before(&self, timestamp: u64) -> Result<u64> {
        const CHUNK: i64 = 10_000;
        let (first, last) = {
            let conn = self.writer.lock();
            let cursor: Option<i64> =
                conn.query_row("SELECT block_number FROM cursor WHERE id = 0", [], |r| r.get(0)).optional()?;
            let Some(cursor) = cursor else { return Ok(0) };
            let last: Option<i64> = conn.query_row(
                "SELECT MAX(block_number) FROM indexed_blocks WHERE timestamp < ?1 AND block_number < ?2",
                params![timestamp as i64, cursor],
                |r| r.get(0),
            )?;
            let Some(last) = last else { return Ok(0) };
            let first: i64 = conn.query_row("SELECT MIN(block_number) FROM indexed_blocks", [], |r| r.get(0))?;
            (first, last)
        };
        let mut removed = 0u64;
        let mut from = first;
        while from <= last {
            let to = (from + CHUNK - 1).min(last);
            let mut conn = self.writer.lock();
            let tx = conn.transaction()?;
            removed +=
                tx.execute("DELETE FROM transfers WHERE block_number >= ?1 AND block_number <= ?2", [from, to])? as u64;
            tx.execute("DELETE FROM indexed_blocks WHERE block_number >= ?1 AND block_number <= ?2", [from, to])?;
            tx.commit()?;
            from = to + 1;
        }
        Ok(removed)
    }

    /// Every transfer in blocks `from..=to`, in chain order.
    pub fn block_transfers(&self, from: u64, to: u64) -> Result<Vec<Transfer>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT block_number, tx_index, kind, log_index, sub_index, block_hash, tx_hash, from_address,
                 to_address, token_address, token_id, value, token_type, timestamp, provenance
                 FROM transfers WHERE block_number BETWEEN ?1 AND ?2
                 ORDER BY block_number, tx_index, kind, log_index, sub_index",
            )?;
            let rows = stmt.query_map(params![from as i64, to as i64], |r| transfer_row(self.chain_id, r))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    /// Transfers involving `address`, newest first, and how many match.
    pub fn transfers(&self, address: Address, q: &TransferQuery) -> Result<TransferPage> {
        let mut clauses = Vec::new();
        let mut args: Vec<Value> = Vec::new();
        let addr = Value::Blob(address.to_vec());
        match q.direction {
            TransferDirection::Both => {
                clauses.push("(from_address = ? OR to_address = ?)");
                args.push(addr.clone());
                args.push(addr);
            }
            TransferDirection::Incoming => {
                clauses.push("to_address = ?");
                args.push(addr);
            }
            TransferDirection::Outgoing => {
                clauses.push("from_address = ?");
                args.push(addr);
            }
        }
        if let Some(token) = q.token_address {
            clauses.push("token_address = ?");
            args.push(Value::Blob(token.to_vec()));
        }
        if let Some(token_type) = q.token_type {
            clauses.push("token_type = ?");
            args.push(Value::Integer(token_type as i64));
        }
        if let Some(from) = q.from_block {
            clauses.push("block_number >= ?");
            args.push(Value::Integer(sql_int(from)));
        }
        if let Some(to) = q.to_block {
            clauses.push("block_number <= ?");
            args.push(Value::Integer(sql_int(to)));
        }
        let filter = clauses.join(" AND ");

        self.read(|conn| {
            let total: i64 = conn.query_row(
                &format!("SELECT COUNT(*) FROM transfers WHERE {filter}"),
                params_from_iter(&args),
                |r| r.get(0),
            )?;

            let mut page_args = args.clone();
            page_args.push(Value::Integer(i64::from(q.effective_limit())));
            page_args.push(Value::Integer(sql_int(q.offset)));
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT block_number, tx_index, kind, log_index, sub_index, block_hash, tx_hash, from_address,
                 to_address, token_address, token_id, value, token_type, timestamp, provenance
                 FROM transfers WHERE {filter}
                 ORDER BY block_number DESC, tx_index DESC, log_index DESC, kind DESC, sub_index DESC
                 LIMIT ? OFFSET ?"
            ))?;
            let transfers = stmt
                .query_map(params_from_iter(&page_args), |r| transfer_row(self.chain_id, r))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(TransferPage { transfers, total: total as u64 })
        })
    }

    pub fn token_metadata(&self, token: Address) -> Result<Option<TokenMetadata>> {
        self.read(|conn| {
            Ok(conn
                .query_row(
                    "SELECT name, symbol, decimals, token_type, total_supply, logo_uri, resolved_at
                     FROM tokens WHERE address = ?1",
                    [token.as_slice()],
                    |r| {
                        Ok(TokenMetadata {
                            chain_id: self.chain_id,
                            address: token,
                            name: r.get(0)?,
                            symbol: r.get(1)?,
                            decimals: r.get(2)?,
                            token_type: token_type(r, 3)?,
                            total_supply: r.get::<_, Option<Vec<u8>>>(4)?.map(|b| U256::from_be_slice(&b)),
                            logo_uri: r.get(5)?,
                            resolved_at: r.get::<_, i64>(6)? as u64,
                        })
                    },
                )
                .optional()?)
        })
    }

    pub fn set_token_metadata(&self, meta: &TokenMetadata) -> Result<()> {
        self.writer.lock().execute(
            "INSERT INTO tokens (address, name, symbol, decimals, token_type, total_supply, logo_uri, resolved_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (address) DO UPDATE SET name = excluded.name, symbol = excluded.symbol,
             decimals = excluded.decimals, token_type = excluded.token_type, total_supply = excluded.total_supply,
             logo_uri = excluded.logo_uri, resolved_at = excluded.resolved_at",
            params![
                meta.address.as_slice(),
                meta.name,
                meta.symbol,
                meta.decimals,
                meta.token_type as u8,
                meta.total_supply.map(|s| s.to_be_bytes::<32>().to_vec()),
                meta.logo_uri,
                meta.resolved_at as i64,
            ],
        )?;
        Ok(())
    }

    pub fn nft_metadata(&self, token: Address, id: U256) -> Result<Option<NftMetadata>> {
        self.read(|conn| {
            Ok(conn
                .query_row(
                    "SELECT name, description, image_uri, external_url, attributes_json, resolved_at
                     FROM nft_metadata WHERE token_address = ?1 AND token_id = ?2",
                    params![token.as_slice(), id.to_be_bytes::<32>().as_slice()],
                    |r| {
                        Ok(NftMetadata {
                            chain_id: self.chain_id,
                            token_address: token,
                            token_id: id,
                            name: r.get(0)?,
                            description: r.get(1)?,
                            image_uri: r.get(2)?,
                            external_url: r.get(3)?,
                            attributes_json: r.get(4)?,
                            resolved_at: r.get::<_, i64>(5)? as u64,
                        })
                    },
                )
                .optional()?)
        })
    }

    pub fn set_nft_metadata(&self, meta: &NftMetadata) -> Result<()> {
        self.writer.lock().execute(
            "INSERT OR REPLACE INTO nft_metadata (token_address, token_id, name, description, image_uri,
             external_url, attributes_json, resolved_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                meta.token_address.as_slice(),
                meta.token_id.to_be_bytes::<32>().as_slice(),
                meta.name,
                meta.description,
                meta.image_uri,
                meta.external_url,
                meta.attributes_json,
                meta.resolved_at as i64,
            ],
        )?;
        Ok(())
    }

    /// Records an account whose native balance change wasn't explained.
    pub fn record_mismatch(
        &self,
        block: u64,
        address: Address,
        expected: &str,
        actual: &str,
        detail: &str,
    ) -> Result<()> {
        self.writer.lock().execute(
            "INSERT OR REPLACE INTO reconcile_mismatch (block_number, address, expected, actual, detail, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![block as i64, address.as_slice(), expected, actual, detail, unix_now()],
        )?;
        Ok(())
    }

    pub fn mismatch_count(&self) -> Result<u64> {
        self.read(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM reconcile_mismatch", [], |r| r.get::<_, i64>(0))? as u64)
        })
    }
}

fn migrate(conn: &mut Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)",
    )?;
    for (version, sql) in MIGRATIONS {
        let applied: bool =
            conn.query_row("SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = ?1)", [version], |r| {
                r.get(0)
            })?;
        if !applied {
            let tx = conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![version, unix_now()],
            )?;
            tx.commit()?;
        }
    }
    Ok(())
}

fn set_cursor(conn: &Connection, (number, hash): (u64, B256)) -> Result<()> {
    conn.execute(
        "INSERT INTO cursor (id, block_number, block_hash) VALUES (0, ?1, ?2)
         ON CONFLICT (id) DO UPDATE SET block_number = excluded.block_number, block_hash = excluded.block_hash",
        params![number as i64, hash.as_slice()],
    )?;
    Ok(())
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// A caller's number as SQLite's integer: past `i64::MAX` it would wrap negative (`to_block` of
/// `u64::MAX` matching nothing, an offset that large starting from the first row), so it's held
/// there, which no stored block number or row count reaches.
fn sql_int(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn bad_column(i: usize, what: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Blob, what.into())
}

fn blob<const N: usize>(r: &Row<'_>, i: usize) -> rusqlite::Result<[u8; N]> {
    let v: Vec<u8> = r.get(i)?;
    v.try_into().map_err(|_| bad_column(i, "wrong length"))
}

fn b256(r: &Row<'_>, i: usize) -> rusqlite::Result<B256> {
    blob::<32>(r, i).map(B256::from)
}

fn address(r: &Row<'_>, i: usize) -> rusqlite::Result<Address> {
    blob::<20>(r, i).map(Address::from)
}

fn token_type(r: &Row<'_>, i: usize) -> rusqlite::Result<TokenType> {
    TokenType::from_u8(r.get(i)?).ok_or_else(|| bad_column(i, "unknown token type"))
}

fn transfer_row(chain_id: ChainId, r: &Row<'_>) -> rusqlite::Result<Transfer> {
    Ok(Transfer {
        chain_id,
        block_number: r.get::<_, i64>(0)? as u64,
        tx_index: r.get(1)?,
        kind: TransferKind::from_u8(r.get(2)?).ok_or_else(|| bad_column(2, "unknown transfer kind"))?,
        log_index: r.get(3)?,
        sub_index: r.get(4)?,
        block_hash: b256(r, 5)?,
        tx_hash: b256(r, 6)?,
        from: address(r, 7)?,
        to: address(r, 8)?,
        token_address: address(r, 9)?,
        token_id: r.get::<_, Option<Vec<u8>>>(10)?.map(|b| U256::from_be_slice(&b)),
        value: U256::from_be_bytes(blob::<32>(r, 11)?),
        token_type: token_type(r, 12)?,
        timestamp: r.get::<_, i64>(13)? as u64,
        provenance: match r.get::<_, u8>(14)? {
            1 => Provenance::Imported,
            _ => Provenance::Executed,
        },
    })
}

#[cfg(test)]
mod tests;
