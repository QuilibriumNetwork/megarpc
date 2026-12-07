//! The table set a Taiko node's MDBX database must be opened with.
//!
//! Moved here from upstream's `alethia-reth-cli` (`crates/cli/src/tables.rs`), which opens the
//! node database with `reth_db::init_db_for::<_, TaikoTables>` so the Taiko tables exist. The
//! engine API and the `taiko_` / `taikoAuth_` RPC namespaces read and write these tables.
use crate::model::Tables as TaikoDbTables;
use reth_db::{TableSet, Tables, table::TableInfo};

/// A set of tables used by Taiko network.
#[derive(Debug, Clone, Copy, Default)]
pub struct TaikoTables;

impl TableSet for TaikoTables {
    /// Returns an iterator over the tables, combines the default Reth tables with the
    /// Taiko-specific tables.
    fn tables() -> Box<dyn Iterator<Item = Box<dyn TableInfo>>> {
        Box::new(
            Tables::ALL
                .iter()
                .map(|table| Box::new(*table) as Box<dyn TableInfo>)
                .chain(TaikoDbTables::ALL.iter().map(|table| Box::new(*table) as Box<dyn TableInfo>)),
        )
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_taiko_tables_len() {
        assert!(TaikoTables::tables().count() > Tables::ALL.len());
    }
}
