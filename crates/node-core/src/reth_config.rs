//! The embedded node's own `reth.toml`.

use std::path::Path;

/// Blocks the staged sync executes before committing, and so before the
/// indexer receives them. reth's default (500,000) is meant for a node
/// with no extensions; every committed block is held in memory, with its
/// receipts and state reverts, until the indexer has taken it.
pub const EXECUTION_COMMIT_BLOCKS: u64 = 10_000;

/// Writes the node's `reth.toml` with megarpc's stage limits, unless it
/// already exists (an operator's own settings win).
pub fn seed(path: &Path) -> eyre::Result<()> {
    if path.exists() {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut config = reth_config::Config::default();
    config.stages.execution.max_blocks = Some(EXECUTION_COMMIT_BLOCKS);
    config.save(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn seeds_once_and_leaves_existing_files_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reth.toml");
        super::seed(&path).unwrap();
        let seeded = reth_config::Config::from_path(&path).unwrap();
        assert_eq!(seeded.stages.execution.max_blocks, Some(super::EXECUTION_COMMIT_BLOCKS));

        std::fs::write(&path, "").unwrap();
        super::seed(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }
}
