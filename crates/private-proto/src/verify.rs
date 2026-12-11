//! Checking an answer against megarpc's signed table root: the client's half of the integrity tree.
//!
//! What a check proves: the bin (or row of bins) the client decoded, the stash it was handed and,
//! laid out in rows, the bucket's row index are what the table held at the answer's block, under
//! the root megarpc signed for that block, which commits to every bin of every bucket. It doesn't
//! prove the table matches the chain's state root.

use crate::signed::{Context, Verifier};
use crate::tables::{
    Placement, bin_hash, bucket_root, digest_count, digest_hash, digest_place, row_bucket_root, stash_hash, verify_path,
};
use crate::wire::{Answer, Location, TableParams, TableRoot};

/// Why an answer didn't check out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntegrityError {
    #[error("the root isn't megarpc's: {0}")]
    Signature(String),
    #[error("the root is for another table, epoch, block or layout")]
    WrongRoot,
    #[error("the bin isn't the one the digest records")]
    Bin,
    #[error("the digest record isn't the bucket's")]
    Digest,
    #[error("the bucket isn't under the root")]
    Bucket,
}

/// Checks `answer` for the bin (laid out in bins) or row (in rows) at `at`, given what the client
/// decoded of it (the bin's record, or the row's, one per column) and its digest record, against
/// the root megarpc signed (`verifier` holds its pinned key).
pub fn verify_answer(
    params: &TableParams,
    verifier: &Verifier,
    at: Location,
    answer: &Answer,
    records: &[Vec<u8>],
    digest_record: &[u8],
) -> Result<TableRoot, IntegrityError> {
    let proof = &answer.proof;
    let root: TableRoot =
        verifier.open(Context::TableRoot, &proof.root).map_err(|e| IntegrityError::Signature(e.to_string()))?;
    if root.chain_id != params.chain_id
        || root.table != params.table
        || root.epoch != params.epoch
        || root.buckets != params.buckets
        || root.block_number != answer.block_number
        || root.block_hash != answer.block_hash
    {
        return Err(IntegrityError::WrongRoot);
    }
    let pir = params.pir_params().map_err(|_| IntegrityError::WrongRoot)?;
    // a bin's index, or each of a row's bins' (row + column * rows)
    let bins: Vec<usize> = match params.placement {
        Placement::Bins => vec![at.bin],
        Placement::Rows => (0..pir.cols()).map(|col| at.bin + col * pir.rows()).collect(),
    };
    if records.len() != bins.len() || at.bin >= pir.records() {
        return Err(IntegrityError::Bin);
    }
    let mut record_index = None;
    for (bin, record) in bins.iter().zip(records) {
        let (r, slot) = digest_place(params.placement, pir.rows(), *bin);
        if record_index.is_some_and(|i| i != r)
            || digest_record.get(slot * 32..(slot + 1) * 32) != Some(bin_hash(record).as_slice())
        {
            return Err(IntegrityError::Bin);
        }
        record_index = Some(r);
    }
    let r = record_index.ok_or(IntegrityError::Bin)?;
    if proof.digest_hashes.len() != digest_count(params.placement, pir.records(), pir.rows())
        || proof.digest_hashes.get(r) != Some(&digest_hash(digest_record))
    {
        return Err(IntegrityError::Digest);
    }
    let stash = stash_hash(&answer.stash);
    let leaf = match params.placement {
        Placement::Bins => bucket_root(at.bucket, at.generation, &stash, &proof.digest_hashes),
        Placement::Rows => row_bucket_root(at.bucket, at.generation, &stash, &answer.rows, &proof.digest_hashes),
    };
    if !verify_path(&leaf, at.bucket as usize, &proof.bucket_path, &root.root) {
        return Err(IntegrityError::Bucket);
    }
    Ok(root)
}
