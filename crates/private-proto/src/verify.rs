//! Checking an answer against megarpc's signed table root: the client's half of the integrity tree.
//!
//! What a check proves: the bin the client decoded (and the stash it was handed) are what the
//! table held at the answer's block, under the root megarpc signed for that block, which commits
//! to every bin of every bucket. It doesn't prove the table matches the chain's state root.

use crate::signed::{Context, Verifier};
use crate::tables::{DIGEST_ARITY, bin_hash, bucket_root, digest_hash, digest_records, stash_hash, verify_path};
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

/// Checks `answer` for the bin at `at`, given the bin's record and its digest record as the
/// client decoded them, against the root megarpc signed (`verifier` holds its pinned key).
pub fn verify_answer(
    params: &TableParams,
    verifier: &Verifier,
    at: Location,
    answer: &Answer,
    bin_record: &[u8],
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
    let slot = at.bin % DIGEST_ARITY;
    if digest_record.get(slot * 32..(slot + 1) * 32) != Some(bin_hash(bin_record).as_slice()) {
        return Err(IntegrityError::Bin);
    }
    let bins = params.pir_params().map_err(|_| IntegrityError::WrongRoot)?.records();
    if proof.digest_hashes.len() != digest_records(bins)
        || proof.digest_hashes.get(at.bin / DIGEST_ARITY) != Some(&digest_hash(digest_record))
    {
        return Err(IntegrityError::Digest);
    }
    let leaf = bucket_root(at.bucket, at.generation, &stash_hash(&answer.stash), &proof.digest_hashes);
    if !verify_path(&leaf, at.bucket as usize, &proof.bucket_path, &root.root) {
        return Err(IntegrityError::Bucket);
    }
    Ok(root)
}
