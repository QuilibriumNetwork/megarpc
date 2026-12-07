//! Post-quantum anonymous tokens for megarpc's private queries.
//!
//! Issuance: a client picks a secret per token and sends only its leaf, `H(secret, LEAF_TAG)`;
//! megarpc appends the leaves it issues to a public tree per issuance epoch and publishes the
//! tree's root. Spending: the client sends the nullifier `H(secret, NULLIFIER_TAG)`, a published
//! root and a zero-knowledge proof that it knows a secret whose leaf is in that tree and whose
//! nullifier this is. megarpc checks the proof and that the nullifier is unspent. A spent token
//! is hidden among every token issued under the same root.
//!
//! Everything rests on hashes: Poseidon2 over KoalaBear for the leaves, nullifiers and tree
//! ([`hash`]), and a STARK with hiding FRI ([Plonky3]'s uni-STARK, whose commitments are
//! Poseidon2 Merkle trees) for the proof. No step uses a discrete-log, factoring or pairing
//! assumption.
//!
//! [Plonky3]: https://github.com/Plonky3/Plonky3

pub mod hash;
mod stark;
pub mod tree;

use std::sync::OnceLock;

use rand_p3::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};

pub use hash::{DIGEST_BYTES, Digest};
pub use tree::{Path, TREE_CAPACITY, TREE_DEPTH, Tree};

use crate::hash::{DIGEST_ELEMS, F, LEAF_TAG, NULLIFIER_TAG, tagged_input, truncated};
use crate::stark::{Config, SpendAir};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("malformed: {0}")]
    Malformed(&'static str),
    #[error("the issuance tree is full")]
    TreeFull,
    #[error("the token's leaf isn't under that root")]
    NotInTree,
    #[error("proving failed: {0}")]
    Proving(String),
    #[error("the spend proof is invalid: {0}")]
    Invalid(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A token's secret: 8 field elements, about 248 bits.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret([F; DIGEST_ELEMS]);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl Secret {
    /// A secret drawn from 32 bytes of fresh randomness.
    pub fn from_randomness(seed: [u8; 32]) -> Self {
        let mut rng = rand_p3::rngs::StdRng::from_seed(seed);
        Self(std::array::from_fn(|_| rng.random::<F>()))
    }

    pub fn to_bytes(&self) -> [u8; DIGEST_BYTES] {
        Digest::from_elems(&self.0).to_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(Digest::from_bytes(bytes)?.elems()))
    }

    /// The leaf megarpc puts in its issuance tree.
    pub fn leaf(&self) -> Digest {
        Digest::from_elems(&truncated(tagged_input(&self.0, LEAF_TAG)))
    }

    /// The nullifier spending this token reveals.
    pub fn nullifier(&self) -> Digest {
        Digest::from_elems(&truncated(tagged_input(&self.0, NULLIFIER_TAG)))
    }
}

/// A spent token: the nullifier, the root it was proved against and the proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendProof {
    pub nullifier: Digest,
    pub root: Digest,
    #[serde(with = "serde_bytes_vec")]
    pub proof: Vec<u8>,
}

mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        <Vec<u8>>::deserialize(d)
    }
}

fn air() -> &'static SpendAir {
    static AIR: OnceLock<SpendAir> = OnceLock::new();
    AIR.get_or_init(SpendAir::new)
}

fn public_values(nullifier: &Digest, root: &Digest) -> Vec<F> {
    nullifier.elems().into_iter().chain(root.elems()).collect()
}

/// Proves a spend of the token `secret` whose leaf `path` leads to `root`. `randomness` must be
/// fresh and unpredictable: it blinds the proof.
pub fn prove(secret: &Secret, path: &Path, root: &Digest, randomness: [u8; 32]) -> Result<SpendProof> {
    if path.root_from(&secret.leaf())? != *root {
        return Err(Error::NotInTree);
    }
    let siblings: Vec<[F; DIGEST_ELEMS]> = path.siblings.iter().map(Digest::elems).collect();
    let trace = air().trace(&secret.0, &siblings, path.index);
    let nullifier = secret.nullifier();
    let config: Config = stark::config(randomness);
    let proof = p3_uni_stark::prove(&config, air(), trace, &public_values(&nullifier, root))
        .map_err(|e| Error::Proving(format!("{e:?}")))?;
    let proof = postcard::to_allocvec(&proof).map_err(|e| Error::Proving(e.to_string()))?;
    Ok(SpendProof { nullifier, root: *root, proof })
}

/// Checks a spend's proof. The caller checks the root is one it published and the nullifier
/// hasn't been spent.
pub fn verify(spend: &SpendProof) -> Result<()> {
    let proof: p3_uni_stark::Proof<Config> =
        postcard::from_bytes(&spend.proof).map_err(|e| Error::Invalid(format!("decoding: {e}")))?;
    let config: Config = stark::config([0; 32]);
    p3_uni_stark::verify(&config, air(), &proof, &public_values(&spend.nullifier, &spend.root))
        .map_err(|e| Error::Invalid(format!("{e:?}")))
}

/// The proof system's parameters, for reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofParameters {
    pub trace_rows: usize,
    pub fri_queries: usize,
    pub fri_log_blowup: usize,
    pub query_pow_bits: usize,
    pub challenge_field_bits: usize,
}

pub const PROOF_PARAMETERS: ProofParameters = ProofParameters {
    trace_rows: stark::ROWS,
    fri_queries: stark::NUM_QUERIES,
    fri_log_blowup: stark::LOG_BLOWUP,
    query_pow_bits: stark::QUERY_POW_BITS,
    // KoalaBear's degree-5 extension: 5 * 31 bits
    challenge_field_bits: 31 * stark::EXTENSION_DEGREE,
};

#[cfg(test)]
mod tests;
