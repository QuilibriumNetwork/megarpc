//! Poseidon2 over KoalaBear (width 16, Plonky3's published round constants): leaves, nullifiers
//! and the issuance tree's nodes.
//!
//! A digest is 8 field elements (about 248 bits). Every hash is one permutation truncated to its
//! first 8 elements, of either a secret and a domain tag (leaves and nullifiers) or two digests
//! (tree nodes). The tree has a fixed depth, so a leaf can't be mistaken for a node.

use std::sync::OnceLock;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear, default_koalabear_poseidon2_16};
use p3_symmetric::Permutation;
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

pub type F = KoalaBear;

/// Elements in a digest.
pub const DIGEST_ELEMS: usize = 8;
/// Bytes in a digest's encoding.
pub const DIGEST_BYTES: usize = 4 * DIGEST_ELEMS;

/// The domain tag in a nullifier's input.
pub(crate) const NULLIFIER_TAG: u32 = 1;
/// The domain tag in a leaf's input.
pub(crate) const LEAF_TAG: u32 = 2;

pub(crate) fn permutation() -> &'static Poseidon2KoalaBear<16> {
    static PERM: OnceLock<Poseidon2KoalaBear<16>> = OnceLock::new();
    PERM.get_or_init(default_koalabear_poseidon2_16)
}

/// A Poseidon2 digest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Digest(pub [u32; DIGEST_ELEMS]);

impl Digest {
    pub(crate) fn from_elems(e: &[F]) -> Self {
        let mut out = [0u32; DIGEST_ELEMS];
        for (o, x) in out.iter_mut().zip(e) {
            *o = x.as_canonical_u32();
        }
        Self(out)
    }

    pub(crate) fn elems(&self) -> [F; DIGEST_ELEMS] {
        self.0.map(F::from_u32)
    }

    pub fn to_bytes(&self) -> [u8; DIGEST_BYTES] {
        let mut out = [0u8; DIGEST_BYTES];
        for (chunk, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.0) {
            *chunk = v.to_le_bytes();
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != DIGEST_BYTES {
            return Err(Error::Malformed("a digest is 32 bytes"));
        }
        let mut out = [0u32; DIGEST_ELEMS];
        for (o, chunk) in out.iter_mut().zip(bytes.as_chunks::<4>().0) {
            let v = u32::from_le_bytes(*chunk);
            if v >= F::ORDER_U32 {
                return Err(Error::Malformed("a digest element is out of range"));
            }
            *o = v;
        }
        Ok(Self(out))
    }

    pub fn to_hex(&self) -> String {
        self.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// The permutation of `input`, truncated.
pub(crate) fn truncated(input: [F; 16]) -> [F; DIGEST_ELEMS] {
    let out = permutation().permute(input);
    let mut d = [F::ZERO; DIGEST_ELEMS];
    d.copy_from_slice(&out[..DIGEST_ELEMS]);
    d
}

pub(crate) fn tagged_input(secret: &[F; DIGEST_ELEMS], tag: u32) -> [F; 16] {
    let mut input = [F::ZERO; 16];
    input[..DIGEST_ELEMS].copy_from_slice(secret);
    input[DIGEST_ELEMS] = F::from_u32(tag);
    input
}

pub(crate) fn node_input(left: &[F; DIGEST_ELEMS], right: &[F; DIGEST_ELEMS]) -> [F; 16] {
    let mut input = [F::ZERO; 16];
    input[..DIGEST_ELEMS].copy_from_slice(left);
    input[DIGEST_ELEMS..].copy_from_slice(right);
    input
}

/// A tree node from its children.
pub fn compress(left: &Digest, right: &Digest) -> Digest {
    Digest::from_elems(&truncated(node_input(&left.elems(), &right.elems())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_round_trip_and_reject_out_of_range_elements() {
        let d = compress(&Digest::default(), &Digest([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(Digest::from_bytes(&d.to_bytes()).unwrap(), d);
        assert_ne!(d, compress(&Digest([1, 2, 3, 4, 5, 6, 7, 8]), &Digest::default()), "order matters");
        let mut bad = d.to_bytes();
        bad[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Digest::from_bytes(&bad).is_err());
    }
}
