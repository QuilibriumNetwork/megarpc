//! MIP-8's storage pages (`category/execution/monad/db/storage_page.cpp`, from TEN): storage is
//! committed in pages of 128 slots (a slot's page is `slot >> 7`, its offset the low 7 bits), and a
//! storage trie's leaf for a page holds the page's commitment, a BLAKE3-based Merkle root:
//!
//! - each non-empty pair of slots (2i, 2i+1; an empty slot is 32 zero bytes) hashes as one
//!   64-byte block under a leaf key derived from `ultra_merkle_pair_leaf_domain___`
//!   (`DERIVE_KEY_MATERIAL`);
//! - nodes merge pairwise up six levels (a node without its sibling moves up as is), each merge
//!   one 64-byte chunk under BLAKE3's IV;
//! - the root is sealed with the page's 128-bit slot bitmap (little-endian) as BLAKE3's root
//!   output; an empty page seals the bitmap alone.
//!
//! These use BLAKE3's compression function directly, which the `blake3` crate doesn't expose, so
//! it is implemented here (and checked against the crate's hashes).

use alloy_primitives::U256;

/// BLAKE3's IV (SHA-256's).
const IV: [u32; 8] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const ROOT: u32 = 1 << 3;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

const BLOCK_LEN: u32 = 64;

/// Slots per page, and pairs.
pub const SLOTS: usize = 128;
const PAIRS: usize = SLOTS / 2;

/// The page leaf hashes' domain key.
const DOMAIN_KEY: &[u8; 32] = b"ultra_merkle_pair_leaf_domain___";

#[inline(always)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

/// BLAKE3's compression of one block into a chaining value (`blake3_compress_in_place`).
fn compress(cv: &[u32; 8], block: &[u8; 64], block_len: u32, counter: u64, flags: u32) -> [u32; 8] {
    let mut m = [0u32; 16];
    for (i, word) in m.iter_mut().enumerate() {
        *word = u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().expect("4 bytes"));
    }
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    for r in 0..7 {
        round(&mut state, &m);
        if r < 6 {
            let mut permuted = [0u32; 16];
            for (i, p) in MSG_PERMUTATION.iter().enumerate() {
                permuted[i] = m[*p];
            }
            m = permuted;
        }
    }
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = state[i] ^ state[i + 8];
    }
    out
}

fn to_bytes(cv: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, word) in cv.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// The leaf hashes' key (`get_leaf_iv`): the domain key compressed as derived key material.
fn leaf_iv() -> [u32; 8] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(DOMAIN_KEY);
    compress(&IV, &block, BLOCK_LEN, 0, DERIVE_KEY_MATERIAL)
}

fn two(left: &[u8; 32], right: &[u8; 32]) -> [u8; 64] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(left);
    block[32..].copy_from_slice(right);
    block
}

/// A page: each slot's value (zero for an empty slot).
pub type Page = [U256; SLOTS];

/// The page's slot bitmap (bit i set for a non-zero slot i).
pub fn bitmap(page: &Page) -> u128 {
    page.iter().enumerate().filter(|(_, v)| !v.is_zero()).fold(0u128, |bm, (i, _)| bm | (1u128 << i))
}

/// A page's commitment (`page_commit`).
pub fn commit(page: &Page) -> [u8; 32] {
    let slot_bitmap = bitmap(page);
    if slot_bitmap == 0 {
        return seal(0, None);
    }
    let leaf_iv = leaf_iv();
    let mut scratch = [[0u8; 32]; PAIRS];
    let mut present = 0u64;
    for i in 0..PAIRS {
        let (left, right) = (page[2 * i], page[2 * i + 1]);
        if left.is_zero() && right.is_zero() {
            continue;
        }
        present |= 1 << i;
        let block = two(&left.to_be_bytes::<32>(), &right.to_be_bytes::<32>());
        scratch[i] = to_bytes(&compress(&leaf_iv, &block, BLOCK_LEN, 0, DERIVE_KEY_MATERIAL));
    }
    for level in 0..6 {
        if present.count_ones() <= 1 {
            break;
        }
        present = merge_at_level(level, present, &mut scratch);
    }
    seal(slot_bitmap, Some(&scratch[present.trailing_zeros() as usize]))
}

/// Merges sibling nodes at `level` (`merge_at_level`): a left node and the right one next to it
/// in the same parent hash as one chunk; the merged hash takes the left one's place.
fn merge_at_level(level: u32, mut present: u64, scratch: &mut [[u8; 32]; PAIRS]) -> u64 {
    let mut bits = present;
    let mut prev: Option<usize> = None;
    while bits != 0 {
        let pos = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        let sibling = prev.is_some_and(|p| (p >> (level + 1)) == (pos >> (level + 1)) && (p >> level) & 1 == 0);
        if let (true, Some(p)) = (sibling, prev) {
            let block = two(&scratch[p], &scratch[pos]);
            scratch[p] = to_bytes(&compress(&IV, &block, BLOCK_LEN, 0, CHUNK_START | CHUNK_END));
            present &= !(1u64 << pos);
            prev = None;
        } else {
            prev = Some(pos);
        }
    }
    present
}

/// The commitment's seal (`blake3_seal`): the bitmap (16 bytes, little-endian) and the root, as
/// BLAKE3's root output of one chunk.
fn seal(slot_bitmap: u128, root: Option<&[u8; 32]>) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..16].copy_from_slice(&slot_bitmap.to_le_bytes());
    let mut len = 16;
    if let Some(root) = root {
        block[16..48].copy_from_slice(root);
        len += 32;
    }
    to_bytes(&compress(&IV, &block, len, 0, CHUNK_START | CHUNK_END | ROOT))
}

/// A slot's page and offset.
pub fn page_and_offset(slot: U256) -> (U256, usize) {
    (slot >> 7, (slot.as_limbs()[0] & 0x7f) as usize)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{b256, hex};

    use super::*;

    /// One-chunk inputs hash as the `blake3` crate does.
    #[test]
    fn compression_is_blake3s() {
        for input in [&b""[..], b"abc", &[7u8; 64]] {
            let mut block = [0u8; 64];
            block[..input.len()].copy_from_slice(input);
            let ours = to_bytes(&compress(&IV, &block, input.len() as u32, 0, CHUNK_START | CHUNK_END | ROOT));
            assert_eq!(ours, *blake3::hash(input).as_bytes(), "{}", hex::encode(input));
        }
    }

    /// monad's reference commitments (`page_commit_cross_check_with_reference`).
    #[test]
    fn commitments_match_monads() {
        let zero: Page = [U256::ZERO; SLOTS];
        assert_eq!(commit(&zero), b256!("0xe572dff82304700b856a555ac3a4558d0df3646a3727816500270a93c66aac1e").0);
        let mut slot0 = zero;
        slot0[0] = U256::from(1);
        assert_eq!(commit(&slot0), b256!("0x80218c63919cd8c68aa9a5c0117bb8b46eb02099a7ce0b47a36e7b21658cc9f9").0);
        let mut slot127 = zero;
        slot127[127] = U256::from(1);
        assert_eq!(commit(&slot127), b256!("0x39a2175f8fac8fbf447383b46ff40e03673b388c05c87e50ed7b3f1a810c98d8").0);
        let mut full = zero;
        for (i, slot) in full.iter_mut().enumerate() {
            *slot = U256::from(i as u64 + 1);
        }
        assert_eq!(commit(&full), b256!("0xe5a642261a2c2dedebd68ebd42237f2210d1eee94553d677d425dc3a46c7a687").0);
    }
}
