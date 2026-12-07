//! Headers before the kernel sees them, as Core's net_processing treats them: a header chain is
//! only stored once its work reaches the anti-DoS threshold (the network's minimum chain work,
//! or close to the tip's), so a peer can't fill the block index with cheap headers. Until then
//! headers are checked for proof of work and permitted difficulty changes and kept in memory.
//!
//! The proof-of-work arithmetic is ported from Core v32.1 (`arith_uint256.cpp`'s compact
//! encoding, `chain.cpp`'s `GetBlockProof`, `pow.cpp`'s `CheckProofOfWork` and
//! `PermittedDifficultyTransition`; MIT).

use alloy_primitives::{B256, U256};
use bitcoin::block::Header;
use bitcoin::hashes::Hash;

use crate::network::{Params, RETARGET_INTERVAL, TARGET_TIMESPAN};

/// `arith_uint256::SetCompact`: the target, and whether the encoding is negative or overflows.
pub fn from_compact(compact: u32) -> (U256, bool, bool) {
    let size = compact >> 24;
    let mut word = compact & 0x007f_ffff;
    let value = if size <= 3 {
        word >>= 8 * (3 - size);
        U256::from(word)
    } else {
        U256::from(word) << (8 * (size - 3)) as usize
    };
    let negative = word != 0 && (compact & 0x0080_0000) != 0;
    let overflow = word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    (value, negative, overflow)
}

/// `arith_uint256::GetCompact` (never negative).
pub fn to_compact(value: U256) -> u32 {
    let mut size = value.bit_len().div_ceil(8) as u32;
    let mut compact = if size <= 3 {
        (value.as_limbs()[0] << (8 * (3 - size))) as u32
    } else {
        (value >> (8 * (size - 3)) as usize).as_limbs()[0] as u32
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    compact | (size << 24)
}

/// `GetBlockProof`: the expected number of hashes a block of this difficulty took.
pub fn block_proof(bits: u32) -> U256 {
    let (target, negative, overflow) = from_compact(bits);
    if negative || overflow || target.is_zero() {
        return U256::ZERO;
    }
    // 2**256 / (target + 1), as (~target / (target + 1)) + 1 since 2**256 doesn't fit.
    (!target / (target + U256::from(1))) + U256::from(1)
}

/// `CheckProofOfWork`: the header's hash is at most the target its bits give, which is within
/// the network's limit.
pub fn check_pow(header: &Header, params: &Params) -> bool {
    let (target, negative, overflow) = from_compact(header.bits.to_consensus());
    if negative || overflow || target.is_zero() || target > params.pow_limit() {
        return false;
    }
    U256::from_le_bytes(header.block_hash().to_byte_array()) <= target
}

/// `PermittedDifficultyTransition`: whether a block at `height` may have `new` bits after a
/// parent with `old`.
pub fn permitted_transition(params: &Params, height: u64, old: u32, new: u32) -> bool {
    if params.allow_min_difficulty {
        return true;
    }
    if height.is_multiple_of(RETARGET_INTERVAL) {
        let limit = params.pow_limit();
        let (observed, ..) = from_compact(new);
        let (old_target, ..) = from_compact(old);
        let bound = |timespan: u64| {
            let t = old_target.wrapping_mul(U256::from(timespan)) / U256::from(TARGET_TIMESPAN);
            from_compact(to_compact(t.min(limit))).0
        };
        bound(TARGET_TIMESPAN * 4) >= observed && bound(TARGET_TIMESPAN / 4) <= observed
    } else {
        old == new
    }
}

/// Why a peer's headers were refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BadHeaders {
    #[error("headers that don't link to each other")]
    Unlinked,
    #[error("header {0} has too little proof of work")]
    Pow(B256),
    #[error("header {0} changes the difficulty in a way the rules don't permit")]
    Difficulty(B256),
}

/// The kernel's best header chain as the P2P layer tracks it: each height's hash, bits and
/// cumulative work.
#[derive(Default)]
pub struct HeaderChain {
    hashes: Vec<B256>,
    bits: Vec<u32>,
    work: Vec<U256>,
}

impl HeaderChain {
    /// A chain from its blocks' hashes and bits, genesis first.
    pub fn from_blocks(blocks: impl IntoIterator<Item = (B256, u32)>) -> Self {
        let mut chain = Self::default();
        for (hash, bits) in blocks {
            chain.push(hash, bits);
        }
        chain
    }

    pub fn push(&mut self, hash: B256, bits: u32) {
        let work = self.work.last().copied().unwrap_or_default() + block_proof(bits);
        self.hashes.push(hash);
        self.bits.push(bits);
        self.work.push(work);
    }

    /// Drops the blocks above `height`.
    pub fn truncate(&mut self, height: u64) {
        let keep = height as usize + 1;
        self.hashes.truncate(keep);
        self.bits.truncate(keep);
        self.work.truncate(keep);
    }

    pub fn height(&self) -> u64 {
        self.hashes.len().saturating_sub(1) as u64
    }

    pub fn tip(&self) -> B256 {
        self.hashes.last().copied().unwrap_or_default()
    }

    pub fn hash(&self, height: u64) -> Option<B256> {
        self.hashes.get(height as usize).copied()
    }

    pub fn bits(&self, height: u64) -> Option<u32> {
        self.bits.get(height as usize).copied()
    }

    pub fn work(&self, height: u64) -> U256 {
        self.work.get(height as usize).copied().unwrap_or_default()
    }

    /// The height of `hash` if it is on the chain, looking from the top (where new headers
    /// connect).
    pub fn find(&self, hash: B256) -> Option<u64> {
        self.hashes.iter().rposition(|h| *h == hash).map(|i| i as u64)
    }

    /// Core's `GetAntiDoSWorkThreshold`, for an active tip at `tip`: within 144 blocks' work of
    /// it, and at least the network's minimum chain work.
    pub fn anti_dos_threshold(&self, tip: u64, params: &Params) -> U256 {
        let tip_work = self.work(tip);
        let near = tip_work.saturating_sub(block_proof(self.bits(tip).unwrap_or(0)) * U256::from(144));
        near.max(params.minimum_chain_work())
    }
}

/// Headers a peer sent, checked against what precedes them: the parent's height, hash and
/// bits. Returns their total work.
pub fn check(headers: &[Header], parent: (u64, B256, u32), params: &Params) -> Result<U256, BadHeaders> {
    let (mut height, mut prev, mut bits) = parent;
    let mut work = U256::ZERO;
    for h in headers {
        let hash = B256::from(h.block_hash().to_byte_array());
        if B256::from(h.prev_blockhash.to_byte_array()) != prev {
            return Err(BadHeaders::Unlinked);
        }
        height += 1;
        let new_bits = h.bits.to_consensus();
        if !check_pow(h, params) {
            return Err(BadHeaders::Pow(hash));
        }
        if !permitted_transition(params, height, bits, new_bits) {
            return Err(BadHeaders::Difficulty(hash));
        }
        work += block_proof(new_bits);
        (prev, bits) = (hash, new_bits);
    }
    Ok(work)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::Network;

    #[test]
    fn compact_targets_are_cores() {
        // Core's arith_uint256 tests.
        for (compact, value, back) in [
            (0x0000_0000u32, "0", 0u32),
            (0x0012_3456, "0", 0),
            (0x0100_3456, "0", 0),
            (0x0200_0056, "0", 0),
            (0x0300_0000, "0", 0),
            (0x0400_0000, "0", 0),
            (0x0092_3456, "0", 0),
            (0x0112_3456, "12", 0x0112_0000),
            (0x0212_3456, "1234", 0x0212_3400),
            (0x0312_3456, "123456", 0x0312_3456),
            (0x0412_3456, "12345600", 0x0412_3456),
            (0x0500_9234, "92340000", 0x0500_9234),
            (0x2012_3456, "1234560000000000000000000000000000000000000000000000000000000000", 0x2012_3456),
        ] {
            let (v, negative, overflow) = from_compact(compact);
            assert_eq!(v, U256::from_str_radix(value, 16).unwrap(), "{compact:#x}");
            assert!(!negative && !overflow, "{compact:#x}");
            assert_eq!(to_compact(v), back, "{compact:#x}");
        }
        let (_, negative, _) = from_compact(0x0192_3456);
        assert!(negative);
        let (_, _, overflow) = from_compact(0xff12_3456);
        assert!(overflow);
    }

    #[test]
    fn the_genesis_block_has_its_proof_of_work() {
        let p = Network::Mainnet.params();
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Bitcoin).header;
        assert!(check_pow(&genesis, p));
        // Difficulty 1: 2**32 + 2**16 + 1 expected hashes, as Core's chainwork for block 0 is
        // 0x100010001.
        assert_eq!(block_proof(genesis.bits.to_consensus()), U256::from(0x1_0001_0001u64));
        let mut weak = genesis;
        weak.nonce += 1;
        assert!(!check_pow(&weak, p));
    }

    #[test]
    fn difficulty_moves_only_at_retargets_and_within_four_times() {
        let p = Network::Mainnet.params();
        let bits = 0x1703_4219u32;
        assert!(permitted_transition(p, 2017, bits, bits));
        assert!(!permitted_transition(p, 2017, bits, bits - 1));
        let (target, ..) = from_compact(bits);
        let at = |t: U256| to_compact(t);
        assert!(permitted_transition(p, 2016 * 400, bits, at(target * U256::from(4))));
        assert!(permitted_transition(p, 2016 * 400, bits, at(target / U256::from(4))));
        assert!(!permitted_transition(p, 2016 * 400, bits, at(target * U256::from(5))));
        assert!(!permitted_transition(p, 2016 * 400, bits, at(target / U256::from(5))));
        assert!(permitted_transition(Network::Testnet4.params(), 7, bits, 0x1d00_ffff));
    }

    #[test]
    fn checked_headers_link_and_add_up() {
        let p = Network::Regtest.params();
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).header;
        let gh = B256::from(genesis.block_hash().to_byte_array());
        let mut headers = Vec::new();
        let mut prev = genesis;
        for i in 0..3 {
            let mut h = Header { prev_blockhash: prev.block_hash(), time: prev.time + 600, nonce: 0, ..prev };
            h.merkle_root = bitcoin::TxMerkleNode::from_byte_array([i; 32]);
            while !check_pow(&h, p) {
                h.nonce += 1;
            }
            headers.push(h);
            prev = h;
        }
        let work = check(&headers, (0, gh, genesis.bits.to_consensus()), p).unwrap();
        assert_eq!(work, block_proof(genesis.bits.to_consensus()) * U256::from(3));
        assert_eq!(check(&headers[1..], (0, gh, genesis.bits.to_consensus()), p), Err(BadHeaders::Unlinked));
        let mut chain = HeaderChain::from_blocks([(gh, genesis.bits.to_consensus())]);
        for h in &headers {
            chain.push(B256::from(h.block_hash().to_byte_array()), h.bits.to_consensus());
        }
        assert_eq!(chain.height(), 3);
        assert_eq!(chain.find(gh), Some(0));
        assert_eq!(chain.work(3), block_proof(genesis.bits.to_consensus()) * U256::from(4));
        chain.truncate(1);
        assert_eq!(chain.height(), 1);
    }
}
