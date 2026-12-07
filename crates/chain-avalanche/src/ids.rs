//! Avalanche identifiers: 32-byte ids and 20-byte short ids, written in cb58 (base58 with the last
//! four bytes of the payload's SHA-256 appended; `utils/formatting` in avalanchego).

use alloy_primitives::B256;
use sha2::{Digest, Sha256};

/// A cb58 string that isn't a valid id.
#[derive(Debug, thiserror::Error)]
pub enum Cb58Error {
    #[error("not base58: {0}")]
    Base58(#[from] bs58::decode::Error),
    #[error("too short for a checksum")]
    Short,
    #[error("bad checksum")]
    Checksum,
    #[error("{0} bytes, not {1}")]
    Length(usize, usize),
}

/// The bytes a cb58 string carries.
pub fn cb58_decode(s: &str) -> Result<Vec<u8>, Cb58Error> {
    let raw = bs58::decode(s).into_vec()?;
    if raw.len() < 4 {
        return Err(Cb58Error::Short);
    }
    let (payload, checksum) = raw.split_at(raw.len() - 4);
    if Sha256::digest(payload)[28..] != *checksum {
        return Err(Cb58Error::Checksum);
    }
    Ok(payload.to_vec())
}

/// `bytes` in cb58.
pub fn cb58_encode(bytes: &[u8]) -> String {
    let mut raw = bytes.to_vec();
    raw.extend_from_slice(&Sha256::digest(bytes)[28..]);
    bs58::encode(raw).into_string()
}

/// A 32-byte id (`ids.ID`) from cb58.
pub fn id(s: &str) -> Result<B256, Cb58Error> {
    let bytes = cb58_decode(s)?;
    if bytes.len() != 32 {
        return Err(Cb58Error::Length(bytes.len(), 32));
    }
    Ok(B256::from_slice(&bytes))
}

/// SHA-256, Avalanche's id hash (`hashing.ComputeHash256Array`).
pub fn sha256(bytes: &[u8]) -> B256 {
    B256::from_slice(&Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::b256;

    use super::*;

    /// The C-Chain's id as the Warp precompile reports it (`getBlockchainID()` on mainnet and
    /// Fuji) and as the info API names it.
    #[test]
    fn chain_ids_round_trip() {
        let mainnet = b256!("0x0427d4b22a2a78bcddd456742caf91b56badbff985ee19aef14573e7343fd652");
        assert_eq!(id("2q9e4r6Mu3U68nU1fYjgbR6JvwrRx36CohpAX5UQxse55x1Q5").unwrap(), mainnet);
        assert_eq!(cb58_encode(mainnet.as_slice()), "2q9e4r6Mu3U68nU1fYjgbR6JvwrRx36CohpAX5UQxse55x1Q5");
        let fuji = b256!("0x7fc93d85c6d62c5b2ac0b519c87010ea5294012d1e407030d6acd0021cac10d5");
        assert_eq!(id("yH8D7ThNJkxmtkuv2jgBa4P1Rn3Qpr4pPr7QYNfcdoS6k6HWp").unwrap(), fuji);
        assert!(matches!(id("2q9e4r6Mu3U68nU1fYjgbR6JvwrRx36CohpAX5UQxse55x1Q6"), Err(Cb58Error::Checksum)));
    }
}
