//! SS58, Substrate's address format: Base58 of a network prefix, the 32-byte public key and two
//! bytes of BLAKE2b-512 over `"SS58PRE"`, the prefix and the key.

use blake2::{Blake2b512, Digest};
use megarpc_types::ChainId;

use crate::{IdError, err};

/// Bittensor's addresses use Substrate's generic prefix.
const BITTENSOR: u8 = 42;

pub(crate) fn prefix(chain: ChainId) -> Option<u8> {
    (chain == ChainId::BITTENSOR || chain == ChainId::BITTENSOR_TESTNET).then_some(BITTENSOR)
}

fn check(prefix: u8, key: &[u8; 32]) -> [u8; 2] {
    let mut h = Blake2b512::new();
    h.update(b"SS58PRE");
    h.update([prefix]);
    h.update(key);
    let out = h.finalize();
    [out[0], out[1]]
}

pub(crate) fn encode(prefix: u8, key: &[u8; 32]) -> String {
    bs58::encode([&[prefix], key.as_slice(), &check(prefix, key)].concat()).into_string()
}

/// A public key: the chain's SS58 address, or `0x` and 64 hex digits.
pub(crate) fn parse(chain: ChainId, s: &str) -> Result<[u8; 32], IdError> {
    let invalid = |why: &str| err(format!("invalid address {s:?}: {why}"));
    if let Some(hex) = s.strip_prefix("0x") {
        let bytes = alloy_primitives::hex::decode(hex).map_err(|_| invalid("bad hex"))?;
        return bytes.try_into().map_err(|_| invalid("a public key is 32 bytes"));
    }
    let expected = prefix(chain).ok_or_else(|| err(format!("chain {chain} has no SS58 prefix megarpc knows")))?;
    let bytes = bs58::decode(s).into_vec().map_err(|_| invalid("not Base58"))?;
    // One-byte prefixes (below 64) only: Bittensor's is 42.
    let [prefix, rest @ ..] = bytes.as_slice() else { return Err(invalid("empty")) };
    if rest.len() != 34 {
        return Err(invalid("not a 32-byte account"));
    }
    if *prefix != expected {
        return Err(invalid(&format!("this chain's addresses have prefix {expected}, not {prefix}")));
    }
    let key: [u8; 32] = rest[..32].try_into().expect("32 bytes");
    if rest[32..] != check(*prefix, &key) {
        return Err(invalid("bad checksum"));
    }
    Ok(key)
}
