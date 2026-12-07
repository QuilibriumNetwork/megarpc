//! Chain identity: a CAIP-2 id, `<namespace>:<reference>`.
//!
//! EVM chains (`eip155:<chain id>`) keep their EIP-155 number as their identity everywhere it was
//! used before: config files, storage keys, paths and API responses show the bare number. Other
//! chains are named by their CAIP-2 id in full (`bip122:000000000019d6689c085ae165831e93`,
//! `kaspa:mainnet`), per the ChainAgnostic namespace profiles.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The CAIP namespaces megarpc runs chains of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Namespace {
    /// EVM chains, by EIP-155 chain id.
    Eip155,
    /// Bitcoin networks, by the first 16 bytes of the genesis block hash (hex).
    Bip122,
    /// Kaspa networks, by network id (`mainnet`, `testnet-10`).
    Kaspa,
    /// Substrate chains (Bittensor), by the first 16 bytes of the genesis hash (hex).
    Polkadot,
    /// Solana clusters, by the first 32 characters of the genesis hash (base58).
    Solana,
}

impl Namespace {
    pub const ALL: [Self; 5] = [Self::Eip155, Self::Bip122, Self::Kaspa, Self::Polkadot, Self::Solana];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eip155 => "eip155",
            Self::Bip122 => "bip122",
            Self::Kaspa => "kaspa",
            Self::Polkadot => "polkadot",
            Self::Solana => "solana",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|ns| ns.as_str() == s)
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A CAIP-2 reference other than an EIP-155 number: 1 to 32 of `[-_a-zA-Z0-9]`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Reference {
    len: u8,
    bytes: [u8; 32],
}

impl Reference {
    const fn valid_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
    }

    const fn new(s: &str) -> Option<Self> {
        let src = s.as_bytes();
        if src.is_empty() || src.len() > 32 {
            return None;
        }
        let mut bytes = [0u8; 32];
        let mut i = 0;
        while i < src.len() {
            if !Self::valid_byte(src[i]) {
                return None;
            }
            bytes[i] = src[i];
            i += 1;
        }
        Some(Self { len: src.len() as u8, bytes })
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len as usize]).expect("validated ASCII")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Repr {
    Eip155(u64),
    Other(Namespace, Reference),
}

/// A chain's CAIP-2 identity. EVM chains sort first, by number.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChainId(Repr);

impl Default for ChainId {
    /// `eip155:0`, which no chain has: what an unset `chain_id` reads as.
    fn default() -> Self {
        Self::evm(0)
    }
}

impl ChainId {
    pub const ETHEREUM: Self = Self::evm(1);
    pub const OPTIMISM: Self = Self::evm(10);
    pub const BNB_SMART_CHAIN: Self = Self::evm(56);
    pub const GNOSIS: Self = Self::evm(100);
    pub const POLYGON: Self = Self::evm(137);
    pub const MONAD: Self = Self::evm(143);
    pub const SONIC: Self = Self::evm(146);
    pub const FANTOM: Self = Self::evm(250);
    pub const FRAXTAL: Self = Self::evm(252);
    pub const ZKSYNC_ERA: Self = Self::evm(324);
    pub const WORLD_CHAIN: Self = Self::evm(480);
    pub const HYPERLIQUID: Self = Self::evm(999);
    pub const POLYGON_ZKEVM: Self = Self::evm(1101);
    pub const MOONBEAM: Self = Self::evm(1284);
    pub const MEGAETH: Self = Self::evm(4326);
    pub const MANTLE: Self = Self::evm(5000);
    pub const BASE: Self = Self::evm(8453);
    pub const MODE: Self = Self::evm(34443);
    pub const ARBITRUM: Self = Self::evm(42161);
    pub const CELO: Self = Self::evm(42220);
    pub const AVALANCHE: Self = Self::evm(43114);
    pub const LINEA: Self = Self::evm(59144);
    pub const TAIKO: Self = Self::evm(167000);
    pub const SCROLL: Self = Self::evm(534352);
    pub const ZORA: Self = Self::evm(7777777);

    // Genesis hash prefixes checked against each network's own nodes, 2026-11-24.
    pub const BITCOIN: Self = Self::caip(Namespace::Bip122, "000000000019d6689c085ae165831e93");
    pub const BITCOIN_TESTNET3: Self = Self::caip(Namespace::Bip122, "000000000933ea01ad0ee984209779ba");
    pub const BITCOIN_TESTNET4: Self = Self::caip(Namespace::Bip122, "00000000da84f2bafbbc53dee25a72ae");
    pub const BITCOIN_SIGNET: Self = Self::caip(Namespace::Bip122, "00000008819873e925422c1ff0f99f7c");
    pub const BITCOIN_REGTEST: Self = Self::caip(Namespace::Bip122, "0f9188f13cb7b2c71f2a335e3a4fc328");
    pub const KASPA: Self = Self::caip(Namespace::Kaspa, "mainnet");
    pub const KASPA_TESTNET_10: Self = Self::caip(Namespace::Kaspa, "testnet-10");
    pub const BITTENSOR: Self = Self::caip(Namespace::Polkadot, "2f0555cc76fc2840a25a6ea3b9637146");
    pub const BITTENSOR_TESTNET: Self = Self::caip(Namespace::Polkadot, "8f9cf856bf558a14440e75569c9e5859");
    pub const SOLANA: Self = Self::caip(Namespace::Solana, "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
    pub const SOLANA_DEVNET: Self = Self::caip(Namespace::Solana, "EtWTRABZaYq6iMfeYKouRu166VU2xqa1");
    pub const SOLANA_TESTNET: Self = Self::caip(Namespace::Solana, "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z");

    /// An EVM chain, by EIP-155 chain id.
    pub const fn evm(id: u64) -> Self {
        Self(Repr::Eip155(id))
    }

    /// A chain outside the `eip155` namespace (an `eip155` chain is [`ChainId::evm`]). Panics on
    /// an invalid reference, so it suits constants; parse ids read at run time with
    /// [`str::parse`].
    pub const fn caip(namespace: Namespace, reference: &str) -> Self {
        assert!(!matches!(namespace, Namespace::Eip155), "eip155 chains are ChainId::evm(<number>)");
        match Reference::new(reference) {
            Some(reference) => Self(Repr::Other(namespace, reference)),
            None => panic!("a CAIP-2 reference is 1 to 32 of [-_a-zA-Z0-9]"),
        }
    }

    /// The EIP-155 chain id of an EVM chain.
    pub const fn eip155(self) -> Option<u64> {
        match self.0 {
            Repr::Eip155(id) => Some(id),
            Repr::Other(..) => None,
        }
    }

    pub const fn is_evm(self) -> bool {
        matches!(self.0, Repr::Eip155(_))
    }

    pub const fn namespace(self) -> Namespace {
        match self.0 {
            Repr::Eip155(_) => Namespace::Eip155,
            Repr::Other(namespace, _) => namespace,
        }
    }

    /// The CAIP-2 reference: an EVM chain's number, or the namespace's reference.
    pub fn reference(&self) -> String {
        match &self.0 {
            Repr::Eip155(id) => id.to_string(),
            Repr::Other(_, reference) => reference.as_str().to_owned(),
        }
    }

    /// The full CAIP-2 id, `eip155:1` included.
    pub fn caip2(&self) -> String {
        format!("{}:{}", self.namespace(), self.reference())
    }

    /// A file name for the chain: an EVM chain's number, or its CAIP-2 id with `-` for `:`.
    pub fn path_segment(&self) -> String {
        match &self.0 {
            Repr::Eip155(id) => id.to_string(),
            Repr::Other(namespace, reference) => format!("{namespace}-{}", reference.as_str()),
        }
    }
}

impl fmt::Display for ChainId {
    /// An EVM chain's number, anything else's CAIP-2 id.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Repr::Eip155(id) => id.fmt(f),
            Repr::Other(namespace, reference) => write!(f, "{namespace}:{}", reference.as_str()),
        }
    }
}

impl fmt::Debug for ChainId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChainId({self})")
    }
}

impl From<u64> for ChainId {
    fn from(id: u64) -> Self {
        Self::evm(id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid chain id {input:?}: {reason}")]
pub struct ChainIdError {
    input: String,
    reason: String,
}

impl FromStr for ChainId {
    type Err = ChainIdError;

    /// An EVM chain's number (`1`), or a CAIP-2 id (`eip155:1`, `kaspa:mainnet`) in a namespace
    /// megarpc runs.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let fail = |reason: String| ChainIdError { input: s.to_owned(), reason };
        let evm = |n: &str| {
            // CAIP-2's eip155 reference is the decimal number, without leading zeros.
            if n.is_empty() || (n.len() > 1 && n.starts_with('0')) || !n.bytes().all(|b| b.is_ascii_digit()) {
                return Err(fail("an EVM chain id is a decimal number".to_owned()));
            }
            n.parse::<u64>().map(Self::evm).map_err(|e| fail(e.to_string()))
        };
        let Some((namespace, reference)) = s.split_once(':') else { return evm(s) };
        let namespace = Namespace::parse(namespace).ok_or_else(|| {
            let known: Vec<_> = Namespace::ALL.iter().map(|ns| ns.as_str()).collect();
            fail(format!("unknown namespace {namespace:?} (known: {})", known.join(", ")))
        })?;
        match namespace {
            Namespace::Eip155 => evm(reference),
            _ => Reference::new(reference)
                .map(|reference| Self(Repr::Other(namespace, reference)))
                .ok_or_else(|| fail("a CAIP-2 reference is 1 to 32 of [-_a-zA-Z0-9]".to_owned())),
        }
    }
}

impl Serialize for ChainId {
    /// An EVM chain as its number, anything else as its CAIP-2 id.
    /// Binary formats (postcard revert data) carry EVM chains alone, as the bare number they
    /// always did.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            Repr::Eip155(id) => serializer.serialize_u64(*id),
            Repr::Other(..) if !serializer.is_human_readable() => {
                Err(serde::ser::Error::custom(format!("{self}: binary formats carry EVM chain ids only")))
            }
            Repr::Other(..) => serializer.collect_str(self),
        }
    }
}

impl<'de> Deserialize<'de> for ChainId {
    /// A number, or a string [`FromStr`] takes; in binary formats, an EVM chain's number.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if !deserializer.is_human_readable() {
            return u64::deserialize(deserializer).map(Self::evm);
        }
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = ChainId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an EVM chain id or a CAIP-2 chain id")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<ChainId, E> {
                Ok(ChainId::evm(v))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<ChainId, E> {
                u64::try_from(v).map(ChainId::evm).map_err(|_| E::custom("a chain id isn't negative"))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<ChainId, E> {
                v.parse().map_err(E::custom)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evm_chains_keep_their_numbers() {
        let eth: ChainId = "1".parse().unwrap();
        assert_eq!(eth, ChainId::ETHEREUM);
        assert_eq!("eip155:1".parse::<ChainId>().unwrap(), eth);
        assert_eq!((eth.to_string(), eth.caip2(), eth.path_segment()), ("1".into(), "eip155:1".into(), "1".into()));
        assert_eq!(eth.eip155(), Some(1));
        assert_eq!(serde_json::to_value(eth).unwrap(), serde_json::json!(1));
        assert_eq!(serde_json::from_value::<ChainId>(serde_json::json!(10)).unwrap(), ChainId::OPTIMISM);
        assert_eq!(serde_json::from_value::<ChainId>(serde_json::json!("eip155:10")).unwrap(), ChainId::OPTIMISM);
        for bad in ["", "01", "-1", "1.5", "eip155:", "eip155:0x1", "eip155:18446744073709551616"] {
            assert!(bad.parse::<ChainId>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn other_chains_are_named_by_caip2() {
        let btc: ChainId = "bip122:000000000019d6689c085ae165831e93".parse().unwrap();
        assert_eq!(btc, ChainId::BITCOIN);
        assert_eq!(btc.namespace(), Namespace::Bip122);
        assert_eq!(btc.eip155(), None);
        assert_eq!(btc.to_string(), "bip122:000000000019d6689c085ae165831e93");
        assert_eq!(btc.path_segment(), "bip122-000000000019d6689c085ae165831e93");
        assert_eq!(ChainId::KASPA_TESTNET_10.path_segment(), "kaspa-testnet-10");
        assert_eq!(serde_json::to_value(ChainId::KASPA).unwrap(), serde_json::json!("kaspa:mainnet"));
        assert_eq!(serde_json::from_value::<ChainId>(serde_json::json!("kaspa:mainnet")).unwrap(), ChainId::KASPA);
        let solana: ChainId = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp".parse().unwrap();
        assert_eq!(solana, ChainId::SOLANA);
        for bad in ["cosmos:cosmoshub-4", "kaspa:", "kaspa:main net", "kaspa:a234567890123456789012345678901234"] {
            assert!(bad.parse::<ChainId>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn evm_chains_sort_first_by_number() {
        let mut ids = [ChainId::KASPA, ChainId::evm(100), ChainId::BITCOIN, ChainId::evm(9), ChainId::evm(10)];
        ids.sort();
        assert_eq!(ids[..3], [ChainId::evm(9), ChainId::evm(10), ChainId::evm(100)]);
        assert_eq!(ids[3].namespace(), Namespace::Bip122);
    }

    #[test]
    fn binary_formats_carry_evm_chains_as_numbers() {
        for id in [ChainId::ETHEREUM, ChainId::evm(7777777)] {
            let bytes = postcard::to_stdvec(&id).unwrap();
            assert_eq!(postcard::from_bytes::<ChainId>(&bytes).unwrap(), id);
        }
        // An EVM chain id is a bare varint, as it was when ChainId was a u64.
        assert_eq!(postcard::to_stdvec(&ChainId::ETHEREUM).unwrap(), postcard::to_stdvec(&1u64).unwrap());
        assert!(postcard::to_stdvec(&ChainId::KASPA).is_err());
    }
}
