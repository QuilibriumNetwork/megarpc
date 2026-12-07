//! The Bitcoin networks megarpc follows, with what Bitcoin Core v32.1 gives each in
//! `src/kernel/chainparams.cpp` and `src/chainparamsseeds.h` (vendored with the kernel; the tests
//! check these values against those files, so a Core upgrade that changes one fails them).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use alloy_primitives::{B256, U256, hex};
use megarpc_types::ChainId;

/// Core's fixed seeds, the addresses a node falls back on when no DNS seed answers.
const FIXED_SEEDS: &str =
    include_str!("../../../vendor/rust-bitcoinkernel/libbitcoinkernel-sys/bitcoin/src/chainparamsseeds.h");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Mainnet,
    Testnet3,
    Testnet4,
    /// The default signet (Core's built-in challenge).
    Signet,
    Regtest,
}

/// A UTXO set hash Core commits to in its source (its `m_assumeutxo_data`): Core's
/// `HASH_SERIALIZED` of the UTXO set once the block at `height` is connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssumeUtxo {
    pub height: u64,
    /// Hex, as Core prints it (byte-reversed).
    pub hash_serialized: &'static str,
    pub block_hash: &'static str,
}

/// What megarpc's node needs of a network's parameters.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub network: Network,
    pub chain_id: ChainId,
    /// Its message start bytes (`pchMessageStart`).
    pub magic: [u8; 4],
    pub port: u16,
    pub dns_seeds: &'static [&'static str],
    /// The array of `chainparamsseeds.h` that holds its fixed seeds, if it has any.
    fixed_seeds: Option<&'static str>,
    /// `nMinimumChainWork`, hex: a header chain with less work isn't worth storing.
    minimum_chain_work: &'static str,
    /// `fPowAllowMinDifficultyBlocks`: any difficulty may follow any other.
    pub allow_min_difficulty: bool,
    /// `fPowNoRetargeting`.
    pub no_retargeting: bool,
    /// `powLimit`, hex.
    pow_limit: &'static str,
    pub assumeutxo: &'static [AssumeUtxo],
    /// Its genesis block's hash, hex as Core prints it.
    genesis: &'static str,
}

/// Blocks between difficulty adjustments (two weeks of ten-minute blocks).
pub const RETARGET_INTERVAL: u64 = 2016;
/// `nPowTargetTimespan`, two weeks.
pub const TARGET_TIMESPAN: u64 = 14 * 24 * 60 * 60;

const MAINNET: Params = Params {
    network: Network::Mainnet,
    chain_id: ChainId::BITCOIN,
    magic: [0xf9, 0xbe, 0xb4, 0xd9],
    port: 8333,
    dns_seeds: &[
        "dnsseed.bluematt.me",
        "seed.bitcoin.jonasschnelli.ch",
        "seed.btc.petertodd.net",
        "seed.bitcoin.sprovoost.nl",
        "dnsseed.emzy.de",
        "seed.bitcoin.wiz.biz",
        "seed.mainnet.achownodes.xyz",
    ],
    fixed_seeds: Some("chainparams_seed_main"),
    minimum_chain_work: "000000000000000000000000000000000000000145ec036acc5ba740052af1a0",
    allow_min_difficulty: false,
    no_retargeting: false,
    pow_limit: "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    assumeutxo: &[
        AssumeUtxo {
            height: 840_000,
            hash_serialized: "a2a5521b1b5ab65f67818e5e8eccabb7171a517f9e2382208f77687310768f96",
            block_hash: "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5",
        },
        AssumeUtxo {
            height: 880_000,
            hash_serialized: "dbd190983eaf433ef7c15f78a278ae42c00ef52e0fd2a54953782175fbadcea9",
            block_hash: "000000000000000000010b17283c3c400507969a9c2afd1dcf2082ec5cca2880",
        },
        AssumeUtxo {
            height: 910_000,
            hash_serialized: "4daf8a17b4902498c5787966a2b51c613acdab5df5db73f196fa59a4da2f1568",
            block_hash: "0000000000000000000108970acb9522ffd516eae17acddcb1bd16469194a821",
        },
        AssumeUtxo {
            height: 935_000,
            hash_serialized: "e4b90ef9eae834f56c4b64d2d50143cee10ad87994c614d7d04125e2a6025050",
            block_hash: "0000000000000000000147034958af1652b2b91bba607beacc5e72a56f0fb5ee",
        },
        AssumeUtxo {
            height: 965_000,
            hash_serialized: "4a8d794337118c0c615b574f817c7306c687584a537184b8d233df42bf477ec2",
            block_hash: "00000000000000000001595977e6000ce56129f5c9b4073e31ccc30b90b97da9",
        },
    ],
    genesis: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
};

const TESTNET3: Params = Params {
    network: Network::Testnet3,
    chain_id: ChainId::BITCOIN_TESTNET3,
    magic: [0x0b, 0x11, 0x09, 0x07],
    port: 18333,
    dns_seeds: &[
        "testnet-seed.bitcoin.jonasschnelli.ch",
        "seed.tbtc.petertodd.net",
        "testnet-seed.bluematt.me",
        "seed.testnet.achownodes.xyz",
    ],
    fixed_seeds: Some("chainparams_seed_test"),
    minimum_chain_work: "0000000000000000000000000000000000000000000017f49f702147f10c0eb6",
    allow_min_difficulty: true,
    no_retargeting: false,
    pow_limit: "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    assumeutxo: &[
        AssumeUtxo {
            height: 2_500_000,
            hash_serialized: "f841584909f68e47897952345234e37fcd9128cd818f41ee6c3ca68db8071be7",
            block_hash: "0000000000000093bcb68c03a9a168ae252572d348a2eaeba2cdf9231d73206f",
        },
        AssumeUtxo {
            height: 4_840_000,
            hash_serialized: "ce6bb677bb2ee9789c4a1c9d73e6683c53fc20e8fdbedbdaaf468982a0c8db2a",
            block_hash: "00000000000000f4971a7fb37fbdff89315b69a2e1920c467654a382f0d64786",
        },
        AssumeUtxo {
            height: 5_125_000,
            hash_serialized: "d05430f34c9b7dd7eb98c0718cdf03782bcce8273847557d68ac2efc1365d4b8",
            block_hash: "00000000000009ad1946e21cb4f1a6323ee99c89017b59d5166472672b868133",
        },
    ],
    genesis: "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
};

const TESTNET4: Params = Params {
    network: Network::Testnet4,
    chain_id: ChainId::BITCOIN_TESTNET4,
    magic: [0x1c, 0x16, 0x3f, 0x28],
    port: 48333,
    dns_seeds: &["seed.testnet4.bitcoin.sprovoost.nl", "seed.testnet4.wiz.biz"],
    fixed_seeds: Some("chainparams_seed_testnet4"),
    minimum_chain_work: "000000000000000000000000000000000000000000000e346a558455ade8eca9",
    allow_min_difficulty: true,
    no_retargeting: false,
    pow_limit: "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    assumeutxo: &[
        AssumeUtxo {
            height: 90_000,
            hash_serialized: "784fb5e98241de66fdd429f4392155c9e7db5c017148e66e8fdbc95746f8b9b5",
            block_hash: "0000000002ebe8bcda020e0dd6ccfbdfac531d2f6a81457191b99fc2df2dbe3b",
        },
        AssumeUtxo {
            height: 120_000,
            hash_serialized: "10b05d05ad468d0971162e1b222a4aa66caca89da2bb2a93f8f37fb29c4794b0",
            block_hash: "000000000bd2317e51b3c5794981c35ba894ce27d3e772d5c39ecd9cbce01dc8",
        },
        AssumeUtxo {
            height: 150_000,
            hash_serialized: "ca068cae50679d7c947454bbe4f0e6aeec1fbe2c6c2735a08bb988623649f950",
            block_hash: "0000000000d9877342754dea8ec1eb24631517d38e3443c370465ee53a8b7434",
        },
    ],
    genesis: "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
};

const SIGNET: Params = Params {
    network: Network::Signet,
    chain_id: ChainId::BITCOIN_SIGNET,
    // The first four bytes of the SHA-256d of the default challenge, as Core derives them.
    magic: [0x0a, 0x03, 0xcf, 0x40],
    port: 38333,
    dns_seeds: &["seed.signet.bitcoin.sprovoost.nl", "seed.signet.achownodes.xyz"],
    fixed_seeds: Some("chainparams_seed_signet"),
    minimum_chain_work: "00000000000000000000000000000000000000000000000000001090e9dc1520",
    allow_min_difficulty: false,
    no_retargeting: false,
    pow_limit: "00000377ae000000000000000000000000000000000000000000000000000000",
    assumeutxo: &[
        AssumeUtxo {
            height: 160_000,
            hash_serialized: "fe0a44309b74d6b5883d246cb419c6221bcccf0b308c9b59b7d70783dbdf928a",
            block_hash: "0000003ca3c99aff040f2563c2ad8f8ec88bd0fd6b8f0895cfaf1ef90353a62c",
        },
        AssumeUtxo {
            height: 290_000,
            hash_serialized: "97267e000b4b876800167e71b9123f1529d13b14308abec2888bbd2160d14545",
            block_hash: "0000000577f2741bb30cd9d39d6d71b023afbeb9764f6260786a97969d5c9ac0",
        },
        AssumeUtxo {
            height: 320_000,
            hash_serialized: "1aaf72ecb376cc16957fbb8d5d406bfd6e3165510e2fc83879b6d14cd20b4462",
            block_hash: "0000000740ae66b284da84387dcfa14d7b1385b0bad482005ba4e770ea6c4b95",
        },
    ],
    genesis: "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
};

const REGTEST: Params = Params {
    network: Network::Regtest,
    chain_id: ChainId::BITCOIN_REGTEST,
    magic: [0xfa, 0xbf, 0xb5, 0xda],
    port: 18444,
    dns_seeds: &[],
    fixed_seeds: None,
    minimum_chain_work: "0000000000000000000000000000000000000000000000000000000000000000",
    allow_min_difficulty: true,
    no_retargeting: true,
    pow_limit: "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    // Core's are of its functional tests' chain, which no peer serves.
    assumeutxo: &[],
    genesis: "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
};

impl Network {
    pub const ALL: [Self; 5] = [Self::Mainnet, Self::Testnet3, Self::Testnet4, Self::Signet, Self::Regtest];

    /// The network a chain id names.
    pub fn of(chain: ChainId) -> Option<Self> {
        Self::ALL.into_iter().find(|n| n.params().chain_id == chain)
    }

    pub const fn params(self) -> &'static Params {
        match self {
            Self::Mainnet => &MAINNET,
            Self::Testnet3 => &TESTNET3,
            Self::Testnet4 => &TESTNET4,
            Self::Signet => &SIGNET,
            Self::Regtest => &REGTEST,
        }
    }

    pub const fn kernel(self) -> bitcoinkernel::ChainType {
        match self {
            Self::Mainnet => bitcoinkernel::ChainType::Mainnet,
            Self::Testnet3 => bitcoinkernel::ChainType::Testnet,
            Self::Testnet4 => bitcoinkernel::ChainType::Testnet4,
            Self::Signet => bitcoinkernel::ChainType::Signet,
            Self::Regtest => bitcoinkernel::ChainType::Regtest,
        }
    }

    /// rust-bitcoin's name for it (addresses, message framing).
    pub const fn bitcoin(self) -> bitcoin::Network {
        match self {
            Self::Mainnet => bitcoin::Network::Bitcoin,
            Self::Testnet3 => bitcoin::Network::Testnet,
            Self::Testnet4 => bitcoin::Network::Testnet4,
            Self::Signet => bitcoin::Network::Signet,
            Self::Regtest => bitcoin::Network::Regtest,
        }
    }
}

fn hex256(s: &str) -> U256 {
    U256::from_str_radix(s, 16).expect("a 256-bit hex constant")
}

impl Params {
    pub fn minimum_chain_work(&self) -> U256 {
        hex256(self.minimum_chain_work)
    }

    pub fn pow_limit(&self) -> U256 {
        hex256(self.pow_limit)
    }

    /// The genesis block's hash, in the byte order blocks carry it (reversed from how it prints).
    pub fn genesis_hash(&self) -> B256 {
        display_hash(self.genesis)
    }

    /// The fixed seeds Core ships that a TCP connection can reach (IPv4 and IPv6; not Tor, I2P
    /// or CJDNS).
    pub fn fixed_seeds(&self) -> Vec<SocketAddr> {
        self.fixed_seeds.map(|name| parse_seeds(FIXED_SEEDS, name)).unwrap_or_default()
    }
}

/// A hash as Core prints it (byte-reversed), as bytes in their own order.
pub fn display_hash(s: &str) -> B256 {
    let mut bytes: [u8; 32] = hex::decode(s).expect("hex").try_into().expect("32 bytes");
    bytes.reverse();
    B256::from(bytes)
}

/// The IPv4 and IPv6 addresses in the `chainparamsseeds.h` array `name`: BIP-155 records of a
/// network id, the address's length (a compact size) and bytes, and a big-endian port.
fn parse_seeds(header: &str, name: &str) -> Vec<SocketAddr> {
    let Some(start) = header.find(&format!("{name}[]{{")) else { return Vec::new() };
    let body = &header[start..];
    let body = &body[body.find('{').map_or(0, |i| i + 1)..body.find("};").unwrap_or(body.len())];
    let bytes: Vec<u8> = body
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter_map(|t| t.strip_prefix("0x"))
        .filter_map(|t| u8::from_str_radix(t, 16).ok())
        .collect();
    let mut out = Vec::new();
    let mut rest = bytes.as_slice();
    while let [network, len, tail @ ..] = rest {
        // Every address BIP-155 defines is shorter than 253 bytes, so its length is one byte.
        let len = *len as usize;
        if tail.len() < len + 2 {
            break;
        }
        let (addr, tail) = tail.split_at(len);
        let port = u16::from_be_bytes([tail[0], tail[1]]);
        let ip = match (network, len) {
            (1, 4) => Some(IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]))),
            (2, 16) => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(addr).expect("16 bytes")))),
            _ => None,
        };
        out.extend(ip.map(|ip| SocketAddr::new(ip, port)));
        rest = &tail[2..];
    }
    out
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash;

    use super::*;

    const CHAINPARAMS: &str =
        include_str!("../../../vendor/rust-bitcoinkernel/libbitcoinkernel-sys/bitcoin/src/kernel/chainparams.cpp");

    /// The part of chainparams.cpp that defines a network's parameters.
    fn class(network: Network) -> &'static str {
        let (start, end) = match network {
            Network::Mainnet => ("class CMainParams", "class CTestNetParams"),
            Network::Testnet3 => ("class CTestNetParams", "class CTestNet4Params"),
            Network::Testnet4 => ("class CTestNet4Params", "class SigNetParams"),
            Network::Signet => ("class SigNetParams", "class CRegTestParams"),
            Network::Regtest => ("class CRegTestParams", "static void HandleRenameArgs"),
        };
        let from = CHAINPARAMS.find(start).expect("the class");
        let to = CHAINPARAMS[from..].find(end).map_or(CHAINPARAMS.len(), |i| from + i);
        &CHAINPARAMS[from..to]
    }

    #[test]
    fn parameters_are_cores() {
        for network in Network::ALL {
            let p = network.params();
            let src = class(network);
            let has = |s: &str| assert!(src.contains(s), "{network:?}: chainparams.cpp has no {s:?}");
            has(&format!("nDefaultPort = {};", p.port));
            if network != Network::Signet {
                for (i, b) in p.magic.iter().enumerate() {
                    has(&format!("pchMessageStart[{i}] = 0x{b:02x};"));
                }
            }
            for seed in p.dns_seeds {
                has(&format!("vSeeds.emplace_back(\"{seed}.\");"));
            }
            assert_eq!(
                src.matches("vSeeds.emplace_back(").count(),
                if network == Network::Regtest { 1 } else { p.dns_seeds.len() },
                "{network:?}: a DNS seed is missing"
            );
            if network == Network::Regtest {
                has("consensus.nMinimumChainWork = uint256{};");
            } else {
                has(&format!("consensus.nMinimumChainWork = uint256{{\"{}\"}};", p.minimum_chain_work));
            }
            has(&format!("consensus.fPowAllowMinDifficultyBlocks = {};", p.allow_min_difficulty));
            has(&format!("consensus.fPowNoRetargeting = {};", p.no_retargeting));
            has(&format!("consensus.powLimit = uint256{{\"{}\"}};", p.pow_limit));
            has(&format!("uint256{{\"{}\"}}", p.genesis));
            for a in p.assumeutxo {
                let height = a.height.to_string();
                let grouped = height
                    .as_bytes()
                    .rchunks(3)
                    .rev()
                    .map(|c| std::str::from_utf8(c).unwrap())
                    .collect::<Vec<_>>()
                    .join("'");
                has(&format!(".height = {grouped},"));
                has(&format!("AssumeutxoHash{{uint256{{\"{}\"}}}}", a.hash_serialized));
                has(&format!(".blockhash = uint256{{\"{}\"}}", a.block_hash));
            }
            if network != Network::Regtest {
                assert_eq!(src.matches(".hash_serialized").count(), p.assumeutxo.len(), "{network:?}");
            }
            assert_eq!(Network::of(p.chain_id), Some(network));
            assert_eq!(network.bitcoin().magic().to_bytes(), p.magic, "{network:?}");
            // CAIP-2's reference is the genesis hash's first 16 bytes as printed.
            assert_eq!(p.chain_id.reference(), &p.genesis[..32]);
            assert_eq!(
                bitcoin::blockdata::constants::genesis_block(network.bitcoin()).block_hash().to_byte_array(),
                p.genesis_hash().0
            );
        }
    }

    #[test]
    fn fixed_seeds_are_read() {
        let main = MAINNET.fixed_seeds();
        assert!(main.len() > 100, "{} seeds", main.len());
        assert!(main.iter().any(SocketAddr::is_ipv4) && main.iter().any(SocketAddr::is_ipv6));
        assert!(main.iter().all(|a| a.port() != 0));
        assert!(!SIGNET.fixed_seeds().is_empty());
        assert!(REGTEST.fixed_seeds().is_empty());
    }
}
