//! Beacon chain parameters for the networks megarpc follows. Values are
//! from Helios's network configs (see `vendor/UPSTREAMS.toml`).

use alloy_primitives::{B256, FixedBytes, b256};
use helios_consensus_core::types::{Fork, Forks};

/// What the light client needs to know about a beacon chain.
#[derive(Clone, Debug)]
pub struct Network {
    /// The execution chain it finalizes.
    pub chain_id: u64,
    /// Unix seconds of slot 0.
    pub genesis_time: u64,
    /// The genesis validators root, mixed into every signing domain.
    pub genesis_root: B256,
    pub seconds_per_slot: u64,
    pub forks: Forks,
}

const fn fork(epoch: u64, version: [u8; 4]) -> Fork {
    Fork { epoch, fork_version: FixedBytes(version) }
}

impl Network {
    /// The beacon chain behind an execution chain, if megarpc knows it.
    pub fn for_chain(chain_id: u64) -> Option<Self> {
        match chain_id {
            1 => Some(Self::mainnet()),
            11155111 => Some(Self::sepolia()),
            560048 => Some(Self::hoodi()),
            100 => Some(Self::gnosis()),
            10200 => Some(Self::chiado()),
            _ => None,
        }
    }

    pub fn mainnet() -> Self {
        Self {
            chain_id: 1,
            genesis_time: 1606824023,
            genesis_root: b256!("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"),
            seconds_per_slot: 12,
            forks: Forks {
                genesis: fork(0, [0, 0, 0, 0]),
                altair: fork(74240, [1, 0, 0, 0]),
                bellatrix: fork(144896, [2, 0, 0, 0]),
                capella: fork(194048, [3, 0, 0, 0]),
                deneb: fork(269568, [4, 0, 0, 0]),
                electra: fork(364032, [5, 0, 0, 0]),
                fulu: fork(411392, [6, 0, 0, 0]),
                gloas: fork(u64::MAX, [7, 0, 0, 0]),
            },
        }
    }

    pub fn sepolia() -> Self {
        Self {
            chain_id: 11155111,
            genesis_time: 1655733600,
            genesis_root: b256!("d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078"),
            seconds_per_slot: 12,
            forks: Forks {
                genesis: fork(0, [0x90, 0x00, 0x00, 0x69]),
                altair: fork(50, [0x90, 0x00, 0x00, 0x70]),
                bellatrix: fork(100, [0x90, 0x00, 0x00, 0x71]),
                capella: fork(56832, [0x90, 0x00, 0x00, 0x72]),
                deneb: fork(132608, [0x90, 0x00, 0x00, 0x73]),
                electra: fork(222464, [0x90, 0x00, 0x00, 0x74]),
                fulu: fork(272640, [0x90, 0x00, 0x00, 0x75]),
                gloas: fork(353024, [0x90, 0x00, 0x00, 0x76]),
            },
        }
    }

    pub fn hoodi() -> Self {
        Self {
            chain_id: 560048,
            genesis_time: 1742213400,
            genesis_root: b256!("212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f"),
            seconds_per_slot: 12,
            forks: Forks {
                genesis: fork(0, [0x10, 0x00, 0x09, 0x10]),
                altair: fork(0, [0x20, 0x00, 0x09, 0x10]),
                bellatrix: fork(0, [0x30, 0x00, 0x09, 0x10]),
                capella: fork(0, [0x40, 0x00, 0x09, 0x10]),
                deneb: fork(0, [0x50, 0x00, 0x09, 0x10]),
                electra: fork(2048, [0x60, 0x00, 0x09, 0x10]),
                fulu: fork(50688, [0x70, 0x00, 0x09, 0x10]),
                gloas: fork(u64::MAX, [0x80, 0x00, 0x09, 0x10]),
            },
        }
    }

    /// Gnosis's beacon chain (five-second slots; use with
    /// [`GnosisConsensusSpec`](crate::GnosisConsensusSpec)). Values from
    /// gnosischain/configs `mainnet/config.yaml` and `genesis.ssz` (MIT).
    pub fn gnosis() -> Self {
        Self {
            chain_id: 100,
            genesis_time: 1638993340,
            genesis_root: b256!("f5dcb5564e829aab27264b9becd5dfaa017085611224cb3036f573368dbb9d47"),
            seconds_per_slot: 5,
            forks: Forks {
                genesis: fork(0, [0x00, 0x00, 0x00, 0x64]),
                altair: fork(512, [0x01, 0x00, 0x00, 0x64]),
                bellatrix: fork(385536, [0x02, 0x00, 0x00, 0x64]),
                capella: fork(648704, [0x03, 0x00, 0x00, 0x64]),
                deneb: fork(889856, [0x04, 0x00, 0x00, 0x64]),
                electra: fork(1337856, [0x05, 0x00, 0x00, 0x64]),
                fulu: fork(1714688, [0x06, 0x00, 0x00, 0x64]),
                gloas: fork(u64::MAX, [0x07, 0x00, 0x00, 0x64]),
            },
        }
    }

    /// Chiado, Gnosis's testnet. Values from gnosischain/configs
    /// `chiado/config.yaml` and `genesis.ssz` (MIT).
    pub fn chiado() -> Self {
        Self {
            chain_id: 10200,
            genesis_time: 1665396300,
            genesis_root: b256!("9d642dac73058fbf39c0ae41ab1e34e4d889043cb199851ded7095bc99eb4c1e"),
            seconds_per_slot: 5,
            forks: Forks {
                genesis: fork(0, [0x00, 0x00, 0x00, 0x6f]),
                altair: fork(90, [0x01, 0x00, 0x00, 0x6f]),
                bellatrix: fork(180, [0x02, 0x00, 0x00, 0x6f]),
                capella: fork(244224, [0x03, 0x00, 0x00, 0x6f]),
                deneb: fork(516608, [0x04, 0x00, 0x00, 0x6f]),
                electra: fork(948224, [0x05, 0x00, 0x00, 0x6f]),
                fulu: fork(1353216, [0x06, 0x00, 0x00, 0x6f]),
                gloas: fork(u64::MAX, [0x07, 0x00, 0x00, 0x6f]),
            },
        }
    }

    /// Unix seconds at the start of `slot`.
    pub fn slot_time(&self, slot: u64) -> u64 {
        self.genesis_time + slot * self.seconds_per_slot
    }
}
