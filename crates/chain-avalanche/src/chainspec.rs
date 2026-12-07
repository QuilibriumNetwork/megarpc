//! The C-Chain's networks: their ids, upgrades and Ethereum forks, as avalanchego v1.15.3 has
//! them (`upgrade/upgrade.go`, `vms/saevm/cchain/genesis.go`, `genesis/genesis_*.json`).
//!
//! Upgrades are by block timestamp. Ethereum's forks up to Istanbul are active from genesis;
//! Berlin and London came with Apricot Phase 2 and 3 but are keyed to those upgrades' first blocks;
//! Shanghai is Durango and Cancun is Etna. There is no Prague.

use std::collections::HashMap;
use std::sync::OnceLock;

use alloy_genesis::Genesis;
use alloy_primitives::B256;
use evm2::SpecId;

use crate::ids;

/// The C-Chain's upgrades, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fork {
    ApricotPhase1,
    ApricotPhase2,
    ApricotPhase3,
    ApricotPhase4,
    ApricotPhase5,
    ApricotPhasePre6,
    ApricotPhase6,
    ApricotPhasePost6,
    Banff,
    Cortina,
    Durango,
    Etna,
    Fortuna,
    Granite,
    Helicon,
}

impl Fork {
    pub const ALL: [Self; 15] = [
        Self::ApricotPhase1,
        Self::ApricotPhase2,
        Self::ApricotPhase3,
        Self::ApricotPhase4,
        Self::ApricotPhase5,
        Self::ApricotPhasePre6,
        Self::ApricotPhase6,
        Self::ApricotPhasePost6,
        Self::Banff,
        Self::Cortina,
        Self::Durango,
        Self::Etna,
        Self::Fortuna,
        Self::Granite,
        Self::Helicon,
    ];
}

/// The upgrades in force at a timestamp (`cparams.Rules`, plus the ones the C-Chain's own code
/// asks about).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rules {
    pub ap1: bool,
    pub ap2: bool,
    pub ap3: bool,
    pub ap4: bool,
    pub ap5: bool,
    pub pre6: bool,
    pub ap6: bool,
    pub post6: bool,
    pub banff: bool,
    pub cortina: bool,
    pub durango: bool,
    pub etna: bool,
    pub fortuna: bool,
    pub granite: bool,
    pub helicon: bool,
}

/// A C-Chain network.
#[derive(Clone, Debug)]
pub struct AvalancheChain {
    pub name: &'static str,
    /// The EVM chain id.
    pub chain_id: u64,
    /// Avalanche's network id (1 mainnet, 5 Fuji).
    pub network_id: u32,
    /// The C-Chain's blockchain id.
    pub blockchain_id: B256,
    /// The X-Chain's (an import's other possible source besides the P-Chain, whose id is zero).
    pub x_chain_id: B256,
    /// AVAX's asset id.
    pub avax_asset_id: B256,
    /// Each upgrade's activation time (unix seconds).
    pub forks: Vec<(Fork, u64)>,
    /// Berlin's and London's first blocks (Apricot Phase 2's and 3's).
    pub berlin_block: u64,
    pub london_block: u64,
    /// Durango's first block (it activates Warp's account) and Helicon's (the first that doesn't
    /// settle itself).
    pub durango_block: u64,
    pub helicon_block: u64,
    pub genesis: Genesis,
    /// The genesis block's hash (the same on mainnet and Fuji: the chain id isn't in the header).
    pub genesis_hash: B256,
    ext_data: &'static str,
}

impl AvalancheChain {
    /// The time `fork` activates, if scheduled.
    pub fn fork_time(&self, fork: Fork) -> Option<u64> {
        self.forks.iter().find(|(f, _)| *f == fork).map(|(_, t)| *t)
    }

    pub fn is_active(&self, fork: Fork, timestamp: u64) -> bool {
        self.fork_time(fork).is_some_and(|t| timestamp >= t)
    }

    pub fn rules(&self, timestamp: u64) -> Rules {
        let on = |fork| self.is_active(fork, timestamp);
        Rules {
            ap1: on(Fork::ApricotPhase1),
            ap2: on(Fork::ApricotPhase2),
            ap3: on(Fork::ApricotPhase3),
            ap4: on(Fork::ApricotPhase4),
            ap5: on(Fork::ApricotPhase5),
            pre6: on(Fork::ApricotPhasePre6),
            ap6: on(Fork::ApricotPhase6),
            post6: on(Fork::ApricotPhasePost6),
            banff: on(Fork::Banff),
            cortina: on(Fork::Cortina),
            durango: on(Fork::Durango),
            etna: on(Fork::Etna),
            fortuna: on(Fork::Fortuna),
            granite: on(Fork::Granite),
            helicon: on(Fork::Helicon),
        }
    }

    /// Ethereum's spec of a block. evm2 folds Muir Glacier into Istanbul and Constantinople into
    /// Petersburg; the C-Chain ran all of them from genesis. Its Shanghai and Cancun imply the
    /// merge, which only shows in `DIFFICULTY` reading the randomness (see [`crate::evm`]).
    pub fn ethereum_spec(&self, number: u64, timestamp: u64) -> SpecId {
        if self.is_active(Fork::Etna, timestamp) {
            SpecId::CANCUN
        } else if self.is_active(Fork::Durango, timestamp) {
            SpecId::SHANGHAI
        } else if number >= self.london_block {
            SpecId::LONDON
        } else if number >= self.berlin_block {
            SpecId::BERLIN
        } else {
            SpecId::ISTANBUL
        }
    }

    /// The ext data hash a block's header can't commit to: before Apricot Phase 1 (and at
    /// genesis) headers carry a zero hash, and the data's hash is fixed by height (empty data
    /// unless listed; `cchain/extdata-*.json`).
    pub fn fixed_ext_data_hash(&self, number: u64) -> Option<B256> {
        static MAINNET: OnceLock<HashMap<u64, B256>> = OnceLock::new();
        static FUJI: OnceLock<HashMap<u64, B256>> = OnceLock::new();
        let table = match self.network_id {
            1 => &MAINNET,
            5 => &FUJI,
            _ => return None,
        };
        let table = table.get_or_init(|| {
            let raw: HashMap<String, B256> =
                serde_json::from_str(self.ext_data).expect("embedded ext data hashes parse");
            raw.into_iter().map(|(k, v)| (k.parse().expect("heights are numbers"), v)).collect()
        });
        table.get(&number).copied()
    }
}

/// The time an upgrade activates (`time.Date(y, m, d, h, min, 0, 0, time.UTC)`).
const fn utc(y: i64, m: i64, d: i64, h: i64, min: i64) -> u64 {
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days * 86_400 + h * 3_600 + min * 60) as u64
}

fn genesis(json: &str) -> eyre::Result<Genesis> {
    Ok(serde_json::from_str(json)?)
}

/// The C-Chain genesis of mainnet (`genesis_mainnet.json`'s `cChainGenesis`): the genesis
/// contract's code, 100M gas.
const MAINNET_GENESIS: &str = include_str!("data/genesis-mainnet.json");
const FUJI_GENESIS: &str = include_str!("data/genesis-fuji.json");

/// Mainnet (`upgrade.Mainnet`).
pub fn mainnet() -> eyre::Result<AvalancheChain> {
    use Fork::*;
    Ok(AvalancheChain {
        name: "mainnet",
        chain_id: 43_114,
        network_id: 1,
        blockchain_id: ids::id("2q9e4r6Mu3U68nU1fYjgbR6JvwrRx36CohpAX5UQxse55x1Q5")?,
        x_chain_id: ids::id("2oYMBNV4eNHyqk2fjjV5nVQLDbtmNJzq5s3qs3Lo6ftnC6FByM")?,
        avax_asset_id: ids::id("FvwEAhmxKfeiG8SnEvq42hc6whRyY3EFYAvebMqDNDGCgxN5Z")?,
        forks: vec![
            (ApricotPhase1, utc(2021, 3, 31, 14, 0)),
            (ApricotPhase2, utc(2021, 5, 10, 11, 0)),
            (ApricotPhase3, utc(2021, 8, 24, 14, 0)),
            (ApricotPhase4, utc(2021, 9, 22, 21, 0)),
            (ApricotPhase5, utc(2021, 12, 2, 18, 0)),
            (ApricotPhasePre6, utc(2022, 9, 5, 1, 30)),
            (ApricotPhase6, utc(2022, 9, 6, 20, 0)),
            (ApricotPhasePost6, utc(2022, 9, 7, 3, 0)),
            (Banff, utc(2022, 10, 18, 16, 0)),
            (Cortina, utc(2023, 4, 25, 15, 0)),
            (Durango, utc(2024, 3, 6, 16, 0)),
            (Etna, utc(2024, 12, 16, 17, 0)),
            (Fortuna, utc(2025, 4, 8, 15, 0)),
            (Granite, utc(2025, 11, 19, 16, 0)),
            (Helicon, utc(2026, 9, 22, 15, 0)),
        ],
        berlin_block: 1_640_340,
        london_block: 3_308_552,
        durango_block: 42_557_990,
        helicon_block: 95_921_105,
        genesis: genesis(MAINNET_GENESIS)?,
        genesis_hash: alloy_primitives::b256!("0x31ced5b9beb7f8782b014660da0cb18cc409f121f408186886e1ca3e8eeca96b"),
        ext_data: include_str!("data/extdata-mainnet.json"),
    })
}

/// Fuji (`upgrade.Fuji`).
pub fn fuji() -> eyre::Result<AvalancheChain> {
    use Fork::*;
    Ok(AvalancheChain {
        name: "fuji",
        chain_id: 43_113,
        network_id: 5,
        blockchain_id: ids::id("yH8D7ThNJkxmtkuv2jgBa4P1Rn3Qpr4pPr7QYNfcdoS6k6HWp")?,
        x_chain_id: ids::id("2JVSBoinj9C2J33VntvzYtVJNZdN2NKiwwKjcumHUWEb5DbBrm")?,
        avax_asset_id: ids::id("U8iRqJoiJm8xZHAacmvYyZVwqQx6uDNtQeP3CQ6fcgQk3JqnK")?,
        forks: vec![
            (ApricotPhase1, utc(2021, 3, 26, 14, 0)),
            (ApricotPhase2, utc(2021, 5, 5, 14, 0)),
            (ApricotPhase3, utc(2021, 8, 16, 19, 0)),
            (ApricotPhase4, utc(2021, 9, 16, 21, 0)),
            (ApricotPhase5, utc(2021, 11, 24, 15, 0)),
            (ApricotPhasePre6, utc(2022, 9, 6, 20, 0)),
            (ApricotPhase6, utc(2022, 9, 6, 20, 0)),
            (ApricotPhasePost6, utc(2022, 9, 7, 6, 0)),
            (Banff, utc(2022, 10, 3, 14, 0)),
            (Cortina, utc(2023, 4, 6, 15, 0)),
            (Durango, utc(2024, 2, 13, 16, 0)),
            (Etna, utc(2024, 11, 25, 16, 0)),
            (Fortuna, utc(2025, 3, 13, 15, 0)),
            (Granite, utc(2025, 10, 29, 15, 0)),
            (Helicon, utc(2026, 7, 28, 15, 0)),
        ],
        berlin_block: 184_985,
        london_block: 805_078,
        durango_block: 29_955_408,
        helicon_block: 57_403_047,
        genesis: genesis(FUJI_GENESIS)?,
        genesis_hash: alloy_primitives::b256!("0x31ced5b9beb7f8782b014660da0cb18cc409f121f408186886e1ca3e8eeca96b"),
        ext_data: include_str!("data/extdata-fuji.json"),
    })
}

/// The network with this EVM chain id, if megarpc knows it.
pub fn by_chain_id(chain_id: u64) -> eyre::Result<Option<AvalancheChain>> {
    Ok(match chain_id {
        43_114 => Some(mainnet()?),
        43_113 => Some(fuji()?),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_times() {
        let chain = mainnet().unwrap();
        // 2021-03-31T14:00:00Z and 2026-09-22T15:00:00Z.
        assert_eq!(chain.fork_time(Fork::ApricotPhase1), Some(1_617_199_200));
        assert_eq!(chain.fork_time(Fork::Helicon), Some(1_790_089_200));
        let rules = chain.rules(1_790_089_200);
        assert!(rules.helicon && rules.granite && rules.ap1);
        assert!(!chain.rules(1_617_199_199).ap1);
        assert_eq!(chain.ethereum_spec(3_308_551, 1_629_813_599), SpecId::BERLIN);
        assert_eq!(chain.ethereum_spec(3_308_552, 1_629_813_600), SpecId::LONDON);
        assert_eq!(
            chain.fixed_ext_data_hash(1).map(|h| h.to_string()).as_deref(),
            Some("0xbadca9fd3ceb0196b43ff295c31d2ffd3195f6ade5e2875876b203804a82f9cd")
        );
        assert_eq!(chain.fixed_ext_data_hash(2), None);
        assert!(fuji().unwrap().fixed_ext_data_hash(74_169).is_some());
    }
}
