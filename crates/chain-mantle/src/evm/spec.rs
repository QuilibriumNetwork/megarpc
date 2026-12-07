//! Mantle's eras and what each runs (mantle-v2's alloy-op-evm `spec_by_timestamp_after_bedrock`
//! and mantle-xyz/revm's specs from Skadi; Mantle's op-geth v1.6.4, LGPL, before it): before
//! Everest, Shanghai's instruction set on Paris's rules (op-geth's `IsMantleBaseFee` case: `PUSH0`
//! and `CREATE`'s initcode metering, but neither the warm coinbase nor EIP-3860's transaction
//! rules) with Berlin's precompiles, and before the BaseFee upgrade (Mantle Sepolia's first month)
//! Paris's instruction set; from Everest, the same with RIP-7212's `p256verify`; from Skadi
//! Ethereum's Prague with OP's Isthmus; from Limb, Osaka; from Arsia, Osaka with OP's Jovian-era
//! fees. EIP-7825's transaction gas cap is off throughout. Before Everest Mantle also ran meta
//! transactions ([`super::meta_tx`], by the schedule's versions) and, on Mantle Sepolia before its
//! BVM_ETH mint upgrade, minted a deposit's ETH to its target ([`super::bvm_eth`]).

use std::borrow::Cow;

use evm2::precompiles::{P256VERIFY, Precompiles};
use evm2::{SpecId, Version};
use op_revm::{OpEvmTypes, OpSpecId};

/// A Mantle era.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MantleSpec {
    /// Before the BaseFee upgrade (Mantle Sepolia's v2 blocks before 2024-01-10; mainnet has
    /// none): Paris's instruction set.
    PreBaseFee,
    /// Before Everest (from Mantle's v2 genesis, or the BaseFee upgrade).
    Bedrock,
    /// From Everest until Skadi.
    Everest,
    /// From Skadi until Limb.
    Isthmus,
    /// Limb: Osaka.
    Limb,
    /// Arsia: Osaka with OP's Jovian-era fees.
    Arsia,
}

/// Mantle mainnet's fork times.
pub const MAINNET_SKADI: u64 = 1_756_278_000;
pub const MAINNET_LIMB: u64 = 1_768_374_000;
pub const MAINNET_ARSIA: u64 = 1_776_841_200;

/// Mantle Sepolia's fork times (mantle-v2's alloy-op-hardforks `mantle/sepolia.rs`, Mantle's
/// op-geth `params/mantle.go`).
pub const SEPOLIA_SKADI: u64 = 1_752_649_200;
pub const SEPOLIA_LIMB: u64 = 1_764_745_200;
pub const SEPOLIA_ARSIA: u64 = 1_774_422_000;

/// A Mantle chain's fork times (Mantle's op-geth `params/mantle.go`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MantleSchedule {
    pub everest: u64,
    pub skadi: u64,
    pub limb: u64,
    pub arsia: u64,
    /// The L2ProxyAdmin owner upgrade (mainnet's at Everest; none on Sepolia).
    pub proxy_owner_upgrade: Option<u64>,
    /// The BaseFee upgrade (Shanghai's instruction set before Skadi).
    pub base_fee: u64,
    /// The BVM_ETH mint upgrade: before it a deposit's ETH is minted to its target, and not moved.
    pub bvm_eth_mint_upgrade: u64,
    /// Meta transactions' V2 (the sponsor signs the sender too) and V3 (intrinsic gas over the
    /// whole data, no self-sponsoring, the `MetaTxSponsor` log).
    pub meta_tx_v2: u64,
    pub meta_tx_v3: u64,
}

impl MantleSchedule {
    pub const MAINNET: Self = Self {
        everest: 1_742_367_600,
        skadi: MAINNET_SKADI,
        limb: MAINNET_LIMB,
        arsia: MAINNET_ARSIA,
        proxy_owner_upgrade: Some(1_742_367_600),
        base_fee: 0,
        bvm_eth_mint_upgrade: 0,
        meta_tx_v2: 0,
        meta_tx_v3: 1_742_367_600,
    };
    pub const SEPOLIA: Self = Self {
        everest: 1_737_010_800,
        skadi: SEPOLIA_SKADI,
        limb: SEPOLIA_LIMB,
        arsia: SEPOLIA_ARSIA,
        proxy_owner_upgrade: None,
        base_fee: 1_704_891_600,
        bvm_eth_mint_upgrade: 1_720_594_800,
        meta_tx_v2: 1_720_594_800,
        meta_tx_v3: 1_720_594_800,
    };

    /// The schedule of Mantle mainnet (5000) or Mantle Sepolia (5003).
    pub const fn for_chain(chain_id: u64) -> Option<Self> {
        match chain_id {
            crate::executor::MANTLE_MAINNET => Some(Self::MAINNET),
            crate::executor::MANTLE_SEPOLIA => Some(Self::SEPOLIA),
            _ => None,
        }
    }

    /// [`Self::for_chain`], mainnet's for any other chain.
    pub const fn of(chain_id: u64) -> Self {
        match Self::for_chain(chain_id) {
            Some(schedule) => schedule,
            None => Self::MAINNET,
        }
    }
}

impl MantleSpec {
    /// The era of a block at `timestamp` on the chain with `schedule`.
    pub const fn at(schedule: MantleSchedule, timestamp: u64) -> Self {
        if timestamp >= schedule.arsia {
            Self::Arsia
        } else if timestamp >= schedule.limb {
            Self::Limb
        } else if timestamp >= schedule.skadi {
            Self::Isthmus
        } else if timestamp >= schedule.everest {
            Self::Everest
        } else if timestamp >= schedule.base_fee {
            Self::Bedrock
        } else {
            Self::PreBaseFee
        }
    }

    /// The era of a block at `timestamp` on Mantle mainnet.
    pub const fn mainnet_at(timestamp: u64) -> Self {
        Self::at(MantleSchedule::MAINNET, timestamp)
    }

    /// The era of a block at `timestamp` on `chain_id`.
    pub const fn for_chain_at(chain_id: u64, timestamp: u64) -> Self {
        Self::at(MantleSchedule::of(chain_id), timestamp)
    }

    pub const fn is_arsia(self) -> bool {
        matches!(self, Self::Arsia)
    }

    /// Whether the era is Skadi's or later.
    pub const fn is_skadi(self) -> bool {
        matches!(self, Self::Isthmus | Self::Limb | Self::Arsia)
    }

    /// The OP spec megarpc's OP EVM runs the era as (its Ethereum rules and instruction table:
    /// evm2 dispatches by it, the [`Self::version`] only adjusting the runtime rules; Mantle's
    /// handlers and precompiles replace OP's). Before Skadi it's Canyon's, for Shanghai's table
    /// (`PUSH0`), which Mantle ran from its BaseFee upgrade on; before that Regolith's, for Paris's.
    pub const fn op_spec(self) -> OpSpecId {
        match self {
            Self::PreBaseFee => OpSpecId::REGOLITH,
            Self::Bedrock | Self::Everest => OpSpecId::CANYON,
            Self::Isthmus => OpSpecId::ISTHMUS,
            Self::Limb | Self::Arsia => OpSpecId::KARST,
        }
    }

    pub const fn eth_spec(self) -> SpecId {
        match self {
            Self::PreBaseFee => SpecId::MERGE,
            Self::Bedrock | Self::Everest => SpecId::SHANGHAI,
            Self::Isthmus => SpecId::PRAGUE,
            Self::Limb | Self::Arsia => SpecId::OSAKA,
        }
    }

    /// The era's EVM version for `chain_id`, without EIP-7825's cap. Before Skadi, Shanghai's
    /// instruction set without its warm coinbase or EIP-3860's transaction rules.
    pub fn version(self, chain_id: u64) -> Version {
        let mut version = Version::new(self.eth_spec());
        version.chain_id = chain_id;
        version.tx_gas_limit_cap = u64::MAX;
        if !self.is_skadi() {
            version.features.remove(evm2::EvmFeatures::EIP3651);
            version.features.remove(evm2::EvmFeatures::EIP3860_TX);
        }
        version
    }

    /// The era's precompiles: Berlin's before Everest, with `p256verify` from Everest; Ethereum's
    /// Prague set with Fjord's `p256verify` (no OP input limits) from Skadi; Ethereum's Osaka set
    /// from Limb.
    pub fn precompiles(self) -> Precompiles<OpEvmTypes> {
        match self {
            Self::PreBaseFee | Self::Bedrock => Precompiles::<OpEvmTypes>::base(SpecId::BERLIN),
            // op-geth's `p256VerifyEverest`: RIP-7212's at 3,450 gas, as Fjord's
            Self::Everest => {
                let mut map = Precompiles::<OpEvmTypes>::base(SpecId::BERLIN).as_map().clone();
                map.insert(P256VERIFY());
                Precompiles::new(Cow::Owned(map))
            }
            Self::Isthmus => {
                let mut map = Precompiles::<OpEvmTypes>::base(SpecId::PRAGUE).as_map().clone();
                map.insert(P256VERIFY());
                Precompiles::new(Cow::Owned(map))
            }
            Self::Limb | Self::Arsia => Precompiles::<OpEvmTypes>::base(SpecId::OSAKA),
        }
    }
}
