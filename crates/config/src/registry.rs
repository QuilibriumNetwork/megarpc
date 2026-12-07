//! Built-in defaults for every chain megarpc knows about.

use std::time::Duration;

use megarpc_types::ChainId;

/// The execution client family that runs a chain inside megarpc.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    Ethereum,
    Gnosis,
    Taiko,
    /// OP-stack chains in the superchain registry.
    OpStack,
    Celo,
    Fraxtal,
    Mantle,
    Base,
    Bsc,
    Linea,
    MegaEth,
    Scroll,
    PolygonPos,
    Avalanche,
    Monad,
    /// Sonic and Fantom (Lachesis/opera).
    Opera,
    Arbitrum,
    HyperEvm,
    Moonbeam,
    ZkSyncEra,
    /// Chains outside the EVM, each with its own node and a holdings store.
    Kaspa,
    Bitcoin,
    Bittensor,
    Solana,
    /// Shut down; served read-only from imported data.
    Frozen,
}

impl Family {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ethereum => "ethereum",
            Self::Gnosis => "gnosis",
            Self::Taiko => "taiko",
            Self::OpStack => "opstack",
            Self::Celo => "celo",
            Self::Fraxtal => "fraxtal",
            Self::Mantle => "mantle",
            Self::Base => "base",
            Self::Bsc => "bsc",
            Self::Linea => "linea",
            Self::MegaEth => "megaeth",
            Self::Scroll => "scroll",
            Self::PolygonPos => "polygon-pos",
            Self::Avalanche => "avalanche",
            Self::Monad => "monad",
            Self::Opera => "opera",
            Self::Arbitrum => "arbitrum",
            Self::HyperEvm => "hyperevm",
            Self::Moonbeam => "moonbeam",
            Self::ZkSyncEra => "zksync-era",
            Self::Kaspa => "kaspa",
            Self::Bitcoin => "bitcoin",
            Self::Bittensor => "bittensor",
            Self::Solana => "solana",
            Self::Frozen => "frozen",
        }
    }
}

/// Defaults for one known chain.
#[derive(Clone, Debug)]
pub struct ChainDefault {
    pub chain_id: ChainId,
    pub name: &'static str,
    pub family: Family,
    pub rpc_url: &'static str,
    pub rpc_endpoints: &'static [&'static str],
    pub finality_depth: u64,
    pub poll_interval: Duration,
}

const fn chain(
    chain_id: u64,
    name: &'static str,
    family: Family,
    rpc_url: &'static str,
    finality_depth: u64,
    poll_ms: u64,
) -> ChainDefault {
    ChainDefault {
        chain_id: ChainId::evm(chain_id),
        name,
        family,
        rpc_url,
        rpc_endpoints: &[],
        finality_depth,
        poll_interval: Duration::from_millis(poll_ms),
    }
}

/// A chain outside the `eip155` namespace.
const fn other(
    chain_id: ChainId,
    name: &'static str,
    family: Family,
    rpc_url: &'static str,
    finality_depth: u64,
    poll_ms: u64,
) -> ChainDefault {
    ChainDefault {
        chain_id,
        name,
        family,
        rpc_url,
        rpc_endpoints: &[],
        finality_depth,
        poll_interval: Duration::from_millis(poll_ms),
    }
}

/// Every chain megarpc knows about, sorted by chain ID.
pub static REGISTRY: &[ChainDefault] = &[
    chain(1, "Ethereum", Family::Ethereum, "https://eth.llamarpc.com", 64, 12_000),
    chain(10, "Optimism", Family::OpStack, "https://mainnet.optimism.io", 0, 2_000),
    // Fermi's 0.45 s blocks; fast finality (BEP-126) finalizes two blocks back.
    chain(56, "BNB Smart Chain", Family::Bsc, "https://bsc-dataseed.bnbchain.org", 15, 450),
    chain(100, "Gnosis", Family::Gnosis, "https://rpc.gnosischain.com", 100, 5_000),
    chain(137, "Polygon PoS", Family::PolygonPos, "https://polygon-rpc.com", 128, 2_000),
    ChainDefault {
        rpc_endpoints: &[
            "https://rpc.monad.xyz",
            "https://rpc1.monad.xyz",
            "https://rpc2.monad.xyz",
            "https://monad-mainnet.drpc.org",
        ],
        ..chain(143, "Monad", Family::Monad, "https://rpc.monad.xyz", 0, 400)
    },
    chain(146, "Sonic", Family::Opera, "https://rpc.soniclabs.com", 1, 400),
    chain(250, "Fantom (Legacy)", Family::Opera, "https://rpcapi.fantom.network", 1, 1_000),
    chain(252, "Fraxtal", Family::Fraxtal, "https://rpc.frax.com", 0, 2_000),
    chain(324, "zkSync Era", Family::ZkSyncEra, "https://mainnet.era.zksync.io", 0, 1_000),
    chain(480, "World Chain", Family::OpStack, "https://worldchain-mainnet.g.alchemy.com/public", 0, 2_000),
    chain(999, "Hyperliquid HyperEVM", Family::HyperEvm, "https://rpc.hyperliquid.xyz/evm", 0, 1_000),
    chain(1101, "Polygon zkEVM", Family::Frozen, "https://zkevm-rpc.com", 0, 3_000),
    chain(1284, "Moonbeam", Family::Moonbeam, "https://rpc.api.moonbeam.network", 0, 12_000),
    chain(4326, "MegaETH", Family::MegaEth, "https://mainnet.megaeth.com/rpc", 0, 100),
    chain(5000, "Mantle", Family::Mantle, "https://rpc.mantle.xyz", 0, 2_000),
    chain(8453, "Base", Family::Base, "https://mainnet.base.org", 0, 2_000),
    chain(34443, "Mode", Family::OpStack, "https://mainnet.mode.network", 0, 2_000),
    ChainDefault {
        rpc_endpoints: &[
            "https://arb1.arbitrum.io/rpc",
            "https://arbitrum-one-rpc.publicnode.com",
            "https://1rpc.io/arb",
        ],
        ..chain(42161, "Arbitrum One", Family::Arbitrum, "https://arb1.arbitrum.io/rpc", 0, 250)
    },
    // (an OP Stack L2 with 1 s blocks since the Cel2 cutover)
    chain(42220, "Celo", Family::Celo, "https://forno.celo.org", 0, 1_000),
    chain(43114, "Avalanche C-Chain", Family::Avalanche, "https://api.avax.network/ext/bc/C/rpc", 0, 2_000),
    chain(59144, "Linea", Family::Linea, "https://rpc.linea.build", 0, 3_000),
    chain(167000, "Taiko", Family::Taiko, "https://rpc.mainnet.taiko.xyz", 0, 3_000),
    chain(534352, "Scroll", Family::Scroll, "https://rpc.scroll.io", 0, 3_000),
    chain(7777777, "Zora", Family::OpStack, "https://rpc.zora.energy", 0, 2_000),
];

/// Test and development networks: known (so they can be configured) but
/// not enabled by default.
pub static TEST_NETWORKS: &[ChainDefault] = &[
    // reth's `--dev` chain, mined locally.
    chain(1337, "Ethereum Dev", Family::Ethereum, "", 0, 1_000),
    // Nitro's dev chain, produced locally by megarpc's Arbitrum node.
    chain(412346, "Arbitrum Dev", Family::Arbitrum, "", 0, 1_000),
    chain(560048, "Hoodi", Family::Ethereum, "https://ethereum-hoodi-rpc.publicnode.com", 64, 12_000),
    chain(11155111, "Sepolia", Family::Ethereum, "https://ethereum-sepolia-rpc.publicnode.com", 64, 12_000),
    chain(10200, "Chiado", Family::Gnosis, "https://rpc.chiadochain.net", 100, 5_000),
    chain(167013, "Taiko Hoodi", Family::Taiko, "https://rpc.hoodi.taiko.xyz", 0, 2_000),
    chain(11142220, "Celo Sepolia", Family::Celo, "https://forno.celo-sepolia.celo-testnet.org", 0, 1_000),
    chain(5003, "Mantle Sepolia", Family::Mantle, "https://rpc.sepolia.mantle.xyz", 0, 2_000),
    chain(97, "BSC Chapel", Family::Bsc, "https://bsc-testnet-dataseed.bnbchain.org", 15, 450),
];

/// The other OP Stack chains of the superchain registry that op-reth has
/// a chain spec for, mainnets then testnets: known (so they can be
/// configured) but not enabled by default. Those with a family of their own
/// (Celo, Fraxtal) are listed in [`REGISTRY`] and [`TEST_NETWORKS`]. A chain whose data goes to
/// an alt-DA layer can follow L2 RPCs (`rpc_follow`) but not derive from L1.
/// Silent Data's public RPC needs a token, so it has none.
pub static SUPERCHAIN: &[ChainDefault] = &[
    chain(130, "Unichain", Family::OpStack, "https://mainnet.unichain.org", 0, 1_000),
    chain(177, "HashKey Chain", Family::OpStack, "https://mainnet.hsk.xyz", 0, 2_000),
    chain(183, "Ethernity", Family::OpStack, "https://mainnet.ethernitychain.io", 0, 2_000),
    chain(254, "Swan Chain Mainnet", Family::OpStack, "https://mainnet-rpc.swanchain.org", 0, 5_000),
    chain(291, "Orderly Mainnet", Family::OpStack, "https://rpc.orderly.network", 0, 2_000),
    chain(360, "Shape", Family::OpStack, "https://mainnet.shape.network/", 0, 2_000),
    chain(624, "Binary Mainnet", Family::OpStack, "https://rpc.zero.thebinaryholdings.com", 0, 2_000),
    chain(957, "Lyra Chain", Family::OpStack, "https://rpc.lyra.finance", 0, 2_000),
    chain(1750, "Metal L2", Family::OpStack, "https://rpc.metall2.com", 0, 2_000),
    chain(1868, "Soneium", Family::OpStack, "https://rpc.soneium.org", 0, 2_000),
    chain(5371, "Settlus Mainnet", Family::OpStack, "https://settlus-mainnet.g.alchemy.com/public", 0, 1_000),
    chain(6805, "RACE Mainnet", Family::OpStack, "https://racemainnet.io", 0, 2_000),
    chain(7560, "Cyber Mainnet", Family::OpStack, "https://rpc.cyber.co", 0, 2_000),
    chain(33979, "Funki", Family::OpStack, "https://rpc-mainnet.funkichain.com", 0, 2_000),
    chain(57073, "Ink", Family::OpStack, "https://rpc-gel.inkonchain.com", 0, 1_000),
    chain(60808, "BOB", Family::OpStack, "https://rpc.gobob.xyz", 0, 2_000),
    chain(380929, "Silent Data Mainnet", Family::OpStack, "", 0, 2_000),
    // Testnets.
    chain(625, "Binary Sepolia", Family::OpStack, "https://rpc.testnet.thebinaryholdings.com", 0, 2_000),
    chain(863, "Radius testnet", Family::OpStack, "https://testnet-rpc.theradius.xyz", 0, 2_000),
    chain(919, "Mode Testnet", Family::OpStack, "https://sepolia.mode.network", 0, 2_000),
    chain(1301, "Unichain Sepolia Testnet", Family::OpStack, "https://sepolia.unichain.org", 0, 1_000),
    chain(1740, "Metal L2 Testnet", Family::OpStack, "https://testnet.rpc.metall2.com", 0, 2_000),
    chain(1946, "Soneium Testnet Minato", Family::OpStack, "https://rpc.minato.soneium.org", 0, 2_000),
    chain(
        4801,
        "World Chain Sepolia Testnet",
        Family::OpStack,
        "https://worldchain-sepolia.g.alchemy.com/public",
        0,
        2_000,
    ),
    chain(5373, "Settlus Sepolia", Family::OpStack, "https://settlus-septestnet.g.alchemy.com/public", 0, 1_000),
    chain(6806, "RACE Testnet", Family::OpStack, "https://racetestnet.io", 0, 2_000),
    chain(11011, "Shape Sepolia Testnet", Family::OpStack, "https://sepolia.shape.network/", 0, 2_000),
    chain(16481, "Pivotal Sepolia", Family::OpStack, "https://sepolia.pivotalprotocol.com/", 0, 2_000),
    chain(91342, "GIWA Sepolia Testnet", Family::OpStack, "https://sepolia-rpc.giwa.io", 0, 1_000),
    chain(
        325000,
        "Camp Network Testnet V2",
        Family::OpStack,
        "https://rpc.camp-network-testnet.gelato.digital",
        0,
        2_000,
    ),
    chain(763373, "Ink Sepolia", Family::OpStack, "https://rpc-gel-sepolia.inkonchain.com", 0, 1_000),
    chain(3397901, "Funki Sepolia Testnet", Family::OpStack, "https://funki-testnet.alt.technology", 0, 2_000),
    chain(7849306, "Ozean Poseidon Testnet", Family::OpStack, "https://ozean-testnet.rpc.caldera.xyz/http", 0, 2_000),
    chain(11155420, "OP Sepolia Testnet", Family::OpStack, "https://sepolia.optimism.io", 0, 2_000),
    chain(111557560, "Cyber Testnet", Family::OpStack, "https://rpc.testnet.cyber.co", 0, 10_000),
    chain(999999999, "Zora Sepolia Testnet", Family::OpStack, "https://sepolia.rpc.zora.energy", 0, 2_000),
];

/// The chains outside the EVM, named by CAIP-2 id: known (so they can be configured) but not
/// enabled by default. Their finality depths (how far back a reorg is undone): Bitcoin's coinbase
/// maturity, five minutes of Kaspa's chain blocks; Bittensor and Solana index finalized blocks and
/// rooted slots, which don't reorganize. Bitcoin and Kaspa have no public JSON-RPC to name.
pub static NON_EVM: &[ChainDefault] = &[
    other(ChainId::KASPA, "Kaspa", Family::Kaspa, "", 3_000, 100),
    other(ChainId::KASPA_TESTNET_10, "Kaspa Testnet 10", Family::Kaspa, "", 3_000, 100),
    other(ChainId::BITCOIN, "Bitcoin", Family::Bitcoin, "", 100, 30_000),
    other(ChainId::BITCOIN_TESTNET3, "Bitcoin Testnet3", Family::Bitcoin, "", 100, 30_000),
    other(ChainId::BITCOIN_TESTNET4, "Bitcoin Testnet4", Family::Bitcoin, "", 100, 30_000),
    other(ChainId::BITCOIN_SIGNET, "Bitcoin Signet", Family::Bitcoin, "", 100, 30_000),
    other(ChainId::BITCOIN_REGTEST, "Bitcoin Regtest", Family::Bitcoin, "", 100, 1_000),
    other(ChainId::BITTENSOR, "Bittensor", Family::Bittensor, "https://entrypoint-finney.opentensor.ai", 0, 12_000),
    other(
        ChainId::BITTENSOR_TESTNET,
        "Bittensor Testnet",
        Family::Bittensor,
        "https://test.finney.opentensor.ai",
        0,
        12_000,
    ),
    other(ChainId::SOLANA, "Solana", Family::Solana, "https://api.mainnet-beta.solana.com", 0, 400),
    other(ChainId::SOLANA_DEVNET, "Solana Devnet", Family::Solana, "https://api.devnet.solana.com", 0, 400),
    other(ChainId::SOLANA_TESTNET, "Solana Testnet", Family::Solana, "https://api.testnet.solana.com", 0, 400),
];

impl Family {
    /// Whether the family's chains are EVM chains (indexed into the EVM stores), not the non-EVM
    /// chains.
    pub const fn is_evm(self) -> bool {
        !matches!(self, Self::Kaspa | Self::Bitcoin | Self::Bittensor | Self::Solana)
    }
}

/// Looks up a chain's built-in defaults.
pub fn lookup(chain_id: ChainId) -> Option<&'static ChainDefault> {
    REGISTRY.iter().chain(TEST_NETWORKS).chain(SUPERCHAIN).chain(NON_EVM).find(|c| c.chain_id == chain_id)
}
