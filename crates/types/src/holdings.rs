//! The chain-neutral holdings model of the non-EVM chains (Kaspa, Bitcoin, Bittensor, Solana):
//! accounts and assets in each chain's own form, UTXOs, and what a block changes. These chains keep
//! no history: a block's changes are applied to current holdings, and only a window of recent
//! activity is kept.
//!
//! (EVM chains keep their own model, [`Transfer`](crate::Transfer) and
//! [`BalanceDelta`](crate::BalanceDelta), with full history.)

use std::fmt;

use alloy_primitives::{Address, B256, Bytes, I256, U256};
use serde::{Deserialize, Serialize};

/// An account in its chain's own form, as bytes:
/// - EVM: the 20-byte address;
/// - Solana and Substrate (Bittensor): the 32-byte public key;
/// - Bitcoin: the output's locking script (`scriptPubKey`);
/// - Kaspa: the script public key, its version (2 bytes, big-endian) then its script.
///
/// A Bitcoin or Kaspa "address" names a locking script; anything that can lock an output can
/// hold one, standard or not.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AccountId(Bytes);

impl AccountId {
    pub fn new(bytes: impl Into<Bytes>) -> Self {
        Self(bytes.into())
    }

    pub fn evm(address: Address) -> Self {
        Self(Bytes::copy_from_slice(address.as_slice()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The account as an EVM address, if it is 20 bytes.
    pub fn as_evm(&self) -> Option<Address> {
        (self.0.len() == 20).then(|| Address::from_slice(&self.0))
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId({})", self.0)
    }
}

/// A Runes rune, by its etching's block and transaction index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuneId {
    pub block: u64,
    pub tx: u32,
}

/// An Ordinals inscription: its reveal transaction and the inscription's index in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InscriptionId {
    pub txid: B256,
    pub index: u32,
}

/// A BRC-20 or KRC-20 ticker, lowercased (both protocols match tickers without case). At most
/// 64 bytes of UTF-8 (a KRC-20 token issued with `mod: issue` is named by its deploy
/// transaction's id, 64 hex digits); each protocol's indexer applies its own, narrower, rules.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Ticker(String);

impl Ticker {
    pub const MAX_LEN: usize = 64;

    pub fn new(ticker: &str) -> Option<Self> {
        let lower = ticker.to_lowercase();
        (!lower.is_empty() && lower.len() <= Self::MAX_LEN).then_some(Self(lower))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What is held: a chain's native currency or one of its token standards' assets. A unique item
/// (an ERC-721 token, a Solana NFT, an inscription) is an asset of its own, held in amount 1.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AssetId {
    /// The chain's native currency (CAIP-19 `slip44:<coin type>`).
    Native,
    Erc20(Address),
    Erc721 {
        contract: Address,
        id: U256,
    },
    Erc1155 {
        contract: Address,
        id: U256,
    },
    /// A Solana fungible token (SPL Token or Token-2022), by mint.
    SplToken(B256),
    /// A Solana NFT, by mint.
    SplNft(B256),
    Rune(RuneId),
    Brc20(Ticker),
    /// A BRC-20 ticker deposited into BRC2.0, as its token contract there holds it (by the
    /// EVM address BRC2.0 gives a script).
    Brc20Prog(Ticker),
    Inscription(InscriptionId),
    Krc20(Ticker),
    /// A KCC-20 token on Kaspa's covenants: its covenant lineage (KIP-20's covenant id) and its
    /// extension commitment, which states must share to be fungible.
    Kcc20 {
        covenant: B256,
        extension: B256,
    },
    /// Stake in a Bittensor subnet, as that subnet's alpha, through one hotkey.
    Alpha {
        netuid: u16,
        hotkey: B256,
    },
}

impl AssetId {
    /// The asset's standard, as the APIs name it.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Erc20(_) => "erc20",
            Self::Erc721 { .. } => "erc721",
            Self::Erc1155 { .. } => "erc1155",
            Self::SplToken(_) => "token",
            Self::SplNft(_) => "nft",
            Self::Rune(_) => "rune",
            Self::Brc20(_) => "brc20",
            Self::Brc20Prog(_) => "brc20prog",
            Self::Inscription(_) => "inscription",
            Self::Krc20(_) => "krc20",
            Self::Kcc20 { .. } => "kcc20",
            Self::Alpha { .. } => "alpha",
        }
    }

    /// Whether the asset is one unique item, with a single owner.
    pub const fn is_unique(&self) -> bool {
        matches!(self, Self::Erc721 { .. } | Self::SplNft(_) | Self::Inscription(_))
    }
}

/// One asset an account holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holding {
    pub asset: AssetId,
    pub amount: U256,
}

/// A transaction output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: B256,
    pub index: u32,
}

/// An unspent transaction output, as a wallet spends it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    pub outpoint: OutPoint,
    /// The output's locking script.
    pub account: AccountId,
    /// In the chain's base unit (satoshis, sompi).
    pub value: u64,
    /// The block it was created in: Bitcoin's height, Kaspa's DAA score.
    pub height: u64,
    pub coinbase: bool,
    /// Kaspa: the covenant the output is bound to (Toccata), part of what the UTXO set commits to.
    pub covenant: Option<B256>,
}

/// How a block changes one account's holding of an asset outside UTXOs (whose native balances
/// follow from the outputs created and spent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HoldingChange {
    /// By an amount: token protocols that move balances (Runes, BRC-20, KRC-20, inscriptions).
    Delta { account: AccountId, asset: AssetId, delta: I256 },
    /// To an amount read from the chain's state (Solana's accounts, Bittensor's storage).
    Set { account: AccountId, asset: AssetId, amount: U256 },
}

/// What one transaction did to one account's holding of one asset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    pub txid: B256,
    /// The transaction's position in the block (Kaspa: in the chain block's accepted
    /// transactions).
    pub tx_index: u32,
    pub account: AccountId,
    pub asset: AssetId,
    pub received: U256,
    pub sent: U256,
}

/// A token's display metadata, set when its protocol defines it (a rune's etching, a KRC-20
/// deploy, an SPL mint's metadata).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetInfo {
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
}

/// A row of a chain's own state that a block sets, or deletes (`value: None`): what a token
/// protocol keeps besides what the holdings model holds (KRC-20's tokens, listings and balance
/// records, which also serve its balances). Keys are the protocol's own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateWrite {
    pub key: Bytes,
    pub value: Option<Bytes>,
}

/// Everything one block changes in a non-EVM chain's holdings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldingsBlock {
    /// Increasing, not necessarily by one: Bitcoin's height, Kaspa's chain-block sequence, a
    /// Solana slot.
    pub number: u64,
    pub hash: B256,
    pub parent_hash: B256,
    /// Unix seconds.
    pub timestamp: u64,
    pub created: Vec<Utxo>,
    /// The outputs this block spends, as they were created.
    pub spent: Vec<Utxo>,
    pub changes: Vec<HoldingChange>,
    pub activity: Vec<Activity>,
    pub assets: Vec<(AssetId, AssetInfo)>,
    /// Rows of the chain's own state, applied in order.
    pub state: Vec<StateWrite>,
}

/// What a non-EVM chain's node reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HoldingsEvent {
    /// Blocks extending the chain, in order. `finalized` is the chain's last final block, if it
    /// says.
    Commit { blocks: Vec<HoldingsBlock>, finalized: Option<u64> },
    /// Blocks no longer on the chain (any order).
    Revert { blocks: Vec<(u64, B256)> },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tickers_are_lowercased_and_bounded() {
        assert_eq!(Ticker::new("ORDI").unwrap().as_str(), "ordi");
        assert_eq!(Ticker::new("NaChO").unwrap(), Ticker::new("nacho").unwrap());
        assert!(Ticker::new("").is_none());
        assert!(Ticker::new(&"x".repeat(64)).is_some());
        assert!(Ticker::new(&"x".repeat(65)).is_none());
    }

    #[test]
    fn unique_assets() {
        assert!(AssetId::Inscription(InscriptionId::default()).is_unique());
        assert!(AssetId::Erc721 { contract: Address::ZERO, id: U256::ZERO }.is_unique());
        assert!(!AssetId::Erc1155 { contract: Address::ZERO, id: U256::ZERO }.is_unique());
        assert!(!AssetId::Rune(RuneId::default()).is_unique());
        assert_eq!(AssetId::SplToken(B256::ZERO).kind(), "token");
    }

    #[test]
    fn accounts_know_evm_addresses() {
        let a = Address::repeat_byte(7);
        assert_eq!(AccountId::evm(a).as_evm(), Some(a));
        assert_eq!(AccountId::new(vec![0u8; 32]).as_evm(), None);
    }
}
