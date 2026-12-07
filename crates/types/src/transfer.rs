use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Serialize};

use crate::{ChainId, TokenType};

/// Where a transfer was observed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum TransferKind {
    /// A token event log; `log_index` is the block-wide log index and
    /// `sub_index` the entry within an ERC-1155 batch.
    #[default]
    Log = 0,
    /// A transaction's top-level native value.
    TxValue = 1,
    /// Native currency minted by an OP-stack deposit transaction.
    Mint = 2,
    /// A native transfer made by an internal call; `sub_index` orders them
    /// within the transaction.
    Internal = 3,
    /// Native currency destroyed inside a transaction (a contract
    /// self-destructing with itself as beneficiary). `to` is the zero
    /// address, which receives nothing.
    Burn = 4,
}

impl TransferKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Log),
            1 => Some(Self::TxValue),
            2 => Some(Self::Mint),
            3 => Some(Self::Internal),
            4 => Some(Self::Burn),
            _ => None,
        }
    }
}

/// Whether a record came from executing the chain or from imported history
/// (block ranges no embedded client can execute).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Provenance {
    #[default]
    Executed = 0,
    Imported = 1,
}

/// One asset transfer observed in a block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    pub chain_id: ChainId,
    pub block_number: u64,
    pub block_hash: B256,
    pub tx_hash: B256,
    pub tx_index: u32,
    pub kind: TransferKind,
    pub log_index: u32,
    pub sub_index: u32,
    pub from: Address,
    pub to: Address,
    /// Zero for the native currency.
    pub token_address: Address,
    /// Set for ERC-721 and ERC-1155.
    pub token_id: Option<U256>,
    pub value: U256,
    pub token_type: TokenType,
    /// Unix seconds.
    pub timestamp: u64,
    pub provenance: Provenance,
}

impl Transfer {
    /// Whether the sender's balance goes down. Token events use the zero
    /// address for mints; for the native currency the zero address is a
    /// real account and only deposit mints come from nowhere.
    pub fn debits_sender(&self) -> bool {
        match self.token_type {
            TokenType::Native => self.kind != TransferKind::Mint,
            _ => self.from != Address::ZERO,
        }
    }

    /// Whether the recipient's balance goes up. Token events use the zero
    /// address for burns; for the native currency the zero address is a
    /// real account and only burns go nowhere.
    pub fn credits_recipient(&self) -> bool {
        match self.token_type {
            TokenType::Native => self.kind != TransferKind::Burn,
            _ => self.to != Address::ZERO,
        }
    }
}
