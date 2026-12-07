use alloy_primitives::{Address, I256, U256};
use serde::{Deserialize, Serialize};

use crate::{ChainId, TokenType};

/// The net change of one owner's balance of one asset within a block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalanceDelta {
    pub chain_id: ChainId,
    pub owner: Address,
    /// Zero for the native currency.
    pub token_address: Address,
    /// Set for ERC-721 and ERC-1155.
    pub token_id: Option<U256>,
    pub token_type: TokenType,
    pub delta: I256,
    pub block_number: u64,
}

/// A fungible holding (ERC-20) or an ERC-1155 position.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenBalance {
    pub chain_id: ChainId,
    pub owner: Address,
    pub token_address: Address,
    pub token_type: TokenType,
    pub balance: U256,
    /// Set for ERC-1155.
    pub token_id: Option<U256>,
}

/// Ownership of one ERC-721 token.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Erc721Ownership {
    pub chain_id: ChainId,
    pub owner: Address,
    pub token_address: Address,
    pub token_id: U256,
    /// The block the owner acquired it in.
    pub block_number: u64,
}

/// An ERC-1155 balance for one token ID.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Erc1155Balance {
    pub chain_id: ChainId,
    pub owner: Address,
    pub token_address: Address,
    pub token_id: U256,
    pub balance: U256,
}
