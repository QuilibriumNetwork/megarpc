use alloy_primitives::Address;
use serde::{Deserialize, Serialize};

use crate::TokenType;

/// Which side of a transfer the queried address must be on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    #[default]
    Both,
    Incoming,
    Outgoing,
}

impl TransferDirection {
    /// Parses the API's `direction` parameter; anything unrecognized means both.
    pub fn parse(s: &str) -> Self {
        match s {
            "incoming" => Self::Incoming,
            "outgoing" => Self::Outgoing,
            _ => Self::Both,
        }
    }
}

/// Filters for transfer history queries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferQuery {
    pub token_address: Option<Address>,
    pub token_type: Option<TokenType>,
    pub from_block: Option<u64>,
    pub to_block: Option<u64>,
    pub limit: u32,
    pub offset: u64,
    pub direction: TransferDirection,
}

impl TransferQuery {
    /// The page size used when a request doesn't give one (or gives zero).
    pub const DEFAULT_LIMIT: u32 = 100;
    /// The largest page a request may ask for.
    pub const MAX_LIMIT: u32 = 1000;

    /// The limit to apply, after defaulting and capping.
    pub fn effective_limit(&self) -> u32 {
        match self.limit {
            0 => Self::DEFAULT_LIMIT,
            n => n.min(Self::MAX_LIMIT),
        }
    }
}
