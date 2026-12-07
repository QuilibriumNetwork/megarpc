//! Hot store key layout. The byte layout matches the Go version's Pebble
//! keys: a one-byte prefix, the chain ID as 8 big-endian bytes, then
//! 20-byte addresses and 32-byte big-endian token IDs.

use alloy_primitives::{Address, U256};
use megarpc_types::ChainId;

pub(crate) const PREFIX_NATIVE_BALANCE: u8 = 0x01;
pub(crate) const PREFIX_ERC20_BALANCE: u8 = 0x02;
pub(crate) const PREFIX_ERC721_TOKEN: u8 = 0x03;
pub(crate) const PREFIX_ERC721_OWNER: u8 = 0x04;
pub(crate) const PREFIX_ERC1155_BALANCE: u8 = 0x05;
/// Present while an owner's ERC-1155 balance of a token ID is positive.
pub(crate) const PREFIX_ERC1155_LIST: u8 = 0x07;
/// Present while an owner's ERC-20 balance is positive.
pub(crate) const PREFIX_TOKEN_LIST: u8 = 0x08;
pub(crate) const PREFIX_SYNC_STATE: u8 = 0x09;
pub(crate) const PREFIX_BLOCK_HASH: u8 = 0x0A;
pub(crate) const PREFIX_REVERT_DATA: u8 = 0x0B;
/// How a contract's unindexed Transfer events are classified.
pub(crate) const PREFIX_CONTRACT_KIND: u8 = 0x0E;
/// The internal-transfer trace worker's progress.
pub(crate) const PREFIX_TRACE_CURSOR: u8 = 0x10;
/// Where a token's balances are answered from (logs or a state query).
pub(crate) const PREFIX_BALANCE_SOURCE: u8 = 0x11;
/// A chain family's own data, under keys of its choosing (Polygon's state syncs).
pub(crate) const PREFIX_FAMILY_DATA: u8 = 0x12;
/// The last block a seed (balances from a snapshot's receipts) has applied, while it runs.
pub(crate) const PREFIX_SEED_CURSOR: u8 = 0x13;
/// The change log's events, by sequence number.
pub(crate) const PREFIX_CHANGE_EVENT: u8 = 0x14;
/// The change log's id: random, made with the store.
pub(crate) const PREFIX_CHANGE_LOG_ID: u8 = 0x15;

/// Builds a key from a prefix, the chain ID and the given parts.
fn key(prefix: u8, chain_id: ChainId, parts: &[&[u8]]) -> Vec<u8> {
    let len = 9 + parts.iter().map(|p| p.len()).sum::<usize>();
    let mut out = Vec::with_capacity(len);
    out.push(prefix);
    let number = chain_id.eip155().expect("HotStore::open takes EVM chains only");
    out.extend_from_slice(&number.to_be_bytes());
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// A token ID as 32 big-endian bytes.
pub(crate) fn id_bytes(id: U256) -> [u8; 32] {
    id.to_be_bytes()
}

pub(crate) fn id_from_bytes(bytes: &[u8]) -> U256 {
    U256::from_be_slice(bytes)
}

pub(crate) fn native_balance(chain_id: ChainId, owner: Address) -> Vec<u8> {
    key(PREFIX_NATIVE_BALANCE, chain_id, &[owner.as_slice()])
}

pub(crate) fn erc20_balance(chain_id: ChainId, owner: Address, token: Address) -> Vec<u8> {
    key(PREFIX_ERC20_BALANCE, chain_id, &[owner.as_slice(), token.as_slice()])
}

pub(crate) fn erc721_token(chain_id: ChainId, owner: Address, token: Address, id: U256) -> Vec<u8> {
    key(PREFIX_ERC721_TOKEN, chain_id, &[owner.as_slice(), token.as_slice(), &id_bytes(id)])
}

pub(crate) fn erc721_owner(chain_id: ChainId, token: Address, id: U256) -> Vec<u8> {
    key(PREFIX_ERC721_OWNER, chain_id, &[token.as_slice(), &id_bytes(id)])
}

pub(crate) fn erc1155_balance(chain_id: ChainId, owner: Address, token: Address, id: U256) -> Vec<u8> {
    key(PREFIX_ERC1155_BALANCE, chain_id, &[owner.as_slice(), token.as_slice(), &id_bytes(id)])
}

pub(crate) fn erc1155_list(chain_id: ChainId, owner: Address, token: Address, id: U256) -> Vec<u8> {
    key(PREFIX_ERC1155_LIST, chain_id, &[owner.as_slice(), token.as_slice(), &id_bytes(id)])
}

pub(crate) fn token_list(chain_id: ChainId, owner: Address, token: Address) -> Vec<u8> {
    key(PREFIX_TOKEN_LIST, chain_id, &[owner.as_slice(), token.as_slice()])
}

pub(crate) fn sync_state(chain_id: ChainId) -> Vec<u8> {
    key(PREFIX_SYNC_STATE, chain_id, &[])
}

pub(crate) fn block_hash(chain_id: ChainId, number: u64) -> Vec<u8> {
    key(PREFIX_BLOCK_HASH, chain_id, &[&number.to_be_bytes()])
}

pub(crate) fn revert_data(chain_id: ChainId, number: u64) -> Vec<u8> {
    key(PREFIX_REVERT_DATA, chain_id, &[&number.to_be_bytes()])
}

pub(crate) fn contract_kind(chain_id: ChainId, contract: Address) -> Vec<u8> {
    key(PREFIX_CONTRACT_KIND, chain_id, &[contract.as_slice()])
}

pub(crate) fn trace_cursor(chain_id: ChainId) -> Vec<u8> {
    key(PREFIX_TRACE_CURSOR, chain_id, &[])
}

pub(crate) fn seed_cursor(chain_id: ChainId) -> Vec<u8> {
    key(PREFIX_SEED_CURSOR, chain_id, &[])
}

pub(crate) fn change_event(chain_id: ChainId, seq: u64) -> Vec<u8> {
    key(PREFIX_CHANGE_EVENT, chain_id, &[&seq.to_be_bytes()])
}

pub(crate) fn change_log_id(chain_id: ChainId) -> Vec<u8> {
    key(PREFIX_CHANGE_LOG_ID, chain_id, &[])
}

pub(crate) fn family_data(chain_id: ChainId, key: &[u8]) -> Vec<u8> {
    self::key(PREFIX_FAMILY_DATA, chain_id, &[key])
}

pub(crate) fn balance_source(chain_id: ChainId, token: Address) -> Vec<u8> {
    key(PREFIX_BALANCE_SOURCE, chain_id, &[token.as_slice()])
}

/// Prefix for iterating every ERC-20 an owner holds.
pub(crate) fn token_list_prefix(chain_id: ChainId, owner: Address) -> Vec<u8> {
    key(PREFIX_TOKEN_LIST, chain_id, &[owner.as_slice()])
}

/// Prefix for iterating every ERC-721 an owner holds.
pub(crate) fn erc721_token_prefix(chain_id: ChainId, owner: Address) -> Vec<u8> {
    key(PREFIX_ERC721_TOKEN, chain_id, &[owner.as_slice()])
}

/// Prefix for iterating every ERC-1155 position an owner holds.
pub(crate) fn erc1155_list_prefix(chain_id: ChainId, owner: Address) -> Vec<u8> {
    key(PREFIX_ERC1155_LIST, chain_id, &[owner.as_slice()])
}

/// Prefix for iterating every key of one kind on a chain.
pub(crate) fn kind_prefix(prefix: u8, chain_id: ChainId) -> Vec<u8> {
    key(prefix, chain_id, &[])
}

/// The smallest key greater than every key with this prefix, or `None` if
/// the prefix is all 0xff.
pub(crate) fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.last_mut() {
        if *last == 0xff {
            upper.pop();
        } else {
            *last += 1;
            return Some(upper);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> Address {
        s.parse().unwrap()
    }

    #[test]
    fn native_balance_key_layout() {
        let owner = addr("0xdead000000000000000000000000000000000001");
        let key = native_balance(ChainId::evm(1), owner);
        assert_eq!(key.len(), 29);
        assert_eq!(key[0], PREFIX_NATIVE_BALANCE);
        assert_eq!(&key[1..9], &[0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(&key[9..29], owner.as_slice());
    }

    #[test]
    fn erc20_balance_key_layout() {
        let owner = addr("0xaaaa000000000000000000000000000000000001");
        let token = addr("0xbbbb000000000000000000000000000000000002");
        let key = erc20_balance(ChainId::evm(1), owner, token);
        assert_eq!(key.len(), 49);
        assert_eq!(key[0], PREFIX_ERC20_BALANCE);
        assert_eq!(&key[9..29], owner.as_slice());
        assert_eq!(&key[29..49], token.as_slice());
    }

    #[test]
    fn erc721_token_key_layout() {
        let owner = addr("0xaaaa000000000000000000000000000000000001");
        let token = addr("0xbbbb000000000000000000000000000000000002");
        let key = erc721_token(ChainId::evm(1), owner, token, U256::from(42));
        assert_eq!(key.len(), 81);
        assert_eq!(key[0], PREFIX_ERC721_TOKEN);
        assert_eq!(id_from_bytes(&key[49..81]), U256::from(42), "token ID is right-aligned");
    }

    #[test]
    fn token_ids_round_trip() {
        for id in [U256::ZERO, U256::from(42), U256::from(1) << 200, U256::MAX] {
            assert_eq!(id_from_bytes(&id_bytes(id)), id);
        }
        assert_eq!(id_bytes(U256::ZERO), [0u8; 32]);
    }

    #[test]
    fn keys_sort_by_chain_then_address() {
        let a = addr("0x0000000000000000000000000000000000000001");
        let b = addr("0x0000000000000000000000000000000000000002");
        assert!(native_balance(ChainId::evm(1), a) < native_balance(ChainId::evm(1), b));
        assert!(native_balance(ChainId::evm(1), b) < native_balance(ChainId::evm(2), a));
        assert!(block_hash(ChainId::evm(1), 9) < block_hash(ChainId::evm(1), 10), "numbers are big-endian");
    }

    #[test]
    fn list_prefixes_cover_their_keys() {
        let owner = addr("0xaaaa000000000000000000000000000000000001");
        let token = addr("0xbbbb000000000000000000000000000000000002");
        let prefix = token_list_prefix(ChainId::evm(1), owner);
        assert_eq!(prefix.len(), 29);
        assert!(token_list(ChainId::evm(1), owner, token).starts_with(&prefix));
        assert!(
            erc1155_list(ChainId::evm(1), owner, token, U256::from(7))
                .starts_with(&erc1155_list_prefix(ChainId::evm(1), owner))
        );
    }

    #[test]
    fn prefix_upper_bounds() {
        assert_eq!(prefix_upper_bound(&[0x02, 0x00]), Some(vec![0x02, 0x01]));
        assert_eq!(prefix_upper_bound(&[0x02, 0xff]), Some(vec![0x03]));
        assert_eq!(prefix_upper_bound(&[0xff, 0xff]), None);
    }
}
