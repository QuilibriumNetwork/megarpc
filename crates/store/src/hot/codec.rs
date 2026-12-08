//! Hot store value encodings.

use alloy_primitives::{B256, I256, Sign, U256};
use megarpc_types::{ChainId, IndexedBlock, SyncState};

use crate::{Result, StoreError};

fn corrupt(what: &'static str, detail: impl ToString) -> StoreError {
    StoreError::Corrupt { what, detail: detail.to_string() }
}

/// Signed balances: zero is the single byte 0x00 and positive values are
/// their minimal big-endian magnitude. A magnitude never starts with a zero
/// byte, so negative values are 0x00 followed by their magnitude.
pub(crate) fn encode_balance(v: I256) -> Vec<u8> {
    if v.is_zero() {
        return vec![0];
    }
    let magnitude = v.unsigned_abs().to_be_bytes_trimmed_vec();
    if v.is_negative() {
        let mut out = Vec::with_capacity(magnitude.len() + 1);
        out.push(0);
        out.extend_from_slice(&magnitude);
        out
    } else {
        magnitude
    }
}

pub(crate) fn decode_balance(data: &[u8]) -> Result<I256> {
    let (negative, magnitude) = match data {
        [0, rest @ ..] if !rest.is_empty() => (true, rest),
        _ => (false, data),
    };
    if magnitude.len() > 32 {
        return Err(corrupt("balance", format!("{} bytes", data.len())));
    }
    let magnitude = U256::from_be_slice(magnitude);
    // the sign goes on before the range check: I256::MIN's magnitude, 2^255, has no positive I256
    let sign = if negative { Sign::Negative } else { Sign::Positive };
    I256::checked_from_sign_and_abs(sign, magnitude)
        .ok_or_else(|| corrupt("balance", format!("{sign:?} magnitude {magnitude:#x} is out of range")))
}

/// Sync state: lastBlock(8) ‖ lastHash(32) ‖ lastUpdate(8) ‖ startBlock(8) ‖
/// targetBlock(8) ‖ isSyncing(1), the Go version's layout.
pub(crate) fn encode_sync_state(s: &SyncState) -> Vec<u8> {
    let mut out = Vec::with_capacity(65);
    out.extend_from_slice(&s.last_block.to_be_bytes());
    out.extend_from_slice(s.last_hash.as_slice());
    out.extend_from_slice(&s.last_update.to_be_bytes());
    out.extend_from_slice(&s.start_block.to_be_bytes());
    out.extend_from_slice(&s.target_block.to_be_bytes());
    out.push(u8::from(s.is_syncing));
    out
}

pub(crate) fn decode_sync_state(data: &[u8], chain_id: ChainId) -> Result<SyncState> {
    if data.len() < 65 {
        return Err(corrupt("sync state", format!("{} bytes", data.len())));
    }
    let u64_at = |i: usize| u64::from_be_bytes(data[i..i + 8].try_into().expect("8 bytes"));
    Ok(SyncState {
        chain_id,
        last_block: u64_at(0),
        last_hash: B256::from_slice(&data[8..40]),
        last_update: u64_at(40),
        start_block: u64_at(48),
        target_block: u64_at(56),
        is_syncing: data[64] == 1,
    })
}

/// Block hashes: hash(32) ‖ parentHash(32).
pub(crate) fn encode_block_hashes(hash: B256, parent: B256) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(hash.as_slice());
    out.extend_from_slice(parent.as_slice());
    out
}

pub(crate) fn decode_block_hashes(data: &[u8]) -> Result<(B256, B256)> {
    if data.len() < 64 {
        return Err(corrupt("block hashes", format!("{} bytes", data.len())));
    }
    Ok((B256::from_slice(&data[..32]), B256::from_slice(&data[32..64])))
}

pub(crate) fn encode_u64(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub(crate) fn decode_u64(what: &'static str, data: &[u8]) -> Result<u64> {
    let bytes: [u8; 8] = data.try_into().map_err(|_| corrupt(what, format!("{} bytes", data.len())))?;
    Ok(u64::from_be_bytes(bytes))
}

const REVERT_DATA_VERSION: u8 = 1;
const EVENT_VERSION: u8 = 1;

/// A change-log event: a version byte, then the postcard-encoded event.
pub(crate) fn encode_event(event: &super::StoreEvent) -> Result<Vec<u8>> {
    let mut out = vec![EVENT_VERSION];
    let body = postcard::to_stdvec(event).map_err(|e| StoreError::Invalid(format!("encoding an event: {e}")))?;
    out.extend_from_slice(&body);
    Ok(out)
}

pub(crate) fn decode_event(data: &[u8]) -> Result<super::StoreEvent> {
    match data.split_first() {
        Some((&EVENT_VERSION, body)) => postcard::from_bytes(body).map_err(|e| corrupt("change event", e)),
        Some((v, _)) => Err(corrupt("change event", format!("unknown version {v}"))),
        None => Err(corrupt("change event", "empty")),
    }
}

/// Revert data: a version byte, then the postcard-encoded block.
pub(crate) fn encode_revert_data(block: &IndexedBlock) -> Result<Vec<u8>> {
    let mut out = vec![REVERT_DATA_VERSION];
    let body = postcard::to_stdvec(block).map_err(|e| StoreError::Invalid(format!("encoding revert data: {e}")))?;
    out.extend_from_slice(&body);
    Ok(out)
}

pub(crate) fn decode_revert_data(data: &[u8]) -> Result<IndexedBlock> {
    match data.split_first() {
        Some((&REVERT_DATA_VERSION, body)) => postcard::from_bytes(body).map_err(|e| corrupt("revert data", e)),
        Some((v, _)) => Err(corrupt("revert data", format!("unknown version {v}"))),
        None => Err(corrupt("revert data", "empty")),
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, address, b256};
    use megarpc_types::{BalanceDelta, TokenType, Transfer, TransferKind};

    use super::*;

    #[test]
    fn signed_balances_round_trip() {
        let big = I256::try_from(U256::from(1) << 255usize).unwrap_or(I256::MAX);
        for v in [
            I256::ZERO,
            I256::ONE,
            I256::MINUS_ONE,
            I256::try_from(255).unwrap(),
            I256::try_from(-256).unwrap(),
            big,
            -big,
            I256::MAX,
            I256::MIN + I256::ONE,
            I256::MIN,
        ] {
            assert_eq!(decode_balance(&encode_balance(v)).unwrap(), v, "{v}");
        }
    }

    #[test]
    fn a_balance_of_minus_two_to_the_255_reads_back() {
        // a Transfer of 2^255 is I256::MIN as a delta, and so is the sender's balance after it
        let sent = I256::ZERO.wrapping_sub(I256::from_raw(U256::from(1) << 255usize));
        assert_eq!(sent, I256::MIN);
        let stored = encode_balance(sent);
        assert_eq!(stored.len(), 33);
        assert_eq!(decode_balance(&stored).unwrap(), I256::MIN);
        // a negative magnitude past 2^255 is still corrupt
        let mut past = stored;
        past[32] = 1;
        assert!(decode_balance(&past).is_err());
    }

    #[test]
    fn non_negative_balances_use_the_go_encoding() {
        assert_eq!(encode_balance(I256::ZERO), vec![0]);
        assert_eq!(encode_balance(I256::try_from(1_000_000).unwrap()), vec![0x0f, 0x42, 0x40]);
        assert_eq!(encode_balance(I256::try_from(-1).unwrap()), vec![0, 1]);
        assert!(decode_balance(&[1; 33]).is_err());
    }

    #[test]
    fn sync_state_round_trips() {
        let s = SyncState {
            chain_id: ChainId::evm(1),
            last_block: 12_345,
            last_hash: b256!("0x00000000000000000000000000000000000000000000000000000000000000ab"),
            last_update: 1_700_000_000,
            start_block: 100,
            target_block: 20_000,
            is_syncing: true,
        };
        let data = encode_sync_state(&s);
        assert_eq!(data.len(), 65);
        assert_eq!(decode_sync_state(&data, ChainId::evm(1)).unwrap(), s);
        assert!(decode_sync_state(&data[..64], ChainId::evm(1)).is_err());
    }

    #[test]
    fn revert_data_round_trips() {
        let token = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
        let block = IndexedBlock {
            chain_id: ChainId::evm(1),
            number: 7,
            hash: B256::repeat_byte(7),
            parent_hash: B256::repeat_byte(6),
            timestamp: 1_700_000_000,
            transfers: vec![Transfer {
                chain_id: ChainId::evm(1),
                block_number: 7,
                kind: TransferKind::Log,
                log_index: 3,
                to: Address::repeat_byte(2),
                token_address: token,
                value: U256::from(500),
                token_type: TokenType::Erc20,
                ..Default::default()
            }],
            deltas: vec![BalanceDelta {
                chain_id: ChainId::evm(1),
                owner: Address::repeat_byte(1),
                token_address: token,
                token_type: TokenType::Erc20,
                delta: I256::try_from(-500).unwrap(),
                block_number: 7,
                ..Default::default()
            }],
        };
        assert_eq!(decode_revert_data(&encode_revert_data(&block).unwrap()).unwrap(), block);
        assert!(decode_revert_data(&[9, 1, 2]).is_err());
    }
}
