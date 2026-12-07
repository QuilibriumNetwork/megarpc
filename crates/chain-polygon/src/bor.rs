//! Bor's block seal (`consensus/bor/bor.go`): the signer of a block signs the hash of its header
//! without the 65-byte signature closing its extra data, and its address is the block's author.

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Signature, keccak256};
use alloy_rlp::Encodable;

use crate::chainspec::{BorFork, PolygonChain};

/// Vanity bytes opening a header's extra data.
pub const EXTRA_VANITY: usize = 32;
/// The signature closing it.
pub const EXTRA_SEAL: usize = 65;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    #[error("block {0}'s extra data is {1} bytes, too short for a seal")]
    ShortExtra(u64, usize),
    #[error("block {0}'s seal doesn't recover: {1}")]
    BadSignature(u64, String),
}

/// The hash a block's signer signs (Bor's `SealHash`): the header's fields, its extra data
/// without the seal, and from Jaipur its base fee.
pub fn seal_hash(header: &Header, chain: &PolygonChain) -> Result<B256, SealError> {
    let extra = &header.extra_data;
    let unsealed = extra
        .len()
        .checked_sub(EXTRA_SEAL)
        .map(|end| &extra[..end])
        .ok_or(SealError::ShortExtra(header.number, extra.len()))?;
    let mut fields: Vec<u8> = Vec::with_capacity(600);
    header.parent_hash.encode(&mut fields);
    header.ommers_hash.encode(&mut fields);
    header.beneficiary.encode(&mut fields);
    header.state_root.encode(&mut fields);
    header.transactions_root.encode(&mut fields);
    header.receipts_root.encode(&mut fields);
    header.logs_bloom.encode(&mut fields);
    header.difficulty.encode(&mut fields);
    header.number.encode(&mut fields);
    header.gas_limit.encode(&mut fields);
    header.gas_used.encode(&mut fields);
    header.timestamp.encode(&mut fields);
    unsealed.encode(&mut fields);
    header.mix_hash.encode(&mut fields);
    header.nonce.encode(&mut fields);
    if chain.is_active(BorFork::Jaipur, header.number)
        && let Some(base_fee) = header.base_fee_per_gas
    {
        base_fee.encode(&mut fields);
    }
    let mut encoded = Vec::with_capacity(fields.len() + 4);
    alloy_rlp::Header { list: true, payload_length: fields.len() }.encode(&mut encoded);
    encoded.extend_from_slice(&fields);
    Ok(keccak256(encoded))
}

/// The block's signer (Bor's `Author`, `ecrecover`).
pub fn author(header: &Header, chain: &PolygonChain) -> Result<Address, SealError> {
    let hash = seal_hash(header, chain)?;
    let extra = &header.extra_data;
    let seal = &extra[extra.len() - EXTRA_SEAL..];
    let signature = Signature::from_raw(seal).map_err(|e| SealError::BadSignature(header.number, e.to_string()))?;
    signature.recover_address_from_prehash(&hash).map_err(|e| SealError::BadSignature(header.number, e.to_string()))
}

/// Who a block's fees go to (Bor's `NewEVMBlockContext`): from Rio the chain's configured
/// recipient, unless it is zero; otherwise the block's signer.
pub fn fee_recipient(header: &Header, chain: &PolygonChain) -> Result<Address, SealError> {
    if chain.is_active(BorFork::Rio, header.number)
        && let Some(coinbase) = chain.coinbase.at(header.number).filter(|c| !c.is_zero())
    {
        return Ok(coinbase);
    }
    author(header, chain)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Fixture {
        header: alloy_rpc_types_eth::Header,
        author: Address,
    }

    /// Real mainnet headers (before Jaipur, at it, before Rio and after Madhugiri) and their
    /// authors as Bor's `bor_getAuthor` reports them.
    #[test]
    fn authors_recover_as_bors() {
        let chain = crate::chainspec::mainnet().unwrap();
        let fixtures: Vec<Fixture> = serde_json::from_str(include_str!("../testdata/headers.json")).unwrap();
        for Fixture { header, author: expected } in fixtures {
            let hash: B256 = header.hash;
            let header = header.inner;
            assert_eq!(header.hash_slow(), hash, "block {} hashes as the chain's", header.number);
            assert_eq!(author(&header, &chain).unwrap(), expected, "block {}", header.number);
        }
    }
}
