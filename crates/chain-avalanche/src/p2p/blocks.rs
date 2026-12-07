//! The C-Chain's blocks as Snowman's containers: since Apricot Phase 4 each is a proposervm block
//! (`vms/proposervm/block`, linear codec: a signed block (type 0), an option (1), or a Granite
//! signed block with its epoch (2)) wrapping the C-Chain block's bytes; a signed block's id is the
//! sha256 of its bytes without the signature (and its length), an option's of its bytes. Before,
//! a container is the C-Chain block itself, whose id is its hash.
//!
//! A C-Chain block's bytes are `[header, txs, uncles, version, extData]` (`customtypes`).

use alloy_primitives::{B256, Bytes};
use alloy_rlp::{Decodable, Header as RlpHeader};
use reth_ethereum_primitives::TransactionSigned;

use crate::codec::{CodecError, Reader};
use crate::header::AvalancheHeader;
use crate::ids::sha256;
use crate::primitives::{AvalancheBlock, AvalancheBlockBody};

/// A container: its id, its parent's, and the C-Chain block in it.
#[derive(Clone, Debug)]
pub struct Container {
    pub id: B256,
    pub parent: B256,
    /// The proposervm's P-Chain height (`None` before the fork).
    pub p_chain_height: Option<u64>,
    pub block: AvalancheBlock,
    pub hash: B256,
}

/// A C-Chain block from its bytes.
pub fn decode_block(bytes: &[u8]) -> alloy_rlp::Result<AvalancheBlock> {
    let buf = &mut &bytes[..];
    let list = RlpHeader::decode(buf)?;
    if !list.list {
        return Err(alloy_rlp::Error::UnexpectedString);
    }
    let mut header = AvalancheHeader::decode(buf)?;
    let transactions = Vec::<TransactionSigned>::decode(buf)?;
    let ommers = Vec::<AvalancheHeader>::decode(buf)?;
    let version = u32::decode(buf)?;
    if version != 0 {
        return Err(alloy_rlp::Error::Custom("a C-Chain block version other than 0"));
    }
    header.ext_data = Bytes::decode(buf)?;
    if !buf.is_empty() {
        return Err(alloy_rlp::Error::UnexpectedLength);
    }
    Ok(AvalancheBlock { header, body: AvalancheBlockBody { transactions, ommers, withdrawals: None } })
}

/// A C-Chain block's header from the block's bytes (the body isn't decoded).
pub fn decode_header(bytes: &[u8]) -> alloy_rlp::Result<AvalancheHeader> {
    let buf = &mut &bytes[..];
    let list = RlpHeader::decode(buf)?;
    if !list.list {
        return Err(alloy_rlp::Error::UnexpectedString);
    }
    AvalancheHeader::decode(buf)
}

/// A proposervm block: its id, its parent's, the P-Chain height and the inner block's bytes.
struct Wrapper<'a> {
    id: B256,
    parent: B256,
    p_chain_height: Option<u64>,
    inner: &'a [u8],
}

/// The proposervm block in `bytes`.
fn proposervm(bytes: &[u8]) -> Result<Wrapper<'_>, CodecError> {
    let mut r = Reader::new(bytes);
    r.version()?;
    let out = match r.u32()? {
        // `statelessBlock` and `statelessGraniteBlock`: parent, timestamp, P-Chain height,
        // certificate, block (then the epoch), signature.
        kind @ (0 | 2) => {
            let parent = r.id()?;
            let _timestamp = r.u64()?;
            let height = r.u64()?;
            let _certificate = r.bytes()?;
            let inner = r.bytes()?;
            if kind == 2 {
                let (_epoch_height, _epoch_number, _epoch_start) = (r.u64()?, r.u64()?, r.u64()?);
            }
            let signature = r.bytes()?;
            let unsigned = &bytes[..bytes.len() - 4 - signature.len()];
            Wrapper { id: sha256(unsigned), parent, p_chain_height: Some(height), inner }
        }
        // `option`: parent and the inner block.
        1 => {
            let parent = r.id()?;
            let inner = r.bytes()?;
            Wrapper { id: sha256(bytes), parent, p_chain_height: None, inner }
        }
        other => return Err(CodecError::TypeId(other, "a proposervm block")),
    };
    r.finish()?;
    Ok(out)
}

/// Parses a container.
pub fn parse_container(bytes: &[u8]) -> eyre::Result<Container> {
    match proposervm(bytes) {
        Ok(Wrapper { id, parent, p_chain_height, inner }) => {
            let block = decode_block(inner)?;
            let hash = block.header.hash_slow();
            Ok(Container { id, parent, p_chain_height, block, hash })
        }
        Err(_) => {
            // A block from before the proposervm: the C-Chain block itself.
            let block = decode_block(bytes)?;
            let hash = block.header.hash_slow();
            Ok(Container { id: hash, parent: block.header.inner.parent_hash, p_chain_height: None, block, hash })
        }
    }
}
