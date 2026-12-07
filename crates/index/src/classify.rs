//! Classifying contracts whose `Transfer(address,address,uint256)` events
//! don't say whether the third parameter is an amount or a token ID: events
//! with nothing indexed, and events with everything indexed (ERC-721, and
//! fungible tokens from before ERC-20 settled).

use alloy_primitives::{Address, Bytes, U256};
use megarpc_store::HotStore;
use megarpc_types::{BackendError, BlockRef, CallOutcome, ContractCaller, ExecutedBlock, TokenType};

use crate::Result;
use crate::parse::{TransferKinds, is_fully_indexed_transfer, is_unindexed_transfer};

/// `supportsInterface(bytes4)` from ERC-165.
const SUPPORTS_INTERFACE: [u8; 4] = [0x01, 0xff, 0xc9, 0xa7];

/// `ownerOf(uint256)` from ERC-721.
const OWNER_OF: [u8; 4] = [0x63, 0x52, 0x21, 0x1e];

/// ERC-165 IDs an ERC-721 contract reports: the final standard's, and the
/// draft's that CryptoKitties shipped with.
const ERC721_INTERFACE_IDS: [[u8; 4]; 2] = [[0x80, 0xac, 0x58, 0xcd], [0x9a, 0x20, 0x48, 0x3d]];

/// Whether a contract says it's an ERC-721 via ERC-165, as of `at`.
pub async fn is_erc721(caller: &dyn ContractCaller, contract: Address, at: BlockRef) -> Result<bool> {
    for id in ERC721_INTERFACE_IDS {
        let mut data = Vec::with_capacity(36);
        data.extend_from_slice(&SUPPORTS_INTERFACE);
        data.extend_from_slice(&id);
        data.extend_from_slice(&[0; 28]);
        // A contract without supportsInterface reverts, which answers no.
        if let CallOutcome::Success(out) = caller.call(contract, Bytes::from(data), at).await?
            && out.len() >= 32
            && out[..31].iter().all(|b| *b == 0)
            && out[31] == 1
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `ownerOf(id)` answers with an address, as of `at`: what an
/// ERC-721 from before ERC-165 does, and a fungible token doesn't.
pub async fn answers_owner_of(caller: &dyn ContractCaller, contract: Address, id: U256, at: BlockRef) -> Result<bool> {
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(&OWNER_OF);
    data.extend_from_slice(&id.to_be_bytes::<32>());
    Ok(matches!(
        caller.call(contract, Bytes::from(data), at).await?,
        CallOutcome::Success(out) if out.len() == 32 && out[..12].iter().all(|b| *b == 0) && out[12..].iter().any(|b| *b != 0)
    ))
}

/// Classifies every contract in the block whose Transfer events are
/// ambiguous, asking each contract once (at this block) and remembering
/// the answer in the hot store. Fully indexed events are taken as ERC-721
/// when there's no state to ask.
pub async fn classify_block(
    block: &ExecutedBlock,
    hot: &HotStore,
    caller: Option<&dyn ContractCaller>,
) -> Result<TransferKinds> {
    classify_block_at(block, hot, caller, BlockRef::Number(block.header.number)).await
}

/// [`classify_block`], asking unclassified contracts at `at` instead of the block's own state (a
/// seed, whose node holds only the snapshot's state).
pub async fn classify_block_at(
    block: &ExecutedBlock,
    hot: &HotStore,
    caller: Option<&dyn ContractCaller>,
    at: BlockRef,
) -> Result<TransferKinds> {
    let mut kinds = TransferKinds::new();
    for log in block.txs.iter().flat_map(|tx| &tx.logs) {
        let fully_indexed = is_fully_indexed_transfer(log);
        if !(fully_indexed || is_unindexed_transfer(log)) || kinds.contains_key(&log.address) {
            continue;
        }
        let kind = match hot.contract_kind(log.address)? {
            Some(kind) => kind,
            None => {
                let Some(caller) = caller else {
                    if fully_indexed {
                        continue;
                    }
                    return Err(BackendError::Unavailable(format!(
                        "no state to classify {}'s Transfer events",
                        log.address
                    ))
                    .into());
                };
                let id = if fully_indexed {
                    U256::from_be_bytes(log.topics[3].0)
                } else {
                    U256::from_be_slice(&log.data[64..96])
                };
                let kind = if is_erc721(caller, log.address, at).await?
                    || answers_owner_of(caller, log.address, id, at).await?
                {
                    TokenType::Erc721
                } else {
                    TokenType::Erc20
                };
                hot.set_contract_kind(log.address, kind)?;
                kind
            }
        };
        kinds.insert(log.address, kind);
    }
    Ok(kinds)
}
