//! Avalanche Warp messaging on the C-Chain from Durango (`graft/coreth/precompile/contracts/warp`,
//! `vms/evm/predicate`, `vms/platformvm/warp`).
//!
//! The precompile at `0x0200…0005` sends messages (a log carrying the unsigned message, which
//! validators sign off-chain) and reads messages a transaction brings in as *predicates*: signed
//! messages packed into the storage keys of access-list entries for the precompile's address.
//! The block's builder verified each predicate's signatures; the header records which failed
//! (in its extra data after the fee state), and the transaction pays for verification as
//! intrinsic gas instead of the access-list price.

use alloy_primitives::{Address, B256, Log, LogData, U256};
use alloy_sol_types::{SolCall, SolEvent, sol};

use crate::codec::{CodecError, Reader, Writer};
use crate::ids::sha256;

/// The precompile's address.
pub const ADDRESS: Address = alloy_primitives::address!("0x0200000000000000000000000000000000000005");

sol! {
    struct WarpMessage { bytes32 sourceChainID; address originSenderAddress; bytes payload; }
    struct WarpBlockHash { bytes32 sourceChainID; bytes32 blockHash; }

    function getBlockchainID() external view returns (bytes32 blockchainID);
    function getVerifiedWarpBlockHash(uint32 index) external view returns (WarpBlockHash warpBlockHash, bool valid);
    function getVerifiedWarpMessage(uint32 index) external view returns (WarpMessage message, bool valid);
    function sendWarpMessage(bytes payload) external returns (bytes32 messageID);

    event SendWarpMessage(address indexed sender, bytes32 indexed messageID, bytes message);
}

/// The precompile's prices (`GasConfig`), Granite's and before.
#[derive(Clone, Copy, Debug)]
pub struct GasConfig {
    pub get_blockchain_id: u64,
    pub get_verified_warp_message_base: u64,
    pub per_warp_signer: u64,
    pub per_warp_message_chunk: u64,
    pub verify_predicate_base: u64,
    pub send_warp_message_base: u64,
    pub per_warp_message_byte: u64,
}

/// A log with three topics, the BLS signature it asks of validators, and a slot's write.
const SEND_BASE: u64 = 375 + 3 * 375 + 20_000 + 20_000;

pub const PRE_GRANITE: GasConfig = GasConfig {
    get_blockchain_id: 2,
    get_verified_warp_message_base: 2,
    per_warp_signer: 500,
    per_warp_message_chunk: 3_200,
    verify_predicate_base: 200_000,
    send_warp_message_base: SEND_BASE,
    per_warp_message_byte: 8,
};

pub const GRANITE: GasConfig = GasConfig {
    get_blockchain_id: 200,
    get_verified_warp_message_base: 750,
    per_warp_signer: 250,
    per_warp_message_chunk: 512,
    verify_predicate_base: 125_000,
    send_warp_message_base: SEND_BASE,
    per_warp_message_byte: 8,
};

pub const fn gas_config(granite: bool) -> &'static GasConfig {
    if granite { &GRANITE } else { &PRE_GRANITE }
}

/// A predicate's bytes (`predicate.Predicate.Bytes`): the chunks concatenated, trailing zeros
/// trimmed, ending in the `0xff` delimiter (no excess padding).
pub fn predicate_bytes(chunks: &[B256]) -> Result<Vec<u8>, CodecError> {
    let mut padded: Vec<u8> = chunks.iter().flat_map(|c| c.0).collect();
    let len = padded.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    if len == 0 {
        return Err(CodecError::Invalid("a predicate without its delimiter"));
    }
    if len.div_ceil(32) != chunks.len() {
        return Err(CodecError::Invalid("a predicate with excess padding"));
    }
    if padded[len - 1] != 0xff {
        return Err(CodecError::Invalid("a predicate with the wrong delimiter"));
    }
    padded.truncate(len - 1);
    Ok(padded)
}

/// A signed Warp message (`warp.Message` with a `BitSetSignature`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub network_id: u32,
    pub source_chain_id: B256,
    pub payload: Vec<u8>,
    /// The signers' bit set (big-endian, minimal).
    pub signers: Vec<u8>,
    pub signature: [u8; 96],
}

impl Message {
    pub fn parse(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        r.version()?;
        let network_id = r.u32()?;
        let source_chain_id = r.id()?;
        let payload = r.bytes()?.to_vec();
        match r.u32()? {
            0 => {}
            other => return Err(CodecError::TypeId(other, "a Warp signature")),
        }
        let signers = r.bytes()?.to_vec();
        let signature = r.take(96)?.try_into().expect("ninety-six bytes");
        r.finish()?;
        Ok(Self { network_id, source_chain_id, payload, signers, signature })
    }

    /// How many validators signed (`NumSigners`): the bit set must not be zero-padded.
    pub fn num_signers(&self) -> Result<u32, CodecError> {
        if self.signers.first() == Some(&0) {
            return Err(CodecError::Invalid("a zero-padded signer bit set"));
        }
        Ok(self.signers.iter().map(|b| b.count_ones()).sum())
    }
}

/// A Warp message's payload (`payload.Payload`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Hash(B256),
    AddressedCall { source_address: Vec<u8>, payload: Vec<u8> },
}

impl Payload {
    pub fn parse(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        r.version()?;
        let payload = match r.u32()? {
            0 => Self::Hash(r.id()?),
            1 => Self::AddressedCall { source_address: r.bytes()?.to_vec(), payload: r.bytes()?.to_vec() },
            other => return Err(CodecError::TypeId(other, "a Warp payload")),
        };
        r.finish()?;
        Ok(payload)
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(0);
        match self {
            Self::Hash(hash) => w.u32(0).raw(hash.as_slice()),
            Self::AddressedCall { source_address, payload } => w.u32(1).bytes(source_address).bytes(payload),
        };
        w.0
    }
}

/// An unsigned message's bytes (`warp.UnsignedMessage`); its id is their sha256.
pub fn unsigned_message(network_id: u32, source_chain_id: B256, payload: &[u8]) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16(0).u32(network_id).raw(source_chain_id.as_slice()).bytes(payload);
    w.0
}

/// A transaction whose Warp predicates can't be priced: it is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid Warp predicate: {0}")]
pub struct GasError(pub CodecError);

/// The gas to verify a predicate (`Config.PredicateGas`), or why the transaction is invalid.
pub fn predicate_gas(chunks: &[B256], granite: bool) -> Result<u64, CodecError> {
    let config = gas_config(granite);
    let mut gas = config
        .verify_predicate_base
        .checked_add(
            config.per_warp_message_chunk.checked_mul(chunks.len() as u64).ok_or(CodecError::Invalid("overflow"))?,
        )
        .ok_or(CodecError::Invalid("overflow"))?;
    let message = Message::parse(&predicate_bytes(chunks)?)?;
    Payload::parse(&message.payload)?;
    let signers = u64::from(message.num_signers()?);
    gas = gas
        .checked_add(signers.checked_mul(config.per_warp_signer).ok_or(CodecError::Invalid("overflow"))?)
        .ok_or(CodecError::Invalid("overflow"))?;
    Ok(gas)
}

/// Which predicates failed verification, by transaction (`predicate.BlockResults` for the Warp
/// address).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockResults(pub std::collections::HashMap<B256, Vec<u8>>);

impl BlockResults {
    /// The results in a header's extra data: after Fortuna's 24-byte fee state, before it after
    /// Apricot Phase 3's 80-byte fee window, from Helicon all of it. Unparsable results count as
    /// none (`PredicateResults` drops the error).
    pub fn from_extra(extra: &[u8], fortuna: bool, helicon: bool) -> Self {
        let offset = if helicon {
            0
        } else if fortuna {
            24
        } else {
            80
        };
        if extra.len() <= offset {
            return Self::default();
        }
        Self::parse(&extra[offset..]).unwrap_or_default()
    }

    fn parse(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        r.version()?;
        let mut out = std::collections::HashMap::new();
        for _ in 0..r.len(36)? {
            let tx = r.id()?;
            for _ in 0..r.len(24)? {
                let address = r.address()?;
                let bits = r.bytes()?;
                if address == ADDRESS {
                    out.insert(tx, bits.to_vec());
                }
            }
        }
        r.finish()?;
        Ok(Self(out))
    }

    /// Whether the transaction's `index`th Warp predicate failed (`set.Bits.Contains`: bit
    /// `index` of the big-endian bit set).
    pub fn failed(&self, tx: &B256, index: usize) -> bool {
        let Some(bits) = self.0.get(tx) else { return false };
        let (byte, bit) = (index / 8, index % 8);
        byte < bits.len() && bits[bits.len() - 1 - byte] & (1 << bit) != 0
    }
}

/// What the precompile sees of its surroundings.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    pub network_id: u32,
    pub blockchain_id: B256,
    pub granite: bool,
    /// The transaction's hash and Warp predicates (its access list's entries for the precompile).
    pub tx_hash: B256,
    pub predicates: &'a [Vec<B256>],
    pub results: &'a BlockResults,
}

/// A call's outcome. Every Warp error is a halt: the caller loses the call's gas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Return { output: Vec<u8>, gas_used: u64, log: Option<Log> },
    Halt,
}

fn deduct(gas: &mut u64, cost: u64) -> Option<()> {
    *gas = gas.checked_sub(cost)?;
    Some(())
}

/// Reads a `uint32` argument as go-ethereum's ABI does: one word, which must fit.
fn uint32_arg(input: &[u8]) -> Option<u32> {
    let word = input.get(..32)?;
    let value = U256::from_be_slice(word);
    u32::try_from(value).ok()
}

/// Calls the precompile (`createWarpPrecompile`'s dispatch).
pub fn run(ctx: &Context<'_>, caller: Address, input: &[u8], supplied: u64, read_only: bool) -> Outcome {
    let run = || -> Option<(Vec<u8>, u64, Option<Log>)> {
        let config = gas_config(ctx.granite);
        let (selector, args) = (input.get(..4)?, &input[4..]);
        let mut gas = supplied;
        let selector: [u8; 4] = selector.try_into().ok()?;
        match selector {
            getBlockchainIDCall::SELECTOR => {
                deduct(&mut gas, config.get_blockchain_id)?;
                Some((getBlockchainIDCall::abi_encode_returns(&ctx.blockchain_id), gas, None))
            }
            getVerifiedWarpMessageCall::SELECTOR | getVerifiedWarpBlockHashCall::SELECTOR => {
                deduct(&mut gas, config.get_verified_warp_message_base)?;
                let index = uint32_arg(args)?;
                if index > i32::MAX as u32 {
                    return None;
                }
                let index = index as usize;
                let is_message = selector == getVerifiedWarpMessageCall::SELECTOR;
                let Some(predicate) = ctx.predicates.get(index).filter(|_| !ctx.results.failed(&ctx.tx_hash, index))
                else {
                    let failed = if is_message {
                        getVerifiedWarpMessageCall::abi_encode_returns(&getVerifiedWarpMessageReturn {
                            message: WarpMessage {
                                sourceChainID: B256::ZERO,
                                originSenderAddress: Address::ZERO,
                                payload: Default::default(),
                            },
                            valid: false,
                        })
                    } else {
                        getVerifiedWarpBlockHashCall::abi_encode_returns(&getVerifiedWarpBlockHashReturn {
                            warpBlockHash: WarpBlockHash { sourceChainID: B256::ZERO, blockHash: B256::ZERO },
                            valid: false,
                        })
                    };
                    return Some((failed, gas, None));
                };
                deduct(&mut gas, config.per_warp_message_chunk.checked_mul(predicate.len() as u64)?)?;
                let message = Message::parse(&predicate_bytes(predicate).ok()?).ok()?;
                let output = match (is_message, Payload::parse(&message.payload).ok()?) {
                    (true, Payload::AddressedCall { source_address, payload }) => {
                        getVerifiedWarpMessageCall::abi_encode_returns(&getVerifiedWarpMessageReturn {
                            message: WarpMessage {
                                sourceChainID: message.source_chain_id,
                                originSenderAddress: bytes_to_address(&source_address),
                                payload: payload.into(),
                            },
                            valid: true,
                        })
                    }
                    (false, Payload::Hash(hash)) => {
                        getVerifiedWarpBlockHashCall::abi_encode_returns(&getVerifiedWarpBlockHashReturn {
                            warpBlockHash: WarpBlockHash { sourceChainID: message.source_chain_id, blockHash: hash },
                            valid: true,
                        })
                    }
                    _ => return None,
                };
                Some((output, gas, None))
            }
            sendWarpMessageCall::SELECTOR => {
                deduct(&mut gas, config.send_warp_message_base)?;
                deduct(&mut gas, config.per_warp_message_byte.checked_mul(args.len() as u64)?)?;
                if read_only {
                    return None;
                }
                let payload = sendWarpMessageCall::abi_decode_raw(args).ok()?.payload;
                let addressed =
                    Payload::AddressedCall { source_address: caller.to_vec(), payload: payload.to_vec() }.bytes();
                let unsigned = unsigned_message(ctx.network_id, ctx.blockchain_id, &addressed);
                let id = sha256(&unsigned);
                let event = SendWarpMessage { sender: caller, messageID: id, message: unsigned.into() };
                let log = Log {
                    address: ADDRESS,
                    data: LogData::new_unchecked(
                        event.encode_topics().into_iter().map(|t| t.0).collect(),
                        event.encode_data().into(),
                    ),
                };
                Some((sendWarpMessageCall::abi_encode_returns(&id), gas, Some(log)))
            }
            _ => None,
        }
    };
    match run() {
        Some((output, remaining, log)) => Outcome::Return { output, gas_used: supplied - remaining, log },
        None => Outcome::Halt,
    }
}

/// `common.BytesToAddress`: the last 20 bytes, left-padded.
fn bytes_to_address(bytes: &[u8]) -> Address {
    let mut out = [0u8; 20];
    let take = bytes.len().min(20);
    out[20 - take..].copy_from_slice(&bytes[bytes.len() - take..]);
    Address::from(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predicates_round_trip() {
        // `predicate.New`: the bytes, the delimiter, zero padding to a chunk.
        let bytes: Vec<u8> = (1..=40).collect();
        let mut padded = bytes.clone();
        padded.push(0xff);
        padded.resize(64, 0);
        let chunks: Vec<B256> = padded.chunks(32).map(B256::from_slice).collect();
        assert_eq!(predicate_bytes(&chunks).unwrap(), bytes);
        let mut extra = chunks.clone();
        extra.push(B256::ZERO);
        assert!(predicate_bytes(&extra).is_err());
    }

    #[test]
    fn results_bits() {
        let tx = B256::repeat_byte(1);
        let results = BlockResults([(tx, vec![0b10, 0b0000_0101])].into_iter().collect());
        assert!(results.failed(&tx, 0) && results.failed(&tx, 2) && results.failed(&tx, 9));
        assert!(!results.failed(&tx, 1) && !results.failed(&tx, 8) && !results.failed(&tx, 16));
        assert!(!results.failed(&B256::ZERO, 0));
    }

    /// The mainnet C-Chain's id, as `getBlockchainID()` returns it.
    #[test]
    fn blockchain_id_call() {
        let id = alloy_primitives::b256!("0x0427d4b22a2a78bcddd456742caf91b56badbff985ee19aef14573e7343fd652");
        let results = BlockResults::default();
        let ctx = Context {
            network_id: 1,
            blockchain_id: id,
            granite: true,
            tx_hash: B256::ZERO,
            predicates: &[],
            results: &results,
        };
        let input = getBlockchainIDCall {}.abi_encode();
        assert_eq!(input, [0x42, 0x13, 0xcf, 0x78]);
        match run(&ctx, Address::ZERO, &input, 1_000, true) {
            Outcome::Return { output, gas_used, log } => {
                assert_eq!(output, id.to_vec());
                assert_eq!(gas_used, 200);
                assert!(log.is_none());
            }
            Outcome::Halt => panic!("halted"),
        }
        assert_eq!(run(&ctx, Address::ZERO, &input, 199, true), Outcome::Halt);
    }
}
