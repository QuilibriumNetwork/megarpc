//! Atomic transactions: AVAX (and, historically, X-Chain assets) moved between the C-Chain and the
//! P- and X-Chains through their shared memory (`vms/saevm/cchain/tx`). A block carries them in
//! its ext data, and they apply after its EVM transactions, as SAE's end-of-block operations:
//!
//! - an export debits its AVAX inputs (nAVAX scaled to wei, × 10⁹) and bumps each input address's
//!   nonce once, even for an address whose only input isn't AVAX;
//! - an import credits its AVAX outputs (× 10⁹);
//! - then, for every transaction in order, non-AVAX amounts move multicoin balances
//!   (`TransferNonAVAX`): imports add, exports subtract.
//!
//! Before Apricot Phase 5 the ext data is one transaction, after it a list.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};

use crate::codec::{CodecError, Reader};
use crate::ids::sha256;

/// The codec's type ids (`tx/codec.go`).
const IMPORT: u32 = 0;
const EXPORT: u32 = 1;
const TRANSFER_INPUT: u32 = 5;
const TRANSFER_OUTPUT: u32 = 7;
const CREDENTIAL: u32 = 9;

/// nAVAX to wei (`X2CRate`).
pub const X2C_RATE: u64 = 1_000_000_000;

/// Gas every atomic transaction uses (`intrinsicGas`), per codec byte (`GasPerByte`) and per
/// signature (`secp256k1fx.CostPerSignature`).
pub const INTRINSIC_GAS: u64 = 10_000;
pub const GAS_PER_BYTE: u64 = 1;
pub const GAS_PER_SIG: u64 = 1_000;

/// A UTXO an import consumes (`avax.TransferableInput` with a `secp256k1fx.TransferInput`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedInput {
    pub tx_id: B256,
    pub output_index: u32,
    pub asset: B256,
    pub amount: u64,
    pub sig_indices: Vec<u32>,
}

/// An import's credit to a C-Chain address (`tx.Output`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub address: Address,
    pub amount: u64,
    pub asset: B256,
}

/// An export's debit of a C-Chain address (`tx.Input`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub address: Address,
    pub amount: u64,
    pub asset: B256,
    pub nonce: u64,
}

/// A UTXO an export creates (`avax.TransferableOutput` with a `secp256k1fx.TransferOutput`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedOutput {
    pub asset: B256,
    pub amount: u64,
    pub locktime: u64,
    pub threshold: u32,
    pub addresses: Vec<[u8; 20]>,
}

/// An atomic transaction's body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unsigned {
    Import {
        network_id: u32,
        blockchain_id: B256,
        source_chain: B256,
        inputs: Vec<ImportedInput>,
        outputs: Vec<Output>,
    },
    Export {
        network_id: u32,
        blockchain_id: B256,
        destination_chain: B256,
        inputs: Vec<Input>,
        outputs: Vec<ExportedOutput>,
    },
}

/// A signed atomic transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicTx {
    /// sha256 of its bytes.
    pub id: B256,
    pub unsigned: Unsigned,
    /// Each credential's 65-byte signatures.
    pub credentials: Vec<Vec<[u8; 65]>>,
    /// The codec size of its body (with the version and type id), which its gas counts.
    unsigned_size: usize,
}

/// What an atomic transaction does to EVM state (`hook.Op`): debits (with each address's
/// nonce), then credits, in wei.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Op {
    pub id: B256,
    pub gas: u64,
    pub burn: BTreeMap<Address, (u64, U256)>,
    pub mint: BTreeMap<Address, U256>,
}

fn imported_input(r: &mut Reader<'_>) -> Result<ImportedInput, CodecError> {
    let tx_id = r.id()?;
    let output_index = r.u32()?;
    let asset = r.id()?;
    match r.u32()? {
        TRANSFER_INPUT => {}
        other => return Err(CodecError::TypeId(other, "an imported input")),
    }
    let amount = r.u64()?;
    let sig_indices = r.vec(4, Reader::u32)?;
    Ok(ImportedInput { tx_id, output_index, asset, amount, sig_indices })
}

fn exported_output(r: &mut Reader<'_>) -> Result<ExportedOutput, CodecError> {
    let asset = r.id()?;
    match r.u32()? {
        TRANSFER_OUTPUT => {}
        other => return Err(CodecError::TypeId(other, "an exported output")),
    }
    let amount = r.u64()?;
    let locktime = r.u64()?;
    let threshold = r.u32()?;
    let addresses = r.vec(20, |r| Ok(r.take(20)?.try_into().expect("twenty bytes")))?;
    Ok(ExportedOutput { asset, amount, locktime, threshold, addresses })
}

fn unsigned(r: &mut Reader<'_>) -> Result<Unsigned, CodecError> {
    match r.u32()? {
        IMPORT => Ok(Unsigned::Import {
            network_id: r.u32()?,
            blockchain_id: r.id()?,
            source_chain: r.id()?,
            inputs: r.vec(84, imported_input)?,
            outputs: r.vec(60, |r| Ok(Output { address: r.address()?, amount: r.u64()?, asset: r.id()? }))?,
        }),
        EXPORT => Ok(Unsigned::Export {
            network_id: r.u32()?,
            blockchain_id: r.id()?,
            destination_chain: r.id()?,
            inputs: r
                .vec(68, |r| Ok(Input { address: r.address()?, amount: r.u64()?, asset: r.id()?, nonce: r.u64()? }))?,
            outputs: r.vec(60, exported_output)?,
        }),
        other => Err(CodecError::TypeId(other, "an atomic transaction")),
    }
}

fn credential(r: &mut Reader<'_>) -> Result<Vec<[u8; 65]>, CodecError> {
    match r.u32()? {
        CREDENTIAL => r.vec(65, |r| Ok(r.take(65)?.try_into().expect("sixty-five bytes"))),
        other => Err(CodecError::TypeId(other, "a credential")),
    }
}

/// Reads one transaction (without a codec version: in a list there's one for the whole list).
fn tx(r: &mut Reader<'_>) -> Result<AtomicTx, CodecError> {
    let start = r.pos();
    let unsigned = unsigned(r)?;
    let unsigned_size = 2 + (r.pos() - start);
    let credentials = r.vec(4, credential)?;
    let mut bytes = vec![0, 0];
    bytes.extend_from_slice(r.since(start));
    Ok(AtomicTx { id: sha256(&bytes), unsigned, credentials, unsigned_size })
}

/// The atomic transactions in a block's ext data (`tx.FromBlock`): a list from Apricot Phase 5,
/// one transaction before it, none for empty data.
pub fn parse(ext_data: &[u8], ap5: bool) -> Result<Vec<AtomicTx>, CodecError> {
    if ext_data.is_empty() {
        return Ok(Vec::new());
    }
    let mut r = Reader::new(ext_data);
    r.version()?;
    let txs = if ap5 {
        let txs = r.vec(4, tx)?;
        if txs.is_empty() {
            return Err(CodecError::Invalid("an empty list must be empty data"));
        }
        txs
    } else {
        vec![tx(&mut r)?]
    };
    r.finish()?;
    Ok(txs)
}

/// `amount` nAVAX in wei.
pub fn scale(amount: u64) -> U256 {
    U256::from(amount) * U256::from(X2C_RATE)
}

impl AtomicTx {
    /// Its gas (`tx.GasUsed`): intrinsic, per byte of its body and per signature.
    pub fn gas(&self) -> u64 {
        let sigs: u64 = match &self.unsigned {
            Unsigned::Import { inputs, .. } => inputs.iter().map(|i| i.sig_indices.len() as u64).sum(),
            Unsigned::Export { inputs, .. } => inputs.len() as u64,
        };
        INTRINSIC_GAS + self.unsigned_size as u64 * GAS_PER_BYTE + sigs * GAS_PER_SIG
    }

    /// Its AVAX effects (`AsOp`).
    pub fn op(&self, avax: B256) -> Result<Op, OpError> {
        let mut op = Op { id: self.id, gas: self.gas(), ..Default::default() };
        match &self.unsigned {
            Unsigned::Import { outputs, .. } => {
                for out in outputs.iter().filter(|o| o.asset == avax) {
                    let total = op.mint.entry(out.address).or_default();
                    *total = total.checked_add(scale(out.amount)).ok_or(OpError::Overflow(out.address))?;
                }
            }
            Unsigned::Export { inputs, .. } => {
                for input in inputs {
                    let (nonce, amount) = op.burn.entry(input.address).or_insert((input.nonce, U256::ZERO));
                    if *nonce != input.nonce {
                        return Err(OpError::Nonces(input.address));
                    }
                    if input.asset == avax {
                        *amount = amount.checked_add(scale(input.amount)).ok_or(OpError::Overflow(input.address))?;
                    }
                }
            }
        }
        Ok(op)
    }

    /// Its multicoin effects (`TransferNonAVAX`): each non-AVAX amount, added (imports) or
    /// subtracted (exports).
    pub fn non_avax(&self, avax: B256) -> Vec<(Address, B256, u64, bool)> {
        match &self.unsigned {
            Unsigned::Import { outputs, .. } => {
                outputs.iter().filter(|o| o.asset != avax).map(|o| (o.address, o.asset, o.amount, true)).collect()
            }
            Unsigned::Export { inputs, .. } => {
                inputs.iter().filter(|i| i.asset != avax).map(|i| (i.address, i.asset, i.amount, false)).collect()
            }
        }
    }
}

/// An atomic transaction that can't become an operation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpError {
    #[error("amount overflow for {0}")]
    Overflow(Address),
    #[error("address {0} has more than one nonce")]
    Nonces(Address),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real blocks' ext data parse, use every byte and give the transactions their ids (the
    /// C-Chain's `avax.getAtomicTx` names them): an import and an export before Apricot Phase 5,
    /// and a batch after it.
    #[test]
    fn real_atomic_txs_parse() {
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../testdata/atomic.json")).expect("test atomic txs parse");
        let avax = crate::chainspec::mainnet().unwrap().avax_asset_id;
        for case in cases {
            let data: alloy_primitives::Bytes = serde_json::from_value(case["extData"].clone()).unwrap();
            let ap5 = case["ap5"].as_bool().unwrap();
            let txs = parse(&data, ap5).unwrap();
            let ids: Vec<String> = serde_json::from_value(case["ids"].clone()).unwrap();
            let got: Vec<String> = txs.iter().map(|t| crate::ids::cb58_encode(t.id.as_slice())).collect();
            assert_eq!(got, ids, "block {}", case["block"]);
            for tx in &txs {
                let op = tx.op(avax).unwrap();
                assert!(op.gas > INTRINSIC_GAS);
                assert!(!op.burn.is_empty() || !op.mint.is_empty() || !tx.non_avax(avax).is_empty());
            }
        }
    }
}
