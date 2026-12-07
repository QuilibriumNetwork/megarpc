//! Mantle's transactions: OP's kinds, with Mantle's deposit ([`deposit::MantleTxDeposit`]: BVM_ETH's
//! amounts in it, a different encoding and hash).
//!
//! In the envelope a deposit is a [`MantleSealedDeposit`]: Mantle's deposit and, beside it, OP's
//! [`TxDeposit`] with the same fields sealed under Mantle's hash. op-reth's and kona's generic code
//! reads deposits through [`op_alloy::consensus::OpTransaction::as_deposit`], which hands them that
//! OP view (the L1 info deposit's input, `mint`, `source_hash`, the system flag, the hash), so Mantle
//! runs on OP's type stack; the envelope encodes and decodes Mantle's layout.

pub mod deposit;
pub mod envelope;

use alloy_consensus::{Sealed, Transaction, Typed2718};
use alloy_eips::eip2718::{Decodable2718, Eip2718Error, Eip2718Result, Encodable2718, IsTyped2718};
use alloy_eips::eip2930::AccessList;
use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{B256, Bytes, ChainId, TxKind, U256};
use op_alloy::consensus::TxDeposit;

pub use deposit::MantleTxDeposit;
pub use envelope::{MantleTxEnvelope, MantleTxType, MantleTypedTransaction};

/// Mantle's deposit with its OP view (see the module's docs).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MantleSealedDeposit {
    mantle: MantleTxDeposit,
    op: Sealed<TxDeposit>,
}

impl MantleSealedDeposit {
    /// Seals `mantle` under its hash.
    pub fn new(mantle: MantleTxDeposit) -> Self {
        let hash = mantle.tx_hash();
        Self::new_unchecked(mantle, hash)
    }

    /// `mantle` with its hash already known.
    pub fn new_unchecked(mantle: MantleTxDeposit, hash: B256) -> Self {
        let op = TxDeposit {
            source_hash: mantle.source_hash,
            from: mantle.from,
            to: mantle.to,
            mint: mantle.mint,
            value: mantle.value,
            gas_limit: mantle.gas_limit,
            is_system_transaction: mantle.is_system_transaction,
            input: mantle.input.clone(),
        };
        Self { mantle, op: Sealed::new_unchecked(op, hash) }
    }

    /// Mantle's deposit.
    pub const fn mantle(&self) -> &MantleTxDeposit {
        &self.mantle
    }

    /// OP's view: the same fields (no BVM_ETH amounts), under Mantle's hash.
    pub const fn op(&self) -> &Sealed<TxDeposit> {
        &self.op
    }

    pub fn hash(&self) -> B256 {
        self.op.hash()
    }

    pub const fn hash_ref(&self) -> &B256 {
        self.op.hash_ref()
    }

    pub fn into_mantle(self) -> MantleTxDeposit {
        self.mantle
    }

    /// The deposit as op-revm executes it.
    pub fn to_evm(&self) -> op_revm::MantleDeposit {
        op_revm::MantleDeposit {
            deposit: self.op.inner().clone(),
            eth_value: self.mantle.eth_value,
            eth_tx_value: self.mantle.eth_tx_value,
        }
    }
}

impl From<MantleTxDeposit> for MantleSealedDeposit {
    fn from(mantle: MantleTxDeposit) -> Self {
        Self::new(mantle)
    }
}

impl Typed2718 for MantleSealedDeposit {
    fn ty(&self) -> u8 {
        self.mantle.ty()
    }
}

impl IsTyped2718 for MantleSealedDeposit {
    fn is_type(ty: u8) -> bool {
        <MantleTxDeposit as IsTyped2718>::is_type(ty)
    }
}

impl Encodable2718 for MantleSealedDeposit {
    fn encode_2718_len(&self) -> usize {
        self.mantle.encode_2718_len()
    }

    fn encode_2718(&self, out: &mut dyn alloy_rlp::BufMut) {
        self.mantle.encode_2718(out);
    }

    fn trie_hash(&self) -> B256 {
        self.hash()
    }
}

impl Decodable2718 for MantleSealedDeposit {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        Ok(Self::new(MantleTxDeposit::typed_decode(ty, buf)?))
    }

    fn fallback_decode(_buf: &mut &[u8]) -> Eip2718Result<Self> {
        Err(Eip2718Error::UnexpectedType(0))
    }
}

impl alloy_rlp::Encodable for MantleSealedDeposit {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        self.network_encode(out);
    }

    fn length(&self) -> usize {
        self.network_len()
    }
}

impl alloy_rlp::Decodable for MantleSealedDeposit {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        Ok(Self::network_decode(buf)?)
    }
}

impl Transaction for MantleSealedDeposit {
    fn chain_id(&self) -> Option<ChainId> {
        self.mantle.chain_id()
    }
    fn nonce(&self) -> u64 {
        self.mantle.nonce()
    }
    fn gas_limit(&self) -> u64 {
        self.mantle.gas_limit()
    }
    fn gas_price(&self) -> Option<u128> {
        self.mantle.gas_price()
    }
    fn max_fee_per_gas(&self) -> u128 {
        self.mantle.max_fee_per_gas()
    }
    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.mantle.max_priority_fee_per_gas()
    }
    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        self.mantle.max_fee_per_blob_gas()
    }
    fn priority_fee_or_price(&self) -> u128 {
        self.mantle.priority_fee_or_price()
    }
    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.mantle.effective_gas_price(base_fee)
    }
    fn is_dynamic_fee(&self) -> bool {
        self.mantle.is_dynamic_fee()
    }
    fn kind(&self) -> TxKind {
        self.mantle.kind()
    }
    fn is_create(&self) -> bool {
        self.mantle.is_create()
    }
    fn value(&self) -> U256 {
        self.mantle.value()
    }
    fn input(&self) -> &Bytes {
        self.mantle.input()
    }
    fn access_list(&self) -> Option<&AccessList> {
        self.mantle.access_list()
    }
    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        self.mantle.blob_versioned_hashes()
    }
    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        self.mantle.authorization_list()
    }
}

impl serde::Serialize for MantleSealedDeposit {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.mantle.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for MantleSealedDeposit {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        MantleTxDeposit::deserialize(deserializer).map(Self::new)
    }
}

impl reth_primitives_traits::InMemorySize for MantleSealedDeposit {
    fn size(&self) -> usize {
        self.mantle.size() + core::mem::size_of::<B256>()
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, address, b256};

    use super::*;

    fn deposit(eth_tx_value: Option<U256>) -> MantleTxDeposit {
        MantleTxDeposit {
            source_hash: b256!("0x0101010101010101010101010101010101010101010101010101010101010101"),
            from: address!("0x00000000000000000000000000000000000000a1"),
            to: TxKind::Call(Address::repeat_byte(2)),
            mint: U256::from(7),
            value: U256::from(3),
            gas_limit: 100_000,
            is_system_transaction: false,
            eth_value: U256::from(5),
            input: Bytes::from_static(&[1, 2, 3]),
            eth_tx_value,
        }
    }

    /// A Mantle mainnet L1 info deposit (an Arsia block's) decodes and hashes to its hash.
    #[test]
    fn a_mainnet_deposit() {
        let raw = alloy_primitives::hex::decode("7ef90107a0ff7f045bee47d43dad62b743b97f57318f4b6cc9ddca2f6355f5fd4606de237c94deaddeaddeaddeaddeaddeaddeaddeaddead00019442000000000000000000000000000000000000158080830f42408080b8b249e723830002943b000000000000000000000005000000006b0d2483000000000194c36c000000000000000000000000000000000000000000000000000000000d537cc0000000000000000000000000000000000000000000000000005713d588b6f583c8a3280609de9777c0f649648846cd653d75181a5b328681c29e4f31e23ac5d30000000000000000000000002f40d796917ffb642bd2e2bdd2c762a5e40fd74905f5e10000000000000000000190").unwrap();
        let tx = MantleTxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
        assert_eq!(*tx.hash(), b256!("0x1f892f1bb5dc5db980775e802c45fb927c59e0a040bfe884d8ac25bd247d8805"));
        let deposit = tx.as_deposit().unwrap();
        assert_eq!(deposit.mantle().eth_value, U256::ZERO);
        assert_eq!(deposit.mantle().eth_tx_value, None);
        assert_eq!(&deposit.op().inner().input[..4], &[0x49, 0xe7, 0x23, 0x83]);
        assert_eq!(tx.encoded_2718(), raw);
    }

    /// The composite encodes Mantle's layout, decodes it back, and hands OP's view the same
    /// hash.
    #[test]
    fn round_trips_under_mantles_hash() {
        for eth_tx_value in [None, Some(U256::from(4))] {
            let sealed = MantleSealedDeposit::new(deposit(eth_tx_value));
            let encoded = sealed.encoded_2718();
            assert_eq!(encoded[0], 0x7e);
            assert_eq!(sealed.hash(), alloy_primitives::keccak256(&encoded));
            assert_eq!(sealed.op().hash(), sealed.hash());
            // (OP's encoding of the same fields differs: no BVM_ETH amounts)
            assert_ne!(sealed.op().inner().tx_hash(), sealed.hash());
            let decoded = MantleSealedDeposit::decode_2718(&mut encoded.as_slice()).unwrap();
            assert_eq!(decoded, sealed);
            assert_eq!(decoded.mantle().eth_tx_value, eth_tx_value);
        }
    }
}
