//! BSC's blocks (reth-bsc v0.1.4-hotfix's `node/primitives.rs` and `node/storage.rs`, MIT): an
//! Ethereum block whose body may carry, from Cancun, its blob transactions' sidecars (bsc gossips
//! blobs with their blocks, BEP-336). The block's commitments don't cover them.
//!
//! megarpc keeps no blobs: the storage writes a body's transactions, ommers and withdrawals and
//! drops its sidecars, so a stored block reads back without them.

use std::borrow::Cow;

use alloy_consensus::{BlobTransactionSidecar, Header};
use alloy_eips::eip4895::Withdrawals;
use alloy_primitives::B256;
use alloy_rlp::{Decodable, Encodable, RlpDecodable, RlpEncodable};
use reth_ethereum_primitives::{BlockBody, Receipt, TransactionSigned};
use reth_primitives_traits::{Block, BlockBody as BlockBodyTrait, InMemorySize, NodePrimitives};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BscPrimitives;

impl NodePrimitives for BscPrimitives {
    type Block = BscBlock;
    type BlockHeader = Header;
    type BlockBody = BscBlockBody;
    type SignedTx = TransactionSigned;
    type Receipt = Receipt;
}

/// A blob transaction's sidecar as bsc gossips it: the blobs, commitments and proofs, and which
/// block and transaction they belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BscBlobSidecar {
    pub inner: BlobTransactionSidecar,
    pub block_number: u64,
    pub block_hash: B256,
    pub tx_index: u64,
    pub tx_hash: B256,
}

impl BscBlobSidecar {
    fn payload_length(&self) -> usize {
        let inner = self.inner.rlp_encoded_fields_length();
        alloy_rlp::Header { list: true, payload_length: inner }.length()
            + inner
            + self.block_number.length()
            + self.block_hash.length()
            + self.tx_index.length()
            + self.tx_hash.length()
    }
}

impl Encodable for BscBlobSidecar {
    fn encode(&self, out: &mut dyn bytes::BufMut) {
        alloy_rlp::Header { list: true, payload_length: self.payload_length() }.encode(out);
        alloy_rlp::Header { list: true, payload_length: self.inner.rlp_encoded_fields_length() }.encode(out);
        self.inner.rlp_encode_fields(out);
        self.block_number.encode(out);
        self.block_hash.encode(out);
        self.tx_index.encode(out);
        self.tx_hash.encode(out);
    }

    fn length(&self) -> usize {
        let payload_length = self.payload_length();
        alloy_rlp::Header { list: true, payload_length }.length() + payload_length
    }
}

impl Decodable for BscBlobSidecar {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let header = alloy_rlp::Header::decode(buf)?;
        if !header.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }
        let before = buf.len();
        let inner_header = alloy_rlp::Header::decode(buf)?;
        if !inner_header.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }
        let inner_before = buf.len();
        let inner = BlobTransactionSidecar::rlp_decode_fields(buf)?;
        if inner_before - buf.len() != inner_header.payload_length {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        let sidecar = Self {
            inner,
            block_number: u64::decode(buf)?,
            block_hash: B256::decode(buf)?,
            tx_index: u64::decode(buf)?,
            tx_hash: B256::decode(buf)?,
        };
        if before - buf.len() != header.payload_length {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        Ok(sidecar)
    }
}

/// A BSC block body: Ethereum's, and the sidecars a gossiped block carries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, derive_more::Deref, derive_more::DerefMut)]
pub struct BscBlockBody {
    #[serde(flatten)]
    #[deref]
    #[deref_mut]
    pub inner: BlockBody,
    /// (not stored, nor serialized)
    #[serde(skip)]
    pub sidecars: Option<Vec<BscBlobSidecar>>,
}

impl InMemorySize for BscBlockBody {
    fn size(&self) -> usize {
        self.inner.size()
            + self.sidecars.as_ref().map_or(0, |s| s.capacity() * core::mem::size_of::<BscBlobSidecar>())
    }
}

impl BlockBodyTrait for BscBlockBody {
    type Transaction = TransactionSigned;
    type OmmerHeader = Header;

    fn transactions(&self) -> &[TransactionSigned] {
        BlockBodyTrait::transactions(&self.inner)
    }

    fn into_ethereum_body(self) -> BlockBody {
        self.inner
    }

    fn into_transactions(self) -> Vec<TransactionSigned> {
        self.inner.into_transactions()
    }

    fn withdrawals(&self) -> Option<&Withdrawals> {
        self.inner.withdrawals()
    }

    fn ommers(&self) -> Option<&[Header]> {
        self.inner.ommers()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BscBlock {
    pub header: Header,
    pub body: BscBlockBody,
}

impl InMemorySize for BscBlock {
    fn size(&self) -> usize {
        self.header.size() + self.body.size()
    }
}

impl Block for BscBlock {
    type Header = Header;
    type Body = BscBlockBody;

    fn new(header: Header, body: BscBlockBody) -> Self {
        Self { header, body }
    }

    fn header(&self) -> &Header {
        &self.header
    }

    fn body(&self) -> &BscBlockBody {
        &self.body
    }

    fn split(self) -> (Header, BscBlockBody) {
        (self.header, self.body)
    }

    fn rlp_length(header: &Header, body: &BscBlockBody) -> usize {
        BlockRlp::new(header, body).length()
    }
}

/// bsc decodes withdrawals as a list: with sidecars and no withdrawals, an empty list stands in
/// (rather than `0x80`, which it refuses).
fn withdrawals_for_rlp<'a>(body: &'a BscBlockBody) -> Option<Cow<'a, Withdrawals>> {
    match (body.inner.withdrawals.as_ref(), body.sidecars.as_ref()) {
        (Some(w), _) => Some(Cow::Borrowed(w)),
        (None, Some(_)) => Some(Cow::Owned(Withdrawals::default())),
        (None, None) => None,
    }
}

// (owned `Cow`s: the RLP derive decodes vectors, not slices)
#[allow(clippy::owned_cow)]
#[derive(RlpEncodable, RlpDecodable)]
#[rlp(trailing)]
struct BodyRlp<'a> {
    transactions: Cow<'a, Vec<TransactionSigned>>,
    ommers: Cow<'a, Vec<Header>>,
    withdrawals: Option<Cow<'a, Withdrawals>>,
    sidecars: Option<Cow<'a, Vec<BscBlobSidecar>>>,
}

impl<'a> BodyRlp<'a> {
    fn new(body: &'a BscBlockBody) -> Self {
        Self {
            transactions: Cow::Borrowed(&body.inner.transactions),
            ommers: Cow::Borrowed(&body.inner.ommers),
            withdrawals: withdrawals_for_rlp(body),
            sidecars: body.sidecars.as_ref().map(Cow::Borrowed),
        }
    }
}

// (owned `Cow`s: the RLP derive decodes vectors, not slices)
#[allow(clippy::owned_cow)]
#[derive(RlpEncodable, RlpDecodable)]
#[rlp(trailing)]
struct BlockRlp<'a> {
    header: Cow<'a, Header>,
    transactions: Cow<'a, Vec<TransactionSigned>>,
    ommers: Cow<'a, Vec<Header>>,
    withdrawals: Option<Cow<'a, Withdrawals>>,
    sidecars: Option<Cow<'a, Vec<BscBlobSidecar>>>,
}

impl<'a> BlockRlp<'a> {
    fn new(header: &'a Header, body: &'a BscBlockBody) -> Self {
        Self {
            header: Cow::Borrowed(header),
            transactions: Cow::Borrowed(&body.inner.transactions),
            ommers: Cow::Borrowed(&body.inner.ommers),
            withdrawals: withdrawals_for_rlp(body),
            sidecars: body.sidecars.as_ref().map(Cow::Borrowed),
        }
    }
}

impl Encodable for BscBlockBody {
    fn encode(&self, out: &mut dyn bytes::BufMut) {
        BodyRlp::new(self).encode(out);
    }

    fn length(&self) -> usize {
        BodyRlp::new(self).length()
    }
}

impl Decodable for BscBlockBody {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let BodyRlp { transactions, ommers, withdrawals, sidecars } = BodyRlp::decode(buf)?;
        Ok(Self {
            inner: BlockBody {
                transactions: transactions.into_owned(),
                ommers: ommers.into_owned(),
                withdrawals: withdrawals.map(Cow::into_owned),
            },
            sidecars: sidecars.map(Cow::into_owned),
        })
    }
}

impl Encodable for BscBlock {
    fn encode(&self, out: &mut dyn bytes::BufMut) {
        BlockRlp::new(&self.header, &self.body).encode(out);
    }

    fn length(&self) -> usize {
        BlockRlp::new(&self.header, &self.body).length()
    }
}

impl Decodable for BscBlock {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let BlockRlp { header, transactions, ommers, withdrawals, sidecars } = BlockRlp::decode(buf)?;
        Ok(Self {
            header: header.into_owned(),
            body: BscBlockBody {
                inner: BlockBody {
                    transactions: transactions.into_owned(),
                    ommers: ommers.into_owned(),
                    withdrawals: withdrawals.map(Cow::into_owned),
                },
                sidecars: sidecars.map(Cow::into_owned),
            },
        })
    }
}

/// Storage for BSC bodies: Ethereum's, the sidecars dropped.
#[derive(Debug, Clone, Default)]
pub struct BscStorage(reth_storage_api::EthStorage);

impl<Provider> reth_storage_api::BlockBodyWriter<Provider, BscBlockBody> for BscStorage
where
    Provider: reth_storage_api::DBProvider<Tx: reth_db_api::transaction::DbTxMut>,
{
    fn write_block_bodies(
        &self,
        provider: &Provider,
        bodies: Vec<(u64, Option<&BscBlockBody>)>,
    ) -> reth_storage_api::errors::ProviderResult<()> {
        let inner = bodies.into_iter().map(|(number, body)| (number, body.map(|b| &b.inner))).collect();
        self.0.write_block_bodies(provider, inner)
    }

    fn remove_block_bodies_above(
        &self,
        provider: &Provider,
        block: u64,
    ) -> reth_storage_api::errors::ProviderResult<()> {
        self.0.remove_block_bodies_above(provider, block)
    }
}

impl<Provider> reth_storage_api::BlockBodyReader<Provider> for BscStorage
where
    Provider: reth_storage_api::DBProvider
        + reth_chainspec::ChainSpecProvider<ChainSpec: reth_chainspec::EthereumHardforks>,
{
    type Block = BscBlock;

    fn read_block_bodies(
        &self,
        provider: &Provider,
        inputs: Vec<reth_storage_api::ReadBodyInput<'_, BscBlock>>,
    ) -> reth_storage_api::errors::ProviderResult<Vec<BscBlockBody>> {
        let bodies = self.0.read_block_bodies(provider, inputs)?;
        Ok(bodies.into_iter().map(|inner| BscBlockBody { inner, sidecars: None }).collect())
    }
}

impl reth_provider::providers::ChainStorage<BscPrimitives> for BscStorage {
    fn reader<TX, Types>(
        &self,
    ) -> impl reth_provider::ChainStorageReader<reth_provider::DatabaseProvider<TX, Types>, BscPrimitives>
    where
        TX: reth_db_api::transaction::DbTx + 'static,
        Types: reth_provider::providers::NodeTypesForProvider<Primitives = BscPrimitives>,
    {
        self
    }

    fn writer<TX, Types>(
        &self,
    ) -> impl reth_provider::ChainStorageWriter<reth_provider::DatabaseProvider<TX, Types>, BscPrimitives>
    where
        TX: reth_db_api::transaction::DbTxMut + reth_db_api::transaction::DbTx + 'static,
        Types: reth_provider::providers::NodeTypesForProvider<Primitives = BscPrimitives>,
    {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_round_trip_with_and_without_sidecars() {
        let plain = BscBlockBody::default();
        let mut buf = Vec::new();
        plain.encode(&mut buf);
        assert_eq!(BscBlockBody::decode(&mut buf.as_slice()).unwrap(), plain);
        // An Ethereum body decodes as one without sidecars.
        let mut eth = Vec::new();
        plain.inner.encode(&mut eth);
        assert_eq!(eth, buf);

        let sidecar = BscBlobSidecar {
            inner: BlobTransactionSidecar { blobs: vec![], commitments: vec![], proofs: vec![] },
            block_number: 7,
            block_hash: B256::repeat_byte(1),
            tx_index: 2,
            tx_hash: B256::repeat_byte(3),
        };
        let with = BscBlockBody { inner: BlockBody::default(), sidecars: Some(vec![sidecar]) };
        let mut buf = Vec::new();
        with.encode(&mut buf);
        assert_eq!(buf.len(), with.length());
        let decoded = BscBlockBody::decode(&mut buf.as_slice()).unwrap();
        // (the missing withdrawals went out as an empty list)
        assert_eq!(decoded.sidecars, with.sidecars);
        assert_eq!(decoded.inner.withdrawals, Some(Withdrawals::default()));
    }
}
