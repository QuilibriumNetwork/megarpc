//! Commitments and certificates.

use alloy_primitives::{B256, Bytes, U256};

use crate::rlp::{Item, RlpError, single};

/// What a batcher transaction's calldata asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    /// Not alt-DA (its first byte isn't `0x01`): the calldata is batch data itself.
    Ethereum,
    /// No request is made: an empty or non-generic commitment, skipped by the op-node.
    Skip,
    /// A commitment without cert bytes: the DA server answers 404 and the op-node halts.
    Halt(&'static str),
    /// A version byte the server doesn't route (HTTP 400).
    Retry(u8),
    /// A certificate: its version byte and its cert bytes.
    Cert { version: u8, cert: &'a [u8] },
}

/// Reads a batcher transaction's calldata.
pub fn request(calldata: &[u8]) -> Request<'_> {
    let Some((&first, commitment)) = calldata.split_first() else { return Request::Ethereum };
    if first != 0x01 {
        return Request::Ethereum;
    }
    match commitment {
        // no commitment, a non-generic one, or a generic one with an empty body
        [] | [_] => Request::Skip,
        [kind, ..] if *kind != 0x01 => Request::Skip,
        [_, _] => Request::Halt("a generic commitment without its version byte"),
        [_, _, _] => Request::Halt("a commitment without cert bytes"),
        [_, _da_layer, version, cert @ ..] => {
            if *version > 0x03 {
                Request::Retry(*version)
            } else {
                Request::Cert { version: *version, cert }
            }
        }
    }
}

/// An unsigned integer as the RLP holds it: minimal big-endian bytes, of any length.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Big(pub Vec<u8>);

impl Big {
    fn read(item: Item<'_>) -> Result<Self, RlpError> {
        item.big().map(|b| Self(b.to_vec()))
    }

    /// The value modulo 2^256 (its ABI encoding).
    pub fn mod_2_256(&self) -> U256 {
        let start = self.0.len().saturating_sub(32);
        U256::from_be_slice(&self.0[start..])
    }

    /// The big-endian bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A G1 point as stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct G1 {
    pub x: Big,
    pub y: Big,
}

impl G1 {
    fn read(item: Item<'_>) -> Result<Self, RlpError> {
        let [x, y] = item.list()?;
        Ok(Self { x: Big::read(x)?, y: Big::read(y)? })
    }
}

/// A G2 point as stored, in the precompiles' order (each coordinate's imaginary part first).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct G2 {
    pub x: [Big; 2],
    pub y: [Big; 2],
}

impl G2 {
    fn read(item: Item<'_>) -> Result<Self, RlpError> {
        let [x, y] = item.list()?;
        let pair = |item: Item<'_>| -> Result<[Big; 2], RlpError> {
            let [a, b] = item.list()?;
            Ok([Big::read(a)?, Big::read(b)?])
        };
        Ok(Self { x: pair(x)?, y: pair(y)? })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatchHeaderV2 {
    pub batch_root: B256,
    pub reference_block_number: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlobCommitment {
    pub commitment: G1,
    pub length_commitment: G2,
    pub length_proof: G2,
    /// The blob's length in symbols.
    pub length: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlobHeaderV2 {
    pub version: u16,
    pub quorum_numbers: Bytes,
    pub commitment: BlobCommitment,
    pub payment_header_hash: B256,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlobCertificate {
    pub blob_header: BlobHeaderV2,
    pub signature: Bytes,
    pub relay_keys: Vec<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlobInclusionInfo {
    pub blob_certificate: BlobCertificate,
    pub blob_index: u32,
    pub inclusion_proof: Bytes,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NonSignerStakesAndSignature {
    pub non_signer_quorum_bitmap_indices: Vec<u32>,
    pub non_signer_pubkeys: Vec<G1>,
    pub quorum_apks: Vec<G1>,
    pub apk_g2: G2,
    pub sigma: G1,
    pub quorum_apk_indices: Vec<u32>,
    pub total_stake_indices: Vec<u32>,
    pub non_signer_stake_indices: Vec<Vec<u32>>,
}

/// An EigenDA V2 certificate (cert types 2, 3 and 4), its fields in type 3's order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertV2 {
    /// The version byte: `0x01` (type 2), `0x02` (type 3) or `0x03` (type 4).
    pub version: u8,
    pub batch_header: BatchHeaderV2,
    pub blob_inclusion_info: BlobInclusionInfo,
    pub non_signer_stakes_and_signature: NonSignerStakesAndSignature,
    pub signed_quorum_numbers: Bytes,
    /// Type 4's offchain derivation version.
    pub offchain_derivation_version: Option<u16>,
}

fn batch_header(item: Item<'_>) -> Result<BatchHeaderV2, RlpError> {
    let [root, rbn] = item.list()?;
    Ok(BatchHeaderV2 { batch_root: B256::from(root.bytes32()?), reference_block_number: rbn.u32()? })
}

fn blob_inclusion_info(item: Item<'_>) -> Result<BlobInclusionInfo, RlpError> {
    let [cert, index, proof] = item.list()?;
    let [header, signature, relay_keys] = cert.list()?;
    let [version, quorums, commitment, payment] = header.list()?;
    let [c, lc, lp, length] = commitment.list()?;
    Ok(BlobInclusionInfo {
        blob_certificate: BlobCertificate {
            blob_header: BlobHeaderV2 {
                version: version.u16()?,
                quorum_numbers: Bytes::copy_from_slice(quorums.string()?),
                commitment: BlobCommitment {
                    commitment: G1::read(c)?,
                    length_commitment: G2::read(lc)?,
                    length_proof: G2::read(lp)?,
                    length: length.u32()?,
                },
                payment_header_hash: B256::from(payment.bytes32()?),
            },
            signature: Bytes::copy_from_slice(signature.string()?),
            relay_keys: relay_keys.u32_list()?,
        },
        blob_index: index.u32()?,
        inclusion_proof: Bytes::copy_from_slice(proof.string()?),
    })
}

fn nssas(item: Item<'_>) -> Result<NonSignerStakesAndSignature, RlpError> {
    let [bitmaps, pubkeys, apks, apk_g2, sigma, apk_indices, total_indices, stake_indices] = item.list()?;
    Ok(NonSignerStakesAndSignature {
        non_signer_quorum_bitmap_indices: bitmaps.u32_list()?,
        non_signer_pubkeys: pubkeys.items()?.into_iter().map(G1::read).collect::<Result<_, _>>()?,
        quorum_apks: apks.items()?.into_iter().map(G1::read).collect::<Result<_, _>>()?,
        apk_g2: G2::read(apk_g2)?,
        sigma: G1::read(sigma)?,
        quorum_apk_indices: apk_indices.u32_list()?,
        total_stake_indices: total_indices.u32_list()?,
        non_signer_stake_indices: stake_indices.items()?.into_iter().map(Item::u32_list).collect::<Result<_, _>>()?,
    })
}

impl CertV2 {
    /// Cert bytes of version `0x01`–`0x03`.
    pub fn parse(version: u8, cert: &[u8]) -> Result<Self, RlpError> {
        let item = single(cert)?;
        let (header, info, sigs, signed, offchain) = match version {
            0x01 => {
                let [info, header, sigs, signed] = item.list()?;
                (header, info, sigs, signed, None)
            }
            0x02 => {
                let [header, info, sigs, signed] = item.list()?;
                (header, info, sigs, signed, None)
            }
            0x03 => {
                let [header, info, sigs, signed, offchain] = item.list()?;
                (header, info, sigs, signed, Some(offchain))
            }
            _ => return Err(RlpError::ExpectedList),
        };
        Ok(Self {
            version,
            batch_header: batch_header(header)?,
            blob_inclusion_info: blob_inclusion_info(info)?,
            non_signer_stakes_and_signature: nssas(sigs)?,
            signed_quorum_numbers: Bytes::copy_from_slice(signed.string()?),
            offchain_derivation_version: offchain.map(Item::u16).transpose()?,
        })
    }

    /// The reference block number.
    pub fn rbn(&self) -> u32 {
        self.batch_header.reference_block_number
    }

    pub fn commitment(&self) -> &BlobCommitment {
        &self.blob_inclusion_info.blob_certificate.blob_header.commitment
    }

    pub fn relay_keys(&self) -> &[u32] {
        &self.blob_inclusion_info.blob_certificate.relay_keys
    }
}

/// A V1 quorum parameter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuorumParam {
    pub quorum_number: u32,
    pub adversary_threshold_percentage: u32,
    pub confirmation_threshold_percentage: u32,
    pub chunk_length: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V1BatchHeader {
    pub batch_root: Bytes,
    pub quorum_numbers: Bytes,
    pub quorum_signed_percentages: Bytes,
    pub reference_block_number: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatchMetadata {
    pub batch_header: V1BatchHeader,
    pub signatory_record_hash: Bytes,
    pub fee: Bytes,
    pub confirmation_block_number: u32,
    pub batch_header_hash: Bytes,
}

/// An EigenDA V1 `BlobInfo` (version `0x00`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlobInfo {
    pub commitment_x: Bytes,
    pub commitment_y: Bytes,
    /// The blob's length in symbols.
    pub data_length: u32,
    pub quorum_params: Vec<QuorumParam>,
    pub batch_id: u32,
    pub blob_index: u32,
    pub batch_metadata: BatchMetadata,
    pub inclusion_proof: Bytes,
    pub quorum_indexes: Bytes,
}

impl BlobInfo {
    pub fn parse(cert: &[u8]) -> Result<Self, RlpError> {
        let [header, proof] = single(cert)?.list()?;
        let [commitment, data_length, params] = header.list()?;
        let [x, y] = commitment.list()?;
        let quorum_params = params
            .items()?
            .into_iter()
            .map(|p| {
                let [q, a, c, l] = p.list()?;
                Ok(QuorumParam {
                    quorum_number: q.u32()?,
                    adversary_threshold_percentage: a.u32()?,
                    confirmation_threshold_percentage: c.u32()?,
                    chunk_length: l.u32()?,
                })
            })
            .collect::<Result<_, RlpError>>()?;
        let [batch_id, blob_index, metadata, inclusion_proof, quorum_indexes] = proof.list()?;
        let [batch_header, signatory, fee, confirmation, header_hash] = metadata.list()?;
        let [root, quorums, signed, rbn] = batch_header.list()?;
        let bytes = |item: Item<'_>| item.string().map(Bytes::copy_from_slice);
        Ok(Self {
            commitment_x: bytes(x)?,
            commitment_y: bytes(y)?,
            data_length: data_length.u32()?,
            quorum_params,
            batch_id: batch_id.u32()?,
            blob_index: blob_index.u32()?,
            batch_metadata: BatchMetadata {
                batch_header: V1BatchHeader {
                    batch_root: bytes(root)?,
                    quorum_numbers: bytes(quorums)?,
                    quorum_signed_percentages: bytes(signed)?,
                    reference_block_number: rbn.u32()?,
                },
                signatory_record_hash: bytes(signatory)?,
                fee: bytes(fee)?,
                confirmation_block_number: confirmation.u32()?,
                batch_header_hash: bytes(header_hash)?,
            },
            inclusion_proof: bytes(inclusion_proof)?,
            quorum_indexes: bytes(quorum_indexes)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests() {
        assert_eq!(request(&[0x00, 0x01]), Request::Ethereum);
        assert_eq!(request(&[]), Request::Ethereum);
        assert_eq!(request(&[0x01]), Request::Skip);
        assert_eq!(request(&[0x01, 0x01]), Request::Skip);
        assert_eq!(request(&[0x01, 0x00, 0x00, 0x00, 0x01]), Request::Skip);
        assert!(matches!(request(&[0x01, 0x01, 0x00]), Request::Halt(_)));
        assert!(matches!(request(&[0x01, 0x01, 0x00, 0x02]), Request::Halt(_)));
        assert_eq!(request(&[0x01, 0x01, 0x00, 0x04, 0xc0]), Request::Retry(4));
        // any DA-layer byte is processed
        assert_eq!(request(&[0x01, 0x01, 0x07, 0x02, 0xc0]), Request::Cert { version: 2, cert: &[0xc0] });
    }
}
