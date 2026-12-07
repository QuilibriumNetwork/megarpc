//! ABI forms: a V2 certificate as `checkDACert` takes it, the relays' blob key, and a V1
//! certificate's batch metadata hash and Merkle leaf.

use alloy_primitives::{B256, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, SolValue, sol};

use crate::cert::{BlobInfo, CertV2, G1, G2};
use crate::kzg;

sol! {
    struct G1Point { uint256 X; uint256 Y; }
    struct G2Point { uint256[2] X; uint256[2] Y; }
    struct BatchHeaderV2 { bytes32 batchRoot; uint32 referenceBlockNumber; }
    struct BlobCommitment { G1Point commitment; G2Point lengthCommitment; G2Point lengthProof; uint32 length; }
    struct BlobHeaderV2 { uint16 version; bytes quorumNumbers; BlobCommitment commitment; bytes32 paymentHeaderHash; }
    struct BlobCertificate { BlobHeaderV2 blobHeader; bytes signature; uint32[] relayKeys; }
    struct BlobInclusionInfo { BlobCertificate blobCertificate; uint32 blobIndex; bytes inclusionProof; }
    struct NonSignerStakesAndSignature {
        uint32[] nonSignerQuorumBitmapIndices;
        G1Point[] nonSignerPubkeys;
        G1Point[] quorumApks;
        G2Point apkG2;
        G1Point sigma;
        uint32[] quorumApkIndices;
        uint32[] totalStakeIndices;
        uint32[][] nonSignerStakeIndices;
    }
    struct CertV3 {
        BatchHeaderV2 batchHeader;
        BlobInclusionInfo blobInclusionInfo;
        NonSignerStakesAndSignature nonSignerStakesAndSignature;
        bytes signedQuorumNumbers;
    }
    struct CertV4 {
        BatchHeaderV2 batchHeader;
        BlobInclusionInfo blobInclusionInfo;
        NonSignerStakesAndSignature nonSignerStakesAndSignature;
        bytes signedQuorumNumbers;
        uint16 offchainDerivationVersion;
    }
    function checkDACert(bytes abiEncodedCert) external view returns (uint8);

    struct V1BatchHeader { bytes32 batchRoot; bytes quorumNumbers; bytes quorumSignedPercentages; uint32 referenceBlockNumber; }
    struct QuorumBlobParam { uint8 quorumNumber; uint8 adversaryThresholdPercentage; uint8 confirmationThresholdPercentage; uint32 chunkLength; }
    struct V1BlobHeader { G1Point commitment; uint32 dataLength; QuorumBlobParam[] quorumBlobParams; }
    function batchIdToBatchMetadataHash(uint32 batchId) external view returns (bytes32);
    function quorumAdversaryThresholdPercentages() external view returns (bytes);
    function quorumNumbersRequired() external view returns (bytes);
    function getAddress(string name) external view returns (address);
    function relayKeyToUrl(uint32 key) external view returns (string);
}

fn g1(point: &G1) -> G1Point {
    G1Point { X: point.x.mod_2_256(), Y: point.y.mod_2_256() }
}

fn g2(point: &G2) -> G2Point {
    G2Point {
        X: [point.x[0].mod_2_256(), point.x[1].mod_2_256()],
        Y: [point.y[0].mod_2_256(), point.y[1].mod_2_256()],
    }
}

fn commitment(c: &crate::cert::BlobCommitment) -> BlobCommitment {
    BlobCommitment {
        commitment: g1(&c.commitment),
        lengthCommitment: g2(&c.length_commitment),
        lengthProof: g2(&c.length_proof),
        length: c.length,
    }
}

/// `abiEncodedCert`: type 3's form for versions `0x01` and `0x02`, type 4's for `0x03`.
pub fn abi_encoded_cert(cert: &CertV2) -> Bytes {
    let header = BatchHeaderV2 {
        batchRoot: cert.batch_header.batch_root,
        referenceBlockNumber: cert.batch_header.reference_block_number,
    };
    let info = &cert.blob_inclusion_info;
    let blob = &info.blob_certificate;
    let inclusion = BlobInclusionInfo {
        blobCertificate: BlobCertificate {
            blobHeader: BlobHeaderV2 {
                version: blob.blob_header.version,
                quorumNumbers: blob.blob_header.quorum_numbers.clone(),
                commitment: commitment(&blob.blob_header.commitment),
                paymentHeaderHash: blob.blob_header.payment_header_hash,
            },
            signature: blob.signature.clone(),
            relayKeys: blob.relay_keys.clone(),
        },
        blobIndex: info.blob_index,
        inclusionProof: info.inclusion_proof.clone(),
    };
    let s = &cert.non_signer_stakes_and_signature;
    let sigs = NonSignerStakesAndSignature {
        nonSignerQuorumBitmapIndices: s.non_signer_quorum_bitmap_indices.clone(),
        nonSignerPubkeys: s.non_signer_pubkeys.iter().map(g1).collect(),
        quorumApks: s.quorum_apks.iter().map(g1).collect(),
        apkG2: g2(&s.apk_g2),
        sigma: g1(&s.sigma),
        quorumApkIndices: s.quorum_apk_indices.clone(),
        totalStakeIndices: s.total_stake_indices.clone(),
        nonSignerStakeIndices: s.non_signer_stake_indices.clone(),
    };
    let signed = cert.signed_quorum_numbers.clone();
    Bytes::from(match cert.offchain_derivation_version {
        Some(version) => CertV4 {
            batchHeader: header,
            blobInclusionInfo: inclusion,
            nonSignerStakesAndSignature: sigs,
            signedQuorumNumbers: signed,
            offchainDerivationVersion: version,
        }
        .abi_encode(),
        None => CertV3 {
            batchHeader: header,
            blobInclusionInfo: inclusion,
            nonSignerStakesAndSignature: sigs,
            signedQuorumNumbers: signed,
        }
        .abi_encode(),
    })
}

/// The calldata of `checkDACert(abiEncodedCert)`.
pub fn check_da_cert_call(cert: &CertV2) -> Bytes {
    Bytes::from(checkDACertCall { abiEncodedCert: abi_encoded_cert(cert) }.abi_encode())
}

/// The relays' blob key, with the commitment's points rebuilt; `None` when a point can't be.
pub fn blob_key(cert: &CertV2) -> Option<B256> {
    let header = &cert.blob_inclusion_info.blob_certificate.blob_header;
    let c = &header.commitment;
    let point = kzg::g1_words(&kzg::g1_point(&c.commitment)?);
    let lc = kzg::g2_words(&kzg::g2_point(&c.length_commitment)?);
    let lp = kzg::g2_words(&kzg::g2_point(&c.length_proof)?);
    let commitment = BlobCommitment {
        commitment: G1Point { X: point[0], Y: point[1] },
        lengthCommitment: G2Point { X: lc[0], Y: lc[1] },
        lengthProof: G2Point { X: lp[0], Y: lp[1] },
        length: c.length,
    };
    let mut quorums = header.quorum_numbers.to_vec();
    quorums.sort_unstable();
    let h = keccak256((header.version, Bytes::from(quorums), commitment).abi_encode_params());
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(h.as_slice());
    preimage[32..].copy_from_slice(header.payment_header_hash.as_slice());
    Some(keccak256(preimage))
}

/// A V1 cert's batch metadata hash, `m`, given its 32-byte fields.
pub fn v1_metadata_hash(info: &BlobInfo) -> Option<B256> {
    let meta = &info.batch_metadata;
    let header = &meta.batch_header;
    let root = B256::try_from(header.batch_root.as_ref()).ok()?;
    let signatory: [u8; 32] = meta.signatory_record_hash.as_ref().try_into().ok()?;
    let hh = keccak256(
        V1BatchHeader {
            batchRoot: root,
            quorumNumbers: header.quorum_numbers.clone(),
            quorumSignedPercentages: header.quorum_signed_percentages.clone(),
            referenceBlockNumber: header.reference_block_number,
        }
        .abi_encode(),
    );
    let mut preimage = Vec::with_capacity(68);
    preimage.extend_from_slice(hh.as_slice());
    preimage.extend_from_slice(&signatory);
    preimage.extend_from_slice(&meta.confirmation_block_number.to_be_bytes());
    Some(keccak256(preimage))
}

/// A V1 cert's Merkle leaf.
pub fn v1_leaf(info: &BlobInfo) -> B256 {
    let header = V1BlobHeader {
        commitment: G1Point {
            X: U256::from_be_slice(&info.commitment_x[info.commitment_x.len().saturating_sub(32)..]),
            Y: U256::from_be_slice(&info.commitment_y[info.commitment_y.len().saturating_sub(32)..]),
        },
        dataLength: info.data_length,
        quorumBlobParams: info
            .quorum_params
            .iter()
            .map(|p| QuorumBlobParam {
                quorumNumber: p.quorum_number as u8,
                adversaryThresholdPercentage: p.adversary_threshold_percentage as u8,
                confirmationThresholdPercentage: p.confirmation_threshold_percentage as u8,
                chunkLength: p.chunk_length,
            })
            .collect(),
    };
    keccak256(keccak256(header.abi_encode()))
}

/// The Merkle root a V1 cert's inclusion proof leads to from its leaf.
pub fn v1_merkle_root(info: &BlobInfo) -> Option<B256> {
    if !info.inclusion_proof.len().is_multiple_of(32) {
        return None;
    }
    let mut h = v1_leaf(info);
    let mut index = info.blob_index;
    for sibling in info.inclusion_proof.chunks(32) {
        let mut preimage = [0u8; 64];
        if index.is_multiple_of(2) {
            preimage[..32].copy_from_slice(h.as_slice());
            preimage[32..].copy_from_slice(sibling);
        } else {
            preimage[..32].copy_from_slice(sibling);
            preimage[32..].copy_from_slice(h.as_slice());
        }
        h = keccak256(preimage);
        index /= 2;
    }
    Some(h)
}
