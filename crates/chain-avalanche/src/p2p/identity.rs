//! A node's identity on Avalanche's network (`staking`, `ids.NodeIDFromCert`,
//! `network/peer/ip.go`): a self-signed ECDSA P-256 certificate (its TLS identity; the node id is
//! `ripemd160(sha256(certificate))`), and a BLS key (min-pk, as validators' are) that signs the
//! IP a node claims in its handshake, alongside the TLS key.

use std::net::IpAddr;
use std::path::Path;

use p256::ecdsa::signature::Signer;
use p256::elliptic_curve::rand_core::{OsRng, RngCore};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// BLS proof-of-possession signing's domain (`ciphersuite.go`).
pub const BLS_POP_DST: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// A node id (`ids.NodeID`).
pub type NodeId = [u8; 20];

/// The node id of a certificate.
pub fn node_id(cert_der: &[u8]) -> NodeId {
    Ripemd160::digest(Sha256::digest(cert_der)).into()
}

/// A node id as avalanchego writes it (`NodeID-` and cb58).
pub fn node_id_string(id: &NodeId) -> String {
    format!("NodeID-{}", crate::ids::cb58_encode(id))
}

/// A node id from `NodeID-…`.
pub fn parse_node_id(s: &str) -> eyre::Result<NodeId> {
    let raw = crate::ids::cb58_decode(s.strip_prefix("NodeID-").unwrap_or(s))?;
    raw.try_into().map_err(|_| eyre::eyre!("{s} isn't 20 bytes"))
}

/// The node's keys and certificate.
pub struct Identity {
    pub cert_der: Vec<u8>,
    pub key_pkcs8: Vec<u8>,
    pub node_id: NodeId,
    signing_key: p256::ecdsa::SigningKey,
    bls: blst::min_pk::SecretKey,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity").field("node_id", &node_id_string(&self.node_id)).finish_non_exhaustive()
    }
}

/// The IP a node claims, as signed (`UnsignedIP.bytes`): the address as 16 bytes (IPv4 mapped
/// into IPv6), the port, the signing time.
pub fn ip_bytes(ip: IpAddr, port: u16, timestamp: u64) -> Vec<u8> {
    let v6 = match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    let mut out = Vec::with_capacity(26);
    out.extend_from_slice(&v6.octets());
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out
}

impl Identity {
    /// A fresh identity.
    pub fn generate() -> eyre::Result<Self> {
        let signing_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let key_pkcs8 = p256::SecretKey::from(signing_key.clone()).to_pkcs8_der()?.as_bytes().to_vec();
        let mut ikm = [0u8; 32];
        OsRng.fill_bytes(&mut ikm);
        Self::from_parts(&key_pkcs8, &ikm)
    }

    fn from_parts(key_pkcs8: &[u8], bls_ikm: &[u8; 32]) -> eyre::Result<Self> {
        let secret = p256::SecretKey::from_pkcs8_der(key_pkcs8)?;
        let signing_key = p256::ecdsa::SigningKey::from(secret);
        let pair = rcgen::KeyPair::try_from(key_pkcs8)?;
        let params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        let cert_der = params.self_signed(&pair)?.der().to_vec();
        let bls = blst::min_pk::SecretKey::key_gen(bls_ikm, &[]).map_err(|e| eyre::eyre!("BLS key: {e:?}"))?;
        Ok(Self { node_id: node_id(&cert_der), cert_der, key_pkcs8: key_pkcs8.to_vec(), signing_key, bls })
    }

    /// The identity kept in `dir` (its TLS key and BLS key material), made on first use. The
    /// certificate is rebuilt from the key, so the node id stays the same only if the
    /// certificate's encoding does; it is written alongside for reference.
    pub fn load_or_generate(dir: &Path) -> eyre::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let (key_path, bls_path, cert_path) = (dir.join("staker.key"), dir.join("signer.key"), dir.join("staker.crt"));
        if let (Ok(key), Ok(bls)) = (std::fs::read(&key_path), std::fs::read(&bls_path)) {
            let ikm: [u8; 32] = bls.try_into().map_err(|_| eyre::eyre!("{} isn't 32 bytes", bls_path.display()))?;
            let identity = Self::from_parts(&key, &ikm)?;
            if let Ok(cert) = std::fs::read(&cert_path) {
                // Keep the certificate the node was known by.
                return Ok(Self { node_id: node_id(&cert), cert_der: cert, ..identity });
            }
            std::fs::write(&cert_path, &identity.cert_der)?;
            return Ok(identity);
        }
        let mut ikm = [0u8; 32];
        OsRng.fill_bytes(&mut ikm);
        let signing_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let key = p256::SecretKey::from(signing_key).to_pkcs8_der()?.as_bytes().to_vec();
        let identity = Self::from_parts(&key, &ikm)?;
        std::fs::write(&key_path, &key)?;
        std::fs::write(&bls_path, ikm)?;
        std::fs::write(&cert_path, &identity.cert_der)?;
        Ok(identity)
    }

    /// The handshake's IP signatures (`UnsignedIP.Sign`): the TLS key's ECDSA (DER) over the IP
    /// bytes' SHA-256, and the BLS key's proof of possession of them.
    pub fn sign_ip(&self, ip: IpAddr, port: u16, timestamp: u64) -> (Vec<u8>, Vec<u8>) {
        let bytes = ip_bytes(ip, port, timestamp);
        let tls: p256::ecdsa::Signature = self.signing_key.sign(&bytes);
        let bls = self.bls.sign(&bytes, BLS_POP_DST, &[]);
        (tls.to_der().as_bytes().to_vec(), bls.compress().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Verifier;

    use super::*;

    /// A bootstrapper's id round-trips, and an identity signs its IP so that the certificate's
    /// key verifies it (as `staking.CheckSignature` does) and the BLS signature is a G2 point.
    #[test]
    fn identity_signs_its_ip() {
        let id = parse_node_id("NodeID-A6onFGyJjA37EZ7kYHANMR1PFRT8NmXrF").unwrap();
        assert_eq!(node_id_string(&id), "NodeID-A6onFGyJjA37EZ7kYHANMR1PFRT8NmXrF");
        let identity = Identity::generate().unwrap();
        assert_eq!(identity.node_id, node_id(&identity.cert_der));
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let (tls, bls) = identity.sign_ip(ip, 9651, 1_790_000_000);
        let sig = p256::ecdsa::Signature::from_der(&tls).unwrap();
        identity.signing_key.verifying_key().verify(&ip_bytes(ip, 9651, 1_790_000_000), &sig).unwrap();
        assert_eq!(bls.len(), 96);
        let sig = blst::min_pk::Signature::uncompress(&bls).unwrap();
        let pk = identity.bls.sk_to_pk();
        assert_eq!(
            sig.verify(true, &ip_bytes(ip, 9651, 1_790_000_000), BLS_POP_DST, &[], &pk, true),
            blst::BLST_ERROR::BLST_SUCCESS
        );
    }
}
