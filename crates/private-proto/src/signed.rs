//! Documents megarpc signs with ML-DSA-65 (FIPS 204) under a key the client pins: its envelope
//! key and settings, each table's layout, and the issuance roots. A client takes none of these
//! from megarpc on trust, and fetching them over the anonymous transport keeps megarpc from
//! handing one client a layout or root of its own to tag it.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// ML-DSA-65 verifying key bytes.
pub const VERIFYING_KEY_BYTES: usize = 1952;

/// What a signature is over (FIPS 204's context string), so a signature on one kind of
/// document can't pass as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    ServerInfo,
    TableParams,
    Roots,
    TableRoot,
}

impl Context {
    const fn bytes(self) -> &'static [u8] {
        match self {
            Self::ServerInfo => b"megarpc-private/server-info/v1",
            Self::TableParams => b"megarpc-private/table-params/v1",
            Self::Roots => b"megarpc-private/roots/v1",
            Self::TableRoot => b"megarpc-private/table-root/v1",
        }
    }
}

/// A document and megarpc's signature over its encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
}

/// megarpc's signing key.
pub struct Signer {
    key: SigningKey<MlDsa65>,
}

impl Signer {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self { key: SigningKey::from_seed(&(*seed).into()) }
    }

    /// The verifying key clients pin.
    pub fn verifying_key(&self) -> Vec<u8> {
        self.key.expanded_key().verifying_key().encode().to_vec()
    }

    pub fn sign<T: Serialize>(&self, context: Context, body: &T) -> Result<Signed> {
        let body = postcard::to_allocvec(body).map_err(|e| Error::Encode(e.to_string()))?;
        let signature = self
            .key
            .expanded_key()
            .sign_deterministic(&body, context.bytes())
            .map_err(|_| Error::Signature("signing"))?
            .encode()
            .to_vec();
        Ok(Signed { body, signature })
    }
}

/// A pinned verifying key.
#[derive(Clone)]
pub struct Verifier {
    key: VerifyingKey<MlDsa65>,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Verifier(ML-DSA-65)")
    }
}

impl Verifier {
    pub fn new(key: &[u8]) -> Result<Self> {
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(key).map_err(|_| Error::Signature("key length"))?;
        Ok(Self { key: VerifyingKey::decode(&enc) })
    }

    /// The document, if megarpc signed it for `context`.
    pub fn open<T: DeserializeOwned>(&self, context: Context, signed: &Signed) -> Result<T> {
        let enc = EncodedSignature::<MlDsa65>::try_from(signed.signature.as_slice())
            .map_err(|_| Error::Signature("signature length"))?;
        let sig = Signature::<MlDsa65>::decode(&enc).ok_or(Error::Signature("signature encoding"))?;
        if !self.key.verify_with_context(&signed.body, context.bytes(), &sig) {
            return Err(Error::Signature("invalid signature"));
        }
        postcard::from_bytes(&signed.body).map_err(|e| Error::Decode(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_bind_the_document_and_its_kind() {
        let signer = Signer::from_seed(&[3; 32]);
        let key = signer.verifying_key();
        assert_eq!(key.len(), VERIFYING_KEY_BYTES);
        let verifier = Verifier::new(&key).unwrap();
        let signed = signer.sign(Context::Roots, &(7u64, "root".to_owned())).unwrap();
        assert_eq!(verifier.open::<(u64, String)>(Context::Roots, &signed).unwrap(), (7, "root".to_owned()));
        assert!(verifier.open::<(u64, String)>(Context::TableParams, &signed).is_err(), "another kind");
        let mut tampered = signed.clone();
        tampered.body[0] ^= 1;
        assert!(verifier.open::<(u64, String)>(Context::Roots, &tampered).is_err());
        let other = Verifier::new(&Signer::from_seed(&[4; 32]).verifying_key()).unwrap();
        assert!(other.open::<(u64, String)>(Context::Roots, &signed).is_err(), "another key");
    }
}
