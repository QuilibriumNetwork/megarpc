//! Documents megarpc signs with Falcon-512 under a key the client pins: its envelope key and
//! settings, each table's layout, and the issuance roots. A client takes none of these from
//! megarpc on trust, and fetching them over the anonymous transport keeps megarpc from handing
//! one client a layout or root of its own to tag it.
//!
//! A signature covers the document, a hash of the verifying key and a context string naming the
//! document's kind (`fn-dsa`'s message representative), so a signature on one kind of document
//! can't pass as another.

use std::sync::{Mutex, PoisonError};

use fn_dsa::{
    CryptoRng, DomainContext, FN_DSA_LOGN_512, HASH_ID_RAW, KeyPairGenerator, KeyPairGenerator512, RngCore, RngError,
    SHAKE256, SigningKey, SigningKey512, VerifyingKey, VerifyingKey512, sign_key_size, signature_size, vrfy_key_size,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Falcon-512 verifying key bytes.
pub const VERIFYING_KEY_BYTES: usize = vrfy_key_size(FN_DSA_LOGN_512);
/// Falcon-512 signing key bytes, as [`generate_key`] encodes it.
pub const SIGNING_KEY_BYTES: usize = sign_key_size(FN_DSA_LOGN_512);
/// Falcon-512 signature bytes (the fixed-size encoding).
pub const SIGNATURE_BYTES: usize = signature_size(FN_DSA_LOGN_512);

/// What a signature is over (its domain-separation context), so a signature on one kind of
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

/// A stream of randomness: SHAKE256 over a label and a secret seed.
struct Stream(SHAKE256);

impl Stream {
    fn new(label: &[u8], seed: &[u8; 32]) -> Self {
        let mut shake = SHAKE256::new();
        shake.inject(label);
        shake.inject(seed);
        shake.flip();
        Self(shake)
    }
}

impl RngCore for Stream {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.0.extract(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.extract(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.extract(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), RngError> {
        self.0.extract(dest);
        Ok(())
    }
}

impl CryptoRng for Stream {}

/// A new signing key, encoded, drawn from `seed` (which must be secret and fresh). Store the
/// encoding, not the seed: it decodes to the same key whatever a later key generator does.
pub fn generate_key(seed: &[u8; 32]) -> Vec<u8> {
    let mut sign_key = vec![0u8; SIGNING_KEY_BYTES];
    let mut vrfy_key = [0u8; VERIFYING_KEY_BYTES];
    KeyPairGenerator512::default().keygen(
        FN_DSA_LOGN_512,
        &mut Stream::new(b"megarpc-private/falcon-512/keygen", seed),
        &mut sign_key,
        &mut vrfy_key,
    );
    sign_key
}

/// megarpc's signing key.
pub struct Signer {
    /// The key, and the randomness each signature draws on.
    state: Mutex<(SigningKey512, Stream)>,
    verifying_key: Vec<u8>,
}

impl Signer {
    /// The key [`generate_key`] makes from `seed`, signing with randomness drawn from `seed` too.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut random = [0u8; 32];
        Stream::new(b"megarpc-private/falcon-512/sign", seed).fill_bytes(&mut random);
        Self::from_key(&generate_key(seed), random).expect("a key just generated decodes")
    }

    /// The encoded signing key `key`, signing with randomness drawn from `random` (secret and
    /// fresh: a process must never sign from a stream another one used).
    pub fn from_key(key: &[u8], random: [u8; 32]) -> Result<Self> {
        if key.len() != SIGNING_KEY_BYTES {
            return Err(Error::Signature("a Falcon-512 signing key's length"));
        }
        let key = SigningKey512::decode(key).ok_or(Error::Signature("a Falcon-512 signing key's encoding"))?;
        let mut verifying_key = vec![0u8; VERIFYING_KEY_BYTES];
        key.to_verifying_key(&mut verifying_key);
        let stream = Stream::new(b"megarpc-private/falcon-512/sign", &random);
        Ok(Self { state: Mutex::new((key, stream)), verifying_key })
    }

    /// The verifying key clients pin.
    pub fn verifying_key(&self) -> Vec<u8> {
        self.verifying_key.clone()
    }

    pub fn sign<T: Serialize>(&self, context: Context, body: &T) -> Result<Signed> {
        let body = postcard::to_allocvec(body).map_err(|e| Error::Encode(e.to_string()))?;
        let mut signature = vec![0u8; SIGNATURE_BYTES];
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (key, stream) = &mut *state;
        key.sign(stream, &DomainContext(context.bytes()), &HASH_ID_RAW, &body, &mut signature)
            .ok_or(Error::Signature("signing"))?;
        Ok(Signed { body, signature })
    }
}

/// A pinned verifying key.
#[derive(Clone)]
pub struct Verifier {
    key: VerifyingKey512,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Verifier(Falcon-512)")
    }
}

impl Verifier {
    pub fn new(key: &[u8]) -> Result<Self> {
        if key.len() != VERIFYING_KEY_BYTES {
            return Err(Error::Signature("key length"));
        }
        Ok(Self { key: VerifyingKey512::decode(key).ok_or(Error::Signature("key encoding"))? })
    }

    /// The document, if megarpc signed it for `context`.
    pub fn open<T: DeserializeOwned>(&self, context: Context, signed: &Signed) -> Result<T> {
        if signed.signature.len() != SIGNATURE_BYTES {
            return Err(Error::Signature("signature length"));
        }
        if !self.key.verify(&signed.signature, &DomainContext(context.bytes()), &HASH_ID_RAW, &signed.body) {
            return Err(Error::Signature("invalid signature"));
        }
        postcard::from_bytes(&signed.body).map_err(|e| Error::Decode(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn signatures_bind_the_document_and_its_kind() {
        let signer = Signer::from_seed(&[3; 32]);
        let key = signer.verifying_key();
        assert_eq!(key.len(), VERIFYING_KEY_BYTES);
        let verifier = Verifier::new(&key).unwrap();
        let signed = signer.sign(Context::Roots, &(7u64, "root".to_owned())).unwrap();
        assert_eq!(signed.signature.len(), SIGNATURE_BYTES);
        assert_eq!(verifier.open::<(u64, String)>(Context::Roots, &signed).unwrap(), (7, "root".to_owned()));
        assert!(verifier.open::<(u64, String)>(Context::TableParams, &signed).is_err(), "another kind");
        let mut tampered = signed.clone();
        tampered.body[0] ^= 1;
        assert!(verifier.open::<(u64, String)>(Context::Roots, &tampered).is_err());
        let mut forged = signed.clone();
        forged.signature[100] ^= 1;
        assert!(verifier.open::<(u64, String)>(Context::Roots, &forged).is_err());
        let other = Verifier::new(&Signer::from_seed(&[4; 32]).verifying_key()).unwrap();
        assert!(other.open::<(u64, String)>(Context::Roots, &signed).is_err(), "another key");
    }

    #[test]
    fn sizes_are_falcon_512s() {
        assert_eq!((VERIFYING_KEY_BYTES, SIGNATURE_BYTES), (897, 666));
        assert!(Verifier::new(&[0u8; 1793]).is_err(), "a Falcon-1024 key's length");
    }

    #[test]
    fn a_stored_key_signs_as_the_one_it_was_saved_from() {
        let key = generate_key(&[5; 32]);
        let first = Signer::from_key(&key, [1; 32]).unwrap();
        let reloaded = Signer::from_key(&key, [2; 32]).unwrap();
        assert_eq!(first.verifying_key(), reloaded.verifying_key());
        let verifier = Verifier::new(&first.verifying_key()).unwrap();
        let signed = reloaded.sign(Context::TableRoot, &9u64).unwrap();
        assert_eq!(verifier.open::<u64>(Context::TableRoot, &signed).unwrap(), 9);
        assert!(Signer::from_key(&key[1..], [1; 32]).is_err());
    }

    /// Fails if a new `fn-dsa` makes another key from the same seed or encodes keys differently:
    /// keys already stored must still decode before such a version is taken.
    #[test]
    fn key_generation_is_the_pinned_versions() {
        let key = generate_key(&[6; 32]);
        let verifying = Signer::from_key(&key, [0; 32]).unwrap().verifying_key();
        assert_eq!(
            (hex(&Sha256::digest(&key)), hex(&Sha256::digest(&verifying))),
            (KEY_DIGEST.to_owned(), VERIFYING_DIGEST.to_owned())
        );
    }

    const KEY_DIGEST: &str = "739022427cd3b042aa2a139b85650be035eaea9f37d6e4ae98e732edec458c6d";
    const VERIFYING_DIGEST: &str = "ef7b0d0090a7fb1a3d4e8b68683c7f194a9f5510b659f309a80c64343f7fb1be";
}
