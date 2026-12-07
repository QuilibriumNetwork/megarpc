//! End-to-end encryption to megarpc's private endpoint, so the anonymous transport (and anyone on
//! the path) sees only sizes: ML-KEM-768 (FIPS 203) to megarpc's published encapsulation key,
//! HKDF-SHA256 for a request key and a response key, ChaCha20-Poly1305 for both directions.
//! Each key is used for exactly one message, so the nonce is fixed.
//!
//! Plaintexts are padded to a size class before sealing, so a message's length shows only its
//! class: 1 KiB, then powers of two.
//!
//! megarpc rotates its key ([`key_id`] names which one an envelope is sealed to) and deletes old
//! ones, so traffic recorded today can't be opened with keys taken later.
//!
//! The issuance credentials (API keys) also travel inside envelopes, so they don't need a
//! transport that is itself post-quantum.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, DecapsulationKey, EncapsulationKey};
use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use sha2::Sha256;

use crate::{Error, Result};

/// Envelope format version.
pub const ENVELOPE_VERSION: u8 = 2;
/// Bytes of the key id after the version.
pub const KEY_ID_BYTES: usize = 8;
/// ML-KEM-768 encapsulation key bytes.
pub const KEM_KEY_BYTES: usize = 1184;
/// ML-KEM-768 ciphertext bytes.
pub const KEM_CIPHERTEXT_BYTES: usize = 1088;
/// The smallest padded plaintext.
pub const MIN_CLASS: usize = 1024;

const INFO: &[u8] = b"megarpc-private/envelope/v2";

/// The id an envelope names its encapsulation key by.
pub fn key_id(ek: &[u8]) -> [u8; KEY_ID_BYTES] {
    use sha3::Digest as _;
    let d = sha3::Sha3_256::digest(ek);
    let mut out = [0u8; KEY_ID_BYTES];
    out.copy_from_slice(&d[..KEY_ID_BYTES]);
    out
}

/// The key id an envelope is sealed to.
pub fn envelope_key_id(envelope: &[u8]) -> Option<[u8; KEY_ID_BYTES]> {
    if envelope.first() != Some(&ENVELOPE_VERSION) || envelope.len() < 1 + KEY_ID_BYTES {
        return None;
    }
    envelope[1..1 + KEY_ID_BYTES].try_into().ok()
}

/// megarpc's decapsulation key.
pub struct KemSecret {
    dk: DecapsulationKey<MlKem768Params>,
    ek: EncapsulationKey<MlKem768Params>,
}

impl KemSecret {
    /// The key pair from 64 bytes of seed (FIPS 203's d and z).
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let d = ml_kem::B32::try_from(&seed[..32]).expect("32 bytes");
        let z = ml_kem::B32::try_from(&seed[32..]).expect("32 bytes");
        let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
        Self { dk, ek }
    }

    /// The encapsulation key, as megarpc publishes it.
    pub fn public(&self) -> Vec<u8> {
        self.ek.as_bytes().to_vec()
    }

    /// Opens a sealed request, returning its plaintext and the key to seal the reply with.
    pub fn open(&self, envelope: &[u8]) -> Result<(Vec<u8>, ReplyKey)> {
        const HEAD: usize = 1 + KEY_ID_BYTES;
        if envelope.len() < HEAD + KEM_CIPHERTEXT_BYTES || envelope[0] != ENVELOPE_VERSION {
            return Err(Error::Envelope("not a version 2 envelope"));
        }
        if envelope_key_id(envelope) != Some(key_id(&self.public())) {
            return Err(Error::Envelope("sealed to another key"));
        }
        let envelope = &envelope[KEY_ID_BYTES..];
        let ct_bytes = &envelope[1..1 + KEM_CIPHERTEXT_BYTES];
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct_bytes).map_err(|_| Error::Envelope("kem ciphertext"))?;
        let shared = self.dk.decapsulate(&ct).map_err(|()| Error::Envelope("decapsulation"))?;
        let (request, reply) = derive(shared.as_slice(), ct_bytes);
        let padded = ChaCha20Poly1305::new(&request)
            .decrypt(&Nonce::default(), Payload { msg: &envelope[1 + KEM_CIPHERTEXT_BYTES..], aad: ct_bytes })
            .map_err(|_| Error::Envelope("authentication"))?;
        Ok((unpad(&padded)?, ReplyKey(reply)))
    }
}

fn derive(shared: &[u8], kem_ct: &[u8]) -> (Key, Key) {
    let hk = Hkdf::<Sha256>::new(Some(kem_ct), shared);
    let mut okm = [0u8; 64];
    hk.expand(INFO, &mut okm).expect("64 bytes is a valid HKDF-SHA256 output length");
    let mut request = [0u8; 32];
    let mut reply = [0u8; 32];
    request.copy_from_slice(&okm[..32]);
    reply.copy_from_slice(&okm[32..]);
    (Key::from(request), Key::from(reply))
}

/// The key megarpc seals one reply with.
pub struct ReplyKey(Key);

impl ReplyKey {
    pub fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        ChaCha20Poly1305::new(&self.0)
            .encrypt(&Nonce::default(), pad(plaintext).as_slice())
            .expect("in-memory encryption")
    }
}

/// The key a client opens its one reply with.
pub struct ResponseKey(Key);

impl ResponseKey {
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        let padded = ChaCha20Poly1305::new(&self.0)
            .decrypt(&Nonce::default(), sealed)
            .map_err(|_| Error::Envelope("reply authentication"))?;
        unpad(&padded)
    }
}

/// Seals `plaintext` to megarpc's encapsulation key `ek`. `randomness` must be fresh.
pub fn seal(ek: &[u8], plaintext: &[u8], randomness: [u8; 32]) -> Result<(Vec<u8>, ResponseKey)> {
    let ek_array = ml_kem::Encoded::<EncapsulationKey<MlKem768Params>>::try_from(ek)
        .map_err(|_| Error::Envelope("an ML-KEM-768 key is 1184 bytes"))?;
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_array);
    let m = ml_kem::B32::from(randomness);
    let (ct, shared) = ek.encapsulate_deterministic(&m).map_err(|_| Error::Envelope("encapsulation"))?;
    let (request, reply) = derive(shared.as_slice(), ct.as_slice());
    let sealed = ChaCha20Poly1305::new(&request)
        .encrypt(&Nonce::default(), Payload { msg: &pad(plaintext), aad: ct.as_slice() })
        .expect("in-memory encryption");
    let mut out = Vec::with_capacity(1 + KEY_ID_BYTES + KEM_CIPHERTEXT_BYTES + sealed.len());
    out.push(ENVELOPE_VERSION);
    out.extend_from_slice(&key_id(ek.as_bytes().as_slice()));
    out.extend_from_slice(ct.as_slice());
    out.extend_from_slice(&sealed);
    Ok((out, ResponseKey(reply)))
}

/// The size class a plaintext of `len` bytes (plus its 4-byte length) is padded to.
pub fn class(len: usize) -> usize {
    (len + 4).next_power_of_two().max(MIN_CLASS)
}

fn pad(plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(class(plaintext.len()));
    out.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
    out.extend_from_slice(plaintext);
    out.resize(class(plaintext.len()), 0);
    out
}

fn unpad(padded: &[u8]) -> Result<Vec<u8>> {
    if padded.len() < 4 {
        return Err(Error::Envelope("padding"));
    }
    let len = u32::from_le_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4 + len > padded.len() || padded.len() != class(len) {
        return Err(Error::Envelope("padding"));
    }
    Ok(padded[4..4 + len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_request_and_its_reply_round_trip() {
        let server = KemSecret::from_seed(&[7; 64]);
        let ek = server.public();
        assert_eq!(ek.len(), KEM_KEY_BYTES);
        let (envelope, response_key) = seal(&ek, b"hello", [1; 32]).unwrap();
        assert_eq!(envelope.len(), 1 + KEY_ID_BYTES + KEM_CIPHERTEXT_BYTES + MIN_CLASS + 16);
        assert_eq!(envelope_key_id(&envelope), Some(key_id(&ek)));
        let (plain, reply_key) = server.open(&envelope).unwrap();
        assert_eq!(plain, b"hello");
        let sealed_reply = reply_key.seal(&[5u8; 3000]);
        assert_eq!(sealed_reply.len(), 4096 + 16, "padded to its class");
        assert_eq!(response_key.open(&sealed_reply).unwrap(), vec![5u8; 3000]);

        // tampering anywhere fails
        let mut bad = envelope.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(server.open(&bad).is_err());
        let mut bad_ct = envelope.clone();
        bad_ct[20] ^= 1;
        assert!(server.open(&bad_ct).is_err());
        // another server can't open it
        assert!(KemSecret::from_seed(&[8; 64]).open(&envelope).is_err());
        // two requests with fresh randomness share nothing
        let (other, _) = seal(&ek, b"hello", [2; 32]).unwrap();
        assert_ne!(other[9..9 + KEM_CIPHERTEXT_BYTES], envelope[9..9 + KEM_CIPHERTEXT_BYTES]);
    }
}
