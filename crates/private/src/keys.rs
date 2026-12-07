//! megarpc's private-endpoint keys: the ML-KEM-768 keys requests are sealed to and the ML-DSA-65
//! key that signs what clients pin. Generated from the OS's randomness and kept in the private
//! data directory (owner-only on Unix).
//!
//! The ML-KEM key rotates: a fresh random key each period, the previous one still opened for one
//! more period (requests sealed just before a rotation), and older ones deleted, so traffic
//! recorded now can't be opened with keys taken later. The signing key is long-lived: clients pin
//! it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use megarpc_private_proto::envelope::{KemSecret, ReplyKey, envelope_key_id, key_id};
use megarpc_private_proto::signed::Signer;
use parking_lot::RwLock;

use crate::{Error, Result};

pub struct ServerKeys {
    pub kem: KemKeys,
    /// Shared with each chain's tables, which sign their layouts and roots.
    pub signer: Arc<Signer>,
}

impl std::fmt::Debug for ServerKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerKeys(..)")
    }
}

/// Fresh randomness from the OS.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("the OS's randomness");
    out
}

fn keys_err(path: &Path, e: impl std::fmt::Display) -> Error {
    Error::Keys(format!("{}: {e}", path.display()))
}

/// The seed in `path`, made on first use.
fn seed<const N: usize>(path: &Path) -> Result<[u8; N]> {
    if let Ok(bytes) = std::fs::read(path) {
        return bytes.try_into().map_err(|_| keys_err(path, format!("not {N} bytes")));
    }
    let fresh: [u8; N] = random();
    std::fs::write(path, fresh).map_err(|e| keys_err(path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| keys_err(path, e))?;
    }
    Ok(fresh)
}

impl ServerKeys {
    /// The keys under `dir` (made on first use), the ML-KEM key rotating every `kem_rotation_secs`.
    pub fn load_or_create(dir: &Path, kem_rotation_secs: u64, now: u64) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| keys_err(dir, e))?;
        let sign: [u8; 32] = seed(&dir.join("signing.seed"))?;
        let kem =
            KemKeys { dir: dir.to_owned(), rotation_secs: kem_rotation_secs.max(60), keys: RwLock::new(Vec::new()) };
        kem.rotate(now)?;
        Ok(Self { kem, signer: Arc::new(Signer::from_seed(&sign)) })
    }
}

/// The rotating ML-KEM keys: the current period's and the previous one's.
pub struct KemKeys {
    dir: PathBuf,
    rotation_secs: u64,
    /// (period, key), oldest first.
    keys: RwLock<Vec<(u64, KemSecret)>>,
}

impl std::fmt::Debug for KemKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemKeys").field("rotation_secs", &self.rotation_secs).finish_non_exhaustive()
    }
}

impl KemKeys {
    fn path(&self, period: u64) -> PathBuf {
        self.dir.join(format!("kem-{period}.seed"))
    }

    /// Makes the current period's key (if it isn't yet), keeps the previous period's, deletes
    /// older ones. Whether the current key changed.
    pub fn rotate(&self, now: u64) -> Result<bool> {
        let current = now / self.rotation_secs;
        let mut keys = self.keys.write();
        if keys.last().is_some_and(|(p, _)| *p == current) {
            return Ok(false);
        }
        let previous = current.checked_sub(1);
        keys.retain(|(p, _)| Some(*p) == previous);
        if let Some(previous) = previous
            && keys.is_empty()
            && self.path(previous).exists()
        {
            keys.push((previous, KemSecret::from_seed(&seed(&self.path(previous))?)));
        }
        keys.push((current, KemSecret::from_seed(&seed(&self.path(current))?)));
        // older keys go, so what they sealed can't be opened again
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let period = name
                    .to_str()
                    .and_then(|n| n.strip_prefix("kem-"))
                    .and_then(|n| n.strip_suffix(".seed"))
                    .and_then(|n| n.parse::<u64>().ok());
                let stale = match period {
                    Some(p) => p < previous.unwrap_or(current) && p != current,
                    // a key from before rotation
                    None => name.to_str() == Some("kem.seed"),
                };
                if stale {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        Ok(true)
    }

    /// The current key's public half and the unix second clients should fetch the next one by.
    pub fn current(&self) -> (Vec<u8>, u64) {
        let keys = self.keys.read();
        let (period, key) = keys.last().expect("a current key");
        (key.public(), (period + 1) * self.rotation_secs)
    }

    /// Opens a request sealed to the current or the previous key.
    pub fn open(&self, envelope: &[u8]) -> Result<(Vec<u8>, ReplyKey)> {
        let id = envelope_key_id(envelope).ok_or(Error::BadRequest("not an envelope"))?;
        let keys = self.keys.read();
        let (_, key) = keys.iter().find(|(_, k)| key_id(&k.public()) == id).ok_or(Error::UnknownKey)?;
        Ok(key.open(envelope)?)
    }
}

#[cfg(test)]
mod tests {
    use megarpc_private_proto::envelope::seal;

    use super::*;

    #[test]
    fn keys_rotate_and_old_ones_go() {
        let dir = tempfile::tempdir().unwrap();
        let day = 86_400;
        let keys = ServerKeys::load_or_create(dir.path(), day, 10 * day + 5).unwrap();
        let (first, valid_until) = keys.kem.current();
        assert_eq!(valid_until, 11 * day);
        let (sealed, _) = seal(&first, b"hi", [1; 32]).unwrap();
        assert_eq!(keys.kem.open(&sealed).unwrap().0, b"hi");
        // the same period: the same key, after a restart too
        assert!(!keys.kem.rotate(10 * day + 100).unwrap());
        let again = ServerKeys::load_or_create(dir.path(), day, 10 * day + 200).unwrap();
        assert_eq!(again.kem.current().0, first);
        // the next period: a new key, the old one still opens
        assert!(keys.kem.rotate(11 * day).unwrap());
        let (second, _) = keys.kem.current();
        assert_ne!(second, first);
        assert_eq!(keys.kem.open(&sealed).unwrap().0, b"hi");
        // two periods on: the first key is gone, from memory and disk
        assert!(keys.kem.rotate(12 * day).unwrap());
        assert!(matches!(keys.kem.open(&sealed), Err(Error::UnknownKey)));
        assert!(!dir.path().join("kem-10.seed").exists());
        assert!(dir.path().join("kem-11.seed").exists() && dir.path().join("kem-12.seed").exists());
    }
}
