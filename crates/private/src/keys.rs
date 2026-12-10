//! megarpc's private-endpoint keys: the sntrup761 keys requests are sealed to and the Falcon-512
//! key that signs what clients pin. Generated from the OS's randomness and kept, encoded, in the
//! private data directory (owner-only on Unix).
//!
//! The KEM key rotates: a fresh random key each period, the previous one still opened for one
//! more period (requests sealed just before a rotation), and older ones deleted, so traffic
//! recorded now can't be opened with keys taken later. The signing key is long-lived: clients pin
//! it.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use megarpc_private_proto::envelope::{KemSecret, ReplyKey, envelope_key_id, key_id};
use megarpc_private_proto::signed::{self, Signer};
use parking_lot::RwLock;

use crate::{Error, Result};

/// The signing key's file.
const SIGNING_KEY: &str = "signing.falcon512";
/// The suffix of a KEM key's file (`kem-<period>.sntrup761`).
const KEM_SUFFIX: &str = ".sntrup761";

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

/// Writes a secret to `path` whole (through a temporary file), owner-only on Unix.
fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|e| keys_err(&tmp, e))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| keys_err(&tmp, e))?;
    std::fs::rename(&tmp, path).map_err(|e| keys_err(path, e))
}

/// The secret in `path`, decoded; made by `make` and written there if there's none.
fn load_or_make<T>(
    path: &Path,
    decode: impl FnOnce(&[u8]) -> megarpc_private_proto::Result<T>,
    make: impl FnOnce() -> (T, Vec<u8>),
) -> Result<T> {
    match std::fs::read(path) {
        Ok(bytes) => decode(&bytes).map_err(|e| keys_err(path, e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (key, bytes) = make();
            write_secret(path, &bytes)?;
            Ok(key)
        }
        Err(e) => Err(keys_err(path, e)),
    }
}

impl ServerKeys {
    /// The keys under `dir` (made on first use), the KEM key rotating every `kem_rotation_secs`.
    pub fn load_or_create(dir: &Path, kem_rotation_secs: u64, now: u64) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| keys_err(dir, e))?;
        let signer = load_or_make(
            &dir.join(SIGNING_KEY),
            |key| Signer::from_key(key, random()),
            || {
                let key = signed::generate_key(&random());
                (Signer::from_key(&key, random()).expect("a key just generated decodes"), key)
            },
        )?;
        let kem =
            KemKeys { dir: dir.to_owned(), rotation_secs: kem_rotation_secs.max(60), keys: RwLock::new(Vec::new()) };
        kem.rotate(now)?;
        Ok(Self { kem, signer: Arc::new(signer) })
    }
}

/// The rotating KEM keys: the current period's and the previous one's.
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
        self.dir.join(format!("kem-{period}{KEM_SUFFIX}"))
    }

    fn load(&self, period: u64) -> Result<KemSecret> {
        load_or_make(&self.path(period), KemSecret::from_bytes, || {
            let key = KemSecret::from_seed(&random());
            let bytes = key.to_bytes();
            (key, bytes)
        })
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
            keys.push((previous, self.load(previous)?));
        }
        keys.push((current, self.load(current)?));
        // older keys go, so what they sealed can't be opened again
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str().filter(|n| n.starts_with("kem")) else { continue };
                let period = name
                    .strip_prefix("kem-")
                    .and_then(|n| n.strip_suffix(KEM_SUFFIX))
                    .and_then(|n| n.parse::<u64>().ok());
                let stale = match period {
                    Some(p) => p < previous.unwrap_or(current) && p != current,
                    // anything else is a key of another kind (the ML-KEM keys earlier versions
                    // wrote, `kem.seed` and `kem-<period>.seed`) or a write cut short
                    None => true,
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
    use megarpc_private_proto::signed::{Context, Verifier};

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
        assert_eq!(again.kem.open(&sealed).unwrap().0, b"hi");
        // the next period: a new key, the old one still opens
        assert!(keys.kem.rotate(11 * day).unwrap());
        let (second, _) = keys.kem.current();
        assert_ne!(second, first);
        assert_eq!(keys.kem.open(&sealed).unwrap().0, b"hi");
        // two periods on: the first key is gone, from memory and disk
        assert!(keys.kem.rotate(12 * day).unwrap());
        assert!(matches!(keys.kem.open(&sealed), Err(Error::UnknownKey)));
        assert!(!dir.path().join("kem-10.sntrup761").exists());
        assert!(dir.path().join("kem-11.sntrup761").exists() && dir.path().join("kem-12.sntrup761").exists());
    }

    #[test]
    fn the_signing_key_survives_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let first = ServerKeys::load_or_create(dir.path(), 3600, 0).unwrap();
        let again = ServerKeys::load_or_create(dir.path(), 3600, 0).unwrap();
        assert_eq!(first.signer.verifying_key(), again.signer.verifying_key());
        let signed = again.signer.sign(Context::Roots, &1u64).unwrap();
        assert_eq!(
            Verifier::new(&first.signer.verifying_key()).unwrap().open::<u64>(Context::Roots, &signed).unwrap(),
            1
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(SIGNING_KEY)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // a damaged key stops the endpoint instead of being replaced
        std::fs::write(dir.path().join(SIGNING_KEY), b"short").unwrap();
        assert!(ServerKeys::load_or_create(dir.path(), 3600, 0).is_err());
    }

    #[test]
    fn keys_of_another_kind_are_removed_but_the_old_signing_seed_is_not() {
        let dir = tempfile::tempdir().unwrap();
        for old in ["kem.seed", "kem-0.seed", "kem-1.seed", "kem-1.sntrup761.tmp"] {
            std::fs::write(dir.path().join(old), [7u8; 64]).unwrap();
        }
        std::fs::write(dir.path().join("signing.seed"), [7u8; 32]).unwrap();
        let keys = ServerKeys::load_or_create(dir.path(), 3600, 3600).unwrap();
        let mut names: Vec<String> =
            std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["kem-1.sntrup761", "signing.falcon512", "signing.seed"]);
        let (sealed, _) = seal(&keys.kem.current().0, b"new", [2; 32]).unwrap();
        assert_eq!(keys.kem.open(&sealed).unwrap().0, b"new");
    }
}
