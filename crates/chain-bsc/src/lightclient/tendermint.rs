//! `0x64`: a Beacon Chain (Tendermint 0.32) header checked against the consensus state the
//! bridge trusts, and the consensus state it leads to (tendermint-rs-parlia's
//! `lite/light_client.rs`).
//!
//! Input: payload length (32-byte word) ‖ consensus state length (32-byte word) ‖ consensus state
//! ‖ the light block, amino, length-delimited. The consensus state is the chain id (32 bytes, NUL
//! padded) ‖ height (8) ‖ app hash (32) ‖ current validator set hash (32) ‖ the next validators'
//! ed25519 keys (32) and voting powers (8). Output: 1 in the first byte if the validator set
//! changed ‖ zeros ‖ the new consensus state's length (8, ending a 32-byte word) ‖ the new state.

use std::collections::HashSet;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use super::*;

const META: usize = 32;
const CHAIN_ID_LENGTH: usize = 32;
const HEIGHT_LENGTH: usize = 8;
const APP_HASH_LENGTH: usize = 32;
const VALIDATOR_SET_HASH_LENGTH: usize = 32;
const VALIDATOR_PUBKEY_LENGTH: usize = 32;
const VALIDATOR_VOTING_POWER_LENGTH: usize = 8;
const MAX_CONSENSUS_STATE_LENGTH: usize = 32 * (128 - 1);
const PRECOMMIT: i32 = 2;

/// Amino's prefix for a registered `tendermint/PubKeyEd25519`: the 4 bytes after the first 3
/// non-zero bytes of the name's SHA-256, zero bytes skipped.
fn ed25519_prefix() -> [u8; 4] {
    let digest = sha256(b"tendermint/PubKeyEd25519");
    let nonzero: Vec<u8> = digest.iter().copied().filter(|b| *b != 0).collect();
    nonzero[3..7].try_into().expect("enough non-zero bytes")
}

#[derive(Clone, Debug, Default)]
struct Timestamp {
    seconds: i64,
    nanos: i32,
}

impl Timestamp {
    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(buf);
        let mut t = Self::default();
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => t.seconds = varint_field(&mut r, wire)? as i64,
                2 => t.nanos = varint_field(&mut r, wire)? as i32,
                _ => r.skip(wire)?,
            }
        }
        Ok(t)
    }

    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        put_varint_field(&mut buf, 1, self.seconds as u64);
        // (an int32 is sign-extended)
        put_varint_field(&mut buf, 2, i64::from(self.nanos) as u64);
        buf
    }
}

#[derive(Clone, Debug, Default)]
struct PartSetHeader {
    total: u32,
    hash: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
struct BlockId {
    hash: Vec<u8>,
    part_set_header: Option<PartSetHeader>,
}

impl BlockId {
    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(buf);
        let mut id = Self::default();
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => id.hash = bytes_field(&mut r, wire)?.to_vec(),
                2 => {
                    let mut p = Reader::new(bytes_field(&mut r, wire)?);
                    let mut part = PartSetHeader::default();
                    while let Some((field, wire)) = p.key()? {
                        match field {
                            1 => part.total = varint_field(&mut p, wire)? as u32,
                            2 => part.hash = bytes_field(&mut p, wire)?.to_vec(),
                            _ => p.skip(wire)?,
                        }
                    }
                    id.part_set_header = Some(part);
                }
                _ => r.skip(wire)?,
            }
        }
        Ok(id)
    }

    /// As a header field: hash, then the part set header (total, then hash).
    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        put_bytes_field(&mut buf, 1, &self.hash);
        if let Some(part) = &self.part_set_header {
            let mut body = Vec::new();
            put_varint_field(&mut body, 1, u64::from(part.total));
            put_bytes_field(&mut body, 2, &part.hash);
            put_message_field(&mut buf, 2, &body);
        }
        buf
    }
}

#[derive(Clone, Debug, Default)]
struct Header {
    version: Option<(u64, u64)>,
    chain_id: String,
    height: i64,
    time: Option<Timestamp>,
    num_txs: i64,
    total_txs: i64,
    last_block_id: Option<BlockId>,
    /// Fields 8 to 16: last commit, data, validators, next validators, consensus, app, last
    /// results and evidence hashes, and the proposer's address.
    hashes: [Vec<u8>; 9],
}

impl Header {
    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(buf);
        let mut h = Self::default();
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => {
                    let mut v = Reader::new(bytes_field(&mut r, wire)?);
                    let (mut block, mut app) = (0, 0);
                    while let Some((field, wire)) = v.key()? {
                        match field {
                            1 => block = varint_field(&mut v, wire)?,
                            2 => app = varint_field(&mut v, wire)?,
                            _ => v.skip(wire)?,
                        }
                    }
                    h.version = Some((block, app));
                }
                2 => h.chain_id = string_field(&mut r, wire)?,
                3 => h.height = varint_field(&mut r, wire)? as i64,
                4 => h.time = Some(Timestamp::decode(bytes_field(&mut r, wire)?)?),
                5 => h.num_txs = varint_field(&mut r, wire)? as i64,
                6 => h.total_txs = varint_field(&mut r, wire)? as i64,
                7 => h.last_block_id = Some(BlockId::decode(bytes_field(&mut r, wire)?)?),
                8..=16 => h.hashes[field as usize - 8] = bytes_field(&mut r, wire)?.to_vec(),
                _ => r.skip(wire)?,
            }
        }
        Ok(h)
    }

    fn validators_hash(&self) -> &[u8] {
        &self.hashes[2]
    }

    fn next_validators_hash(&self) -> &[u8] {
        &self.hashes[3]
    }

    fn app_hash(&self) -> &[u8] {
        &self.hashes[5]
    }

    /// The header's hash: the simple tree of its fields, each as amino encodes it bare (a
    /// scalar's encoding without its key; an empty string or byte string as nothing; a zero
    /// transaction count as `0x00`).
    fn hash(&self) -> Result<Hash, Fail> {
        let scalar = |value: u64| {
            let mut buf = Vec::new();
            put_varint_field(&mut buf, 1, value);
            if buf.is_empty() { buf } else { buf[1..].to_vec() }
        };
        let count = |value: i64| {
            let bare = scalar(value as u64);
            if bare.is_empty() { vec![0] } else { bare }
        };
        let bytes = |value: &[u8]| {
            let mut buf = Vec::new();
            put_bytes_field(&mut buf, 1, value);
            if buf.is_empty() { buf } else { buf[1..].to_vec() }
        };
        let (block, app) = self.version.ok_or("the header has no version")?;
        let mut version = Vec::new();
        put_varint_field(&mut version, 1, block);
        put_varint_field(&mut version, 2, app);
        let mut fields = Vec::with_capacity(16);
        fields.push(version);
        fields.push(bytes(self.chain_id.as_bytes()));
        fields.push(scalar(self.height as u64));
        fields.push(self.time.as_ref().ok_or("the header has no time")?.encode());
        fields.push(count(self.num_txs));
        fields.push(count(self.total_txs));
        fields.push(self.last_block_id.as_ref().ok_or("the header has no last block id")?.encode());
        for hash in &self.hashes {
            fields.push(bytes(hash));
        }
        Ok(simple_hash(&fields))
    }
}

#[derive(Clone, Debug, Default)]
struct CommitSig {
    vote_type: i32,
    height: i64,
    round: i32,
    timestamp: Option<Timestamp>,
    validator_address: Vec<u8>,
    signature: Vec<u8>,
}

impl CommitSig {
    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(buf);
        let mut s = Self::default();
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => s.vote_type = varint_field(&mut r, wire)? as i32,
                2 => s.height = varint_field(&mut r, wire)? as i64,
                3 => s.round = varint_field(&mut r, wire)? as i32,
                4 => drop(BlockId::decode(bytes_field(&mut r, wire)?)?),
                5 => s.timestamp = Some(Timestamp::decode(bytes_field(&mut r, wire)?)?),
                6 => s.validator_address = bytes_field(&mut r, wire)?.to_vec(),
                7 => drop(varint_field(&mut r, wire)?),
                8 => s.signature = bytes_field(&mut r, wire)?.to_vec(),
                _ => r.skip(wire)?,
            }
        }
        Ok(s)
    }
}

#[derive(Clone, Debug, Default)]
struct Commit {
    block_id: Option<BlockId>,
    signatures: Vec<CommitSig>,
}

#[derive(Clone, Debug, Default)]
struct Validator {
    address: Vec<u8>,
    pub_key: Vec<u8>,
    voting_power: u64,
}

impl Validator {
    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(buf);
        let mut v = Self::default();
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => v.address = bytes_field(&mut r, wire)?.to_vec(),
                // The registered key: its length, the 4-byte prefix and the key's own length
                // skipped (prost-amino's `merge_with_prefix` skips 5 bytes) before the key.
                2 => {
                    expect(wire, BYTES)?;
                    if r.buf.len() < 5 {
                        return Err("buffer underflow");
                    }
                    r.buf = &r.buf[5..];
                    v.pub_key = r.bytes()?.to_vec();
                }
                3 => v.voting_power = varint_field(&mut r, wire)?,
                4 => drop(varint_field(&mut r, wire)?),
                _ => r.skip(wire)?,
            }
        }
        Ok(v)
    }

    /// What a validator set hashes: the key (registered) and the voting power.
    fn hash_bytes(pub_key: &[u8], voting_power: u64) -> Vec<u8> {
        let prefix = ed25519_prefix();
        let mut buf = Vec::with_capacity(48);
        if !pub_key.is_empty() {
            put_key(&mut buf, 1, BYTES);
            put_varint(&mut buf, (pub_key.len() + prefix.len() + 1) as u64);
            buf.extend_from_slice(&prefix);
            put_varint(&mut buf, pub_key.len() as u64);
            buf.extend_from_slice(pub_key);
        }
        put_varint_field(&mut buf, 2, voting_power);
        buf
    }
}

fn validators_hash<'a>(validators: impl IntoIterator<Item = (&'a [u8], u64)>) -> Hash {
    let items: Vec<Vec<u8>> = validators.into_iter().map(|(key, power)| Validator::hash_bytes(key, power)).collect();
    simple_hash(&items)
}

fn decode_validator_set(buf: &[u8]) -> Result<Vec<Validator>, Fail> {
    let mut r = Reader::new(buf);
    let mut validators = Vec::new();
    while let Some((field, wire)) = r.key()? {
        match field {
            1 => validators.push(Validator::decode(bytes_field(&mut r, wire)?)?),
            2 => drop(Validator::decode(bytes_field(&mut r, wire)?)?),
            3 => drop(varint_field(&mut r, wire)?),
            _ => r.skip(wire)?,
        }
    }
    Ok(validators)
}

#[derive(Clone, Debug, Default)]
struct LightBlock {
    header: Option<Header>,
    commit: Option<Commit>,
    validator_set: Option<Vec<Validator>>,
    next_validator_set: Option<Vec<Validator>>,
}

impl LightBlock {
    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::length_delimited(buf)?;
        let mut block = Self::default();
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => {
                    let mut s = Reader::new(bytes_field(&mut r, wire)?);
                    while let Some((field, wire)) = s.key()? {
                        match field {
                            1 => block.header = Some(Header::decode(bytes_field(&mut s, wire)?)?),
                            2 => {
                                let mut c = Reader::new(bytes_field(&mut s, wire)?);
                                let mut commit = Commit::default();
                                while let Some((field, wire)) = c.key()? {
                                    match field {
                                        1 => commit.block_id = Some(BlockId::decode(bytes_field(&mut c, wire)?)?),
                                        2 => commit.signatures.push(CommitSig::decode(bytes_field(&mut c, wire)?)?),
                                        _ => c.skip(wire)?,
                                    }
                                }
                                block.commit = Some(commit);
                            }
                            _ => s.skip(wire)?,
                        }
                    }
                }
                2 => block.validator_set = Some(decode_validator_set(bytes_field(&mut r, wire)?)?),
                3 => block.next_validator_set = Some(decode_validator_set(bytes_field(&mut r, wire)?)?),
                _ => r.skip(wire)?,
            }
        }
        Ok(block)
    }
}

struct ConsensusState {
    chain_id: String,
    height: u64,
    app_hash: Vec<u8>,
    cur_validator_set_hash: Vec<u8>,
    /// Keys and voting powers.
    next_validator_set: Vec<(Vec<u8>, u64)>,
}

impl ConsensusState {
    fn decode(input: &[u8]) -> Result<Self, Fail> {
        let minimum = CHAIN_ID_LENGTH + HEIGHT_LENGTH + APP_HASH_LENGTH + VALIDATOR_SET_HASH_LENGTH;
        let single = VALIDATOR_PUBKEY_LENGTH + VALIDATOR_VOTING_POWER_LENGTH;
        if input.len() <= minimum || !(input.len() - minimum).is_multiple_of(single) {
            return Err("unexpected payload size");
        }
        let chain_id = String::from_utf8_lossy(trim_nul(&input[..CHAIN_ID_LENGTH])).into_owned();
        let mut pos = CHAIN_ID_LENGTH;
        let height = u64::from_be_bytes(input[pos..pos + HEIGHT_LENGTH].try_into().expect("8 bytes"));
        pos += HEIGHT_LENGTH;
        let app_hash = input[pos..pos + APP_HASH_LENGTH].to_vec();
        pos += APP_HASH_LENGTH;
        let cur_validator_set_hash = input[pos..pos + VALIDATOR_SET_HASH_LENGTH].to_vec();
        pos += VALIDATOR_SET_HASH_LENGTH;
        let next_validator_set = input[pos..]
            .chunks_exact(single)
            .map(|v| {
                let power = u64::from_be_bytes(v[VALIDATOR_PUBKEY_LENGTH..].try_into().expect("8 bytes"));
                (v[..VALIDATOR_PUBKEY_LENGTH].to_vec(), power)
            })
            .collect();
        Ok(Self { chain_id, height, app_hash, cur_validator_set_hash, next_validator_set })
    }

    fn encode(&self) -> Result<Vec<u8>, Fail> {
        let size = CHAIN_ID_LENGTH
            + HEIGHT_LENGTH
            + APP_HASH_LENGTH
            + VALIDATOR_SET_HASH_LENGTH
            + self.next_validator_set.len() * (VALIDATOR_PUBKEY_LENGTH + VALIDATOR_VOTING_POWER_LENGTH);
        if size > MAX_CONSENSUS_STATE_LENGTH {
            return Err("too many validators,consensus state bytes should not exceed");
        }
        if self.chain_id.len() > CHAIN_ID_LENGTH {
            return Err("chainID length should be no more than 32");
        }
        let mut out = Vec::with_capacity(size);
        let mut chain_id = [0u8; CHAIN_ID_LENGTH];
        chain_id[..self.chain_id.len()].copy_from_slice(self.chain_id.as_bytes());
        out.extend_from_slice(&chain_id);
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.app_hash);
        out.extend_from_slice(&self.cur_validator_set_hash);
        for (key, power) in &self.next_validator_set {
            if key.len() != VALIDATOR_PUBKEY_LENGTH {
                return Err("a validator key isn't 32 bytes");
            }
            out.extend_from_slice(key);
            out.extend_from_slice(&power.to_be_bytes());
        }
        Ok(out)
    }
}

/// A precommit's sign bytes: its canonical vote over the commit's block, length-delimited.
fn sign_bytes(sig: &CommitSig, chain_id: &str, commit: &Commit) -> Result<Vec<u8>, Fail> {
    let block_id = commit.block_id.as_ref().ok_or("the commit has no block id")?;
    let part = block_id.part_set_header.as_ref().ok_or("the commit's block id has no part set header")?;
    if block_id.hash.len() != 32 || part.hash.len() != 32 {
        return Err("the commit's block id isn't 32-byte hashes");
    }
    let mut part_body = Vec::new();
    put_bytes_field(&mut part_body, 1, &part.hash);
    put_varint_field(&mut part_body, 2, u64::from(part.total));
    let mut block_body = Vec::new();
    put_bytes_field(&mut block_body, 1, &block_id.hash);
    put_message_field(&mut block_body, 2, &part_body);

    let mut body = Vec::new();
    put_varint_field(&mut body, 1, i64::from(sig.vote_type) as u64);
    if sig.height != 0 {
        put_key(&mut body, 2, FIXED64);
        body.extend_from_slice(&sig.height.to_le_bytes());
    }
    let round = i64::from(sig.round);
    if round != 0 {
        put_key(&mut body, 3, FIXED64);
        body.extend_from_slice(&round.to_le_bytes());
    }
    put_message_field(&mut body, 4, &block_body);
    if let Some(time) = &sig.timestamp {
        put_message_field(&mut body, 5, &time.encode());
    }
    put_bytes_field(&mut body, 6, chain_id.as_bytes());
    let mut out = Vec::with_capacity(body.len() + 2);
    put_varint(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    Ok(out)
}

/// More than two thirds of `validators`' power signed the header's commit (each validator once).
fn sufficient_overlap(header: &Header, commit: &Commit, validators: &[(Vec<u8>, u64)]) -> Result<(), Fail> {
    let mut tallied: u128 = 0;
    let mut seen = HashSet::new();
    for sig in &commit.signatures {
        if sig.vote_type != PRECOMMIT {
            continue;
        }
        let vote = sign_bytes(sig, &header.chain_id, commit)?;
        if sig.validator_address.len() != 20 {
            return Err("a validator address isn't 20 bytes");
        }
        if !seen.insert(sig.validator_address.clone()) {
            return Err("Duplicate Validator");
        }
        let Some((key, power)) = validators.iter().find(|(key, _)| sha256(key)[..20] == sig.validator_address[..])
        else {
            continue;
        };
        let Ok(key) = <[u8; 32]>::try_from(key.as_slice()) else { continue };
        let Ok(key) = VerifyingKey::from_bytes(&key) else { continue };
        let Ok(signature) = Signature::from_slice(&sig.signature) else { continue };
        if key.verify(&vote, &signature).is_err() {
            continue;
        }
        tallied += u128::from(*power);
    }
    let total: u128 = validators.iter().map(|(_, power)| u128::from(*power)).sum();
    if tallied * 3 <= total * 2 {
        return Err("No enough voting power");
    }
    Ok(())
}

/// The precompile's work: the new consensus state's output, or why the header is refused.
pub fn execute(input: &[u8]) -> Result<Vec<u8>, Fail> {
    if input.len() <= META {
        return Err("invalid input");
    }
    let payload = word_u64(&input[..META]);
    if input.len() as u64 != payload.wrapping_add(META as u64) {
        return Err("invalid input size");
    }
    let input = &input[META..];
    if input.len() < 32 {
        return Err("invalid consensus length");
    }
    let cs_len = usize::try_from(word_u64(&input[..32])).map_err(|_| "invalid consensus length")?;
    if input.len() <= 32usize.saturating_add(cs_len) {
        return Err("invalid consensus length");
    }
    let cs = ConsensusState::decode(&input[32..32 + cs_len])?;
    let block = LightBlock::decode(&input[32 + cs_len..])?;

    let header = block.header.as_ref().ok_or("the light block has no header")?;
    let commit = block.commit.as_ref().ok_or("the light block has no commit")?;
    let validator_set = block.validator_set.as_ref().ok_or("the light block has no validator set")?;
    let next_validator_set = block.next_validator_set.as_ref().ok_or("the light block has no next validator set")?;
    let as_pairs =
        |set: &[Validator]| -> Vec<(Vec<u8>, u64)> { set.iter().map(|v| (v.pub_key.clone(), v.voting_power)).collect() };
    let hash_of = |set: &[(Vec<u8>, u64)]| validators_hash(set.iter().map(|(k, p)| (k.as_slice(), *p)));

    if header.validators_hash() != hash_of(&as_pairs(validator_set)) {
        return Err("invalid validators_hash");
    }
    if header.next_validators_hash() != hash_of(&as_pairs(next_validator_set)) {
        return Err("invalid next_validators_hash");
    }
    let block_hash = &commit.block_id.as_ref().ok_or("the commit has no block id")?.hash;
    if header.hash()?[..] != block_hash[..] {
        return Err("InvalidCommitValue");
    }
    if commit.signatures.len() != validator_set.len() {
        return Err("pre-commit length doesn't match validator length");
    }
    for sig in &commit.signatures {
        if !sig.validator_address.is_empty() && !validator_set.iter().any(|v| v.address == sig.validator_address) {
            return Err("Found a faulty signer not present in the validator set ");
        }
    }

    let untrusted_height = header.height as u64;
    let trusted_next = cs.height.wrapping_add(1);
    if untrusted_height == trusted_next {
        if header.validators_hash() != hash_of(&cs.next_validator_set) {
            return Err("Invalid NextValidatorSet");
        }
    } else if untrusted_height < trusted_next {
        return Err("Non Increasing Height");
    } else {
        sufficient_overlap(header, commit, &cs.next_validator_set)?;
    }
    sufficient_overlap(header, commit, &as_pairs(validator_set))?;

    let new_cs = ConsensusState {
        chain_id: cs.chain_id.clone(),
        height: untrusted_height,
        app_hash: header.app_hash().to_vec(),
        cur_validator_set_hash: header.validators_hash().to_vec(),
        next_validator_set: as_pairs(next_validator_set),
    };
    let changed = new_cs.cur_validator_set_hash != cs.cur_validator_set_hash
        || hash_of(&new_cs.next_validator_set) != hash_of(&cs.next_validator_set);
    let cs_bytes = new_cs.encode()?;
    let mut out = vec![0u8; 32];
    out[0] = u8::from(changed);
    out[24..32].copy_from_slice(&(cs_bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(&cs_bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ed25519_prefix_is_amino_s() {
        assert_eq!(ed25519_prefix(), [0x16, 0x24, 0xde, 0x64]);
    }

    /// tendermint-rs-parlia's vectors: Binance Chain (Nile testnet and Ganges) headers.
    #[test]
    fn beacon_chain_headers_verify() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/lightclient-vectors.json")).unwrap();
        for vector in vectors["tendermint"].as_array().unwrap() {
            let input = alloy_primitives::hex::decode(vector["input"].as_str().unwrap()).unwrap();
            let output = execute(&input).unwrap_or_else(|e| panic!("{}: {e}", vector["name"]));
            assert_eq!(alloy_primitives::hex::encode(&output), vector["output"].as_str().unwrap(), "{}", vector["name"]);
            // Trusting a later height than the header's: refused.
            let mut tampered = input.clone();
            let height = META + 32 + CHAIN_ID_LENGTH;
            tampered[height..height + 8].copy_from_slice(&(u64::MAX - 1).to_be_bytes());
            assert_eq!(execute(&tampered), Err("Non Increasing Height"), "{}", vector["name"]);
        }
    }
}
