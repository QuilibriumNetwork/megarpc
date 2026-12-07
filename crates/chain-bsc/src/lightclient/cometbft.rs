//! `0x67`: a Greenfield (CometBFT) light block checked against the consensus state the BSC side
//! trusts, and the state it leads to: reth-bsc v0.1.4-hotfix's `evm/precompiles/cometbft.rs`
//! (MIT), on bnb-chain's greenfield-cometbft-rs (rev 1282547, Apache-2.0): its protobuf types,
//! the domain conversions' checks, the validator set's order and hash (Greenfield's validators
//! carry a BLS key and a relayer address), and the light-client verifier's vote tally, whose
//! signatures are checked by ZIP-215's rules (ed25519-consensus there, ed25519-zebra here).
//!
//! As in reth-bsc, the block's header isn't hashed: only the commit's votes are checked, over
//! the commit's block id, against the trusted and the block's own validators.
//!
//! Input: consensus state length (32-byte word) ‖ consensus state ‖ the light block (protobuf).
//! The consensus state is the chain id (32 bytes, NUL padded) ‖ height (8) ‖ next validator set
//! hash (32) ‖ validators: ed25519 key (32), voting power (8), relayer address (20), relayer BLS
//! key (48). Output: 1 in the first byte if the validator set changed (from Hertz) ‖ zeros ‖ the
//! new state's length (8, ending a 32-byte word) ‖ the new state.

use std::collections::{BTreeSet, HashMap};

use super::*;

const CHAIN_ID_LENGTH: usize = 32;
const HEIGHT_LENGTH: usize = 8;
const VALIDATOR_SET_HASH_LENGTH: usize = 32;
const PUBKEY: usize = 32;
const POWER: usize = 8;
const RELAYER: usize = 20;
const BLS: usize = 48;
const SINGLE: usize = PUBKEY + POWER + RELAYER + BLS;
const MAX_CONSENSUS_STATE_LENGTH: usize = CHAIN_ID_LENGTH + HEIGHT_LENGTH + VALIDATOR_SET_HASH_LENGTH + 99 * SINGLE;
const MAX_TOTAL_VOTING_POWER: u64 = (i64::MAX / 8) as u64;
/// 0001-01-01T00:00:00Z, the zero time an absent signature may carry.
const ZERO_TIME_SECONDS: i64 = -62_135_596_800;
/// 9999-12-31T23:59:59Z.
const MAX_TIME_SECONDS: i64 = 253_402_300_799;

const ABSENT: i32 = 1;
const COMMIT: i32 = 2;
const NIL: i32 = 3;

/// Which of the precompile's versions runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// From Luban: the validator set never reported changed.
    BeforeHertz,
    Hertz,
    /// Duplicate validators refused, 16 gas an input byte.
    Pasteur,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Validator {
    address: [u8; 20],
    pub_key: [u8; 32],
    power: u64,
    bls_key: [u8; 48],
    relayer: [u8; 20],
}

impl Validator {
    /// The `SimpleValidator` a set hashes: the key (`PublicKey`'s ed25519 case), the power, the
    /// BLS key and the relayer address.
    fn hash_bytes(&self) -> Vec<u8> {
        let mut key = Vec::with_capacity(34);
        put_bytes_field(&mut key, 1, &self.pub_key);
        let mut buf = Vec::with_capacity(120);
        put_message_field(&mut buf, 1, &key);
        put_varint_field(&mut buf, 2, self.power);
        put_bytes_field(&mut buf, 3, &self.bls_key);
        put_bytes_field(&mut buf, 4, &self.relayer);
        buf
    }
}

/// A validator set as cometbft-rs holds it: the strongest first, then by address.
#[derive(Clone, Debug)]
struct ValidatorSet(Vec<Validator>);

impl ValidatorSet {
    fn new(mut validators: Vec<Validator>) -> Result<Self, Fail> {
        let total = validators.iter().fold(0u64, |total, v| total.saturating_add(v.power));
        if total > MAX_TOTAL_VOTING_POWER {
            return Err("total voting power overflow");
        }
        validators.sort_by(|a, b| b.power.cmp(&a.power).then_with(|| a.address.cmp(&b.address)));
        Ok(Self(validators))
    }

    fn hash(&self) -> Hash {
        let items: Vec<Vec<u8>> = self.0.iter().map(Validator::hash_bytes).collect();
        simple_hash(&items)
    }

    fn total_power(&self) -> u64 {
        self.0.iter().map(|v| v.power).sum()
    }

    fn by_address(&self, address: &[u8; 20]) -> Option<&Validator> {
        self.0.iter().find(|v| &v.address == address)
    }

    /// Pasteur's uniqueness: addresses and keys, and the BLS keys and relayer addresses that are
    /// set (not all zero).
    fn check_unique(&self) -> Result<(), Fail> {
        fn unique<'a>(values: impl Iterator<Item = &'a [u8]>, ignore_zero: bool, what: Fail) -> Result<(), Fail> {
            let mut seen = HashMap::new();
            for value in values {
                if ignore_zero && value.iter().all(|b| *b == 0) {
                    continue;
                }
                if seen.insert(value, ()).is_some() {
                    return Err(what);
                }
            }
            Ok(())
        }
        unique(self.0.iter().map(|v| &v.address[..]), false, "duplicate validator address")?;
        unique(self.0.iter().map(|v| &v.pub_key[..]), false, "duplicate validator pubkey")?;
        unique(self.0.iter().map(|v| &v.bls_key[..]), true, "duplicate validator bls key")?;
        unique(self.0.iter().map(|v| &v.relayer[..]), true, "duplicate validator relayer address")
    }
}

fn fixed<const N: usize>(bytes: &[u8], what: Fail) -> Result<[u8; N], Fail> {
    bytes.try_into().map_err(|_| what)
}

/// A `google.protobuf.Timestamp`, checked as cometbft's `Time` checks it (years 1 to 9999).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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

    fn validate(self) -> Result<Self, Fail> {
        if !(0..=999_999_999).contains(&self.nanos) {
            return Err("timestamp nanos out of range");
        }
        if !(ZERO_TIME_SECONDS..=MAX_TIME_SECONDS).contains(&self.seconds) {
            return Err("date out of range");
        }
        Ok(self)
    }

    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        put_varint_field(&mut buf, 1, self.seconds as u64);
        put_varint_field(&mut buf, 2, i64::from(self.nanos) as u64);
        buf
    }
}

/// A hash field: empty (none) or 32 bytes.
fn hash_field(bytes: &[u8]) -> Result<Vec<u8>, Fail> {
    if bytes.is_empty() || bytes.len() == 32 { Ok(bytes.to_vec()) } else { Err("invalid hash size") }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BlockId {
    hash: Vec<u8>,
    total: u32,
    part_hash: Vec<u8>,
}

impl BlockId {
    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(buf);
        let (mut hash, mut part) = (Vec::new(), None);
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => hash = bytes_field(&mut r, wire)?.to_vec(),
                2 => {
                    let mut p = Reader::new(bytes_field(&mut r, wire)?);
                    let (mut total, mut part_hash) = (0u32, Vec::new());
                    while let Some((field, wire)) = p.key()? {
                        match field {
                            1 => total = varint_field(&mut p, wire)? as u32,
                            2 => part_hash = bytes_field(&mut p, wire)?.to_vec(),
                            _ => p.skip(wire)?,
                        }
                    }
                    part = Some((total, part_hash));
                }
                _ => r.skip(wire)?,
            }
        }
        let (total, part_hash) = part.ok_or("part_set_header is None")?;
        Ok(Self { hash: hash_field(&hash)?, total, part_hash: hash_field(&part_hash)? })
    }

    /// As a canonical vote's block id.
    fn encode_canonical(&self) -> Vec<u8> {
        let mut part = Vec::new();
        put_varint_field(&mut part, 1, u64::from(self.total));
        put_bytes_field(&mut part, 2, &self.part_hash);
        let mut buf = Vec::new();
        put_bytes_field(&mut buf, 1, &self.hash);
        put_message_field(&mut buf, 2, &part);
        buf
    }
}

#[derive(Clone, Debug)]
enum CommitSig {
    Absent,
    Commit { address: [u8; 20], timestamp: Timestamp, signature: [u8; 64] },
    Nil { address: [u8; 20], timestamp: Timestamp, signature: [u8; 64] },
}

impl CommitSig {
    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(buf);
        let (mut flag, mut address, mut timestamp, mut signature) = (0i32, Vec::new(), None, Vec::new());
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => flag = varint_field(&mut r, wire)? as i32,
                2 => address = bytes_field(&mut r, wire)?.to_vec(),
                3 => timestamp = Some(Timestamp::decode(bytes_field(&mut r, wire)?)?),
                4 => signature = bytes_field(&mut r, wire)?.to_vec(),
                _ => r.skip(wire)?,
            }
        }
        match flag {
            ABSENT => {
                if timestamp.is_some_and(|t| t.nanos != 0 || t.seconds != ZERO_TIME_SECONDS) {
                    return Err("absent commitsig has non-zero timestamp");
                }
                if !signature.is_empty() {
                    return Err("expected empty signature for absent commitsig");
                }
                Ok(Self::Absent)
            }
            COMMIT | NIL => {
                if signature.is_empty() {
                    return Err("a commitsig has no signature");
                }
                if address.is_empty() {
                    return Err("invalid validator address");
                }
                let timestamp = timestamp.ok_or("missing timestamp")?.validate()?;
                let address = fixed(&address, "invalid account id length")?;
                let signature = fixed(&signature, "invalid signature length")?;
                Ok(if flag == COMMIT {
                    Self::Commit { address, timestamp, signature }
                } else {
                    Self::Nil { address, timestamp, signature }
                })
            }
            _ => Err("invalid block id flag"),
        }
    }
}

#[derive(Clone, Debug)]
struct SignedHeader {
    chain_id: String,
    height: u64,
    validators_hash: Vec<u8>,
    next_validators_hash: Vec<u8>,
    commit_height: u64,
    commit_round: u32,
    commit_block_id: BlockId,
    signatures: Vec<CommitSig>,
}

fn decode_header(buf: &[u8]) -> Result<(String, u64, Vec<u8>, Vec<u8>), Fail> {
    let mut r = Reader::new(buf);
    let mut version = false;
    let mut chain_id = String::new();
    let mut height = 0i64;
    let mut time = None;
    let mut last_block_id = None;
    let mut hashes: [Vec<u8>; 9] = Default::default();
    while let Some((field, wire)) = r.key()? {
        match field {
            1 => {
                let mut v = Reader::new(bytes_field(&mut r, wire)?);
                while let Some((field, wire)) = v.key()? {
                    match field {
                        1 | 2 => drop(varint_field(&mut v, wire)?),
                        _ => v.skip(wire)?,
                    }
                }
                version = true;
            }
            2 => chain_id = string_field(&mut r, wire)?,
            3 => height = varint_field(&mut r, wire)? as i64,
            4 => time = Some(Timestamp::decode(bytes_field(&mut r, wire)?)?),
            5 => last_block_id = Some(BlockId::decode(bytes_field(&mut r, wire)?)?),
            6..=14 => hashes[field as usize - 6] = bytes_field(&mut r, wire)?.to_vec(),
            _ => r.skip(wire)?,
        }
    }
    // (cometbft-rs's `Header` conversion, field by field)
    let last_block_id = last_block_id.filter(|id| *id != BlockId::default());
    let [last_commit, data, validators, next_validators, consensus, _app, last_results, evidence, proposer] = hashes;
    for hash in [&last_commit, &last_results] {
        hash_field(hash)?;
    }
    let height = u64::try_from(height).map_err(|_| "negative height")?;
    if last_block_id.is_some() && height == 1 {
        return Err("invalid first header");
    }
    if !version {
        return Err("missing version");
    }
    if chain_id.is_empty() || chain_id.len() > 50 {
        return Err("chain id length");
    }
    if !chain_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err("chain id charset");
    }
    time.ok_or("missing timestamp")?.validate()?;
    for hash in [&data, &validators, &next_validators, &consensus, &evidence] {
        hash_field(hash)?;
    }
    if proposer.len() != 20 {
        return Err("invalid account id length");
    }
    Ok((chain_id, height, validators, next_validators))
}

fn decode_signed_header(buf: &[u8]) -> Result<SignedHeader, Fail> {
    let mut r = Reader::new(buf);
    let (mut header, mut commit) = (None, None);
    while let Some((field, wire)) = r.key()? {
        match field {
            1 => header = Some(bytes_field(&mut r, wire)?),
            2 => commit = Some(bytes_field(&mut r, wire)?),
            _ => r.skip(wire)?,
        }
    }
    let (chain_id, height, validators_hash, next_validators_hash) =
        decode_header(header.ok_or("invalid signed header")?)?;

    let mut c = Reader::new(commit.ok_or("invalid signed header")?);
    let (mut commit_height, mut round, mut block_id, mut raw_signatures) = (0i64, 0i32, None, Vec::new());
    while let Some((field, wire)) = c.key()? {
        match field {
            1 => commit_height = varint_field(&mut c, wire)? as i64,
            2 => round = varint_field(&mut c, wire)? as i32,
            3 => block_id = Some(bytes_field(&mut c, wire)?),
            4 => raw_signatures.push(bytes_field(&mut c, wire)?),
            _ => c.skip(wire)?,
        }
    }
    let signatures = raw_signatures.into_iter().map(CommitSig::decode).collect::<Result<Vec<_>, _>>()?;
    let commit_height = u64::try_from(commit_height).map_err(|_| "negative height")?;
    let commit_round = u32::try_from(round).map_err(|_| "negative round")?;
    let commit_block_id = BlockId::decode(block_id.ok_or("missing block id")?)?;
    if height != commit_height {
        return Err("invalid signed header");
    }
    Ok(SignedHeader {
        chain_id,
        height,
        validators_hash,
        next_validators_hash,
        commit_height,
        commit_round,
        commit_block_id,
        signatures,
    })
}

fn decode_validator(buf: &[u8]) -> Result<Validator, Fail> {
    let mut r = Reader::new(buf);
    let (mut address, mut key, mut power, mut bls, mut relayer) = (Vec::new(), None, 0i64, Vec::new(), Vec::new());
    while let Some((field, wire)) = r.key()? {
        match field {
            1 => address = bytes_field(&mut r, wire)?.to_vec(),
            2 => {
                // `PublicKey`: a oneof, its last case wins.
                let mut k = Reader::new(bytes_field(&mut r, wire)?);
                let mut sum = None;
                while let Some((field, wire)) = k.key()? {
                    match field {
                        1 => sum = Some(Ok(bytes_field(&mut k, wire)?.to_vec())),
                        2..=4 => sum = Some(Err(bytes_field(&mut k, wire).map(drop)?)),
                        _ => k.skip(wire)?,
                    }
                }
                key = Some(sum);
            }
            3 => power = varint_field(&mut r, wire)? as i64,
            4 => drop(varint_field(&mut r, wire)?),
            5 => bls = bytes_field(&mut r, wire)?.to_vec(),
            6 => relayer = bytes_field(&mut r, wire)?.to_vec(),
            _ => r.skip(wire)?,
        }
    }
    let address = fixed(&address, "invalid account id length")?;
    let pub_key = match key.ok_or("missing public key")? {
        None => return Err("empty sum"),
        Some(Ok(key)) => fixed(&key, "invalid ed25519 key length")?,
        Some(Err(())) => return Err("not an ed25519 key"),
    };
    let power = u64::try_from(power).map_err(|_| "negative power")?;
    Ok(Validator {
        address,
        pub_key,
        power,
        bls_key: fixed(&bls, "invalid account id length")?,
        relayer: fixed(&relayer, "invalid account id length")?,
    })
}

fn decode_validator_set(buf: &[u8]) -> Result<ValidatorSet, Fail> {
    let mut r = Reader::new(buf);
    let (mut validators, mut total) = (Vec::new(), 0i64);
    while let Some((field, wire)) = r.key()? {
        match field {
            1 => validators.push(decode_validator(bytes_field(&mut r, wire)?)?),
            2 => {
                decode_validator(bytes_field(&mut r, wire)?)?;
            }
            3 => total = varint_field(&mut r, wire)? as i64,
            _ => r.skip(wire)?,
        }
    }
    let set = ValidatorSet::new(validators)?;
    if total != 0 {
        let given = u64::try_from(total).map_err(|_| "negative power")?;
        if given != set.total_power() {
            return Err("total voting power mismatch");
        }
    }
    Ok(set)
}

/// The light block: its signed header, and its validators (also taken as its next ones).
fn decode_light_block(buf: &[u8]) -> Result<(SignedHeader, ValidatorSet), Fail> {
    let mut r = Reader::new(buf);
    let (mut signed_header, mut validator_set) = (None, None);
    while let Some((field, wire)) = r.key()? {
        match field {
            1 => signed_header = Some(bytes_field(&mut r, wire)?),
            2 => validator_set = Some(bytes_field(&mut r, wire)?),
            _ => r.skip(wire)?,
        }
    }
    // (the whole message decodes before either part converts)
    let signed_header = decode_signed_header(signed_header.ok_or("invalid input")?)?;
    let validators = decode_validator_set(validator_set.ok_or("invalid input")?)?;
    Ok((signed_header, validators))
}

/// A precommit's sign bytes: its canonical vote, length-delimited.
fn sign_bytes(header: &SignedHeader, block_id: Option<&BlockId>, timestamp: &Timestamp) -> Vec<u8> {
    let mut body = Vec::with_capacity(160);
    put_varint_field(&mut body, 1, 2);
    if header.commit_height != 0 {
        put_key(&mut body, 2, FIXED64);
        body.extend_from_slice(&header.commit_height.to_le_bytes());
    }
    if header.commit_round != 0 {
        put_key(&mut body, 3, FIXED64);
        body.extend_from_slice(&u64::from(header.commit_round).to_le_bytes());
    }
    if let Some(id) = block_id.filter(|id| **id != BlockId::default()) {
        put_message_field(&mut body, 4, &id.encode_canonical());
    }
    put_message_field(&mut body, 5, &timestamp.encode());
    put_bytes_field(&mut body, 6, header.chain_id.as_bytes());
    let mut out = Vec::with_capacity(body.len() + 2);
    put_varint(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}

/// The light-client verifier's `voting_power_in` and `check_enough_trust`: the commit's
/// non-absent votes (each validator once), those of validators in `validators` checked (a bad
/// signature fails it), the committed ones' power tallied until more than `numerator /
/// denominator` of the set's.
fn enough_trust(header: &SignedHeader, validators: &ValidatorSet, numerator: u64, denominator: u64) -> Result<(), Fail> {
    let total = validators.total_power();
    let mut tallied = 0u64;
    let mut seen = BTreeSet::new();
    let enough = |tallied: u64| u128::from(tallied) * u128::from(denominator) > u128::from(total) * u128::from(numerator);
    for sig in &header.signatures {
        let (address, timestamp, signature, block_id, committed) = match sig {
            CommitSig::Absent => continue,
            CommitSig::Commit { address, timestamp, signature } => {
                (address, timestamp, signature, Some(&header.commit_block_id), true)
            }
            CommitSig::Nil { address, timestamp, signature } => (address, timestamp, signature, None, false),
        };
        if !seen.insert(*address) {
            return Err("duplicate validator");
        }
        let Some(validator) = validators.by_address(address) else { continue };
        let vote = sign_bytes(header, block_id, timestamp);
        let key = ed25519_zebra::VerificationKey::try_from(validator.pub_key).map_err(|_| "invalid signature")?;
        key.verify(&ed25519_zebra::Signature::from_bytes(signature), &vote).map_err(|_| "invalid signature")?;
        if committed {
            tallied += validator.power;
        }
        if enough(tallied) {
            break;
        }
    }
    if enough(tallied) { Ok(()) } else { Err("not enough trust") }
}

struct ConsensusState {
    chain_id: String,
    height: u64,
    next_validator_set_hash: Vec<u8>,
    validators: ValidatorSet,
}

impl ConsensusState {
    fn decode(input: &[u8], unique: bool) -> Result<Self, Fail> {
        let minimum = CHAIN_ID_LENGTH + HEIGHT_LENGTH + VALIDATOR_SET_HASH_LENGTH;
        if input.len() <= minimum || !(input.len() - minimum).is_multiple_of(SINGLE) {
            return Err("invalid input");
        }
        if input.len() > MAX_CONSENSUS_STATE_LENGTH {
            return Err("invalid input");
        }
        let chain_id = String::from_utf8_lossy(&input[..CHAIN_ID_LENGTH]).trim_end_matches('\0').to_owned();
        let height = u64::from_be_bytes(input[CHAIN_ID_LENGTH..CHAIN_ID_LENGTH + HEIGHT_LENGTH].try_into().expect("8"));
        let next_validator_set_hash = input[CHAIN_ID_LENGTH + HEIGHT_LENGTH..minimum].to_vec();
        let validators = input[minimum..]
            .as_chunks::<SINGLE>()
            .0
            .iter()
            .map(|v| {
                let pub_key: [u8; 32] = v[..PUBKEY].try_into().expect("32");
                let mut address = [0u8; 20];
                address.copy_from_slice(&sha256(&pub_key)[..20]);
                // (the power is taken as a `u32`)
                let power = u64::from_be_bytes(v[PUBKEY..PUBKEY + POWER].try_into().expect("8")) as u32;
                Validator {
                    address,
                    pub_key,
                    power: u64::from(power),
                    relayer: v[PUBKEY + POWER..PUBKEY + POWER + RELAYER].try_into().expect("20"),
                    bls_key: v[PUBKEY + POWER + RELAYER..].try_into().expect("48"),
                }
            })
            .collect();
        let state = Self { chain_id, height, next_validator_set_hash, validators: ValidatorSet::new(validators)? };
        if unique {
            state.validators.check_unique()?;
        }
        Ok(state)
    }

    /// Takes the block, saying whether the validator set changed.
    fn apply(&mut self, header: &SignedHeader, validators: ValidatorSet) -> Result<bool, Fail> {
        if header.height <= self.height {
            return Err("invalid input");
        }
        if header.chain_id != self.chain_id {
            return Err("invalid input");
        }
        if self.height + 1 == header.height {
            if self.next_validator_set_hash != header.validators_hash {
                return Err("CometBFT apply block failed");
            }
            enough_trust(header, &validators, 2, 3).map_err(|_| "CometBFT apply block failed")?;
        } else {
            enough_trust(header, &self.validators, 1, 3).map_err(|_| "CometBFT apply block failed")?;
            enough_trust(header, &validators, 2, 3).map_err(|_| "CometBFT apply block failed")?;
        }
        let changed = self.validators.hash()[..] != header.validators_hash[..];
        self.height = header.height;
        self.next_validator_set_hash = header.next_validators_hash.clone();
        self.validators = validators;
        Ok(changed)
    }

    fn encode(&self) -> Result<Vec<u8>, Fail> {
        let size = CHAIN_ID_LENGTH + HEIGHT_LENGTH + VALIDATOR_SET_HASH_LENGTH + self.validators.0.len() * SINGLE;
        if size > MAX_CONSENSUS_STATE_LENGTH || self.chain_id.len() > CHAIN_ID_LENGTH {
            return Err("CometBFT encode consensus state failed");
        }
        if self.next_validator_set_hash.len() != VALIDATOR_SET_HASH_LENGTH {
            return Err("CometBFT encode consensus state failed");
        }
        let mut out = Vec::with_capacity(size);
        let mut chain_id = [0u8; CHAIN_ID_LENGTH];
        chain_id[..self.chain_id.len()].copy_from_slice(self.chain_id.as_bytes());
        out.extend_from_slice(&chain_id);
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.next_validator_set_hash);
        for v in &self.validators.0 {
            out.extend_from_slice(&v.pub_key);
            out.extend_from_slice(&v.power.to_be_bytes());
            out.extend_from_slice(&v.relayer);
            out.extend_from_slice(&v.bls_key);
        }
        Ok(out)
    }
}

/// The gas a call costs.
pub fn cost(input: &[u8], version: Version) -> u64 {
    let per_byte = if version == Version::Pasteur { 16 } else { 0 };
    3_000u64.saturating_add((input.len() as u64).saturating_mul(per_byte))
}

/// The precompile's work: the new consensus state's output, or why the block is refused.
pub fn execute(input: &[u8], version: Version) -> Result<Vec<u8>, Fail> {
    let unique = version == Version::Pasteur;
    if input.len() < 32 {
        return Err("invalid input");
    }
    let cs_len = word_u64(&input[..32]);
    let end = 32u64.checked_add(cs_len).ok_or("invalid input")?;
    if (input.len() as u64) < end {
        return Err("invalid input");
    }
    let end = end as usize;
    let mut state = ConsensusState::decode(&input[32..end], unique)?;
    let (header, validators) = decode_light_block(&input[end..])?;
    if unique {
        validators.check_unique()?;
    }
    let changed = state.apply(&header, validators)? && version != Version::BeforeHertz;
    let bytes = state.encode()?;
    let mut out = vec![0u8; 32];
    out[0] = u8::from(changed);
    out[24..32].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// reth-bsc's vectors: Greenfield testnet light blocks, valid and refused, one of them
    /// changing the validator set.
    #[test]
    fn reth_bsc_s_vectors() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/lightclient-vectors.json")).unwrap();
        for vector in vectors["cometbft"].as_array().unwrap() {
            let name = vector["name"].as_str().unwrap();
            let input = alloy_primitives::hex::decode(vector["input"].as_str().unwrap()).unwrap();
            let version = match vector["version"].as_str() {
                Some("BeforeHertz") => Version::BeforeHertz,
                _ => Version::Hertz,
            };
            let outcome = execute(&input, version);
            if vector["outcome"] == "halt" {
                assert!(outcome.is_err(), "{name}");
                continue;
            }
            let output = outcome.unwrap_or_else(|e| panic!("{name}: {e}"));
            if let Some(expected) = vector["output"].as_str() {
                assert_eq!(alloy_primitives::hex::encode(&output), expected, "{name}");
            }
            if let Some(height) = vector["height"].as_u64() {
                assert_eq!(u64::from_be_bytes(output[64..72].try_into().unwrap()), height, "{name}");
                assert_eq!(output[0] == 1, vector["changed"].as_bool().unwrap(), "{name}");
            }
            // Pasteur's uniqueness doesn't refuse these sets; it charges by the byte.
            assert_eq!(execute(&input, Version::Pasteur), Ok(output), "{name}");
            assert_eq!(cost(&input, Version::Pasteur), 3_000 + 16 * input.len() as u64);
        }
    }

    #[test]
    fn pasteur_refuses_a_repeated_validator() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/lightclient-vectors.json")).unwrap();
        let input = alloy_primitives::hex::decode(vectors["cometbft"][0]["input"].as_str().unwrap()).unwrap();
        // The consensus state's first validator, twice.
        let cs_len = word_u64(&input[..32]) as usize;
        let first = 32 + CHAIN_ID_LENGTH + HEIGHT_LENGTH + VALIDATOR_SET_HASH_LENGTH;
        let mut cs = input[32..32 + cs_len].to_vec();
        cs.extend_from_slice(&input[first..first + SINGLE]);
        let mut doubled = vec![0u8; 32];
        doubled[24..32].copy_from_slice(&(cs.len() as u64).to_be_bytes());
        doubled.extend_from_slice(&cs);
        doubled.extend_from_slice(&input[32 + cs_len..]);
        assert_eq!(execute(&doubled, Version::Pasteur), Err("duplicate validator address"));
        // Before Pasteur the repeat isn't checked (its extra power is the trusted set's).
        assert!(execute(&doubled, Version::Hertz).is_ok());
    }
}
