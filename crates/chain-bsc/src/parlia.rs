//! Parlia, BSC's proof-of-staked-authority consensus, as far as executing blocks needs it: the
//! validator set and recent signers (the snapshot), read from headers. Ported from reth-bsc
//! v0.1.4-hotfix's `consensus/parlia/{constants,snapshot,vote,consensus,provider}.rs` (MIT), which
//! follow bsc's `consensus/parlia/`.

use std::collections::{BTreeMap, HashMap};

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, BlockNumber, Bytes, FixedBytes, U256, keccak256};
use alloy_rlp::{RlpDecodable, RlpEncodable};

use crate::chainspec::{BscChain, BscFork};

/// The vanity prefix of every header's extra data.
pub const EXTRA_VANITY_LEN: usize = 32;
/// The seal (an ECDSA signature) ending every header's extra data.
pub const EXTRA_SEAL_LEN: usize = 65;
/// From Luban, the validator count before the validators in an epoch header.
pub const VALIDATOR_NUMBER_SIZE: usize = 1;
pub const VALIDATOR_BYTES_LEN_BEFORE_LUBAN: usize = 20;
/// A consensus address and a BLS vote address.
pub const VALIDATOR_BYTES_LEN_AFTER_LUBAN: usize = 68;
/// From Bohr, the turn length after the validators.
pub const TURN_LENGTH_SIZE: usize = 1;

/// An in-turn block's difficulty.
pub const DIFF_INTURN: U256 = U256::from_limbs([2, 0, 0, 0]);
pub const DIFF_NOTURN: U256 = U256::from_limbs([1, 0, 0, 0]);

pub const DEFAULT_EPOCH_LENGTH: u64 = 200;
pub const LORENTZ_EPOCH_LENGTH: u64 = 500;
pub const MAXWELL_EPOCH_LENGTH: u64 = 1000;
pub const DEFAULT_TURN_LENGTH: u8 = 1;

/// Plato's finality reward: distributed every this many blocks.
pub const FF_REWARD_DISTRIBUTION_INTERVAL: u64 = 200;
pub const COLLECT_ADDITIONAL_VOTES_REWARD_RATIO: usize = 100;

pub type VoteAddress = FixedBytes<48>;
pub type VoteSignature = FixedBytes<96>;

/// What a vote attests: a source and a target block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, RlpEncodable, RlpDecodable)]
pub struct VoteData {
    pub source_number: BlockNumber,
    pub source_hash: B256,
    pub target_number: BlockNumber,
    pub target_hash: B256,
}

/// The validators' aggregated votes a header carries (from Luban).
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct VoteAttestation {
    pub vote_address_set: u64,
    pub agg_signature: VoteSignature,
    pub data: VoteData,
    pub extra: Bytes,
}

/// An epoch header's validators: consensus addresses, and from Luban their vote addresses.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Validators {
    pub consensus: Vec<Address>,
    pub vote: Option<Vec<VoteAddress>>,
}

/// Reading Parlia's fields out of headers.
#[derive(Clone, Debug)]
pub struct Parlia {
    pub chain: BscChain,
}

impl Parlia {
    pub fn new(chain: BscChain) -> Self {
        Self { chain }
    }

    fn luban(&self, header: &Header) -> bool {
        self.chain.is_active(BscFork::Luban, header.number, header.timestamp)
    }

    fn bohr(&self, header: &Header) -> bool {
        self.chain.is_active(BscFork::Bohr, header.number, header.timestamp)
    }

    /// The validator bytes an epoch header carries (`get_validator_bytes_from_header`).
    pub fn validator_bytes(&self, header: &Header, epoch: u64) -> Option<Vec<u8>> {
        let extra = &header.extra_data;
        let len = extra.len();
        if len <= EXTRA_VANITY_LEN + EXTRA_SEAL_LEN {
            return None;
        }
        let is_epoch = header.number.is_multiple_of(epoch);
        if self.luban(header) {
            if !is_epoch {
                return None;
            }
            let count = extra[EXTRA_VANITY_LEN] as usize;
            let start = EXTRA_VANITY_LEN + VALIDATOR_NUMBER_SIZE;
            let end = start + count * VALIDATOR_BYTES_LEN_AFTER_LUBAN;
            let min = end + EXTRA_SEAL_LEN + if self.bohr(header) { TURN_LENGTH_SIZE } else { 0 };
            if count == 0 || len < min {
                return None;
            }
            Some(extra[start..end].to_vec())
        } else {
            if is_epoch && !(len - EXTRA_VANITY_LEN - EXTRA_SEAL_LEN).is_multiple_of(VALIDATOR_BYTES_LEN_BEFORE_LUBAN) {
                return None;
            }
            Some(extra[EXTRA_VANITY_LEN..len - EXTRA_SEAL_LEN].to_vec())
        }
    }

    /// An epoch header's validators (`parse_validators_from_header`).
    pub fn validators(&self, header: &Header, epoch: u64) -> Option<Validators> {
        let bytes = self.validator_bytes(header, epoch).filter(|b| !b.is_empty())?;
        if self.luban(header) {
            let (consensus, vote) = bytes
                .as_chunks::<VALIDATOR_BYTES_LEN_AFTER_LUBAN>()
                .0
                .iter()
                .map(|c| (Address::from_slice(&c[..20]), VoteAddress::from_slice(&c[20..])))
                .unzip();
            Some(Validators { consensus, vote: Some(vote) })
        } else {
            let consensus = bytes.as_chunks::<VALIDATOR_BYTES_LEN_BEFORE_LUBAN>().0.iter().map(|c| Address::from_slice(c)).collect();
            Some(Validators { consensus, vote: None })
        }
    }

    /// From Bohr, an epoch header's turn length.
    pub fn turn_length(&self, header: &Header, epoch: u64) -> Option<u8> {
        if !header.number.is_multiple_of(epoch) || !self.bohr(header) {
            return None;
        }
        let extra = &header.extra_data;
        if extra.len() <= EXTRA_VANITY_LEN + EXTRA_SEAL_LEN {
            return None;
        }
        let count = extra[EXTRA_VANITY_LEN] as usize;
        extra.get(EXTRA_VANITY_LEN + 1 + count * VALIDATOR_BYTES_LEN_AFTER_LUBAN).copied()
    }

    /// From Luban, the vote attestation a header carries.
    pub fn attestation(&self, header: &Header, epoch: u64) -> Option<VoteAttestation> {
        let extra = &header.extra_data;
        let len = extra.len();
        if len <= EXTRA_VANITY_LEN + EXTRA_SEAL_LEN || !self.luban(header) {
            return None;
        }
        let raw = if !header.number.is_multiple_of(epoch) {
            &extra[EXTRA_VANITY_LEN..len - EXTRA_SEAL_LEN]
        } else {
            let count = extra[EXTRA_VANITY_LEN] as usize;
            let mut start = EXTRA_VANITY_LEN + VALIDATOR_NUMBER_SIZE + count * VALIDATOR_BYTES_LEN_AFTER_LUBAN;
            if self.bohr(header) {
                start += TURN_LENGTH_SIZE;
            }
            let end = len - EXTRA_SEAL_LEN;
            if end <= start {
                return None;
            }
            &extra[start..end]
        };
        if raw.is_empty() {
            return None;
        }
        alloy_rlp::Decodable::decode(&mut &raw[..]).ok()
    }

    /// The header's signer, from its seal (`ecrecover` over the seal hash).
    pub fn signer(&self, header: &Header) -> Option<Address> {
        let extra = &header.extra_data;
        if extra.len() < EXTRA_SEAL_LEN {
            return None;
        }
        let seal = &extra[extra.len() - EXTRA_SEAL_LEN..];
        let signature = alloy_primitives::Signature::from_raw(seal).ok()?;
        signature.recover_address_from_prehash(&self.seal_hash(header)).ok()
    }

    /// The hash a header's seal signs: the header without its seal, with the chain id first.
    pub fn seal_hash(&self, header: &Header) -> B256 {
        use alloy_rlp::Encodable;
        let extra = &header.extra_data[..header.extra_data.len() - EXTRA_SEAL_LEN];
        let chain_id = U256::from(self.chain.chain_id);
        let mut fields: Vec<u8> = Vec::new();
        chain_id.encode(&mut fields);
        header.parent_hash.encode(&mut fields);
        header.ommers_hash.encode(&mut fields);
        header.beneficiary.encode(&mut fields);
        header.state_root.encode(&mut fields);
        header.transactions_root.encode(&mut fields);
        header.receipts_root.encode(&mut fields);
        header.logs_bloom.encode(&mut fields);
        header.difficulty.encode(&mut fields);
        U256::from(header.number).encode(&mut fields);
        header.gas_limit.encode(&mut fields);
        header.gas_used.encode(&mut fields);
        header.timestamp.encode(&mut fields);
        extra.encode(&mut fields);
        header.mix_hash.encode(&mut fields);
        header.nonce.encode(&mut fields);
        // The tail only with a zero beacon root (Cancun's headers; `encode_header_with_chain_id`).
        if header.parent_beacon_block_root == Some(B256::ZERO) {
            U256::from(header.base_fee_per_gas.unwrap_or_default()).encode(&mut fields);
            header.withdrawals_root.unwrap_or_default().encode(&mut fields);
            header.blob_gas_used.unwrap_or_default().encode(&mut fields);
            header.excess_blob_gas.unwrap_or_default().encode(&mut fields);
            B256::ZERO.encode(&mut fields);
            if let Some(hash) = header.requests_hash {
                hash.encode(&mut fields);
            }
        }
        let mut out = Vec::with_capacity(fields.len() + 4);
        alloy_rlp::Header { list: true, payload_length: fields.len() }.encode(&mut out);
        out.extend_from_slice(&fields);
        keccak256(out)
    }
}

/// A validator's place in the set.
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub struct ValidatorInfo {
    /// 1-based index in the sorted validators.
    pub index: u64,
    pub vote_addr: VoteAddress,
}

/// The validator set and recent signers after a block (`Snapshot`).
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct Snapshot {
    pub epoch_num: u64,
    pub block_number: BlockNumber,
    pub block_hash: B256,
    /// Sorted ascending.
    pub validators: Vec<Address>,
    pub validators_map: HashMap<Address, ValidatorInfo>,
    /// Block → its signer; an epoch key (`u64::MAX - number / epoch`) marks a set switch from Bohr.
    pub recent_proposers: BTreeMap<BlockNumber, Address>,
    pub vote_data: VoteData,
    pub turn_length: Option<u8>,
}

fn validator_map(validators: &mut [Address], vote_addrs: Option<Vec<VoteAddress>>) -> HashMap<Address, ValidatorInfo> {
    let mut map = HashMap::new();
    match vote_addrs {
        Some(votes) => {
            for (v, vote) in validators.iter().zip(votes) {
                map.insert(*v, ValidatorInfo { index: 0, vote_addr: vote });
            }
            validators.sort();
            for (i, v) in validators.iter().enumerate() {
                if let Some(info) = map.get_mut(v) {
                    info.index = i as u64 + 1;
                }
            }
        }
        None => {
            validators.sort();
            for (i, v) in validators.iter().enumerate() {
                map.insert(*v, ValidatorInfo { index: i as u64 + 1, vote_addr: VoteAddress::ZERO });
            }
        }
    }
    map
}

impl Snapshot {
    pub fn new(
        mut validators: Vec<Address>,
        block_number: BlockNumber,
        block_hash: B256,
        epoch_num: u64,
        vote_addrs: Option<Vec<VoteAddress>>,
    ) -> Self {
        let validators_map = validator_map(&mut validators, vote_addrs);
        Self {
            epoch_num: if epoch_num == 0 { DEFAULT_EPOCH_LENGTH } else { epoch_num },
            block_number,
            block_hash,
            validators,
            validators_map,
            turn_length: Some(DEFAULT_TURN_LENGTH),
            ..Default::default()
        }
    }

    /// Blocks back a validator's recent signing counts against.
    pub fn miner_history_check_len(&self) -> u64 {
        let turn = u64::from(self.turn_length.unwrap_or(1));
        (self.validators.len() / 2 + 1) as u64 * turn - 1
    }

    /// The validator due to sign the next block.
    pub fn inturn_validator(&self) -> Address {
        let turn = u64::from(self.turn_length.unwrap_or(DEFAULT_TURN_LENGTH));
        let next = self.block_number + 1;
        self.validators[(next / turn) as usize % self.validators.len()]
    }

    fn count_recent_proposers(&self) -> HashMap<Address, u8> {
        let left = self.block_number.saturating_sub(self.miner_history_check_len());
        let mut counts = HashMap::new();
        for (&block, &v) in &self.recent_proposers {
            if (self.block_number > self.miner_history_check_len() && block <= left) || v == Address::ZERO {
                continue;
            }
            *counts.entry(v).or_insert(0u8) += 1;
        }
        counts
    }

    /// Whether `validator` signed as many recent blocks as its turn allows.
    pub fn sign_recently(&self, validator: Address) -> bool {
        self.count_recent_proposers()
            .get(&validator)
            .is_some_and(|&times| u64::from(times) >= u64::from(self.turn_length.unwrap_or(1)))
    }

    fn finalized_number(&self) -> BlockNumber {
        self.vote_data.source_number
    }

    fn update_attestation(&mut self, chain: &BscChain, header: &Header, attestation: Option<VoteAttestation>) {
        let Some(att) = attestation else { return };
        if !chain.is_active(BscFork::Fermi, header.number, header.timestamp)
            && (att.data.target_number + 1 != header.number || att.data.target_hash != header.parent_hash)
        {
            return;
        }
        let has_existing = self.vote_data != VoteData::default();
        if has_existing && att.data.source_number + 1 != att.data.target_number {
            self.vote_data.target_number = att.data.target_number;
            self.vote_data.target_hash = att.data.target_hash;
        } else {
            self.vote_data = att.data;
        }
    }

    /// The snapshot after `header` (signed by `validator`), with the validators the epoch's
    /// checkpoint header switches to when it is time (`apply`). `None` for a header that doesn't
    /// follow, or a signer outside the set or over its turn.
    #[allow(clippy::too_many_arguments)]
    pub fn apply(
        &self,
        validator: Address,
        header: &Header,
        mut new_validators: Vec<Address>,
        vote_addrs: Option<Vec<VoteAddress>>,
        attestation: Option<VoteAttestation>,
        turn_length: Option<u8>,
        chain: &BscChain,
    ) -> Option<Self> {
        let number = header.number;
        if self.block_number + 1 != number || self.block_hash != header.parent_hash {
            return None;
        }
        let mut snap = self.clone();
        snap.block_hash = header.hash_slow();
        snap.block_number = number;
        let limit = self.miner_history_check_len() + 1;
        if number >= limit {
            snap.recent_proposers.remove(&(number - limit));
        }
        if !snap.validators.contains(&validator) {
            return None;
        }
        let at = |fork| chain.is_active(fork, number, header.timestamp);
        let bohr = at(BscFork::Bohr);
        if bohr {
            if snap.sign_recently(validator) {
                return None;
            }
        } else if snap.recent_proposers.values().any(|v| *v == validator) {
            return None;
        }
        snap.update_attestation(chain, header, attestation);
        snap.recent_proposers.insert(number, validator);

        let maxwell = at(BscFork::Maxwell);
        if maxwell {
            // BEP-524: signers up to the finalized block are forgotten.
            let finalized = snap.finalized_number();
            snap.recent_proposers.retain(|block, _| *block > finalized);
        }
        let lorentz = at(BscFork::Lorentz);
        let next = number + 1;
        if snap.epoch_num == DEFAULT_EPOCH_LENGTH && lorentz && next.is_multiple_of(LORENTZ_EPOCH_LENGTH) {
            snap.epoch_num = LORENTZ_EPOCH_LENGTH;
        }
        if snap.epoch_num == LORENTZ_EPOCH_LENGTH && maxwell && next.is_multiple_of(MAXWELL_EPOCH_LENGTH) {
            snap.epoch_num = MAXWELL_EPOCH_LENGTH;
        }

        let epoch_key = u64::MAX - number / self.epoch_num;
        if !new_validators.is_empty() && (!bohr || !snap.recent_proposers.contains_key(&epoch_key)) {
            if let Some(tl) = turn_length {
                snap.turn_length = Some(tl);
            }
            if bohr {
                // BEP-404: the signer history clears when the set switches.
                snap.recent_proposers = BTreeMap::from([(epoch_key, Address::ZERO)]);
            } else {
                let old_limit = snap.validators.len() / 2 + 1;
                let new_limit = new_validators.len() / 2 + 1;
                for i in 0..old_limit.saturating_sub(new_limit) {
                    snap.recent_proposers.remove(&(number - new_limit as u64 - i as u64));
                }
            }
            snap.validators_map = validator_map(&mut new_validators, vote_addrs);
            snap.validators = new_validators;
        }
        Some(snap)
    }
}

/// Where snapshots come from: headers by hash, and the snapshots built from them.
pub trait HeaderSource {
    fn header_by_hash(&mut self, hash: B256) -> Option<Header>;
}

/// Builds snapshots header by header from a starting one (`try_rebuild`), keeping each.
#[derive(Debug, Default)]
pub struct SnapshotBuilder {
    snapshots: HashMap<B256, Snapshot>,
}

impl SnapshotBuilder {
    /// Starts from `snapshot` (the state after its block).
    pub fn from(snapshot: Snapshot) -> Self {
        Self { snapshots: HashMap::from([(snapshot.block_hash, snapshot)]) }
    }

    pub fn get(&self, hash: &B256) -> Option<&Snapshot> {
        self.snapshots.get(hash)
    }

    pub fn insert(&mut self, snapshot: Snapshot) {
        self.snapshots.insert(snapshot.block_hash, snapshot);
    }

    /// Whether a snapshot is kept at most `distance` blocks below (or at) `number`.
    pub fn has_within(&self, number: u64, distance: u64) -> bool {
        let floor = number.saturating_sub(distance);
        self.snapshots.values().any(|s| (floor..=number).contains(&s.block_number))
    }

    /// Keeps the snapshots `keep` says to.
    pub fn retain(&mut self, mut keep: impl FnMut(&Snapshot) -> bool) {
        self.snapshots.retain(|_, s| keep(s));
    }

    /// The snapshot after the block `hash`, applying the headers from the latest snapshot known
    /// below it.
    pub fn snapshot(&mut self, parlia: &Parlia, headers: &mut dyn HeaderSource, hash: B256) -> Option<Snapshot> {
        self.snapshot_within(parlia, headers, hash, u64::MAX)
    }

    /// [`Self::snapshot`], walking back at most `depth` headers for a snapshot to start from.
    pub fn snapshot_within(
        &mut self,
        parlia: &Parlia,
        headers: &mut dyn HeaderSource,
        hash: B256,
        depth: u64,
    ) -> Option<Snapshot> {
        let mut pending = Vec::new();
        let mut at = hash;
        let base = loop {
            if let Some(snap) = self.snapshots.get(&at) {
                break snap.clone();
            }
            if pending.len() as u64 >= depth {
                return None;
            }
            let header = headers.header_by_hash(at)?;
            at = header.parent_hash;
            pending.push(header);
        };
        let mut snap = base;
        // Headers by hash for the checkpoint lookups below: the pending ones and earlier.
        let by_hash: HashMap<B256, Header> = pending.iter().map(|h| (h.hash_slow(), h.clone())).collect();
        for header in pending.into_iter().rev() {
            let epoch = snap.epoch_num;
            let check_len = snap.miner_history_check_len();
            let switch = header.number > 0 && header.number % epoch == check_len;
            let (mut validators, mut vote_addrs, mut turn_length) = (Vec::new(), None, None);
            if switch {
                // The epoch's checkpoint header, `check_len` blocks back.
                let mut checkpoint = header.clone();
                for _ in 0..check_len {
                    let parent = checkpoint.parent_hash;
                    checkpoint = by_hash.get(&parent).cloned().or_else(|| headers.header_by_hash(parent))?;
                }
                let parsed = parlia.validators(&checkpoint, epoch)?;
                validators = parsed.consensus;
                vote_addrs = parsed.vote;
                turn_length = parlia.turn_length(&checkpoint, epoch);
            }
            let attestation = parlia.attestation(&header, epoch);
            snap = snap.apply(header.beneficiary, &header, validators, vote_addrs, attestation, turn_length, &parlia.chain)?;
            self.snapshots.insert(snap.block_hash, snap.clone());
        }
        Some(snap)
    }
}
