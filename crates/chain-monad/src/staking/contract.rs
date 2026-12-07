//! The staking contract's methods (`staking_contract.cpp`), ported function by function.

use alloy_primitives::{Address, B256, Bytes, U256, b256};

use super::storage::{
    AddressFlags, Array, ConsensusView, Delegator, Epochs, Failure, KeysPacked, ListNode, MathError, Packed,
    RefCountedAccumulator, Res, StakingState, ValExecution, WithdrawalRequest, vars,
};
use super::{MON, STAKING_CA, StakingError, UNIT_BIAS, flags, limits};
use crate::chainspec::Revision;

// ---- arithmetic (`checked_*`, `calculate_rewards`, `split_commission`) ----

fn checked_mul(x: U256, y: U256) -> Res<U256> {
    x.checked_mul(y).ok_or(MathError::Overflow.into())
}

fn checked_sub(x: U256, y: U256) -> Res<U256> {
    x.checked_sub(y).ok_or(MathError::Underflow.into())
}

fn checked_add(x: U256, y: U256) -> Res<U256> {
    x.checked_add(y).ok_or(MathError::Overflow.into())
}

fn checked_div(x: U256, y: U256) -> Res<U256> {
    x.checked_div(y).ok_or(MathError::DivisionByZero.into())
}

fn checked_mul_div(x: U256, y: U256, z: U256) -> Res<U256> {
    checked_div(checked_mul(x, y)?, z)
}

fn calculate_rewards(stake: U256, current_acc: U256, last_checked_acc: U256) -> Res<U256> {
    checked_mul_div(checked_sub(current_acc, last_checked_acc)?, stake, UNIT_BIAS)
}

fn function_not_payable(value: U256) -> Res<()> {
    if value.is_zero() { Ok(()) } else { Err(StakingError::ValueNonZero.into()) }
}

/// A reward's commission at `rate` (of one MON) and the delegators' rest.
fn split_commission(reward: U256, rate: U256) -> Res<(U256, U256)> {
    let commission = checked_mul_div(reward, rate, MON)?;
    Ok((commission, checked_sub(reward, commission)?))
}

// ---- events ----

fn word_u64(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

fn word_u256(v: U256) -> [u8; 32] {
    v.to_be_bytes::<32>()
}

fn topic_address(a: &Address) -> B256 {
    a.into_word()
}

const VALIDATOR_REWARDED: B256 = b256!("0x3a420a01486b6b28d6ae89c51f5c3bde3e0e74eecbb646a0c481ccba3aae3754");
const VALIDATOR_CREATED: B256 = b256!("0x6f8045cd38e512b8f12f6f02947c632e5f25af03aad132890ecf50015d97c1b2");
const VALIDATOR_STATUS_CHANGED: B256 = b256!("0xc95966754e882e03faffaf164883d98986dda088d09471a35f9e55363daf0c53");
const DELEGATE: B256 = b256!("0xe4d4df1e1827dd28252fd5c3cd7ebccd3da6e0aa31f74c828f3c8542af49d840");
const UNDELEGATE: B256 = b256!("0x3e53c8b91747e1b72a44894db10f2a45fa632b161fdcdd3a17bd6be5482bac62");
const WITHDRAW: B256 = b256!("0x63030e4238e1146c63f38f4ac81b2b23c8be28882e68b03f0887e50d0e9bb18f");
const CLAIM_REWARDS: B256 = b256!("0xcb607e6b63c89c95f6ae24ece9fe0e38a7971aa5ed956254f1df47490921727b");
const COMMISSION_CHANGED: B256 = b256!("0xd1698d3454c5b5384b70aaae33f1704af7c7e055f0c75503ba3146dc28995920");
const EPOCH_CHANGED: B256 = b256!("0x4fae4dbe0ed659e8ce6637e3c273cd8e4d3bf029b9379a9e8b3f3f27dbef809b");

fn data(words: &[[u8; 32]]) -> Bytes {
    words.concat().into()
}

/// The contract over a state, at a revision.
pub struct StakingContract<'s> {
    pub state: &'s mut dyn StakingState,
    pub revision: Revision,
}

impl StakingContract<'_> {
    fn epoch(&mut self) -> Res<u64> {
        u64::load(self.state, vars::EPOCH)
    }

    fn in_epoch_delay_period(&mut self) -> Res<bool> {
        Ok(bool::load_checked(self.state, vars::IN_EPOCH_DELAY_PERIOD)?.is_some())
    }

    fn emit_validator_rewarded(&mut self, val_id: u64, from: &Address, amount: U256) -> Res<()> {
        let epoch = self.epoch()?;
        let topics = vec![VALIDATOR_REWARDED, B256::from(word_u64(val_id)), topic_address(from)];
        self.state.emit(topics, data(&[word_u256(amount), word_u64(epoch)]));
        Ok(())
    }

    fn emit_validator_created(&mut self, val_id: u64, auth: &Address, commission: U256) {
        let topics = vec![VALIDATOR_CREATED, B256::from(word_u64(val_id)), topic_address(auth)];
        self.state.emit(topics, data(&[word_u256(commission)]));
    }

    fn emit_validator_status_changed(&mut self, val_id: u64, flags: u64) {
        self.state.emit(vec![VALIDATOR_STATUS_CHANGED, B256::from(word_u64(val_id))], data(&[word_u64(flags)]));
    }

    fn emit_delegation(&mut self, val_id: u64, delegator: &Address, amount: U256, active_epoch: u64) {
        let topics = vec![DELEGATE, B256::from(word_u64(val_id)), topic_address(delegator)];
        self.state.emit(topics, data(&[word_u256(amount), word_u64(active_epoch)]));
    }

    fn emit_undelegate(&mut self, val_id: u64, delegator: &Address, withdrawal_id: u8, amount: U256, epoch: u64) {
        let topics = vec![UNDELEGATE, B256::from(word_u64(val_id)), topic_address(delegator)];
        self.state.emit(topics, data(&[word_u64(u64::from(withdrawal_id)), word_u256(amount), word_u64(epoch)]));
    }

    fn emit_withdraw(&mut self, val_id: u64, delegator: &Address, withdrawal_id: u8, amount: U256) -> Res<()> {
        let epoch = self.epoch()?;
        let topics = vec![WITHDRAW, B256::from(word_u64(val_id)), topic_address(delegator)];
        self.state.emit(topics, data(&[word_u64(u64::from(withdrawal_id)), word_u256(amount), word_u64(epoch)]));
        Ok(())
    }

    fn emit_claim_rewards(&mut self, val_id: u64, delegator: &Address, amount: U256) -> Res<()> {
        let epoch = self.epoch()?;
        let topics = vec![CLAIM_REWARDS, B256::from(word_u64(val_id)), topic_address(delegator)];
        self.state.emit(topics, data(&[word_u256(amount), word_u64(epoch)]));
        Ok(())
    }

    fn emit_commission_changed(&mut self, val_id: u64, old: U256, new: U256) {
        self.state
            .emit(vec![COMMISSION_CHANGED, B256::from(word_u64(val_id))], data(&[word_u256(old), word_u256(new)]));
    }

    fn emit_epoch_changed(&mut self, old: u64, new: u64) {
        self.state.emit(vec![EPOCH_CHANGED], data(&[word_u64(old), word_u64(new)]));
    }

    fn mint_tokens(&mut self, amount: U256) -> Res<()> {
        self.state.add_balance(&STAKING_CA, amount)
    }

    fn send_tokens(&mut self, to: &Address, amount: U256) -> Res<()> {
        self.state.add_balance(to, amount)?;
        self.state.sub_balance(&STAKING_CA, amount)
    }

    /// The epoch new stake activates in: the next one, or the one after during the delay period.
    fn activation_epoch(&mut self) -> Res<u64> {
        let epoch = self.epoch()?;
        Ok(if self.in_epoch_delay_period()? { epoch + 2 } else { epoch + 1 })
    }

    fn is_epoch_active(&mut self, active_epoch: u64) -> Res<bool> {
        let current = self.epoch()?;
        Ok(active_epoch != 0 && active_epoch <= current)
    }
}

// ---- gas (`*_OP_COST`: each method's fixed price) ----

pub mod cost {
    pub const ADD_VALIDATOR: u64 = 505_125;
    pub const DELEGATE: u64 = 260_850;
    pub const UNDELEGATE: u64 = 147_750;
    pub const WITHDRAW: u64 = 68_675;
    pub const COMPOUND: u64 = 289_325;
    pub const CLAIM_REWARDS: u64 = 155_375;
    pub const CHANGE_COMMISSION: u64 = 39_475;
    pub const EXTERNAL_REWARDS: u64 = 66_575;
    pub const GET_EPOCH: u64 = 200;
    pub const GET_PROPOSER_VAL_ID: u64 = 100;
    pub const GET_VALIDATOR: u64 = 97_200;
    pub const GET_DELEGATOR: u64 = 184_900;
    pub const GET_WITHDRAWAL_REQUEST: u64 = 24_300;
    pub const GET_VALIDATOR_SET: u64 = 814_000;
    pub const LINKED_LIST_GETTER: u64 = 814_000;
    pub const FALLBACK: u64 = 40_000;
}

/// The precompile's methods (`PrecompileSelector`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    AddValidator,
    Delegate,
    Undelegate,
    Compound,
    Withdraw,
    ClaimRewards,
    ChangeCommission,
    ExternalReward,
    GetEpoch,
    GetProposerValId,
    GetValidator,
    GetDelegator,
    GetWithdrawalRequest,
    GetConsensusValidatorSet,
    GetSnapshotValidatorSet,
    GetExecutionValidatorSet,
    GetDelegations,
    GetDelegators,
    Fallback,
}

/// The method `input` calls and its price, with `input` past the selector
/// (`precompile_dispatch`).
pub fn dispatch(input: &[u8], revision: Revision) -> (Method, u64, &[u8]) {
    let Some((selector, rest)) = input.split_first_chunk::<4>() else {
        return (Method::Fallback, cost::FALLBACK, input);
    };
    let (method, price) = match u32::from_be_bytes(*selector) {
        0xf145204c => (Method::AddValidator, cost::ADD_VALIDATOR),
        0x84994fec => (Method::Delegate, cost::DELEGATE),
        0x5cf41514 => (Method::Undelegate, cost::UNDELEGATE),
        0xb34fea67 => (Method::Compound, cost::COMPOUND),
        0xaed2ee73 => (Method::Withdraw, cost::WITHDRAW),
        0xa76e2ca5 => (Method::ClaimRewards, cost::CLAIM_REWARDS),
        0x9bdcc3c8 => (Method::ChangeCommission, cost::CHANGE_COMMISSION),
        0xe4b3303b => (Method::ExternalReward, cost::EXTERNAL_REWARDS),
        0x757991a8 => (Method::GetEpoch, cost::GET_EPOCH),
        0xfbacb0be if revision >= Revision::Five => (Method::GetProposerValId, cost::GET_PROPOSER_VAL_ID),
        0x2b6d639a => (Method::GetValidator, cost::GET_VALIDATOR),
        0x573c1ce0 => (Method::GetDelegator, cost::GET_DELEGATOR),
        0x56fa2045 => (Method::GetWithdrawalRequest, cost::GET_WITHDRAWAL_REQUEST),
        0xfb29b729 => (Method::GetConsensusValidatorSet, cost::GET_VALIDATOR_SET),
        0xde66a368 => (Method::GetSnapshotValidatorSet, cost::GET_VALIDATOR_SET),
        0x7cb074df => (Method::GetExecutionValidatorSet, cost::GET_VALIDATOR_SET),
        0x4fd66050 => (Method::GetDelegations, cost::LINKED_LIST_GETTER),
        0xa0843a26 => (Method::GetDelegators, cost::LINKED_LIST_GETTER),
        _ => (Method::Fallback, cost::FALLBACK),
    };
    (method, price, rest)
}

/// Whether a delegator's next delta can move to the current delta.
fn can_promote_delta(state: &mut dyn StakingState, del: Delegator, epoch: u64) -> Res<bool> {
    Ok(del.delta_epoch(state)? == 0 && del.next_delta_epoch(state)? <= epoch + 1)
}

fn promote_delta(state: &mut dyn StakingState, del: Delegator) -> Res<()> {
    U256::load(state, del.next_delta_stake())?.store(state, del.delta_stake())?;
    U256::clear(state, del.next_delta_stake())?;
    let next = del.next_delta_epoch(state)?;
    del.set_delta_epoch(state, next)?;
    del.set_next_delta_epoch(state, 0)
}

impl StakingContract<'_> {
    fn increment_accumulator_refcount(&mut self, val_id: u64) -> Res<()> {
        let epoch = self.activation_epoch()?;
        let key = vars::accumulated_reward_per_token(epoch, val_id);
        let mut acc = RefCountedAccumulator::load(self.state, key)?;
        acc.refcount += U256::from(1);
        acc.value = U256::load(self.state, vars::val_execution(val_id).accumulated_reward_per_token())?;
        acc.store(self.state, key)
    }

    fn decrement_accumulator_refcount(&mut self, epoch: u64, val_id: u64) -> Res<U256> {
        let key = vars::accumulated_reward_per_token(epoch, val_id);
        let mut acc = RefCountedAccumulator::load(self.state, key)?;
        let value = acc.value;
        if acc.refcount.is_zero() {
            tracing::info!(epoch, val_id, "staking: an accumulator's refcount is 0");
            return Ok(U256::ZERO);
        }
        acc.refcount -= U256::from(1);
        if acc.refcount.is_zero() {
            RefCountedAccumulator::clear(self.state, key)?;
        } else {
            acc.store(self.state, key)?;
        }
        Ok(value)
    }

    fn add_to_valset(&mut self, val_id: u64) -> Res<bool> {
        let key = vars::val_bitset_bucket(val_id);
        let mut set = U256::load(self.state, key)?;
        let mask = U256::from(1) << (val_id & 0xff) as usize;
        let inserted = (set & mask).is_zero();
        set |= mask;
        set.store(self.state, key)?;
        Ok(inserted)
    }

    fn remove_from_valset(&mut self, val_id: u64) -> Res<()> {
        let key = vars::val_bitset_bucket(val_id);
        let set = U256::load(self.state, key)? & !(U256::from(1) << (val_id & 0xff) as usize);
        set.store(self.state, key)
    }

    fn apply_compound(&mut self, val_id: u64, del: Delegator) -> Res<U256> {
        let delta_epoch = del.delta_epoch(self.state)?;
        let epoch_acc = self.decrement_accumulator_refcount(delta_epoch, val_id)?;
        let stake = U256::load(self.state, del.stake())?;
        let delta_stake = U256::load(self.state, del.delta_stake())?;
        let acc = U256::load(self.state, del.accumulated_reward_per_token())?;
        let rewards = calculate_rewards(stake, epoch_acc, acc)?;
        epoch_acc.store(self.state, del.accumulated_reward_per_token())?;
        checked_add(stake, delta_stake)?.store(self.state, del.stake())?;
        promote_delta(self.state, del)?;
        Ok(rewards)
    }

    fn reward_invariant(&mut self, val: ValExecution, rewards: U256) -> Res<()> {
        let unclaimed = U256::load(self.state, val.unclaimed_rewards())?;
        if unclaimed < rewards {
            return Err(StakingError::SolvencyError.into());
        }
        checked_sub(unclaimed, rewards)?.store(self.state, val.unclaimed_rewards())
    }

    fn add_rewards(&mut self, del: Delegator, rewards: U256) -> Res<()> {
        let total = checked_add(U256::load(self.state, del.rewards())?, rewards)?;
        total.store(self.state, del.rewards())
    }

    fn pull_delegator_up_to_date(&mut self, val_id: u64, del: Delegator) -> Res<()> {
        let epoch = self.epoch()?;
        if can_promote_delta(self.state, del, epoch)? {
            promote_delta(self.state, del)?;
        }
        let val = vars::val_execution(val_id);
        let delta_epoch = del.delta_epoch(self.state)?;
        let next_delta_epoch = del.next_delta_epoch(self.state)?;
        let can_compound = self.is_epoch_active(delta_epoch)?;
        let can_compound_boundary = self.is_epoch_active(next_delta_epoch)?;
        if can_compound_boundary {
            if !can_compound {
                return Err(Failure::Fatal("staking compound logic error"));
            }
            let rewards = self.apply_compound(val_id, del)?;
            self.reward_invariant(val, rewards)?;
            self.add_rewards(del, rewards)?;
        }
        if can_compound {
            let rewards = self.apply_compound(val_id, del)?;
            self.reward_invariant(val, rewards)?;
            self.add_rewards(del, rewards)?;
        }
        let stake = U256::load(self.state, del.stake())?;
        if stake.is_zero() {
            return Ok(());
        }
        let val_acc = U256::load(self.state, val.accumulated_reward_per_token())?;
        let del_acc = U256::load(self.state, del.accumulated_reward_per_token())?;
        let rewards = calculate_rewards(stake, val_acc, del_acc)?;
        self.reward_invariant(val, rewards)?;
        self.add_rewards(del, rewards)?;
        val_acc.store(self.state, del.accumulated_reward_per_token())
    }

    fn apply_reward(&mut self, val_id: u64, from: &Address, new_rewards: U256, active_stake: U256) -> Res<()> {
        let reward_acc = checked_mul_div(new_rewards, UNIT_BIAS, active_stake)?;
        let val = vars::val_execution(val_id);
        let acc = checked_add(U256::load(self.state, val.accumulated_reward_per_token())?, reward_acc)?;
        acc.store(self.state, val.accumulated_reward_per_token())?;
        let unclaimed = checked_add(U256::load(self.state, val.unclaimed_rewards())?, new_rewards)?;
        unclaimed.store(self.state, val.unclaimed_rewards())?;
        self.emit_validator_rewarded(val_id, from, new_rewards)
    }

    /// A page of a validator set: whether it's the last, where the next starts, and the ids.
    fn get_valset(&mut self, valset: Array, start_index: u32, limit: u32) -> Res<(bool, u32, Vec<u64>)> {
        let len = valset.length(self.state)?;
        let end = len.min(u64::from(start_index) + u64::from(limit));
        let mut ids = Vec::new();
        let mut i = u64::from(start_index);
        while i < end {
            ids.push(valset.get(self.state, i)?);
            i += 1;
        }
        Ok((end == len, i as u32, ids))
    }
}

// ---- ABI (`abi_decode.hpp`, `abi_encode.hpp`) ----

/// The next 32-byte word's low `N` bytes (`abi_decode_fixed`; the rest isn't checked).
fn decode_fixed<const N: usize>(input: &mut &[u8]) -> Res<[u8; N]> {
    let Some((word, rest)) = input.split_first_chunk::<32>() else { return Err(Failure::Abi("input too short")) };
    *input = rest;
    Ok(word[32 - N..].try_into().expect("N bytes"))
}

fn decode_u64(input: &mut &[u8]) -> Res<u64> {
    Ok(u64::from_be_bytes(decode_fixed::<8>(input)?))
}

fn decode_u32(input: &mut &[u8]) -> Res<u32> {
    Ok(u32::from_be_bytes(decode_fixed::<4>(input)?))
}

fn decode_u8(input: &mut &[u8]) -> Res<u8> {
    Ok(decode_fixed::<1>(input)?[0])
}

fn decode_u256(input: &mut &[u8]) -> Res<U256> {
    Ok(U256::from_be_bytes(decode_fixed::<32>(input)?))
}

fn decode_address(input: &mut &[u8]) -> Res<Address> {
    Ok(Address::from(decode_fixed::<20>(input)?))
}

/// A dynamic `bytes` tail of exactly `N` bytes (`abi_decode_dynamic_bytes_tail`).
fn decode_bytes_tail<const N: usize>(input: &mut &[u8]) -> Res<[u8; N]> {
    let length = decode_u256(input)?;
    if length != U256::from(N) {
        return Err(Failure::Abi("length mismatch"));
    }
    let padded = N.div_ceil(32) * 32;
    if input.len() < padded {
        return Err(Failure::Abi("input too short"));
    }
    let out = input[..N].try_into().expect("N bytes");
    *input = &input[padded..];
    Ok(out)
}

fn ensure_consumed(input: &[u8]) -> Res<()> {
    if input.is_empty() { Ok(()) } else { Err(StakingError::InvalidInput.into()) }
}

/// A tuple encoder: static words in the head, dynamic values' offsets there and data in the tail.
#[derive(Default)]
struct Encoder {
    head: Vec<u8>,
    tail: Vec<u8>,
    unresolved: Vec<(usize, usize)>,
}

impl Encoder {
    fn word(&mut self, word: [u8; 32]) -> &mut Self {
        self.head.extend_from_slice(&word);
        self
    }
    fn u256(&mut self, v: U256) -> &mut Self {
        self.word(word_u256(v))
    }
    fn u64(&mut self, v: u64) -> &mut Self {
        self.word(word_u64(v))
    }
    fn bool(&mut self, v: bool) -> &mut Self {
        self.word(word_u64(u64::from(v)))
    }
    fn address(&mut self, a: &Address) -> &mut Self {
        self.word(a.into_word().0)
    }
    fn dynamic(&mut self, data: Vec<u8>) -> &mut Self {
        self.unresolved.push((self.head.len(), self.tail.len()));
        self.head.extend_from_slice(&[0; 32]);
        self.tail.extend(data);
        self
    }
    fn bytes(&mut self, data: &[u8]) -> &mut Self {
        let mut enc = word_u64(data.len() as u64).to_vec();
        enc.extend_from_slice(data);
        enc.resize(32 + data.len().div_ceil(32) * 32, 0);
        self.dynamic(enc)
    }
    fn u64_array(&mut self, values: &[u64]) -> &mut Self {
        let mut enc = word_u64(values.len() as u64).to_vec();
        for v in values {
            enc.extend_from_slice(&word_u64(*v));
        }
        self.dynamic(enc)
    }
    fn address_array(&mut self, values: &[Address]) -> &mut Self {
        let mut enc = word_u64(values.len() as u64).to_vec();
        for v in values {
            enc.extend_from_slice(&v.into_word().0);
        }
        self.dynamic(enc)
    }
    fn finish(&mut self) -> Bytes {
        let head_len = self.head.len();
        for (at, tail_offset) in std::mem::take(&mut self.unresolved) {
            self.head[at..at + 32].copy_from_slice(&word_u64((head_len + tail_offset) as u64));
        }
        let mut out = std::mem::take(&mut self.head);
        out.append(&mut self.tail);
        out.into()
    }
}

// ---- getters ----

impl StakingContract<'_> {
    fn get_validator(&mut self, mut input: &[u8], value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let val_id = decode_u64(&mut input)?;
        ensure_consumed(input)?;
        let val = vars::val_execution(val_id);
        let (consensus, snapshot) = (vars::consensus_view(val_id), vars::snapshot_view(val_id));
        let af = AddressFlags::load(self.state, val.address_flags())?;
        let keys = KeysPacked::load(self.state, val.keys())?;
        let mut e = Encoder::default();
        e.address(&af.auth_address).u64(af.flags);
        for key in [
            val.stake(),
            val.accumulated_reward_per_token(),
            val.commission(),
            val.unclaimed_rewards(),
            consensus.stake(),
            consensus.commission(),
            snapshot.stake(),
            snapshot.commission(),
        ] {
            e.u256(U256::load(self.state, key)?);
        }
        Ok(e.bytes(&keys.secp).bytes(&keys.bls).finish())
    }

    fn get_delegator(&mut self, mut input: &[u8], value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let val_id = decode_u64(&mut input)?;
        let address = decode_address(&mut input)?;
        ensure_consumed(input)?;
        let del = vars::delegator(val_id, &address);
        self.pull_delegator_up_to_date(val_id, del)?;
        let mut e = Encoder::default();
        for key in
            [del.stake(), del.accumulated_reward_per_token(), del.rewards(), del.delta_stake(), del.next_delta_stake()]
        {
            e.u256(U256::load(self.state, key)?);
        }
        let epochs = Epochs::load(self.state, del.epochs())?;
        Ok(e.u64(epochs.delta_epoch).u64(epochs.next_delta_epoch).finish())
    }

    fn get_valset_page(&mut self, mut input: &[u8], valset: Array) -> Res<Bytes> {
        let start_index = decode_u32(&mut input)?;
        ensure_consumed(input)?;
        if valset.length(self.state)? > u64::from(u32::MAX) {
            return Err(StakingError::InternalError.into());
        }
        let (done, next, ids) = self.get_valset(valset, start_index, limits::ARRAY_PAGINATION)?;
        Ok(Encoder::default().bool(done).u64(u64::from(next)).u64_array(&ids).finish())
    }

    fn get_delegations(&mut self, mut input: &[u8], value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let delegator = decode_address(&mut input)?;
        let start_val_id = decode_u64(&mut input)?;
        ensure_consumed(input)?;
        let limit = limits::linked_list_pagination(self.revision);
        let (done, next, page) = self.validators_for_delegator(&delegator, start_val_id, limit)?;
        Ok(Encoder::default().bool(done).u64(next).u64_array(&page).finish())
    }

    fn get_delegators(&mut self, mut input: &[u8], value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let val_id = decode_u64(&mut input)?;
        let start = decode_address(&mut input)?;
        ensure_consumed(input)?;
        let limit = limits::linked_list_pagination(self.revision);
        let (done, next, page) = self.delegators_for_validator(val_id, &start, limit)?;
        Ok(Encoder::default().bool(done).address(&next).address_array(&page).finish())
    }

    fn get_epoch(&mut self, value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let epoch = self.epoch()?;
        let delay = bool::load(self.state, vars::IN_EPOCH_DELAY_PERIOD)?;
        Ok(Encoder::default().u64(epoch).bool(delay).finish())
    }

    fn get_proposer_val_id(&mut self, value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let id = u64::load(self.state, vars::PROPOSER_VAL_ID)?;
        Ok(Encoder::default().u64(id).finish())
    }

    fn get_withdrawal_request(&mut self, mut input: &[u8], value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let val_id = decode_u64(&mut input)?;
        let delegator = decode_address(&mut input)?;
        let withdrawal_id = decode_u8(&mut input)?;
        ensure_consumed(input)?;
        let request = WithdrawalRequest::load(self.state, vars::withdrawal_request(val_id, &delegator, withdrawal_id))?;
        Ok(Encoder::default().u256(request.amount).u256(request.acc).u64(request.epoch).finish())
    }
}

// ---- keys (`staking/util/secp256k1.hpp`, `bls.hpp`) ----

/// The BLS signature's domain (`BLS_SIGNATURE_DST`).
const BLS_SIGNATURE_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// The address of a secp256k1 key: keccak of its uncompressed coordinates (`address_from_secpkey`).
fn secp_address(key: &secp256k1::PublicKey) -> Address {
    let uncompressed = key.serialize_uncompressed();
    Address::from_slice(&alloy_primitives::keccak256(&uncompressed[1..])[12..])
}

/// The address of a BLS key: keccak of its uncompressed affine encoding (`address_from_bls_key`).
fn bls_address(key: &blst::min_pk::PublicKey) -> Address {
    Address::from_slice(&alloy_primitives::keccak256(key.serialize())[12..])
}

/// Checks `addValidator`'s keys and signatures over `message` as monad does: libsecp256k1's
/// compact signature over the message's BLAKE3, and a min-pk BLS signature (keys and signatures
/// in their subgroups, not infinity).
fn check_keys(
    message: &[u8],
    secp_pubkey: &[u8; 33],
    secp_signature: &[u8; 64],
    bls_pubkey: &[u8; 48],
    bls_signature: &[u8; 96],
) -> Res<(Address, Address)> {
    let secp_key = secp256k1::PublicKey::from_slice(secp_pubkey).map_err(|_| StakingError::InvalidSecpPubkey)?;
    let secp_sig =
        secp256k1::ecdsa::Signature::from_compact(secp_signature).map_err(|_| StakingError::InvalidSecpSignature)?;
    let digest = secp256k1::Message::from_digest(*blake3::hash(message).as_bytes());
    secp_sig.verify(digest, &secp_key).map_err(|_| StakingError::SecpSignatureVerificationFailed)?;
    let bls_key = blst::min_pk::PublicKey::uncompress(bls_pubkey)
        .ok()
        .filter(|k| k.validate().is_ok())
        .ok_or(StakingError::InvalidBlsPubkey)?;
    let bls_sig = blst::min_pk::Signature::uncompress(bls_signature)
        .ok()
        .filter(|s| s.validate(true).is_ok())
        .ok_or(StakingError::InvalidBlsSignature)?;
    if bls_sig.verify(true, message, BLS_SIGNATURE_DST, &[], &bls_key, true) != blst::BLST_ERROR::BLST_SUCCESS {
        return Err(StakingError::BlsSignatureVerificationFailed.into());
    }
    Ok((secp_address(&secp_key), bls_address(&bls_key)))
}

// ---- mutating methods ----

impl StakingContract<'_> {
    fn add_validator(&mut self, mut input: &[u8], value: U256) -> Res<Bytes> {
        const MESSAGE: usize = 33 + 48 + 20 + 32 + 32;
        decode_u256(&mut input)?; // the message's offset
        decode_u256(&mut input)?; // the secp signature's
        decode_u256(&mut input)?; // the BLS signature's
        let message = decode_bytes_tail::<MESSAGE>(&mut input)?;
        let secp_signature = decode_bytes_tail::<64>(&mut input)?;
        let bls_signature = decode_bytes_tail::<96>(&mut input)?;
        ensure_consumed(input)?;
        let secp_pubkey: [u8; 33] = message[..33].try_into().expect("33 bytes");
        let bls_pubkey: [u8; 48] = message[33..81].try_into().expect("48 bytes");
        let auth_address = Address::from_slice(&message[81..101]);
        let signed_stake = U256::from_be_slice(&message[101..133]);
        let commission = U256::from_be_slice(&message[133..165]);
        if signed_stake != value {
            return Err(StakingError::InvalidInput.into());
        }
        if value < limits::MIN_AUTH_ADDRESS_STAKE {
            return Err(StakingError::InsufficientStake.into());
        }
        let (secp_address, bls_address) =
            check_keys(&message, &secp_pubkey, &secp_signature, &bls_pubkey, &bls_signature)?;
        if commission > limits::MAX_COMMISSION {
            return Err(StakingError::CommissionTooHigh.into());
        }
        let (id_key, id_bls_key) = (vars::val_id(&secp_address), vars::val_id_bls(&bls_address));
        if u64::load_checked(self.state, id_key)?.is_some() || u64::load_checked(self.state, id_bls_key)?.is_some() {
            return Err(StakingError::ValidatorExists.into());
        }
        let val_id = u64::load(self.state, vars::LAST_VAL_ID)? + 1;
        val_id.store(self.state, id_key)?;
        val_id.store(self.state, id_bls_key)?;
        val_id.store(self.state, vars::LAST_VAL_ID)?;
        let val = vars::val_execution(val_id);
        KeysPacked { secp: secp_pubkey, bls: bls_pubkey }.store(self.state, val.keys())?;
        AddressFlags { auth_address, flags: flags::STAKE_TOO_LOW }.store(self.state, val.address_flags())?;
        commission.store(self.state, val.commission())?;
        self.emit_validator_created(val_id, &auth_address, commission);
        self.delegate(val_id, value, &auth_address)?;
        Ok(Bytes::from(word_u64(val_id).to_vec()))
    }

    fn delegate(&mut self, val_id: u64, stake: U256, address: &Address) -> Res<()> {
        let val = vars::val_execution(val_id);
        if !val.exists(self.state)? {
            return Err(StakingError::UnknownValidator.into());
        }
        if stake < limits::DUST_THRESHOLD {
            return Err(StakingError::DelegationTooSmall.into());
        }
        let del = vars::delegator(val_id, address);
        self.pull_delegator_up_to_date(val_id, del)?;
        let active_epoch = self.activation_epoch()?;
        let need_future_accumulator = if bool::load(self.state, vars::IN_EPOCH_DELAY_PERIOD)? {
            let need = del.next_delta_epoch(self.state)? == 0;
            checked_add(U256::load(self.state, del.next_delta_stake())?, stake)?
                .store(self.state, del.next_delta_stake())?;
            del.set_next_delta_epoch(self.state, active_epoch)?;
            need
        } else {
            let need = del.delta_epoch(self.state)? == 0;
            checked_add(U256::load(self.state, del.delta_stake())?, stake)?.store(self.state, del.delta_stake())?;
            del.set_delta_epoch(self.state, active_epoch)?;
            need
        };
        if need_future_accumulator {
            self.increment_accumulator_refcount(val_id)?;
        }
        self.emit_delegation(val_id, address, stake, active_epoch);
        let new_val_stake = checked_add(U256::load(self.state, val.stake())?, stake)?;
        new_val_stake.store(self.state, val.stake())?;
        let old_flags = val.flags(self.state)?;
        if new_val_stake >= limits::active_validator_stake(self.revision) {
            val.clear_flag(self.state, flags::STAKE_TOO_LOW)?;
        }
        if val.auth_address(self.state)? == *address
            && del.next_epoch_stake(self.state)? >= limits::MIN_AUTH_ADDRESS_STAKE
        {
            val.clear_flag(self.state, flags::WITHDRAWN)?;
        }
        let new_flags = val.flags(self.state)?;
        if new_flags != old_flags {
            self.emit_validator_status_changed(val_id, new_flags);
        }
        if new_flags == flags::OK && self.add_to_valset(val_id)? {
            Array(vars::VALSET_EXECUTION).push(self.state, val_id)?;
        }
        self.list_insert_delegator(val_id, address)?;
        self.list_insert_validator(address, val_id)
    }

    fn precompile_delegate(&mut self, mut input: &[u8], sender: &Address, value: U256) -> Res<Bytes> {
        let val_id = decode_u64(&mut input)?;
        ensure_consumed(input)?;
        if !value.is_zero() {
            self.delegate(val_id, value, sender)?;
        }
        Ok(Bytes::from(word_u64(1).to_vec()))
    }

    fn undelegate(&mut self, mut input: &[u8], sender: &Address, value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let val_id = decode_u64(&mut input)?;
        let mut amount = decode_u256(&mut input)?;
        let withdrawal_id = decode_u8(&mut input)?;
        ensure_consumed(input)?;
        let ok = Bytes::from(word_u64(1).to_vec());
        if amount.is_zero() {
            return Ok(ok);
        }
        let val = vars::val_execution(val_id);
        if !val.exists(self.state)? {
            return Err(StakingError::UnknownValidator.into());
        }
        let request_key = vars::withdrawal_request(val_id, sender, withdrawal_id);
        if WithdrawalRequest::load_checked(self.state, request_key)?.is_some() {
            return Err(StakingError::WithdrawalIdExists.into());
        }
        let del = vars::delegator(val_id, sender);
        self.pull_delegator_up_to_date(val_id, del)?;
        let mut val_stake = U256::load(self.state, val.stake())?;
        let mut del_stake = U256::load(self.state, del.stake())?;
        if del_stake < amount {
            return Err(StakingError::InsufficientStake.into());
        }
        val_stake = checked_sub(val_stake, amount)?;
        del_stake = checked_sub(del_stake, amount)?;
        if del_stake < limits::DUST_THRESHOLD {
            amount = checked_add(amount, del_stake)?;
            val_stake = checked_sub(val_stake, del_stake)?;
            del_stake = U256::ZERO;
        }
        val_stake.store(self.state, val.stake())?;
        del_stake.store(self.state, del.stake())?;
        let withdrawal_epoch = self.activation_epoch()?;
        let old_flags = val.flags(self.state)?;
        if *sender == val.auth_address(self.state)?
            && del.next_epoch_stake(self.state)? < limits::MIN_AUTH_ADDRESS_STAKE
        {
            val.set_flag(self.state, flags::WITHDRAWN)?;
        }
        if val_stake < limits::active_validator_stake(self.revision) {
            val.set_flag(self.state, flags::STAKE_TOO_LOW)?;
        }
        let new_flags = val.flags(self.state)?;
        if new_flags != old_flags {
            self.emit_validator_status_changed(val_id, new_flags);
        }
        self.emit_undelegate(val_id, sender, withdrawal_id, amount, withdrawal_epoch);
        let acc = U256::load(self.state, del.accumulated_reward_per_token())?;
        WithdrawalRequest { amount, acc, epoch: withdrawal_epoch }.store(self.state, request_key)?;
        self.increment_accumulator_refcount(val_id)?;
        if U256::load(self.state, del.stake())?.is_zero() {
            U256::clear(self.state, del.accumulated_reward_per_token())?;
        }
        if del.next_epoch_stake(self.state)?.is_zero() {
            self.list_remove_delegator(val_id, sender)?;
            self.list_remove_validator(sender, val_id)?;
        }
        Ok(ok)
    }

    fn compound(&mut self, mut input: &[u8], sender: &Address, value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let val_id = decode_u64(&mut input)?;
        ensure_consumed(input)?;
        let del = vars::delegator(val_id, sender);
        self.pull_delegator_up_to_date(val_id, del)?;
        let rewards = U256::load(self.state, del.rewards())?;
        U256::clear(self.state, del.rewards())?;
        if !rewards.is_zero() {
            self.emit_claim_rewards(val_id, sender, rewards)?;
            self.delegate(val_id, rewards, sender)?;
        }
        Ok(Bytes::from(word_u64(1).to_vec()))
    }

    fn withdraw(&mut self, mut input: &[u8], sender: &Address, value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let val_id = decode_u64(&mut input)?;
        let withdrawal_id = decode_u8(&mut input)?;
        ensure_consumed(input)?;
        let key = vars::withdrawal_request(val_id, sender, withdrawal_id);
        let Some(request) = WithdrawalRequest::load_checked(self.state, key)? else {
            return Err(StakingError::UnknownWithdrawalId.into());
        };
        WithdrawalRequest::clear(self.state, key)?;
        if !self.is_epoch_active(request.epoch + limits::WITHDRAWAL_DELAY)? {
            return Err(StakingError::WithdrawalNotReady.into());
        }
        let withdraw_acc = self.decrement_accumulator_refcount(request.epoch, val_id)?;
        let rewards = calculate_rewards(request.amount, withdraw_acc, request.acc)?;
        self.reward_invariant(vars::val_execution(val_id), rewards)?;
        let amount = checked_add(request.amount, rewards)?;
        if self.state.balance(&STAKING_CA)? < amount {
            return Err(Failure::Fatal("withdrawal insolvent"));
        }
        self.send_tokens(sender, amount)?;
        self.emit_withdraw(val_id, sender, withdrawal_id, amount)?;
        Ok(Bytes::from(word_u64(1).to_vec()))
    }
}

impl StakingContract<'_> {
    /// The view consensus uses this epoch: the snapshot during the delay period.
    fn this_epoch_view(&mut self, val_id: u64) -> Res<ConsensusView> {
        Ok(if self.in_epoch_delay_period()? { vars::snapshot_view(val_id) } else { vars::consensus_view(val_id) })
    }

    fn claim_rewards(&mut self, mut input: &[u8], sender: &Address, value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let val_id = decode_u64(&mut input)?;
        ensure_consumed(input)?;
        let del = vars::delegator(val_id, sender);
        self.pull_delegator_up_to_date(val_id, del)?;
        let rewards = U256::load(self.state, del.rewards())?;
        if !rewards.is_zero() {
            self.send_tokens(sender, rewards)?;
            U256::clear(self.state, del.rewards())?;
            self.emit_claim_rewards(val_id, sender, rewards)?;
        }
        Ok(Bytes::from(word_u64(1).to_vec()))
    }

    fn change_commission(&mut self, mut input: &[u8], sender: &Address, value: U256) -> Res<Bytes> {
        function_not_payable(value)?;
        let val_id = decode_u64(&mut input)?;
        let new_commission = decode_u256(&mut input)?;
        ensure_consumed(input)?;
        let val = vars::val_execution(val_id);
        if !val.exists(self.state)? {
            return Err(StakingError::UnknownValidator.into());
        }
        if *sender != val.auth_address(self.state)? {
            return Err(StakingError::RequiresAuthAddress.into());
        }
        if new_commission > limits::MAX_COMMISSION {
            return Err(StakingError::CommissionTooHigh.into());
        }
        let old = U256::load(self.state, val.commission())?;
        if old != new_commission {
            new_commission.store(self.state, val.commission())?;
            self.emit_commission_changed(val_id, old, new_commission);
        }
        Ok(Bytes::from(word_u64(1).to_vec()))
    }

    fn external_reward(&mut self, mut input: &[u8], sender: &Address, value: U256) -> Res<Bytes> {
        let val_id = decode_u64(&mut input)?;
        ensure_consumed(input)?;
        if !vars::val_execution(val_id).exists(self.state)? {
            return Err(StakingError::UnknownValidator.into());
        }
        let view = self.this_epoch_view(val_id)?;
        let active_stake = U256::load(self.state, view.stake())?;
        if active_stake.is_zero() {
            return Err(StakingError::NotInValidatorSet.into());
        }
        if value < limits::MIN_EXTERNAL_REWARD {
            return Err(StakingError::ExternalRewardTooSmall.into());
        }
        if value > limits::MAX_EXTERNAL_REWARD {
            return Err(StakingError::ExternalRewardTooLarge.into());
        }
        self.apply_reward(val_id, sender, value, active_stake)?;
        Ok(Bytes::from(word_u64(1).to_vec()))
    }

    /// `syscall_on_epoch_change(next_epoch)`: refreshes the snapshot validators' accumulators for
    /// the next two epochs, leaves the delay period and moves to the epoch.
    pub fn on_epoch_change(&mut self, mut input: &[u8], value: U256) -> Res<()> {
        if !value.is_zero() {
            return Err(StakingError::ValueNonZero.into());
        }
        let next_epoch = decode_u64(&mut input)?;
        ensure_consumed(input)?;
        let last_epoch = self.epoch()?;
        if next_epoch <= last_epoch {
            tracing::error!(from = last_epoch, to = next_epoch, "staking: invalid epoch change");
            return Err(StakingError::InvalidEpochChange.into());
        }
        self.emit_epoch_changed(last_epoch, next_epoch);
        let valset = Array(vars::VALSET_SNAPSHOT);
        let count = valset.length(self.state)?;
        for i in 0..count {
            let val_id = valset.get(self.state, i)?;
            let val_acc = vars::val_execution(val_id).accumulated_reward_per_token();
            for epoch in [next_epoch, next_epoch + 1] {
                let key = vars::accumulated_reward_per_token(epoch, val_id);
                if let Some(mut acc) = RefCountedAccumulator::load_checked(self.state, key)? {
                    acc.value = U256::load(self.state, val_acc)?;
                    acc.store(self.state, key)?;
                }
            }
        }
        bool::clear(self.state, vars::IN_EPOCH_DELAY_PERIOD)?;
        next_epoch.store(self.state, vars::EPOCH)
    }
}

// ---- linked lists (`LinkedListTrait`) ----

/// One of the two lists threaded through delegations' nodes.
trait List {
    type Ptr: Copy + PartialEq;
    const SENTINEL: Self::Ptr;
    const EMPTY: Self::Ptr;
    /// The node of `ptr` in the list of `self`.
    fn node_key(&self, ptr: Self::Ptr) -> U256;
    fn prev(node: &ListNode) -> Self::Ptr;
    fn next(node: &ListNode) -> Self::Ptr;
    fn set_prev(node: &mut ListNode, ptr: Self::Ptr);
    fn set_next(node: &mut ListNode, ptr: Self::Ptr);
}

/// A validator's delegators (`LinkedListTrait<u64_be, Address>`).
struct DelegatorsOf(u64);

impl List for DelegatorsOf {
    type Ptr = Address;
    const SENTINEL: Address = Address::repeat_byte(0xff);
    const EMPTY: Address = Address::ZERO;
    fn node_key(&self, ptr: Address) -> U256 {
        vars::delegator(self.0, &ptr).list_node()
    }
    fn prev(node: &ListNode) -> Address {
        node.aprev
    }
    fn next(node: &ListNode) -> Address {
        node.anext
    }
    fn set_prev(node: &mut ListNode, ptr: Address) {
        node.aprev = ptr;
    }
    fn set_next(node: &mut ListNode, ptr: Address) {
        node.anext = ptr;
    }
}

/// A delegator's validators (`LinkedListTrait<Address, u64_be>`).
struct ValidatorsOf(Address);

impl List for ValidatorsOf {
    type Ptr = u64;
    const SENTINEL: u64 = u64::MAX;
    const EMPTY: u64 = 0;
    fn node_key(&self, ptr: u64) -> U256 {
        vars::delegator(ptr, &self.0).list_node()
    }
    fn prev(node: &ListNode) -> u64 {
        node.iprev
    }
    fn next(node: &ListNode) -> u64 {
        node.inext
    }
    fn set_prev(node: &mut ListNode, ptr: u64) {
        node.iprev = ptr;
    }
    fn set_next(node: &mut ListNode, ptr: u64) {
        node.inext = ptr;
    }
}

impl StakingContract<'_> {
    fn list_insert<L: List>(&mut self, list: &L, this: L::Ptr) -> Res<()> {
        if this == L::EMPTY || this == L::SENTINEL {
            return Err(StakingError::InvalidInput.into());
        }
        let mut node = ListNode::load(self.state, list.node_key(this))?;
        if L::prev(&node) != L::EMPTY {
            return Ok(());
        }
        let mut sentinel = ListNode::load(self.state, list.node_key(L::SENTINEL))?;
        let next = L::next(&sentinel);
        if next != L::EMPTY {
            let mut next_node = ListNode::load(self.state, list.node_key(next))?;
            L::set_prev(&mut next_node, this);
            next_node.store(self.state, list.node_key(next))?;
        }
        L::set_prev(&mut node, L::SENTINEL);
        L::set_next(&mut node, next);
        L::set_next(&mut sentinel, this);
        node.store(self.state, list.node_key(this))?;
        sentinel.store(self.state, list.node_key(L::SENTINEL))
    }

    fn list_remove<L: List>(&mut self, list: &L, this: L::Ptr) -> Res<()> {
        if this == L::EMPTY || this == L::SENTINEL {
            return Err(Failure::Fatal("invalid list entry"));
        }
        let mut node = ListNode::load(self.state, list.node_key(this))?;
        if L::prev(&node) == L::EMPTY {
            return Ok(());
        }
        let (prev, next) = (L::prev(&node), L::next(&node));
        let mut prev_node = ListNode::load(self.state, list.node_key(prev))?;
        L::set_next(&mut prev_node, next);
        prev_node.store(self.state, list.node_key(prev))?;
        if next != L::EMPTY {
            let mut next_node = ListNode::load(self.state, list.node_key(next))?;
            L::set_prev(&mut next_node, prev);
            next_node.store(self.state, list.node_key(next))?;
        }
        L::set_prev(&mut node, L::EMPTY);
        L::set_next(&mut node, L::EMPTY);
        node.store(self.state, list.node_key(this))
    }

    fn list_traverse<L: List>(&mut self, list: &L, start: L::Ptr, limit: u32) -> Res<(bool, L::Ptr, Vec<L::Ptr>)> {
        let mut ptr =
            if start == L::EMPTY { L::next(&ListNode::load(self.state, list.node_key(L::SENTINEL))?) } else { start };
        if L::prev(&ListNode::load(self.state, list.node_key(ptr))?) == L::EMPTY {
            return Ok((true, ptr, Vec::new()));
        }
        let mut results = Vec::new();
        let mut read = 0u32;
        while ptr != L::EMPTY && read < limit {
            let node = ListNode::load(self.state, list.node_key(ptr))?;
            results.push(ptr);
            ptr = L::next(&node);
            read += 1;
        }
        Ok((ptr == L::EMPTY, ptr, results))
    }

    fn list_insert_delegator(&mut self, val_id: u64, delegator: &Address) -> Res<()> {
        self.list_insert(&DelegatorsOf(val_id), *delegator)
    }

    fn list_insert_validator(&mut self, delegator: &Address, val_id: u64) -> Res<()> {
        self.list_insert(&ValidatorsOf(*delegator), val_id)
    }

    fn list_remove_delegator(&mut self, val_id: u64, delegator: &Address) -> Res<()> {
        self.list_remove(&DelegatorsOf(val_id), *delegator)
    }

    fn list_remove_validator(&mut self, delegator: &Address, val_id: u64) -> Res<()> {
        self.list_remove(&ValidatorsOf(*delegator), val_id)
    }

    fn delegators_for_validator(
        &mut self,
        val_id: u64,
        start: &Address,
        limit: u32,
    ) -> Res<(bool, Address, Vec<Address>)> {
        self.list_traverse(&DelegatorsOf(val_id), *start, limit)
    }

    fn validators_for_delegator(&mut self, delegator: &Address, start: u64, limit: u32) -> Res<(bool, u64, Vec<u64>)> {
        self.list_traverse(&ValidatorsOf(*delegator), start, limit)
    }
}

// ---- system calls ----

impl StakingContract<'_> {
    /// `syscall_reward(author)`: mints the block reward, the author's commission to its auth
    /// delegator and the rest to its delegators.
    pub fn reward(&mut self, mut input: &[u8], raw_reward: U256) -> Res<()> {
        let author = decode_address(&mut input)?;
        ensure_consumed(input)?;
        let Some(val_id) = u64::load_checked(self.state, vars::val_id(&author))? else {
            return Err(StakingError::NotInValidatorSet.into());
        };
        let view = self.this_epoch_view(val_id)?;
        let active_stake = U256::load(self.state, view.stake())?;
        if active_stake.is_zero() {
            return Err(StakingError::NotInValidatorSet.into());
        }
        self.mint_tokens(raw_reward)?;
        let rate = U256::load(self.state, view.commission())?;
        let (commission, del_reward) = split_commission(raw_reward, rate)?;
        let auth_address = vars::val_execution(val_id).auth_address(self.state)?;
        let auth = vars::delegator(val_id, &auth_address);
        checked_add(U256::load(self.state, auth.rewards())?, commission)?.store(self.state, auth.rewards())?;
        self.apply_reward(val_id, &crate::chainspec::SYSTEM_SENDER, del_reward, active_stake)?;
        if self.revision >= Revision::Five {
            val_id.store(self.state, vars::PROPOSER_VAL_ID)?;
        }
        Ok(())
    }

    /// `syscall_snapshot()`: the consensus set becomes the snapshot, and the execution set's top
    /// 200 by stake (ties by id) the next consensus set; validators that aren't OK leave the
    /// execution set.
    pub fn snapshot(&mut self, input: &[u8], value: U256) -> Res<()> {
        if !value.is_zero() {
            return Err(StakingError::ValueNonZero.into());
        }
        if !input.is_empty() {
            return Err(StakingError::InvalidInput.into());
        }
        if bool::load(self.state, vars::IN_EPOCH_DELAY_PERIOD)? {
            let epoch = self.epoch()?;
            tracing::error!(epoch, "staking: snapshot called twice in an epoch");
            return Err(StakingError::SnapshotInBoundary.into());
        }
        let snapshot = Array(vars::VALSET_SNAPSHOT);
        while snapshot.length(self.state)? != 0 {
            let val_id = snapshot.pop(self.state)?;
            let view = vars::snapshot_view(val_id);
            U256::clear(self.state, view.stake())?;
            U256::clear(self.state, view.commission())?;
        }
        let consensus = Array(vars::VALSET_CONSENSUS);
        let count = consensus.length(self.state)?;
        for i in 0..count {
            let val_id = consensus.get(self.state, i)?;
            let (snap, cons) = (vars::snapshot_view(val_id), vars::consensus_view(val_id));
            snapshot.push(self.state, val_id)?;
            U256::load(self.state, cons.stake())?.store(self.state, snap.stake())?;
            U256::load(self.state, cons.commission())?.store(self.state, snap.commission())?;
        }
        while consensus.length(self.state)? != 0 {
            let val_id = consensus.pop(self.state)?;
            let view = vars::consensus_view(val_id);
            U256::clear(self.state, view.stake())?;
            U256::clear(self.state, view.commission())?;
        }
        let execution = Array(vars::VALSET_EXECUTION);
        let mut candidates: Vec<(u64, U256)> = Vec::new();
        let mut removals: Vec<u64> = Vec::new();
        let count = execution.length(self.state)?;
        for i in 0..count {
            let val_id = execution.get(self.state, i)?;
            let val = vars::val_execution(val_id);
            if val.flags(self.state)? == flags::OK {
                candidates.push((val_id, U256::load(self.state, val.stake())?));
            } else {
                removals.push(i);
            }
        }
        // Stake descending, then id ascending: a total order, so the top n are std::partial_sort's.
        candidates.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let n = candidates.len().min(limits::ACTIVE_VALSET_SIZE as usize);
        for &(id, stake) in &candidates[..n] {
            consensus.push(self.state, id)?;
            let view = vars::consensus_view(id);
            stake.store(self.state, view.stake())?;
            U256::load(self.state, vars::val_execution(id).commission())?.store(self.state, view.commission())?;
        }
        for &i in removals.iter().rev() {
            let id = execution.get(self.state, i)?;
            self.remove_from_valset(id)?;
            // Swap-remove as monad does it: popping the last entry, then storing it at `i` (when
            // `i` was the last, that writes it back past the array's end).
            let swapped = execution.pop(self.state)?;
            execution.set(self.state, i, swapped)?;
        }
        true.store(self.state, vars::IN_EPOCH_DELAY_PERIOD)
    }

    /// Distributes a block's priority fees to its proposer's delegators (MIP-11, unscheduled).
    pub fn distribute_priority_fees(&mut self, fees: U256) -> Res<()> {
        let val_id = u64::load(self.state, vars::PROPOSER_VAL_ID)?;
        let val = vars::val_execution(val_id);
        if !val.exists(self.state)? {
            return Err(StakingError::UnknownValidator.into());
        }
        let view = self.this_epoch_view(val_id)?;
        let active_stake = U256::load(self.state, view.stake())?;
        if active_stake.is_zero() {
            return Err(StakingError::NotInValidatorSet.into());
        }
        let rate = U256::load(self.state, view.commission())?;
        let (commission, del_reward) = split_commission(fees, rate)?;
        let auth = vars::delegator(val_id, &val.auth_address(self.state)?);
        checked_add(U256::load(self.state, auth.rewards())?, commission)?.store(self.state, auth.rewards())?;
        if del_reward < limits::MIN_EXTERNAL_REWARD {
            self.state.sub_balance(&STAKING_CA, del_reward)
        } else {
            self.apply_reward(val_id, &super::PRIORITY_FEE_DIST_ADDRESS, del_reward, active_stake)
        }
    }

    /// Clears the block's proposer (`execute_block_prelude`, from FIVE).
    pub fn clear_proposer(&mut self) -> Res<()> {
        u64::clear(self.state, vars::PROPOSER_VAL_ID)
    }

    /// A system transaction's call (`execute_staking_syscall`).
    pub fn syscall(&mut self, calldata: &[u8], value: U256) -> Res<()> {
        let Some((selector, rest)) = calldata.split_first_chunk::<4>() else {
            return Err(StakingError::InvalidInput.into());
        };
        match u32::from_be_bytes(*selector) {
            super::selector::REWARD => self.reward(rest, value),
            super::selector::SNAPSHOT => self.snapshot(rest, value),
            super::selector::ON_EPOCH_CHANGE => self.on_epoch_change(rest, value),
            _ => Err(StakingError::MethodNotSupported.into()),
        }
    }

    /// A precompile call's method (dispatched by [`dispatch`]).
    pub fn call(&mut self, method: Method, input: &[u8], sender: &Address, value: U256) -> Res<Bytes> {
        match method {
            Method::AddValidator => self.add_validator(input, value),
            Method::Delegate => self.precompile_delegate(input, sender, value),
            Method::Undelegate => self.undelegate(input, sender, value),
            Method::Compound => self.compound(input, sender, value),
            Method::Withdraw => self.withdraw(input, sender, value),
            Method::ClaimRewards => self.claim_rewards(input, sender, value),
            Method::ChangeCommission => self.change_commission(input, sender, value),
            Method::ExternalReward => self.external_reward(input, sender, value),
            Method::GetEpoch => self.get_epoch(value),
            Method::GetProposerValId => self.get_proposer_val_id(value),
            Method::GetValidator => self.get_validator(input, value),
            Method::GetDelegator => self.get_delegator(input, value),
            Method::GetWithdrawalRequest => self.get_withdrawal_request(input, value),
            Method::GetConsensusValidatorSet => {
                function_not_payable(value)?;
                self.get_valset_page(input, Array(vars::VALSET_CONSENSUS))
            }
            Method::GetSnapshotValidatorSet => {
                function_not_payable(value)?;
                self.get_valset_page(input, Array(vars::VALSET_SNAPSHOT))
            }
            Method::GetExecutionValidatorSet => {
                function_not_payable(value)?;
                self.get_valset_page(input, Array(vars::VALSET_EXECUTION))
            }
            Method::GetDelegations => self.get_delegations(input, value),
            Method::GetDelegators => self.get_delegators(input, value),
            Method::Fallback => Err(StakingError::MethodNotSupported.into()),
        }
    }
}
