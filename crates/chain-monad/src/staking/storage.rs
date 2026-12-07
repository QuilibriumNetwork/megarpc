//! The staking contract's storage as monad lays it out (`StorageVariable`, `StorageArray`, the
//! contract's `Variables` and the validator and delegator views): a value is a packed struct of
//! big-endian fields whose bytes fill consecutive slots from its key, the last one zero-padded;
//! an array keeps its length at its key and its elements after it; keys are a namespace byte and
//! ids packed into 32 bytes.

use alloy_primitives::{Address, B256, Bytes, U256};

use super::{STAKING_CA, StakingError};

/// Why a staking call stopped: its own error (it reverts), or the state couldn't be read (the
/// block can't be executed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    Staking(StakingError),
    /// Checked arithmetic failed (`MathError`): the call reverts with its message.
    Math(MathError),
    /// The input didn't decode (`AbiDecodeError`): "input too short" or "length mismatch".
    Abi(&'static str),
    /// The state couldn't be read or written.
    State(String),
    /// An invariant broke (`MONAD_ASSERT_THROW`): the block can't be executed.
    Fatal(&'static str),
}

/// Checked arithmetic's errors (`category/core/checked_math`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MathError {
    Overflow,
    Underflow,
    DivisionByZero,
}

impl MathError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Overflow => "overflow",
            Self::Underflow => "underflow",
            Self::DivisionByZero => "division by zero",
        }
    }
}

impl From<MathError> for Failure {
    fn from(e: MathError) -> Self {
        Self::Math(e)
    }
}

impl From<StakingError> for Failure {
    fn from(e: StakingError) -> Self {
        Self::Staking(e)
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Staking(e) => write!(f, "{e}"),
            Self::Math(e) => f.write_str(e.message()),
            Self::Abi(e) => f.write_str(e),
            Self::State(e) => write!(f, "state: {e}"),
            Self::Fatal(e) => write!(f, "staking: {e}"),
        }
    }
}

pub type Res<T> = Result<T, Failure>;

/// The state the staking contract runs against: its own storage, balances, and logs.
pub trait StakingState {
    fn sload(&mut self, key: U256) -> Res<U256>;
    fn sstore(&mut self, key: U256, value: U256) -> Res<()>;
    fn balance(&mut self, address: &Address) -> Res<U256>;
    fn add_balance(&mut self, address: &Address, amount: U256) -> Res<()>;
    fn sub_balance(&mut self, address: &Address, amount: U256) -> Res<()>;
    fn emit(&mut self, topics: Vec<B256>, data: Bytes);
}

/// The EVM's journaled state, through the contract's account.
impl StakingState for evm2::Evm<'_, crate::evm::MonadEvmTypes> {
    fn sload(&mut self, key: U256) -> Res<U256> {
        self.state_mut().storage_slot_untracked(&STAKING_CA, &key).map_err(|e| Failure::State(e.to_string()))
    }

    fn sstore(&mut self, key: U256, value: U256) -> Res<()> {
        self.state_mut()
            .storage(&STAKING_CA)
            .and_then(|s| s.into_slot(key))
            .map(|mut slot| slot.set(value))
            .map_err(|e| Failure::State(e.to_string()))
    }

    fn balance(&mut self, address: &Address) -> Res<U256> {
        self.state_mut().account(address).map(|a| a.balance()).map_err(|e| Failure::State(e.to_string()))
    }

    fn add_balance(&mut self, address: &Address, amount: U256) -> Res<()> {
        self.state_mut().account(address).map(|mut a| a.add_balance(amount)).map_err(|e| Failure::State(e.to_string()))
    }

    fn sub_balance(&mut self, address: &Address, amount: U256) -> Res<()> {
        let mut account = self.state_mut().account(address).map_err(|e| Failure::State(e.to_string()))?;
        let balance = account.balance();
        if balance < amount {
            return Err(Failure::State(format!("{address} can't pay {amount} from {balance}")));
        }
        account.set_balance(balance - amount);
        Ok(())
    }

    fn emit(&mut self, topics: Vec<B256>, data: Bytes) {
        self.log(alloy_primitives::Log::new_unchecked(STAKING_CA, topics, data));
    }
}

/// How many slots `len` bytes fill.
const fn slots(len: usize) -> usize {
    len.div_ceil(32)
}

/// The bytes of the `len`-byte value at `key`.
pub fn load(state: &mut dyn StakingState, key: U256, len: usize) -> Res<Vec<u8>> {
    let mut bytes = Vec::with_capacity(slots(len) * 32);
    for i in 0..slots(len) {
        bytes.extend_from_slice(&state.sload(key + U256::from(i))?.to_be_bytes::<32>());
    }
    bytes.truncate(len);
    Ok(bytes)
}

/// The value's bytes, or `None` if every slot is zero (`load_checked`).
pub fn load_checked(state: &mut dyn StakingState, key: U256, len: usize) -> Res<Option<Vec<u8>>> {
    let mut bytes = Vec::with_capacity(slots(len) * 32);
    let mut has_data = false;
    for i in 0..slots(len) {
        let slot = state.sload(key + U256::from(i))?;
        has_data |= !slot.is_zero();
        bytes.extend_from_slice(&slot.to_be_bytes::<32>());
    }
    bytes.truncate(len);
    Ok(has_data.then_some(bytes))
}

/// Stores a value's bytes at `key`, zero-padding the last slot.
pub fn store(state: &mut dyn StakingState, key: U256, bytes: &[u8]) -> Res<()> {
    for (i, chunk) in bytes.chunks(32).enumerate() {
        let mut slot = [0u8; 32];
        slot[..chunk.len()].copy_from_slice(chunk);
        state.sstore(key + U256::from(i), U256::from_be_bytes(slot))?;
    }
    Ok(())
}

/// Zeroes a `len`-byte value's slots.
pub fn clear(state: &mut dyn StakingState, key: U256, len: usize) -> Res<()> {
    for i in 0..slots(len) {
        state.sstore(key + U256::from(i), U256::ZERO)?;
    }
    Ok(())
}

/// Field codecs over packed bytes.
pub fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

pub fn u256_at(bytes: &[u8], at: usize) -> U256 {
    U256::from_be_slice(&bytes[at..at + 32])
}

pub fn address_at(bytes: &[u8], at: usize) -> Address {
    Address::from_slice(&bytes[at..at + 20])
}

/// Typed values in storage.
pub trait Packed: Sized {
    const LEN: usize;
    fn encode(&self) -> Vec<u8>;
    fn decode(bytes: &[u8]) -> Self;

    fn load(state: &mut dyn StakingState, key: U256) -> Res<Self> {
        Ok(Self::decode(&load(state, key, Self::LEN)?))
    }

    fn load_checked(state: &mut dyn StakingState, key: U256) -> Res<Option<Self>> {
        Ok(load_checked(state, key, Self::LEN)?.map(|b| Self::decode(&b)))
    }

    fn store(&self, state: &mut dyn StakingState, key: U256) -> Res<()> {
        store(state, key, &self.encode())
    }

    fn clear(state: &mut dyn StakingState, key: U256) -> Res<()> {
        clear(state, key, Self::LEN)
    }
}

impl Packed for u64 {
    const LEN: usize = 8;
    fn encode(&self) -> Vec<u8> {
        self.to_be_bytes().to_vec()
    }
    fn decode(bytes: &[u8]) -> Self {
        u64_at(bytes, 0)
    }
}

impl Packed for U256 {
    const LEN: usize = 32;
    fn encode(&self) -> Vec<u8> {
        self.to_be_bytes::<32>().to_vec()
    }
    fn decode(bytes: &[u8]) -> Self {
        u256_at(bytes, 0)
    }
}

impl Packed for bool {
    const LEN: usize = 1;
    fn encode(&self) -> Vec<u8> {
        vec![u8::from(*self)]
    }
    fn decode(bytes: &[u8]) -> Self {
        bytes[0] != 0
    }
}

/// A delegator's pending withdrawal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WithdrawalRequest {
    pub amount: U256,
    pub acc: U256,
    pub epoch: u64,
}

impl Packed for WithdrawalRequest {
    const LEN: usize = 72;
    fn encode(&self) -> Vec<u8> {
        let mut out = self.amount.encode();
        out.extend(self.acc.encode());
        out.extend(self.epoch.encode());
        out
    }
    fn decode(b: &[u8]) -> Self {
        Self { amount: u256_at(b, 0), acc: u256_at(b, 32), epoch: u64_at(b, 64) }
    }
}

/// A validator's reward per token at an epoch boundary, and how many delegators still need it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RefCountedAccumulator {
    pub value: U256,
    pub refcount: U256,
}

impl Packed for RefCountedAccumulator {
    const LEN: usize = 64;
    fn encode(&self) -> Vec<u8> {
        let mut out = self.value.encode();
        out.extend(self.refcount.encode());
        out
    }
    fn decode(b: &[u8]) -> Self {
        Self { value: u256_at(b, 0), refcount: u256_at(b, 32) }
    }
}

/// A validator's keys: compressed secp256k1 (33 bytes) and compressed BLS12-381 G1 (48).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeysPacked {
    pub secp: [u8; 33],
    pub bls: [u8; 48],
}

impl Default for KeysPacked {
    fn default() -> Self {
        Self { secp: [0; 33], bls: [0; 48] }
    }
}

impl Packed for KeysPacked {
    const LEN: usize = 81;
    fn encode(&self) -> Vec<u8> {
        let mut out = self.secp.to_vec();
        out.extend_from_slice(&self.bls);
        out
    }
    fn decode(b: &[u8]) -> Self {
        Self { secp: b[..33].try_into().expect("33 bytes"), bls: b[33..81].try_into().expect("48 bytes") }
    }
}

/// A validator's auth address and flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressFlags {
    pub auth_address: Address,
    pub flags: u64,
}

impl Packed for AddressFlags {
    const LEN: usize = 28;
    fn encode(&self) -> Vec<u8> {
        let mut out = self.auth_address.to_vec();
        out.extend(self.flags.encode());
        out
    }
    fn decode(b: &[u8]) -> Self {
        Self { auth_address: address_at(b, 0), flags: u64_at(b, 20) }
    }
}

/// When a delegator's pending stakes activate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Epochs {
    pub delta_epoch: u64,
    pub next_delta_epoch: u64,
}

impl Packed for Epochs {
    const LEN: usize = 16;
    fn encode(&self) -> Vec<u8> {
        let mut out = self.delta_epoch.encode();
        out.extend(self.next_delta_epoch.encode());
        out
    }
    fn decode(b: &[u8]) -> Self {
        Self { delta_epoch: u64_at(b, 0), next_delta_epoch: u64_at(b, 8) }
    }
}

/// A delegation's place in the two linked lists: a validator's delegators (by address) and a
/// delegator's validators (by id).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListNode {
    pub inext: u64,
    pub iprev: u64,
    pub anext: Address,
    pub aprev: Address,
}

impl Packed for ListNode {
    const LEN: usize = 56;
    fn encode(&self) -> Vec<u8> {
        let mut out = self.inext.encode();
        out.extend(self.iprev.encode());
        out.extend_from_slice(self.anext.as_slice());
        out.extend_from_slice(self.aprev.as_slice());
        out
    }
    fn decode(b: &[u8]) -> Self {
        Self { inext: u64_at(b, 0), iprev: u64_at(b, 8), anext: address_at(b, 16), aprev: address_at(b, 36) }
    }
}

/// Storage namespaces (`Variables::Namespace`).
mod ns {
    pub(super) const CONSENSUS_STAKE: u8 = 0x04;
    pub(super) const SNAPSHOT_STAKE: u8 = 0x05;
    pub(super) const VAL_ID_SECP: u8 = 0x06;
    pub(super) const VAL_ID_BLS: u8 = 0x07;
    pub(super) const VAL_BITSET: u8 = 0x08;
    pub(super) const VAL_EXECUTION: u8 = 0x09;
    pub(super) const ACCUMULATOR: u8 = 0x0A;
    pub(super) const DELEGATOR: u8 = 0x0B;
    pub(super) const WITHDRAWAL_REQUEST: u8 = 0x0C;
}

/// A key of `ns` followed by `parts`, zero-padded to 32 bytes.
fn key(ns: u8, parts: &[&[u8]]) -> U256 {
    let mut bytes = [0u8; 32];
    bytes[0] = ns;
    let mut at = 1;
    for part in parts {
        bytes[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    U256::from_be_bytes(bytes)
}

/// The contract's variables (`StakingContract::Variables`).
pub mod vars {
    use super::*;

    pub const EPOCH: U256 = U256::from_limbs([1, 0, 0, 0]);
    pub const IN_EPOCH_DELAY_PERIOD: U256 = U256::from_limbs([2, 0, 0, 0]);
    pub const LAST_VAL_ID: U256 = U256::from_limbs([3, 0, 0, 0]);
    pub const PROPOSER_VAL_ID: U256 = U256::from_limbs([4, 0, 0, 0]);
    /// The execution, consensus and snapshot validator sets (arrays of ids).
    pub const VALSET_EXECUTION: U256 = U256::from_limbs([0, 0, 0, 0x0100_0000_0000_0000]);
    pub const VALSET_CONSENSUS: U256 = U256::from_limbs([0, 0, 0, 0x0200_0000_0000_0000]);
    pub const VALSET_SNAPSHOT: U256 = U256::from_limbs([0, 0, 0, 0x0300_0000_0000_0000]);

    pub fn val_id(secp_address: &Address) -> U256 {
        key(ns::VAL_ID_SECP, &[secp_address.as_slice()])
    }

    pub fn val_id_bls(bls_address: &Address) -> U256 {
        key(ns::VAL_ID_BLS, &[bls_address.as_slice()])
    }

    pub fn val_bitset_bucket(val_id: u64) -> U256 {
        key(ns::VAL_BITSET, &[&(val_id >> 8).to_be_bytes()])
    }

    pub fn val_execution(val_id: u64) -> ValExecution {
        ValExecution(key(ns::VAL_EXECUTION, &[&val_id.to_be_bytes()]))
    }

    pub fn consensus_view(val_id: u64) -> ConsensusView {
        ConsensusView(key(ns::CONSENSUS_STAKE, &[&val_id.to_be_bytes()]))
    }

    pub fn snapshot_view(val_id: u64) -> ConsensusView {
        ConsensusView(key(ns::SNAPSHOT_STAKE, &[&val_id.to_be_bytes()]))
    }

    pub fn delegator(val_id: u64, address: &Address) -> Delegator {
        Delegator(key(ns::DELEGATOR, &[&val_id.to_be_bytes(), address.as_slice()]))
    }

    pub fn withdrawal_request(val_id: u64, delegator: &Address, withdrawal_id: u8) -> U256 {
        key(ns::WITHDRAWAL_REQUEST, &[&val_id.to_be_bytes(), delegator.as_slice(), &[withdrawal_id]])
    }

    pub fn accumulated_reward_per_token(epoch: u64, val_id: u64) -> U256 {
        key(ns::ACCUMULATOR, &[&epoch.to_be_bytes(), &val_id.to_be_bytes()])
    }
}

/// An array of `u64`s (`StorageArray<u64_be>`): its length at `key`, element `i` at
/// `key + 1 + i`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Array(pub U256);

impl Array {
    pub fn length(self, state: &mut dyn StakingState) -> Res<u64> {
        u64::load(state, self.0)
    }

    pub fn get(self, state: &mut dyn StakingState, index: u64) -> Res<u64> {
        u64::load(state, self.element(index))
    }

    pub fn element(self, index: u64) -> U256 {
        self.0 + U256::from(1) + U256::from(index)
    }

    pub fn set(self, state: &mut dyn StakingState, index: u64, value: u64) -> Res<()> {
        value.store(state, self.element(index))
    }

    pub fn push(self, state: &mut dyn StakingState, value: u64) -> Res<()> {
        let len = self.length(state)?;
        value.store(state, self.element(len))?;
        (len + 1).store(state, self.0)
    }

    pub fn pop(self, state: &mut dyn StakingState) -> Res<u64> {
        let len = self.length(state)?;
        let last = len.checked_sub(1).ok_or(Failure::State("pop from an empty array".into()))?;
        let value = self.get(state, last)?;
        u64::clear(state, self.element(last))?;
        last.store(state, self.0)?;
        Ok(value)
    }
}

/// A validator's execution state (`ValExecution`): its slots from the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValExecution(pub U256);

impl ValExecution {
    pub fn stake(self) -> U256 {
        self.0
    }
    pub fn accumulated_reward_per_token(self) -> U256 {
        self.0 + U256::from(1)
    }
    pub fn commission(self) -> U256 {
        self.0 + U256::from(2)
    }
    pub fn keys(self) -> U256 {
        self.0 + U256::from(3)
    }
    pub fn address_flags(self) -> U256 {
        self.0 + U256::from(6)
    }
    pub fn unclaimed_rewards(self) -> U256 {
        self.0 + U256::from(7)
    }

    pub fn auth_address(self, state: &mut dyn StakingState) -> Res<Address> {
        Ok(AddressFlags::load(state, self.address_flags())?.auth_address)
    }

    pub fn flags(self, state: &mut dyn StakingState) -> Res<u64> {
        Ok(AddressFlags::load(state, self.address_flags())?.flags)
    }

    pub fn set_flag(self, state: &mut dyn StakingState, flag: u64) -> Res<()> {
        let mut af = AddressFlags::load(state, self.address_flags())?;
        af.flags |= flag;
        af.store(state, self.address_flags())
    }

    pub fn clear_flag(self, state: &mut dyn StakingState, flag: u64) -> Res<()> {
        let mut af = AddressFlags::load(state, self.address_flags())?;
        af.flags &= !flag;
        af.store(state, self.address_flags())
    }

    pub fn exists(self, state: &mut dyn StakingState) -> Res<bool> {
        Ok(self.auth_address(state)? != Address::ZERO)
    }
}

/// A validator's stake and commission as consensus sees it this epoch (or in the snapshot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsensusView(pub U256);

impl ConsensusView {
    pub fn stake(self) -> U256 {
        self.0
    }
    pub fn commission(self) -> U256 {
        self.0 + U256::from(1)
    }
}

/// A delegation (`Delegator`): its slots from the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delegator(pub U256);

impl Delegator {
    pub fn stake(self) -> U256 {
        self.0
    }
    pub fn accumulated_reward_per_token(self) -> U256 {
        self.0 + U256::from(1)
    }
    pub fn rewards(self) -> U256 {
        self.0 + U256::from(2)
    }
    pub fn delta_stake(self) -> U256 {
        self.0 + U256::from(3)
    }
    pub fn next_delta_stake(self) -> U256 {
        self.0 + U256::from(4)
    }
    pub fn epochs(self) -> U256 {
        self.0 + U256::from(5)
    }
    pub fn list_node(self) -> U256 {
        self.0 + U256::from(6)
    }

    pub fn delta_epoch(self, state: &mut dyn StakingState) -> Res<u64> {
        Ok(Epochs::load(state, self.epochs())?.delta_epoch)
    }

    pub fn next_delta_epoch(self, state: &mut dyn StakingState) -> Res<u64> {
        Ok(Epochs::load(state, self.epochs())?.next_delta_epoch)
    }

    pub fn set_delta_epoch(self, state: &mut dyn StakingState, epoch: u64) -> Res<()> {
        let mut e = Epochs::load(state, self.epochs())?;
        e.delta_epoch = epoch;
        e.store(state, self.epochs())
    }

    pub fn set_next_delta_epoch(self, state: &mut dyn StakingState, epoch: u64) -> Res<()> {
        let mut e = Epochs::load(state, self.epochs())?;
        e.next_delta_epoch = epoch;
        e.store(state, self.epochs())
    }

    /// Stake plus both pending deltas (`get_next_epoch_stake`).
    pub fn next_epoch_stake(self, state: &mut dyn StakingState) -> Res<U256> {
        let stake = U256::load(state, self.stake())?;
        let delta = U256::load(state, self.delta_stake())?;
        let next = U256::load(state, self.next_delta_stake())?;
        Ok(stake + delta + next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_pack_as_monad_does() {
        let address = Address::repeat_byte(0xab);
        let k = vars::delegator(7, &address).0.to_be_bytes::<32>();
        assert_eq!(k[0], 0x0B);
        assert_eq!(&k[1..9], &7u64.to_be_bytes());
        assert_eq!(&k[9..29], address.as_slice());
        assert_eq!(&k[29..], &[0, 0, 0]);
        let a = vars::accumulated_reward_per_token(3, 9).to_be_bytes::<32>();
        assert_eq!((a[0], &a[1..9], &a[9..17]), (0x0A, &3u64.to_be_bytes()[..], &9u64.to_be_bytes()[..]));
        assert_eq!(vars::VALSET_CONSENSUS.to_be_bytes::<32>()[0], 0x02);
        // A u64 fills a slot's leading bytes.
        assert_eq!(5u64.encode(), vec![0, 0, 0, 0, 0, 0, 0, 5]);
    }

    #[test]
    fn packed_round_trips() {
        let node = ListNode { inext: 1, iprev: 2, anext: Address::repeat_byte(3), aprev: Address::repeat_byte(4) };
        assert_eq!(ListNode::decode(&node.encode()), node);
        let request = WithdrawalRequest { amount: U256::from(5), acc: U256::from(6), epoch: 7 };
        assert_eq!(WithdrawalRequest::decode(&request.encode()), request);
        let flags = AddressFlags { auth_address: Address::repeat_byte(9), flags: 3 };
        assert_eq!(AddressFlags::decode(&flags.encode()), flags);
    }
}
