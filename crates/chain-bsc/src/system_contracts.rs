//! BSC's system contracts: their addresses, the bytecodes forks install, and the calls Parlia makes
//! to them (reth-bsc v0.1.4-hotfix's `system_contracts/mod.rs`, MIT, which follows bsc's
//! `core/systemcontracts/upgrade.go` and `consensus/parlia/`).

use alloy_primitives::{Address, Bytes, U256, address};
use alloy_sol_types::{SolCall, sol};

use crate::chainspec::{BscChain, BscFork};

include!(concat!(env!("OUT_DIR"), "/system_contracts.rs"));

pub const VALIDATOR_CONTRACT: Address = address!("0x0000000000000000000000000000000000001000");
pub const SLASH_CONTRACT: Address = address!("0x0000000000000000000000000000000000001001");
pub const SYSTEM_REWARD_CONTRACT: Address = address!("0x0000000000000000000000000000000000001002");
pub const LIGHT_CLIENT_CONTRACT: Address = address!("0x0000000000000000000000000000000000001003");
pub const TOKEN_HUB_CONTRACT: Address = address!("0x0000000000000000000000000000000000001004");
pub const RELAYER_INCENTIVIZE_CONTRACT: Address = address!("0x0000000000000000000000000000000000001005");
pub const RELAYER_HUB_CONTRACT: Address = address!("0x0000000000000000000000000000000000001006");
pub const GOV_HUB_CONTRACT: Address = address!("0x0000000000000000000000000000000000001007");
pub const TOKEN_MANAGER_CONTRACT: Address = address!("0x0000000000000000000000000000000000001008");
pub const CROSS_CHAIN_CONTRACT: Address = address!("0x0000000000000000000000000000000000002000");
pub const STAKING_CONTRACT: Address = address!("0x0000000000000000000000000000000000002001");
pub const STAKE_HUB_CONTRACT: Address = address!("0x0000000000000000000000000000000000002002");
pub const STAKE_CREDIT_CONTRACT: Address = address!("0x0000000000000000000000000000000000002003");
pub const GOVERNOR_CONTRACT: Address = address!("0x0000000000000000000000000000000000002004");
pub const GOV_TOKEN_CONTRACT: Address = address!("0x0000000000000000000000000000000000002005");
pub const TIMELOCK_CONTRACT: Address = address!("0x0000000000000000000000000000000000002006");
/// BEP-703's payment lane (Jenner).
pub const PAYMENT_LANE_CONTRACT: Address = address!("0x0000000000000000000000000000000000002007");
pub const TOKEN_RECOVER_PORTAL_CONTRACT: Address = address!("0x0000000000000000000000000000000000003000");

/// Where Parlia collects a block's fees, distributed to the validator after its transactions.
pub const SYSTEM_ADDRESS: Address = address!("0xfffffffffffffffffffffffffffffffffffffffe");

/// The contracts a system transaction may call (`SYSTEM_CONTRACTS_SET`; the payment lane is not
/// one of them).
pub const SYSTEM_CONTRACTS: [Address; 17] = [
    VALIDATOR_CONTRACT,
    SLASH_CONTRACT,
    SYSTEM_REWARD_CONTRACT,
    LIGHT_CLIENT_CONTRACT,
    TOKEN_HUB_CONTRACT,
    RELAYER_INCENTIVIZE_CONTRACT,
    RELAYER_HUB_CONTRACT,
    GOV_HUB_CONTRACT,
    TOKEN_MANAGER_CONTRACT,
    CROSS_CHAIN_CONTRACT,
    STAKING_CONTRACT,
    STAKE_HUB_CONTRACT,
    STAKE_CREDIT_CONTRACT,
    GOVERNOR_CONTRACT,
    GOV_TOKEN_CONTRACT,
    TIMELOCK_CONTRACT,
    TOKEN_RECOVER_PORTAL_CONTRACT,
];

/// The contracts forks install, by their bytecode files' names.
const NAMED: [(&str, Address); 19] = [
    ("ValidatorContract", VALIDATOR_CONTRACT),
    ("SlashContract", SLASH_CONTRACT),
    ("SystemRewardContract", SYSTEM_REWARD_CONTRACT),
    ("LightClientContract", LIGHT_CLIENT_CONTRACT),
    ("TokenHubContract", TOKEN_HUB_CONTRACT),
    ("RelayerIncentivizeContract", RELAYER_INCENTIVIZE_CONTRACT),
    ("RelayerHubContract", RELAYER_HUB_CONTRACT),
    ("GovHubContract", GOV_HUB_CONTRACT),
    ("TokenManagerContract", TOKEN_MANAGER_CONTRACT),
    ("CrossChainContract", CROSS_CHAIN_CONTRACT),
    ("StakingContract", STAKING_CONTRACT),
    ("StakeHubContract", STAKE_HUB_CONTRACT),
    ("StakeCreditContract", STAKE_CREDIT_CONTRACT),
    ("GovernorContract", GOVERNOR_CONTRACT),
    ("GovTokenContract", GOV_TOKEN_CONTRACT),
    ("TimelockContract", TIMELOCK_CONTRACT),
    ("TokenRecoverPortalContract", TOKEN_RECOVER_PORTAL_CONTRACT),
    ("PaymentLaneContract", PAYMENT_LANE_CONTRACT),
    // (The same address under two names upstream; one entry is enough.)
    ("TokenHubContract", TOKEN_HUB_CONTRACT),
];

/// The forks that install system contracts, in the order bsc applies them, with their bytecode
/// directories.
const UPGRADES: [(BscFork, &str); 21] = [
    (BscFork::Ramanujan, "ramanujan"),
    (BscFork::Niels, "niels"),
    (BscFork::MirrorSync, "mirror_sync"),
    (BscFork::Bruno, "bruno"),
    (BscFork::Euler, "euler"),
    (BscFork::Gibbs, "gibbs"),
    (BscFork::Moran, "moran"),
    (BscFork::Planck, "planck"),
    (BscFork::Luban, "luban"),
    (BscFork::Plato, "plato"),
    (BscFork::Kepler, "kepler"),
    (BscFork::Feynman, "feynman"),
    (BscFork::FeynmanFix, "feynman_fix"),
    (BscFork::HaberFix, "haber_fix"),
    (BscFork::Bohr, "bohr"),
    (BscFork::Pascal, "pascal"),
    (BscFork::Lorentz, "lorentz"),
    (BscFork::Maxwell, "maxwell"),
    (BscFork::Fermi, "fermi"),
    (BscFork::Pasteur, "pasteur"),
    (BscFork::Jenner, "jenner"),
];

/// A fork's bytecode for `contract` on `chain`, if it installs one.
fn bytecode(chain: &BscChain, dir: &str, contract: &str) -> Option<Bytes> {
    let key = (dir, chain.contracts_dir, contract);
    let index = EMBEDDED.binary_search_by(|(f, n, c, _)| (*f, *n, *c).cmp(&key)).ok()?;
    alloy_primitives::hex::decode(EMBEDDED[index].3.trim()).ok().map(Bytes::from)
}

/// The system contract code the block (`number` at `timestamp`, its parent at `parent_timestamp`)
/// installs, as bsc's `upgradeBuildInSystemContract` does: each fork transitioning in it, in
/// order, a later one's code for an address replacing an earlier one's.
pub fn upgrades(chain: &BscChain, number: u64, timestamp: u64, parent_timestamp: u64) -> Vec<(Address, Bytes)> {
    let mut out: Vec<(Address, Bytes)> = Vec::new();
    for (fork, dir) in UPGRADES {
        if !chain.transitions_at(fork, number, timestamp, parent_timestamp) {
            continue;
        }
        for (name, address) in NAMED {
            if let Some(code) = bytecode(chain, dir, name) {
                match out.iter_mut().find(|(a, _)| *a == address) {
                    Some(entry) => entry.1 = code,
                    None => out.push((address, code)),
                }
            }
        }
    }
    out
}

/// Whether a transaction is a system transaction: the block's validator calling a system contract
/// for nothing (bsc's `IsSystemTransaction`, at a zero base fee).
pub fn is_system_transaction(signer: Address, coinbase: Address, to: Option<Address>, effective_gas_price: u128) -> bool {
    signer == coinbase && effective_gas_price == 0 && to.is_some_and(|to| SYSTEM_CONTRACTS.contains(&to))
}

sol! {
    /// The validator set contract.
    function getValidators() returns (address[]);
    /// From Luban, with their vote addresses (before it the same selector returns the addresses
    /// alone).
    function getMiningValidators() returns (address[] consensusAddrs, bytes[] voteAddrs);
    function getTurnLength() returns (uint256);
    function deposit(address valAddr);
    function distributeFinalityReward(address[] validators, uint256[] weights);
    function updateValidatorSetV2(address[] consensusAddrs, uint64[] votingPowers, bytes[] voteAddrs);
    function init();
    /// The slash indicator.
    function slash(address validator);
    /// The stake hub (Feynman).
    function maxElectedValidators() returns (uint256);
    function getValidatorElectionInfo(uint256 offset, uint256 limit)
        returns (address[] consensusAddrs, uint256[] votingPowers, bytes[] voteAddrs, uint256 totalLength);
    function initialize();
}

/// A system transaction Parlia expects in a block: its recipient, value and input (sent by the
/// block's validator at gas price 0 with gas `u64::MAX / 2`, its nonce the validator's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemCall {
    pub to: Address,
    pub value: U256,
    pub input: Bytes,
}

impl SystemCall {
    fn new(to: Address, value: U256, input: Vec<u8>) -> Self {
        Self { to, value, input: input.into() }
    }

    pub fn slash(validator: Address) -> Self {
        Self::new(SLASH_CONTRACT, U256::ZERO, slashCall { validator }.abi_encode())
    }

    pub fn distribute_to_system(amount: U256) -> Self {
        Self::new(SYSTEM_REWARD_CONTRACT, amount, Vec::new())
    }

    pub fn distribute_to_validator(validator: Address, amount: U256) -> Self {
        Self::new(VALIDATOR_CONTRACT, amount, depositCall { valAddr: validator }.abi_encode())
    }

    pub fn distribute_finality_reward(validators: Vec<Address>, weights: Vec<U256>) -> Self {
        Self::new(VALIDATOR_CONTRACT, U256::ZERO, distributeFinalityRewardCall { validators, weights }.abi_encode())
    }

    pub fn update_validator_set_v2(validators: Vec<Address>, powers: Vec<u64>, votes: Vec<Bytes>) -> Self {
        let call = updateValidatorSetV2Call { consensusAddrs: validators, votingPowers: powers, voteAddrs: votes };
        Self::new(VALIDATOR_CONTRACT, U256::ZERO, call.abi_encode())
    }

    /// Block 1's: each genesis contract initialized.
    pub fn genesis_inits() -> Vec<Self> {
        [
            VALIDATOR_CONTRACT,
            SLASH_CONTRACT,
            LIGHT_CLIENT_CONTRACT,
            RELAYER_HUB_CONTRACT,
            TOKEN_HUB_CONTRACT,
            RELAYER_INCENTIVIZE_CONTRACT,
            CROSS_CHAIN_CONTRACT,
        ]
        .into_iter()
        .map(|to| Self::new(to, U256::ZERO, initCall {}.abi_encode()))
        .collect()
    }

    /// Feynman's transition block's: each new contract initialized.
    pub fn feynman_inits() -> Vec<Self> {
        [STAKE_HUB_CONTRACT, GOVERNOR_CONTRACT, GOV_TOKEN_CONTRACT, TIMELOCK_CONTRACT, TOKEN_RECOVER_PORTAL_CONTRACT]
            .into_iter()
            .map(|to| Self::new(to, U256::ZERO, initializeCall {}.abi_encode()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forks_install_their_contracts() {
        let chain = BscChain::mainnet();
        // Bruno upgrades the validator contract among others; nothing upgrades at the block before.
        let bruno = upgrades(&chain, 13_082_000, 0, 0);
        assert!(bruno.iter().any(|(a, code)| *a == VALIDATOR_CONTRACT && !code.is_empty()), "{bruno:?}");
        assert!(upgrades(&chain, 13_081_999, 0, 0).is_empty());
        // Feynman (by time) installs the stake hub.
        let feynman = upgrades(&chain, 37_959_337, 1_713_419_343, 1_713_419_337);
        assert!(feynman.iter().any(|(a, _)| *a == STAKE_HUB_CONTRACT));
    }

    #[test]
    fn system_transactions_are_the_validators_free_calls_to_system_contracts() {
        let v = Address::repeat_byte(1);
        assert!(is_system_transaction(v, v, Some(VALIDATOR_CONTRACT), 0));
        assert!(!is_system_transaction(v, v, Some(VALIDATOR_CONTRACT), 1));
        assert!(!is_system_transaction(v, Address::repeat_byte(2), Some(SLASH_CONTRACT), 0));
        assert!(!is_system_transaction(v, v, Some(PAYMENT_LANE_CONTRACT), 0));
    }
}
