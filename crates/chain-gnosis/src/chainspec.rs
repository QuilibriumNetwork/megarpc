//! Gnosis chain specifications: reth's chain spec over [`GnosisHeader`]s,
//! plus the rules Ethereum's spec has no place for.
//!
//! Genesis state, contract addresses and bytecode rewrites come from
//! Nethermind's chainspecs (`vendor/nethermind-chainspecs`, LGPL-3.0). The
//! fork schedule is written out here (from the same chainspecs) and checked
//! against the published genesis hashes and fork IDs.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::ops::Range;
use std::sync::{Arc, LazyLock};

use alloy_eips::eip1559::BaseFeeParams;
use alloy_eips::eip7840::BlobParams;
use alloy_eips::eip7892::BlobScheduleBlobParams;
use alloy_genesis::{Genesis, GenesisAccount};
use alloy_primitives::{Address, B256, Bytes, U256, b256};
use eyre::{WrapErr, eyre};
use reth_chainspec::{
    BaseFeeParamsKind, Chain, ChainHardforks, ChainSpec, DepositContract, EthChainSpec, EthereumHardfork,
    EthereumHardforks, ForkCondition, ForkFilter, ForkId, Hardfork, Hardforks, Head, hardfork, make_genesis_header,
};
use reth_network_peers::NodeRecord;
use reth_primitives_traits::SealedHeader;
use serde::Deserialize;
use serde_json::Value;

use crate::{AuraSeal, GnosisHeader};

hardfork!(
    /// Gnosis transitions that aren't Ethereum forks but count toward the
    /// fork ID (EIP-2124) Gnosis nodes advertise: Nethermind counts every
    /// `*Transition` chainspec parameter and bytecode-rewrite timestamp.
    GnosisHardfork {
        /// The transaction permission contract starts (block 9,186,425,
        /// with POSDAO).
        TxPermission,
        /// The Balancer recovery code rewrite (timestamp 1,766,419,900).
        BalancerRewrite,
    }
);

/// A contract whose address changed at a block: `(from_block, address)`,
/// in activation order.
pub type Transitions = Vec<(u64, Address)>;

/// The address in force at `block`, if any.
pub fn at_block(transitions: &[(u64, Address)], block: u64) -> Option<Address> {
    transitions.iter().rev().find(|(from, _)| *from <= block).map(|(_, address)| *address)
}

/// Contract code replaced at the start of a block, outside any transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BytecodeRewrite {
    pub block: u64,
    pub address: Address,
    pub code: Bytes,
}

/// The rules Gnosis adds to Ethereum's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GnosisParams {
    /// From this block, base fees are paid to this address instead of
    /// burned.
    pub fee_collector: Option<(u64, Address)>,
    /// From this timestamp, blob fees are paid to the fee collector too.
    pub blob_fees_collected_from: Option<u64>,
    /// The contract called after every block's transactions, whose answer
    /// says whom to credit native xDAI: validators' rewards and bridged DAI.
    pub block_reward_contracts: Transitions,
    /// Withdrawals are paid in GNO by this contract (the deposit contract)
    /// through a system call, instead of credited natively.
    pub withdrawal_contract: Option<Address>,
    /// AuRa's contract-based validator sets, by activation block.
    pub validator_contracts: Transitions,
    /// Blocks that start with the validator set contract's
    /// `finalizeChange()`: the block after a signalled set change reached
    /// AuRa finality. See [`crate::aura`].
    pub finalize_change_blocks: Vec<u64>,
    pub bytecode_rewrites: Vec<BytecodeRewrite>,
    /// Blocks whose SSTORE is metered by EIP-1283 (Constantinople as Gnosis
    /// ran it, before Petersburg removed it).
    pub eip1283: Option<Range<u64>>,
    /// Contract code size is unlimited (no EIP-170) before this timestamp.
    pub max_code_size_from: Option<u64>,
    /// Blocks in which zero-gas-price "service" transactions pay nothing and
    /// skip the base fee check (London until the merge).
    pub free_service_txs: Option<Range<u64>>,
}

/// A Gnosis network's chain spec.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GnosisChainSpec {
    pub inner: ChainSpec<GnosisHeader>,
    pub gnosis: GnosisParams,
    /// The network's devp2p bootnodes (enode records from the chainspec).
    pub bootnodes: Vec<NodeRecord>,
}

impl GnosisChainSpec {
    /// An Ethereum chain spec (a development chain, say) run under Gnosis's
    /// rules. Its genesis is an ordinary Ethereum header.
    pub fn from_ethereum(spec: &ChainSpec, gnosis: GnosisParams) -> Self {
        let (header, hash) = spec.genesis_header.clone().split();
        let inner = ChainSpec {
            chain: spec.chain,
            genesis: spec.genesis.clone(),
            genesis_header: SealedHeader::new(GnosisHeader::from(header), hash),
            paris_block_and_final_difficulty: spec.paris_block_and_final_difficulty,
            hardforks: spec.hardforks.clone(),
            deposit_contract: spec.deposit_contract,
            base_fee_params: spec.base_fee_params.clone(),
            prune_delete_limit: spec.prune_delete_limit,
            blob_params: spec.blob_params.clone(),
        };
        Self { inner, gnosis, bootnodes: Vec::new() }
    }

    pub fn is_london_active_at_block(&self, block: u64) -> bool {
        self.inner.is_london_active_at_block(block)
    }

    /// The block reward contract in force at `block`.
    pub fn block_reward_contract(&self, block: u64) -> Option<Address> {
        at_block(&self.gnosis.block_reward_contracts, block)
    }

    /// The validator set contract in force at `block`.
    pub fn validator_contract(&self, block: u64) -> Option<Address> {
        at_block(&self.gnosis.validator_contracts, block)
    }

    /// The fee collector at `block`, once base fees are collected.
    pub fn fee_collector(&self, block: u64) -> Option<Address> {
        self.gnosis.fee_collector.filter(|(from, _)| *from <= block).map(|(_, address)| address)
    }

    pub fn blob_fees_collected(&self, timestamp: u64) -> bool {
        self.gnosis.blob_fees_collected_from.is_some_and(|from| from <= timestamp)
    }
}

/// Gnosis mainnet.
pub static GNOSIS: LazyLock<Arc<GnosisChainSpec>> =
    LazyLock::new(|| Arc::new(mainnet().expect("vendored Gnosis chainspec is valid")));

/// Chiado, Gnosis's testnet.
pub static CHIADO: LazyLock<Arc<GnosisChainSpec>> =
    LazyLock::new(|| Arc::new(chiado().expect("vendored Chiado chainspec is valid")));

/// The chain spec of a Gnosis network this build knows.
pub fn for_chain(chain_id: megarpc_types::ChainId) -> Option<Arc<GnosisChainSpec>> {
    match chain_id.eip155()? {
        100 => Some(GNOSIS.clone()),
        10200 => Some(CHIADO.clone()),
        _ => None,
    }
}

/// The EIP-6110 deposit event, as on Ethereum.
const DEPOSIT_EVENT: B256 = b256!("0x649bbc62d0e31342afea4e5cd82d4049e7e1ee912fc0889aa790803be39038c5");

/// Gnosis's blob parameters, unchanged since Cancun: one blob per block on
/// target, two at most, and a 1 gwei minimum blob base fee.
fn blob_params(osaka: bool) -> BlobParams {
    let base = if osaka { BlobParams::osaka() } else { BlobParams::cancun() };
    BlobParams {
        target_blob_count: 1,
        max_blob_count: 2,
        update_fraction: 1_112_826,
        min_blob_fee: 1_000_000_000,
        max_blobs_per_tx: 2,
        ..base
    }
}

/// What a network adds to its Nethermind chainspec.
struct Network {
    chain: Chain,
    chainspec: &'static str,
    /// Every block fork up to London (`Paris` is by TTD).
    block_forks: [(EthereumHardfork, u64); 9],
    /// The first proof-of-stake block, and the terminal total difficulty
    /// reached by the block before it.
    merge: (u64, U256),
    timestamp_forks: [(EthereumHardfork, u64); 4],
    /// Extra fork-ID transitions, in chronological position after the fork
    /// named.
    pseudo_forks: Vec<(EthereumHardfork, GnosisHardfork, ForkCondition)>,
    deposit_contract_block: u64,
    /// Timestamp-keyed rewrites resolved to the block that crossed the
    /// timestamp.
    timestamp_rewrite_blocks: BTreeMap<u64, u64>,
    finalize_change_blocks: Vec<u64>,
}

fn mainnet() -> eyre::Result<GnosisChainSpec> {
    use EthereumHardfork::*;
    from_nethermind(Network {
        chain: Chain::from_id(100),
        chainspec: include_str!("../../../vendor/nethermind-chainspecs/gnosis.json"),
        block_forks: [
            (Frontier, 0),
            (Homestead, 0),
            (Tangerine, 0),
            (SpuriousDragon, 0),
            (Byzantium, 0),
            (Constantinople, 1_604_400),
            (Petersburg, 2_508_800),
            (Istanbul, 7_298_030),
            (Berlin, 16_101_500),
        ],
        merge: (25_349_537, U256::from_str_radix("8626000110427538733349499292577475819600160930", 10).unwrap()),
        timestamp_forks: [
            (Shanghai, 1_690_889_660),
            (Cancun, 1_710_181_820),
            (Prague, 1_746_021_820),
            (Osaka, 1_776_168_380),
        ],
        pseudo_forks: vec![
            (Istanbul, GnosisHardfork::TxPermission, ForkCondition::Block(9_186_425)),
            (Prague, GnosisHardfork::BalancerRewrite, ForkCondition::Timestamp(1_766_419_900)),
        ],
        deposit_contract_block: 19_469_077,
        timestamp_rewrite_blocks: BTreeMap::from([(1_766_419_900, 43_780_215)]),
        finalize_change_blocks: crate::aura::MAINNET_FINALIZE_CHANGE_BLOCKS.to_vec(),
    })
}

fn chiado() -> eyre::Result<GnosisChainSpec> {
    use EthereumHardfork::*;
    from_nethermind(Network {
        chain: Chain::from_id(10200),
        chainspec: include_str!("../../../vendor/nethermind-chainspecs/chiado.json"),
        block_forks: [
            (Frontier, 0),
            (Homestead, 0),
            (Tangerine, 0),
            (SpuriousDragon, 0),
            (Byzantium, 0),
            (Constantinople, 0),
            (Petersburg, 0),
            (Istanbul, 0),
            (Berlin, 0),
        ],
        merge: (680_930, U256::from_str_radix("231708131825107706987652208063906496124457284", 10).unwrap()),
        timestamp_forks: [
            (Shanghai, 1_684_934_220),
            (Cancun, 1_706_724_940),
            (Prague, 1_741_254_220),
            (Osaka, 1_773_653_580),
        ],
        pseudo_forks: Vec::new(),
        deposit_contract_block: 155_435,
        timestamp_rewrite_blocks: BTreeMap::new(),
        finalize_change_blocks: Vec::new(),
    })
}

/// The subset of Nethermind's chainspec format megarpc reads.
#[derive(Deserialize)]
struct NmChainspec {
    engine: NmEngine,
    params: BTreeMap<String, Value>,
    genesis: NmGenesis,
    accounts: BTreeMap<Address, NmAccount>,
    /// enode URLs, or ENRs (which aren't used).
    #[serde(default)]
    nodes: Vec<String>,
}

#[derive(Deserialize)]
struct NmEngine {
    #[serde(rename = "authorityRound")]
    aura: NmAura,
}

#[derive(Deserialize)]
struct NmAura {
    params: NmAuraParams,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NmAuraParams {
    validators: NmValidators,
    block_reward_contract_address: Option<Address>,
    block_reward_contract_transition: Option<Value>,
    #[serde(default)]
    block_reward_contract_transitions: BTreeMap<String, Address>,
    withdrawal_contract_address: Option<Address>,
    #[serde(default)]
    rewrite_bytecode: BTreeMap<String, BTreeMap<Address, Bytes>>,
    #[serde(default)]
    rewrite_bytecode_timestamp: BTreeMap<String, BTreeMap<Address, Bytes>>,
}

#[derive(Deserialize)]
struct NmValidators {
    multi: BTreeMap<String, NmValidatorSet>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum NmValidatorSet {
    List(#[allow(dead_code)] Vec<Address>),
    SafeContract(Address),
    Contract(Address),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NmGenesis {
    seal: NmSeal,
    difficulty: Value,
    gas_limit: Value,
    base_fee_per_gas: Option<Value>,
    #[serde(default)]
    timestamp: Option<Value>,
}

#[derive(Deserialize)]
struct NmSeal {
    #[serde(rename = "authorityRound")]
    aura: NmAuraSeal,
}

#[derive(Deserialize)]
struct NmAuraSeal {
    step: Value,
    signature: Bytes,
}

#[derive(Deserialize)]
struct NmAccount {
    balance: Option<Value>,
    nonce: Option<Value>,
    code: Option<Bytes>,
    storage: Option<BTreeMap<String, Value>>,
}

/// A chainspec number: a JSON number, a decimal string or a `0x` string.
fn number(value: &Value) -> eyre::Result<U256> {
    match value {
        Value::Number(n) => n.as_u64().map(U256::from).ok_or_else(|| eyre!("{n} is not a u64")),
        Value::String(s) => match s.strip_prefix("0x") {
            Some("") => Ok(U256::ZERO),
            Some(hex) => U256::from_str_radix(hex, 16).wrap_err_with(|| s.clone()),
            None => U256::from_str_radix(s, 10).wrap_err_with(|| s.clone()),
        },
        other => Err(eyre!("{other} is not a number")),
    }
}

/// A storage key or value: hex, with or without `0x`.
fn storage_word(text: &str) -> eyre::Result<B256> {
    let hex = text.strip_prefix("0x").unwrap_or(text);
    let word =
        if hex.is_empty() { U256::ZERO } else { U256::from_str_radix(hex, 16).wrap_err_with(|| text.to_owned())? };
    Ok(B256::from(word))
}

fn number_u64(value: &Value) -> eyre::Result<u64> {
    let n = number(value)?;
    n.try_into().map_err(|_| eyre!("{n} does not fit in u64"))
}

fn from_nethermind(network: Network) -> eyre::Result<GnosisChainSpec> {
    let spec: NmChainspec = serde_json::from_str(network.chainspec).wrap_err("parsing chainspec")?;
    let param = |name: &str| spec.params.get(name).map(number_u64).transpose();

    // Genesis state: every account with a balance, nonce, code or storage
    // (precompile-only entries aren't accounts), zero balances included.
    let mut alloc = BTreeMap::new();
    for (address, account) in &spec.accounts {
        if account.balance.is_none() && account.nonce.is_none() && account.code.is_none() && account.storage.is_none() {
            continue;
        }
        let storage = account
            .storage
            .as_ref()
            .map(|slots| {
                slots
                    .iter()
                    .map(|(key, value)| {
                        let value = value.as_str().ok_or_else(|| eyre!("storage value {value} isn't a string"))?;
                        Ok((storage_word(key)?, storage_word(value)?))
                    })
                    .collect::<eyre::Result<BTreeMap<_, _>>>()
            })
            .transpose()?;
        let genesis_account = GenesisAccount {
            balance: account.balance.as_ref().map(number).transpose()?.unwrap_or_default(),
            nonce: account.nonce.as_ref().map(number_u64).transpose()?,
            code: account.code.clone(),
            storage,
            private_key: None,
            ..Default::default()
        };
        alloc.insert(*address, genesis_account);
    }

    let genesis = Genesis {
        config: alloy_genesis::ChainConfig { chain_id: network.chain.id(), ..Default::default() },
        nonce: 0,
        timestamp: spec.genesis.timestamp.as_ref().map(number_u64).transpose()?.unwrap_or(0),
        extra_data: Bytes::new(),
        gas_limit: number_u64(&spec.genesis.gas_limit)?,
        difficulty: number(&spec.genesis.difficulty)?,
        mix_hash: B256::ZERO,
        coinbase: Address::ZERO,
        alloc,
        base_fee_per_gas: spec.genesis.base_fee_per_gas.as_ref().map(number_u64).transpose()?.map(u128::from),
        ..Default::default()
    };

    // The fork schedule, in chronological order (reth computes fork IDs in
    // list order).
    let london = param("eip1559Transition")?.ok_or_else(|| eyre!("no London"))?;
    let ttd = number(spec.params.get("terminalTotalDifficulty").ok_or_else(|| eyre!("no TTD"))?)?;
    let mut forks: Vec<(Box<dyn Hardfork>, ForkCondition)> = Vec::new();
    let push_pseudo = |forks: &mut Vec<(Box<dyn Hardfork>, ForkCondition)>, after: EthereumHardfork| {
        for (_, fork, condition) in network.pseudo_forks.iter().filter(|(a, ..)| *a == after) {
            forks.push((Box::new(*fork), *condition));
        }
    };
    for (fork, block) in network.block_forks {
        forks.push((Box::new(fork), ForkCondition::Block(block)));
        push_pseudo(&mut forks, fork);
    }
    forks.push((Box::new(EthereumHardfork::London), ForkCondition::Block(london)));
    forks.push((
        Box::new(EthereumHardfork::Paris),
        ForkCondition::TTD { activation_block_number: network.merge.0, fork_block: None, total_difficulty: ttd },
    ));
    for (fork, timestamp) in network.timestamp_forks {
        forks.push((Box::new(fork), ForkCondition::Timestamp(timestamp)));
        push_pseudo(&mut forks, fork);
    }
    let hardforks = ChainHardforks::new(forks);

    let header = make_genesis_header(&genesis, &hardforks);
    let step = number_u64(&spec.genesis.seal.aura.step)?;
    let signature = spec.genesis.seal.aura.signature.as_ref().try_into().wrap_err("genesis seal signature")?;
    let genesis_header = GnosisHeader {
        inner: header,
        aura: Some(AuraSeal { step, signature: alloy_primitives::FixedBytes(signature) }),
    };

    let deposit_contract = spec
        .params
        .get("depositContractAddress")
        .and_then(Value::as_str)
        .map(str::parse::<Address>)
        .transpose()?
        .map(|address| DepositContract::new(address, network.deposit_contract_block, DEPOSIT_EVENT));

    let inner = ChainSpec {
        chain: network.chain,
        genesis_header: SealedHeader::seal_slow(genesis_header),
        genesis,
        paris_block_and_final_difficulty: Some(network.merge),
        hardforks,
        deposit_contract,
        base_fee_params: BaseFeeParamsKind::Constant(BaseFeeParams::ethereum()),
        prune_delete_limit: 10_000,
        blob_params: BlobScheduleBlobParams {
            cancun: blob_params(false),
            prague: blob_params(false),
            osaka: blob_params(true),
            scheduled: Vec::new(),
        },
    };

    // Gnosis's own rules.
    let aura = &spec.engine.aura.params;
    let mut block_reward_contracts = Vec::new();
    if let (Some(address), Some(from)) = (aura.block_reward_contract_address, &aura.block_reward_contract_transition) {
        block_reward_contracts.push((number_u64(from)?, address));
    }
    for (from, address) in &aura.block_reward_contract_transitions {
        block_reward_contracts.push((number_u64(&Value::String(from.clone()))?, *address));
    }
    block_reward_contracts.sort();
    // A transition at genesis takes effect from block 1: genesis isn't
    // executed.
    for (from, _) in &mut block_reward_contracts {
        *from = (*from).max(1);
    }

    let mut validator_contracts = Vec::new();
    for (from, set) in &aura.validators.multi {
        let from = number_u64(&Value::String(from.clone()))?;
        match set {
            NmValidatorSet::List(_) => {}
            NmValidatorSet::SafeContract(address) | NmValidatorSet::Contract(address) => {
                validator_contracts.push((from, *address))
            }
        }
    }
    validator_contracts.sort();

    let mut bytecode_rewrites = Vec::new();
    for (block, codes) in &aura.rewrite_bytecode {
        let block = number_u64(&Value::String(block.clone()))?;
        bytecode_rewrites.extend(codes.iter().map(|(address, code)| BytecodeRewrite {
            block,
            address: *address,
            code: code.clone(),
        }));
    }
    for (timestamp, codes) in &aura.rewrite_bytecode_timestamp {
        let timestamp = number_u64(&Value::String(timestamp.clone()))?;
        let block = *network
            .timestamp_rewrite_blocks
            .get(&timestamp)
            .ok_or_else(|| eyre!("no block known to cross rewrite timestamp {timestamp}"))?;
        bytecode_rewrites.extend(codes.iter().map(|(address, code)| BytecodeRewrite {
            block,
            address: *address,
            code: code.clone(),
        }));
    }
    bytecode_rewrites.sort_by_key(|r| r.block);

    let fee_collector = spec
        .params
        .get("feeCollector")
        .or_else(|| spec.params.get("eip1559FeeCollector"))
        .and_then(Value::as_str)
        .map(str::parse::<Address>)
        .transpose()?
        .map(|address| eyre::Ok((param("eip1559FeeCollectorTransition")?.unwrap_or(london), address)))
        .transpose()?;

    let eip1283 = match (param("eip1283Transition")?, param("eip1283DisableTransition")?) {
        (Some(from), Some(to)) if from < to => Some(from..to),
        _ => None,
    };

    let gnosis = GnosisParams {
        fee_collector,
        blob_fees_collected_from: param("eip4844FeeCollectorTransitionTimestamp")?,
        block_reward_contracts,
        withdrawal_contract: aura.withdrawal_contract_address,
        validator_contracts,
        finalize_change_blocks: network.finalize_change_blocks,
        bytecode_rewrites,
        eip1283,
        max_code_size_from: param("maxCodeSizeTransitionTimestamp")?,
        free_service_txs: (london < network.merge.0).then_some(london..network.merge.0),
    };
    let bootnodes = spec.nodes.iter().filter_map(|node| node.parse::<NodeRecord>().ok()).collect();
    Ok(GnosisChainSpec { inner, gnosis, bootnodes })
}

impl EthChainSpec for GnosisChainSpec {
    type Header = GnosisHeader;

    fn chain(&self) -> Chain {
        self.inner.chain()
    }

    fn base_fee_params_at_timestamp(&self, timestamp: u64) -> BaseFeeParams {
        self.inner.base_fee_params_at_timestamp(timestamp)
    }

    fn blob_params_at_timestamp(&self, timestamp: u64) -> Option<BlobParams> {
        EthChainSpec::blob_params_at_timestamp(&self.inner, timestamp)
    }

    fn deposit_contract(&self) -> Option<&DepositContract> {
        self.inner.deposit_contract.as_ref()
    }

    fn genesis_hash(&self) -> B256 {
        self.inner.genesis_hash()
    }

    fn prune_delete_limit(&self) -> usize {
        self.inner.prune_delete_limit
    }

    fn display_hardforks(&self) -> Box<dyn Display> {
        EthChainSpec::display_hardforks(&self.inner)
    }

    fn genesis_header(&self) -> &GnosisHeader {
        self.inner.genesis_header()
    }

    fn genesis(&self) -> &Genesis {
        self.inner.genesis()
    }

    fn bootnodes(&self) -> Option<Vec<NodeRecord>> {
        (!self.bootnodes.is_empty()).then(|| self.bootnodes.clone())
    }

    fn final_paris_total_difficulty(&self) -> Option<U256> {
        self.inner.get_final_paris_total_difficulty()
    }
}

impl Hardforks for GnosisChainSpec {
    fn fork<H: Hardfork>(&self, fork: H) -> ForkCondition {
        self.inner.fork(fork)
    }

    fn forks_iter(&self) -> impl Iterator<Item = (&dyn Hardfork, ForkCondition)> {
        self.inner.forks_iter()
    }

    fn fork_id(&self, head: &Head) -> ForkId {
        self.inner.fork_id(head)
    }

    fn latest_fork_id(&self) -> ForkId {
        self.inner.latest_fork_id()
    }

    fn fork_filter(&self, head: Head) -> ForkFilter {
        self.inner.fork_filter(head)
    }
}

impl EthereumHardforks for GnosisChainSpec {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.inner.ethereum_fork_activation(fork)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    const CHIADO_FEE_COLLECTOR: Address = address!("0x1559000000000000000000000000000000000000");

    #[test]
    fn genesis_hashes_match_the_chains() {
        assert_eq!(GNOSIS.genesis_hash(), b256!("0x4f1dd23188aab3a76b463e4af801b52b1248ef073c648cbdc4c9333d3da79756"));
        assert_eq!(
            GNOSIS.genesis_header().inner.state_root,
            b256!("0x40cf4430ecaa733787d1a65154a3b9efb560c95d9e324a23b97f0609b539133b")
        );
        assert_eq!(CHIADO.genesis_hash(), b256!("0xada44fd8d2ecab8b08f256af07ad3e777f17fb434f8f8e678b312f576212ba9a"));
        assert_eq!(
            CHIADO.genesis_header().inner.state_root,
            b256!("0x9ec3eaf4e6188dfbdd6ade76eaa88289b57c63c9a2cde8d35291d5a29e143d31")
        );
    }

    #[test]
    fn fork_ids_match_gnosis_peers() {
        let head = |number, timestamp| Head { number, timestamp, ..Default::default() };
        // Each fork hash as Gnosis's specs publish it.
        let mainnet = [
            (head(0, 0), 0xf64909b1u32),
            (head(1_604_400, 0), 0xfde2d083),
            (head(2_508_800, 0), 0xfc1d8f2f),
            (head(7_298_030, 0), 0x54d05e6c),
            (head(9_186_425, 0), 0xb6e6cd81),
            (head(16_101_500, 0), 0x069a83d9),
            (head(19_040_000, 0), 0x018479d3),
            (head(30_000_000, 1_690_889_660), 0x2efe91ba),
            (head(33_000_000, 1_710_181_820), 0x1384dfc1),
            (head(40_000_000, 1_746_021_820), 0x2f095d4a),
            (head(43_780_215, 1_766_419_910), 0xd00284ad),
            (head(48_000_000, 1_776_168_380), 0xcfca387c),
        ];
        for (head, hash) in mainnet {
            assert_eq!(GNOSIS.fork_id(&head).hash.0, hash.to_be_bytes(), "mainnet at {head:?}");
        }
        assert_eq!(GNOSIS.latest_fork_id().hash.0, 0xcfca387cu32.to_be_bytes());
        assert_eq!(CHIADO.latest_fork_id().hash.0, 0x71c457cdu32.to_be_bytes());
        assert_eq!(CHIADO.fork_id(&head(0, 0)).hash.0, 0x50d39d7bu32.to_be_bytes());
    }

    #[test]
    fn gnosis_rules_come_from_the_chainspec() {
        let g = &GNOSIS.gnosis;
        assert_eq!(GNOSIS.fee_collector(19_039_999), None);
        assert_eq!(GNOSIS.fee_collector(19_040_000), Some(address!("0x6BBe78ee9e474842Dbd4AB4987b3CeFE88426A92")));
        assert_eq!(GNOSIS.block_reward_contract(1_309), None);
        assert_eq!(GNOSIS.block_reward_contract(1_310), Some(address!("0x867305d19606aadba405ce534e303d0e225f9556")));
        assert_eq!(
            GNOSIS.block_reward_contract(48_000_000),
            Some(address!("0x481c034c6d9441db23Ea48De68BCAe812C5d39bA"))
        );
        assert_eq!(g.withdrawal_contract, Some(address!("0x0B98057eA310F4d31F2a452B414647007d1645d9")));
        assert_eq!(g.eip1283, Some(1_604_400..2_508_800));
        assert_eq!(g.max_code_size_from, Some(1_690_889_660));
        assert_eq!(g.free_service_txs, Some(19_040_000..25_349_537));
        assert_eq!(g.blob_fees_collected_from, Some(1_746_021_820));
        let rewrites: Vec<_> = g.bytecode_rewrites.iter().map(|r| (r.block, r.address, r.code.len())).collect();
        assert_eq!(
            rewrites,
            [
                (21_735_000, address!("0xf8D1677c8a0c961938bf2f9aDc3F3CFDA759A9d9"), 7645),
                (43_780_215, address!("0x506d1f9efe24f0d47853adca907eb8d89ae03207"), 1828),
            ]
        );
        assert_eq!(
            g.validator_contracts,
            [
                (1_300, address!("0x22e1229a2c5b95a60983b5577f745a603284f535")),
                (9_186_425, address!("0xB87BE9f7196F2AE084Ca1DE6af5264292976e013")),
            ]
        );

        assert_eq!(GNOSIS.bootnodes.len(), 16);

        let c = &CHIADO.gnosis;
        assert_eq!(CHIADO.fee_collector(0), Some(CHIADO_FEE_COLLECTOR));
        assert_eq!(CHIADO.block_reward_contract(1), Some(address!("0x2000000000000000000000000000000000000001")));
        assert_eq!(CHIADO.block_reward_contract(0), None);
        assert_eq!(c.eip1283, None);
        assert!(c.validator_contracts.is_empty() && c.bytecode_rewrites.is_empty());
        assert_eq!(c.free_service_txs, Some(0..680_930));
    }
}
