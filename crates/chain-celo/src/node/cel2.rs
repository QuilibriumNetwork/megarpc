//! Celo mainnet's start: its state at the Cel2 cutover (block 31,056,500), imported once.
//!
//! Celo ran as its own L1 before the cutover, and an L2 node (celo-reth, megarpc's) starts from
//! the cutover's state as op-reth's `init-state --without-ovm` does: placeholder headers below the
//! cutover, the cutover's header, and its state checked against that header's root (chain-op's
//! [`megarpc_chain_op::bedrock::import_with`]). (megarpc's history before the cutover comes from
//! its legacy import, not from the node.)
//!
//! The cutover's state is Celo L1's final state with the L2's accounts added. cLabs publishes the
//! first, op-geth's `dump --iterative`, zstd-compressed, at
//! <https://celo.fsn1.your-objectstorage.com/l1-final-state.json.zst> (16.4 GB), and the second as
//! `l2-allocs.json` (<https://storage.googleapis.com/cel2-rollup-files/celo/l2-allocs.json>, embedded
//! here). [`Cel2Dump`] merges them on the way into the import as celo-kona's
//! `scripts/append_l2_allocs.py` (`main`, MIT) does, which follows the Go migration
//! (celo-org/optimism's `state.go`, `applyAllocsToState` and `setupUnreleasedTreasury`):
//!
//! 1. an L2 account the L1 lacks is created with the L2's code, nonce and storage, and no balance;
//! 2. one the L1 has is kept as it was if allowlisted so (deterministic deployments the L1 already
//!    had), or
//! 3. gets the L2's code alone if allowlisted that way (Create2Deployer);
//! 4. any other L1 account with code or a nonce is an error, and
//! 5. a balance-only one keeps its balance and takes the L2's code, nonce and storage;
//!
//! the unreleased treasury's balance becomes its post-migration value (checked: the 1e27 ceiling
//! less CELO's total supply plus the treasury's L1 balance), the L1 dump's zero-address entry gets
//! the address it lacks, and the L2's zero-valued slots are dropped (the trie holds none). The
//! dump's root line becomes the cutover's root; the import checks the accounts against it.

use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufRead, Read};
use std::path::Path;

use alloy_consensus::{EMPTY_OMMER_ROOT_HASH, EMPTY_ROOT_HASH, Header};
use alloy_primitives::{Address, B64, B256, U256, address, b256, bloom, bytes, uint};
use eyre::{WrapErr, bail, eyre};
use reth_db::DatabaseEnv;
use reth_node_core::node_config::NodeConfig;
use reth_optimism_chainspec::OpChainSpec;
use reth_primitives_traits::SealedHeader;
use reth_tasks::Runtime;
use serde_json::{Map, Value};

/// The cutover block: Celo mainnet's first L2 block (its spec's Bedrock block).
pub const CEL2_BLOCK: u64 = 31_056_500;

/// [`CEL2_HEADER`]'s hash.
pub const CEL2_HEADER_HASH: B256 = b256!("0x7586014e20c69b3fa7c9070baf1a7edd95833db57853126f32593b455da2e5c5");

/// The cutover's header (celo-reth's `state_import.rs`); its extra data reads "Celo L2 migration".
pub const CEL2_HEADER: Header = Header {
    difficulty: U256::ZERO,
    extra_data: bytes!("43656c6f204c32206d6967726174696f6e"),
    gas_limit: 50_000_000,
    gas_used: 0,
    logs_bloom: bloom!(
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    ),
    nonce: B64::ZERO,
    number: CEL2_BLOCK,
    parent_hash: b256!("0x4ecb0660a3b5e8bba3b3851e8926e9a44d0a61fe141e04c6e3e1c01644ce7c20"),
    receipts_root: EMPTY_ROOT_HASH,
    state_root: b256!("0xed980641a4bd4d2e84c6c8db980b7f05e95733c92be2e0045db3735efeb1d807"),
    timestamp: 1_742_957_258,
    transactions_root: EMPTY_ROOT_HASH,
    ommers_hash: EMPTY_OMMER_ROOT_HASH,
    beneficiary: address!("0x4200000000000000000000000000000000000011"),
    withdrawals_root: Some(EMPTY_ROOT_HASH),
    mix_hash: B256::ZERO,
    base_fee_per_gas: Some(0x5d240390e),
    blob_gas_used: Some(0),
    excess_blob_gas: Some(0),
    parent_beacon_block_root: Some(b256!("0x6cb2e365f9d78b9071b90e8a1f4675d378cd0867b858571dc1b172ef1d3e085c")),
    requests_hash: None,
    block_access_list_hash: None,
    slot_number: None,
};

/// The root of Celo L1's final state: the published dump's root line.
pub const L1_FINAL_STATE_ROOT: B256 = b256!("0x3817f87742aaeb96219d6c1fed8b32a562b59065116c49a53693abfd118838bc");

/// The L2's accounts at the cutover (cLabs' `l2-allocs.json`, zstd-compressed).
const L2_ALLOCS: &[u8] = include_bytes!("../../res/l2-allocs.json.zst");

const CELO_TOKEN: Address = address!("0x471ece3750da237f93b8e339c536989b8978a438");
/// The unreleased treasury.
const TREASURY: Address = address!("0x7a8c7a833565fc428cdfba20fe03fafb178a434f");
/// The treasury's balance at the cutover (the L2's, at block 31,056,500).
const TREASURY_BALANCE: U256 = uint!(292_574_923_875_528_830_166_719_349_U256);
/// The ceiling `setupUnreleasedTreasury` takes CELO's supply from: a billion CELO.
const TREASURY_CEILING: U256 = uint!(1_000_000_000_000_000_000_000_000_000_U256);

/// L2 accounts the L1 already had: `false` keeps the L1's, `true` takes the L2's code alone.
const ALLOWLIST: [(Address, bool); 14] = [
    (address!("0x000000000022d473030f116ddee9f6b43ac78ba3"), false), // Permit2
    (address!("0x0000000071727de22e5e9d8baf0edac6f37da032"), false), // EntryPoint v0.7.0
    (address!("0x13b0d85ccb8bf860b6b79af3029fca081ae9bef2"), true),  // Create2Deployer
    (address!("0x4e59b44847b379578588920ca78fbf26c0b4956c"), false), // DeterministicDeploymentProxy
    (address!("0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789"), false), // EntryPoint v0.6.0
    (address!("0x69f4d1788e39c87893c980c06edf4b7f686e2938"), false), // Safe v1.3.0
    (address!("0x7fc98430eaedbb6070b35b39d798725049088348"), false), // SenderCreator v0.6.0
    (address!("0x914d7fec6aac8cd542e72bca78b30650d45643d7"), false), // SafeSingletonFactory
    (address!("0x998739bfdaadde7c933b942a68053933098f9eda"), false), // MultiSend v1.3.0
    (address!("0xa1dabef33b3b82c7814b6d82a79e50f4ac44102b"), false), // MultiSendCallOnly v1.3.0
    (address!("0xba5ed099633d3b313e4d5f7bdc1305d3c28ba5ed"), false), // CreateX
    (address!("0xca11bde05977b3631167028862be2a173976ca11"), false), // Multicall3
    (address!("0xefc2c1444ebcc4db75e7613d20c6a62ff67a167c"), false), // SenderCreator v0.7.0
    (address!("0xfb1bffc9d739b8d520daf37df666da4c687191ea"), false), // SafeL2 v1.3.0
];

/// The L1 dump's entry for the zero address carries its hashed key in place of its address.
const ZERO_ADDRESS_KEY: &str = r#""key":"0x5380c7b7ae81a58eb98d9c78de4a1fd7fd9535fc953ed2be602daaa41767312a""#;
const ZERO_ADDRESS_FIELD: &str = r#""address":"0x0000000000000000000000000000000000000000""#;

/// Makes sure a Celo mainnet node holds the cutover's state, importing it from `dump` (the L1
/// final-state dump, compressed or not) into an empty datadir; a no-op once done.
pub(crate) fn ensure_state(
    config: &NodeConfig<OpChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    dump: Option<&Path>,
) -> eyre::Result<()> {
    megarpc_chain_op::bedrock::import_with::<super::CeloNode>(
        config,
        db,
        runtime,
        dump,
        SealedHeader::new(CEL2_HEADER, CEL2_HEADER_HASH),
        &open,
    )
}

/// Imports Celo mainnet's history before the cutover (Celo L1's blocks, [`crate::legacy`]) into
/// megarpc's index, checked against the cutover's state the node holds; a no-op once done. Runs
/// before the node starts, while the cutover's state is its latest.
pub(crate) async fn import_legacy(
    config: &NodeConfig<OpChainSpec>,
    db: &DatabaseEnv,
    runtime: &Runtime,
    legacy: &megarpc_config::LegacyConfig,
    store: std::sync::Arc<megarpc_store::ChainStore>,
) -> eyre::Result<()> {
    let chain = crate::legacy::mainnet_history();
    let spec = config.chain.clone();
    let celo = std::sync::Arc::new(crate::chainspec::CeloChain::mainnet());
    let caller = std::sync::Arc::new(megarpc_node_core::StateCaller::new(
        reth_provider::providers::BlockchainProvider::new(megarpc_chain_op::bedrock::factory::<super::CeloNode>(
            config, db, runtime,
        )?)?,
        super::config::CeloEvmConfig::new(spec, celo),
        CEL2_BLOCK,
    ));
    // The caller holds the factory (the static files and RocksDB) until it's dropped here, before
    // the node opens them.
    megarpc_node_core::legacy::import(&chain, legacy, store, caller).await
}

/// The cutover's dump, read from Celo L1's final-state dump at `path`.
pub fn open(path: &Path) -> eyre::Result<Box<dyn BufRead>> {
    let l1 = megarpc_chain_op::bedrock::open_dump(path)?;
    Ok(Box::new(Cel2Dump::new(l1).wrap_err_with(|| format!("reading {}", path.display()))?))
}

/// The L2's accounts, their zero-valued slots dropped.
fn l2_allocs() -> eyre::Result<BTreeMap<Address, Map<String, Value>>> {
    let json = zstd::decode_all(L2_ALLOCS)?;
    let raw: BTreeMap<Address, Map<String, Value>> = serde_json::from_slice(&json)?;
    Ok(raw
        .into_iter()
        .map(|(address, mut alloc)| {
            if let Some(Value::Object(storage)) = alloc.get_mut("storage") {
                storage.retain(|_, value| !value.as_str().is_some_and(is_zero_hex));
            }
            if alloc.get("storage").and_then(Value::as_object).is_some_and(Map::is_empty) {
                alloc.remove("storage");
            }
            (address, alloc)
        })
        .collect())
}

fn is_zero_hex(value: &str) -> bool {
    let digits = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value);
    digits.bytes().all(|b| b == b'0')
}

/// A balance as dumps write it: decimal, or hex with `0x`.
fn parse_amount(value: Option<&Value>) -> eyre::Result<U256> {
    let Some(value) = value else { return Ok(U256::ZERO) };
    match value {
        Value::String(s) => match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(hex) => U256::from_str_radix(hex, 16).map_err(|e| eyre!("{s}: {e}")),
            None => U256::from_str_radix(s, 10).map_err(|e| eyre!("{s}: {e}")),
        },
        Value::Number(n) => n.as_u64().map(U256::from).ok_or_else(|| eyre!("{n} isn't an amount")),
        other => Err(eyre!("{other} isn't an amount")),
    }
}

fn parse_nonce(value: Option<&Value>) -> eyre::Result<u64> {
    Ok(parse_amount(value)?.saturating_to())
}

/// The address of a dump line: its `"address"` field, read without parsing the line (whose
/// storage can run to gigabytes; the field comes last in op-geth's dumps).
fn line_address(line: &str) -> Option<Address> {
    let at = line.rfind("\"address\"")?;
    let rest = line[at + "\"address\"".len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start().strip_prefix('"')?;
    rest.get(..42)?.parse().ok()
}

/// An account built from an L2 allocation, with no balance (case 1).
fn alloc_entry(address: Address, alloc: &Map<String, Value>) -> Map<String, Value> {
    let mut entry = Map::new();
    entry.insert("address".into(), Value::String(address.to_string()));
    entry.insert("balance".into(), Value::String("0x0".into()));
    for field in ["nonce", "code", "storage"] {
        if let Some(value) = alloc.get(field) {
            entry.insert(field.into(), value.clone());
        }
    }
    entry
}

/// An L2 allocation merged into the L1's account (cases 2 to 5).
fn merge(l1: &Map<String, Value>, alloc: &Map<String, Value>, address: Address) -> eyre::Result<Map<String, Value>> {
    if let Some((_, code_only)) = ALLOWLIST.iter().find(|(a, _)| *a == address) {
        let mut merged = l1.clone();
        if *code_only && let Some(code) = alloc.get("code") {
            merged.insert("code".into(), code.clone());
        }
        return Ok(merged);
    }
    let code = l1.get("code").and_then(Value::as_str).unwrap_or("0x");
    let nonce = parse_nonce(l1.get("nonce"))?;
    if !matches!(code, "" | "0x") || nonce > 0 {
        bail!("L1 account {address} has code or a nonce ({nonce}) and isn't allowlisted for an L2 allocation");
    }
    let mut entry = alloc_entry(address, alloc);
    entry.insert("balance".into(), l1.get("balance").cloned().unwrap_or_else(|| Value::String("0x0".into())));
    Ok(entry)
}

fn line(entry: &Map<String, Value>) -> Vec<u8> {
    let mut out = serde_json::to_vec(entry).expect("a JSON map serializes");
    out.push(b'\n');
    out
}

/// Celo L1's final-state dump as the cutover's (see the module's docs), a line at a time.
pub struct Cel2Dump<R> {
    input: R,
    allocs: BTreeMap<Address, Map<String, Value>>,
    handled: HashSet<Address>,
    started: bool,
    treasury: Option<Map<String, Value>>,
    total_supply: Option<U256>,
    done: bool,
    line: String,
    out: Vec<u8>,
    pos: usize,
}

impl<R: BufRead> Cel2Dump<R> {
    pub fn new(input: R) -> eyre::Result<Self> {
        Ok(Self {
            input,
            allocs: l2_allocs().wrap_err("Celo's L2 allocations")?,
            handled: HashSet::new(),
            started: false,
            treasury: None,
            total_supply: None,
            done: false,
            line: String::new(),
            out: Vec::new(),
            pos: 0,
        })
    }

    /// The next output: a line (or none), or the dump's end.
    fn advance(&mut self) -> eyre::Result<()> {
        self.line.clear();
        if self.input.read_line(&mut self.line)? == 0 {
            return self.finish();
        }
        if !self.started {
            self.started = true;
            let root = megarpc_chain_op::bedrock::dump_root(self.line.as_bytes())?;
            if root != L1_FINAL_STATE_ROOT {
                bail!("a dump of state root {root}, not of Celo L1's final state ({L1_FINAL_STATE_ROOT})");
            }
            self.out.extend_from_slice(format!("{{\"root\":\"{}\"}}\n", CEL2_HEADER.state_root).as_bytes());
            return Ok(());
        }
        if self.line.contains(ZERO_ADDRESS_KEY) {
            self.line = self.line.replace(ZERO_ADDRESS_KEY, ZERO_ADDRESS_FIELD);
        }
        let Some(address) = line_address(&self.line) else {
            self.out.extend_from_slice(self.line.as_bytes());
            return Ok(());
        };
        if address != CELO_TOKEN && address != TREASURY && !self.allocs.contains_key(&address) {
            self.out.extend_from_slice(self.line.as_bytes());
            return Ok(());
        }
        let account: Map<String, Value> =
            serde_json::from_str(&self.line).wrap_err_with(|| format!("the dump's account {address}"))?;
        if address == TREASURY {
            self.treasury = Some(account);
            return Ok(());
        }
        if address == CELO_TOKEN {
            let storage = account.get("storage").and_then(Value::as_object);
            let supply = storage.and_then(|s| {
                s.get("0x0000000000000000000000000000000000000000000000000000000000000002").or_else(|| s.get("0x2"))
            });
            if let Some(Value::String(supply)) = supply {
                let digits = supply.strip_prefix("0x").unwrap_or(supply);
                self.total_supply =
                    Some(U256::from_str_radix(digits, 16).map_err(|e| eyre!("CELO's total supply {supply}: {e}"))?);
            }
        }
        match self.allocs.get(&address) {
            Some(alloc) => {
                let merged = merge(&account, alloc, address)?;
                self.out.extend_from_slice(&line(&merged));
                self.handled.insert(address);
            }
            None => self.out.extend_from_slice(self.line.as_bytes()),
        }
        Ok(())
    }

    /// The L2 accounts the L1 lacked, and the treasury, after the dump's own accounts.
    fn finish(&mut self) -> eyre::Result<()> {
        for (address, alloc) in &self.allocs {
            if *address != TREASURY && !self.handled.contains(address) {
                self.out.extend_from_slice(&line(&alloc_entry(*address, alloc)));
            }
        }
        let l1_balance = parse_amount(self.treasury.as_ref().and_then(|t| t.get("balance")))?;
        let mut treasury = match (self.treasury.take(), self.allocs.get(&TREASURY)) {
            (Some(l1), Some(alloc)) => merge(&l1, alloc, TREASURY)?,
            (None, Some(alloc)) => alloc_entry(TREASURY, alloc),
            (Some(l1), None) => l1,
            (None, None) => {
                let mut entry = Map::new();
                entry.insert("address".into(), Value::String(TREASURY.to_string()));
                entry
            }
        };
        treasury.insert("balance".into(), Value::String(format!("{TREASURY_BALANCE:#x}")));
        self.out.extend_from_slice(&line(&treasury));
        let supply = self.total_supply.ok_or_else(|| eyre!("the dump has no CELO total supply"))?;
        let expected = TREASURY_CEILING - supply + l1_balance;
        if expected != TREASURY_BALANCE {
            bail!(
                "the treasury's cutover balance {TREASURY_BALANCE} isn't the ceiling less CELO's supply {supply} plus its \
                 L1 balance {l1_balance} ({expected})"
            );
        }
        self.done = true;
        Ok(())
    }
}

impl<R: BufRead> BufRead for Cel2Dump<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.pos >= self.out.len() && !self.done {
            self.out.clear();
            self.pos = 0;
            self.advance().map_err(io::Error::other)?;
        }
        Ok(&self.out[self.pos..])
    }

    fn consume(&mut self, amount: usize) {
        self.pos = (self.pos + amount).min(self.out.len());
    }
}

impl<R: BufRead> Read for Cel2Dump<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        self.consume(n);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cutover_header_hashes_to_its_hash() {
        assert_eq!(CEL2_HEADER.hash_slow(), CEL2_HEADER_HASH);
        assert_eq!(std::str::from_utf8(&CEL2_HEADER.extra_data).unwrap(), "Celo L2 migration");
    }

    #[test]
    fn constants() {
        assert_eq!(TREASURY_BALANCE, U256::from(292_574_923_875_528_830_166_719_349u128));
        assert_eq!(TREASURY_CEILING, U256::from(1_000_000_000u128 * 10u128.pow(18)));
    }

    #[test]
    fn the_embedded_allocations_are_cleaned() {
        let allocs = l2_allocs().unwrap();
        assert_eq!(allocs.len(), 2080);
        for alloc in allocs.values() {
            if let Some(storage) = alloc.get("storage").and_then(Value::as_object) {
                assert!(!storage.is_empty());
                assert!(storage.values().all(|v| !v.as_str().is_some_and(is_zero_hex)));
            }
        }
    }

    #[test]
    fn a_lines_address() {
        let line = r#"{"balance":"0","nonce":1,"storage":{"0x01":"02"},"address":"0x4201c983cc432ffa65a0035df4e3a460f9a460c8","key":"0x00"}"#;
        assert_eq!(line_address(line), Some(address!("0x4201c983cc432ffa65a0035df4e3a460f9a460c8")));
        assert_eq!(line_address(r#"{"root":"0x00"}"#), None);
    }

    fn account(fields: Value) -> Map<String, Value> {
        fields.as_object().unwrap().clone()
    }

    #[test]
    fn merging_follows_the_migration() {
        let alloc = account(serde_json::json!({"balance": "0x5", "nonce": "0x1", "code": "0x60", "storage": {"0x01": "0x02"}}));
        let some = address!("0x00000000000000000000000000000000000000a1");

        // balance-only: the L1's balance, the L2's code, nonce and storage
        let merged = merge(&account(serde_json::json!({"balance": "7", "nonce": 0})), &alloc, some).unwrap();
        assert_eq!(merged["balance"], "7");
        assert_eq!(merged["code"], "0x60");
        assert_eq!(merged["nonce"], "0x1");
        assert_eq!(merged["storage"]["0x01"], "0x02");

        // code or a nonce on the L1, not allowlisted: an error
        assert!(merge(&account(serde_json::json!({"balance": "0", "nonce": 3})), &alloc, some).is_err());
        assert!(merge(&account(serde_json::json!({"balance": "0", "code": "0x00"})), &alloc, some).is_err());

        // allowlisted: kept, or the L2's code alone
        let l1 = account(serde_json::json!({"balance": "9", "nonce": 1, "code": "0xff"}));
        assert_eq!(merge(&l1, &alloc, ALLOWLIST[0].0).unwrap(), l1);
        let create2 = merge(&l1, &alloc, address!("0x13b0d85ccb8bf860b6b79af3029fca081ae9bef2")).unwrap();
        assert_eq!((create2["code"].as_str(), create2["nonce"].as_u64(), create2["balance"].as_str()), (Some("0x60"), Some(1), Some("9")));

        // the L1 lacks it: no balance
        let new = alloc_entry(some, &alloc);
        assert_eq!(new["balance"], "0x0");
    }

    /// A small L1 dump through the merge: its root line, the zero address's fix, an L2 account
    /// merged and the treasury's balance set, the remaining L2 accounts appended.
    #[test]
    fn a_dump_is_merged() {
        let supply = TREASURY_CEILING - TREASURY_BALANCE + U256::from(10);
        let dump = format!(
            "{{\"root\":\"{L1_FINAL_STATE_ROOT}\"}}\n\
             {{\"balance\":\"1\",\"nonce\":0,{ZERO_ADDRESS_KEY}}}\n\
             {{\"balance\":\"0\",\"nonce\":1,\"code\":\"0x00\",\"storage\":{{\"0x0000000000000000000000000000000000000000000000000000000000000002\":\"{supply:x}\"}},\"address\":\"{CELO_TOKEN}\"}}\n\
             {{\"balance\":\"10\",\"nonce\":0,\"address\":\"{TREASURY}\"}}\n\
             {{\"balance\":\"3\",\"nonce\":0,\"address\":\"0x00000000000000000000000000000000000000b2\"}}\n"
        );
        let mut merged = Cel2Dump::new(dump.as_bytes()).unwrap();
        let mut text = String::new();
        merged.read_to_string(&mut text).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], format!("{{\"root\":\"{}\"}}", CEL2_HEADER.state_root));
        assert!(lines[1].contains(ZERO_ADDRESS_FIELD), "{}", lines[1]);
        assert_eq!(line_address(lines[2]), Some(CELO_TOKEN));
        // everything but the treasury in the dump's order, then the L2's other accounts, then the treasury
        let last: Value = serde_json::from_str(lines.last().unwrap()).unwrap();
        assert_eq!(line_address(lines.last().unwrap()), Some(TREASURY));
        assert_eq!(last["balance"], format!("{TREASURY_BALANCE:#x}"));
        let in_dump = [Address::ZERO, CELO_TOKEN, TREASURY, address!("0x00000000000000000000000000000000000000b2")];
        let appended = l2_allocs().unwrap().keys().filter(|a| !in_dump.contains(a)).count();
        assert_eq!(lines.len(), 5 + appended);
    }

    #[test]
    fn a_dump_of_another_state_is_refused() {
        let dump = format!("{{\"root\":\"{}\"}}\n", B256::repeat_byte(1));
        let mut merged = Cel2Dump::new(dump.as_bytes()).unwrap();
        assert!(merged.fill_buf().is_err());
    }
}
