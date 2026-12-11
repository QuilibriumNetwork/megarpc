//! A small indexed chain for API tests.
#![allow(dead_code, unreachable_pub)]

use std::collections::HashMap;
use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, I256, U256, address};
use async_trait::async_trait;
use megarpc_api::{ChainData, ChainEntry, QueryService};
use megarpc_store::{BalanceSource, ChainStore};
use megarpc_types::{
    BackendError, BalanceAt, BalanceDelta, BlockRef, CallOutcome, ChainBackend, ChainHealth, ChainId, ContractCaller,
    IndexedBlock, SyncState, TokenMetadata, TokenType, Transfer, TransferKind,
};

pub const CHAIN: ChainId = ChainId::evm(1);
pub const ALICE: Address = address!("0x1111111111111111111111111111111111111111");
pub const BOB: Address = address!("0x2222222222222222222222222222222222222222");
pub const USDC: Address = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
pub const STETH: Address = address!("0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84");
pub const KITTY: Address = address!("0x06012c8cf97BEaD5deAe237070F9587f8E7A266d");
pub const ITEMS: Address = address!("0x76BE3b62873462d2142405439777e971754E8E77");
pub const REVERTS: Address = address!("0x000000000000000000000000000000000000dEaD");

pub const ONE_ETH: u128 = 1_000_000_000_000_000_000;

/// Native balances and contract calls, as an embedded node would answer.
pub struct FakeBackend {
    pub native: HashMap<Address, U256>,
    pub head: u64,
}

#[async_trait]
impl ContractCaller for FakeBackend {
    async fn call(&self, to: Address, data: Bytes, _at: BlockRef) -> Result<CallOutcome, BackendError> {
        if to == REVERTS {
            return Ok(CallOutcome::Revert(Bytes::from_static(&[0xde, 0xad])));
        }
        // balanceOf(ALICE) on the rebasing token.
        if to == STETH && data.len() == 36 && data[..4] == [0x70, 0xa0, 0x82, 0x31] {
            let owner = Address::from_slice(&data[16..36]);
            let balance = if owner == ALICE { U256::from(101) } else { U256::ZERO };
            return Ok(CallOutcome::Success(Bytes::from(balance.to_be_bytes::<32>().to_vec())));
        }
        // balanceOf(owner, id) on the ERC-1155: Bob holds 12 of item #3 by its state
        if to == ITEMS && data.len() == 68 && data[..4] == [0x00, 0xfd, 0xd5, 0x8e] {
            let owner = Address::from_slice(&data[16..36]);
            let balance = if owner == BOB && U256::from_be_slice(&data[36..68]) == U256::from(3) { 12u64 } else { 0 };
            return Ok(CallOutcome::Success(Bytes::from(U256::from(balance).to_be_bytes::<32>().to_vec())));
        }
        Ok(CallOutcome::Success(Bytes::from_static(&[0x2a])))
    }
}

#[async_trait]
impl ChainBackend for FakeBackend {
    async fn native_balance(&self, owner: Address, _at: BlockRef) -> Result<BalanceAt, BackendError> {
        Ok(BalanceAt { balance: self.native.get(&owner).copied().unwrap_or_default(), block_number: self.head })
    }

    fn health(&self) -> ChainHealth {
        ChainHealth { healthy: true, detail: format!("indexed {}", self.head) }
    }

    /// The inscription whose txid is all 0x99 says "hello".
    async fn content(&self, asset: &megarpc_types::AssetId) -> Result<Option<megarpc_types::Content>, BackendError> {
        Ok(match asset {
            megarpc_types::AssetId::Inscription(i) if i.txid == B256::repeat_byte(0x99) => {
                Some(megarpc_types::Content {
                    content_type: Some("text/plain;charset=utf-8".into()),
                    content_encoding: None,
                    body: Bytes::from_static(b"hello"),
                })
            }
            _ => None,
        })
    }
}

fn hash(n: u64) -> B256 {
    B256::with_last_byte(n as u8)
}

#[allow(clippy::too_many_arguments)]
fn transfer(
    block: u64,
    tx: u32,
    log: u32,
    from: Address,
    to: Address,
    token: Address,
    token_type: TokenType,
    value: u64,
    id: Option<u64>,
) -> Transfer {
    Transfer {
        chain_id: CHAIN,
        block_number: block,
        block_hash: hash(block),
        tx_hash: B256::repeat_byte(block as u8 * 16 + tx as u8),
        tx_index: tx,
        kind: TransferKind::Log,
        log_index: log,
        from,
        to,
        token_address: token,
        token_id: id.map(U256::from),
        value: U256::from(value),
        token_type,
        timestamp: 1_700_000_000 + block * 12,
        ..Default::default()
    }
}

fn delta(owner: Address, token: Address, token_type: TokenType, id: Option<u64>, d: i64, block: u64) -> BalanceDelta {
    BalanceDelta {
        chain_id: CHAIN,
        owner,
        token_address: token,
        token_id: id.map(U256::from),
        token_type,
        delta: I256::try_from(d).unwrap(),
        block_number: block,
    }
}

fn block(number: u64, transfers: Vec<Transfer>, deltas: Vec<BalanceDelta>) -> IndexedBlock {
    IndexedBlock {
        chain_id: CHAIN,
        number,
        hash: hash(number),
        parent_hash: hash(number - 1),
        timestamp: 1_700_000_000 + number * 12,
        transfers,
        deltas,
    }
}

/// Three blocks:
/// 1. 1000 USDC minted to Alice; 100 stETH to Alice (left out of the Go
///    goldens' fixture, which has no state-queried tokens).
/// 2. Alice sends Bob 300 USDC; kitty #7 minted to Alice; 10 of item #3 to Bob.
/// 3. Alice sends kitty #7 to Bob.
pub fn fixture_blocks(with_steth: bool) -> Vec<IndexedBlock> {
    use TokenType::*;
    let mut blocks = vec![
        block(
            1,
            vec![
                transfer(1, 0, 0, Address::ZERO, ALICE, USDC, Erc20, 1000, None),
                transfer(1, 1, 1, Address::ZERO, ALICE, STETH, Erc20, 100, None),
            ],
            vec![delta(ALICE, USDC, Erc20, None, 1000, 1), delta(ALICE, STETH, Erc20, None, 100, 1)],
        ),
        block(
            2,
            vec![
                transfer(2, 0, 0, ALICE, BOB, USDC, Erc20, 300, None),
                transfer(2, 1, 1, Address::ZERO, ALICE, KITTY, Erc721, 1, Some(7)),
                transfer(2, 2, 2, Address::ZERO, BOB, ITEMS, Erc1155, 10, Some(3)),
            ],
            vec![
                delta(ALICE, USDC, Erc20, None, -300, 2),
                delta(BOB, USDC, Erc20, None, 300, 2),
                delta(ALICE, KITTY, Erc721, Some(7), 1, 2),
                delta(BOB, ITEMS, Erc1155, Some(3), 10, 2),
            ],
        ),
        block(
            3,
            vec![transfer(3, 0, 0, ALICE, BOB, KITTY, Erc721, 1, Some(7))],
            vec![delta(ALICE, KITTY, Erc721, Some(7), -1, 3), delta(BOB, KITTY, Erc721, Some(7), 1, 3)],
        ),
    ];
    if !with_steth {
        blocks[0].transfers.retain(|t| t.token_address != STETH);
        blocks[0].deltas.retain(|d| d.token_address != STETH);
    }
    blocks
}

pub struct Fixture {
    pub _dir: tempfile::TempDir,
    pub svc: Arc<QueryService>,
    pub store: Arc<ChainStore>,
}

/// The EVM chain of [`fixture`] beside two non-EVM chains (see `holdings.rs`).
pub struct MultiFixture {
    pub _dir: tempfile::TempDir,
    pub svc: Arc<QueryService>,
}

pub fn fixture() -> Fixture {
    fixture_with(true)
}

/// The fixture the Go goldens were recorded from.
pub fn golden_fixture() -> Fixture {
    fixture_with(false)
}

fn fixture_with(with_steth: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let (entry, store) = evm_entry(dir.path(), with_steth);
    let svc = Arc::new(QueryService::new(vec![entry], None));
    Fixture { _dir: dir, svc, store }
}

/// A healthy backend for chains whose state isn't read through it.
pub fn idle_backend() -> Arc<FakeBackend> {
    Arc::new(FakeBackend { native: HashMap::new(), head: 0 })
}

/// The EVM chain, with `holdings` beside it.
pub fn multichain_fixture(holdings: impl FnOnce(&std::path::Path) -> Vec<ChainEntry>) -> MultiFixture {
    let dir = tempfile::tempdir().unwrap();
    let (entry, _) = evm_entry(dir.path(), true);
    let mut entries = vec![entry];
    entries.extend(holdings(dir.path()));
    MultiFixture { svc: Arc::new(QueryService::new(entries, Some(CHAIN))), _dir: dir }
}

fn evm_entry(dir: &std::path::Path, with_steth: bool) -> (ChainEntry, Arc<ChainStore>) {
    let store = Arc::new(ChainStore::open(CHAIN, dir.join("hot"), dir.join("cold.db"), 8).unwrap());
    let blocks = fixture_blocks(with_steth);
    let state = SyncState {
        chain_id: CHAIN,
        last_block: 3,
        last_hash: hash(3),
        last_update: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
        target_block: 3,
        ..Default::default()
    };
    store.apply(&blocks, &state, 0).unwrap();
    if with_steth {
        store.hot().set_balance_source(STETH, BalanceSource::StateQuery).unwrap();
    }
    store
        .cold()
        .set_token_metadata(&TokenMetadata {
            chain_id: CHAIN,
            address: USDC,
            name: "USD Coin".into(),
            symbol: "USDC".into(),
            decimals: 6,
            token_type: TokenType::Erc20,
            total_supply: Some(U256::from(1_000_000u64)),
            logo_uri: String::new(),
            resolved_at: 1_700_000_000,
        })
        .unwrap();

    let backend =
        Arc::new(FakeBackend { native: HashMap::from([(ALICE, U256::from(ONE_ETH)), (BOB, U256::from(5))]), head: 3 });
    let entry = ChainEntry {
        chain_id: CHAIN,
        name: "Ethereum".into(),
        family: "ethereum".into(),
        data: ChainData::Evm(store.clone()),
        backend,
        node_rpc: None,
    };
    (entry, store)
}
