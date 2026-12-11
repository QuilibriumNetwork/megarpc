//! Query logic shared by every transport.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, Bytes, U256};
use alloy_sol_types::{SolCall, sol};
use megarpc_store::{ActivityEntry, BalanceSource, ChainStore, HoldingsStore, TransferPage};
use megarpc_types::{
    AccountId, AssetId, AssetInfo, BalanceAt, BlockRef, CallOutcome, ChainBackend, ChainId, Content, Erc721Ownership,
    Namespace, OutPoint, SyncState, TokenBalance, TokenMetadata, TokenType, Transfer, TransferQuery, Utxo,
};
use tokio::sync::broadcast;

use crate::{ApiError, Result};

sol! {
    function balanceOf(address owner) returns (uint256);
}

mod erc1155 {
    alloy_sol_types::sol! {
        function balanceOf(address owner, uint256 id) returns (uint256);
    }
}

/// Where a chain's indexed data lives.
#[derive(Clone)]
pub enum ChainData {
    /// An EVM chain: current token state and full history.
    Evm(Arc<ChainStore>),
    /// A non-EVM chain: current holdings, unspent outputs and recent activity.
    Holdings(Arc<HoldingsStore>),
}

/// A chain the API serves.
#[derive(Clone)]
pub struct ChainEntry {
    pub chain_id: ChainId,
    pub name: String,
    /// The execution family running it, reported as `adapter`.
    pub family: String,
    pub data: ChainData,
    /// The chain's state (an EVM chain's) and health.
    pub backend: Arc<dyn ChainBackend>,
    /// The chain's node's own JSON-RPC, for `eth_`, `net_` and `web3_` methods megarpc doesn't
    /// answer itself.
    pub node_rpc: Option<Arc<dyn megarpc_types::NodeRpc>>,
}

impl ChainEntry {
    /// The EVM stores, for the queries only EVM chains answer.
    pub fn evm(&self) -> Result<&Arc<ChainStore>> {
        match &self.data {
            ChainData::Evm(store) => Ok(store),
            ChainData::Holdings(_) => Err(ApiError::InvalidArgument(format!(
                "chain {} isn't an EVM chain: ask for its holdings, utxos or activity",
                self.chain_id
            ))),
        }
    }

    fn holdings_store(&self) -> Option<&Arc<HoldingsStore>> {
        match &self.data {
            ChainData::Holdings(store) => Some(store),
            ChainData::Evm(_) => None,
        }
    }

    fn sync_state(&self) -> Result<Option<SyncState>> {
        Ok(match &self.data {
            ChainData::Evm(store) => store.hot().sync_state()?,
            ChainData::Holdings(store) => store.sync_state()?,
        })
    }
}

/// A chain as listed by the API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainInfo {
    pub chain_id: ChainId,
    pub name: String,
    pub adapter: String,
    pub is_healthy: bool,
    /// Why the chain is or isn't healthy: what it's stuck on, or how far it has indexed.
    pub health_detail: String,
    pub last_block: u64,
    pub is_syncing: bool,
}

/// Everything an address holds on one EVM chain, as the Go version listed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Portfolio {
    pub native: BalanceAt,
    pub tokens: Vec<TokenBalance>,
    pub nfts: Vec<Erc721Ownership>,
}

/// One asset an account holds, with its display metadata when known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetHolding {
    pub asset: AssetId,
    pub amount: U256,
    pub info: Option<AssetInfo>,
}

/// Everything an account holds on any chain, as of a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holdings {
    pub block_number: u64,
    /// The native currency first (even at zero), then each asset held.
    pub holdings: Vec<AssetHolding>,
}

/// A page of an account's unspent outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoPage {
    pub block_number: u64,
    pub utxos: Vec<Utxo>,
    /// Where the next page starts, if this one is full.
    pub next: Option<OutPoint>,
}

/// A page of an account's recent activity, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityPage {
    /// How far back activity is kept.
    pub window: Duration,
    /// The first block whose activity is kept.
    pub since_block: u64,
    pub entries: Vec<ActivityEntry>,
    /// Where the next page starts (a block and transaction index), if this one is full.
    pub next: Option<(u64, u32)>,
}

/// Page sizes for the paged holdings queries.
pub(crate) const DEFAULT_PAGE: usize = 100;
pub(crate) const MAX_PAGE: usize = 1000;

fn page_size(limit: Option<usize>) -> usize {
    match limit {
        None | Some(0) => DEFAULT_PAGE,
        Some(n) => n.min(MAX_PAGE),
    }
}

const STREAM_BUFFER: usize = 1024;

/// The queries the APIs answer, over every enabled chain.
pub struct QueryService {
    chains: BTreeMap<ChainId, ChainEntry>,
    default_chain: Option<ChainId>,
    streams: BTreeMap<ChainId, broadcast::Sender<Transfer>>,
}

impl QueryService {
    /// `default_chain` is the chain `eth_*` JSON-RPC methods use when the
    /// request doesn't name one; with a single chain it defaults to that one.
    pub fn new(chains: Vec<ChainEntry>, default_chain: Option<ChainId>) -> Self {
        let chains: BTreeMap<_, _> = chains.into_iter().map(|c| (c.chain_id, c)).collect();
        let default_chain = default_chain.or_else(|| (chains.len() == 1).then(|| *chains.keys().next().expect("one")));
        let streams = chains.keys().map(|id| (*id, broadcast::channel(STREAM_BUFFER).0)).collect();
        Self { chains, default_chain, streams }
    }

    pub fn default_chain(&self) -> Option<ChainId> {
        self.default_chain
    }

    pub(crate) fn chain(&self, chain_id: ChainId) -> Result<&ChainEntry> {
        self.chains.get(&chain_id).ok_or_else(|| ApiError::NotFound(format!("chain {chain_id} not found")))
    }

    /// A chain named by a request (a number or a CAIP-2 id) that this deployment serves, so
    /// what else the request names can be read in its form.
    pub(crate) fn served(&self, chain: &str) -> Result<ChainId> {
        let chain_id = crate::encode::chain_id(chain)?;
        self.chain(chain_id)?;
        Ok(chain_id)
    }

    pub async fn native_balance(&self, chain_id: ChainId, owner: Address, at: BlockRef) -> Result<BalanceAt> {
        let chain = self.chain(chain_id)?;
        chain.evm()?;
        Ok(chain.backend.native_balance(owner, at).await?)
    }

    /// An ERC-20 balance: from the index, or from state for tokens that
    /// change balances without events.
    pub async fn erc20_balance(&self, chain_id: ChainId, owner: Address, token: Address) -> Result<U256> {
        let chain = self.chain(chain_id)?;
        let store = chain.evm()?;
        match store.hot().balance_source(token)? {
            BalanceSource::Logs => Ok(store.hot().erc20_balance(owner, token)?),
            BalanceSource::StateQuery => balance_of(chain, owner, token).await,
        }
    }

    pub fn erc721_owner(&self, chain_id: ChainId, token: Address, id: U256) -> Result<Address> {
        Ok(self.chain(chain_id)?.evm()?.hot().erc721_owner(token, id)?.unwrap_or(Address::ZERO))
    }

    /// An ERC-1155 balance: from the index, or from state for tokens that change balances without
    /// events.
    pub async fn erc1155_balance(&self, chain_id: ChainId, owner: Address, token: Address, id: U256) -> Result<U256> {
        let chain = self.chain(chain_id)?;
        let store = chain.evm()?;
        match store.hot().balance_source(token)? {
            BalanceSource::Logs => Ok(store.hot().erc1155_balance(owner, token, id)?),
            BalanceSource::StateQuery => balance_of_id(chain, owner, token, id).await,
        }
    }

    /// ERC-20 holdings and ERC-1155 positions.
    pub async fn tokens_for_owner(&self, chain_id: ChainId, owner: Address) -> Result<Vec<TokenBalance>> {
        let chain = self.chain(chain_id)?;
        let hot = chain.evm()?.hot();
        let mut tokens = Vec::new();
        for mut t in hot.tokens_for_owner(owner)? {
            if hot.balance_source(t.token_address)? == BalanceSource::StateQuery {
                t.balance = balance_of(chain, owner, t.token_address).await?;
                if t.balance.is_zero() {
                    continue;
                }
            }
            tokens.push(t);
        }
        for mut p in hot.erc1155_for_owner(owner)? {
            if hot.balance_source(p.token_address)? == BalanceSource::StateQuery {
                p.balance = balance_of_id(chain, owner, p.token_address, p.token_id).await?;
                if p.balance.is_zero() {
                    continue;
                }
            }
            tokens.push(TokenBalance {
                chain_id,
                owner,
                token_address: p.token_address,
                token_type: TokenType::Erc1155,
                balance: p.balance,
                token_id: Some(p.token_id),
            });
        }
        Ok(tokens)
    }

    pub fn nfts_for_owner(&self, chain_id: ChainId, owner: Address) -> Result<Vec<Erc721Ownership>> {
        Ok(self.chain(chain_id)?.evm()?.hot().nfts_for_owner(owner)?)
    }

    pub async fn portfolio(&self, chain_id: ChainId, owner: Address) -> Result<Portfolio> {
        Ok(Portfolio {
            native: self.native_balance(chain_id, owner, BlockRef::IndexedHead).await?,
            tokens: self.tokens_for_owner(chain_id, owner).await?,
            nfts: self.nfts_for_owner(chain_id, owner)?,
        })
    }

    pub async fn transfers(&self, chain_id: ChainId, address: Address, query: TransferQuery) -> Result<TransferPage> {
        let store = self.chain(chain_id)?.evm()?.clone();
        tokio::task::spawn_blocking(move || store.cold().transfers(address, &query))
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .map_err(Into::into)
    }

    pub fn token_metadata(&self, chain_id: ChainId, token: Address) -> Result<Option<TokenMetadata>> {
        Ok(self.chain(chain_id)?.evm()?.cold().token_metadata(token)?)
    }

    pub fn sync_status(&self, chain_id: ChainId) -> Result<Option<SyncState>> {
        self.chain(chain_id)?.sync_state()
    }

    /// Runs a read-only call against the chain's state.
    pub async fn call(&self, chain_id: ChainId, to: Address, data: Bytes, at: BlockRef) -> Result<CallOutcome> {
        let chain = self.chain(chain_id)?;
        chain.evm()?;
        Ok(chain.backend.call(to, data, at).await?)
    }

    pub fn chains(&self) -> Result<Vec<ChainInfo>> {
        self.chains
            .values()
            .map(|c| {
                let state = c.sync_state()?;
                let health = c.backend.health();
                Ok(ChainInfo {
                    chain_id: c.chain_id,
                    name: c.name.clone(),
                    adapter: c.family.clone(),
                    // The backend knows whether its index is current: an
                    // idle chain whose node has produced nothing new is fine.
                    is_healthy: health.healthy,
                    health_detail: health.detail,
                    last_block: state.as_ref().map_or(0, |s| s.last_block),
                    is_syncing: state.as_ref().is_some_and(|s| s.is_syncing),
                })
            })
            .collect()
    }

    /// An account's balance of one asset, on any chain.
    pub async fn balance(&self, chain_id: ChainId, account: &AccountId, asset: &AssetId) -> Result<BalanceAt> {
        let chain = self.chain(chain_id)?;
        let head = || Ok::<_, ApiError>(chain.sync_state()?.map_or(0, |s| s.last_block));
        if let Some(store) = chain.holdings_store() {
            return Ok(BalanceAt { balance: store.balance(account, asset)?, block_number: head()? });
        }
        let owner = evm_owner(chain_id, account)?;
        let balance = match asset {
            AssetId::Native => return self.native_balance(chain_id, owner, BlockRef::IndexedHead).await,
            AssetId::Erc20(token) => self.erc20_balance(chain_id, owner, *token).await?,
            AssetId::Erc721 { contract, id } => U256::from(self.erc721_owner(chain_id, *contract, *id)? == owner),
            AssetId::Erc1155 { contract, id } => self.erc1155_balance(chain_id, owner, *contract, *id).await?,
            other => return Err(not_on_chain(chain_id, other)),
        };
        Ok(BalanceAt { balance, block_number: head()? })
    }

    /// Everything an account holds, on any chain.
    pub async fn holdings(&self, chain_id: ChainId, account: &AccountId) -> Result<Holdings> {
        let chain = self.chain(chain_id)?;
        if let Some(store) = chain.holdings_store() {
            let mut holdings: Vec<AssetHolding> = store
                .holdings(account)?
                .into_iter()
                .map(|h| Ok(AssetHolding { info: store.asset_info(&h.asset)?, asset: h.asset, amount: h.amount }))
                .collect::<Result<_>>()?;
            if holdings.first().is_none_or(|h| h.asset != AssetId::Native) {
                holdings.insert(0, AssetHolding { asset: AssetId::Native, amount: U256::ZERO, info: None });
            }
            let block_number = store.sync_state()?.map_or(0, |s| s.last_block);
            return Ok(Holdings { block_number, holdings });
        }
        let owner = evm_owner(chain_id, account)?;
        let store = chain.evm()?;
        let native = self.native_balance(chain_id, owner, BlockRef::IndexedHead).await?;
        let info = |token: Address| -> Result<Option<AssetInfo>> {
            Ok(store.cold().token_metadata(token)?.map(|m| AssetInfo {
                name: m.name,
                symbol: m.symbol,
                decimals: m.decimals,
            }))
        };
        let mut holdings = vec![AssetHolding { asset: AssetId::Native, amount: native.balance, info: None }];
        for t in self.tokens_for_owner(chain_id, owner).await? {
            let asset = match t.token_id {
                Some(id) => AssetId::Erc1155 { contract: t.token_address, id },
                None => AssetId::Erc20(t.token_address),
            };
            holdings.push(AssetHolding { asset, amount: t.balance, info: info(t.token_address)? });
        }
        for n in self.nfts_for_owner(chain_id, owner)? {
            holdings.push(AssetHolding {
                asset: AssetId::Erc721 { contract: n.token_address, id: n.token_id },
                amount: U256::from(1),
                info: info(n.token_address)?,
            });
        }
        Ok(Holdings { block_number: native.block_number, holdings })
    }

    /// Who holds a unique item (an ERC-721 token, a Solana NFT, an inscription).
    pub fn asset_owner(&self, chain_id: ChainId, asset: &AssetId) -> Result<Option<AccountId>> {
        let chain = self.chain(chain_id)?;
        if !asset.is_unique() {
            return Err(ApiError::InvalidArgument(format!("a {} asset has holders, not an owner", asset.kind())));
        }
        if let Some(store) = chain.holdings_store() {
            return Ok(store.owner(asset)?);
        }
        match asset {
            AssetId::Erc721 { contract, id } => {
                let owner = self.erc721_owner(chain_id, *contract, *id)?;
                Ok((owner != Address::ZERO).then(|| AccountId::evm(owner)))
            }
            other => Err(not_on_chain(chain_id, other)),
        }
    }

    /// A unique item's content, on a chain whose items carry it (an Ordinals inscription).
    pub async fn content(&self, chain_id: ChainId, asset: &AssetId) -> Result<Content> {
        let chain = self.chain(chain_id)?;
        if !asset.is_unique() {
            return Err(ApiError::InvalidArgument(format!("a {} asset has no content", asset.kind())));
        }
        chain
            .backend
            .content(asset)
            .await?
            .ok_or_else(|| ApiError::NotFound(format!("chain {chain_id} has no content for {}", asset.kind())))
    }

    /// An account's unspent outputs, on a UTXO chain.
    pub fn utxos(
        &self,
        chain_id: ChainId,
        account: &AccountId,
        after: Option<OutPoint>,
        limit: Option<usize>,
    ) -> Result<UtxoPage> {
        let chain = self.chain(chain_id)?;
        let store = match chain.holdings_store() {
            Some(store) if matches!(chain_id.namespace(), Namespace::Bip122 | Namespace::Kaspa) => store,
            _ => return Err(ApiError::InvalidArgument(format!("chain {chain_id} has no unspent outputs"))),
        };
        let limit = page_size(limit);
        let utxos = store.utxos(account, after, limit)?;
        let next = (utxos.len() == limit).then(|| utxos.last().map(|u| u.outpoint)).flatten();
        Ok(UtxoPage { block_number: store.sync_state()?.map_or(0, |s| s.last_block), utxos, next })
    }

    /// An account's recent activity, on a chain that keeps a window of it.
    pub fn activity(
        &self,
        chain_id: ChainId,
        account: &AccountId,
        before: Option<(u64, u32)>,
        limit: Option<usize>,
    ) -> Result<ActivityPage> {
        let chain = self.chain(chain_id)?;
        let Some(store) = chain.holdings_store() else {
            return Err(ApiError::InvalidArgument(format!(
                "chain {chain_id} keeps its full history: ask for its transfers"
            )));
        };
        let limit = page_size(limit);
        let entries = store.activity(account, before, limit)?;
        let next = (entries.len() >= limit).then(|| entries.last().map(|e| (e.block, e.activity.tx_index))).flatten();
        Ok(ActivityPage { window: store.activity_window(), since_block: store.activity_floor()?, entries, next })
    }

    /// Sends transfers to `StreamTransfers` subscribers. Called once blocks
    /// are safe from reorgs, since a streamed transfer can't be retracted.
    pub fn publish_transfers(&self, chain_id: ChainId, transfers: &[Transfer]) {
        if let Some(tx) = self.streams.get(&chain_id) {
            for t in transfers {
                // No subscribers is fine.
                let _ = tx.send(t.clone());
            }
        }
    }

    pub(crate) fn subscribe_transfers(&self, chain_id: ChainId) -> Result<broadcast::Receiver<Transfer>> {
        self.chain(chain_id)?.evm()?;
        Ok(self.streams[&chain_id].subscribe())
    }
}

fn evm_owner(chain_id: ChainId, account: &AccountId) -> Result<Address> {
    account.as_evm().ok_or_else(|| ApiError::InvalidArgument(format!("chain {chain_id}'s accounts are EVM addresses")))
}

fn not_on_chain(chain_id: ChainId, asset: &AssetId) -> ApiError {
    ApiError::InvalidArgument(format!("chain {chain_id} has no {} assets", asset.kind()))
}

/// `balanceOf(owner)` against the chain's state at the indexed head. An answer that isn't a
/// uint256 (no code there, a short or garbled return) counts as none, as a revert does, so one
/// token's contract can't fail its holders' lookups.
async fn balance_of(chain: &ChainEntry, owner: Address, token: Address) -> Result<U256> {
    let data = Bytes::from(balanceOfCall { owner }.abi_encode());
    Ok(match chain.backend.call(token, data, BlockRef::IndexedHead).await? {
        CallOutcome::Success(out) => balanceOfCall::abi_decode_returns(&out).unwrap_or_default(),
        CallOutcome::Revert(_) => U256::ZERO,
    })
}

/// An ERC-1155's `balanceOf(owner, id)` against the chain's state at the indexed head, read as
/// [`balance_of`] reads an ERC-20's.
async fn balance_of_id(chain: &ChainEntry, owner: Address, token: Address, id: U256) -> Result<U256> {
    let data = Bytes::from(erc1155::balanceOfCall { owner, id }.abi_encode());
    Ok(match chain.backend.call(token, data, BlockRef::IndexedHead).await? {
        CallOutcome::Success(out) => erc1155::balanceOfCall::abi_decode_returns(&out).unwrap_or_default(),
        CallOutcome::Revert(_) => U256::ZERO,
    })
}
