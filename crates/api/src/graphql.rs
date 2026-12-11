//! The GraphQL API: the Go version's query-only schema, served at
//! `/graphql`. The `transfers` filter arguments and `TokenBalance.tokenId`
//! are additions, as are the chain-neutral queries (`holdings`, `balance`,
//! `utxos`, `activity`, `assetOwner`, `chainSyncStatus`), which name chains by
//! `chain`: an EVM chain's number or any chain's CAIP-2 id.

use std::sync::Arc;

use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Schema, SimpleObject};
use async_graphql_axum::GraphQL;
use axum::Router;
use axum::routing::post_service;
use megarpc_types::{
    AssetId, AssetInfo, BlockRef, ChainId, Erc721Ownership, TokenBalance as Holding, Transfer as TransferRecord,
    TransferDirection, TransferQuery,
};

use crate::QueryService;
use crate::encode::{self, addr, dec, hash};

pub type MegarpcSchema = Schema<Query, EmptyMutation, EmptySubscription>;

pub fn schema(svc: Arc<QueryService>) -> MegarpcSchema {
    Schema::build(Query, EmptyMutation, EmptySubscription).data(svc).finish()
}

pub fn router(svc: Arc<QueryService>) -> Router {
    let schema = schema(svc);
    Router::new().route("/graphql", post_service(GraphQL::new(schema.clone())).get_service(GraphQL::new(schema)))
}

type GqlResult<T> = async_graphql::Result<T>;

fn svc<'a>(ctx: &Context<'a>) -> &'a Arc<QueryService> {
    ctx.data_unchecked::<Arc<QueryService>>()
}

fn chain(id: i64) -> GqlResult<ChainId> {
    u64::try_from(id).map(ChainId::evm).map_err(|_| async_graphql::Error::new("invalid chainId"))
}

/// A chain named by `chain` (an EVM chain's number or a CAIP-2 id) that the deployment serves.
fn any_chain(ctx: &Context<'_>, chain: &str) -> GqlResult<ChainId> {
    Ok(svc(ctx).served(chain)?)
}

fn limit(limit: Option<i64>) -> Option<usize> {
    limit.map(|l| usize::try_from(l.max(0)).unwrap_or(usize::MAX))
}

/// One asset an account holds.
#[derive(SimpleObject)]
#[graphql(name = "AssetHolding")]
pub struct AssetHoldingObject {
    /// CAIP-19.
    asset: String,
    kind: String,
    amount: String,
    name: Option<String>,
    symbol: Option<String>,
    decimals: Option<i64>,
}

impl AssetHoldingObject {
    fn new(chain: ChainId, asset: &AssetId, amount: &alloy_primitives::U256, info: &Option<AssetInfo>) -> Self {
        Self {
            asset: encode::asset_str(chain, asset),
            kind: asset.kind().to_owned(),
            amount: dec(amount),
            name: info.as_ref().map(|i| i.name.clone()),
            symbol: info.as_ref().map(|i| i.symbol.clone()),
            decimals: info.as_ref().map(|i| i64::from(i.decimals)),
        }
    }
}

#[derive(SimpleObject)]
pub struct AccountHoldings {
    chain: String,
    address: String,
    block_number: i64,
    holdings: Vec<AssetHoldingObject>,
}

#[derive(SimpleObject)]
pub struct AssetBalance {
    chain: String,
    address: String,
    /// CAIP-19.
    asset: String,
    balance: String,
    block_number: i64,
}

#[derive(SimpleObject)]
#[graphql(name = "Utxo")]
pub struct UtxoObject {
    txid: String,
    index: i64,
    value: String,
    height: i64,
    coinbase: bool,
}

#[derive(SimpleObject)]
pub struct UtxoPage {
    chain: String,
    address: String,
    block_number: i64,
    utxos: Vec<UtxoObject>,
    /// Pass as `after` for the next page.
    next: Option<String>,
}

#[derive(SimpleObject)]
#[graphql(name = "Activity")]
pub struct ActivityObject {
    block_number: i64,
    timestamp: i64,
    txid: String,
    tx_index: i64,
    /// CAIP-19.
    asset: String,
    received: String,
    sent: String,
}

#[derive(SimpleObject)]
pub struct ActivityPage {
    chain: String,
    address: String,
    window_seconds: i64,
    since_block: i64,
    activity: Vec<ActivityObject>,
    /// Pass as `before` for the next page.
    next: Option<String>,
}

#[derive(SimpleObject)]
pub struct AssetOwner {
    chain: String,
    /// CAIP-19.
    asset: String,
    owner: Option<String>,
}

#[derive(SimpleObject)]
pub struct NativeBalance {
    chain_id: i64,
    address: String,
    balance: String,
}

#[derive(SimpleObject)]
#[graphql(name = "ERC20Balance")]
pub struct Erc20Balance {
    chain_id: i64,
    owner: String,
    token_address: String,
    balance: String,
}

#[derive(SimpleObject)]
#[graphql(name = "ERC721Owner")]
pub struct Erc721Owner {
    chain_id: i64,
    token_address: String,
    token_id: String,
    owner: String,
}

#[derive(SimpleObject)]
#[graphql(name = "ERC1155Balance")]
pub struct Erc1155Balance {
    chain_id: i64,
    owner: String,
    token_address: String,
    token_id: String,
    balance: String,
}

#[derive(SimpleObject)]
pub struct TokenBalance {
    chain_id: i64,
    owner: String,
    token_address: String,
    token_type: String,
    balance: String,
    /// Set for ERC-1155 positions.
    token_id: Option<String>,
}

impl From<&Holding> for TokenBalance {
    fn from(t: &Holding) -> Self {
        Self {
            chain_id: t.chain_id.eip155().unwrap_or_default() as i64,
            owner: addr(&t.owner),
            token_address: addr(&t.token_address),
            token_type: t.token_type.as_str().to_owned(),
            balance: dec(&t.balance),
            token_id: t.token_id.as_ref().map(dec),
        }
    }
}

#[derive(SimpleObject)]
#[graphql(name = "NFTOwnership")]
pub struct NftOwnership {
    chain_id: i64,
    owner: String,
    token_address: String,
    token_id: String,
    block_number: i64,
}

impl From<&Erc721Ownership> for NftOwnership {
    fn from(n: &Erc721Ownership) -> Self {
        Self {
            chain_id: n.chain_id.eip155().unwrap_or_default() as i64,
            owner: addr(&n.owner),
            token_address: addr(&n.token_address),
            token_id: dec(&n.token_id),
            block_number: n.block_number as i64,
        }
    }
}

#[derive(SimpleObject)]
pub struct Transfer {
    chain_id: i64,
    block_number: i64,
    block_hash: String,
    tx_hash: String,
    tx_index: i64,
    log_index: i64,
    from: String,
    to: String,
    token_address: String,
    token_id: Option<String>,
    value: String,
    token_type: String,
    timestamp: i64,
}

impl From<&TransferRecord> for Transfer {
    fn from(t: &TransferRecord) -> Self {
        Self {
            chain_id: t.chain_id.eip155().unwrap_or_default() as i64,
            block_number: t.block_number as i64,
            block_hash: hash(&t.block_hash),
            tx_hash: hash(&t.tx_hash),
            tx_index: i64::from(t.tx_index),
            log_index: i64::from(t.log_index),
            from: addr(&t.from),
            to: addr(&t.to),
            token_address: addr(&t.token_address),
            token_id: t.token_id.as_ref().map(dec),
            value: dec(&t.value),
            token_type: t.token_type.as_str().to_owned(),
            timestamp: t.timestamp as i64,
        }
    }
}

#[derive(SimpleObject)]
pub struct TokenMetadata {
    chain_id: i64,
    address: String,
    name: String,
    symbol: String,
    decimals: i64,
    token_type: String,
    total_supply: Option<String>,
    logo_uri: Option<String>,
}

#[derive(SimpleObject)]
pub struct SyncStatus {
    chain_id: i64,
    last_block: i64,
    last_hash: String,
    target_block: i64,
    is_syncing: bool,
}

#[derive(SimpleObject)]
pub struct Portfolio {
    chain_id: i64,
    address: String,
    native_balance: String,
    tokens: Vec<TokenBalance>,
    nfts: Vec<NftOwnership>,
}

#[derive(SimpleObject)]
pub struct ChainInfo {
    chain_id: i64,
    /// The chain's CAIP-2 id (`eip155:1`, `kaspa:mainnet`); `chainId` is 0 outside the EVM.
    chain: String,
    name: String,
    adapter: String,
    is_healthy: bool,
    /// Why the chain is or isn't healthy: what it's stuck on, or how far it has indexed.
    health_detail: String,
    last_block: i64,
    is_syncing: bool,
}

pub struct Query;

#[Object]
impl Query {
    async fn native_balance(&self, ctx: &Context<'_>, chain_id: i64, address: String) -> GqlResult<NativeBalance> {
        let owner = encode::address(&address)?;
        let bal = svc(ctx).native_balance(chain(chain_id)?, owner, BlockRef::IndexedHead).await?;
        Ok(NativeBalance { chain_id, address: addr(&owner), balance: dec(&bal.balance) })
    }

    async fn erc20_balance(
        &self,
        ctx: &Context<'_>,
        chain_id: i64,
        owner: String,
        token_address: String,
    ) -> GqlResult<Erc20Balance> {
        let (owner, token) = (encode::address(&owner)?, encode::address(&token_address)?);
        let balance = svc(ctx).erc20_balance(chain(chain_id)?, owner, token).await?;
        Ok(Erc20Balance { chain_id, owner: addr(&owner), token_address: addr(&token), balance: dec(&balance) })
    }

    async fn erc721_owner(
        &self,
        ctx: &Context<'_>,
        chain_id: i64,
        token_address: String,
        token_id: String,
    ) -> GqlResult<Erc721Owner> {
        let (token, id) = (encode::address(&token_address)?, encode::token_id(&token_id)?);
        let owner = svc(ctx).erc721_owner(chain(chain_id)?, token, id)?;
        Ok(Erc721Owner { chain_id, token_address: addr(&token), token_id, owner: addr(&owner) })
    }

    async fn erc1155_balance(
        &self,
        ctx: &Context<'_>,
        chain_id: i64,
        owner: String,
        token_address: String,
        token_id: String,
    ) -> GqlResult<Erc1155Balance> {
        let (owner, token) = (encode::address(&owner)?, encode::address(&token_address)?);
        let balance = svc(ctx).erc1155_balance(chain(chain_id)?, owner, token, encode::token_id(&token_id)?).await?;
        Ok(Erc1155Balance {
            chain_id,
            owner: addr(&owner),
            token_address: addr(&token),
            token_id,
            balance: dec(&balance),
        })
    }

    async fn tokens_for_owner(&self, ctx: &Context<'_>, chain_id: i64, owner: String) -> GqlResult<Vec<TokenBalance>> {
        let tokens = svc(ctx).tokens_for_owner(chain(chain_id)?, encode::address(&owner)?).await?;
        Ok(tokens.iter().map(Into::into).collect())
    }

    async fn nfts_for_owner(&self, ctx: &Context<'_>, chain_id: i64, owner: String) -> GqlResult<Vec<NftOwnership>> {
        let nfts = svc(ctx).nfts_for_owner(chain(chain_id)?, encode::address(&owner)?)?;
        Ok(nfts.iter().map(Into::into).collect())
    }

    #[allow(clippy::too_many_arguments)]
    async fn transfers(
        &self,
        ctx: &Context<'_>,
        chain_id: i64,
        address: String,
        limit: Option<i64>,
        offset: Option<i64>,
        direction: Option<String>,
        token_address: Option<String>,
        token_type: Option<String>,
        from_block: Option<i64>,
        to_block: Option<i64>,
    ) -> GqlResult<Vec<Transfer>> {
        let block = |b: Option<i64>| {
            b.map(|b| u64::try_from(b).map_err(|_| async_graphql::Error::new("invalid block"))).transpose()
        };
        let query = TransferQuery {
            limit: limit.map_or(0, |l| u32::try_from(l.max(0)).unwrap_or(u32::MAX)),
            offset: offset.map_or(0, |o| u64::try_from(o.max(0)).unwrap_or_default()),
            direction: direction.as_deref().map(TransferDirection::parse).unwrap_or_default(),
            token_address: token_address.as_deref().map(encode::address).transpose()?,
            token_type: token_type.as_deref().map(encode::token_type).transpose()?,
            from_block: block(from_block)?,
            to_block: block(to_block)?,
        };
        let page = svc(ctx).transfers(chain(chain_id)?, encode::address(&address)?, query).await?;
        Ok(page.transfers.iter().map(Into::into).collect())
    }

    async fn token_metadata(
        &self,
        ctx: &Context<'_>,
        chain_id: i64,
        token_address: String,
    ) -> GqlResult<Option<TokenMetadata>> {
        let meta = svc(ctx).token_metadata(chain(chain_id)?, encode::address(&token_address)?)?;
        Ok(meta.map(|m| TokenMetadata {
            chain_id,
            address: addr(&m.address),
            name: m.name,
            symbol: m.symbol,
            decimals: i64::from(m.decimals),
            token_type: m.token_type.as_str().to_owned(),
            total_supply: m.total_supply.as_ref().map(dec),
            logo_uri: (!m.logo_uri.is_empty()).then_some(m.logo_uri),
        }))
    }

    async fn sync_status(&self, ctx: &Context<'_>, chain_id: i64) -> GqlResult<Option<SyncStatus>> {
        let id = chain(chain_id)?;
        let state = svc(ctx).sync_status(id)?;
        Ok(state.map(|s| SyncStatus {
            chain_id,
            last_block: s.last_block as i64,
            last_hash: encode::block_hash(id, &s.last_hash),
            target_block: s.target_block as i64,
            is_syncing: s.is_syncing,
        }))
    }

    async fn portfolio(&self, ctx: &Context<'_>, chain_id: i64, address: String) -> GqlResult<Portfolio> {
        let owner = encode::address(&address)?;
        let p = svc(ctx).portfolio(chain(chain_id)?, owner).await?;
        Ok(Portfolio {
            chain_id,
            address: addr(&owner),
            native_balance: dec(&p.native.balance),
            tokens: p.tokens.iter().map(Into::into).collect(),
            nfts: p.nfts.iter().map(Into::into).collect(),
        })
    }

    /// Everything an account holds, on any chain.
    async fn holdings(&self, ctx: &Context<'_>, chain: String, address: String) -> GqlResult<AccountHoldings> {
        let chain = any_chain(ctx, &chain)?;
        let account = encode::account(chain, &address)?;
        let h = svc(ctx).holdings(chain, &account).await?;
        Ok(AccountHoldings {
            chain: chain.caip2(),
            address: encode::account_str(chain, &account),
            block_number: h.block_number as i64,
            holdings: h.holdings.iter().map(|a| AssetHoldingObject::new(chain, &a.asset, &a.amount, &a.info)).collect(),
        })
    }

    /// An account's balance of one asset (a CAIP-19 id; the native currency by default).
    async fn balance(
        &self,
        ctx: &Context<'_>,
        chain: String,
        address: String,
        asset: Option<String>,
    ) -> GqlResult<AssetBalance> {
        let chain = any_chain(ctx, &chain)?;
        let account = encode::account(chain, &address)?;
        let asset = asset.as_deref().map(|a| encode::asset(chain, a)).transpose()?.unwrap_or(AssetId::Native);
        let b = svc(ctx).balance(chain, &account, &asset).await?;
        Ok(AssetBalance {
            chain: chain.caip2(),
            address: encode::account_str(chain, &account),
            asset: encode::asset_str(chain, &asset),
            balance: dec(&b.balance),
            block_number: b.block_number as i64,
        })
    }

    /// An account's unspent outputs, on Bitcoin and Kaspa.
    async fn utxos(
        &self,
        ctx: &Context<'_>,
        chain: String,
        address: String,
        after: Option<String>,
        limit: Option<i64>,
    ) -> GqlResult<UtxoPage> {
        let id = any_chain(ctx, &chain)?;
        let account = encode::account(id, &address)?;
        let after = after.as_deref().map(|a| encode::outpoint(id, a)).transpose()?;
        let page = svc(ctx).utxos(id, &account, after, self::limit(limit))?;
        Ok(UtxoPage {
            chain: id.caip2(),
            address: encode::account_str(id, &account),
            block_number: page.block_number as i64,
            utxos: page
                .utxos
                .iter()
                .map(|u| UtxoObject {
                    txid: encode::txid(id, &u.outpoint.txid),
                    index: i64::from(u.outpoint.index),
                    value: u.value.to_string(),
                    height: u.height as i64,
                    coinbase: u.coinbase,
                })
                .collect(),
            next: page.next.map(|o| encode::outpoint_str(id, &o)),
        })
    }

    /// An account's recent activity, newest first, on the chains that keep a window of it.
    async fn activity(
        &self,
        ctx: &Context<'_>,
        chain: String,
        address: String,
        before: Option<String>,
        limit: Option<i64>,
    ) -> GqlResult<ActivityPage> {
        let id = any_chain(ctx, &chain)?;
        let account = encode::account(id, &address)?;
        let before = before.as_deref().map(encode::activity_cursor).transpose()?;
        let page = svc(ctx).activity(id, &account, before, self::limit(limit))?;
        Ok(ActivityPage {
            chain: id.caip2(),
            address: encode::account_str(id, &account),
            window_seconds: page.window.as_secs() as i64,
            since_block: page.since_block as i64,
            activity: page
                .entries
                .iter()
                .map(|e| ActivityObject {
                    block_number: e.block as i64,
                    timestamp: e.timestamp as i64,
                    txid: encode::txid(id, &e.activity.txid),
                    tx_index: i64::from(e.activity.tx_index),
                    asset: encode::asset_str(id, &e.activity.asset),
                    received: dec(&e.activity.received),
                    sent: dec(&e.activity.sent),
                })
                .collect(),
            next: page.next.map(|(block, tx)| format!("{block}:{tx}")),
        })
    }

    /// Who holds a unique item (a CAIP-19 id).
    async fn asset_owner(&self, ctx: &Context<'_>, chain: String, asset: String) -> GqlResult<AssetOwner> {
        let chain = any_chain(ctx, &chain)?;
        let asset = encode::asset(chain, &asset)?;
        let owner = svc(ctx).asset_owner(chain, &asset)?;
        Ok(AssetOwner {
            chain: chain.caip2(),
            asset: encode::asset_str(chain, &asset),
            owner: owner.map(|o| encode::account_str(chain, &o)),
        })
    }

    /// Any chain's sync status.
    async fn chain_sync_status(&self, ctx: &Context<'_>, chain: String) -> GqlResult<Option<SyncStatus>> {
        let id = any_chain(ctx, &chain)?;
        let state = svc(ctx).sync_status(id)?;
        Ok(state.map(|s| SyncStatus {
            chain_id: id.eip155().unwrap_or_default() as i64,
            last_block: s.last_block as i64,
            last_hash: encode::block_hash(id, &s.last_hash),
            target_block: s.target_block as i64,
            is_syncing: s.is_syncing,
        }))
    }

    async fn chains(&self, ctx: &Context<'_>) -> GqlResult<Vec<ChainInfo>> {
        Ok(svc(ctx)
            .chains()?
            .into_iter()
            .map(|c| ChainInfo {
                chain_id: c.chain_id.eip155().unwrap_or_default() as i64,
                chain: c.chain_id.caip2(),
                name: c.name,
                adapter: c.adapter,
                is_healthy: c.is_healthy,
                health_detail: c.health_detail,
                last_block: c.last_block as i64,
                is_syncing: c.is_syncing,
            })
            .collect())
    }
}
