//! The REST API: the Go version's routes and snake_case JSON.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use megarpc_types::{
    AssetId, BlockRef, Erc721Ownership, TokenBalance, TokenMetadata, Transfer, TransferDirection, TransferQuery,
};
use serde_json::{Value, json};

use crate::encode::{self, addr, dec, hash};
use crate::views::{self, Case};
use crate::{ApiError, QueryService, Result};

type Svc = State<Arc<QueryService>>;

pub fn router(svc: Arc<QueryService>) -> Router {
    Router::new()
        .route("/health", get(|| async { Json(json!({ "status": "ok" })) }))
        .route("/v1/chains", get(chains))
        .route("/v1/{chain_id}/address/{address}/balance", get(native_balance))
        .route("/v1/{chain_id}/address/{address}/tokens", get(tokens))
        .route("/v1/{chain_id}/address/{address}/nfts", get(nfts))
        .route("/v1/{chain_id}/address/{address}/transfers", get(transfers))
        .route("/v1/{chain_id}/address/{address}/portfolio", get(portfolio))
        .route("/v1/{chain_id}/address/{address}/holdings", get(holdings))
        .route("/v1/{chain_id}/address/{address}/utxos", get(utxos))
        .route("/v1/{chain_id}/address/{address}/activity", get(activity))
        .route("/v1/{chain_id}/owner/{*asset}", get(asset_owner))
        .route("/v1/{chain_id}/content/{*asset}", get(content))
        .route("/v1/{chain_id}/token/{token}", get(token_metadata))
        .route("/v1/{chain_id}/token/{token}/balance/{owner}", get(erc20_balance))
        .route("/v1/{chain_id}/nft/{token}/{token_id}/owner", get(erc721_owner))
        .route("/v1/{chain_id}/erc1155/{token}/{token_id}/balance/{owner}", get(erc1155_balance))
        .with_state(svc)
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::InvalidArgument(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(json!({ "error": self.to_string() }))).into_response()
    }
}

fn reply(result: Result<Value>) -> Response {
    match result {
        Ok(v) => Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

pub(crate) fn token_json(t: &TokenBalance) -> Value {
    let mut v = json!({
        "token_address": addr(&t.token_address),
        "token_type": t.token_type.as_str(),
        "balance": dec(&t.balance),
    });
    if let Some(id) = &t.token_id {
        v["token_id"] = json!(dec(id));
    }
    v
}

fn nft_json(n: &Erc721Ownership) -> Value {
    json!({
        "token_address": addr(&n.token_address),
        "token_id": dec(&n.token_id),
        "block_number": n.block_number,
    })
}

fn transfer_json(t: &Transfer) -> Value {
    let mut v = json!({
        "block_number": t.block_number,
        "tx_hash": hash(&t.tx_hash),
        "from": addr(&t.from),
        "to": addr(&t.to),
        "token_address": addr(&t.token_address),
        "value": dec(&t.value),
        "token_type": t.token_type.as_str(),
        "timestamp": t.timestamp,
    });
    if let Some(id) = &t.token_id {
        v["token_id"] = json!(dec(id));
    }
    v
}

fn metadata_json(m: &TokenMetadata) -> Value {
    json!({
        "chain_id": m.chain_id,
        "address": addr(&m.address),
        "name": m.name,
        "symbol": m.symbol,
        "decimals": m.decimals,
        "token_type": m.token_type.as_str(),
        "total_supply": m.total_supply.as_ref().map(dec),
        "logo_uri": m.logo_uri,
        "resolved_at": m.resolved_at,
    })
}

async fn chains(State(svc): Svc) -> Response {
    reply(svc.chains().map(|chains| {
        let chains: Vec<Value> = chains
            .iter()
            .map(|c| {
                json!({
                    "chain_id": c.chain_id,
                    "name": c.name,
                    "adapter": c.adapter,
                    "is_healthy": c.is_healthy,
                    "health_detail": c.health_detail,
                    "last_block": c.last_block,
                    "is_syncing": c.is_syncing,
                })
            })
            .collect();
        json!({ "chains": chains })
    }))
}

/// The native balance (an EVM chain's as the Go version gave it), or with `?asset=<CAIP-19 id>`
/// any asset's.
async fn native_balance(
    State(svc): Svc,
    Path((chain, address)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    reply(
        async {
            let chain = encode::chain_id(&chain)?;
            if !chain.is_evm() || params.contains_key("asset") {
                svc.served(&chain.to_string())?;
                let account = encode::account(chain, &address)?;
                let asset =
                    params.get("asset").map(|a| encode::asset(chain, a)).transpose()?.unwrap_or(AssetId::Native);
                let bal = svc.balance(chain, &account, &asset).await?;
                return Ok(views::balance(Case::Snake, chain, &account, &asset, &bal));
            }
            let owner = encode::address(&address)?;
            let bal = svc.native_balance(chain, owner, BlockRef::IndexedHead).await?;
            Ok(json!({
                "chain_id": chain,
                "address": addr(&owner),
                "balance": dec(&bal.balance),
                "block_number": bal.block_number,
            }))
        }
        .await,
    )
}

async fn tokens(State(svc): Svc, Path((chain, address)): Path<(String, String)>) -> Response {
    reply(
        async {
            let (chain, owner) = (encode::chain_id(&chain)?, encode::address(&address)?);
            let tokens = svc.tokens_for_owner(chain, owner).await?;
            Ok(json!({
                "chain_id": chain,
                "owner": addr(&owner),
                "tokens": tokens.iter().map(token_json).collect::<Vec<_>>(),
            }))
        }
        .await,
    )
}

async fn nfts(State(svc): Svc, Path((chain, address)): Path<(String, String)>) -> Response {
    reply((|| {
        let (chain, owner) = (encode::chain_id(&chain)?, encode::address(&address)?);
        let nfts = svc.nfts_for_owner(chain, owner)?;
        Ok(json!({
            "chain_id": chain,
            "owner": addr(&owner),
            "nfts": nfts.iter().map(nft_json).collect::<Vec<_>>(),
        }))
    })())
}

/// Parses transfer filters from query parameters. A malformed `limit` or
/// `offset` is ignored, as before; malformed filters are rejected.
fn transfer_query(params: &HashMap<String, String>) -> Result<TransferQuery> {
    let mut q = TransferQuery::default();
    if let Some(limit) = params.get("limit").and_then(|v| v.parse().ok()) {
        q.limit = limit;
    }
    if let Some(offset) = params.get("offset").and_then(|v| v.parse().ok()) {
        q.offset = offset;
    }
    if let Some(d) = params.get("direction") {
        q.direction = TransferDirection::parse(d);
    }
    if let Some(t) = params.get("token_address") {
        q.token_address = Some(encode::address(t)?);
    }
    if let Some(t) = params.get("token_type") {
        q.token_type = Some(encode::token_type(t)?);
    }
    let block = |key: &str| {
        params
            .get(key)
            .map(|v| v.parse::<u64>().map_err(|_| ApiError::InvalidArgument(format!("invalid {key}"))))
            .transpose()
    };
    q.from_block = block("from_block")?;
    q.to_block = block("to_block")?;
    Ok(q)
}

async fn transfers(
    State(svc): Svc,
    Path((chain, address)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    reply(
        async {
            let (chain, owner) = (encode::chain_id(&chain)?, encode::address(&address)?);
            let page = svc.transfers(chain, owner, transfer_query(&params)?).await?;
            Ok(json!({
                "chain_id": chain,
                "address": addr(&owner),
                "transfers": page.transfers.iter().map(transfer_json).collect::<Vec<_>>(),
                "total": page.total,
            }))
        }
        .await,
    )
}

async fn portfolio(State(svc): Svc, Path((chain, address)): Path<(String, String)>) -> Response {
    reply(
        async {
            let (chain, owner) = (encode::chain_id(&chain)?, encode::address(&address)?);
            let p = svc.portfolio(chain, owner).await?;
            Ok(json!({
                "chain_id": chain,
                "address": addr(&owner),
                "native_balance": dec(&p.native.balance),
                "block_number": p.native.block_number,
                "tokens": p.tokens.iter().map(token_json).collect::<Vec<_>>(),
                "nfts": p.nfts.iter().map(nft_json).collect::<Vec<_>>(),
            }))
        }
        .await,
    )
}

async fn token_metadata(State(svc): Svc, Path((chain, token)): Path<(String, String)>) -> Response {
    reply((|| {
        let (chain, token) = (encode::chain_id(&chain)?, encode::address(&token)?);
        match svc.token_metadata(chain, token)? {
            Some(m) => Ok(metadata_json(&m)),
            None => Err(ApiError::NotFound("token metadata not found".to_owned())),
        }
    })())
}

async fn erc20_balance(State(svc): Svc, Path((chain, token, owner)): Path<(String, String, String)>) -> Response {
    reply(
        async {
            let chain = encode::chain_id(&chain)?;
            let (token, owner) = (encode::address(&token)?, encode::address(&owner)?);
            let balance = svc.erc20_balance(chain, owner, token).await?;
            Ok(json!({
                "chain_id": chain,
                "owner": addr(&owner),
                "token_address": addr(&token),
                "balance": dec(&balance),
            }))
        }
        .await,
    )
}

async fn erc721_owner(State(svc): Svc, Path((chain, token, id)): Path<(String, String, String)>) -> Response {
    reply((|| {
        let (chain, token, token_id) = (encode::chain_id(&chain)?, encode::address(&token)?, encode::token_id(&id)?);
        let owner = svc.erc721_owner(chain, token, token_id)?;
        Ok(json!({
            "chain_id": chain,
            "token_address": addr(&token),
            "token_id": id,
            "owner": addr(&owner),
        }))
    })())
}

async fn erc1155_balance(
    State(svc): Svc,
    Path((chain, token, id, owner)): Path<(String, String, String, String)>,
) -> Response {
    reply(
        async {
            let (chain, token, token_id) =
                (encode::chain_id(&chain)?, encode::address(&token)?, encode::token_id(&id)?);
            let owner = encode::address(&owner)?;
            let balance = svc.erc1155_balance(chain, owner, token, token_id).await?;
            Ok(json!({
                "chain_id": chain,
                "owner": addr(&owner),
                "token_address": addr(&token),
                "token_id": id,
                "balance": dec(&balance),
            }))
        }
        .await,
    )
}

fn limit(params: &HashMap<String, String>) -> Result<Option<usize>> {
    params
        .get("limit")
        .map(|l| l.parse().map_err(|_| ApiError::InvalidArgument(format!("invalid limit {l:?}"))))
        .transpose()
}

async fn holdings(State(svc): Svc, Path((chain, address)): Path<(String, String)>) -> Response {
    reply(
        async {
            let chain = svc.served(&chain)?;
            let account = encode::account(chain, &address)?;
            let holdings = svc.holdings(chain, &account).await?;
            Ok(views::holdings(Case::Snake, chain, &account, &holdings))
        }
        .await,
    )
}

/// `?after=<txid>:<index>&limit=<n>`.
async fn utxos(
    State(svc): Svc,
    Path((chain, address)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    reply((|| {
        let chain = svc.served(&chain)?;
        let account = encode::account(chain, &address)?;
        let after = params.get("after").map(|a| encode::outpoint(chain, a)).transpose()?;
        let page = svc.utxos(chain, &account, after, limit(&params)?)?;
        Ok(views::utxos(Case::Snake, chain, &account, &page))
    })())
}

/// `?before=<block>:<tx index>&limit=<n>`.
async fn activity(
    State(svc): Svc,
    Path((chain, address)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    reply((|| {
        let chain = svc.served(&chain)?;
        let account = encode::account(chain, &address)?;
        let before = params.get("before").map(|b| encode::activity_cursor(b)).transpose()?;
        let page = svc.activity(chain, &account, before, limit(&params)?)?;
        Ok(views::activity(Case::Snake, chain, &account, &page))
    })())
}

/// The owner of a unique item, `/v1/{chain}/owner/<CAIP-19 id>`.
/// A unique item's content, as its bytes with its content type (and encoding).
async fn content(State(svc): Svc, Path((chain, asset)): Path<(String, String)>) -> Response {
    let found = async {
        let chain = svc.served(&chain)?;
        let asset = encode::asset(chain, &asset)?;
        svc.content(chain, &asset).await
    };
    match found.await {
        Ok(c) => {
            let mut headers = axum::http::HeaderMap::new();
            let content_type = c.content_type.as_deref().unwrap_or("application/octet-stream");
            if let Ok(v) = axum::http::HeaderValue::from_str(content_type) {
                headers.insert(axum::http::header::CONTENT_TYPE, v);
            }
            if let Some(v) = c.content_encoding.as_deref().and_then(|e| axum::http::HeaderValue::from_str(e).ok()) {
                headers.insert(axum::http::header::CONTENT_ENCODING, v);
            }
            (headers, c.body.to_vec()).into_response()
        }
        Err(e) => e.into_response(),
    }
}

async fn asset_owner(State(svc): Svc, Path((chain, asset)): Path<(String, String)>) -> Response {
    reply((|| {
        let chain = svc.served(&chain)?;
        let asset = encode::asset(chain, &asset)?;
        let owner = svc.asset_owner(chain, &asset)?;
        Ok(views::owner(Case::Snake, chain, &asset, &owner))
    })())
}
