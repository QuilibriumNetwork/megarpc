//! The JSON-RPC API: a few `eth_*` methods answered from the index and the
//! chain's state, and the `megarpc_*` extensions.
//!
//! Requests are POSTed to any path. `eth_*` methods use the chain named by a
//! numeric path (`/1`), else the configured default chain.

use std::str::FromStr;
use std::sync::Arc;

use alloy_primitives::{B256, Bytes};
use axum::Router;
use axum::body::Bytes as Body;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use megarpc_types::{AssetId, BlockRef, CallOutcome, ChainId, TransferDirection, TransferQuery};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::encode::{self, addr, dec, hash, quantity};
use crate::views::{self, Case};
use crate::{ApiError, QueryService};

/// The largest request body accepted.
const MAX_BODY: usize = 1 << 20;
/// `balanceOf(address)`.
const BALANCE_OF: &str = "0x70a08231";

pub fn router(svc: Arc<QueryService>) -> Router {
    Router::new().fallback(handle).with_state(svc)
}

/// A JSON-RPC error object.
struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), data: None }
    }

    fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }
}

impl From<ApiError> for RpcError {
    fn from(e: ApiError) -> Self {
        let code = match e {
            ApiError::InvalidArgument(_) | ApiError::NotFound(_) => -32602,
            ApiError::Unavailable(_) => -32000,
            ApiError::Internal(_) => -32603,
        };
        Self::new(code, e.to_string())
    }
}

type RpcResult = Result<Value, RpcError>;

async fn handle(State(svc): State<Arc<QueryService>>, method: Method, uri: Uri, body: Body) -> Response {
    if method != Method::POST {
        return (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    }
    if body.len() > MAX_BODY {
        return (StatusCode::PAYLOAD_TOO_LARGE, "request too large").into_response();
    }
    let path_chain = uri.path().trim_matches('/').parse::<ChainId>().ok();
    let chain = path_chain.or(svc.default_chain());

    let reply = match serde_json::from_slice::<Value>(&body) {
        Err(_) => envelope(Value::Null, Err(RpcError::new(-32700, "parse error"))),
        Ok(Value::Array(batch)) if batch.is_empty() => envelope(Value::Null, Err(RpcError::new(-32600, "empty batch"))),
        Ok(Value::Array(batch)) => {
            let mut out = Vec::with_capacity(batch.len());
            for req in batch {
                out.push(call(&svc, chain, req).await);
            }
            Value::Array(out)
        }
        Ok(req) => call(&svc, chain, req).await,
    };
    axum::Json(reply).into_response()
}

fn envelope(id: Value, result: RpcResult) -> Value {
    match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(e) => {
            let mut error = json!({ "code": e.code, "message": e.message });
            if let Some(data) = e.data {
                error["data"] = data;
            }
            json!({ "jsonrpc": "2.0", "id": id, "error": error })
        }
    }
}

async fn call(svc: &QueryService, chain: Option<ChainId>, req: Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return envelope(id, Err(RpcError::new(-32600, "invalid request")));
    };
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    let need_chain = || {
        chain
            .ok_or_else(|| RpcError::invalid_params("no chain: POST to /{chainId} or set api.jsonrpc.default_chain_id"))
    };
    let result = match method {
        "eth_chainId" => need_chain().and_then(|c| {
            c.eip155()
                .map(|n| json!(format!("{n:#x}")))
                .ok_or_else(|| RpcError::invalid_params(format!("chain {c} isn't an EVM chain")))
        }),
        "eth_blockNumber" => async { eth_block_number(svc, need_chain()?) }.await,
        "eth_getBalance" => async { eth_get_balance(svc, need_chain()?, &params).await }.await,
        "eth_call" => async { eth_call(svc, need_chain()?, &params).await }.await,
        "megarpc_getTokens" => megarpc_get_tokens(svc, &params).await,
        "megarpc_getNFTs" => megarpc_get_nfts(svc, &params),
        "megarpc_getTransfers" => megarpc_get_transfers(svc, &params).await,
        "megarpc_getTokenMetadata" => megarpc_get_token_metadata(svc, &params),
        "megarpc_getSyncStatus" => megarpc_get_sync_status(svc, &params),
        "megarpc_listChains" => megarpc_list_chains(svc),
        "megarpc_getHoldings" => megarpc_get_holdings(svc, &params).await,
        "megarpc_getBalance" => megarpc_get_balance(svc, &params).await,
        "megarpc_getUtxos" => megarpc_get_utxos(svc, &params),
        "megarpc_getActivity" => megarpc_get_activity(svc, &params),
        "megarpc_getAssetOwner" => megarpc_get_asset_owner(svc, &params),
        "megarpc_getContent" => megarpc_get_content(svc, &params).await,
        other if passes_through(other) => return pass_through(svc, chain, &req, id, other).await,
        _ => Err(RpcError::new(-32601, "method not found")),
    };
    envelope(id, result)
}

/// The node's own namespaces megarpc passes through: what a wallet asks a node, and nothing that
/// administers it.
fn passes_through(method: &str) -> bool {
    (method.starts_with("eth_") || method.starts_with("net_") || method.starts_with("web3_"))
        && !matches!(method, "eth_subscribe" | "eth_unsubscribe")
}

/// Answers `req` with the chain's node's own JSON-RPC.
async fn pass_through(svc: &QueryService, chain: Option<ChainId>, req: &Value, id: Value, method: &str) -> Value {
    let rpc = chain.and_then(|c| svc.chain(c).ok()).and_then(|c| c.node_rpc.clone());
    let Some(rpc) = rpc.filter(|r| r.serves(method)) else {
        return envelope(id, Err(RpcError::new(-32601, "method not found")));
    };
    match rpc.raw(&req.to_string()).await {
        Ok(response) => serde_json::from_str(&response)
            .unwrap_or_else(|_| envelope(id, Err(RpcError::new(-32603, "the node's response wasn't JSON")))),
        Err(e) => envelope(id, Err(RpcError::from(ApiError::from(e)))),
    }
}

/// Answers one JSON-RPC request (an object, or a batch array) for `chain`, as the JSON-RPC
/// listener does: the private endpoint's visible class.
pub async fn answer(svc: &QueryService, chain: Option<ChainId>, req: Value) -> Value {
    match req {
        Value::Array(batch) if batch.is_empty() => envelope(Value::Null, Err(RpcError::new(-32600, "empty batch"))),
        Value::Array(batch) => {
            let mut out = Vec::with_capacity(batch.len());
            for r in batch {
                out.push(call(svc, chain, r).await);
            }
            Value::Array(out)
        }
        req => call(svc, chain, req).await,
    }
}

/// Positional parameters as an array.
fn positional(params: &Value) -> Result<&Vec<Value>, RpcError> {
    params.as_array().ok_or_else(|| RpcError::invalid_params("invalid params"))
}

/// Parses a block tag, number or EIP-1898 block object.
fn block_ref(v: Option<&Value>) -> Result<BlockRef, RpcError> {
    let invalid = || RpcError::invalid_params("invalid block");
    let parse_number = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|_| invalid());
    match v {
        None | Some(Value::Null) => Ok(BlockRef::IndexedHead),
        Some(Value::String(tag)) => match tag.as_str() {
            "latest" | "pending" | "safe" => Ok(BlockRef::IndexedHead),
            "finalized" => Ok(BlockRef::Finalized),
            "earliest" => Ok(BlockRef::Number(0)),
            n => Ok(BlockRef::Number(parse_number(n)?)),
        },
        Some(Value::Object(obj)) => {
            if let Some(h) = obj.get("blockHash").and_then(Value::as_str) {
                Ok(BlockRef::Hash(B256::from_str(h).map_err(|_| invalid())?))
            } else if let Some(n) = obj.get("blockNumber").and_then(Value::as_str) {
                block_ref(Some(&Value::String(n.to_owned())))
            } else {
                Err(invalid())
            }
        }
        _ => Err(invalid()),
    }
}

fn eth_block_number(svc: &QueryService, chain: ChainId) -> RpcResult {
    let head = svc.sync_status(chain)?.map_or(0, |s| s.last_block);
    Ok(json!(format!("{head:#x}")))
}

async fn eth_get_balance(svc: &QueryService, chain: ChainId, params: &Value) -> RpcResult {
    let args = positional(params)?;
    let owner = args.first().and_then(Value::as_str).ok_or_else(|| RpcError::invalid_params("invalid params"))?;
    let owner = encode::address(owner)?;
    let bal = svc.native_balance(chain, owner, block_ref(args.get(1))?).await?;
    Ok(json!(quantity(&bal.balance)))
}

#[derive(Deserialize)]
struct CallObject {
    to: String,
    data: Option<String>,
    input: Option<String>,
}

async fn eth_call(svc: &QueryService, chain: ChainId, params: &Value) -> RpcResult {
    let args = positional(params)?;
    let obj: CallObject = args
        .first()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .ok_or_else(|| RpcError::invalid_params("invalid call object"))?;
    let to = encode::address(&obj.to)?;
    let data = obj.input.or(obj.data).unwrap_or_default();
    let at = block_ref(args.get(1))?;

    // balanceOf at the indexed head is answered from the index.
    if at == BlockRef::IndexedHead && data.len() >= 10 && data[..10].eq_ignore_ascii_case(BALANCE_OF) {
        if data.len() < 74 {
            return Err(RpcError::invalid_params("invalid balanceOf data"));
        }
        let owner = encode::address(&data[34..74])?;
        let balance = svc.erc20_balance(chain, owner, to).await?;
        return Ok(json!(format!("0x{}", alloy_primitives::hex::encode(balance.to_be_bytes::<32>()))));
    }

    let data = Bytes::from_str(&data).map_err(|_| RpcError::invalid_params("invalid call data"))?;
    match svc.call(chain, to, data, at).await? {
        CallOutcome::Success(out) => Ok(json!(out.to_string())),
        CallOutcome::Revert(out) => {
            Err(RpcError { code: 3, message: "execution reverted".into(), data: Some(json!(out.to_string())) })
        }
    }
}

/// `megarpc_*` parameters: a non-empty array's first element, or an object.
fn named<'a, T: Deserialize<'a>>(params: &'a Value) -> Result<T, RpcError> {
    let target = match params {
        Value::Array(items) if !items.is_empty() => &items[0],
        other => other,
    };
    T::deserialize(target).map_err(|e| RpcError::invalid_params(format!("invalid params: {e}")))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OwnerParams {
    chain_id: ChainId,
    owner: String,
}

async fn megarpc_get_tokens(svc: &QueryService, params: &Value) -> RpcResult {
    let p: OwnerParams = named(params)?;
    let tokens = svc.tokens_for_owner(p.chain_id, encode::address(&p.owner)?).await?;
    Ok(Value::Array(
        tokens
            .iter()
            .map(|t| {
                let mut v = json!({
                    "tokenAddress": addr(&t.token_address),
                    "tokenType": t.token_type.as_str(),
                    "balance": dec(&t.balance),
                });
                if let Some(id) = &t.token_id {
                    v["tokenId"] = json!(dec(id));
                }
                v
            })
            .collect(),
    ))
}

fn megarpc_get_nfts(svc: &QueryService, params: &Value) -> RpcResult {
    let p: OwnerParams = named(params)?;
    let nfts = svc.nfts_for_owner(p.chain_id, encode::address(&p.owner)?)?;
    Ok(Value::Array(
        nfts.iter()
            .map(|n| {
                json!({
                    "tokenAddress": addr(&n.token_address),
                    "tokenId": dec(&n.token_id),
                    "blockNumber": n.block_number,
                })
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransferParams {
    chain_id: ChainId,
    address: String,
    #[serde(default)]
    limit: i64,
    #[serde(default)]
    offset: i64,
    #[serde(default)]
    direction: String,
    token_address: Option<String>,
    token_type: Option<String>,
    from_block: Option<u64>,
    to_block: Option<u64>,
}

async fn megarpc_get_transfers(svc: &QueryService, params: &Value) -> RpcResult {
    let p: TransferParams = named(params)?;
    let query = TransferQuery {
        limit: u32::try_from(p.limit.max(0)).unwrap_or(u32::MAX),
        offset: u64::try_from(p.offset.max(0)).unwrap_or_default(),
        direction: TransferDirection::parse(&p.direction),
        token_address: p.token_address.as_deref().map(encode::address).transpose()?,
        token_type: p.token_type.as_deref().map(encode::token_type).transpose()?,
        from_block: p.from_block,
        to_block: p.to_block,
    };
    let page = svc.transfers(p.chain_id, encode::address(&p.address)?, query).await?;
    Ok(Value::Array(
        page.transfers
            .iter()
            .map(|t| {
                let mut v = json!({
                    "blockNumber": t.block_number,
                    "txHash": hash(&t.tx_hash),
                    "from": addr(&t.from),
                    "to": addr(&t.to),
                    "tokenAddress": addr(&t.token_address),
                    "value": dec(&t.value),
                    "tokenType": t.token_type.as_str(),
                    "timestamp": t.timestamp,
                });
                if let Some(id) = &t.token_id {
                    v["tokenId"] = json!(dec(id));
                }
                v
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenParams {
    chain_id: ChainId,
    token_address: String,
}

fn megarpc_get_token_metadata(svc: &QueryService, params: &Value) -> RpcResult {
    let p: TokenParams = named(params)?;
    let meta = svc.token_metadata(p.chain_id, encode::address(&p.token_address)?)?;
    Ok(meta.map_or(Value::Null, |m| {
        json!({
            "address": addr(&m.address),
            "name": m.name,
            "symbol": m.symbol,
            "decimals": m.decimals,
            "type": m.token_type.as_str(),
        })
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChainParams {
    chain_id: ChainId,
}

fn megarpc_get_sync_status(svc: &QueryService, params: &Value) -> RpcResult {
    let p: ChainParams = named(params)?;
    let state = svc.sync_status(p.chain_id)?;
    Ok(state.map_or(Value::Null, |s| {
        json!({
            "chainId": s.chain_id,
            "lastBlock": s.last_block,
            "targetBlock": s.target_block,
            "isSyncing": s.is_syncing,
        })
    }))
}

fn megarpc_list_chains(svc: &QueryService) -> RpcResult {
    Ok(Value::Array(
        svc.chains()?
            .iter()
            .map(|c| {
                json!({
                    "chainId": c.chain_id,
                    "name": c.name,
                    "adapter": c.adapter,
                    "isHealthy": c.is_healthy,
                    "healthDetail": c.health_detail,
                    "lastBlock": c.last_block,
                    "isSyncing": c.is_syncing,
                })
            })
            .collect(),
    ))
}

/// The chain-neutral queries' parameters: `chainId` is an EVM chain's number or any chain's
/// CAIP-2 id, `address` the account in its chain's own form.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountParams {
    chain_id: ChainId,
    address: String,
    /// A CAIP-19 asset id (`megarpc_getBalance`; default the native currency).
    asset: Option<String>,
    /// `<txid>:<index>` (`megarpc_getUtxos`).
    after: Option<String>,
    /// `<block>:<tx index>` (`megarpc_getActivity`).
    before: Option<String>,
    limit: Option<usize>,
}

async fn megarpc_get_holdings(svc: &QueryService, params: &Value) -> RpcResult {
    let p: AccountParams = named(params)?;
    svc.chain(p.chain_id)?;
    let account = encode::account(p.chain_id, &p.address)?;
    let holdings = svc.holdings(p.chain_id, &account).await?;
    Ok(views::holdings(Case::Camel, p.chain_id, &account, &holdings))
}

async fn megarpc_get_balance(svc: &QueryService, params: &Value) -> RpcResult {
    let p: AccountParams = named(params)?;
    svc.chain(p.chain_id)?;
    let account = encode::account(p.chain_id, &p.address)?;
    let asset = p.asset.as_deref().map(|a| encode::asset(p.chain_id, a)).transpose()?.unwrap_or(AssetId::Native);
    let balance = svc.balance(p.chain_id, &account, &asset).await?;
    Ok(views::balance(Case::Camel, p.chain_id, &account, &asset, &balance))
}

fn megarpc_get_utxos(svc: &QueryService, params: &Value) -> RpcResult {
    let p: AccountParams = named(params)?;
    svc.chain(p.chain_id)?;
    let account = encode::account(p.chain_id, &p.address)?;
    let after = p.after.as_deref().map(|a| encode::outpoint(p.chain_id, a)).transpose()?;
    let page = svc.utxos(p.chain_id, &account, after, p.limit)?;
    Ok(views::utxos(Case::Camel, p.chain_id, &account, &page))
}

fn megarpc_get_activity(svc: &QueryService, params: &Value) -> RpcResult {
    let p: AccountParams = named(params)?;
    svc.chain(p.chain_id)?;
    let account = encode::account(p.chain_id, &p.address)?;
    let before = p.before.as_deref().map(encode::activity_cursor).transpose()?;
    let page = svc.activity(p.chain_id, &account, before, p.limit)?;
    Ok(views::activity(Case::Camel, p.chain_id, &account, &page))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssetParams {
    chain_id: ChainId,
    asset: String,
}

/// A unique item's content: its content type and encoding, and its bytes in base64.
async fn megarpc_get_content(svc: &QueryService, params: &Value) -> RpcResult {
    use base64::Engine;
    let p: AssetParams = named(params)?;
    let asset = encode::asset(p.chain_id, &p.asset)?;
    let c = svc.content(p.chain_id, &asset).await?;
    Ok(json!({
        "chainId": p.chain_id.caip2(),
        "asset": encode::asset_str(p.chain_id, &asset),
        "contentType": c.content_type,
        "contentEncoding": c.content_encoding,
        "body": base64::engine::general_purpose::STANDARD.encode(&c.body),
    }))
}

fn megarpc_get_asset_owner(svc: &QueryService, params: &Value) -> RpcResult {
    let p: AssetParams = named(params)?;
    svc.chain(p.chain_id)?;
    let asset = encode::asset(p.chain_id, &p.asset)?;
    let owner = svc.asset_owner(p.chain_id, &asset)?;
    Ok(views::owner(Case::Camel, p.chain_id, &asset, &owner))
}
