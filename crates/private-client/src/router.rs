//! JSON-RPC over the private endpoint, so a wallet library (viem, ethers) can use it as its
//! provider. Each method goes the way its class says:
//!
//! - **Private** (PIR): `eth_getBalance` and `eth_getTransactionCount` at `latest`, `safe` or
//!   `finalized` (or no tag); `megarpc_getBalance`, `megarpc_getTokens`, `megarpc_getHoldings` and
//!   `megarpc_getNFTs` for this chain; `eth_call` of ERC-20 `balanceOf` when the owner's holdings
//!   list the token. Answers are as of the block the tables are at (the index's head).
//! - **Public** (no token): `eth_chainId` (answered locally), `eth_blockNumber`, `net_version`,
//!   `megarpc_listChains`.
//! - **Visible** (one token each, megarpc sees the request but not its sender): everything else,
//!   including `eth_call`, `eth_estimateGas`, `eth_sendRawTransaction` and other block tags. A
//!   request's id is replaced before it leaves, so ids don't link requests.
//!
//! What megarpc can still learn: a lookup's bucket, and the content (not the sender) of every
//! visible request. `eth_call`'s calldata often names the caller's own address.

use crate::ids::{self, Asset};
use alloy_primitives::{Address, U256};
use megarpc_private_proto::tables::{Holding, HoldingKind};
use serde_json::{Value, json};

use crate::client::Client;
use crate::{Error, Result};

/// A JSON-RPC error object.
#[derive(Clone, Debug, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl RpcError {
    fn invalid(message: impl Into<String>) -> Self {
        Self { code: -32602, message: message.into(), data: None }
    }
}

impl From<Error> for RpcError {
    fn from(e: Error) -> Self {
        Self { code: -32000, message: e.to_string(), data: None }
    }
}

/// The `balanceOf(address)` selector.
const BALANCE_OF: &str = "0x70a08231";

fn private_tag(tag: Option<&Value>) -> bool {
    matches!(tag.and_then(Value::as_str), None | Some("latest" | "safe" | "finalized"))
        && tag.is_none_or(|t| t.is_string())
}

fn address(v: Option<&Value>) -> Result<Address, RpcError> {
    let s = v.and_then(Value::as_str).ok_or_else(|| RpcError::invalid("invalid params"))?;
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if hex.len() != 40 {
        return Err(RpcError::invalid(format!("invalid address {s:?}")));
    }
    hex.parse::<Address>().map_err(|_| RpcError::invalid(format!("invalid address {s:?}")))
}

fn amount(h: &Holding) -> U256 {
    match h.kind {
        HoldingKind::Erc721 => U256::from(1),
        _ => U256::from_be_slice(&h.amount),
    }
}

fn id(h: &Holding) -> U256 {
    U256::from_be_slice(&h.id)
}

/// The API's order: ERC-20s by token, then ERC-1155s and ERC-721s by token and id.
fn ordered(mut holdings: Vec<Holding>) -> Vec<Holding> {
    let rank = |k: HoldingKind| match k {
        HoldingKind::Erc20 => 0,
        HoldingKind::Erc1155 => 1,
        HoldingKind::Erc721 => 2,
    };
    holdings.sort_by_key(|h| (rank(h.kind), h.token, id(h)));
    holdings
}

fn asset_of(h: &Holding) -> Asset {
    let contract = Address::from(h.token);
    match h.kind {
        HoldingKind::Erc20 => Asset::Erc20(contract),
        HoldingKind::Erc721 => Asset::Erc721 { contract, id: id(h) },
        HoldingKind::Erc1155 => Asset::Erc1155 { contract, id: id(h) },
    }
}

impl Client {
    fn chain(&self) -> u64 {
        self.config().chain_id
    }

    /// Whether a `megarpc_*` request's `chainId` is this client's chain.
    fn ours(&self, params: &Value) -> bool {
        params.get("chainId").is_some_and(|c| ids::is_chain(c, self.chain()))
    }

    /// Answers one JSON-RPC request (method and params), as its class says.
    pub async fn request(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let args = params.as_array().cloned().unwrap_or_default();
        match method {
            "eth_chainId" => Ok(json!(format!("{:#x}", self.config().chain_id))),
            "eth_getBalance" if private_tag(args.get(1)) => {
                let account = self.account(address(args.first())?).await?;
                Ok(json!(format!("{:#x}", account.balance)))
            }
            "eth_getTransactionCount" if private_tag(args.get(1)) => {
                let account = self.account(address(args.first())?).await?;
                Ok(json!(format!("{:#x}", account.nonce)))
            }
            "eth_call" if private_tag(args.get(1)) => match self.private_balance_of(&args).await? {
                Some(balance) => Ok(json!(format!("0x{}", alloy_primitives::hex::encode(balance.to_be_bytes::<32>())))),
                None => self.forward(method, params).await,
            },
            "megarpc_getBalance" if self.ours(&params) => self.get_balance(&params).await,
            "megarpc_getTokens" if self.ours(&params) => self.get_tokens(&params).await,
            "megarpc_getNFTs" if self.ours(&params) => self.get_nfts(&params).await,
            "megarpc_getHoldings" if self.ours(&params) => self.get_holdings(&params).await,
            m if megarpc_private_proto::wire::PUBLIC_METHODS.contains(&m) => {
                unwrap(self.public(json!({ "jsonrpc": "2.0", "id": 1, "method": m, "params": params })).await?)
            }
            _ => self.forward(method, params).await,
        }
    }

    /// A visible request, its id replaced.
    async fn forward(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        unwrap(self.visible(json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })).await?)
    }

    /// `eth_call` of `balanceOf(owner)` on a token the owner's holdings list.
    async fn private_balance_of(&self, args: &[Value]) -> Result<Option<U256>, RpcError> {
        let Some(call) = args.first() else { return Ok(None) };
        let data = call.get("input").or_else(|| call.get("data")).and_then(Value::as_str).unwrap_or_default();
        if data.len() != 74 || !data[..10].eq_ignore_ascii_case(BALANCE_OF) {
            return Ok(None);
        }
        let token = address(call.get("to"))?;
        let owner = address(Some(&json!(format!("0x{}", &data[34..74]))))?;
        let (holdings, _) = self.holdings(owner).await?;
        Ok(holdings.iter().find(|h| h.kind == HoldingKind::Erc20 && h.token == token.0.0).map(amount))
    }

    async fn get_balance(&self, params: &Value) -> Result<Value, RpcError> {
        let chain = self.chain();
        let owner = address(params.get("address"))?;
        let asset = match params.get("asset").and_then(Value::as_str) {
            Some(a) => ids::parse_asset(chain, a).map_err(RpcError::invalid)?,
            None => Asset::Native,
        };
        let (balance, block) = match &asset {
            Asset::Native => {
                let a = self.account(owner).await?;
                (a.balance, a.block_number)
            }
            Asset::Erc20(token) | Asset::Erc721 { contract: token, .. } | Asset::Erc1155 { contract: token, .. } => {
                let (holdings, block) = self.holdings(owner).await?;
                let found = holdings.iter().find(|h| h.token == token.0.0 && asset_of(h) == asset);
                (found.map_or(U256::ZERO, amount), block)
            }
        };
        Ok(json!({
            "chainId": chain,
            "address": ids::format_account(owner),
            "asset": ids::format_asset(chain, &asset),
            "balance": balance.to_string(),
            "blockNumber": block,
        }))
    }

    async fn get_tokens(&self, params: &Value) -> Result<Value, RpcError> {
        let owner = address(params.get("owner"))?;
        let (holdings, _) = self.holdings(owner).await?;
        Ok(Value::Array(
            ordered(holdings)
                .iter()
                .filter(|h| h.kind != HoldingKind::Erc721)
                .map(|h| {
                    let mut v = json!({
                        "tokenAddress": Address::from(h.token).to_checksum(None),
                        "tokenType": if h.kind == HoldingKind::Erc20 { "erc20" } else { "erc1155" },
                        "balance": amount(h).to_string(),
                    });
                    if h.kind == HoldingKind::Erc1155 {
                        v["tokenId"] = json!(id(h).to_string());
                    }
                    v
                })
                .collect(),
        ))
    }

    async fn get_nfts(&self, params: &Value) -> Result<Value, RpcError> {
        let owner = address(params.get("owner"))?;
        let (holdings, _) = self.holdings(owner).await?;
        Ok(Value::Array(
            ordered(holdings)
                .iter()
                .filter(|h| h.kind == HoldingKind::Erc721)
                .map(|h| {
                    json!({
                        "tokenAddress": Address::from(h.token).to_checksum(None),
                        "tokenId": id(h).to_string(),
                        "blockNumber": h.acquired,
                    })
                })
                .collect(),
        ))
    }

    /// Like `megarpc_getHoldings`, without token metadata (names and symbols are public per
    /// token; asking for them would show which tokens are of interest).
    async fn get_holdings(&self, params: &Value) -> Result<Value, RpcError> {
        let chain = self.chain();
        let owner = address(params.get("address"))?;
        let native = self.account(owner).await?;
        let (holdings, _) = self.holdings(owner).await?;
        let mut items = vec![json!({
            "asset": ids::format_asset(chain, &Asset::Native),
            "kind": "native",
            "amount": native.balance.to_string(),
        })];
        for h in ordered(holdings) {
            let asset = asset_of(&h);
            items.push(json!({
                "asset": ids::format_asset(chain, &asset),
                "kind": asset.kind(),
                "amount": amount(&h).to_string(),
            }));
        }
        Ok(json!({
            "chainId": chain,
            "address": ids::format_account(owner),
            "blockNumber": native.block_number,
            "holdings": items,
        }))
    }
}

fn envelope(id: Value, result: Result<Value, RpcError>) -> Value {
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

impl Client {
    /// Answers one JSON-RPC request object, under the caller's id (which never leaves this
    /// process: the client sends its own).
    pub async fn handle_request(&self, request: Value) -> Value {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let Some(method) = request.get("method").and_then(Value::as_str) else {
            return envelope(id, Err(RpcError { code: -32600, message: "invalid request".into(), data: None }));
        };
        let params = request.get("params").cloned().unwrap_or(Value::Array(Vec::new()));
        envelope(id, self.request(method, params).await)
    }

    /// Answers a JSON-RPC body (a request or a batch) as a JSON-RPC endpoint does: what an
    /// in-process hook (an `URLProtocol`, an OkHttp interceptor, a local proxy) hands it.
    pub async fn handle_json(&self, body: &[u8]) -> Value {
        match serde_json::from_slice::<Value>(body) {
            Err(_) => envelope(Value::Null, Err(RpcError { code: -32700, message: "parse error".into(), data: None })),
            Ok(Value::Array(batch)) if batch.is_empty() => {
                envelope(Value::Null, Err(RpcError { code: -32600, message: "empty batch".into(), data: None }))
            }
            // one at a time: each lookup goes over its own path, with its own delay
            Ok(Value::Array(batch)) => {
                let mut out = Vec::with_capacity(batch.len());
                for request in batch {
                    out.push(self.handle_request(request).await);
                }
                Value::Array(out)
            }
            Ok(request) => self.handle_request(request).await,
        }
    }
}

/// A JSON-RPC response object's result, or its error.
fn unwrap(response: Value) -> Result<Value, RpcError> {
    if let Some(e) = response.get("error") {
        return Err(RpcError {
            code: e.get("code").and_then(Value::as_i64).unwrap_or(-32603),
            message: e.get("message").and_then(Value::as_str).unwrap_or("error").to_owned(),
            data: e.get("data").cloned(),
        });
    }
    Ok(response.get("result").cloned().unwrap_or(Value::Null))
}
