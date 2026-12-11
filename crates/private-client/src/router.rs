//! JSON-RPC over the private endpoint, so a wallet library (viem, ethers) can use it as its
//! provider. Each method goes the way its class says:
//!
//! - **Private** (PIR): `eth_getBalance` and `eth_getTransactionCount` at `latest`, `safe` or
//!   `finalized` (or no tag); `megarpc_getBalance`, `megarpc_getTokens`, `megarpc_getHoldings` and
//!   `megarpc_getNFTs` for this chain; `eth_call` of `balanceOf(owner)` (ERC-20 and ERC-721) and
//!   ERC-1155 `balanceOf(owner, id)` when the owner's holdings list the contract, and of
//!   `ownerOf(id)` when one of the addresses this client has looked up holds the item. Answers
//!   are as of the block the tables are at (the index's head).
//! - **Public** (no token): `eth_chainId` (answered locally), `eth_blockNumber`, `net_version`,
//!   `megarpc_listChains`.
//! - **Local** (never sent): `megarpc_privateStatus`, what the client can do now (tokens ready
//!   and waiting; with `{"address": …}`, whether a private lookup for it can go out).
//! - **Visible** (one token each, megarpc sees the request but not its sender): everything else,
//!   including `eth_call`, `eth_estimateGas`, `eth_sendRawTransaction` and other block tags. A
//!   request's id is replaced before it leaves, so ids don't link requests.
//!
//! An address holding more than megarpc keeps privately (its pointer says so) has its holdings
//! requests sent visibly instead.
//!
//! What megarpc can still learn: a lookup's bucket, and the content (not the sender) of every
//! visible request. `eth_call`'s calldata often names the caller's own address.

use crate::ids::{self, Asset};
use alloy_primitives::{Address, U256};
use megarpc_private_proto::tables::{Holding, HoldingKind};
use serde_json::{Value, json};

use crate::client::{Client, Status};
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

/// `balanceOf(address)`: ERC-20 and ERC-721.
const BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
/// ERC-1155's `balanceOf(address,uint256)`.
const BALANCE_OF_ID: [u8; 4] = [0x00, 0xfd, 0xd5, 0x8e];
/// ERC-721's `ownerOf(uint256)`.
const OWNER_OF: [u8; 4] = [0x63, 0x52, 0x21, 0x1e];

/// An ABI word holding an address, if it is one (its first 12 bytes zero).
fn word_address(word: &[u8]) -> Option<Address> {
    (word.len() == 32 && word[..12].iter().all(|&b| b == 0)).then(|| Address::from_slice(&word[12..]))
}

/// A uint256 as an `eth_call` returns it.
fn word(value: U256) -> Value {
    json!(format!("0x{}", alloy_primitives::hex::encode(value.to_be_bytes::<32>())))
}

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

/// Adds the token's name, symbol and decimals to `v`, as megarpc's API does, and an NFT's URI,
/// when the table carries them.
fn with_meta(mut v: Value, h: &Holding) -> Value {
    if let Some(meta) = &h.meta {
        v["name"] = json!(meta.name);
        v["symbol"] = json!(meta.symbol);
        v["decimals"] = json!(meta.decimals);
    }
    if let Some(uri) = &h.uri {
        v["tokenUri"] = json!(match h.kind {
            // ERC-1155's `{id}`: the id as 64 lowercase hex digits
            HoldingKind::Erc1155 => uri.replace("{id}", &format!("{:064x}", id(h))),
            _ => uri.clone(),
        });
    }
    v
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

    /// [`Client::status`] for an address as JSON-RPC writes it.
    pub fn status_of(&self, address: Option<&str>) -> Result<Status, RpcError> {
        let address = address.map(|a| self::address(Some(&json!(a)))).transpose()?;
        Ok(self.status(address))
    }

    /// The status as `megarpc_privateStatus` gives it.
    pub fn status_json(&self, address: Option<&str>) -> Result<Value, RpcError> {
        let s = self.status_of(address)?;
        Ok(json!({
            "chainId": self.chain(),
            "tokensReady": s.tokens_ready,
            "tokensWaiting": s.tokens_waiting,
            "poolTarget": s.pool_target,
            "readyBy": s.ready_by,
            "address": s.address.map(|a| json!({
                "address": a.address.to_checksum(None),
                "registered": a.registered,
                "lookupsLeft": a.lookups_left,
                "expiresAt": a.expires_at,
                "canQuery": a.can_query,
            })),
        }))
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
            "megarpc_privateStatus" => {
                let address = params.get("address").or_else(|| args.first());
                self.status_json(
                    address.map(|a| a.as_str().ok_or_else(|| RpcError::invalid("invalid params"))).transpose()?,
                )
            }
            "eth_getBalance" if private_tag(args.get(1)) => {
                let account = self.account(address(args.first())?).await?;
                Ok(json!(format!("{:#x}", account.balance)))
            }
            "eth_getTransactionCount" if private_tag(args.get(1)) => {
                let account = self.account(address(args.first())?).await?;
                Ok(json!(format!("{:#x}", account.nonce)))
            }
            "eth_call" if private_tag(args.get(1)) => match self.private_call(&args).await? {
                Some(result) => Ok(result),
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

    /// An `eth_call` answered from holdings: `balanceOf(owner)` of an ERC-20 or ERC-721 and
    /// ERC-1155 `balanceOf(owner, id)` when the owner's holdings list the contract (an id they
    /// don't list then has none), and `ownerOf(id)` when an address this client has looked up
    /// holds the item. Anything else (`None`) goes out as a visible request: a contract the
    /// holdings don't list may keep balances the index can't see.
    async fn private_call(&self, args: &[Value]) -> Result<Option<Value>, RpcError> {
        let Some(call) = args.first() else { return Ok(None) };
        let Some(to) = call.get("to").filter(|t| !t.is_null()) else { return Ok(None) };
        let contract = address(Some(to))?;
        let data = call.get("input").or_else(|| call.get("data")).and_then(Value::as_str).unwrap_or_default();
        let Ok(data) = alloy_primitives::hex::decode(data) else { return Ok(None) };
        let (selector, words) = match data.split_first_chunk::<4>() {
            Some((selector, rest)) if rest.len() % 32 == 0 => (*selector, rest),
            _ => return Ok(None),
        };
        let of = |h: &&Holding| h.token == contract.0.0;
        match (selector, words.len() / 32) {
            (BALANCE_OF, 1) => {
                let Some(owner) = word_address(words) else { return Ok(None) };
                let Some((holdings, _)) = self.kept_holdings(owner).await? else { return Ok(None) };
                let listed: Vec<&Holding> = holdings.iter().filter(of).collect();
                Ok(match listed.first().map(|h| h.kind) {
                    Some(HoldingKind::Erc20) => Some(word(amount(listed[0]))),
                    Some(HoldingKind::Erc721) => Some(word(U256::from(listed.len()))),
                    _ => None,
                })
            }
            (BALANCE_OF_ID, 2) => {
                let Some(owner) = word_address(&words[..32]) else { return Ok(None) };
                let id = &words[32..];
                let Some((holdings, _)) = self.kept_holdings(owner).await? else { return Ok(None) };
                let listed: Vec<&Holding> =
                    holdings.iter().filter(of).filter(|h| h.kind == HoldingKind::Erc1155).collect();
                if listed.is_empty() {
                    return Ok(None);
                }
                let held = listed.iter().find(|h| U256::from_be_slice(&h.id) == U256::from_be_slice(id));
                Ok(Some(word(held.map_or(U256::ZERO, |h| amount(h)))))
            }
            (OWNER_OF, 1) => {
                let id = U256::from_be_slice(words);
                let mut owners: Vec<Address> = self.registrations().into_iter().map(|(owner, _, _)| owner).collect();
                owners.sort();
                owners.dedup();
                for owner in owners {
                    let Some((holdings, _)) = self.kept_holdings(owner).await? else { return Ok(None) };
                    if holdings.iter().filter(of).any(|h| h.kind == HoldingKind::Erc721 && self::id(h) == id) {
                        return Ok(Some(json!(format!("0x{}", alloy_primitives::hex::encode(owner.into_word())))));
                    }
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// `owner`'s holdings, or `None` if it holds more than megarpc keeps privately (the request
    /// then goes in the clear).
    async fn kept_holdings(&self, owner: Address) -> Result<Option<(Vec<Holding>, u64)>, RpcError> {
        match self.holdings(owner).await {
            Ok(found) => Ok(Some(found)),
            Err(Error::Truncated) => Ok(None),
            Err(e) => Err(e.into()),
        }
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
                let Some((holdings, block)) = self.kept_holdings(owner).await? else {
                    return self.forward("megarpc_getBalance", params.clone()).await;
                };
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
        let Some((holdings, _)) = self.kept_holdings(owner).await? else {
            return self.forward("megarpc_getTokens", params.clone()).await;
        };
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
                    with_meta(v, h)
                })
                .collect(),
        ))
    }

    async fn get_nfts(&self, params: &Value) -> Result<Value, RpcError> {
        let owner = address(params.get("owner"))?;
        let Some((holdings, _)) = self.kept_holdings(owner).await? else {
            return self.forward("megarpc_getNFTs", params.clone()).await;
        };
        Ok(Value::Array(
            ordered(holdings)
                .iter()
                .filter(|h| h.kind == HoldingKind::Erc721)
                .map(|h| {
                    let v = json!({
                        "tokenAddress": Address::from(h.token).to_checksum(None),
                        "tokenId": id(h).to_string(),
                        "blockNumber": h.acquired,
                    });
                    with_meta(v, h)
                })
                .collect(),
        ))
    }

    /// As `megarpc_getHoldings` answers, each token's name, symbol and decimals included (from the
    /// table: asking for them would show which tokens are of interest).
    async fn get_holdings(&self, params: &Value) -> Result<Value, RpcError> {
        let chain = self.chain();
        let owner = address(params.get("address"))?;
        let native = self.account(owner).await?;
        let Some((holdings, _)) = self.kept_holdings(owner).await? else {
            return self.forward("megarpc_getHoldings", params.clone()).await;
        };
        let mut items = vec![json!({
            "asset": ids::format_asset(chain, &Asset::Native),
            "kind": "native",
            "amount": native.balance.to_string(),
        })];
        for h in ordered(holdings) {
            let asset = asset_of(&h);
            let item = json!({
                "asset": ids::format_asset(chain, &asset),
                "kind": asset.kind(),
                "amount": amount(&h).to_string(),
            });
            items.push(with_meta(item, &h));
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
