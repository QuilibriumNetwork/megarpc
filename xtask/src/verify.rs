//! `cargo xtask verify`: checks a running megarpc's index of a chain
//! against an independent archive RPC, at megarpc's indexed head.
//!
//! - native balances of addresses sampled from the index;
//! - ERC-20 balances of (token, holder) pairs sampled from the index,
//!   against the token's own `balanceOf`;
//! - for a block range, that every token transfer event the chain emitted
//!   (in a shape megarpc parses) is in the index, and nothing else.

use std::collections::BTreeSet;
use std::path::PathBuf;

use alloy_primitives::{Address, U256, hex};
use serde_json::{Value, json};

const TRANSFER: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const TRANSFER_SINGLE: &str = "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";
const TRANSFER_BATCH: &str = "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0553bff0b2";

struct Args {
    db: PathBuf,
    api: String,
    rpc: String,
    chain: u64,
    samples: u32,
    log_blocks: u64,
    /// Blocks per `eth_getLogs` request; public endpoints cap the range.
    log_chunk: u64,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut out = Args {
        db: PathBuf::new(),
        api: String::new(),
        rpc: String::new(),
        chain: 1,
        samples: 25,
        log_blocks: 500,
        log_chunk: 100,
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut value = || it.next().cloned().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--db" => out.db = value()?.into(),
            "--api" => out.api = value()?.trim_end_matches('/').to_owned(),
            "--rpc" => out.rpc = value()?,
            "--chain" => out.chain = value()?.parse().map_err(|e| format!("--chain: {e}"))?,
            "--samples" => out.samples = value()?.parse().map_err(|e| format!("--samples: {e}"))?,
            "--log-blocks" => out.log_blocks = value()?.parse().map_err(|e| format!("--log-blocks: {e}"))?,
            "--log-chunk" => out.log_chunk = value()?.parse().map_err(|e| format!("--log-chunk: {e}"))?,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if out.db.as_os_str().is_empty() || out.api.is_empty() || out.rpc.is_empty() {
        return Err(
            "usage: cargo xtask verify --db <cold store .db> --api <megarpc REST url> --rpc <archive RPC url> \
                    [--chain 1] [--samples 25] [--log-blocks 500] [--log-chunk 100]"
                .into(),
        );
    }
    Ok(out)
}

struct Checker {
    http: reqwest::Client,
    args: Args,
    failures: u32,
}

impl Checker {
    async fn get(&self, path: &str) -> Result<Value, String> {
        let url = format!("{}{path}", self.args.api);
        let response = self.http.get(&url).send().await.map_err(|e| format!("{url}: {e}"))?;
        response.json().await.map_err(|e| format!("{url}: {e}"))
    }

    /// Calls the archive RPC, retrying transport errors and rate limits
    /// (public endpoints drop connections under load).
    async fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let mut delay = std::time::Duration::from_secs(1);
        for attempt in 0.. {
            let response = match self.http.post(&self.args.rpc).json(&body).send().await {
                Ok(r) => r.json::<Value>().await.map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            let retry = match &response {
                Ok(v) => v.get("result").is_none() && v["error"].to_string().to_lowercase().contains("rate"),
                Err(_) => true,
            };
            if retry && attempt < 6 {
                tokio::time::sleep(delay).await;
                delay *= 2;
                continue;
            }
            let response = response.map_err(|e| format!("{method}: {e}"))?;
            return match response.get("result") {
                Some(result) => Ok(result.clone()),
                None => Err(format!("{method}: {}", response["error"])),
            };
        }
        unreachable!("the loop returns")
    }

    fn fail(&mut self, what: String) {
        println!("  MISMATCH {what}");
        self.failures += 1;
    }

    fn db(&self) -> Result<rusqlite::Connection, String> {
        rusqlite::Connection::open_with_flags(&self.args.db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("{}: {e}", self.args.db.display()))
    }

    async fn native(&mut self, at: u64) -> Result<(), String> {
        let addresses: Vec<Address> = {
            let db = self.db()?;
            let mut stmt = db
                .prepare(
                    "SELECT DISTINCT to_address FROM transfers WHERE kind IN (1, 3) AND block_number <= ?1
                     ORDER BY random() LIMIT ?2",
                )
                .map_err(|e| e.to_string())?;
            stmt.query_map(rusqlite::params![at as i64, self.args.samples], |r| r.get::<_, Vec<u8>>(0))
                .map_err(|e| e.to_string())?
                .filter_map(|r| r.ok().map(|b| Address::from_slice(&b)))
                .collect()
        };
        let mut matched = 0;
        for address in &addresses {
            let ours = self.get(&format!("/v1/{}/address/{address}/balance", self.args.chain)).await?;
            let theirs = self.rpc("eth_getBalance", json!([address, format!("{at:#x}")])).await?;
            let ours = ours["balance"].as_str().unwrap_or_default().parse::<U256>().map_err(|e| e.to_string())?;
            let theirs = theirs.as_str().unwrap_or_default().parse::<U256>().map_err(|e| e.to_string())?;
            if ours == theirs {
                matched += 1;
            } else {
                self.fail(format!("native {address}: ours {ours}, theirs {theirs}"));
            }
        }
        println!("native balances: {matched}/{} match", addresses.len());
        Ok(())
    }

    async fn erc20(&mut self, at: u64) -> Result<(), String> {
        let pairs: Vec<(Address, Address)> = {
            let db = self.db()?;
            let mut stmt = db
                .prepare(
                    "SELECT DISTINCT token_address, to_address FROM transfers
                     WHERE kind = 0 AND token_type = 1 AND block_number <= ?1 AND to_address != zeroblob(20)
                     ORDER BY random() LIMIT ?2",
                )
                .map_err(|e| e.to_string())?;
            stmt.query_map(rusqlite::params![at as i64, self.args.samples], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok().map(|(t, o)| (Address::from_slice(&t), Address::from_slice(&o))))
            .collect()
        };
        let mut matched = 0;
        for (token, owner) in &pairs {
            let ours = self.get(&format!("/v1/{}/token/{token}/balance/{owner}", self.args.chain)).await?;
            let ours = ours["balance"].as_str().unwrap_or_default().parse::<U256>().map_err(|e| e.to_string())?;
            let data = format!("0x70a08231{}", hex::encode(owner.into_word()));
            let theirs = match self.rpc("eth_call", json!([{ "to": token, "data": data }, format!("{at:#x}")])).await {
                Ok(v) => v.as_str().filter(|s| s.len() >= 66).map(|s| U256::from_str_radix(&s[2..66], 16)),
                Err(_) => None,
            };
            match theirs {
                Some(Ok(theirs)) if theirs == ours => matched += 1,
                Some(Ok(theirs)) => self.fail(format!("erc20 {token} holder {owner}: ours {ours}, theirs {theirs}")),
                _ => println!("  (token {token} has no working balanceOf; skipped)"),
            }
        }
        println!("ERC-20 balances: {matched}/{} match", pairs.len());
        Ok(())
    }

    /// Whether megarpc parses a log of this shape (see crates/index/src/parse).
    fn parsed_shape(log: &Value) -> bool {
        let topics = log["topics"].as_array().map_or(0, Vec::len);
        let data = log["data"].as_str().map_or(0, |d| d.len().saturating_sub(2) / 2);
        match log["topics"][0].as_str().unwrap_or_default() {
            TRANSFER => matches!((topics, data), (3, 32..) | (4, _) | (1, 96)),
            TRANSFER_SINGLE => topics >= 4 && data >= 64,
            TRANSFER_BATCH => topics >= 4 && data >= 128,
            _ => false,
        }
    }

    async fn logs(&mut self, at: u64) -> Result<(), String> {
        let from = at.saturating_sub(self.args.log_blocks - 1);
        let mut expected = BTreeSet::new();
        let mut start = from;
        while start <= at {
            let end = (start + self.args.log_chunk.max(1) - 1).min(at);
            let logs = self
                .rpc(
                    "eth_getLogs",
                    json!([{ "fromBlock": format!("{start:#x}"), "toBlock": format!("{end:#x}"),
                             "topics": [[TRANSFER, TRANSFER_SINGLE, TRANSFER_BATCH]] }]),
                )
                .await?;
            for log in logs.as_array().into_iter().flatten().filter(|l| Self::parsed_shape(l)) {
                let block =
                    u64::from_str_radix(log["blockNumber"].as_str().unwrap_or("0x0").trim_start_matches("0x"), 16);
                let index = u64::from_str_radix(log["logIndex"].as_str().unwrap_or("0x0").trim_start_matches("0x"), 16);
                if let (Ok(block), Ok(index)) = (block, index) {
                    expected.insert((block, index));
                }
            }
            start = end + 1;
        }
        let indexed: BTreeSet<(u64, u64)> = {
            let db = self.db()?;
            let mut stmt = db
                .prepare("SELECT DISTINCT block_number, log_index FROM transfers WHERE kind = 0 AND block_number BETWEEN ?1 AND ?2")
                .map_err(|e| e.to_string())?;
            stmt.query_map(rusqlite::params![from as i64, at as i64], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
            })
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect()
        };
        for (block, index) in expected.difference(&indexed).take(10) {
            self.fail(format!("log {block}/{index} isn't indexed"));
        }
        for (block, index) in indexed.difference(&expected).take(10) {
            self.fail(format!("indexed {block}/{index} isn't a token transfer log"));
        }
        println!(
            "token transfer logs in blocks {from}..={at}: {} on chain, {} indexed, {} missing, {} extra",
            expected.len(),
            indexed.len(),
            expected.difference(&indexed).count(),
            indexed.difference(&expected).count()
        );
        Ok(())
    }
}

pub(crate) fn run(args: &[String]) -> Result<bool, String> {
    let args = parse_args(args)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let mut checker = Checker { http: reqwest::Client::new(), args, failures: 0 };
        let chains = checker.get("/v1/chains").await?;
        let at = chains["chains"]
            .as_array()
            .and_then(|cs| cs.iter().find(|c| c["chain_id"] == checker.args.chain))
            .and_then(|c| c["last_block"].as_u64())
            .ok_or_else(|| format!("chain {} isn't served at {}", checker.args.chain, checker.args.api))?;
        println!("checking chain {} at its indexed head, block {at}", checker.args.chain);
        checker.native(at).await?;
        checker.erc20(at).await?;
        checker.logs(at).await?;
        Ok(checker.failures == 0)
    })
}
