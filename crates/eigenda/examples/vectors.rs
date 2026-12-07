//! Resolves Celo mainnet's vectors against the live services: an Ethereum RPC for `checkDACert` and
//! V1's metadata, the public bucket, EigenDA's relays, and the full SRS. Each vector's payload must
//! hash to its known value.
//!
//!   cargo run --release -p megarpc-eigenda --example vectors -- <ethereum rpc> <g1.point> [relays]
//!
//! With `relays`, V2 payloads are fetched from the relays only (the bucket is skipped), which
//! checks the relay path: vectors F and G are still held there; older ones aren't.

use std::sync::Arc;
use std::time::Instant;

use alloy_primitives::{Address, Bytes, b256, keccak256};
use megarpc_eigenda::{Config, EigenDa, L1Reader, Outcome};

#[derive(Debug)]
struct Rpc {
    url: String,
    http: reqwest::Client,
}

impl Rpc {
    async fn request(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
        let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let reply: serde_json::Value =
            self.http.post(&self.url).json(&body).send().await.map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
        if let Some(error) = reply.get("error") {
            return Err(error.to_string());
        }
        Ok(reply["result"].clone())
    }
}

#[async_trait::async_trait]
impl L1Reader for Rpc {
    async fn call(&self, to: Address, data: Bytes, block: Option<u64>) -> Result<Bytes, String> {
        let block = block.map_or("latest".to_owned(), |b| format!("{b:#x}"));
        let result = self.request("eth_call", serde_json::json!([{"to": to, "data": data}, block])).await?;
        result.as_str().ok_or("no result")?.parse().map_err(|e| format!("{e}"))
    }

    async fn block_number(&self) -> Result<u64, String> {
        let result = self.request("eth_blockNumber", serde_json::json!([])).await?;
        u64::from_str_radix(result.as_str().ok_or("no result")?.trim_start_matches("0x"), 16).map_err(|e| e.to_string())
    }
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (rpc, srs) = (args.first().expect("an Ethereum RPC"), args.get(1).expect("a g1.point file"));
    let relays_only = args.get(2).is_some_and(|a| a == "relays");
    let vectors: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/vectors.json"))?;
    let mut config = Config::celo_mainnet(None);
    config.srs_path = Some(srs.into());
    if relays_only {
        config.bucket = "http://127.0.0.1:1/".to_owned();
    }
    let l1 = Arc::new(Rpc { url: rpc.clone(), http: reqwest::Client::builder().user_agent("curl/8").build()? });
    let resolver = EigenDa::new(config, l1)?;
    let expected = [
        ("A", b256!("0x71430583837fca44cf90b9fb55e9dc9a4a49fa956ec54ebe380de1e56aabba71")),
        ("B", b256!("0x3a24abff73600191292efcb2d2e3989b6f76f4d28d02a433c290cf55554b11f1")),
        ("C", b256!("0x2dc3133b9d4308fe39dd89b74df4a4bc94417bb1478adbf1702c820ce8c026c1")),
        ("D", b256!("0x0db6cae51f67647f0fdfc0c0990a38779e6c7ce77a5b195682cac731d5079992")),
        ("E", b256!("0x4d2f9e251de6a40b86d5d028c8285a02b0e4d2c399843eb903f42ce197d31bca")),
        ("F", b256!("0x446bfe26cf2e4dce1c6b2879a3b4bd3dc1b3aa2b0c328f27bb33d3de0d6ce349")),
        ("G", b256!("0x2797a869d06a94a9573f7d918e6dcb9c9c94384f821d6164246b0bd9483370f1")),
        ("H", b256!("0x6d9e347675eeabccc4ec114b44c5980aefe638e5026ed4a2050cdcc4a8ee30ab")),
        ("I", b256!("0x87c49a85ada9ca2b3319a7813a4005f7cb946a427db974f6af21d5866f8621f4")),
    ];
    let mut failed = 0;
    for (name, payload_hash) in expected {
        let v = &vectors[name];
        let data: Bytes = v["input"].as_str().unwrap().parse()?;
        let inclusion = v["block"].as_u64().unwrap();
        let started = Instant::now();
        let outcome = resolver.resolve(&data, inclusion).await;
        let elapsed = started.elapsed().as_millis();
        match outcome {
            Outcome::Data(payload) if keccak256(&payload) == payload_hash => {
                println!("{name}: Data ({} bytes, as specified) in {elapsed} ms", payload.len());
            }
            other => {
                let shown = match &other {
                    Outcome::Data(p) => format!("Data with keccak {}", keccak256(p)),
                    o => format!("{o:?}"),
                };
                println!("{name}: {shown} in {elapsed} ms");
                failed += 1;
            }
        }
    }
    if failed > 0 && !relays_only {
        eyre::bail!("{failed} vectors differ");
    }
    Ok(())
}
