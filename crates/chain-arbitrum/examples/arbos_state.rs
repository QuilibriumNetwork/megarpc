//! Reads ArbOS's state from an archive RPC (storage of `0xA4B05…FFFF` at a block) and checks it
//! against what the headers commit to: at block N, the ArbOS version, next L1 block number and
//! send count in its mix hash, the send root in its extra data; the L2 base fee after block N-1 is
//! block N's base fee.
//!
//!   cargo run -p megarpc-chain-arbitrum --example arbos_state -- <archive-rpc> <block>...

use alloy_primitives::{Address, B256, Bytes, U256};
use eyre::{Result, eyre};
use megarpc_chain_arbitrum::arbos::{ARBOS_STATE, ArbError, ArbosState, Ctx, Host, Res};
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use serde_json::{Value, json};

struct RpcHost<'a> {
    rpc: &'a JsonRpc,
    runtime: &'a tokio::runtime::Runtime,
    block: u64,
}

impl Host for RpcHost<'_> {
    fn sload(&mut self, slot: B256) -> Res<B256> {
        let params = json!([ARBOS_STATE, slot, format!("{:#x}", self.block)]);
        self.runtime
            .block_on(call::<B256>(self.rpc, "eth_getStorageAt", params))
            .map_err(|e| ArbError::Database(e.to_string()))?
            .ok_or_else(|| ArbError::Database("no storage".into()))
    }

    fn sstore(&mut self, _: B256, _: B256) -> Res<()> {
        Err(ArbError::WriteProtection)
    }

    fn balance(&mut self, address: Address) -> Res<U256> {
        let params = json!([address, format!("{:#x}", self.block)]);
        self.runtime
            .block_on(call::<U256>(self.rpc, "eth_getBalance", params))
            .map_err(|e| ArbError::Database(e.to_string()))?
            .ok_or_else(|| ArbError::Database("no balance".into()))
    }

    fn add_balance(&mut self, _: Address, _: U256) -> Res<()> {
        Err(ArbError::WriteProtection)
    }

    fn sub_balance(&mut self, _: Address, _: U256) -> Res<()> {
        Err(ArbError::WriteProtection)
    }

    fn emit(&mut self, _: Address, _: Vec<B256>, _: Bytes) {}
}

fn hex_u64(v: &Value) -> Result<u64> {
    Ok(u64::from_str_radix(v.as_str().ok_or_else(|| eyre!("not a string"))?.trim_start_matches("0x"), 16)?)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let rpc = JsonRpc::new([args.next().ok_or_else(|| eyre!("usage: arbos_state <archive-rpc> <block>..."))?]);
    let runtime = tokio::runtime::Runtime::new()?;
    for number in args {
        let number: u64 = number.parse()?;
        let header: Value = runtime
            .block_on(call(&rpc, "eth_getBlockByNumber", json!([format!("{number:#x}"), false])))?
            .ok_or_else(|| eyre!("no block {number}"))?;
        let mix: B256 = header["mixHash"].as_str().unwrap_or_default().parse()?;
        let send_count = u64::from_be_bytes(mix[0..8].try_into()?);
        let l1_block = u64::from_be_bytes(mix[8..16].try_into()?);
        let version = u64::from_be_bytes(mix[16..24].try_into()?);
        let send_root: B256 = header["extraData"].as_str().unwrap_or_default().parse()?;
        let base_fee = hex_u64(&header["baseFeePerGas"])?;

        let mut host = RpcHost { rpc: &rpc, runtime: &runtime, block: number };
        let mut ctx = Ctx::system(&mut host);
        let state = ArbosState::open(&mut ctx).map_err(|e| eyre!("{e}"))?;
        let mut checks = Vec::new();
        let mut check = |name: &str, ours: String, header: String| {
            checks.push(format!(
                "{name} {}",
                if ours == header { "ok".to_string() } else { format!("{ours} ≠ {header}") }
            ))
        };
        check("version", state.version.to_string(), version.to_string());
        check(
            "l1 block",
            state.blockhashes().l1_block_number(&mut ctx).map_err(|e| eyre!("{e}"))?.to_string(),
            l1_block.to_string(),
        );
        check(
            "send count",
            state.send_merkle().size(&mut ctx).map_err(|e| eyre!("{e}"))?.to_string(),
            send_count.to_string(),
        );
        check(
            "send root",
            state.send_merkle().root(&mut ctx).map_err(|e| eyre!("{e}"))?.to_string(),
            send_root.to_string(),
        );
        let mut parent = RpcHost { rpc: &rpc, runtime: &runtime, block: number - 1 };
        let mut ctx = Ctx::system(&mut parent);
        let state = ArbosState::open(&mut ctx).map_err(|e| eyre!("{e}"))?;
        let fee = state.l2_pricing().base_fee(&mut ctx).map_err(|e| eyre!("{e}"))?;
        check("base fee", fee.to_string(), base_fee.to_string());
        let price = state.l1_pricing().price_per_unit(&mut ctx).map_err(|e| eyre!("{e}"))?;
        let posters = state.l1_pricing().posters.all(&mut ctx).map_err(|e| eyre!("{e}"))?;
        println!("block {number}: {}  (L1 price per unit {price}, posters {posters:?})", checks.join(", "));
    }
    Ok(())
}
