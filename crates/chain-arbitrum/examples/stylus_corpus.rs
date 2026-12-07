//! Checks activation's outputs against Arbitrum One's activations: for each row of
//! `tests/data/stylus-activations-one.tsv` whose program's code is in `<codes-dir>` (as
//! `<codehash>.hex`), the module hash, init and cached init costs, footprint and asm size this
//! implementation computes, and for direct activations the transaction's execution gas. A root
//! program's fragments are read from `<codes-dir>/fragment-<address>.hex`, or from
//! `<archive-rpc>` at the block.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example stylus_corpus -- \
//!       <archive-rpc> <activations.tsv> <codes-dir>

use alloy_primitives::{Address, B256, hex};
use eyre::{Result, bail, eyre};
use megarpc_chain_arbitrum::stylus::{compile, wavm};
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use serde_json::json;

fn arbos_at(block: u64) -> u64 {
    match block {
        0..257_061_351 => 31,
        257_061_351..348_448_106 => 32,
        348_448_106..419_260_688 => 40,
        419_260_688..496_578_581 => 51,
        _ => 61,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [url, tsv, codes] = args.as_slice() else {
        bail!("usage: stylus_corpus <archive-rpc> <activations.tsv> <codes-dir>")
    };
    let rpc = JsonRpc::new([url.clone()]);
    let text = std::fs::read_to_string(tsv)?;
    let mut lines = text.lines().filter(|l| !l.starts_with('#'));
    let header: Vec<&str> = lines.next().ok_or_else(|| eyre!("no header"))?.split('\t').collect();
    let col = |name: &str| header.iter().position(|h| *h == name).expect("a column");
    let (mut checked, mut differ, mut gas_checked, mut gas_differ) = (0, 0, 0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        let block: u64 = f[col("block")].parse()?;
        let codehash: B256 = f[col("codehash")].parse()?;
        let stylus: u16 = f[col("version")].parse()?;
        let Ok(code) = std::fs::read_to_string(format!("{codes}/{codehash}.hex")) else { continue };
        let code = hex::decode(code.trim())?;
        let arbos = arbos_at(block);
        let mut fragment_gas = 0u64;
        let wasm = if code.starts_with(&[0xef, 0xf0, 0x00]) {
            megarpc_chain_arbitrum::compress_brotli_decompress(&code[4..], if arbos >= 40 { 262_144 } else { 131_072 })
                .map_err(|e| eyre!("{codehash}: {e}"))?
        } else {
            // A root: its fragments at the block.
            let length = u32::from_be_bytes(code[4..8].try_into()?) as usize;
            let mut compressed = Vec::new();
            for address in code[8..].chunks(20).map(Address::from_slice) {
                // `<codes-dir>/fragment-<address>.hex` if fetched already.
                let piece: alloy_primitives::Bytes = match std::fs::read_to_string(format!(
                    "{codes}/fragment-{}.hex",
                    address.to_string().to_lowercase()
                )) {
                    Ok(hexed) => hex::decode(hexed.trim())?.into(),
                    Err(_) => call(&rpc, "eth_getCode", json!([address, format!("{block:#x}")]))
                        .await?
                        .ok_or_else(|| eyre!("no fragment"))?,
                };
                fragment_gas += 2_600 + 3 * (piece.len() as u64).div_ceil(32);
                compressed.extend_from_slice(&piece[3..]);
            }
            megarpc_chain_arbitrum::compress_brotli_decompress(&compressed, length)
                .map_err(|e| eyre!("{codehash}: {e}"))?
        };
        let module = match compile::analyze(&wasm, stylus, arbos, 128) {
            Ok(module) => module,
            Err(e) => {
                println!("{block} {codehash}: rejected: {e}");
                differ += 1;
                continue;
            }
        };
        let (asm, init, cached) = module.costs(stylus)?;
        let hash = wavm::module_hash(&module, codehash, stylus).map_err(|e| eyre!("{codehash}: {e}"))?;
        let want = (
            f[col("module_hash")].parse::<B256>()?,
            f[col("init_gas")].parse::<u16>()?,
            f[col("cached_init_gas")].parse::<u16>()?,
            f[col("footprint")].parse::<u16>()?,
            f[col("asm_kb")].parse::<u32>()?,
        );
        let got = (hash, init, cached, module.footprint(), asm.div_ceil(1_024));
        checked += 1;
        if got != want {
            differ += 1;
            println!("{block} {codehash} (ArbOS {arbos}, Stylus {stylus}): got {got:?}, chain {want:?}");
        }
        if f[col("direct")] == "1" {
            let program: Address = f[col("program")].parse()?;
            let mut calldata = vec![0x58, 0xc7, 0x80, 0xc2];
            calldata.extend(program.into_word());
            let calldata_gas: u64 = calldata.iter().map(|b| if *b == 0 { 4 } else { 16 }).sum();
            let fixed = if arbos >= 59 { 1_748_626 } else { 1_747_826 } + if f[col("cached")] == "1" { 800 } else { 0 };
            let expect = 21_000 + calldata_gas + fixed + module.gas_terms(arbos).iter().sum::<u64>() + fragment_gas;
            let chain: u64 = f[col("exec_gas")].parse()?;
            gas_checked += 1;
            if expect != chain {
                gas_differ += 1;
                println!("{block} {codehash}: execution gas {expect}, chain {chain}");
            }
        }
    }
    println!(
        "{checked} activations checked, {differ} differ; {gas_checked} direct activations' gas checked, {gas_differ} differ"
    );
    if differ + gas_differ > 0 {
        bail!("differences");
    }
    Ok(())
}
