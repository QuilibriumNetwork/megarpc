//! Runs a Stylus program on Arbitrum One as of a block, by `eth_call`. A driver contract, placed by
//! state override with the program, activates the program through `ArbWasm.activateProgram` and
//! calls it with each input, all in one call, and returns for each step whether it succeeded, the
//! gas it used (from the driver's side, the call's own cost included) and what it returned; then
//! the program's activation as ArbWasm reports it.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example stylus_probe -- \
//!       <archive-rpc> <block> <program.wat | code:hex-file> [<input-hex>...]
//!
//! `GAS` sets the gas each program call gets (all the driver has by default).

use alloy_primitives::{Address, B256, Bytes, U256, address, hex, keccak256};
use alloy_sol_types::{SolCall, sol};
use eyre::{Result, bail, eyre};
use megarpc_node_core::replay::call;
use megarpc_node_core::rpc::JsonRpc;
use serde_json::json;

const ARB_WASM: Address = address!("0x0000000000000000000000000000000000000071");
const DRIVER: Address = address!("0x00000000000000000000000000000000000beef5");
const PROGRAM: Address = address!("0x00000000000000000000000000000000000beef6");

sol! {
    function activateProgram(address program) external payable returns (uint16 version, uint256 dataFee);
    function programInitGas(address program) external view returns (uint64 gas, uint64 gasWhenCached);
    function programMemoryFootprint(address program) external view returns (uint16 footprint);
    function codehashAsmSize(bytes32 codehash) external view returns (uint32 size);
    function programVersion(address program) external view returns (uint16 version);
}

/// A Stylus program's code: the prefix (0xEFF000 and dictionary 0, none) and the brotli WASM.
pub fn stylus_code(wasm: &[u8]) -> Vec<u8> {
    let mut compressed = Vec::new();
    let params = brotli::enc::BrotliEncoderParams { quality: 11, lgwin: 22, ..Default::default() };
    brotli::BrotliCompress(&mut &wasm[..], &mut compressed, &params).expect("compressing to memory");
    let mut code = vec![0xef, 0xf0, 0x00, 0x00];
    code.extend(compressed);
    code
}

/// One call the driver makes.
struct Step {
    to: Address,
    value: U256,
    /// 0: all the driver has.
    gas: u64,
    data: Vec<u8>,
}

/// EVM code making `steps` in turn and returning, for each, a word of success, a word of gas
/// used, a word of return data size and the return data. Scratch: memory 0 (the gas before a
/// call) and 0x20 (the output pointer); call data at 0x40; outputs after the longest.
fn driver(steps: &[Step]) -> Vec<u8> {
    fn push(code: &mut Vec<u8>, value: &[u8]) {
        let value = match value.iter().position(|b| *b != 0) {
            Some(i) => &value[i..],
            None => &[0][..],
        };
        code.push(0x5f + value.len() as u8);
        code.extend(value);
    }
    let push_u64 = |code: &mut Vec<u8>, v: u64| push(code, &v.to_be_bytes());
    let longest = steps.iter().map(|s| s.data.len()).max().unwrap_or(0) as u64;
    let out0 = 0x40 + longest.div_ceil(32) * 32;
    let build = |offsets: &[u64]| {
        let mut code = Vec::new();
        push_u64(&mut code, out0);
        push_u64(&mut code, 0x20);
        code.push(0x52); // MSTORE: the output pointer
        for (step, offset) in steps.iter().zip(offsets) {
            let len = step.data.len() as u64;
            push_u64(&mut code, len);
            push_u64(&mut code, *offset);
            push_u64(&mut code, 0x40);
            code.push(0x39); // CODECOPY
            push_u64(&mut code, 0); // retSize
            push_u64(&mut code, 0); // retOffset
            push_u64(&mut code, len);
            push_u64(&mut code, 0x40);
            push(&mut code, &step.value.to_be_bytes::<32>());
            push(&mut code, step.to.as_slice());
            if step.gas == 0 {
                code.push(0x5a);
            } else {
                push_u64(&mut code, step.gas);
            }
            code.extend([0x5a, 0x5f, 0x52]); // GAS, PUSH0, MSTORE: the gas before
            code.push(0xf1); // CALL
            code.extend([0x5a, 0x5f, 0x51, 0x03]); // GAS, PUSH0, MLOAD, SUB: used
            code.extend([0x60, 0x20, 0x51, 0x60, 0x20, 0x01, 0x52]); // mem[out + 32] = used
            code.extend([0x60, 0x20, 0x51, 0x52]); // mem[out] = success
            code.extend([0x3d, 0x60, 0x20, 0x51, 0x60, 0x40, 0x01, 0x52]); // mem[out + 64] = size
            code.extend([0x3d, 0x5f, 0x60, 0x20, 0x51, 0x60, 0x60, 0x01, 0x3e]); // copy to out + 96
            code.extend([0x3d, 0x60, 0x20, 0x51, 0x01, 0x60, 0x60, 0x01, 0x60, 0x20, 0x52]); // out += 96 + size
        }
        push_u64(&mut code, out0);
        code.extend([0x60, 0x20, 0x51, 0x03]); // out - out0
        push_u64(&mut code, out0);
        code.push(0xf3); // RETURN
        code
    };
    let head = build(&vec![0xffff; steps.len()]).len() as u64;
    let mut offsets = Vec::new();
    let mut at = head;
    for step in steps {
        offsets.push(at);
        at += step.data.len() as u64;
    }
    let mut code = build(&offsets);
    assert_eq!(code.len() as u64, head, "offsets of a fixed width");
    for step in steps {
        code.extend(&step.data);
    }
    code
}

/// Each step's (success, gas used, output).
fn records(mut out: &[u8], count: usize) -> Result<Vec<(bool, u64, Bytes)>> {
    let mut records = Vec::new();
    for _ in 0..count {
        if out.len() < 96 {
            bail!("the driver returned too little");
        }
        let word = |i: usize| U256::from_be_slice(&out[32 * i..32 * (i + 1)]);
        let size = usize::try_from(word(2))?;
        records.push((!word(0).is_zero(), u64::try_from(word(1))?, Bytes::copy_from_slice(&out[96..96 + size])));
        out = &out[96 + size..];
    }
    Ok(records)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [url, block, wat, inputs @ ..] = args.as_slice() else {
        bail!("usage: stylus_probe <archive-rpc> <block> <program.wat> [<input-hex>...]")
    };
    let block: u64 = block.parse()?;
    // `code:<file>`: a program's code as hex (a real program's, say), or a `.wat` file.
    let (wasm, code) = match wat.strip_prefix("code:") {
        Some(path) => {
            let code = hex::decode(std::fs::read_to_string(path)?.trim())?;
            (Vec::new(), code)
        }
        None => {
            let wasm = wat::parse_file(wat)?;
            let code = stylus_code(&wasm);
            (wasm, code)
        }
    };
    let codehash = keccak256(&code);
    let gas: u64 = std::env::var("GAS").ok().map(|g| g.parse()).transpose()?.unwrap_or(0);
    let mut steps = vec![Step {
        to: ARB_WASM,
        value: U256::from(10u128.pow(18)),
        gas: 0,
        data: activateProgramCall { program: PROGRAM }.abi_encode(),
    }];
    for input in inputs {
        steps.push(Step { to: PROGRAM, value: U256::ZERO, gas, data: hex::decode(input)? });
    }
    steps.push(Step {
        to: ARB_WASM,
        value: U256::ZERO,
        gas: 0,
        data: programInitGasCall { program: PROGRAM }.abi_encode(),
    });
    steps.push(Step {
        to: ARB_WASM,
        value: U256::ZERO,
        gas: 0,
        data: programMemoryFootprintCall { program: PROGRAM }.abi_encode(),
    });
    steps.push(Step { to: ARB_WASM, value: U256::ZERO, gas: 0, data: codehashAsmSizeCall { codehash }.abi_encode() });
    let overrides = json!({
        DRIVER.to_string(): { "code": Bytes::from(driver(&steps)), "balance": "0x56bc75e2d63100000" },
        PROGRAM.to_string(): { "code": Bytes::from(code.clone()) },
    });
    let rpc = JsonRpc::new([url.clone()]);
    let out: Bytes = call::<Bytes>(
        &rpc,
        "eth_call",
        json!([{ "from": Address::repeat_byte(0x11), "to": DRIVER, "gas": "0x2faf080" }, format!("{block:#x}"), overrides]),
    )
    .await?
    .ok_or_else(|| eyre!("no result"))?;
    let records = records(&out, steps.len())?;
    println!("program: {} bytes of WASM, {} of code, codehash {codehash}", wasm.len(), code.len());
    let (ok, used, output) = &records[0];
    match activateProgramCall::abi_decode_returns(output) {
        Ok(r) if *ok => println!("activation: version {}, data fee {}, gas {used}", r.version, r.dataFee),
        _ => println!("activation failed (gas {used}): {output}"),
    }
    for (i, (ok, used, output)) in records[1..1 + inputs.len()].iter().enumerate() {
        println!("call {i}: {} gas {used} output {output}", if *ok { "ok" } else { "FAILED" });
    }
    let tail = &records[1 + inputs.len()..];
    if let Ok(r) = programInitGasCall::abi_decode_returns(&tail[0].2) {
        println!("init gas {} (cached {})", r.gas, r.gasWhenCached);
    }
    if let Ok(r) = programMemoryFootprintCall::abi_decode_returns(&tail[1].2) {
        println!("footprint {r} pages");
    }
    if let Ok(r) = codehashAsmSizeCall::abi_decode_returns(&tail[2].2) {
        println!("asm size {r}");
    }
    let _ = B256::ZERO;
    Ok(())
}
