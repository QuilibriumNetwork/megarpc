//! Compares calls into precompiles (or any contract) on the chain and in megarpc's EVM, through a
//! probe contract placed by state override: it calls the target with a given gas and returns
//! whether the call succeeded, the gas it used (with the probe's own few opcodes, the same on
//! both sides) and what it returned. The chain runs it by `eth_call` at a block; megarpc runs it
//! on the same state (read from the RPC) as `eth_call` runs (megarpc's backend's call).
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example precompile_probe -- \
//!       <archive-rpc> <block> <target>:<calldata>:<gas>...
//!
//! With `STATIC=1` the probe calls by STATICCALL; with `OWNER=1` it is made a chain owner (its
//! entry in the chain owners set's index, overridden alike on both sides).

use alloy_consensus::transaction::Recovered;
use alloy_consensus::{EthereumTxEnvelope, Signed, TxEip4844, TxLegacy};
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address, hex};
use evm2::EvmFeatures;
use evm2::bytecode::Bytecode;
use evm2::evm::{AccountInfo, Database};
use eyre::{Result, bail, eyre};
use megarpc_chain_arbitrum::config::ArbEvmConfig;
use megarpc_chain_arbitrum::executor::ArbBlockExecutorFactory;
use megarpc_node_core::replay::{RpcState, RpcStateError, call};
use megarpc_node_core::rpc::JsonRpc;
use reth_evm::{ConfigureEvm, Evm as _, EvmEnv as _};
use serde_json::{Value, json};

const CHAIN_ID: u64 = 42161;
const PROBE: Address = address!("0x00000000000000000000000000000000000beef1");

/// Calls the address in calldata word 0 with the gas in word 1 and the rest of the calldata, and
/// returns (success, gas used, return data...).
const PROBE_CODE: [u8; 51] = hex!(
    "3660409003806040600037" // len = size - 64; copy the inner calldata to memory 0
    "5a90" // g0 below len
    "6000600082600060006000356020" // retSize, retOffset, argsSize, argsOffset, value, target
    "35f1" // gas; CALL
    "5a8303602052600052" // used = g0 - g1 at 32, success at 0
    "3d60006040" // returndata to 64
    "3e3d604001" // size 64 + returndata
    "6000f3"
);

/// The same by STATICCALL (no value).
const STATIC_PROBE_CODE: [u8; 49] = hex!(
    "3660409003806040600037"
    "5a90"
    "600060008260006000356020" // retSize, retOffset, argsSize, argsOffset, target
    "35fa" // gas; STATICCALL
    "5a8303602052600052"
    "3d60006040"
    "3e3d604001"
    "6000f3"
);

/// The probe's slot in the chain owners set's index (ArbOS's subspace 4, its subspace 0).
fn owner_slot() -> B256 {
    megarpc_chain_arbitrum::arbos::Space::root().sub(&[4]).sub(&[0]).slot(PROBE.into_word())
}

/// RPC state with the probe in it.
struct WithProbe {
    inner: RpcState,
    code: Bytecode,
    owner: bool,
}

impl Database for WithProbe {
    type Error = RpcStateError;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, RpcStateError> {
        if *address == PROBE {
            return Ok(Some(AccountInfo::empty().with_code(self.code.clone())));
        }
        self.inner.get_account(address)
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, RpcStateError> {
        if *code_hash == self.code.hash_slow() {
            return Ok(self.code.clone());
        }
        self.inner.get_code_by_hash(code_hash)
    }

    fn get_storage(&mut self, address: &Address, key: &U256) -> Result<U256, RpcStateError> {
        if *address == PROBE {
            return Ok(U256::ZERO);
        }
        if self.owner && *address == megarpc_chain_arbitrum::arbos::ARBOS_STATE && B256::from(*key) == owner_slot() {
            return Ok(U256::from(1));
        }
        self.inner.get_storage(address, key)
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, RpcStateError> {
        self.inner.get_block_hash(number)
    }
}

/// What the probe returned: success, gas used, data.
fn decode(output: &[u8]) -> Result<(bool, u64, Bytes)> {
    if output.len() < 64 {
        bail!("the probe returned {} bytes", output.len());
    }
    let success = !U256::from_be_slice(&output[..32]).is_zero();
    let gas = u64::try_from(U256::from_be_slice(&output[32..64]))?;
    Ok((success, gas, Bytes::copy_from_slice(&output[64..])))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [url, block, calls @ ..] = args.as_slice() else {
        bail!("usage: precompile_probe <archive-rpc> <block> <target>:<calldata>:<gas>...")
    };
    let block: u64 = block.parse()?;
    let rpc = JsonRpc::new([url.clone()]);
    let runtime = tokio::runtime::Runtime::new()?;
    let header: alloy_consensus::Header = serde_json::from_value(
        runtime
            .block_on(call::<Value>(&rpc, "eth_getBlockByNumber", json!([format!("{block:#x}"), false])))?
            .ok_or_else(|| eyre!("no block {block}"))?,
    )?;
    let config = ArbEvmConfig::new(ArbBlockExecutorFactory::new(CHAIN_ID));
    let flag = |name: &str| std::env::var(name).is_ok_and(|v| v == "1");
    let (code, owner): (&[u8], bool) = (if flag("STATIC") { &STATIC_PROBE_CODE } else { &PROBE_CODE }, flag("OWNER"));
    let mut overrides = json!({ PROBE.to_string(): { "code": Bytes::copy_from_slice(code) } });
    if owner {
        overrides[megarpc_chain_arbitrum::arbos::ARBOS_STATE.to_string()] =
            json!({ "stateDiff": { owner_slot().to_string(): B256::from(U256::from(1)) } });
    }
    let mut differ = 0;
    for spec in calls {
        let mut parts = spec.splitn(3, ':');
        let (Some(target), Some(data), Some(gas)) = (parts.next(), parts.next(), parts.next()) else {
            bail!("a call is <target>:<calldata>:<gas>, not {spec}")
        };
        let target: Address = target.parse()?;
        let data = hex::decode(data)?;
        let gas: u64 = gas.parse()?;
        let mut input = target.into_word().to_vec();
        input.extend(B256::from(U256::from(gas)).as_slice());
        input.extend(&data);
        let input = Bytes::from(input);

        let chain: Bytes = runtime
            .block_on(call::<Bytes>(
                &rpc,
                "eth_call",
                json!([{ "to": PROBE, "data": input, "gas": "0x1c9c380" }, format!("{block:#x}"), overrides]),
            ))?
            .unwrap_or_default();
        let chain = decode(&chain)?;

        let db = WithProbe {
            inner: RpcState::new(rpc.clone(), runtime.handle().clone(), block),
            code: Bytecode::new_raw(Bytes::copy_from_slice(code)),
            owner,
        };
        let ours = std::thread::scope(|scope| {
            scope
                .spawn(|| -> Result<(bool, u64, Bytes)> {
                    let mut env = config.evm_env(&header).map_err(|e| eyre!("{e}"))?;
                    env.version_mut().features.remove(
                        EvmFeatures::BLOCK_GAS_LIMIT_CHECK
                            | EvmFeatures::EIP3607
                            | EvmFeatures::BASE_FEE_CHECK
                            | EvmFeatures::FEE_CHARGE
                            | EvmFeatures::BALANCE_CHECK
                            | EvmFeatures::BALANCE_TOP_UP
                            | EvmFeatures::NONCE_CHECK,
                    );
                    let tx = TxLegacy {
                        to: TxKind::Call(PROBE),
                        input: input.clone(),
                        gas_limit: 30_000_000,
                        ..Default::default()
                    };
                    let tx: EthereumTxEnvelope<TxEip4844> = EthereumTxEnvelope::Legacy(Signed::new_unhashed(
                        tx,
                        Signature::new(U256::ZERO, U256::ZERO, false),
                    ));
                    let tx = config.tx_env(Recovered::new_unchecked(tx, Address::ZERO));
                    let result = config.evm_with_env(db, env).transact_result(&tx).map_err(|e| eyre!("{e}"))?;
                    decode(&result.output)
                })
                .join()
                .expect("the EVM thread")
        })?;
        let same = chain == ours;
        if !same {
            differ += 1;
        }
        println!(
            "{target} {} gas {gas}: chain {:?} | ours {:?}{}",
            hex::encode(&data),
            chain,
            ours,
            if same { "" } else { "   DIFFERS" }
        );
    }
    if differ > 0 {
        bail!("{differ} calls differ");
    }
    Ok(())
}
