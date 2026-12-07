//! BRC2.0's engine in process: brc20-prog 0.17.2 (OPI's, vendored), set up as OPI v4.2.0 sets
//! it up (its `config.rs` and `brc20_indexer.rs`): BRC2.0's chain id, traces recorded (each
//! block's trace hash is what OPI nodes compare), and its Bitcoin lookups answered by megarpc
//! ([`crate::txindex`]).
//!
//! brc20-prog's configuration and Bitcoin source are process-wide, so one Bitcoin chain per
//! process runs BRC-20. Its blocks are Bitcoin's heights: block 0 holds the BRC20 controller,
//! empty blocks follow up to BRC2.0's first height, then each Bitcoin block is one block.
//! What it executes stays in memory until [`Prog::commit`].

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use brc20_prog::types::{AddressED, B256ED, Base64Bytes, EthCall, GetLogsFilter, RawBytes};
use brc20_prog::{BitcoinRpc, Brc20Prog, Brc20ProgApiServer, Brc20ProgConfig};

use super::engine::{Call, Engine, Log};
use crate::network::Network;

/// BRC2.0's chain id on mainnet ("BRC20") and on every other network ("BRC20s").
const CHAIN_ID_MAINNET: u64 = 0x4252433230;
const CHAIN_ID_TESTNETS: u64 = 0x425243323073;
/// Empty blocks mined per commit on the way to BRC2.0's first height (OPI's batch).
const MINE_BATCH: u64 = 50_000;
/// The txid BRC2.0's transactions carry before Prague.
const NO_TXID: [u8; 32] = [0; 32];

static OPEN: AtomicBool = AtomicBool::new(false);

pub struct Prog {
    prog: Brc20Prog,
    runtime: tokio::runtime::Runtime,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn b256(hex: &str) -> Result<B256ED, String> {
    B256ED::try_from(hex).map_err(|e| format!("{hex}: {e}"))
}

fn txid(hex: Option<&str>) -> Result<B256ED, String> {
    hex.map_or(Ok(NO_TXID.into()), b256)
}

fn bytes(data: Option<&str>, base64: Option<&str>) -> (Option<RawBytes>, Option<Base64Bytes>) {
    (data.map(|d| RawBytes::new(d.to_owned())), base64.map(|b| Base64Bytes::new(b.to_owned())))
}

impl Prog {
    /// Opens the engine's database in `dir`, its Bitcoin lookups answered by `bitcoin`.
    pub fn open(dir: &Path, network: Network, bitcoin: Arc<dyn BitcoinRpc>) -> Result<Self, String> {
        if OPEN.swap(true, Ordering::SeqCst) {
            return Err("BRC2.0's engine is process-wide: one Bitcoin chain per process can index BRC-20".into());
        }
        let opened = Self::open_inner(dir, network, bitcoin);
        if opened.is_err() {
            OPEN.store(false, Ordering::SeqCst);
        }
        opened
    }

    fn open_inner(dir: &Path, network: Network, bitcoin: Arc<dyn BitcoinRpc>) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let (rpc_network, chain_id) = match network {
            Network::Mainnet => ("bitcoin", CHAIN_ID_MAINNET),
            Network::Testnet3 => ("testnet", CHAIN_ID_TESTNETS),
            Network::Testnet4 => ("testnet4", CHAIN_ID_TESTNETS),
            Network::Signet => ("signet", CHAIN_ID_TESTNETS),
            Network::Regtest => ("regtest", CHAIN_ID_TESTNETS),
        };
        let config = Brc20ProgConfig::new(
            // Its JSON-RPC server is never started; the URL only has to be set.
            "127.0.0.1:18545".to_owned(),
            true,
            None,
            None,
            true,
            1_000_000_000,
            String::new(),
            String::new(),
            String::new(),
            rpc_network.to_owned(),
            chain_id,
            true,
            dir.to_string_lossy().into_owned(),
            10 * 1024 * 1024,
            100 * 1024 * 1024,
            50,
        );
        let prog = Brc20Prog::open_with_bitcoin_rpc(config, bitcoin).map_err(err)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("a runtime: {e}"))?;
        Ok(Self { prog, runtime })
    }

    fn run<T, E: std::fmt::Display>(&self, f: impl std::future::Future<Output = Result<T, E>>) -> Result<T, String> {
        self.runtime.block_on(f).map_err(err)
    }

    /// The engine's last block.
    pub fn height(&self) -> Result<u64, String> {
        let n = self.run(self.prog.eth_block_number())?;
        u64::from_str_radix(n.trim_start_matches("0x"), 16).map_err(|e| format!("block number {n}: {e}"))
    }

    /// Sets a fresh engine up for BRC2.0's first height: the controller's block 0, then empty
    /// blocks up to the one before it, committed as it goes.
    pub fn initialise(&self, phase_one: u64) -> Result<(), String> {
        self.run(self.prog.brc20_initialise(B256ED::from([0u8; 32]), 0, 0))?;
        let mut height = self.height()?;
        let last = phase_one.saturating_sub(1);
        while height < last {
            let to = (height + MINE_BATCH).min(last);
            tracing::info!(from = height, to, "BRC2.0's engine: mining empty blocks up to its first height");
            self.run(self.prog.brc20_mine(to - height, 0))?;
            self.commit()?;
            height = to;
        }
        self.commit()
    }

    pub fn commit(&self) -> Result<(), String> {
        self.run(self.prog.brc20_commit_to_database())
    }

    /// Drops what isn't committed.
    pub fn clear(&self) -> Result<(), String> {
        self.run(self.prog.brc20_clear_caches())
    }

    /// Goes back to `height` (at most ten blocks).
    pub fn reorg(&self, height: u64) -> Result<(), String> {
        self.run(self.prog.brc20_reorg(height))
    }
}

impl Engine for Prog {
    fn deploy(
        &mut self,
        call: &Call<'_>,
        source: &str,
        data: Option<&str>,
        base64: Option<&str>,
        byte_len: u32,
        btc_txid: Option<&str>,
    ) -> Result<u64, String> {
        let (data, base64) = bytes(data, base64);
        self.run(self.prog.brc20_deploy(
            source.to_owned(),
            data,
            base64,
            call.time,
            b256(call.hash)?,
            call.tx_idx,
            call.inscription_id.to_owned(),
            u64::from(byte_len),
            txid(btc_txid)?,
        ))?;
        Ok(1)
    }

    fn call(
        &mut self,
        call: &Call<'_>,
        source: &str,
        contract_address: Option<&str>,
        contract_inscription_id: Option<&str>,
        data: Option<&str>,
        base64: Option<&str>,
        byte_len: u32,
        btc_txid: Option<&str>,
    ) -> Result<u64, String> {
        let (data, base64) = bytes(data, base64);
        // OPI passes an address that doesn't parse as none.
        let address = contract_address.and_then(|a| AddressED::try_from(a).ok());
        self.run(self.prog.brc20_call(
            source.to_owned(),
            address,
            contract_inscription_id.map(str::to_owned),
            data,
            base64,
            call.time,
            b256(call.hash)?,
            call.tx_idx,
            call.inscription_id.to_owned(),
            u64::from(byte_len),
            txid(btc_txid)?,
        ))?;
        Ok(1)
    }

    fn transact(
        &mut self,
        call: &Call<'_>,
        data: Option<&str>,
        base64: Option<&str>,
        byte_len: u32,
        btc_txid: Option<&str>,
    ) -> Result<u64, String> {
        let (data, base64) = bytes(data, base64);
        let receipts = self.run(self.prog.brc20_transact(
            data,
            base64,
            call.time,
            b256(call.hash)?,
            call.tx_idx,
            call.inscription_id.to_owned(),
            u64::from(byte_len),
            txid(btc_txid)?,
        ))?;
        Ok(receipts.len() as u64)
    }

    fn deposit(&mut self, call: &Call<'_>, to: &str, ticker: &str, amount: u128) -> Result<(), String> {
        self.run(self.prog.brc20_deposit(
            to.to_owned(),
            ticker.to_owned(),
            amount.into(),
            call.time,
            b256(call.hash)?,
            call.tx_idx,
            call.inscription_id.to_owned(),
        ))?;
        Ok(())
    }

    fn withdraw(&mut self, call: &Call<'_>, from: &str, ticker: &str, amount: u128) -> Result<bool, String> {
        let receipt = self.run(self.prog.brc20_withdraw(
            from.to_owned(),
            ticker.to_owned(),
            amount.into(),
            call.time,
            b256(call.hash)?,
            call.tx_idx,
            call.inscription_id.to_owned(),
        ))?;
        Ok(!receipt.status.is_zero())
    }

    fn finalise(&mut self, time: u64, hash: &str, tx_count: u64) -> Result<(), String> {
        self.run(self.prog.brc20_finalise_block(time, b256(hash)?, tx_count))
    }

    fn trace_hash(&mut self, height: u64) -> Result<String, String> {
        self.run(self.prog.debug_get_block_trace_hash(height.to_string()))?
            .ok_or_else(|| format!("BRC2.0's engine has no trace hash for block {height}"))
    }

    fn logs(&mut self, height: u64) -> Result<Vec<Log>, String> {
        let block = Some(format!("0x{height:x}"));
        let mut logs = self.run(self.prog.eth_get_logs(GetLogsFilter {
            from_block: block.clone(),
            to_block: block,
            address: None,
            topics: None,
        }))?;
        logs.sort_by_key(|l| -> (u64, u64) { (l.transaction_index.into(), l.log_index.into()) });
        Ok(logs
            .into_iter()
            .map(|l| Log {
                address: l.address.address.0.0,
                topics: l.topics.iter().map(|t| t.bytes.0).collect(),
                data: l.data.bytes.to_vec(),
            })
            .collect())
    }

    fn token_name(&mut self, contract: [u8; 20]) -> Result<String, String> {
        // `name()`, read from the engine's latest state, from the zero address (OPI's call).
        let call = EthCall::new(Some([0u8; 20].into()), Some(contract.into()), RawBytes::new("0x06fdde03".to_owned()));
        let output = self.run(self.prog.eth_call(call, None))?;
        let output = alloy_primitives::hex::decode(&output).map_err(err)?;
        super::tokens::abi_string(&output)
            .ok_or_else(|| format!("name() returned {}", alloy_primitives::hex::encode(&output)))
    }
}
