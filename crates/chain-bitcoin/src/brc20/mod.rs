//! BRC-20 and BRC2.0 (its programmable module), as OPI v4.2.0 indexes them, so that each
//! block's event hash, and from BRC2.0's first height its trace hash, are OPI's: the hashes OPI
//! nodes report to the OPI network for every block from the first inscription height.
//!
//! BRC-20 reads the block's inscriptions as OPI's journal gives them ([`feed`], from ord's
//! events, [`crate::ord::Movement`]) and acts on each as OPI's indexer does ([`indexer`]):
//! deploys, mints and transfers move balances ([`state`]); BRC2.0's deploys, calls, transacts,
//! deposits and withdraws go to its EVM ([`engine`], [`prog`]: brc20-prog, OPI's engine, in
//! process); the swap module's refund (bp08) runs at its height. Balances are served from the
//! state rows ([`holdings`]).
//!
//! Ported from OPI (bestinslot-xyz/OPI, v4.2.0, Apache-2.0): opi-brc20 and the parts of
//! opi-core and opi-source BRC-20 reads; see each module.

pub mod amount;
pub mod engine;
pub mod events;
pub mod feed;
pub mod holdings;
pub mod indexer;
pub mod prog;
pub mod state;
pub mod tokens;

use std::str::FromStr;

use alloy_primitives::B256;
use bitcoin::hashes::Hash;
use megarpc_types::HoldingsBlock;

pub use self::engine::{Call, Engine};
pub use self::indexer::{BlockContext, Brc20Error, Indexer, PROG_SCRIPT, Result};
pub use self::state::{Brc20Rows, Head};
use crate::kernel::ConnectedBlock;
use crate::network::Network;
use crate::ord::Movement;

/// The swap module refund (brc20-proposals bp08): at `height`, what `module_script` holds goes
/// to `address_script`.
#[derive(Clone, Debug)]
pub struct SwapRefund {
    pub height: u64,
    pub module_script: Vec<u8>,
    pub address_script: Vec<u8>,
}

/// The heights BRC-20's rules turn on, per network (OPI's `config.rs`).
#[derive(Clone, Debug)]
pub struct Brc20Heights {
    /// Event hashes run from here (ord's first inscription height).
    pub first_inscription: u64,
    /// Operations count from here.
    pub first_brc20: u64,
    /// Five-byte tickers, minted by their deploy's children.
    pub self_mint: u64,
    /// BRC2.0, six-byte tickers, and deposits of six-byte tickers.
    pub prog_phase_one: u64,
    /// Deposits of every ticker.
    pub prog_all_tickers: u64,
    /// BRC2.0's transfer events carry their Bitcoin txid.
    pub prog_prague: u64,
    pub swap_refund: Option<SwapRefund>,
}

fn script_of(address: &str, network: bitcoin::Network) -> Vec<u8> {
    bitcoin::Address::from_str(address)
        .expect("a valid address")
        .require_network(network)
        .expect("the network's address")
        .script_pubkey()
        .to_bytes()
}

impl Brc20Heights {
    pub fn of(network: Network) -> Self {
        use Network::*;
        let (first_inscription, first_brc20, self_mint, phase_one, all_tickers, prague) = match network {
            Mainnet => (767_430, 779_832, 837_090, 912_690, 934_888, 923_369),
            Testnet3 => (2_413_343, 2_413_343, 2_413_343, 0, 0, 0),
            Testnet4 | Regtest => (0, 0, 0, 0, 0, 0),
            Signet => (112_402, 112_402, 0, 230_000, 230_000, 275_000),
        };
        let refund = |height, module: &str, address: &str| SwapRefund {
            height,
            module_script: alloy_primitives::hex::decode(module).expect("hex"),
            address_script: script_of(address, network.bitcoin()),
        };
        let swap_refund = match network {
            Mainnet => Some(refund(
                932_888,
                "6a208cbc2ac9896cac98d304aa42f43b98208ce8ae31c25e48d84ee852834a1a8066",
                "bc1qrj03km5h9ag24cpynyn3l5tvny9cyd0x0le42u",
            )),
            Signet => Some(refund(
                283_888,
                "6a2031152ea2364a6dbaab9013be8d656a34256d7e89f0c30714bbb04a9d85e63e5b",
                "tb1qkrewl9zclku2qngth52eezdyrwmjpcspttdypa",
            )),
            Testnet3 | Testnet4 | Regtest => None,
        };
        Self {
            first_inscription,
            first_brc20,
            self_mint,
            prog_phase_one: phase_one,
            prog_all_tickers: all_tickers,
            prog_prague: prague,
            swap_refund,
        }
    }
}

/// A block's BRC-20 operations, from its inscription `movements` (ord's, in its order):
/// applied to `rows`, through `engine` from BRC2.0's first height, with the block's activity
/// and new tickers added to `out`. Returns the block's hashes, from the first inscription
/// height on.
pub fn index_block(
    connected: &ConnectedBlock,
    heights: &Brc20Heights,
    movements: &[Movement],
    rows: &mut Brc20Rows<'_, '_>,
    engine: Option<&mut dyn Engine>,
    out: &mut HoldingsBlock,
) -> Result<Option<Head>> {
    let height = connected.height;
    if height < heights.first_inscription {
        return Ok(None);
    }
    let block = &connected.block;
    let txids: Vec<B256> = block.txdata.iter().map(|tx| B256::from(tx.compute_txid().to_byte_array())).collect();
    let hash = block.block_hash().to_string();
    let ctx = BlockContext { height, hash: &hash, time: u64::from(block.header.time), txids: &txids };
    let mut indexer = Indexer::new(heights, rows, engine, ctx);
    if height >= heights.first_brc20 {
        indexer.swap_refund()?;
        for m in feed::ordered(movements) {
            if m.created.is_some() {
                if let Some(record) = feed::creation(m, &txids) {
                    indexer.record(&record)?;
                }
                continue;
            }
            // Only an inscription whose inscribe event awaits its first transfer acts on one;
            // that transfer ends the wait, whatever it does.
            let Some(pending) = indexer.rows.pending(&m.id)? else { continue };
            indexer.rows.set_pending(&m.id, None);
            indexer.record(&feed::transfer(m, &txids, pending))?;
        }
    }
    indexer.finish(out).map(Some)
}

#[cfg(test)]
mod tests;
