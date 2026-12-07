//! Fetches blocks from an archive RPC and checks them as the legacy history import does, without
//! indexing them:
//!
//! `cargo run -p megarpc-node-core --example legacy_check -- <rpc> <op|classic> <block>[+count]...`

use megarpc_node_core::legacy::{ReceiptEncoding, UnsignedTxHash, check_range};
use megarpc_node_core::rpc::JsonRpc;

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let mut args = std::env::args().skip(1);
    let rpc = JsonRpc::new([args.next().ok_or_else(|| eyre::eyre!("usage: <rpc> <encoding> <block>[+count]..."))?]);
    // OP's l2geth (raw transactions, standard receipts) or Arbitrum Classic.
    let (txs, receipts) = match args.next().as_deref() {
        Some("op") => (UnsignedTxHash::Encoding, ReceiptEncoding::Standard),
        Some("classic") => (UnsignedTxHash::MessageId, ReceiptEncoding::PostStateZero),
        other => eyre::bail!("chain {other:?}: op or classic"),
    };
    for arg in args {
        let (start, count) = match arg.split_once('+') {
            Some((start, count)) => (start.parse::<u64>()?, count.parse::<u64>()?),
            None => (arg.parse()?, 1),
        };
        for from in (start..start + count).step_by(20) {
            let to = (from + 20).min(start + count);
            match check_range(&rpc, from..to, txs, receipts).await {
                Ok(blocks) => {
                    for (number, hash) in blocks {
                        println!("{number} {hash} ok");
                    }
                }
                Err(e) => println!("{from}..{to}: {e:#}"),
            }
        }
    }
    Ok(())
}
