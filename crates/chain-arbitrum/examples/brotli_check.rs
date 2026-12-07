//! L1 sizes as ArbOS prices them (brotli at `level`, window 22) of files, to compare with another
//! brotli.
//!
//!   cargo run --release -p megarpc-chain-arbitrum --example brotli_check -- <level> <file>...

fn main() -> eyre::Result<()> {
    let mut args = std::env::args().skip(1);
    let level: u32 = args.next().ok_or_else(|| eyre::eyre!("usage: brotli_check <level> <file>..."))?.parse()?;
    for path in args {
        let data = std::fs::read(&path)?;
        println!("{path} {} {}", data.len(), megarpc_chain_arbitrum::compress_brotli_fast_len(&data, level));
    }
    Ok(())
}
