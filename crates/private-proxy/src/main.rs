//! `megarpc-private-proxy`: a local JSON-RPC endpoint over megarpc's private queries.
//!
//!   megarpc-private-proxy --endpoint http://megarpc:8549 --verifying-key verifying.key \
//!       --chain-id 1 --api-key ... --state wallet.state
//!
//! Then point any SDK at `http://127.0.0.1:8546`. Until an anonymous transport is plugged in, it
//! reaches megarpc directly, which hides nothing; `--allow-direct` says that's intended.
//!
//! It logs its token pool as it changes; `megarpc_privateStatus` says the same to a caller (and,
//! given an address, whether a private lookup for it can go out), without asking megarpc.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use eyre::WrapErr;
use megarpc_private_client::{Client, ClientConfig, DirectHttp, NativePlatform, Status};

#[derive(Parser, Debug)]
#[command(version, about = "A local JSON-RPC endpoint over megarpc's private queries")]
struct Args {
    /// megarpc's private endpoint (`http://host:8549`).
    #[arg(long)]
    endpoint: String,
    /// megarpc's Falcon-512 verifying key (its `verifying.key`), pinned.
    #[arg(long)]
    verifying_key: PathBuf,
    /// The chain's EIP-155 id.
    #[arg(long)]
    chain_id: u64,
    /// Where to listen (a loopback address).
    #[arg(long, default_value = "127.0.0.1:8546")]
    listen: std::net::SocketAddr,
    /// The key tokens are issued under.
    #[arg(long, env = "MEGARPC_API_KEY")]
    api_key: Option<String>,
    /// Reach megarpc directly (hides nothing; for testing, until an anonymous transport is
    /// plugged in).
    #[arg(long)]
    allow_direct: bool,
    /// Where registrations and tokens are kept between runs (a secret: owner-only).
    #[arg(long)]
    state: Option<PathBuf>,
    /// Tokens to keep proved and ready.
    #[arg(long, default_value_t = 32)]
    pool: usize,
    /// How often to refill the token pool, in seconds.
    #[arg(long, default_value_t = 60)]
    refill_secs: u64,
    /// The random delay before each request, in milliseconds: MIN,MAX.
    #[arg(long, default_value = "20,250")]
    jitter_ms: String,
}

fn save(client: &Client, path: &PathBuf) -> eyre::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, client.export_state()?).wrap_err_with(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Logs the token pool: how many are ready, and how many wait for their epoch to close (and for
/// how much longer at most).
fn log_pool(status: &Status) {
    let (ready, waiting) = (status.tokens_ready, status.tokens_waiting);
    match status.ready_by.filter(|_| waiting > 0) {
        Some(by) => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            tracing::info!(ready, waiting, ready_in_secs = by.saturating_sub(now), "token pool");
        }
        None => tracing::info!(ready, waiting, "token pool"),
    }
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
    let args = Args::parse();
    let key =
        std::fs::read(&args.verifying_key).wrap_err_with(|| format!("reading {}", args.verifying_key.display()))?;
    let (lo, hi) = args.jitter_ms.split_once(',').ok_or_else(|| eyre::eyre!("--jitter-ms is MIN,MAX"))?;
    let mut cfg = ClientConfig::new(args.chain_id, key);
    cfg.allow_direct = args.allow_direct;
    cfg.api_key = args.api_key.clone();
    cfg.pool_target = args.pool;
    cfg.jitter = (Duration::from_millis(lo.trim().parse()?), Duration::from_millis(hi.trim().parse()?));
    let client = Arc::new(Client::new(cfg, Arc::new(DirectHttp::new(&args.endpoint)), None, Arc::new(NativePlatform))?);
    if let Some(path) = &args.state
        && let Ok(bytes) = std::fs::read(path)
    {
        client.import_state(&bytes)?;
    }

    let (stop, stopped) = tokio::sync::watch::channel(false);
    let (addr, task) = megarpc_private_proxy::serve(client.clone(), args.listen, stopped).await?;
    tracing::info!(%addr, chain = args.chain_id, "private JSON-RPC proxy listening");
    if args.api_key.is_none() {
        tracing::warn!("no API key: no tokens can be issued, so only public requests will be answered");
    }

    // refill the token pool in the background, and keep the state on disk
    let background = {
        let (client, state) = (client.clone(), args.state.clone());
        let every = Duration::from_secs(args.refill_secs.max(1));
        tokio::spawn(async move {
            let mut pool = None;
            loop {
                if client.config().api_key.is_some()
                    && let Err(e) = client.refill().await
                {
                    tracing::warn!(error = %e, "refilling tokens failed");
                }
                let status = client.status(None);
                if pool.replace((status.tokens_ready, status.tokens_waiting))
                    != Some((status.tokens_ready, status.tokens_waiting))
                {
                    log_pool(&status);
                }
                if let Some(path) = &state
                    && let Err(e) = save(&client, path)
                {
                    tracing::warn!(error = %e, "saving the state failed");
                }
                tokio::time::sleep(every).await;
            }
        })
    };
    tokio::signal::ctrl_c().await?;
    let _ = stop.send(true);
    background.abort();
    let _ = task.await;
    if let Some(path) = &args.state {
        save(&client, path)?;
    }
    Ok(())
}
