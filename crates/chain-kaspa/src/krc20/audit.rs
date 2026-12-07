//! Checking megarpc's KRC-20 state against Kasplex's while following: the checkpoint after the
//! last accepted operation covers the whole state, so if it is the one Kasplex's public API
//! gives for that operation, megarpc's state is Kasplex's.

use std::time::Duration;

use serde::Deserialize;

use super::{Head, Krc20Config};

/// What Kasplex's API says of megarpc's head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Audit {
    /// Kasplex's checkpoint for the operation is megarpc's.
    Agrees { op_score: u64 },
    /// Nothing to compare yet: no accepted operation since the snapshot's, Kasplex hasn't
    /// reached it, or there's no API to ask.
    Pending,
    /// Kasplex's state differs.
    Diverged { op_score: u64, ours: String, kasplex: String },
}

#[derive(Deserialize)]
struct Ops {
    #[serde(default)]
    result: Option<Vec<Op>>,
}

#[derive(Deserialize)]
struct Op {
    #[serde(default, rename = "opAccept")]
    accept: String,
    #[serde(default)]
    checkpoint: String,
}

/// Asks Kasplex's API for the checkpoint of the head's last accepted operation.
pub fn audit(config: &Krc20Config, head: &Head) -> Result<Audit, String> {
    let Some(op_score) = head.accepted_score.filter(|_| head.active && !config.api.is_empty()) else {
        return Ok(Audit::Pending);
    };
    let url = format!("{}/v1/krc20/op/{op_score}", config.api.trim_end_matches('/'));
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let ops: Ops = runtime.block_on(async {
        let http = reqwest::Client::builder()
            .user_agent("megarpc")
            .timeout(Duration::from_secs(13))
            .build()
            .map_err(|e| e.to_string())?;
        let response = http.get(&url).send().await.map_err(|e| format!("{url}: {e}"))?;
        response.json::<Ops>().await.map_err(|e| format!("{url}: {e}"))
    })?;
    let Some(op) = ops.result.unwrap_or_default().into_iter().next() else { return Ok(Audit::Pending) };
    if op.accept == "1" && op.checkpoint == head.checkpoint {
        return Ok(Audit::Agrees { op_score });
    }
    let kasplex = if op.accept == "1" { op.checkpoint } else { format!("(not accepted: {})", op.accept) };
    Ok(Audit::Diverged { op_score, ours: head.checkpoint.clone(), kasplex })
}
