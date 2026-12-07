//! The states of the starting UTXO set's covenant outputs, from their creating transactions as
//! a Kaspa REST API (kaspa-rest-server's `POST /transactions/search`) serves them.
//!
//! The archive supplies only the creating invocations' arguments: each state is taken only if
//! a template's program carrying it hashes to the script megarpc's own UTXO set has for the
//! output (and the output is the covenant's there), so a wrong or missing answer can leave a
//! state out but never put a false one in.

use std::collections::BTreeMap;
use std::time::Duration;

use alloy_primitives::B256;
use megarpc_store::HoldingsStore;
use megarpc_types::OutPoint;
use serde::Deserialize;

use super::{Credited, Error, Head, Kcc20Config, Output, created, credit_rows};
use crate::convert;

/// Transactions asked for per request.
const BATCH: usize = 50;
const TIMEOUT: Duration = Duration::from_secs(60);
const ATTEMPTS: u32 = 5;

#[derive(Debug, Deserialize)]
pub struct ArchivedTx {
    pub transaction_id: String,
    #[serde(default)]
    pub inputs: Option<Vec<ArchivedInput>>,
}

#[derive(Debug, Deserialize)]
pub struct ArchivedInput {
    #[serde(default)]
    pub signature_script: Option<String>,
}

/// A covenant output in the store's UTXO set.
struct Held {
    index: u32,
    version: u16,
    script: Vec<u8>,
    covenant: [u8; 32],
}

/// The credits an archived transaction's invocations give the outputs megarpc holds of it.
fn credits_from(tx: &ArchivedTx, held: &[Held]) -> Vec<(OutPoint, Credited)> {
    let Ok(txid) = tx.transaction_id.parse::<B256>() else { return Vec::new() };
    let scripts: Vec<Vec<u8>> = tx
        .inputs
        .iter()
        .flatten()
        .filter_map(|i| i.signature_script.as_deref().and_then(|s| alloy_primitives::hex::decode(s).ok()))
        .collect();
    let outputs: Vec<Output<'_>> = held
        .iter()
        .map(|h| Output { index: h.index, version: h.version, script: &h.script, covenant: Some(h.covenant) })
        .collect();
    created(scripts.iter().map(Vec::as_slice), &outputs)
        .into_iter()
        .filter_map(|(index, state)| {
            let h = held.iter().find(|h| h.index == index)?;
            Some((OutPoint { txid, index }, Credited::of(h.covenant, &state)?))
        })
        .collect()
}

/// Credits the store's covenant outputs with their states, from `config.api`.
pub fn run(store: &HoldingsStore, config: &Kcc20Config) -> Result<Head, Error> {
    let mut by_tx: BTreeMap<B256, Vec<Held>> = BTreeMap::new();
    store.for_each_utxo(|u| {
        if let Some(covenant) = u.covenant
            && let Some(spk) = convert::script_public_key(&u.account)
        {
            by_tx.entry(u.outpoint.txid).or_default().push(Held {
                index: u.outpoint.index,
                version: spk.version(),
                script: spk.script().to_vec(),
                covenant: covenant.0,
            });
        }
        Ok(())
    })?;
    let mut head = Head { covenant_outputs: by_tx.values().map(|v| v.len() as u64).sum(), ..Head::default() };
    if by_tx.is_empty() {
        return Ok(head);
    }
    if config.api.is_empty() {
        tracing::warn!(
            outputs = head.covenant_outputs,
            "KCC-20 has no archive: the covenant outputs before the pruning point are left out"
        );
        head.missing = by_tx.len() as u64;
        return Ok(head);
    }
    tracing::info!(outputs = head.covenant_outputs, transactions = by_tx.len(), api = %config.api,
        "KCC-20: reading the pruning point's covenant outputs' creating transactions");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Archive { api: config.api.clone(), why: format!("starting a runtime: {e}") })?;
    let http = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .user_agent("curl/8")
        .build()
        .map_err(|e| Error::Archive { api: config.api.clone(), why: e.to_string() })?;
    let ids: Vec<B256> = by_tx.keys().copied().collect();
    let mut credits = Vec::new();
    let mut found = 0u64;
    for chunk in ids.chunks(BATCH) {
        let txs = runtime.block_on(search(&http, &config.api, chunk))?;
        found += txs.len() as u64;
        for tx in &txs {
            let Ok(txid) = tx.transaction_id.parse::<B256>() else { continue };
            if let Some(held) = by_tx.get(&txid) {
                credits.extend(credits_from(tx, held));
            }
        }
    }
    head.backfilled = credits.len() as u64;
    head.missing = by_tx.len() as u64 - found.min(by_tx.len() as u64);
    store.import_state(&credit_rows(&credits))?;
    tracing::info!(
        covenant_outputs = head.covenant_outputs,
        kcc20_outputs = head.backfilled,
        missing_transactions = head.missing,
        "KCC-20's starting states taken"
    );
    Ok(head)
}

/// One batch of transactions, retried a few times.
async fn search(http: &reqwest::Client, api: &str, ids: &[B256]) -> Result<Vec<ArchivedTx>, Error> {
    let url = format!(
        "{}/transactions/search?resolve_previous_outpoints=no&fields=transaction_id,inputs",
        api.trim_end_matches('/')
    );
    let body = serde_json::json!({
        "transactionIds": ids.iter().map(alloy_primitives::hex::encode).collect::<Vec<_>>(),
    });
    let mut last = String::new();
    for attempt in 0..ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(2u64 << attempt)).await;
        }
        let result = async {
            let response = http.post(&url).json(&body).send().await.map_err(|e| e.to_string())?;
            let status = response.status();
            if !status.is_success() {
                return Err(format!("HTTP {status}"));
            }
            response.json::<Vec<ArchivedTx>>().await.map_err(|e| e.to_string())
        }
        .await;
        match result {
            Ok(txs) => return Ok(txs),
            Err(e) => {
                tracing::warn!(attempt, error = %e, %url, "a KCC-20 archive request failed");
                last = e;
            }
        }
    }
    Err(Error::Archive { api: api.to_owned(), why: last })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use megarpc_types::{AccountId, ChainId, Utxo};

    use super::*;
    use crate::kcc20::{AssetId, Kcc20Holdings, U256, account};

    #[derive(Deserialize)]
    struct FixtureTx {
        transaction_id: String,
        inputs: Vec<ArchivedInput>,
        outputs: Vec<FixtureOutput>,
    }

    #[derive(Deserialize)]
    struct FixtureOutput {
        index: u32,
        amount: u64,
        script_public_key: String,
        covenant_id: Option<String>,
    }

    fn fixture() -> Vec<FixtureTx> {
        serde_json::from_str(include_str!("testdata/kzusdc.json")).unwrap()
    }

    fn held(tx: &FixtureTx) -> Vec<Held> {
        tx.outputs
            .iter()
            .filter_map(|o| {
                Some(Held {
                    index: o.index,
                    version: 0,
                    script: alloy_primitives::hex::decode(&o.script_public_key).unwrap(),
                    covenant: alloy_primitives::hex::decode(o.covenant_id.as_ref()?).unwrap().try_into().unwrap(),
                })
            })
            .collect()
    }

    #[test]
    fn archived_invocations_credit_only_what_hashes_to_the_held_scripts() {
        let txs = fixture();
        let mut credited = 0;
        for tx in &txs {
            let archived = ArchivedTx {
                transaction_id: tx.transaction_id.clone(),
                inputs: Some(
                    tx.inputs.iter().map(|i| ArchivedInput { signature_script: i.signature_script.clone() }).collect(),
                ),
            };
            credited += credits_from(&archived, &held(tx)).len();
            // An archive that changed an argument byte credits nothing it changed.
            let forged = ArchivedTx {
                transaction_id: tx.transaction_id.clone(),
                inputs: Some(
                    tx.inputs
                        .iter()
                        .map(|i| ArchivedInput {
                            signature_script: i.signature_script.as_ref().map(|s| {
                                let mut b = alloy_primitives::hex::decode(s).unwrap();
                                // The first push's payload (a leader's amounts, when it has any).
                                if b.len() > 2 {
                                    b[1] ^= 1;
                                }
                                alloy_primitives::hex::encode(b)
                            }),
                        })
                        .collect(),
                ),
            };
            for (outpoint, row) in credits_from(&forged, &held(tx)) {
                let honest = credits_from(&archived, &held(tx));
                assert!(honest.contains(&(outpoint, row)), "a forged state was credited");
            }
        }
        assert_eq!(credited, 32);
    }

    /// The backfill against Kaspa's public API, for kzUSDC's outputs as if a pruning point's
    /// UTXO set held them: `KCC20_ARCHIVE=https://api.kaspa.org cargo test -- --ignored`.
    #[test]
    #[ignore = "reads Kaspa's public REST API"]
    fn backfill_reads_the_archive() {
        let Ok(api) = std::env::var("KCC20_ARCHIVE") else { return };
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();
        let started = std::time::Instant::now();
        let dir = tempfile::tempdir().unwrap();
        let store = HoldingsStore::open(dir.path(), ChainId::KASPA, 8, Duration::ZERO).unwrap();
        store.set_state_holdings(Kcc20Holdings::new());
        let mut utxos = Vec::new();
        for tx in fixture() {
            for o in tx.outputs.iter().filter(|o| o.covenant_id.is_some()) {
                let script = alloy_primitives::hex::decode(&o.script_public_key).unwrap();
                utxos.push(Utxo {
                    outpoint: OutPoint { txid: tx.transaction_id.parse().unwrap(), index: o.index },
                    account: AccountId::new([&[0u8, 0][..], &script].concat()),
                    value: o.amount,
                    height: 1,
                    coinbase: false,
                    covenant: o.covenant_id.as_ref().map(|c| c.parse().unwrap()),
                });
            }
        }
        store.import_utxos(&utxos).unwrap();
        let head = run(&store, &Kcc20Config { api }).unwrap();
        assert_eq!((head.covenant_outputs, head.backfilled, head.missing), (38, 32, 0));
        tracing::info!(elapsed = ?started.elapsed(), "backfilled");
        let token = AssetId::Kcc20 {
            covenant: "9753d77b8cf60b6349786ca57a9ab89c9adf8bc980c4b4e804f3ac05c775cfe2".parse().unwrap(),
            extension: B256::ZERO,
        };
        // Every output these transactions made, as if none were spent: their amounts add up.
        let mut total = U256::ZERO;
        for (owner, scheme) in [
            ("5bf352ff28b58d2dc6038893f344305073d027f87aac8e3a880b4dbde517eaed", 0u8),
            ("d379e50f3e2203f9a92584916335bb7cd014b237ceaa8b36f1d3d80d0cc88b32", 3),
        ] {
            let owner: [u8; 32] = alloy_primitives::hex::decode(owner).unwrap().try_into().unwrap();
            total += store.balance(&account(scheme, &owner), &token).unwrap();
        }
        assert!(total > U256::ZERO);
    }
}
