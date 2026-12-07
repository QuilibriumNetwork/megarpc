//! KRC-20 against Kasplex's own records: the NACHO transfer at op score 6015327930000
//! (transaction 33f3f1f7…, accepted at DAA score 601532793), whose transaction is as Kaspa's
//! public API gives it and whose effect is as Kasplex's archive records it (the sender left
//! with 0, the receiver with 154072874698764900, a fee of 262400).

use std::time::Duration;

use super::exec::{Changes, Commitments, Rows, View};
use super::lua::{Contracts, Fields};
use super::ops::{BlockInfo, Input, Numbering, Output, Tx};
use super::*;

const FROM: &str = "kaspa:qqlpr3frut2d76e6zf8ejlqpkkx3feem7xp6pdd5tknzmjl85c2mqnczvmlp3";
const TO: &str = "kaspa:qrf5mw2ru0av3dgfmkhvh0hets8k84wxcaqqr3jv9wdf6st44h0cxql4syxt8";
const NACHO: &[u8] = br#"{"tick":"NACHO","max":"28700000000000000000","lim":"2870000000000","pre":"0","dec":8,"from":"kaspa:qzrsq2mfj9sf7uye3u5q7juejzlr0axk5jz9fpg4vqe76erdyvxxze84k9nk7","to":"kaspa:qzrsq2mfj9sf7uye3u5q7juejzlr0axk5jz9fpg4vqe76erdyvxxze84k9nk7","minted":"28700000000000000000","burned":"0","txid":"85359b7768ba60cde4559b6e03ef2685d27ca7be3b1fa2cda976743e17f7c3ad","opadd":834430020006,"opmod":901615480027,"mtsadd":1719757840567,"mtsmod":1726472279131}"#;
const SIG: &str = "41d4245fd17fad027169b84b7e051fb1997ce572d806debf7a60fa8dbf7e0faad77451087a211dc58099594d4fb1cd2f041b8dab77ba0be82531222bbbe892de94014d1401203e11c523e2d4df6b3a124f997c01b58d14e73bf183a0b5b45da62dcbe7a615b0ac0063076b6173706c6578514c50b90003617602616200616478436b617370613a71716c707233667275743264373665367a6638656a6c71706b6b78336665656d3778703670646435746b6e7a6d6a6c383563326d716e637a766d6c7033004c917b2270223a226b72632d3230222c226f70223a227472616e73666572222c227469636b223a224e4143484f222c22616d74223a2232343731353230303030303030303030222c22746f223a226b617370613a717266356d77327275306176336467666d6b6876683068657473386b383477786361717172336a7639776466367374343468306378716c347379787438227d68";
const MAINNET: Prefix = Prefix { testnet: false };

fn balance_key(address: &str) -> Vec<u8> {
    format!("stbalance_{address}_NACHO").into_bytes()
}

fn balance(address: &str, amount: &str, opmod: u64) -> Vec<u8> {
    format!(r#"{{"address":"{address}","tick":"NACHO","dec":8,"balance":"{amount}","locked":"0","opmod":{opmod}}}"#)
        .into_bytes()
}

struct Memory(BTreeMap<Vec<u8>, Vec<u8>>);

impl Rows for Memory {
    fn row(&self, key: &[u8]) -> Result<Option<Fields>, Error> {
        Ok(self.0.get(key).map(|v| state::decode(key, v)).transpose()?)
    }
}

fn the_transfer() -> (BlockInfo, Tx) {
    let block = BlockInfo {
        daa_score: 601532793,
        hash: "f068e434df018cd302798ca7d22d0040c7aed48f1e137929b4938c26b40a3770".to_owned(),
        timestamp: 1795573817133,
    };
    let tx = Tx {
        index: 3,
        id: "33f3f1f70f9f69213f590fac797532fba925b82c51300e00f758267a88f4528c".to_owned(),
        hash: "f668e6fd046198e35567b66390a1a49adb90f840d9561061aca6bf24aa9ffa68".to_owned(),
        inputs: vec![Input {
            prev_tx_id: "3ea1631ca9bd9439616e29ad87a7590fc67ab1002f6dfef6739b15f73c4c565c".to_owned(),
            prev_index: 0,
            signature_script: SIG.to_owned(),
            amount: 500000000,
            spk_version: 0,
            spk: "aa20934bd9fc335ddc7eed3c1a65b3bb57449ebea109b8a3361204609a46ed381be587".to_owned(),
            spk_type: "scripthash",
            address: "kaspa:pzf5hk0uxdwaclhd8sdxtvam2azfa04ppxu2xdsjq3sf53hd8qd729wn8j85g".to_owned(),
        }],
        outputs: vec![Output {
            amount: 499737600,
            spk: "203e11c523e2d4df6b3a124f997c01b58d14e73bf183a0b5b45da62dcbe7a615b0ac".to_owned(),
            spk_type: "pubkey",
            address: FROM.to_owned(),
        }],
        payload: Vec::new(),
    };
    (block, tx)
}

#[test]
fn a_transfer_runs_as_kasplex_ran_it() {
    let contracts = Contracts::genesis().unwrap();
    let (block, tx) = the_transfer();
    let mut numbering = Numbering::default();
    let ops = ops::prepare(&block, &[tx], &contracts, MAINNET, &mut numbering);
    assert_eq!(ops.len(), 1);
    let op = &ops[0];
    assert_eq!(op.op.get(b"score".as_slice()).unwrap(), "6015327930000");
    assert_eq!(op.tx.get(b"fee".as_slice()).unwrap(), "262400");
    assert_eq!(op.scripts[0].params.get(b"from".as_slice()).unwrap(), FROM);

    let rows = Memory(
        [
            (b"sttoken_NACHO".to_vec(), NACHO.to_vec()),
            (balance_key(FROM), balance(FROM, "2471520000000000", 6015000000000)),
            (balance_key(TO), balance(TO, "151601354698764900", 6015000000001)),
        ]
        .into_iter()
        .collect(),
    );
    // The commitment over these three rows, and a made-up last checkpoint.
    let mut muhash = MuHash::new();
    for (k, v) in &rows.0 {
        muhash.add_element(&state::commitment_element(k, v));
    }
    let mut commitments = Commitments { muhash, checkpoint: "00".repeat(32) };
    let mut changes = Changes::default();
    let mut view = View::new(&rows, &mut changes);
    let executed = exec::execute(op, &contracts, &mut view, &mut commitments).unwrap();
    assert!(executed.accepted);
    // The sender's row is gone (nothing left), the receiver's is Kasplex's to the byte.
    assert_eq!(view.get(&balance_key(FROM)).unwrap(), None);
    let to = view.get(&balance_key(TO)).unwrap().unwrap();
    assert_eq!(state::encode(&balance_key(TO), Some(&to)).unwrap(), balance(TO, "154072874698764900", 6015327930000));

    // The commitment is the MuHash of the rows after; the checkpoint chains on the last.
    let mut after = MuHash::new();
    after.add_element(&state::commitment_element(b"sttoken_NACHO", NACHO));
    after.add_element(&state::commitment_element(&balance_key(TO), &balance(TO, "154072874698764900", 6015327930000)));
    assert_eq!(commitments.serialized(), MuHash::serialize(&mut after));
    let header =
        Blake2b::<U32>::digest(format!("6015327930000,{},{},KRC-20,transfer", op.tx_id, block.hash).as_bytes());
    let st = Blake2b::<U32>::digest(MuHash::serialize(&mut after));
    let expected =
        Blake2b::<U32>::digest(format!("{}{}{}", "00".repeat(32), hex::encode(header), hex::encode(st)).as_bytes());
    assert_eq!(commitments.checkpoint, hex::encode(expected));

    // Its effects: the balances' movements as activity.
    let mut out = HoldingsBlock::default();
    effects(op, &executed, MAINNET, &mut out);
    let moved: Vec<_> = out.activity.iter().map(|a| (a.received, a.sent, a.tx_index)).collect();
    let amt = U256::from(2471520000000000u64);
    assert!(moved.contains(&(U256::ZERO, amt, 3)));
    assert!(moved.contains(&(amt, U256::ZERO, 3)));
}

#[test]
fn an_operation_that_fails_changes_nothing() {
    let contracts = Contracts::genesis().unwrap();
    let (block, tx) = the_transfer();
    let op = ops::prepare(&block, &[tx], &contracts, MAINNET, &mut Numbering::default()).remove(0);
    // The sender holds less than it sends.
    let rows = Memory(
        [(b"sttoken_NACHO".to_vec(), NACHO.to_vec()), (balance_key(FROM), balance(FROM, "1", 1))].into_iter().collect(),
    );
    let mut commitments = Commitments { muhash: MuHash::new(), checkpoint: String::new() };
    let before = commitments.serialized();
    let mut changes = Changes::default();
    let mut view = View::new(&rows, &mut changes);
    let executed = exec::execute(&op, &contracts, &mut view, &mut commitments).unwrap();
    assert!(!executed.accepted);
    assert_eq!(commitments.serialized(), before);
    assert_eq!(commitments.checkpoint, "");
    assert!(view.take_block().iter().all(|(k, v)| rows.row(k).unwrap() == *v));
}

#[test]
fn numbering_continues_within_a_daa_score() {
    let contracts = Contracts::genesis().unwrap();
    let (block, tx) = the_transfer();
    let mut numbering = Numbering { daa_score: block.daa_score, next: block.daa_score * 10_000 + 4 };
    let ops = ops::prepare(&block, &[tx.clone(), tx], &contracts, MAINNET, &mut numbering);
    let scores: Vec<_> = ops.iter().map(|o| o.op.get(b"score".as_slice()).unwrap().to_string()).collect();
    assert_eq!(scores, ["6015327930004", "6015327930005"]);
}

#[test]
fn a_store_serves_krc20_balances_from_its_rows() {
    let dir = tempfile::tempdir().unwrap();
    let store = HoldingsStore::open(dir.path(), ChainId::KASPA, 8, Duration::ZERO).unwrap();
    let config = Krc20Config::kasplex(ChainId::KASPA).unwrap();
    store.set_state_holdings(Krc20Holdings::new());
    let mut importer = Importer::new(&store, &config);
    importer.row(b"sttoken_NACHO", NACHO).unwrap();
    importer.row(&balance_key(TO), &balance(TO, "154072874698764900", 6015327930000)).unwrap();
    let head = Head {
        snapshot: SnapshotPoint { daa_score: 1, hash: B256::ZERO, op_score: 0, checkpoint: String::new() },
        active: false,
        checkpoint: String::new(),
        commitment: MuHash::serialize(&mut MuHash::new()).to_vec(),
        op_score: 0,
        op_tx: String::new(),
        accepted_score: None,
        numbering: Numbering::default(),
    };
    let imported = importer.finish(&head).unwrap();
    assert_eq!((imported.rows, imported.balances, imported.tokens), (2, 1, 1));
    assert_eq!(Head::load(&store).unwrap().unwrap(), head);
    let (version, payload) = MAINNET.decode(TO.as_bytes()).unwrap();
    let account = address::account(version, &payload).unwrap();
    let nacho = AssetId::Krc20(Ticker::new("nacho").unwrap());
    assert_eq!(store.balance(&account, &nacho).unwrap(), U256::from(154072874698764900u64));
    assert_eq!(
        store.holdings(&account).unwrap(),
        vec![Holding { asset: nacho.clone(), amount: U256::from(154072874698764900u64) }]
    );
    assert_eq!(
        store.asset_info(&nacho).unwrap().unwrap(),
        AssetInfo { name: "NACHO".into(), symbol: "NACHO".into(), decimals: 8 }
    );
    // And a step reads them as Kasplex's rows.
    let rows = StoreRows { store: &store, prefix: MAINNET };
    assert_eq!(
        rows.row(&balance_key(TO)).unwrap().unwrap(),
        state::decode(&balance_key(TO), &balance(TO, "154072874698764900", 6015327930000)).unwrap()
    );
}

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};

/// Loads a snapshot file (the rows a Kasplex node sends, one per line) into a store, checked
/// against its commitment.
fn load_snapshot(path: &str, store: &HoldingsStore, config: &Krc20Config) -> Head {
    use std::io::BufRead;
    let started = std::time::Instant::now();
    let mut loader = isd::Loader::new(store, config);
    let file = std::io::BufReader::with_capacity(1 << 22, std::fs::File::open(path).unwrap());
    for line in file.split(b'\n') {
        let line = line.unwrap();
        if !line.is_empty() {
            loader.row(&line).unwrap();
        }
    }
    let head = loader.check().expect("the snapshot's rows match its commitment").finish().unwrap().head;
    println!(
        "snapshot at DAA {} ({}), op {}, checkpoint {}: loaded and checked in {:?}",
        head.snapshot.daa_score,
        head.snapshot.hash,
        head.op_score,
        head.checkpoint,
        started.elapsed()
    );
    head
}

/// Kasplex's public APIs, for the replays.
struct Apis {
    runtime: tokio::runtime::Runtime,
    http: reqwest::Client,
}

impl Apis {
    fn new() -> Self {
        Self {
            runtime: tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap(),
            http: reqwest::Client::builder().user_agent("megarpc").timeout(Duration::from_secs(30)).build().unwrap(),
        }
    }

    fn get(&self, url: String) -> serde_json::Value {
        self.runtime.block_on(async {
            for attempt in 0..5 {
                match self.http.get(&url).send().await {
                    Ok(r) if r.status().is_success() => return r.json().await.unwrap(),
                    Ok(r) if r.status() == reqwest::StatusCode::FORBIDDEN => return serde_json::json!({"result": []}),
                    other => {
                        eprintln!("{url}: {other:?}, retrying");
                        tokio::time::sleep(Duration::from_secs(2 << attempt)).await;
                    }
                }
            }
            panic!("{url}: no answer");
        })
    }

    /// Kasplex's archived operations in DAA scores `from..=to`, in order: score, txid, record.
    fn ops(&self, from: u64, to: u64) -> Vec<(u64, String, serde_json::Value)> {
        let mut out = Vec::new();
        for window in from / 10..=to / 10 {
            let page = self.get(format!("https://api.kasplex.org/v1/archive/oplist/{window}"));
            for op in page["result"].as_array().cloned().unwrap_or_default() {
                let score = op["opscore"].as_u64().unwrap();
                if (from..=to).contains(&(score / 10_000)) {
                    let record: serde_json::Value = serde_json::from_str(op["state"].as_str().unwrap()).unwrap();
                    out.push((score, op["txid"].as_str().unwrap().to_owned(), record));
                }
            }
        }
        out.sort_by_key(|(s, ..)| *s);
        out
    }

    /// A transaction as Kaspa's public API gives it, with the outputs it spends.
    fn tx(&self, index: u32, txid: &str) -> Tx {
        let t = self.get(format!(
            "https://api.kaspa.org/transactions/{txid}?inputs=true&outputs=true&resolve_previous_outpoints=full"
        ));
        let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
        let class = |v: &serde_json::Value| -> &'static str {
            match v.as_str().unwrap_or_default() {
                "pubkey" => "pubkey",
                "pubkeyecdsa" => "pubkeyecdsa",
                "scripthash" => "scripthash",
                _ => "nonstandard",
            }
        };
        let list = |v: &serde_json::Value| v.as_array().cloned().unwrap_or_default();
        Tx {
            index,
            id: text(&t["transaction_id"]),
            hash: text(&t["hash"]),
            inputs: list(&t["inputs"])
                .iter()
                .map(|i| {
                    let r = &i["previous_outpoint_resolved"];
                    Input {
                        prev_tx_id: text(&i["previous_outpoint_hash"]),
                        prev_index: text(&i["previous_outpoint_index"]).parse().unwrap(),
                        signature_script: text(&i["signature_script"]),
                        amount: r["amount"].as_u64().unwrap(),
                        spk_version: 0,
                        spk: text(&r["script_public_key"]),
                        spk_type: class(&r["script_public_key_type"]),
                        address: text(&r["script_public_key_address"]),
                    }
                })
                .collect(),
            outputs: list(&t["outputs"])
                .iter()
                .map(|o| Output {
                    amount: o["amount"].as_u64().unwrap(),
                    spk: text(&o["script_public_key"]),
                    spk_type: class(&o["script_public_key_type"]),
                    address: text(&o["script_public_key_address"]),
                })
                .collect(),
            payload: t["payload"].as_str().map(|p| hex::decode(p).unwrap()).unwrap_or_default(),
        }
    }
}

/// Runs Kasplex's archived operations (in score order), a chain block (DAA score) at a time,
/// checking each one's score, outcome and checkpoint against Kasplex's record.
fn replay(
    apis: &Apis,
    archive: &[(u64, String, serde_json::Value)],
    contracts: &Contracts,
    view: &mut View<'_>,
    commitments: &mut Commitments,
) -> usize {
    let mut accepted = 0;
    let mut i = 0;
    while i < archive.len() {
        let daa = archive[i].0 / 10_000;
        let mut j = i;
        while j < archive.len() && archive[j].0 / 10_000 == daa {
            j += 1;
        }
        let block = BlockInfo {
            daa_score: daa,
            hash: archive[i].2["blockaccept"].as_str().unwrap().to_owned(),
            timestamp: archive[i].2["mtsadd"].as_u64().unwrap(),
        };
        let txs: Vec<Tx> = archive[i..j].iter().enumerate().map(|(k, (_, txid, _))| apis.tx(k as u32, txid)).collect();
        let prepared = ops::prepare(&block, &txs, contracts, MAINNET, &mut Numbering::default());
        assert_eq!(
            prepared.len(),
            j - i,
            "DAA {daa}: Kasplex has {} operations, megarpc found {}",
            j - i,
            prepared.len()
        );
        for (op, (score, txid, kasplex)) in prepared.iter().zip(&archive[i..j]) {
            assert_eq!(op.op.get(b"score".as_slice()).unwrap().to_string(), score.to_string(), "{txid}");
            let executed = exec::execute(op, contracts, view, commitments).unwrap();
            assert_eq!(executed.accepted, kasplex["opaccept"].as_i64() == Some(1), "op {score} ({txid}): {kasplex}");
            if executed.accepted {
                assert_eq!(commitments.checkpoint, kasplex["checkpoint"].as_str().unwrap(), "op {score} ({txid})");
                accepted += 1;
            }
            println!("op {score} ({txid}): accepted {}, checkpoint {}", executed.accepted, commitments.checkpoint);
        }
        i = j;
    }
    accepted
}

/// Kasplex's snapshot (`KRC20_SNAPSHOT`, a file of the rows a Kasplex node sends) rolled back
/// through the batches it records (its last hour), then those batches' operations replayed from
/// Kasplex's archive and Kaspa's public API: the state commitment must be each batch's, before
/// and after, and each accepted operation's checkpoint Kasplex's.
///
/// ```sh
/// KRC20_SNAPSHOT=/path/snapshot.rows cargo test --release -p megarpc-chain-kaspa --lib \
///     krc20::tests::the_snapshots_last_hour_replays -- --ignored --nocapture
/// ```
#[test]
#[ignore = "needs a Kasplex snapshot file and the network"]
fn the_snapshots_last_hour_replays() {
    use std::io::BufRead;

    let path = std::env::var("KRC20_SNAPSHOT").expect("KRC20_SNAPSHOT");
    let dir = tempfile::tempdir().unwrap();
    let store = HoldingsStore::open(dir.path(), ChainId::KASPA, 256, Duration::ZERO).unwrap();
    let config = Krc20Config::kasplex(ChainId::KASPA).unwrap();
    let head = load_snapshot(&path, &store, &config);

    // The snapshot's batch records, oldest first.
    let mut records: Vec<(Vec<u8>, serde_json::Value)> = Vec::new();
    for line in std::io::BufReader::new(std::fs::File::open(&path).unwrap()).split(b'\n') {
        let line = line.unwrap();
        if let Some(rest) = line.strip_prefix(b"rtdrollback_") {
            let eq = rest.iter().position(|&b| b == b'=').unwrap();
            records.push((rest[..eq].to_vec(), serde_json::from_slice(&rest[eq + 1..]).unwrap()));
        }
    }
    records.sort_by(|a, b| a.0.cmp(&b.0));
    let with_ops: Vec<&serde_json::Value> =
        records.iter().map(|(_, r)| r).filter(|r| r["checkpointbefore"] != r["checkpointafter"]).collect();
    println!("{} batch records, {} with accepted operations", records.len(), with_ops.len());
    assert!(!with_ops.is_empty(), "no operations in the snapshot's last hour");

    let rows = StoreRows { store: &store, prefix: MAINNET };
    let mut changes = Changes::default();
    let mut view = View::new(&rows, &mut changes);
    let muhash = MuHash::deserialize(head.commitment.as_slice().try_into().unwrap()).unwrap();
    let mut commitments = Commitments { muhash, checkpoint: head.checkpoint.clone() };
    let commitment_of = |c: &mut Commitments| hex::encode(c.serialized());

    // Back through each batch with operations: its rows as they were before it.
    use base64::Engine;
    let b64 =
        |v: &serde_json::Value| base64::engine::general_purpose::STANDARD.decode(v.as_str().unwrap_or("")).unwrap();
    for record in with_ops.iter().rev() {
        assert_eq!(commitment_of(&mut commitments), record["stcommitmentafter"].as_str().unwrap());
        for (key, row) in record["strowmapbefore"].as_object().unwrap() {
            let key = key.as_bytes();
            if key.starts_with(state::STATS) {
                continue;
            }
            let now = view.get(key).unwrap();
            let now = state::encode(key, now.as_ref()).unwrap();
            if !now.is_empty() {
                commitments.muhash.remove_element(&state::commitment_element(key, &now));
            }
            let before = b64(&row["v"]);
            if !before.is_empty() {
                commitments.muhash.add_element(&state::commitment_element(key, &before));
            }
            view.set_for_test(key, (!before.is_empty()).then(|| state::decode(key, &before).unwrap()));
        }
        assert_eq!(commitment_of(&mut commitments), record["stcommitmentbefore"].as_str().unwrap());
        commitments.checkpoint = record["checkpointbefore"].as_str().unwrap().to_owned();
    }
    println!("rolled back to before DAA {}: the commitment is that batch's", with_ops[0]["daascorestart"]);

    // Forward again, as Kasplex ran it.
    let apis = Apis::new();
    let contracts = Contracts::genesis().unwrap();
    let mut accepted = 0;
    for record in &with_ops {
        let archive = apis.ops(record["daascorestart"].as_u64().unwrap(), record["daascoreend"].as_u64().unwrap());
        accepted += replay(&apis, &archive, &contracts, &mut view, &mut commitments);
        assert_eq!(commitment_of(&mut commitments), record["stcommitmentafter"].as_str().unwrap());
        assert_eq!(commitments.checkpoint, record["checkpointafter"].as_str().unwrap());
    }
    assert_eq!(commitment_of(&mut commitments), head.commitment_hex());
    assert_eq!(commitments.checkpoint, head.checkpoint);
    println!("{accepted} operations replayed: every commitment and checkpoint is Kasplex's, back to the snapshot's");
}

/// The operations after the snapshot (`KRC20_REPLAY_OPS` of them, 200 by default), against
/// Kasplex's archive: each one's score, outcome and checkpoint.
#[test]
#[ignore = "needs a Kasplex snapshot file and the network"]
fn operations_after_the_snapshot_replay() {
    let path = std::env::var("KRC20_SNAPSHOT").expect("KRC20_SNAPSHOT");
    let wanted: usize = std::env::var("KRC20_REPLAY_OPS").ok().and_then(|v| v.parse().ok()).unwrap_or(200);
    let dir = tempfile::tempdir().unwrap();
    let store = HoldingsStore::open(dir.path(), ChainId::KASPA, 256, Duration::ZERO).unwrap();
    let config = Krc20Config::kasplex(ChainId::KASPA).unwrap();
    let head = load_snapshot(&path, &store, &config);
    let apis = Apis::new();
    let info = apis.get("https://api.kasplex.org/v1/info".to_owned());
    let reached: u64 = info["result"]["daaScore"].as_str().unwrap().parse().unwrap();
    let mut archive = apis.ops(head.snapshot.daa_score + 1, reached.saturating_sub(200));
    archive.truncate(wanted);
    if archive.is_empty() {
        println!("Kasplex has no operations after the snapshot yet");
        return;
    }
    let rows = StoreRows { store: &store, prefix: MAINNET };
    let mut changes = Changes::default();
    let mut view = View::new(&rows, &mut changes);
    let muhash = MuHash::deserialize(head.commitment.as_slice().try_into().unwrap()).unwrap();
    let mut commitments = Commitments { muhash, checkpoint: head.checkpoint.clone() };
    let contracts = Contracts::genesis().unwrap();
    let accepted = replay(&apis, &archive, &contracts, &mut view, &mut commitments);
    println!(
        "{} operations replayed, {accepted} accepted: every score, outcome and checkpoint is Kasplex's",
        archive.len()
    );
}

#[test]
fn a_followed_chain_applies_krc20_after_the_snapshot_and_reverts_it() {
    use kaspa_consensus_core::subnets::SUBNETWORK_ID_NATIVE;
    use kaspa_consensus_core::tx::{
        MutableTransaction, Transaction, TransactionInput, TransactionOutpoint, TransactionOutput, UtxoEntry,
    };
    use kaspa_hashes::Hash;
    use megarpc_index::{HoldingsConfig, HoldingsPipeline};
    use megarpc_types::{HoldingsEvent, SyncState};

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(HoldingsStore::open(dir.path(), ChainId::KASPA, 8, Duration::from_secs(30 * 86_400)).unwrap());
    let config = Krc20Config::kasplex(ChainId::KASPA).unwrap();
    store.set_state_holdings(Krc20Holdings::new());

    // The snapshot: NACHO and the two balances, as of block `snapshot`.
    let snapshot = Hash::from_bytes([1; 32]);
    let rows = [
        (b"sttoken_NACHO".to_vec(), NACHO.to_vec()),
        (balance_key(FROM), balance(FROM, "2471520000000000", 6015000000000)),
        (balance_key(TO), balance(TO, "151601354698764900", 6015000000001)),
    ];
    let mut muhash = MuHash::new();
    let mut importer = Importer::new(&store, &config);
    for (k, v) in &rows {
        muhash.add_element(&state::commitment_element(k, v));
        importer.row(k, v).unwrap();
    }
    let head = Head {
        snapshot: SnapshotPoint {
            daa_score: 601532790,
            hash: B256::from(snapshot.as_bytes()),
            op_score: 0,
            checkpoint: "00".repeat(32),
        },
        active: false,
        checkpoint: "00".repeat(32),
        commitment: MuHash::serialize(&mut muhash).to_vec(),
        op_score: 0,
        op_tx: String::new(),
        accepted_score: None,
        numbering: Numbering::default(),
    };
    importer.finish(&head).unwrap();
    // The commit output the reveal spends.
    let commit = megarpc_types::Utxo {
        outpoint: megarpc_types::OutPoint { txid: B256::repeat_byte(3), index: 0 },
        account: AccountId::new(
            hex::decode("0000aa20934bd9fc335ddc7eed3c1a65b3bb57449ebea109b8a3361204609a46ed381be587").unwrap(),
        ),
        value: 500000000,
        height: 601532000,
        coinbase: false,
        covenant: None,
    };
    store.import_utxos(&[commit]).unwrap();
    let start = Hash::from_bytes([9; 32]);
    let sync = SyncState {
        chain_id: ChainId::KASPA,
        last_block: 100,
        last_hash: B256::from(start.as_bytes()),
        ..Default::default()
    };
    store.set_start(100, B256::from(start.as_bytes()), 1795573000, &sync).unwrap();
    let pipeline = HoldingsPipeline::with_clock(HoldingsConfig::new(ChainId::KASPA), store.clone(), || 1795573817);

    let header = |hash: Hash, parent: Hash, blue_score: u64, daa_score: u64| {
        let mut h = Header::from_precomputed_hash(hash, vec![parent]);
        (h.blue_score, h.daa_score, h.timestamp) = (blue_score, daa_score, 1795573817133);
        h
    };
    // The transfer, spending its P2SH commit.
    let p2sh = ScriptPublicKey::from_vec(
        0,
        hex::decode("aa20934bd9fc335ddc7eed3c1a65b3bb57449ebea109b8a3361204609a46ed381be587").unwrap(),
    );
    let to_self = ScriptPublicKey::from_vec(
        0,
        hex::decode("203e11c523e2d4df6b3a124f997c01b58d14e73bf183a0b5b45da62dcbe7a615b0ac").unwrap(),
    );
    let tx = Transaction::new(
        0,
        vec![TransactionInput::new(
            TransactionOutpoint::new(Hash::from_bytes([3; 32]), 0),
            hex::decode(SIG).unwrap(),
            0,
            1,
        )],
        vec![TransactionOutput::new(499737600, to_self)],
        0,
        SUBNETWORK_ID_NATIVE,
        0,
        Vec::new(),
    );
    let txs = vec![MutableTransaction::with_entries(tx, vec![UtxoEntry::new(500000000, p2sh, 601532000, false, None)])];

    let k = Krc20::new(config).unwrap();
    let mut step = k.begin(&store).unwrap();
    let h1 = header(snapshot, start, 101, 601532790);
    let mut b1 = crate::convert::chain_block(&h1, &[], B256::from(start.as_bytes())).unwrap();
    step.block(&h1, &[], &mut b1).unwrap();
    assert!(step.head().active, "the snapshot's block starts KRC-20");
    let h2 = header(Hash::from_bytes([2; 32]), snapshot, 102, 601532793);
    let mut b2 = crate::convert::chain_block(&h2, &txs, b1.hash).unwrap();
    step.block(&h2, &txs, &mut b2).unwrap();
    assert_eq!((step.ops, step.accepted), (1, 1));
    drop(step);
    pipeline.handle(HoldingsEvent::Commit { blocks: vec![b1, b2], finalized: None }).unwrap();

    let account = |a: &str| {
        let (v, p) = MAINNET.decode(a.as_bytes()).unwrap();
        address::account(v, &p).unwrap()
    };
    let nacho = AssetId::Krc20(Ticker::new("nacho").unwrap());
    assert_eq!(store.balance(&account(TO), &nacho).unwrap(), U256::from(154072874698764900u64));
    assert_eq!(store.balance(&account(FROM), &nacho).unwrap(), U256::ZERO);
    let head = Head::load(&store).unwrap().unwrap();
    assert_eq!((head.op_score, head.accepted_score), (6015327930000, Some(6015327930000)));
    let activity = store.activity(&account(TO), None, 10).unwrap();
    assert!(
        activity.iter().any(|e| e.activity.asset == nacho && e.activity.received == U256::from(2471520000000000u64)),
        "{activity:?}"
    );

    // The transfer's block leaves the chain: the balances, and the head, are as they were.
    pipeline.handle(HoldingsEvent::Revert { blocks: vec![(102, B256::from([2; 32]))] }).unwrap();
    assert_eq!(store.balance(&account(TO), &nacho).unwrap(), U256::from(151601354698764900u64));
    assert_eq!(store.balance(&account(FROM), &nacho).unwrap(), U256::from(2471520000000000u64));
    let head = Head::load(&store).unwrap().unwrap();
    assert!(head.active);
    assert_eq!((head.op_score, head.accepted_score), (0, None));

    // A chain past the snapshot's DAA score without its block isn't the snapshot's.
    let mut store2_head = head.clone();
    store2_head.active = false;
    store.import_state(&[(state::stored::HEAD_KEY.to_vec(), store2_head.encode())]).unwrap();
    let mut step = k.begin(&store).unwrap();
    let other = header(Hash::from_bytes([7; 32]), start, 101, 601532791);
    let mut b = crate::convert::chain_block(&other, &[], B256::from(start.as_bytes())).unwrap();
    assert!(matches!(step.block(&other, &[], &mut b), Err(Error::Snapshot(_))));
}

/// Kasplex's snapshot, downloaded from its seed as a fresh store takes it: checked against its
/// commitment and Kasplex's API, and imported (about 7.5 GB over the network).
///
/// ```sh
/// cargo test --release -p megarpc-chain-kaspa --lib krc20::tests::the_snapshot_downloads -- --ignored --nocapture
/// ```
#[test]
#[ignore = "downloads Kasplex's whole snapshot"]
fn the_snapshot_downloads() {
    let dir = tempfile::tempdir().unwrap();
    let store = HoldingsStore::open(dir.path(), ChainId::KASPA, 256, Duration::ZERO).unwrap();
    let config = Krc20Config::kasplex(ChainId::KASPA).unwrap();
    let started = std::time::Instant::now();
    let downloaded = isd::download(&store, &config).unwrap();
    let head = &downloaded.head;
    println!(
        "{:?} in {:?}: DAA {} ({}), op {}, checkpoint {} (Kasplex's for op {:?})",
        downloaded.imported,
        started.elapsed(),
        head.snapshot.daa_score,
        head.snapshot.hash,
        head.op_score,
        head.checkpoint,
        head.accepted_score
    );
    assert!(head.accepted_score.is_some(), "the API check ran");
    assert_eq!(Head::load(&store).unwrap().as_ref(), Some(head));
}
