//! BRC-20's rules, block by block, against a stand-in engine: what OPI's indexer does with
//! each operation.

use std::time::Duration;

use alloy_primitives::B256;
use bitcoin::hashes::Hash;
use megarpc_store::HoldingsStore;
use megarpc_types::{ChainId, HoldingsBlock, InscriptionId};
use sha2::{Digest, Sha256};

use super::amount::MAX_AMOUNT;
use super::engine::{Call, Engine, Log};
use super::state::{Balance, Brc20Rows, Head};
use super::{Brc20Heights, PROG_SCRIPT, SwapRefund, index_block};
use crate::kernel::ConnectedBlock;
use crate::ord::{Created, Movement};
use crate::state::StateView;

const E18: u128 = 1_000_000_000_000_000_000;
const ALICE: &[u8] = b"\x00\x14aaaaaaaaaaaaaaaaaaaa";
const BOB: &[u8] = b"\x00\x14bbbbbbbbbbbbbbbbbbbb";
const SWAP: &[u8] = b"\x6a\x02sw";

fn heights() -> Brc20Heights {
    Brc20Heights {
        first_inscription: 1,
        first_brc20: 1,
        self_mint: 5,
        prog_phase_one: 20,
        prog_all_tickers: 30,
        prog_prague: 25,
        swap_refund: Some(SwapRefund { height: 40, module_script: SWAP.to_vec(), address_script: BOB.to_vec() }),
    }
}

/// What the stand-in engine was asked, and the logs and token names it gives.
#[derive(Default)]
struct Fake {
    calls: Vec<String>,
    withdraw_ok: bool,
    logs: std::collections::HashMap<u64, Vec<Log>>,
    names: std::collections::HashMap<[u8; 20], String>,
}

impl Engine for Fake {
    fn deploy(
        &mut self,
        c: &Call<'_>,
        source: &str,
        data: Option<&str>,
        _: Option<&str>,
        len: u32,
        txid: Option<&str>,
    ) -> Result<u64, String> {
        self.calls.push(format!("deploy {} {source} {data:?} {len} {txid:?} @{}", c.inscription_id, c.tx_idx));
        Ok(1)
    }

    fn call(
        &mut self,
        c: &Call<'_>,
        source: &str,
        address: Option<&str>,
        id: Option<&str>,
        data: Option<&str>,
        _: Option<&str>,
        _: u32,
        _: Option<&str>,
    ) -> Result<u64, String> {
        self.calls.push(format!("call {source} {address:?} {id:?} {data:?} @{}", c.tx_idx));
        Ok(1)
    }

    fn transact(
        &mut self,
        c: &Call<'_>,
        _: Option<&str>,
        _: Option<&str>,
        _: u32,
        _: Option<&str>,
    ) -> Result<u64, String> {
        self.calls.push(format!("transact @{}", c.tx_idx));
        Ok(2)
    }

    fn deposit(&mut self, c: &Call<'_>, to: &str, ticker: &str, amount: u128) -> Result<(), String> {
        self.calls.push(format!("deposit {to} {ticker} {amount} @{}", c.tx_idx));
        Ok(())
    }

    fn withdraw(&mut self, c: &Call<'_>, from: &str, ticker: &str, amount: u128) -> Result<bool, String> {
        self.calls.push(format!("withdraw {from} {ticker} {amount} @{}", c.tx_idx));
        Ok(self.withdraw_ok)
    }

    fn finalise(&mut self, _: u64, _: &str, txs: u64) -> Result<(), String> {
        self.calls.push(format!("finalise {txs}"));
        Ok(())
    }

    fn trace_hash(&mut self, height: u64) -> Result<String, String> {
        Ok(format!("trace{height}"))
    }

    fn logs(&mut self, height: u64) -> Result<Vec<Log>, String> {
        Ok(self.logs.get(&height).cloned().unwrap_or_default())
    }

    fn token_name(&mut self, contract: [u8; 20]) -> Result<String, String> {
        self.names.get(&contract).cloned().ok_or_else(|| "no such token".to_owned())
    }
}

fn block(height: u64, txs: usize) -> ConnectedBlock {
    let tx = |n: usize| bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::from_consensus(n as u32),
        input: vec![bitcoin::TxIn::default()],
        output: vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(height), script_pubkey: Default::default() }],
    };
    let header = bitcoin::block::Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_700_000_000 + height as u32,
        bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
        nonce: height as u32,
    };
    ConnectedBlock { height, block: bitcoin::Block { header, txdata: (0..txs).map(tx).collect() }, spent: Vec::new() }
}

fn id(n: u8) -> InscriptionId {
    InscriptionId { txid: B256::with_last_byte(n), index: 0 }
}

fn id_str(n: u8) -> String {
    super::state::id_string(&id(n))
}

fn hex(s: &[u8]) -> String {
    alloy_primitives::hex::encode(s)
}

fn inscribe(n: u8, mover: u32, script: &[u8], json: &str) -> Movement {
    Movement {
        id: id(n),
        mover,
        fee: false,
        script: script.to_vec(),
        created: Some(Created {
            cursed: false,
            parent: None,
            content_type: "text/plain;charset=utf-8".into(),
            body: json.as_bytes().to_vec(),
        }),
    }
}

fn send(n: u8, mover: u32, script: &[u8]) -> Movement {
    Movement { id: id(n), mover, fee: false, script: script.to_vec(), created: None }
}

/// Applies blocks to one view, as a step would.
struct Run<'a> {
    view: StateView<'a>,
    heights: Brc20Heights,
    engine: Fake,
}

impl<'a> Run<'a> {
    fn new(store: &'a HoldingsStore) -> Self {
        Self { view: StateView::new(store), heights: heights(), engine: Fake::default() }
    }

    fn apply(&mut self, height: u64, movements: &[Movement]) -> (Head, HoldingsBlock) {
        let mut out = HoldingsBlock::default();
        let connected = block(height, 4);
        let engine = (height >= self.heights.prog_phase_one).then_some(&mut self.engine as &mut dyn Engine);
        // A test's blocks need not be consecutive: the hash chain's link is tested on its own.
        let mut rows = Brc20Rows { view: &mut self.view };
        if let Some(mut head) = rows.head().unwrap() {
            head.height = height - 1;
            rows.set_head(&head);
        }
        let head = index_block(&connected, &self.heights, movements, &mut rows, engine, &mut out)
            .expect("indexes")
            .expect("a head");
        self.view.take_block();
        (head, out)
    }

    fn balance(&mut self, ticker: &str, script: &[u8]) -> Balance {
        Brc20Rows { view: &mut self.view }.balance(ticker, script).unwrap()
    }

    fn ticker(&mut self, ticker: &str) -> Option<super::state::Ticker> {
        Brc20Rows { view: &mut self.view }.ticker(ticker).unwrap()
    }
}

fn store() -> (tempfile::TempDir, HoldingsStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = HoldingsStore::open(dir.path(), ChainId::BITCOIN_REGTEST, 8, Duration::from_secs(86_400)).unwrap();
    (dir, store)
}

fn sha(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

#[test]
fn deploy_mint_transfer_and_the_hash_chain() {
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    let (head1, out) = run.apply(
        1,
        &[inscribe(1, 1, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"OrDi","max":"21000","lim":"1000","dec":"2"}"#)],
    );
    let deploy = format!("deploy-inscribe;{};{};ordi;OrDi;21000.00;2;1000.00;false", id_str(1), hex(ALICE));
    assert_eq!(head1.block_events, sha(&deploy));
    assert_eq!(head1.cumulative_events, head1.block_events, "the first block starts the chain");
    assert_eq!(head1.cumulative_traces, "", "no traces before BRC2.0");
    assert_eq!(out.assets.len(), 1);

    let (head2, out) = run.apply(
        2,
        &[
            inscribe(2, 1, ALICE, r#"{"p":"brc-20","op":"mint","tick":"ordi","amt":"1000"}"#),
            // Over the limit, and a second deploy of the same ticker in another case: ignored.
            inscribe(3, 2, ALICE, r#"{"p":"brc-20","op":"mint","tick":"ORDI","amt":"1000.01"}"#),
            inscribe(4, 3, BOB, r#"{"p":"brc-20","op":"deploy","tick":"ordi","max":"1"}"#),
        ],
    );
    let mint = format!("mint-inscribe;{};{};ordi;ordi;1000.00;", id_str(2), hex(ALICE));
    assert_eq!(head2.block_events, sha(&mint));
    assert_eq!(head2.cumulative_events, sha(&format!("{}{}", head1.cumulative_events, head2.block_events)));
    assert_eq!(run.balance("ordi", ALICE), Balance { overall: 1000 * E18, available: 1000 * E18 });
    assert_eq!(out.activity.len(), 1);
    assert_eq!(run.ticker("ordi").unwrap().remaining_supply, 20_000 * E18);

    // A transfer inscription holds its amount; its first transfer moves it, a second does nothing.
    run.apply(3, &[inscribe(5, 1, ALICE, r#"{"p":"brc-20","op":"transfer","tick":"ordi","amt":"250"}"#)]);
    assert_eq!(run.balance("ordi", ALICE), Balance { overall: 1000 * E18, available: 750 * E18 });
    let (head4, _) = run.apply(4, &[send(5, 1, BOB), send(5, 2, ALICE)]);
    let transfer = format!("transfer-transfer;{};{};{};ordi;ordi;250.00", id_str(5), hex(ALICE), hex(BOB));
    assert_eq!(head4.block_events, sha(&transfer));
    assert_eq!(run.balance("ordi", ALICE), Balance { overall: 750 * E18, available: 750 * E18 });
    assert_eq!(run.balance("ordi", BOB), Balance { overall: 250 * E18, available: 250 * E18 });

    // More than the available balance can't be inscribed.
    run.apply(5, &[inscribe(6, 1, BOB, r#"{"p":"brc-20","op":"transfer","tick":"ordi","amt":"251"}"#)]);
    assert_eq!(run.balance("ordi", BOB).available, 250 * E18);
    let (head6, _) = run.apply(6, &[send(6, 1, ALICE)]);
    assert_eq!(head6.block_events, sha(""), "nothing to transfer");
}

#[test]
fn a_transfer_sent_as_a_fee_returns_and_one_to_op_return_burns() {
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    run.apply(
        1,
        &[inscribe(1, 1, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"abcd","max":"100","lim":"100","dec":"0"}"#)],
    );
    run.apply(2, &[inscribe(2, 1, ALICE, r#"{"p":"brc-20","op":"mint","tick":"abcd","amt":"100"}"#)]);
    run.apply(
        3,
        &[
            inscribe(3, 1, ALICE, r#"{"p":"brc-20","op":"transfer","tick":"abcd","amt":"10"}"#),
            inscribe(4, 2, ALICE, r#"{"p":"brc-20","op":"transfer","tick":"abcd","amt":"20"}"#),
        ],
    );
    let mut fee = send(3, 1, b"\x51");
    fee.fee = true;
    let (head, _) = run.apply(4, &[fee, send(4, 2, b"\x6a")]);
    let lines = [
        format!("transfer-transfer;{};{};;abcd;abcd;10", id_str(3), hex(ALICE)),
        format!("transfer-transfer;{};{};6a;abcd;abcd;20", id_str(4), hex(ALICE)),
    ];
    assert_eq!(head.block_events, sha(&lines.join("|")));
    assert_eq!(run.balance("abcd", ALICE), Balance { overall: 80 * E18, available: 80 * E18 });
    assert_eq!(run.ticker("abcd").unwrap().burned_supply, 20 * E18);
    // An inscription inscribed as a fee does nothing.
    let mut fee = inscribe(5, 1, ALICE, r#"{"p":"brc-20","op":"mint","tick":"abcd","amt":"1"}"#);
    fee.fee = true;
    let (head, _) = run.apply(5, &[fee]);
    assert_eq!(head.block_events, sha(""));
}

/// ord emits a transaction's fee-bound inscriptions at the coinbase, after every other
/// transaction's; OPI takes each in its mover's place.
#[test]
fn records_follow_their_movers_not_ords_order() {
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    run.apply(1, &[inscribe(1, 1, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"abcd","max":"10","dec":"0"}"#)]);
    run.apply(2, &[inscribe(2, 1, ALICE, r#"{"p":"brc-20","op":"mint","tick":"abcd","amt":"10"}"#)]);
    run.apply(3, &[inscribe(3, 1, ALICE, r#"{"p":"brc-20","op":"transfer","tick":"abcd","amt":"10"}"#)]);
    assert_eq!(run.balance("abcd", ALICE).available, 0);
    // Tx 1 pays the transfer inscription as a fee (back to Alice); tx 2 inscribes another
    // transfer of it all. In ord's order the inscribe comes first and fails.
    let mut fee = send(3, 1, b"\x51");
    fee.fee = true;
    let (head, _) =
        run.apply(4, &[inscribe(4, 2, ALICE, r#"{"p":"brc-20","op":"transfer","tick":"abcd","amt":"10"}"#), fee]);
    let lines = [
        format!("transfer-transfer;{};{};;abcd;abcd;10", id_str(3), hex(ALICE)),
        format!("transfer-inscribe;{};{};abcd;abcd;10", id_str(4), hex(ALICE)),
    ];
    assert_eq!(head.block_events, sha(&lines.join("|")));
    assert_eq!(run.balance("abcd", ALICE), Balance { overall: 10 * E18, available: 0 });
}

#[test]
fn mints_take_what_is_left() {
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    run.apply(
        1,
        &[inscribe(1, 1, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"abcd","max":"15","lim":"10","dec":"0"}"#)],
    );
    run.apply(
        2,
        &[
            inscribe(2, 1, ALICE, r#"{"p":"brc-20","op":"mint","tick":"abcd","amt":"10"}"#),
            inscribe(3, 2, BOB, r#"{"p":"brc-20","op":"mint","tick":"abcd","amt":"10"}"#),
            inscribe(4, 3, BOB, r#"{"p":"brc-20","op":"mint","tick":"abcd","amt":"1"}"#),
        ],
    );
    assert_eq!(run.balance("abcd", ALICE).overall, 10 * E18);
    assert_eq!(run.balance("abcd", BOB).overall, 5 * E18);
    assert_eq!(run.ticker("abcd").unwrap().remaining_supply, 0);
}

#[test]
fn deploy_fields_as_opi_reads_them() {
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    run.apply(
        1,
        &[
            // No `lim`: the max. A non-string `lim`: invalid. Zero max: nothing.
            inscribe(1, 1, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"aaaa","max":"5"}"#),
            inscribe(2, 2, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"bbbb","max":"5","lim":5}"#),
            inscribe(3, 3, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"cccc","max":"0"}"#),
            // Three and seven bytes; a null character.
            inscribe(4, 3, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"ccc","max":"1"}"#),
            inscribe(5, 3, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"ccccccc","max":"1"}"#),
            inscribe(6, 3, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"cc\u0000c","max":"1"}"#),
        ],
    );
    assert_eq!(run.ticker("aaaa").unwrap().limit_per_mint, 5 * E18);
    assert_eq!(run.ticker("aaaa").unwrap().decimals, 18);
    for t in ["bbbb", "cccc", "ccc", "ccccccc", "cc\0c"] {
        assert!(run.ticker(t).is_none(), "{t}");
    }
    let mut cursed = inscribe(7, 1, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"dddd","max":"1"}"#);
    cursed.created.as_mut().unwrap().cursed = true;
    run.apply(2, &[cursed]);
    assert!(run.ticker("dddd").is_none(), "cursed inscriptions don't count");
}

#[test]
fn self_mint_tickers_mint_only_from_their_deploy() {
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    let deploy = r#"{"p":"brc-20","op":"deploy","tick":"selfm","max":"0","self_mint":"true"}"#;
    run.apply(4, &[inscribe(1, 1, ALICE, deploy)]);
    assert!(run.ticker("selfm").is_none(), "before the self-mint height");
    run.apply(5, &[inscribe(1, 1, ALICE, deploy)]);
    let t = run.ticker("selfm").unwrap();
    assert!(t.self_mint);
    assert_eq!((t.max_supply, t.limit_per_mint), (MAX_AMOUNT, MAX_AMOUNT), "max 0 is unlimited");
    let mut orphan = inscribe(2, 2, BOB, r#"{"p":"brc-20","op":"mint","tick":"selfm","amt":"5"}"#);
    let mut child = orphan.clone();
    child.id = id(3);
    child.mover = 1;
    child.created.as_mut().unwrap().parent = Some(id(1));
    orphan.created.as_mut().unwrap().parent = Some(id(9));
    run.apply(6, &[child, orphan]);
    assert_eq!(run.balance("selfm", BOB).overall, 5 * E18, "only the deploy's child mints");
}

#[test]
fn six_byte_tickers_need_their_predeploy() {
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    let salt = "abcd";
    let commitment = {
        let inner =
            Sha256::digest([b"tick-1".as_slice(), &alloy_primitives::hex::decode(salt).unwrap(), ALICE].concat());
        hex(&Sha256::digest(inner))
    };
    run.apply(10, &[inscribe(1, 1, ALICE, &format!(r#"{{"p":"brc-20","op":"predeploy","hash":"{commitment}"}}"#))]);
    let mut deploy =
        inscribe(2, 1, BOB, &format!(r#"{{"p":"brc-20","op":"deploy","tick":"tick-1","max":"9","salt":"{salt}"}}"#));
    deploy.created.as_mut().unwrap().parent = Some(id(1));
    run.apply(19, std::slice::from_ref(&deploy));
    assert!(run.ticker("tick-1").is_none(), "six bytes wait for BRC2.0");
    let mut wrong_salt = deploy.clone();
    wrong_salt.created.as_mut().unwrap().body =
        br#"{"p":"brc-20","op":"deploy","tick":"tick-1","max":"9","salt":"0xabcd"}"#.to_vec();
    run.apply(20, &[wrong_salt]);
    assert!(run.ticker("tick-1").is_none(), "a 0x salt isn't hex to OPI");
    run.apply(21, std::slice::from_ref(&deploy));
    let t = run.ticker("tick-1").expect("deployed");
    assert_eq!(t.original, "tick-1");
    assert!(!t.self_mint);
}

#[test]
fn brc2_deposits_and_withdraws() {
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    run.apply(1, &[inscribe(1, 1, ALICE, r#"{"p":"brc-20","op":"deploy","tick":"abcd","max":"100","dec":"0"}"#)]);
    run.apply(2, &[inscribe(2, 1, ALICE, r#"{"p":"brc-20","op":"mint","tick":"abcd","amt":"100"}"#)]);
    run.apply(3, &[inscribe(3, 1, ALICE, r#"{"p":"brc-20","op":"transfer","tick":"abcd","amt":"10"}"#)]);
    // Before BRC2.0's first height a deposit burns; between it and the all-tickers height too,
    // for a four-byte ticker.
    run.apply(4, &[send(3, 1, PROG_SCRIPT)]);
    run.apply(21, &[inscribe(4, 1, ALICE, r#"{"p":"brc-20","op":"transfer","tick":"abcd","amt":"10"}"#)]);
    run.apply(22, &[send(4, 1, PROG_SCRIPT)]);
    assert_eq!(run.ticker("abcd").unwrap().burned_supply, 20 * E18);
    assert!(!run.engine.calls.iter().any(|c| c.starts_with("deposit")));

    run.apply(
        30,
        &[
            inscribe(5, 1, ALICE, r#"{"p":"brc-20","op":"transfer","tick":"abcd","amt":"30"}"#),
            inscribe(6, 2, ALICE, r#"{"p":"brc-20","op":"transfer","tick":"abcd","amt":"10"}"#),
        ],
    );
    run.engine.calls.clear();
    let (head, _) = run.apply(31, &[send(5, 1, PROG_SCRIPT), send(6, 2, PROG_SCRIPT)]);
    let alice = hex(ALICE);
    assert_eq!(
        run.engine.calls,
        [
            format!("deposit {alice} abcd {} @0", 30 * E18),
            format!("deposit {alice} abcd {} @1", 10 * E18),
            "finalise 2".into()
        ]
    );
    assert_eq!(head.block_traces, "trace31");
    assert_eq!(run.balance("abcd", PROG_SCRIPT).overall, 40 * E18);
    assert_eq!(run.balance("abcd", ALICE).overall, 40 * E18);

    // A withdraw inscribed by Alice and sent to Bob: Bob gets it if the engine could burn it.
    let withdraw = r#"{"p":"brc20-module","op":"withdraw","tick":"abcd","amt":"15","module":"BRC20PROG"}"#;
    run.apply(32, &[inscribe(7, 1, ALICE, withdraw), inscribe(8, 2, ALICE, withdraw)]);
    run.engine.withdraw_ok = true;
    run.apply(33, &[send(7, 1, BOB)]);
    run.engine.withdraw_ok = false;
    run.apply(34, &[send(8, 1, BOB)]);
    assert_eq!(run.balance("abcd", BOB).overall, 15 * E18);
    assert_eq!(run.balance("abcd", PROG_SCRIPT).overall, 25 * E18);
}

#[test]
fn brc2_programs_run_when_sent_to_its_script() {
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    let deploy = r#"{"p":"brc20-prog","op":"d","d":"0x6000"}"#;
    let both = r#"{"p":"brc20-prog","op":"d","d":"0x6000","b":"AA=="}"#;
    let call = r#"{"p":"brc20-prog","op":"c","c":"0x00000000000000000000000000000000000000aa","d":"0x01"}"#;
    let (head, _) =
        run.apply(20, &[inscribe(1, 1, ALICE, deploy), inscribe(2, 2, ALICE, both), inscribe(3, 3, ALICE, call)]);
    let lines = [
        format!("brc20prog-deploy-inscribe;{};{};0x6000;", id_str(1), hex(ALICE)),
        format!(
            "brc20prog-call-inscribe;{};{};0x00000000000000000000000000000000000000aa;;0x01;",
            id_str(3),
            hex(ALICE)
        ),
    ];
    assert_eq!(head.block_events, sha(&lines.join("|")), "a deploy with both d and b is nothing");
    run.engine.calls.clear();
    // The deploy goes elsewhere first (nothing runs, and its one transfer is spent); the call
    // runs.
    run.apply(26, &[send(1, 1, BOB), send(3, 2, PROG_SCRIPT), send(1, 3, PROG_SCRIPT)]);
    assert_eq!(run.engine.calls.len(), 2, "{:?}", run.engine.calls);
    assert!(
        run.engine.calls[0]
            .starts_with(&format!("call {} Some(\"0x00000000000000000000000000000000000000aa\") None", hex(ALICE)))
    );
    assert_eq!(run.engine.calls[1], "finalise 1");
}

#[test]
fn the_swap_module_is_refunded_at_its_height() {
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    for (n, tick) in [(1u8, "zzzz"), (2, ".com")] {
        let deploy = format!(r#"{{"p":"brc-20","op":"deploy","tick":"{tick}","max":"9","dec":"0"}}"#);
        run.apply(n.into(), &[inscribe(n, 1, ALICE, &deploy)]);
        let mint = format!(r#"{{"p":"brc-20","op":"mint","tick":"{tick}","amt":"9"}}"#);
        run.apply(u64::from(n) + 2, &[inscribe(n + 10, 1, SWAP, &mint)]);
    }
    let (head, _) = run.apply(40, &[]);
    let id =
        |t: &str| format!("{}{}{}i0", hex(b"BRC20SWAPREFUND"), hex(t.as_bytes()), "0".repeat(64 - 30 - 2 * t.len()));
    let lines: Vec<String> = [".com", "zzzz"]
        .iter()
        .flat_map(|t| {
            [
                format!("transfer-inscribe;{};{};{t};{t};9", id(t), hex(SWAP)),
                format!("transfer-transfer;{};{};{};{t};{t};9", id(t), hex(SWAP), hex(BOB)),
            ]
        })
        .collect();
    assert_eq!(head.block_events, sha(&lines.join("|")), "in ticker order");
    assert_eq!(run.balance(".com", BOB).overall, 9 * E18);
    assert_eq!(run.balance("zzzz", SWAP), Balance::default());
}

/// BRC2.0's token balances, from the engine's logs as OPI's tracker reads them.
#[test]
fn brc2_token_balances_follow_the_engines_logs() {
    use super::tokens::{CONTROLLER, wallet_of};
    let (_dir, store) = store();
    let mut run = Run::new(&store);
    let token = [0x77u8; 20];
    let topic = |a: [u8; 20]| {
        let mut t = [0u8; 32];
        t[12..].copy_from_slice(&a);
        t
    };
    let value = |v: u128| {
        let mut d = vec![0u8; 32];
        d[16..].copy_from_slice(&v.to_be_bytes());
        d
    };
    let created = alloy_primitives::keccak256(b"BRC20Created(bytes,address)").0;
    let transfer = alloy_primitives::keccak256(b"Transfer(address,address,uint256)").0;
    let (alice, bob, zero) = (wallet_of(ALICE), wallet_of(BOB), [0u8; 20]);
    run.engine.names.insert(token, "ordi".into());
    run.engine.logs.insert(
        20,
        vec![
            // A transfer of a contract not yet registered counts for nothing.
            Log { address: token, topics: vec![transfer, topic(zero), topic(alice)], data: value(5) },
            Log { address: CONTROLLER, topics: vec![created, [1; 32], topic(token)], data: vec![] },
            Log { address: token, topics: vec![transfer, topic(zero), topic(alice)], data: value(100) },
            Log { address: token, topics: vec![transfer, topic(alice), topic(bob)], data: value(30) },
            Log { address: token, topics: vec![transfer, topic(bob), topic(zero)], data: value(10) },
            Log { address: token, topics: vec![transfer, topic(alice), topic(bob)], data: value(0) },
        ],
    );
    let (_, out) = run.apply(20, &[]);
    let rows = Brc20Rows { view: &mut run.view };
    assert_eq!(rows.wallet_balance(&alice, "ordi").unwrap(), 70);
    assert_eq!(rows.wallet_balance(&bob, "ordi").unwrap(), 20, "10 burned");
    assert_eq!(out.assets.len(), 1);

    // A wallet can't spend more than it has: OPI's tracker stops there, as does this.
    run.engine
        .logs
        .insert(21, vec![Log { address: token, topics: vec![transfer, topic(bob), topic(alice)], data: value(21) }]);
    let connected = block(21, 1);
    let mut out = HoldingsBlock::default();
    let mut rows = Brc20Rows { view: &mut run.view };
    let mut head = rows.head().unwrap().unwrap();
    head.height = 20;
    rows.set_head(&head);
    let err = index_block(&connected, &run.heights, &[], &mut rows, Some(&mut run.engine), &mut out).unwrap_err();
    assert!(err.to_string().contains("has less than 21"), "{err}");
}
