use super::*;
use crate::kcc20::state::{TEMPLATES, recognize};
use hex_literal::hex;

#[test]
fn dispatch_tags_are_kcc20s() {
    // KCC-20's conformance vectors.
    assert_eq!(abi::dispatch_tag("transfer({int,byte[32],byte,byte,byte[32],byte[32]}[],byte[])"), hex!("79c71c23"));
    assert_eq!(abi::dispatch_tag("transfer_delegator(byte[])"), hex!("fd3ef14a"));
}

#[test]
fn states_encode_as_kcc20s_vector() {
    // EncodeState of (1000, 11^32, 01, 01, f401000000000000 || 00^24, 00^32).
    let mut guard = [0u8; 32];
    guard[..8].copy_from_slice(&hex!("f401000000000000"));
    let state = State {
        amount: 1000,
        owner: [0x11; 32],
        owner_scheme: 1,
        borrow_scheme: 1,
        borrow_guard: guard,
        extension: [0; 32],
    };
    let expected =
        [&hex!("08e803000000000000")[..], &[0x20], &[0x11; 32], &hex!("01010101"), &[0x20], &guard, &[0x20], &[0; 32]]
            .concat();
    assert_eq!(state.encode(), expected);
    assert_eq!(expected.len(), state::ENCODED_LEN);
    assert_eq!(State::decode(&expected), Some(state));
    // Not canonical: one-byte fields pushed as OP_1.
    let mut minimal = expected.clone();
    minimal.splice(42..44, [0x51]);
    assert_eq!(State::decode(&minimal), None);
}

#[test]
fn transfer_arguments_give_their_states() {
    // KCC-20's vector: next_states (600, 22^32, 00, 00, 00^32, 00^32) and
    // (400, 33^32, 01, 01, 00^32, 00^32), then the witness and the dispatch tag.
    let script = [
        &hex!("10 5802000000000000 9001000000000000")[..],
        &[0x40],
        &[0x22; 32],
        &[0x33; 32],
        &hex!("02 00 01"),
        &hex!("02 00 01"),
        &[0x40],
        &[0; 64],
        &[0x40],
        &[0; 64],
        &[0x42, 0x00],
        &[0x44; 65],
        &hex!("04 79c71c23"),
    ]
    .concat();
    let pushes = abi::pushes(&script).unwrap();
    let mut found = Vec::new();
    State::candidates(&pushes, &mut found);
    let first = State {
        amount: 600,
        owner: [0x22; 32],
        owner_scheme: 0,
        borrow_scheme: 0,
        borrow_guard: [0; 32],
        extension: [0; 32],
    };
    let second = State { amount: 400, owner: [0x33; 32], owner_scheme: 1, borrow_scheme: 1, ..first };
    assert!(found.contains(&first) && found.contains(&second), "{found:?}");
}

#[test]
fn script_numbers_and_ints() {
    assert_eq!(abi::read_script_num(&[]), Some(0));
    assert_eq!(abi::read_script_num(&hex!("e803")), Some(1000));
    assert_eq!(abi::read_script_num(&hex!("81")), Some(-1));
    assert_eq!(abi::read_script_num(&hex!("8000")), Some(128));
    // Not minimal.
    assert_eq!(abi::read_script_num(&hex!("0100")), None);
    assert_eq!(abi::read_script_num(&hex!("80")), None);
    assert_eq!(abi::int8(-500), hex!("f401000000000080"));
    assert_eq!(abi::read_int8(&hex!("f401000000000080")), Some(-500));
    assert_eq!(abi::read_int8(&abi::int8(abi::INT_MAX)), Some(abi::INT_MAX));
}

#[test]
fn pushes_read_every_form() {
    let script = [&hex!("00 51 60 4f 02 aabb 4c 01 cc")[..], &hex!("4d 0100 dd"), &hex!("4e 01000000 ee")].concat();
    let p = abi::pushes(&script).unwrap();
    assert_eq!(p, vec![&[][..], &[1], &[16], &[0x81], &[0xaa, 0xbb], &[0xcc], &[0xdd], &[0xee]]);
    assert_eq!(abi::pushes(&hex!("02 aa")), None);
    assert_eq!(abi::pushes(&hex!("ac")), None);
}

#[test]
fn the_reference_template_is_the_one_mainnet_uses() {
    // Its template hash, as the reference artifact and mainnet deployments state it.
    let reference = &TEMPLATES[0];
    assert_eq!(reference.hash, hex!("9703112ee6e3555107cd168858992b77d3b74f655205b2b463b1f9ec2ec73cf7"));
    let state = State {
        amount: 5,
        owner: [7; 32],
        owner_scheme: 0,
        borrow_scheme: 0,
        borrow_guard: [0; 32],
        extension: [0; 32],
    };
    let program = reference.program(&state);
    assert_eq!(program.len(), 4031);
    assert_eq!(recognize(&program).map(|(_, s)| s), Some(state));
    assert!(recognize(&program[1..]).is_none());
}

#[test]
fn owners_are_accounts() {
    let key = [9u8; 32];
    assert_eq!(account(scheme::P2PK_SCHNORR, &key).as_bytes(), [&[0, 0, 0x20][..], &key, &[0xac]].concat());
    assert_eq!(account(scheme::P2SH, &key).as_bytes(), [&[0, 0, 0xaa, 0x20][..], &key, &[0x87]].concat());
    // A key's hash is the key's address's, through its alias.
    let p2pk = account(scheme::P2PK_SCHNORR, &key);
    assert_eq!(hash_alias(&p2pk), Some(account(scheme::P2PKH_SCHNORR, &abi::hash(&key))));
    let ecdsa = AccountId::new([&[0, 0, 0x21][..], &[2; 33], &[0xab]].concat());
    assert_eq!(hash_alias(&ecdsa), Some(alias(scheme::P2PKH_ECDSA, &abi::hash(&[2; 33]))));
    assert_eq!(hash_alias(&account(scheme::P2SH, &key)), None);
}

#[derive(serde::Deserialize)]
struct FixtureTx {
    transaction_id: String,
    inputs: Vec<FixtureInput>,
    outputs: Vec<FixtureOutput>,
}

#[derive(serde::Deserialize)]
struct FixtureInput {
    previous_outpoint_hash: String,
    previous_outpoint_index: u32,
    signature_script: String,
    covenant_id: Option<String>,
}

#[derive(serde::Deserialize)]
struct FixtureOutput {
    index: u32,
    script_public_key: String,
    covenant_id: Option<String>,
}

fn h32(s: &str) -> [u8; 32] {
    alloy_primitives::hex::decode(s).unwrap().try_into().unwrap()
}

/// kzUSDC's first 25 transitions on mainnet (covenant 9753d77b…), as api.kaspa.org gives them:
/// its states recovered at creation are the ones its spends push, and every transfer
/// preserves its amounts.
#[test]
fn mainnet_token_states_are_recovered() {
    let txs: Vec<FixtureTx> = serde_json::from_str(include_str!("testdata/kzusdc.json")).unwrap();
    let covenant = h32("9753d77b8cf60b6349786ca57a9ab89c9adf8bc980c4b4e804f3ac05c775cfe2");
    let mut created_states: HashMap<(String, u32), State> = HashMap::new();
    let mut spent_states: Vec<((String, u32), State)> = Vec::new();
    let mut transfers = 0;
    for tx in &txs {
        let scripts: Vec<Vec<u8>> =
            tx.inputs.iter().map(|i| alloy_primitives::hex::decode(&i.signature_script).unwrap()).collect();
        let spks: Vec<Vec<u8>> =
            tx.outputs.iter().map(|o| alloy_primitives::hex::decode(&o.script_public_key).unwrap()).collect();
        let outputs: Vec<Output<'_>> = tx
            .outputs
            .iter()
            .zip(&spks)
            .map(|(o, s)| Output { index: o.index, version: 0, script: s, covenant: o.covenant_id.as_deref().map(h32) })
            .collect();
        let made = created(scripts.iter().map(Vec::as_slice), &outputs);
        for (index, state) in &made {
            assert_eq!(outputs[*index as usize].covenant, Some(covenant));
            created_states.insert((tx.transaction_id.clone(), *index), *state);
        }
        let mut spent_total = 0;
        for (input, script) in tx.inputs.iter().zip(&scripts) {
            if input.covenant_id.is_none() {
                continue;
            }
            let pushes = abi::pushes(script).unwrap();
            if let Some((_, state)) = recognize(pushes.last().unwrap()) {
                spent_total += state.amount;
                spent_states.push(((input.previous_outpoint_hash.clone(), input.previous_outpoint_index), state));
            }
        }
        let made_total: i64 = made.iter().map(|(_, s)| s.amount).sum();
        if spent_total > 0 {
            transfers += 1;
            assert_eq!(spent_total, made_total, "{}", tx.transaction_id);
        }
    }
    assert_eq!(created_states.len(), 32);
    assert_eq!(spent_states.len(), 28);
    assert!(transfers >= 20);
    // Each spent output created in these transactions carried what it was created with.
    let mut matched = 0;
    for (outpoint, state) in &spent_states {
        if let Some(made) = created_states.get(outpoint) {
            assert_eq!(made, state, "{outpoint:?}");
            matched += 1;
        }
    }
    assert!(matched >= 20, "{matched}");
}

#[test]
fn credited_rows_round_trip() {
    let row = Credited { covenant: [1; 32], extension: [2; 32], amount: 77, account: account(0, &[3; 32]) };
    assert_eq!(Credited::decode(&row.encode()), Some(row.clone()));
    let rows = credit_rows(&[
        (OutPoint { txid: B256::repeat_byte(4), index: 1 }, row.clone()),
        (OutPoint { txid: B256::repeat_byte(4), index: 2 }, row),
    ]);
    // Two outputs, one balance of both.
    assert_eq!(rows.len(), 3);
    assert_eq!(read_amount(&rows[2].1), U256::from(154));
}

mod step {
    use std::time::Duration;

    use kaspa_consensus_core::Hash;
    use kaspa_consensus_core::subnets::SUBNETWORK_ID_NATIVE;
    use kaspa_consensus_core::tx::{
        CovenantBinding, ScriptPublicKey, Transaction, TransactionInput, TransactionOutpoint, TransactionOutput,
        UtxoEntry,
    };
    use megarpc_types::{ChainId, SyncState};

    use super::*;

    const COVENANT: [u8; 32] = [0xc0; 32];

    fn state(owner: u8, amount: i64) -> State {
        State {
            amount,
            owner: [owner; 32],
            owner_scheme: 0,
            borrow_scheme: 0,
            borrow_guard: [0; 32],
            extension: [0; 32],
        }
    }

    fn p2sh(s: &State) -> ScriptPublicKey {
        ScriptPublicKey::from_vec(0, TEMPLATES[0].script(s).to_vec())
    }

    /// A signature script invoking a transfer of `program`'s state to `next`.
    fn invocation(next: &[State], program: &[u8]) -> Vec<u8> {
        let mut grouped: [Vec<u8>; 6] = Default::default();
        for s in next {
            grouped[0].extend_from_slice(&abi::int8(s.amount));
            grouped[1].extend_from_slice(&s.owner);
            grouped[2].push(s.owner_scheme);
            grouped[3].push(s.borrow_scheme);
            grouped[4].extend_from_slice(&s.borrow_guard);
            grouped[5].extend_from_slice(&s.extension);
        }
        let mut out = Vec::new();
        for g in &grouped {
            abi::push_explicit(g, &mut out);
        }
        abi::push_explicit(&[0x00, 0x44], &mut out);
        abi::push_explicit(&hex!("79c71c23"), &mut out);
        abi::push_explicit(program, &mut out);
        out
    }

    fn tx(inputs: Vec<(TransactionOutpoint, Vec<u8>, UtxoEntry)>, outputs: Vec<(State, u64)>) -> SignableTransaction {
        let covenant = Hash::from_bytes(COVENANT);
        let (ins, entries): (Vec<_>, Vec<_>) =
            inputs.into_iter().map(|(o, script, e)| (TransactionInput::new(o, script, 0, 0), e)).unzip();
        let outs = outputs
            .iter()
            .map(|(s, value)| {
                TransactionOutput::with_covenant(*value, p2sh(s), Some(CovenantBinding::new(0, covenant)))
            })
            .collect();
        SignableTransaction::with_entries(
            Transaction::new(1, ins, outs, 0, SUBNETWORK_ID_NATIVE, 0, Vec::new()),
            entries,
        )
    }

    #[test]
    fn transfers_move_balances_and_spends_debit_what_was_credited() {
        let dir = tempfile::tempdir().unwrap();
        let store = HoldingsStore::open(dir.path(), ChainId::KASPA, 8, Duration::from_secs(86_400)).unwrap();
        store.set_state_holdings(Arc::new(Combined(vec![Kcc20Holdings::new()])));
        let covenant = Hash::from_bytes(COVENANT);
        let (alice, bob) = (state(0xa1, 100), state(0xb0, 0));
        let asset = AssetId::Kcc20 { covenant: B256::from(COVENANT), extension: B256::ZERO };

        // A minter (any covenant input) gives Alice 100.
        let minter = UtxoEntry::new(1000, ScriptPublicKey::from_vec(0, vec![0x51]), 1, false, Some(covenant));
        let mint = tx(
            vec![(TransactionOutpoint::new(Hash::from_bytes([9; 32]), 0), invocation(&[alice], &[0x51]), minter)],
            vec![(alice, 500)],
        );
        // Alice sends 60 to Bob, keeping 40.
        let to_bob = State { amount: 60, ..bob };
        let change = State { amount: 40, ..alice };
        let alices = UtxoEntry::new(500, p2sh(&alice), 2, false, Some(covenant));
        let transfer = tx(
            vec![(
                TransactionOutpoint::new(mint.id(), 0),
                invocation(&[to_bob, change], &TEMPLATES[0].program(&alice)),
                alices,
            )],
            vec![(to_bob, 500), (change, 500)],
        );
        // An output nobody described (a genesis output with its state in it) is spent: it was
        // never credited, so nothing is debited.
        let unknown = state(0xb0, 999);
        let stray = tx(
            vec![(
                TransactionOutpoint::new(Hash::from_bytes([8; 32]), 0),
                invocation(&[], &TEMPLATES[0].program(&unknown)),
                UtxoEntry::new(500, p2sh(&unknown), 2, false, Some(covenant)),
            )],
            vec![],
        );

        let k = Kcc20::new(Kcc20Config { api: String::new() });
        let mut step = k.begin(&store);
        let mut block = HoldingsBlock { number: 1, hash: B256::repeat_byte(1), ..HoldingsBlock::default() };
        step.block(&[mint.clone(), transfer.clone(), stray], &mut block).unwrap();
        assert_eq!(step.transfers, 2);
        let state = SyncState { chain_id: ChainId::KASPA, last_block: 1, last_hash: block.hash, ..Default::default() };
        store.apply_blocks(&[block.clone()], &state, 0, 1).unwrap();

        let owner = |s: &State| account(s.owner_scheme, &s.owner);
        assert_eq!(store.balance(&owner(&alice), &asset).unwrap(), U256::from(40));
        assert_eq!(store.balance(&owner(&bob), &asset).unwrap(), U256::from(60));
        assert_eq!(
            store.holdings(&owner(&bob)).unwrap(),
            vec![Holding { asset: asset.clone(), amount: U256::from(60) }]
        );
        // The minted output is spent; the transfer's two are live.
        let live = |txid: Hash, index: u32| {
            store.state(&output_key(&OutPoint { txid: B256::from(txid.as_bytes()), index })).unwrap().is_some()
        };
        assert!(!live(mint.id(), 0));
        assert!(live(transfer.id(), 0) && live(transfer.id(), 1));
        // Activity: Alice received 100 and then sent 100 and received 40; Bob received 60.
        let alice_moves: Vec<_> =
            block.activity.iter().filter(|a| a.account == owner(&alice)).map(|a| (a.received, a.sent)).collect();
        assert_eq!(alice_moves, vec![(U256::from(100), U256::ZERO), (U256::from(40), U256::from(100))]);
    }
}
