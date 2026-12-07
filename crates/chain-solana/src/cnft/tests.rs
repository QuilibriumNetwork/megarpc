//! Bubblegum's encodings and hashes, and mainnet transactions (fetched with `getTransaction` into
//! `testdata/vectors.json.zst`) replayed through the index in chain order.

use std::collections::BTreeMap;
use std::time::Duration;

use alloy_primitives::{b256, hex};
use megarpc_store::HoldingsStore;
use megarpc_types::{AssetId, ChainId};

use super::decode::{Writer, empty_hash, program_address};
use super::*;

fn key(base58: &str) -> [u8; 32] {
    bs58::decode(base58).into_vec().unwrap().try_into().unwrap()
}

#[test]
fn constants_and_derived_addresses() {
    assert_eq!(empty_hash(), b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"));
    assert_eq!(collection_hash(None), b256!("290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"));
    let tree = key("DEsfYi5ZxH7TqLcC5gBuPqRtLZabQqxBCgnDRTBSrJRQ");
    assert_eq!(program_address(&[&tree], &BUBBLEGUM_PROGRAM), key("8Mhgy6VoCYME62rVN3SrV8T9bqhzsZAMdywm68YnJXTP"));
    assert_eq!(
        program_address(&[&key("H5H5kzhFPW6qpNG111D9DeEvSr6MLGeLGS92PURXVp2a")], &BUBBLEGUM_PROGRAM),
        key("BWJyHevXoa6rN2uL3pLyLaTbkePFEHHYJC6uNLEWEJU5")
    );
    assert_eq!(
        program_address(&[b"voucher", &tree, &0u64.to_le_bytes()], &BUBBLEGUM_PROGRAM),
        key("HY7jH8mnnZu2cfY15Lk8ZAbF1U3KRbvsp2UEhep2t18p")
    );
    assert_eq!(program_address(&[b"mpl_core_cpi_signer"], &BUBBLEGUM_PROGRAM), key("CbNY3JiXdXNE9tPNEk1aRZVEkWdj2v7kfJLNQwZZgpXk"));
    assert_eq!(asset_id(&tree, 0), key("2dTixWiJF34oEmJrSMURnzswp2qnzfQJYN871PV3UKQ8"));
    assert_eq!(asset_id(&tree, 5), key("GunYzk1NJKR9BGnTnwopBvMHmwpbMytAUs4r4w4feMCc"));
    // the empty subtree hashes of heights 1-3
    let mut e = B256::ZERO;
    for want in [
        b256!("ad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5"),
        b256!("b4c11951957c6f8f642c4af61cd6b24640fec6dc7fc607ee8206a99e92410d30"),
        b256!("21ddb9a356815c3fac1026b6dec5df3124afbadb485c9ba5a3e3398a04b7ba85"),
    ] {
        e = alloy_primitives::keccak256([e.as_slice(), e.as_slice()].concat());
        assert_eq!(e, want);
    }
}

/// A V1 mint's metadata for nonce 0, with its collection's flag forced to verified as the program
/// hashes it.
#[test]
fn v1_metadata_encodes_and_hashes_as_the_program_does() {
    let mut m = Metadata {
        name: b"Test NFT".to_vec(),
        symbol: b"tColl".to_vec(),
        uri: b"https://shdw-drive.genesysgo.net/662cLLtxSxcrHi1G519utDy1nW83oxrPWiMPHbvPTkij/test-0-0.json".to_vec(),
        seller_fee_basis_points: 0,
        primary_sale_happened: true,
        is_mutable: false,
        edition_nonce: Some(0),
        token_standard: Some(0),
        collection: Some((key("5XBpVUwkKR5Tyu9sT5CmepsDwxuy8CU37NJ75fgodjEM"), true)),
        uses: None,
        token_program_version: 0,
        creators: vec![Creator { address: key("GRXPtJLepm9LetFB58N6bxTSnqWPEgs6E2VYgjgmB9tc"), verified: false, share: 100 }],
    };
    let encoded = m.encode(Version::V1);
    assert_eq!(encoded.len(), 198);
    assert_eq!(
        encoded,
        hex!("0800000054657374204e46540500000074436f6c6c5b00000068747470733a2f2f736864772d64726976652e67656e65737973676f2e6e65742f363632634c4c7478537863724869314735313975744479316e5738336f78725057694d5048627650546b696a2f746573742d302d302e6a736f6e00000100010001000101432a67a40a0f8881e606605892b1a74770a2bb9f5e3c658b56caf749e525784e000001000000e5279c4d17c0654d0b38efadc1f9f99f558b7301e73cdbd5704b58ed32a5b7810064")
    );
    assert_eq!(alloy_primitives::keccak256(&encoded), b256!("56e18f027d7cec30a7a4d1c4501d497bb6667f559212a76a56a7118720f7703e"));
    assert_eq!(m.data_hash(Version::V1), b256!("93cc2136a1812060fb38bbcfe0a9efb22cf405e2288db8cb427093f8c91c3e7c"));
    assert_eq!(m.creator_hash(), b256!("dd5334fe00ff713e96422c07b1b2e807a63d66ba2e74049e109c5feebcbd9c77"));
    // the argument as given (flag false) hashes to something else
    m.collection = m.collection.map(|(k, _)| (k, false));
    assert_ne!(m.data_hash(Version::V1), b256!("93cc2136a1812060fb38bbcfe0a9efb22cf405e2288db8cb427093f8c91c3e7c"));
    // and decoding the encoding gives the metadata back
    assert_eq!(Metadata::read_v1(&mut Reader::new(&m.encode(Version::V1))), Some(m));
}

/// A V2 mint's metadata.
#[test]
fn v2_metadata_encodes_and_hashes_as_the_program_does() {
    let m = Metadata {
        name: b"F. Lejeune 26 L 620".to_vec(),
        symbol: b"SOR".to_vec(),
        uri: b"ipfs://QmSbEyAesigfB8AHBcSiM4FfZg6FcqALrTBZbnSBd6sqeN".to_vec(),
        seller_fee_basis_points: 500,
        primary_sale_happened: false,
        is_mutable: true,
        edition_nonce: None,
        token_standard: Some(0),
        collection: Some((key("H8BpcCQazvFxVZRqCzPpHupEzCzPUhLNzDRdyuAejhjj"), true)),
        uses: None,
        token_program_version: 0,
        creators: vec![Creator { address: key("7XiV75smh1q7Bfa2GxGUE6RCsw4NaUKhjR1cMKU4qrzy"), verified: true, share: 100 }],
    };
    let encoded = m.encode(Version::V2);
    assert_eq!(encoded.len(), 164);
    assert_eq!(
        encoded,
        hex!("13000000462e204c656a65756e65203236204c2036323003000000534f5235000000697066733a2f2f516d5362457941657369676642384148426353694d3446665a6736466371414c7254425a626e534264367371654ef4010001010001000000610473dc4910fdfd47163dbb7cc51fa44ce1a66188cc39afd3e79df6a3e01d16016401ef924aa7099690f4b12cfc3faca77c7960ba2b283bf45225c7e7c088cc7074ce")
    );
    assert_eq!(alloy_primitives::keccak256(&encoded), b256!("d742e9e0d27950aa935b8d6837f218e6123cdfb65eb57050da5a3c34c7bf426e"));
    assert_eq!(m.data_hash(Version::V2), b256!("b1c63b7d8c5c5cdf586f0207eff1dc867764064cd9ad521ed56e4dae48d44f56"));
    assert_eq!(m.creator_hash(), b256!("b9a52ac3d9b7641f47a4da035ad497d5095135a241ff086c49b20bcc13472b5b"));
    assert_eq!(
        collection_hash(Some(&key("H8BpcCQazvFxVZRqCzPpHupEzCzPUhLNzDRdyuAejhjj"))),
        b256!("54c8dbcfa2751a5e6e33b62c08c72ec3cba8a04a324dd6b1d6e51a0bc4adae07")
    );
    let leaf = Leaf {
        version: Version::V2,
        id: key("BXSjF6pmGhuUTRs1Pt2rXXPSZomb2iwBS6NdF9fbxas"),
        owner: key("CKwHuPZ8rqqmY2mAbPP8t8dvqgM2svwD17jimcp6yg8V"),
        delegate: key("5QhttAVZrpwUpYbd8VLiN86Sqkdy1xkN1Hqi59hjdE78"),
        nonce: 870_781,
        data_hash: m.data_hash(Version::V2),
        creator_hash: m.creator_hash(),
        collection_hash: b256!("54c8dbcfa2751a5e6e33b62c08c72ec3cba8a04a324dd6b1d6e51a0bc4adae07"),
        asset_data_hash: empty_hash(),
        flags: 0,
    };
    assert_eq!(leaf.hash(), b256!("0c3fba73b2c10aeb47365e20960baca072472cb6b11483f3731ab56cf413bcf6"));
    let _ = Writer::default();
}

// --- the mainnet transactions ----------------------------------------------------------------------

/// A fixture transaction as `getTransaction` (json) gave it.
struct Fixture {
    slot: u64,
    failed: bool,
    tx: Transaction,
}

fn fixtures() -> Vec<(String, Fixture)> {
    let raw = zstd::decode_all(&include_bytes!("testdata/vectors.json.zst")[..]).unwrap();
    let all: BTreeMap<String, serde_json::Value> = serde_json::from_slice(&raw).unwrap();
    all.into_iter()
        .map(|(sig, v)| {
            let keys: Vec<[u8; 32]> = v["keys"]
                .as_array()
                .unwrap()
                .iter()
                .chain(v["loaded"]["writable"].as_array().unwrap())
                .chain(v["loaded"]["readonly"].as_array().unwrap())
                .map(|k| key(k.as_str().unwrap()))
                .collect();
            let ix = |i: &serde_json::Value, height: Option<u32>| Instruction {
                program: i["program"].as_u64().unwrap() as u8,
                accounts: i["accounts"].as_array().unwrap().iter().map(|a| a.as_u64().unwrap() as u8).collect(),
                data: bs58::decode(i["data"].as_str().unwrap()).into_vec().unwrap(),
                stack_height: height,
            };
            let tx = Transaction {
                index: 0,
                signature: bs58::decode(&sig).into_vec().unwrap().try_into().unwrap(),
                keys,
                instructions: v["instructions"].as_array().unwrap().iter().map(|i| ix(i, Some(1))).collect(),
                inner: v["inner"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|g| {
                        let ixs = g["instructions"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|i| ix(i, i["height"].as_u64().map(|h| h as u32)))
                            .collect();
                        (g["index"].as_u64().unwrap() as u8, ixs)
                    })
                    .collect(),
            };
            (sig, Fixture { slot: v["slot"].as_u64().unwrap(), failed: v["err"].as_bool().unwrap(), tx })
        })
        .collect()
}

/// The transactions in chain order (block order where two share a slot).
const ORDER: &[&str] = &[
    "58pqNSNwqioiTmuxXHnTXoY5hqvJ8eFG3x7BJqK48rX2MGax8MvEqo4qA6kwsEw9pMNogzHHkuhcDkTtQrFLaAq7",
    "5ERa7XvdfrozZvuTXyQfrKgw9nGYGqoM3jyao8EwWybGzvjCKojxce49cM1nEeUa4tMn5NKkfcWT4qUcNyeUEs8R",
];


/// Applies one transaction as the plugin applies a rooted slot: its rows committed as a block.
fn commit(store: &HoldingsStore, tx: &Transaction) {
    let number = store.sync_state().unwrap().map_or(0, |s| s.last_block) + 1;
    let mut block = megarpc_types::HoldingsBlock {
        number,
        hash: B256::from(alloy_primitives::U256::from(number)),
        ..Default::default()
    };
    let mut step = Step::new(store);
    let skipped = apply(&mut step, tx, &mut block.state).unwrap();
    assert_eq!(skipped, 0, "{} skipped an invocation", bs58::encode(tx.signature).into_string());
    drop(step);
    let state = megarpc_types::SyncState { chain_id: ChainId::SOLANA, last_block: number, last_hash: block.hash, ..Default::default() };
    store.apply_blocks(&[block], &state, number, 0).unwrap();
}

/// Every fixture applied to a fresh store, as the plugin applies rooted slots (failed
/// transactions never reach it).
fn replayed() -> (tempfile::TempDir, HoldingsStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = HoldingsStore::open(dir.path(), ChainId::SOLANA, 8, Duration::ZERO).unwrap();
    let mut all = fixtures();
    all.sort_by_key(|(sig, f)| (f.slot, ORDER.iter().position(|o| o == sig).unwrap_or(0)));
    for (_, f) in all.iter().filter(|(_, f)| !f.failed) {
        commit(&store, &f.tx);
    }
    (dir, store)
}

fn get(store: &HoldingsStore, id: &str) -> Asset {
    asset(store, &key(id)).unwrap().unwrap_or_else(|| panic!("no asset {id}"))
}

#[test]
fn every_fixture_is_present() {
    let all = fixtures();
    assert_eq!(all.len(), 51);
    // tree C's and the decompression's failures
    assert_eq!(all.iter().filter(|(_, f)| f.failed).count(), 8);
}

#[test]
fn a_whole_v1_tree_replays_from_creation() {
    let (_dir, store) = replayed();
    let owner = key("GRXPtJLepm9LetFB58N6bxTSnqWPEgs6E2VYgjgmB9tc");
    let collection = key("5XBpVUwkKR5Tyu9sT5CmepsDwxuy8CU37NJ75fgodjEM");
    let tree = key("DEsfYi5ZxH7TqLcC5gBuPqRtLZabQqxBCgnDRTBSrJRQ");
    for (nonce, id, leaf) in [
        (0, "2dTixWiJF34oEmJrSMURnzswp2qnzfQJYN871PV3UKQ8", B256::ZERO),
        (1, "FMSD2xEuuztsLTy2MhRm97uP7Ji8LydDMdeXjCHsAabQ", b256!("e0fc45cfa78693b5080029e4938281f65ea94469e0b903ef4bba32483d76484b")),
        (2, "h8oGnJ8uNYtm61YudQ8qeyr67KQmCav9ttoSgT1k1fF", b256!("4c5b175fbcc8d18a0e076a4df0b9b9728bdd0c9cb0aef50ec925317606f18790")),
        (3, "BZiWZKH4deUCp3SuiyT2SL87Risn8UCbmqnymEBRF7PP", b256!("694c43e8d7736ec60902f603ce110f7b29ca001b1b03cb1c612f66879224d876")),
        (4, "EdwhPVMsPtyDwEFjJ7JKcM2vjACp8cUDbWpssF3zt2JA", b256!("a3a18d1b7d0b453a88d77eb9a3588f2a3591417d2aba497d1bda3804cc1c24c2")),
        (5, "GunYzk1NJKR9BGnTnwopBvMHmwpbMytAUs4r4w4feMCc", b256!("528618711595f92de4e166210dc78d403a35574ed97bac52b826e9e81d17d6bd")),
    ] {
        let a = get(&store, id);
        assert_eq!((a.tree, a.nonce, a.owner, a.delegate), (tree, nonce, owner, owner), "{id}");
        assert_eq!(a.leaf_hash, leaf, "{id}");
        assert_eq!(a.redeemed, nonce == 0, "{id}");
        assert!(!a.burnt && !a.decompressed && a.held(), "{id}");
        let names = a.names.unwrap();
        assert_eq!((names.name.as_str(), names.symbol.as_str()), ("Test NFT", "tColl"));
        assert_eq!(names.collection, Some((collection, true)), "the mint forces the collection's flag");
    }
    let t = super::tree(&store, &tree).unwrap().unwrap();
    assert_eq!(t, Tree { version: Version::V1, seq: 7, from_creation: true, gap: false });
    // a redeemed asset is still its owner's
    let held = crate::index::holdings(&store, &owner).unwrap();
    assert_eq!(held.len(), 6);
    assert!(held.iter().all(|h| matches!(h.asset, AssetId::SplNft(_)) && h.amount == alloy_primitives::U256::from(1)));
}

#[test]
fn single_instructions_set_the_expected_state() {
    let (_dir, store) = replayed();
    // V1 mint by CPI (heights 2-4)
    let a = get(&store, "Cm9X7ob1JooKAoTDMF7wDgd3iBQxddeLM3cuwxU9UB1h");
    assert_eq!(a.owner, key("76pXxbQdfi1oEBLNknp15FuYjEBsHKP78B3uXMWnYTZD"));
    assert_eq!(a.nonce, 35_886);
    assert_eq!(a.data_hash, b256!("efcd8bc8067f9d336763bb42829f1315c34e5fc426e4d76e1183974c4d9dfe48"));
    assert_eq!(a.leaf_hash, b256!("7394edeab07d70e203fc5bcbe22201a0b486fd85f13f55335c3dbd59c9ca9e17"));
    assert_eq!(a.names.unwrap().name, "Mortiflux #123");
    // V1 mint to a collection: the flag forced
    let a = get(&store, "8YXiM7WAesGziGqRMLd3oBe3TDSibJ8iq3p6BE7yjxtb");
    assert_eq!(a.data_hash, b256!("86f7bfb87da1f913c99f81bb66a5b0477cc819fbd102493cc8146b90b281d75e"));
    assert_eq!(a.names.unwrap().collection, Some((key("BL7feEWnZJQX9SVZRR1abYgW8S6K2p98vBKkzBsGu4Z3"), true)));
    // V1 transfer by CPI, of an asset the index hadn't seen: known from its event
    let a = get(&store, "z6vMfvyEaPiwnaBbFPbKK7kyfPAM9tY1anSqKgyMXLj");
    assert_eq!((a.owner, a.delegate), (key("571SkA4JdBiH5Hjngophoy2dxDq6bnQUwumjE6a5iUri"), key("571SkA4JdBiH5Hjngophoy2dxDq6bnQUwumjE6a5iUri")));
    assert_eq!(a.leaf_hash, b256!("2025982bb49f4d0c6f54f1cbd75d32f3c8f12c72fb05d5244193eeee444d7d56"));
    assert_eq!(a.names, None);
    // V1 delegate
    let a = get(&store, "Fzr2A6qjpG1r9Xge7qdzKSU8tWsHADBARxQbfABwRmYf");
    assert_eq!(a.delegate, key("H4bTw4uiqCHLSMqxcMdZPKMaY9JoCKwkTVbTDtwTFLGC"));
    assert_eq!(a.leaf_hash, b256!("3e4a81ef6145a5d5e818f120a6c230178756ce968bd9da8c2843efcb38ed756f"));
    // V1 burn
    let a = get(&store, "3QGuB8dYXBPRF4mMsBF1dpWFUaWztHGjUkkWma1WZSHg");
    assert!(a.burnt && !a.held());
    assert!(crate::index::holdings(&store, &key("47Pdr9CZ4EQNFotybGfCWeJLuXgA834hNYNwMCPg6Rod")).unwrap().is_empty());
    // V1 metadata updates: the last one's uri, the collection kept verified
    let a = get(&store, "ByAxPJ6gG1EcCh9KTBDAzYKgm9Hcu6qPE3vVojfyDGSa");
    assert_eq!(a.data_hash, b256!("2a98792d3a022e2a34dd37e6dbb9ebbd4bb83ece75e3de7c0ff40b8e69773ecd"));
    let n = a.names.unwrap();
    assert_eq!(n.uri, "https://arweave.net/qk_6JS_FQLqklBwS22KTDvnUaUX-xSoJpTPANex45S8");
    assert_eq!(n.collection, Some((key("79vrDnf63abm4msMBpCGmwLSNoaCjraLKvo57eeiGYPy"), true)));
    let t = super::tree(&store, &key("48C1oHfqts8StYjjp41o4A4Fqzd4ruQkrmBqeSiMbULo")).unwrap().unwrap();
    assert_eq!((t.seq, t.from_creation, t.gap), (13, false, false), "seq 11, 12, 13 in order");
    // four mints in one transaction
    for (id, owner) in [
        ("4naMaZzWbceuRuasZp1rGNPiHwpWQnqSyhGD4csJBhUm", "B8z5n1Z5n6v2me9fvpcD6Pt1JwH8LCpeNZBHuZF86pXW"),
        ("E1vq5EGR3dE9H6jZvppfr1oPYiQr5QtKnhhpxHuuLVLk", "8TQrxdm7FTX6JjcfFPGcKWWAXP2BormFX5yEeYRdx1nR"),
        ("4qRCwQLyFs6XB9QrSQADHkayNZFwmMKYJ9jfKQWZiAQ5", "4dvCbUccYZjhajHgQpQs3UGH9a5UnoYDPvkZdD9qErvA"),
        ("6mj1Am6TsmzaaFDSYAbcQXxZAKHN1MSSDbmACZZMGLJR", "Gds8Cuqg1d5EVXC5ziJRJ8dGiFrCaoKQ8RvFS2dERMXW"),
    ] {
        assert_eq!(get(&store, id).owner, key(owner), "{id}");
    }
    // six calls from one outer instruction (a version-0 swap with lookup tables)
    let new = key("8Lv9wofwqZsyyNKwhgGgaz9qb3rLqeoZy1Fx99qFxZa9");
    let old = key("2NMnr8YV3U1iddUQZTy27XWUgjytSWV2sy5HqrvV347f");
    for (id, owner, seq) in [
        ("AgiiH7zmMrqyWh84xxb8QHduoChdy5UGH2nwBgdKJMF7", new, 71),
        ("7tzASZ1CkzGRcDu8nQRAyTkqrtFKRSMg14hf3W3k5Dt1", new, 73),
        ("Af1W1sHDDCakQMLymUzg1KvgkqSnak8QafXEbWqQkpo1", old, 35),
        ("BfV3nPtRfYKv2aiAeSV8qTe1QD5sM9uqVwtrQtysciEi", old, 39),
    ] {
        let a = get(&store, id);
        assert_eq!((a.owner, a.delegate, a.seq), (owner, owner, seq), "{id}");
    }
    // a redeem, then a failed decompression that changes nothing
    let a = get(&store, "J3VBWiN7gU4Yrj4kdo4X1QNNzzaxoNdmxZFfqMnGThM7");
    assert!(a.redeemed && !a.decompressed && !a.burnt);
    // V2 mint with a collection and a delegate
    let a = get(&store, "BXSjF6pmGhuUTRs1Pt2rXXPSZomb2iwBS6NdF9fbxas");
    assert_eq!((a.version, a.owner, a.delegate), (Version::V2, key("CKwHuPZ8rqqmY2mAbPP8t8dvqgM2svwD17jimcp6yg8V"), key("5QhttAVZrpwUpYbd8VLiN86Sqkdy1xkN1Hqi59hjdE78")));
    assert_eq!(a.leaf_hash, b256!("0c3fba73b2c10aeb47365e20960baca072472cb6b11483f3731ab56cf413bcf6"));
    assert_eq!(a.names.unwrap().collection, Some((key("H8BpcCQazvFxVZRqCzPpHupEzCzPUhLNzDRdyuAejhjj"), true)));
    // V2 transfer with the authority omitted
    let a = get(&store, "HEZiNF3ven8vttswF5mPZLyUFDpbSVP9XxPLiykUNAQb");
    assert_eq!(a.owner, key("3np4drPjVP2BRki8YHJZG3snJsposXX6h7tt3cMtkMYP"));
    assert_eq!(a.leaf_hash, b256!("95fc82ad52c9bd841ec0528fa3a87973780c72417e08b15b5097a63bfe989591"));
    // V2 metadata update
    let a = get(&store, "318FUg9btSJu6gihS1DtNTLZv8Ptv8DtP7DgdPfxNwUM");
    assert_eq!(a.data_hash, b256!("e5795c9deb8bb617c2e76dbeac50c6fcef0a2a6afc6261ccc1764b57340ce130"));
    assert_eq!(a.names.unwrap().uri, "ipfs://QmP97gPicmUcQHzZmDBFzKUmKaKgwrxEDsRCKvD6dvEY3t");
}

#[test]
fn whole_v2_trees_replay() {
    let (_dir, store) = replayed();
    // A: mint, delegate, transfer by the delegate
    let a = get(&store, "5CLBuDBRFx7NbTqGookCZ11xPcZAdKPCcpiwcp2UqMAB");
    let d84 = key("D84KqMihRtX93NfJ9pM4MFBMpU61NaV5PeYEY5kicsWY");
    assert_eq!((a.owner, a.delegate, a.flags), (d84, d84, 0));
    assert_eq!(a.leaf_hash, b256!("58eee13e38486e9b6ecb61d99fe4fce6e9bdb30e4969ad54302f727fa535d860"));
    assert_eq!(a.names.unwrap().collection, Some((key("2oGzPMhzWf9PriRsQFK6dsaewgXGMqoTFsSDVB9X3tfL"), true)));
    let t = super::tree(&store, &key("4QxZwNUB4UXT3QGHLaJjfuPpUnYME5xmK3FRNqeXQ8Nn")).unwrap().unwrap();
    assert_eq!(t, Tree { version: Version::V2, seq: 3, from_creation: true, gap: false });
    // B: two mints and two burns
    for id in ["2JWckuSx5qqatbcgEWmLM55LQN6Y73wixHXfHGQmSX3n", "DPiw7cjyX9XgTnVwN9vtq1PDepxSXQNbiGMisQ1GkCJo"] {
        assert!(get(&store, id).burnt, "{id}");
    }
    assert!(crate::index::holdings(&store, &key("mtstJfV24LtQRL6r31YLCQtHwgH5rRPLTjf8dRQJYAR")).unwrap().is_empty());
    // C: transfers back and forth, failures skipped, a collection change
    let a = get(&store, "HXgTfcVmBdXH7QQ2nUt6UciPDTdiUxamyDrWwLKtqQak");
    let g = key("GLjS9DYeitWbKj5o1e4uCPpyzxpo9GLnm3mTdZrH2wXy");
    assert_eq!((a.owner, a.delegate, a.seq), (g, g, 5));
    assert_eq!(a.leaf_hash, b256!("3a6d5d632100c13f39e7cc453e2ad08a1cd339cbe3ac628953fc4a9060b1f8ae"));
    let n = a.names.unwrap();
    assert_eq!(n.collection, Some((key("4GVTatXPyh74ZDojbbVgKMdaqPMnGTk7D7cnUzcJutGu"), true)));
    assert_eq!(n.name, "Test Bubblegum v2");
    assert_eq!(crate::index::balance(&store, &g, &key("HXgTfcVmBdXH7QQ2nUt6UciPDTdiUxamyDrWwLKtqQak")).unwrap(), alloy_primitives::U256::from(1));
    let info = crate::index::asset_info(&store, &key("HXgTfcVmBdXH7QQ2nUt6UciPDTdiUxamyDrWwLKtqQak")).unwrap().unwrap();
    assert_eq!((info.name.as_str(), info.symbol.as_str(), info.decimals), ("Test Bubblegum v2", "TSCOL", 0));
    let t = super::tree(&store, &key("3KYiEcyZedQULvyS3QPSvamxs6ZNd8SNC8k6bU4EA4Di")).unwrap().unwrap();
    assert_eq!((t.seq, t.gap), (5, false));
    // D: delegate, freeze by the delegate (bit 0), burn of the frozen asset
    let a = get(&store, "HrHptKQ2skd1WJ7Q4PPeWZkE3VVKd5CWyeVA471U8UJm");
    assert!(a.burnt);
    assert!(crate::index::holdings(&store, &key("5o9r3UJgHWwTjhc7YfTuABkake5NMmfoXVXdxD5XiDAq")).unwrap().is_empty());
}

#[test]
fn a_freeze_sets_bit_zero_and_reports_frozen() {
    // tree D up to its freeze (rows 1-5): the asset is frozen, held by its owner
    let dir = tempfile::tempdir().unwrap();
    let store = HoldingsStore::open(dir.path(), ChainId::SOLANA, 8, Duration::ZERO).unwrap();
    let wanted = [
        "4cUepAxpVkWwPCLW8T71XDbHD6v6bUn84JF7hsS9ZpoYG6rs6JzmCn9vWavksf222cJpQ2QL2DMnEvfmFtAXBfuK",
        "4ZtDXyEomqN1sbYCwppkrVAX9U1etSAgK5qgdZkbc7bZ8xh4BTDm7xgAis86FkqHTfPBd1aDTbZ8aamdYsiWgsLq",
        "3qRzEdbVn5J8eqeHVSpuZ18y59FLwucmHjRP6jia8AY98eYaywcW6xFqrfcGVzExbzBoaVJmaBrDndoNNbYUEU1h",
        "pSVHV7ieKCFFsRx6dZXoFLyRHfq5K7r8BcUZCzNQ8iue68oYWhQE4DpVkSgvHUEtqYPRZc7AfxPqccnGqXnXLxj",
        "3CLvRF24U2cgh4txovtTckdXbEATkyhbfTLfzZ2MwuV1mevfBqZqAwh6WfHB3HTuKb36GeyVdw6ULyCCiJadscpA",
    ];
    let all: BTreeMap<String, Fixture> = fixtures().into_iter().collect();
    for sig in wanted {
        commit(&store, &all[sig].tx);
    }
    let a = get(&store, "HrHptKQ2skd1WJ7Q4PPeWZkE3VVKd5CWyeVA471U8UJm");
    assert_eq!(a.flags, 1);
    assert!(a.frozen() && !a.non_transferable());
    assert_eq!(a.delegate, key("wJANYhXQzPD4oa7t6uTy4JbjX2RdFKVC8NnVs8UxYQp"));
    assert_eq!(a.leaf_hash, b256!("6296ea16791ff91ee8c7cc9685770b8dc266c76bd5adf7a5053d229b478bf2e0"));
    assert_eq!(held(&store, &key("5o9r3UJgHWwTjhc7YfTuABkake5NMmfoXVXdxD5XiDAq")).unwrap().len(), 1);
}

#[test]
fn a_missed_change_marks_its_tree() {
    // tree A's transfer without the delegation before it: seq 3 after 1
    let dir = tempfile::tempdir().unwrap();
    let store = HoldingsStore::open(dir.path(), ChainId::SOLANA, 8, Duration::ZERO).unwrap();
    let all: BTreeMap<String, Fixture> = fixtures().into_iter().collect();
    for sig in [
        "3Gpu32DH4F1YHkptqQkNbVqWxFnTw9pSi5S7A8kV2JjqhkoJdVpo91QuTGujEG9FnNTc7rMxgunH9aorBWkJzyAD",
        "3PhUNhY7UBna3TVUyL1dETvBb467kgX6uw4PrbTjrrpcTHtJQxGm3ALMGkVtRXqaRLgPAjh6mpLHVpieMNcjuy6j",
        "2E9VxnCEZQhdtbvvS8vinaAZUEcxFvbwFqdgeQJXudJm1cx3gQUEx27NtUVSp1mXQsU4Buf2ZpeJXanjSx3KN3Sm",
    ] {
        commit(&store, &all[sig].tx);
    }
    let t = super::tree(&store, &key("4QxZwNUB4UXT3QGHLaJjfuPpUnYME5xmK3FRNqeXQ8Nn")).unwrap().unwrap();
    assert!(t.gap);
    assert_eq!(t.seq, 3);
}
