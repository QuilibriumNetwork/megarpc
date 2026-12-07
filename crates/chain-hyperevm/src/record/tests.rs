use std::io::Write;

use alloy_consensus::proofs::{calculate_receipt_root, calculate_transaction_root};
use alloy_consensus::{Transaction, TxReceipt};
use alloy_primitives::{address, b256};

use super::*;

/// Mainnet block 52,691,456 as a hl-node hourly line, built from the public RPC's block, receipts
/// and system transactions (whose receipts the RPC doesn't serve: they're given with no gas
/// recorded, as a re-exported copy carries them).
const BLOCK_52691456_LINE: &str = include_str!("../testdata/52691456.jsonl");

fn tv2() -> BlockRecord {
    decode_hourly_line(BLOCK_52691456_LINE.trim_end()).unwrap()
}

#[test]
fn archive_keys_and_hourly_paths() {
    for (n, key) in [
        (1, "0/0/1.rmp.lz4"),
        (1_000, "0/0/1000.rmp.lz4"),
        (1_001, "0/1000/1001.rmp.lz4"),
        (6_123, "0/6000/6123.rmp.lz4"),
        (1_000_000, "0/999000/1000000.rmp.lz4"),
        (1_000_001, "1000000/1000000/1000001.rmp.lz4"),
        (52_691_456, "52000000/52691000/52691456.rmp.lz4"),
    ] {
        assert_eq!(object_key(n), key, "{n}");
    }
    // mainnet block 9,735,058, 2025-07-29 22:05:34 UTC
    assert_eq!(hourly_path(1_753_826_734), "hourly/20250729/22");
    assert_eq!(hourly_path(0), "hourly/19700101/0");
}

#[test]
fn a_real_block_decodes_to_its_commitments() {
    let r = tv2();
    assert_eq!(r.hash, b256!("7cf49c252e434e4fae74491256dc07068d11d232a4f81755a574bea9ea2f9574"));
    assert_eq!(r.header.hash_slow(), r.hash);
    assert_eq!(r.header.number, 52_691_456);
    assert_eq!(r.header.gas_used, 2_205_542);
    assert_eq!(r.header.base_fee_per_gas, Some(147_962_957));
    assert_eq!(r.transactions.len(), 16);
    assert_eq!(calculate_transaction_root(&r.transactions), r.header.transactions_root);
    let receipts: Vec<_> = r
        .receipts
        .iter()
        .map(|x| {
            reth_ethereum_primitives::Receipt {
                tx_type: x.tx_type,
                success: x.success,
                cumulative_gas_used: x.cumulative_gas_used,
                logs: x.logs.clone(),
            }
            .into_with_bloom()
        })
        .collect();
    assert_eq!(calculate_receipt_root(&receipts), r.header.receipts_root);
    assert_eq!(r.receipts.last().unwrap().cumulative_gas_used, 2_205_542);
    // the block's system transactions: USDC from its deposit wallet, then two token-299 credits
    assert_eq!(r.system_txs.len(), 3);
    assert_eq!(r.system_txs[0].from, Some(address!("6b9e773128f453f5c2c60935ee2de2cbc5390a24")));
    assert_eq!(r.system_txs[0].tx.nonce, 2_477_842);
    assert_eq!(r.system_txs[0].tx.to, TxKind::Call(address!("b88339cb7199b77e23db6e890353e22632ba630f")));
    assert_eq!(r.system_txs[1].from, Some(address!("200000000000000000000000000000000000012b")));
    assert_eq!(r.system_txs[2].tx.nonce, 308_826);
    assert!(r.system_txs.iter().all(|s| s.tx.gas_price == 0 && s.tx.chain_id == Some(999) && s.tx.gas_limit == 200_000));
    assert_eq!(r.highest_precompile_address, Some(address!("0000000000000000000000000000000000000814")));
    for tx in &r.transactions {
        alloy_consensus::transaction::SignerRecoverable::recover_signer(tx).unwrap();
        assert_eq!(tx.chain_id(), Some(999));
    }
}

// --- a test-only writer of the archive's MessagePack form ----------------------------------

struct W(Vec<u8>);

impl W {
    fn map(&mut self, n: u32) -> &mut Self {
        rmp::encode::write_map_len(&mut self.0, n).unwrap();
        self
    }
    fn arr(&mut self, n: u32) -> &mut Self {
        rmp::encode::write_array_len(&mut self.0, n).unwrap();
        self
    }
    fn key(&mut self, k: &str) -> &mut Self {
        rmp::encode::write_str(&mut self.0, k).unwrap();
        self
    }
    fn bin(&mut self, b: &[u8]) -> &mut Self {
        rmp::encode::write_bin(&mut self.0, b).unwrap();
        self
    }
    fn q(&mut self, width: usize, v: U256) -> &mut Self {
        let be = v.to_be_bytes::<32>();
        self.bin(&be[32 - width..])
    }
    fn uint(&mut self, v: u64) -> &mut Self {
        rmp::encode::write_uint(&mut self.0, v).unwrap();
        self
    }
    fn boolean(&mut self, v: bool) -> &mut Self {
        rmp::encode::write_bool(&mut self.0, v).unwrap();
        self
    }
    fn nil(&mut self) -> &mut Self {
        rmp::encode::write_nil(&mut self.0).unwrap();
        self
    }

    fn header(&mut self, h: &Header) -> &mut Self {
        self.map(20);
        self.key("parentHash").bin(h.parent_hash.as_slice());
        self.key("sha3Uncles").bin(h.ommers_hash.as_slice());
        self.key("miner").bin(h.beneficiary.as_slice());
        self.key("stateRoot").bin(h.state_root.as_slice());
        self.key("transactionsRoot").bin(h.transactions_root.as_slice());
        self.key("receiptsRoot").bin(h.receipts_root.as_slice());
        self.key("logsBloom").bin(h.logs_bloom.as_slice());
        self.key("difficulty").q(32, h.difficulty);
        self.key("number").q(8, U256::from(h.number));
        self.key("gasLimit").q(8, U256::from(h.gas_limit));
        self.key("gasUsed").q(8, U256::from(h.gas_used));
        self.key("timestamp").q(8, U256::from(h.timestamp));
        self.key("extraData").bin(&h.extra_data);
        self.key("mixHash").bin(h.mix_hash.as_slice());
        self.key("nonce").bin(h.nonce.as_slice());
        self.key("baseFeePerGas").q(8, U256::from(h.base_fee_per_gas.unwrap()));
        self.key("withdrawalsRoot").bin(h.withdrawals_root.unwrap().as_slice());
        self.key("blobGasUsed").q(8, U256::from(h.blob_gas_used.unwrap()));
        self.key("excessBlobGas").q(8, U256::from(h.excess_blob_gas.unwrap()));
        self.key("parentBeaconBlockRoot").bin(h.parent_beacon_block_root.unwrap().as_slice())
    }

    fn legacy(&mut self, t: &TxLegacy) -> &mut Self {
        self.map(6 + u32::from(t.chain_id.is_some()));
        if let Some(c) = t.chain_id {
            self.key("chainId").q(8, U256::from(c));
        }
        self.key("nonce").q(8, U256::from(t.nonce));
        self.key("gasPrice").q(16, U256::from(t.gas_price));
        self.key("gas").q(8, U256::from(t.gas_limit));
        self.key("to");
        match t.to {
            TxKind::Call(a) => self.bin(a.as_slice()),
            TxKind::Create => self.nil(),
        };
        self.key("value").q(32, t.value);
        self.key("input").bin(&t.input)
    }

    fn tx(&mut self, tx: &TxEnvelope) -> &mut Self {
        let sig = tx.signature();
        self.map(2).key("signature").arr(3).q(32, sig.r()).q(32, sig.s()).q(8, U256::from(u8::from(sig.v())));
        self.key("transaction").map(1);
        match tx {
            TxEnvelope::Legacy(t) => self.key("Legacy").legacy(t.tx()),
            TxEnvelope::Eip1559(t) => {
                let t = t.tx();
                self.key("Eip1559").map(9);
                self.key("chainId").q(8, U256::from(t.chain_id));
                self.key("nonce").q(8, U256::from(t.nonce));
                self.key("gas").q(8, U256::from(t.gas_limit));
                self.key("maxFeePerGas").q(16, U256::from(t.max_fee_per_gas));
                self.key("maxPriorityFeePerGas").q(16, U256::from(t.max_priority_fee_per_gas));
                self.key("to");
                match t.to {
                    TxKind::Call(a) => self.bin(a.as_slice()),
                    TxKind::Create => self.nil(),
                };
                self.key("value").q(32, t.value);
                self.key("accessList").arr(t.access_list.len() as u32);
                for item in t.access_list.iter() {
                    self.map(2).key("address").bin(item.address.as_slice()).key("storageKeys");
                    self.arr(item.storage_keys.len() as u32);
                    for k in &item.storage_keys {
                        self.bin(k.as_slice());
                    }
                }
                self.key("input").bin(&t.input)
            }
            other => panic!("the test writer doesn't write {:?}", other.tx_type()),
        }
    }

    fn receipt(&mut self, r: &RecordReceipt) -> &mut Self {
        let ty = match r.tx_type {
            TxType::Legacy => "Legacy",
            TxType::Eip2930 => "Eip2930",
            TxType::Eip1559 => "Eip1559",
            TxType::Eip4844 => "Eip4844",
            TxType::Eip7702 => "Eip7702",
        };
        self.map(4).key("tx_type").key(ty).key("success").boolean(r.success);
        self.key("cumulative_gas_used").uint(r.cumulative_gas_used).key("logs").arr(r.logs.len() as u32);
        for l in &r.logs {
            self.map(2).key("address").bin(l.address.as_slice()).key("data").map(2).key("topics");
            self.arr(l.topics().len() as u32);
            for t in l.topics() {
                self.bin(t.as_slice());
            }
            self.key("data").bin(&l.data.data);
        }
        self
    }
}

/// `r` in the archive's MessagePack form, with a fourth system transaction the EVM rejected (no
/// receipt, no sender) and a read-precompile group of every result kind; optional keys the
/// record has none of are omitted.
fn archive_form(r: &BlockRecord) -> Vec<u8> {
    let mut w = W(Vec::new());
    w.arr(1).map(4);
    w.key("block").map(1).key("Reth115").map(2);
    w.key("header").map(2).key("hash").bin(r.hash.as_slice()).key("header").header(&r.header);
    w.key("body").map(3).key("transactions").arr(r.transactions.len() as u32);
    for tx in &r.transactions {
        w.tx(tx);
    }
    w.key("ommers").arr(0).key("withdrawals").nil();
    w.key("receipts").arr(r.receipts.len() as u32);
    for x in &r.receipts {
        w.receipt(x);
    }
    w.key("system_txs").arr(r.system_txs.len() as u32 + 1);
    for s in &r.system_txs {
        w.map(3).key("tx").map(1).key("Legacy").legacy(&s.tx).key("receipt").receipt(s.receipt.as_ref().unwrap());
        w.key("from").bin(s.from.unwrap().as_slice());
    }
    let mut rejected = r.system_txs[0].tx.clone();
    rejected.gas_limit = 0;
    w.map(1).key("tx").map(1).key("Legacy").legacy(&rejected);
    w.key("read_precompile_calls").arr(1).arr(2).bin(address!("0000000000000000000000000000000000000805").as_slice());
    w.arr(4);
    w.arr(2).map(2).key("input").bin(&[1; 32]).key("gas_limit").uint(62_052);
    w.map(1).key("Ok").map(2).key("gas_used").uint(6_280).key("bytes").bin(&[2; 128]);
    for (gas, result) in [(1u64, "OutOfGas"), (2, "Error"), (3, "UnexpectedError")] {
        w.arr(2).map(2).key("input").bin(&[]).key("gas_limit").uint(gas).key(result);
    }
    let mut out = Vec::new();
    let mut enc = lz4_flex::frame::FrameEncoder::new(&mut out);
    enc.write_all(&w.0).unwrap();
    enc.finish().unwrap();
    out
}

#[test]
fn the_archive_form_decodes_as_the_hourly_form() {
    let r = tv2();
    let object = archive_form(&r);
    assert_eq!(&object[..4], &[0x04, 0x22, 0x4d, 0x18], "an LZ4 frame");
    let a = decode_archive_object(&object).unwrap();
    assert_eq!(a.hash, r.hash);
    assert_eq!(a.header, r.header);
    assert_eq!(a.transactions, r.transactions);
    assert_eq!(a.receipts, r.receipts);
    assert_eq!(a.system_txs[..3], r.system_txs[..]);
    assert_eq!(a.system_txs[3].receipt, None);
    assert_eq!(a.system_txs[3].from, None);
    assert_eq!(a.highest_precompile_address, None);
    let calls = &a.precompile_calls[&address!("0000000000000000000000000000000000000805")];
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0], ((Bytes::from(vec![1; 32]), 62_052), CallResult::Ok { gas_used: 6_280, output: vec![2; 128].into() }));
    assert_eq!(calls[1].1, CallResult::OutOfGas);
    assert_eq!(calls[2].1, CallResult::Error);
    assert_eq!(calls[3], ((Bytes::new(), 3), CallResult::UnexpectedError));
}

#[test]
fn malformed_records_are_refused() {
    // two records in one object
    let mut w = W(Vec::new());
    w.arr(0);
    assert!(matches!(decode_messagepack(&w.0), Err(RecordError::NotOne(0))));
    // a block variant other than Reth115
    let line = BLOCK_52691456_LINE.replace("\"Reth115\"", "\"Reth999\"");
    assert!(decode_hourly_line(line.trim_end()).is_err());
    // an address of the wrong width
    let line = BLOCK_52691456_LINE.replacen("\"miner\":\"0x0000000000000000000000000000000000000000\"", "\"miner\":\"0x00\"", 1);
    assert!(decode_hourly_line(line.trim_end()).is_err());
}
