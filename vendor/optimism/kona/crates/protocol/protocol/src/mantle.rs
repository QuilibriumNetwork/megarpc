//! megarpc: Mantle's deposits in kona (from mantle-xyz/mantle-v2 `rust/kona`, MIT: the
//! version-1 deposit event, `unmarshal_deposit_version1`, and op-alloy's Mantle deposit).
//!
//! Every Mantle deposit, the L1 info deposit and upgrade deposits included, is encoded as Mantle's:
//! `0x7e ‖ rlp([sourceHash, from, to, mint, value, gas, isSystemTx, ethValue, input, ethTxValue?])`,
//! OP's fields with `BVM_ETH`'s amounts (`ethValue` always present, `ethTxValue` only when set).
//! Mantle's portal emits version-1 deposit events for user deposits: their opaque data is
//! `abi.encodePacked(mntValue, mntTxValue, ethValue, ethTxValue, gasLimit, isCreation, data)`.

use alloc::vec::Vec;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
use alloy_rlp::{Decodable, Encodable, Header};
use op_alloy_consensus::{DEPOSIT_TX_TYPE_ID, TxDeposit};

use crate::DepositError;
use op_alloy_consensus::UserDepositSource;

/// Mantle mainnet and Mantle Sepolia.
pub const MANTLE_CHAIN_IDS: [u64; 2] = [5000, 5003];

/// The deposit event's version 1 (Mantle's).
pub const DEPOSIT_EVENT_VERSION_1: B256 = B256::with_last_byte(1);

/// Arsia's L1 info selector, `setL1BlockValuesArsia()`; its payload is Jovian's.
pub const ARSIA_L1_INFO_SELECTOR: [u8; 4] = [0x49, 0xe7, 0x23, 0x83];

/// Whether `chain_id` is Mantle's.
pub fn is_mantle(chain_id: u64) -> bool {
    MANTLE_CHAIN_IDS.contains(&chain_id)
}

/// Mantle Everest's time on a Mantle chain (Mantle's op-geth `params/mantle.go`, v1.6.4, LGPL):
/// from it Mantle's batches are read from blobs in Mantle's format (several blobs joined into an
/// RLP list of frame data) before OP's (Arsia's) standard format.
pub const fn everest_time(chain_id: u64) -> Option<u64> {
    match chain_id {
        5000 => Some(1_742_367_600),
        5003 => Some(1_737_010_800),
        _ => None,
    }
}

/// Mantle Skadi's time on a Mantle chain (Mantle's op-geth `params/mantle.go`). op-node puts every
/// OP fork at Arsia on Mantle but takes some of Canyon's and Isthmus's rules from Skadi: an empty
/// withdrawals list, the parent beacon root, EIP-7702 transactions in batches.
pub const fn skadi_time(chain_id: u64) -> Option<u64> {
    match chain_id {
        5000 => Some(1_756_278_000),
        5003 => Some(1_752_649_200),
        _ => None,
    }
}

/// Whether Skadi is active at `timestamp` on `chain_id` (false off Mantle).
pub fn is_skadi_active(chain_id: u64, timestamp: u64) -> bool {
    is_mantle(chain_id) && skadi_time(chain_id).is_some_and(|t| timestamp >= t)
}

/// Mantle Elysium's time on a Mantle chain: unscheduled on every network (Mantle's op-geth v1.6.4
/// `params/mantle.go`). In derivation it ends Arsia's pinned L1 blob schedule
/// ([`l1_info_chain_config`]); it brings no execution rules yet.
pub const fn elysium_time(_chain_id: u64) -> Option<u64> {
    None
}

/// The L1 chain config a Mantle L1 info deposit computes its blob base fee with (op-node's
/// `L1InfoDeposit`): from Arsia (after its activation block) until Elysium (after its activation
/// block), on Ethereum mainnet, L1's with its blob schedule pinned to Prague's (no Osaka or BPO
/// forks: op-node's `MantleArsiaL1ChainConfigByChainID`); otherwise L1's own.
pub fn l1_info_chain_config(
    l1: &kona_genesis::L1ChainConfig,
    rollup: &kona_genesis::RollupConfig,
    l2_time: u64,
) -> kona_genesis::L1ChainConfig {
    let chain_id = rollup.l2_chain_id.id();
    // active, and not at the fork's first block (op-node's `…ButNotFirstBlock`)
    let after_first = |active: &dyn Fn(u64) -> bool| active(l2_time) && active(l2_time.saturating_sub(rollup.block_time));
    let arsia = after_first(&|t| rollup.is_jovian_active(t));
    let elysium = after_first(&|t| elysium_time(chain_id).is_some_and(|e| t >= e));
    let mut config = l1.clone();
    if is_mantle(chain_id) && arsia && !elysium && rollup.l1_chain_id == 1 {
        config.osaka_time = None;
        config.bpo1_time = None;
        config.bpo2_time = None;
        config.bpo3_time = None;
        config.bpo4_time = None;
        config.bpo5_time = None;
    }
    config
}

/// Mantle's format for the blobs of one batcher transaction (mantle-v2 op-node's
/// `mantle_blob_source.go`, MIT): the blobs' data joined is an RLP list of byte strings, each one
/// batcher data item. `None` if it isn't (the caller then takes each blob's data on its own, the
/// standard format).
pub fn mantle_blob_frames(joined: &[u8]) -> Option<alloc::vec::Vec<alloy_primitives::Bytes>> {
    let mut buf = joined;
    let frames = <alloc::vec::Vec<alloy_primitives::Bytes> as alloy_rlp::Decodable>::decode(&mut buf).ok()?;
    buf.is_empty().then_some(frames)
}

fn fields_length(tx: &TxDeposit, eth_value: &U256, eth_tx_value: &Option<U256>) -> usize {
    tx.source_hash.length()
        + tx.from.length()
        + tx.to.length()
        + tx.mint.length()
        + tx.value.length()
        + tx.gas_limit.length()
        + tx.is_system_transaction.length()
        + eth_value.length()
        + tx.input.length()
        + eth_tx_value.as_ref().map_or(0, Encodable::length)
}

/// A deposit's Mantle encoding.
pub fn encode_mantle_deposit(tx: &TxDeposit, eth_value: U256, eth_tx_value: Option<U256>) -> Bytes {
    let payload_length = fields_length(tx, &eth_value, &eth_tx_value);
    let mut out = Vec::with_capacity(1 + payload_length + 4);
    out.push(DEPOSIT_TX_TYPE_ID);
    Header { list: true, payload_length }.encode(&mut out);
    tx.source_hash.encode(&mut out);
    tx.from.encode(&mut out);
    tx.to.encode(&mut out);
    tx.mint.encode(&mut out);
    tx.value.encode(&mut out);
    tx.gas_limit.encode(&mut out);
    tx.is_system_transaction.encode(&mut out);
    eth_value.encode(&mut out);
    tx.input.encode(&mut out);
    if let Some(value) = eth_tx_value {
        value.encode(&mut out);
    }
    Bytes::from(out)
}

/// An OP-encoded deposit in Mantle's encoding, with no `BVM_ETH` (the L1 info deposit, upgrade
/// deposits).
pub fn remantle(op_encoded: &[u8]) -> Result<Bytes, alloy_rlp::Error> {
    let (&ty, mut body) = op_encoded.split_first().ok_or(alloy_rlp::Error::InputTooShort)?;
    if ty != DEPOSIT_TX_TYPE_ID {
        return Err(alloy_rlp::Error::Custom("not a deposit"));
    }
    let tx = TxDeposit::decode(&mut body)?;
    Ok(encode_mantle_deposit(&tx, U256::ZERO, None))
}

/// A Mantle-encoded deposit read as OP's (its `BVM_ETH` amounts left out), with them.
pub fn decode_mantle_deposit(encoded: &[u8]) -> Result<(TxDeposit, U256, Option<U256>), alloy_rlp::Error> {
    let (&ty, mut buf) = encoded.split_first().ok_or(alloy_rlp::Error::InputTooShort)?;
    if ty != DEPOSIT_TX_TYPE_ID {
        return Err(alloy_rlp::Error::Custom("not a deposit"));
    }
    let header = Header::decode(&mut buf)?;
    if !header.list || header.payload_length != buf.len() {
        return Err(alloy_rlp::Error::Custom("a deposit's payload"));
    }
    let tx = TxDeposit {
        source_hash: Decodable::decode(&mut buf)?,
        from: Decodable::decode(&mut buf)?,
        to: Decodable::decode(&mut buf)?,
        mint: Decodable::decode(&mut buf)?,
        value: Decodable::decode(&mut buf)?,
        gas_limit: Decodable::decode(&mut buf)?,
        is_system_transaction: Decodable::decode(&mut buf)?,
        input: Bytes::default(),
    };
    let eth_value = U256::decode(&mut buf)?;
    let input = Bytes::decode(&mut buf)?;
    let eth_tx_value = if buf.is_empty() { None } else { Some(U256::decode(&mut buf)?) };
    if !buf.is_empty() {
        return Err(alloy_rlp::Error::Custom("a deposit's trailing bytes"));
    }
    Ok((TxDeposit { input, ..tx }, eth_value, eth_tx_value))
}

/// Mantle's `unmarshal_deposit_version1` (mantle-v2 `kona/crates/protocol/protocol/src/deposits.rs`).
fn unmarshal_version1(tx: &mut TxDeposit, to: Address, data: &[u8]) -> Result<(U256, Option<U256>), DepositError> {
    if data.len() < 32 + 32 + 32 + 32 + 8 + 1 {
        return Err(DepositError::UnexpectedOpaqueDataLen(data.len()));
    }
    let word = |at: usize| U256::from_be_slice(&data[at..at + 32]);
    // the mint is a uint256, its whole word (as kona's OP decoding and op-node's Go read it)
    tx.mint = word(0);
    tx.value = word(32);
    let eth_value = word(64);
    let eth_tx_value = Some(word(96)).filter(|v| !v.is_zero());
    tx.gas_limit = u64::from_be_bytes(data[128..136].try_into().expect("8 bytes"));
    tx.to = if data[136] == 0 { TxKind::Call(to) } else { TxKind::Create };
    tx.input = Bytes::copy_from_slice(&data[137..]);
    Ok((eth_value, eth_tx_value))
}

/// A deposit event on Mantle as its Mantle-encoded transaction: version 0's fields with no
/// `BVM_ETH`, or version 1's.
pub fn decode_mantle_deposit_event(
    block_hash: B256,
    index: usize,
    log: &alloy_primitives::Log,
) -> Result<Bytes, DepositError> {
    let version = log.data.topics().get(3).copied().unwrap_or_default();
    if version != DEPOSIT_EVENT_VERSION_1 {
        // version 0 decodes as OP's (which rejects any other version)
        let op = crate::decode_deposit(block_hash, index, log)?;
        return remantle(&op).map_err(|_| DepositError::InvalidVersion(version));
    }
    // OP's checks on the topics and the opaque data's framing, with version 1's payload
    let (from, to, opaque) = crate::deposits::deposit_parts(log)?;
    let mut tx = TxDeposit {
        from,
        is_system_transaction: false,
        source_hash: UserDepositSource::new(block_hash, index as u64).source_hash(),
        ..Default::default()
    };
    let (eth_value, eth_tx_value) = unmarshal_version1(&mut tx, to, opaque)?;
    Ok(encode_mantle_deposit(&tx, eth_value, eth_tx_value))
}

/// Mantle's system config update kinds as OP's: Mantle inserted its base fee update as kind 4
/// (which sets the base fee only before Arsia, when the chain's base fee followed it) and moved
/// OP's EIP-1559, operator fee, minimum base fee and DA footprint updates to 5–8. The returned
/// receipts drop the base fee updates and give the others OP's kinds.
pub fn op_config_receipts(
    receipts: &[alloy_consensus::Receipt],
    l1_system_config_address: Address,
) -> Vec<alloy_consensus::Receipt> {
    receipts
        .iter()
        .map(|receipt| {
            let logs = receipt
                .logs
                .iter()
                .filter_map(|log| {
                    let topics = log.topics();
                    if log.address != l1_system_config_address || topics.len() < 3 {
                        return Some(log.clone());
                    }
                    let kind = U256::from_be_bytes(topics[2].0);
                    if kind == U256::from(4) {
                        return None;
                    }
                    if kind < U256::from(5) || kind > U256::from(8) {
                        return Some(log.clone());
                    }
                    let mut topics = topics.to_vec();
                    topics[2] = B256::from(kind - U256::from(1));
                    Some(alloy_primitives::Log {
                        address: log.address,
                        data: alloy_primitives::LogData::new_unchecked(topics, log.data.data.clone()),
                    })
                })
                .collect();
            alloy_consensus::Receipt { logs, ..receipt.clone() }
        })
        .collect()
}

/// Whether successful receipts carry a Mantle `BaseFee` system-config update (kind 4). Before
/// Arsia, Mantle's attributes carry the system config's base fee as the block's (op-node's
/// `BaseFee` attribute); megarpc's node takes the parent's instead, which equals it as long as no
/// such update arrives (none did on mainnet between Skadi and Arsia), so derivation refuses one.
pub fn has_base_fee_update(receipts: &[alloy_consensus::Receipt], l1_system_config_address: Address) -> bool {
    use alloy_consensus::TxReceipt;
    receipts.iter().filter(|r| r.status()).flat_map(|r| &r.logs).any(|log| {
        let topics = log.topics();
        log.address == l1_system_config_address && topics.len() >= 3 && U256::from_be_bytes(topics[2].0) == U256::from(4)
    })
}

/// The L1 info deposit Mantle's node derives, from OP's encoding: Arsia's selector over Jovian's
/// payload (Arsia's activation block keeps its earlier form), in Mantle's deposit encoding.
pub fn mantle_l1_info_tx(op_encoded: &[u8], arsia_selector: bool) -> Result<Bytes, alloy_rlp::Error> {
    let (&ty, mut body) = op_encoded.split_first().ok_or(alloy_rlp::Error::InputTooShort)?;
    if ty != DEPOSIT_TX_TYPE_ID {
        return Err(alloy_rlp::Error::Custom("not a deposit"));
    }
    let mut tx = TxDeposit::decode(&mut body)?;
    if arsia_selector {
        let mut input = tx.input.to_vec();
        if input.len() < 4 {
            return Err(alloy_rlp::Error::Custom("an L1 info deposit without its selector"));
        }
        input[..4].copy_from_slice(&ARSIA_L1_INFO_SELECTOR);
        tx.input = Bytes::from(input);
    }
    Ok(encode_mantle_deposit(&tx, U256::ZERO, None))
}

/// Mantle's Skadi upgrade deposits (mantle-v2 op-node's `skadi_upgrade_transactions.go`, MIT): in
/// Skadi's activation block after its L1 info deposit, the EIP-4788 beacon-roots and EIP-2935
/// block-hashes contracts deployed from their deployers; each in Mantle's deposit encoding.
pub fn skadi_upgrade_txs() -> Vec<Bytes> {
    use alloy_primitives::{address, hex};
    use op_alloy_consensus::UpgradeDepositSource;
    let deploy = |intent: &str, from: Address, code: &[u8]| {
        let tx = TxDeposit {
            source_hash: UpgradeDepositSource { intent: alloc::string::String::from(intent) }.source_hash(),
            from,
            to: TxKind::Create,
            mint: U256::ZERO,
            value: U256::ZERO,
            gas_limit: 250_000,
            is_system_transaction: false,
            input: Bytes::copy_from_slice(code),
        };
        encode_mantle_deposit(&tx, U256::ZERO, None)
    };
    alloc::vec![
        deploy(
            "Skadi: EIP-4788 Contract Deployment",
            address!("0B799C86a49DEeb90402691F1041aa3AF2d3C875"),
            &hex!("60618060095f395ff33373fffffffffffffffffffffffffffffffffffffffe14604d57602036146024575f5ffd5b5f35801560495762001fff810690815414603c575f5ffd5b62001fff01545f5260205ff35b5f5ffd5b62001fff42064281555f359062001fff015500"),
        ),
        deploy(
            "Skadi: EIP-2935 Contract Deployment",
            address!("3462413Af4609098e1E27A490f554f260213D685"),
            &hex!("60538060095f395ff33373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500"),
        ),
    ]
}

/// Mantle's Arsia upgrade deposits (mantle-v2's kona `hardforks/src/arsia.rs`, MIT; op-node's
/// `arsia_upgrade_transactions.go`): in Arsia's activation block after its L1 info deposit, the new
/// `L1Block`, `GasPriceOracle` and `OperatorFeeVault` implementations deployed, their proxies pointed
/// at them, and the `GasPriceOracle`'s `setArsia()`; each in Mantle's deposit encoding.
pub fn arsia_upgrade_txs() -> Vec<Bytes> {
    use alloy_primitives::{address, hex};
    use op_alloy_consensus::UpgradeDepositSource;
    let source = |intent: &str| UpgradeDepositSource { intent: alloc::string::String::from(intent) }.source_hash();
    let code = |hex_text: &str| Bytes::from(hex::decode(hex_text.trim()).expect("valid bytecode hex"));
    // `upgradeTo(address)`
    let upgrade_to = |implementation: Address| {
        let mut input = alloc::vec![0x36, 0x59, 0xcf, 0xe6];
        input.extend_from_slice(implementation.into_word().as_slice());
        Bytes::from(input)
    };
    let deposit = |intent: &str, from: Address, to: TxKind, gas_limit: u64, input: Bytes| TxDeposit {
        source_hash: source(intent),
        from,
        to,
        mint: U256::ZERO,
        value: U256::ZERO,
        gas_limit,
        is_system_transaction: false,
        input,
    };
    const L1_BLOCK: Address = address!("4200000000000000000000000000000000000015");
    const GAS_PRICE_ORACLE: Address = address!("420000000000000000000000000000000000000F");
    const OPERATOR_FEE_VAULT: Address = address!("420000000000000000000000000000000000001B");
    [
        deposit(
            "Arsia: L1 Block Deployment",
            address!("4250000000000000000000000000000000000000"),
            TxKind::Create,
            700_000,
            code(include_str!("mantle_bytecode/arsia_l1_block.hex")),
        ),
        deposit(
            "Arsia: Gas Price Oracle Deployment",
            address!("4250000000000000000000000000000000000001"),
            TxKind::Create,
            1_800_000,
            code(include_str!("mantle_bytecode/arsia_gpo.hex")),
        ),
        deposit(
            "Arsia: Operator Fee Vault Deployment",
            address!("4250000000000000000000000000000000000002"),
            TxKind::Create,
            500_000,
            code(include_str!("mantle_bytecode/arsia_ofv.hex")),
        ),
        deposit(
            "Arsia: L1 Block Proxy Update",
            Address::ZERO,
            TxKind::Call(L1_BLOCK),
            50_000,
            upgrade_to(address!("e977b52f42ae5ce38e4300f1a83feac4a7f84700")),
        ),
        deposit(
            "Arsia: Gas Price Oracle Proxy Update",
            Address::ZERO,
            TxKind::Call(GAS_PRICE_ORACLE),
            50_000,
            upgrade_to(address!("d8828b3c2853ec7238b54ad5183906bb9563332e")),
        ),
        deposit(
            "Arsia: Operator Fee Vault Proxy Update",
            Address::ZERO,
            TxKind::Call(OPERATOR_FEE_VAULT),
            50_000,
            upgrade_to(address!("220280fbf8c32d030c314b4839559706ba7f5691")),
        ),
        deposit(
            "Arsia: Gas Price Oracle Set Arsia",
            address!("DeaDDEaDDeAdDeAdDEAdDEaddeAddEAdDEAd0001"),
            TxKind::Call(GAS_PRICE_ORACLE),
            100_000,
            // `setArsia()`
            Bytes::from_static(&[0x8f, 0x01, 0x8a, 0x7b]),
        ),
    ]
    .iter()
    .map(|tx| encode_mantle_deposit(tx, U256::ZERO, None))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{LogData, address, b256, keccak256};

    /// Mantle mainnet: L1 block 23,385,766's version-1 deposit event (log 178, 30 ETH of `BVM_ETH`
    /// moved to its target) is L2 block 85,008,807's deposit `0x77b4…`.
    #[test]
    fn a_mainnet_version_1_deposit() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!("../testdata/mantle/deposit-85008807.json")).unwrap();
        let block_hash: B256 = fixture["l1_block_hash"].as_str().unwrap().parse().unwrap();
        let log = &fixture["logs"][0];
        let index = usize::from_str_radix(log["logIndex"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let topics = log["topics"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().parse().unwrap()).collect();
        let data: Bytes = log["data"].as_str().unwrap().parse().unwrap();
        let log = alloy_primitives::Log {
            address: log["address"].as_str().unwrap().parse().unwrap(),
            data: LogData::new_unchecked(topics, data),
        };
        let encoded = decode_mantle_deposit_event(block_hash, index, &log).unwrap();
        let expected: B256 = fixture["l2_deposits"][0].as_str().unwrap().parse().unwrap();
        assert_eq!(keccak256(&encoded), expected);
        let (_, eth_value, eth_tx_value) = decode_mantle_deposit(&encoded).unwrap();
        assert_eq!(eth_value, U256::from(30_000_000_000_000_000_000u128));
        assert_eq!(eth_tx_value, Some(eth_value));
    }

    /// Mantle mainnet block 103,946,148's L1 info deposit, rebuilt from OP's Jovian form.
    #[test]
    fn arsias_l1_info_deposit() {
        let t: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/mantle/l1-info-103946148.json")).unwrap();
        let field = |k: &str| t[k].as_str().unwrap();
        let mut input: Vec<u8> = field("input").parse::<Bytes>().unwrap().to_vec();
        assert_eq!(input[..4], ARSIA_L1_INFO_SELECTOR);
        input[..4].copy_from_slice(&[0x3d, 0xb6, 0xbe, 0x2b]); // Jovian's
        let tx = TxDeposit {
            source_hash: field("sourceHash").parse().unwrap(),
            from: field("from").parse().unwrap(),
            to: TxKind::Call(field("to").parse().unwrap()),
            mint: U256::ZERO,
            value: U256::ZERO,
            gas_limit: u64::from_str_radix(field("gas").trim_start_matches("0x"), 16).unwrap(),
            is_system_transaction: false,
            input: Bytes::from(input),
        };
        let mut op = Vec::new();
        alloy_eips::Encodable2718::encode_2718(
            &op_alloy_consensus::OpTxEnvelope::Deposit(alloy_primitives::Sealed::new(tx)),
            &mut op,
        );
        let mantle = mantle_l1_info_tx(&op, true).unwrap();
        assert_eq!(keccak256(&mantle), field("hash").parse::<B256>().unwrap());
    }

    /// The chain's Arsia L1 info reads as Jovian's (a block's L1 origin, the system config).
    #[test]
    fn arsias_l1_info_decodes() {
        let t: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/mantle/l1-info-103946148.json")).unwrap();
        let input: Bytes = t["input"].as_str().unwrap().parse().unwrap();
        let info = crate::L1BlockInfoTx::decode_calldata(&input).unwrap();
        let crate::L1BlockInfoTx::Jovian(jovian) = &info else { panic!("{info:?}") };
        // the payload is Jovian's: OP's encoding of it differs in the selector alone
        let mut jovian_input = input.to_vec();
        jovian_input[..4].copy_from_slice(&crate::L1BlockInfoJovian::L1_INFO_TX_SELECTOR);
        assert_eq!(jovian.encode_calldata().as_ref(), jovian_input.as_slice());
    }

    /// Mantle's base fee update (kind 4) is dropped; its kinds 5–8 become OP's 4–7.
    #[test]
    fn config_update_kinds() {
        let system_config = address!("427ea0710fa5252057f0d88274f7aeb308386caf");
        let topic = |kind: u64| B256::from(U256::from(kind));
        let log = |address, kind| alloy_primitives::Log {
            address,
            data: LogData::new_unchecked(vec![B256::repeat_byte(1), B256::ZERO, topic(kind)], Bytes::new()),
        };
        let receipt = alloy_consensus::Receipt {
            status: true.into(),
            cumulative_gas_used: 0,
            logs: vec![log(system_config, 4), log(system_config, 5), log(system_config, 8), log(system_config, 1), log(Address::ZERO, 5)],
        };
        let out = op_config_receipts(&[receipt], system_config);
        let kinds: Vec<(Address, B256)> = out[0].logs.iter().map(|l| (l.address, l.topics()[2])).collect();
        assert_eq!(
            kinds,
            vec![(system_config, topic(4)), (system_config, topic(7)), (system_config, topic(1)), (Address::ZERO, topic(5))]
        );
    }

    #[test]
    fn round_trips() {
        let tx = TxDeposit {
            source_hash: b256!("1111111111111111111111111111111111111111111111111111111111111111"),
            from: address!("2222222222222222222222222222222222222222"),
            to: TxKind::Call(address!("3333333333333333333333333333333333333333")),
            mint: U256::from(5),
            value: U256::from(7),
            gas_limit: 100_000,
            is_system_transaction: false,
            input: Bytes::from_static(&[1, 2]),
        };
        for (eth_value, eth_tx_value) in [(U256::ZERO, None), (U256::from(9), Some(U256::from(3)))] {
            let encoded = encode_mantle_deposit(&tx, eth_value, eth_tx_value);
            assert_eq!(decode_mantle_deposit(&encoded).unwrap(), (tx.clone(), eth_value, eth_tx_value));
        }
        let mut op = Vec::new();
        alloy_eips::Encodable2718::encode_2718(&op_alloy_consensus::OpTxEnvelope::Deposit(alloy_primitives::Sealed::new(tx.clone())), &mut op);
        assert_eq!(remantle(&op).unwrap(), encode_mantle_deposit(&tx, U256::ZERO, None));
    }

    /// Skadi's bundle is the activation blocks' two upgrade deposits (mainnet 84,073,844 and Mantle
    /// Sepolia 25,552,264 carry the same two).
    #[test]
    fn skadi_upgrade_deposits_match_the_chain() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/mantle/skadi-upgrade-84073844.json")).unwrap();
        let expected: Vec<B256> = fixture["upgrade_deposits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().parse().unwrap())
            .collect();
        let ours: Vec<B256> = skadi_upgrade_txs().iter().map(keccak256).collect();
        assert_eq!(ours, expected);
    }

    /// The bundle is Arsia's activation block's (94,355,444) seven upgrade deposits.
    #[test]
    fn arsia_upgrade_deposits_match_the_chain() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/mantle/arsia-upgrade-94355444.json")).unwrap();
        let expected: Vec<B256> = fixture["upgrade_deposits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().parse().unwrap())
            .collect();
        let ours: Vec<B256> = arsia_upgrade_txs().iter().map(keccak256).collect();
        assert_eq!(ours, expected);
    }
}
