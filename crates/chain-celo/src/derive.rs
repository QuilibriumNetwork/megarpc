//! Celo's derivation from L1: kona (chain-op's driver) with what Celo adds to it
//! ([`extensions`]):
//!
//! - the alt-DA layer, megarpc's EigenDA resolver (`crates/eigenda`), reading L1 through kona's
//!   own L1 source;
//! - Espresso's batch authentication ([`crate::node::spec::batch_auth`]; kona's `batch_auth`
//!   source, from celo-kona's, MIT);
//! - CGTv2's L1-triggered upgrade group ([`CgtV2`], celo-kona's `cgt_v2.rs`, MIT), the group itself
//!   being celo-alloy's.

use std::path::PathBuf;
use std::sync::Arc;

use alloy_consensus::Receipt;
use alloy_eips::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, U256, b256};
use alloy_provider::{Provider, RootProvider};
use celo_alloy_consensus::cgt_v2_group::{CgtV2UpgradeGroup, cgt_v2_params};
use kona_derive::{AltDaOutcome, AltDaResolver, DeriveExtensions, TriggeredUpgrade};
use megarpc_chain_op::driver::L1Source;
use megarpc_eigenda::{Config, EigenDa, L1Reader, Outcome};

/// L1 reads for the resolver over kona's L1: the co-deployed Ethereum node or an L1 RPC.
#[derive(Debug, Clone)]
pub struct KonaL1(RootProvider);

impl KonaL1 {
    pub fn new(source: &L1Source) -> Self {
        Self(match source {
            L1Source::Node(rpc) => rpc.provider(),
            L1Source::Rpc(url) => RootProvider::new_http(url.clone()),
        })
    }
}

#[async_trait::async_trait]
impl L1Reader for KonaL1 {
    /// `eth_call` with no gas field, so the L1 node's call gas cap applies.
    async fn call(&self, to: Address, data: Bytes, block: Option<u64>) -> Result<Bytes, String> {
        let block = block.map_or_else(|| serde_json::json!("latest"), |b| serde_json::json!(format!("{b:#x}")));
        let call = serde_json::json!({ "to": to, "data": data });
        self.0.raw_request::<_, Bytes>("eth_call".into(), (call, block)).await.map_err(|e| e.to_string())
    }

    async fn block_number(&self) -> Result<u64, String> {
        self.0.get_block_number().await.map_err(|e| e.to_string())
    }
}

/// Celo's alt-DA layer for kona.
#[derive(Debug)]
pub struct CeloAltDa(EigenDa);

impl CeloAltDa {
    /// Celo mainnet's EigenDA, keeping its payloads and the SRS under `cache_dir`.
    pub fn mainnet(l1: &L1Source, cache_dir: PathBuf) -> eyre::Result<Self> {
        Ok(Self(EigenDa::new(Config::celo_mainnet(Some(cache_dir)), Arc::new(KonaL1::new(l1)))?))
    }

    /// Celo Sepolia's EigenDA (EigenDA's Sepolia network, with Celo's hosted proxy for payloads the
    /// relay no longer holds), keeping its payloads and the SRS under `cache_dir`. `l1` reads
    /// Ethereum Sepolia.
    pub fn sepolia(l1: &L1Source, cache_dir: PathBuf) -> eyre::Result<Self> {
        Ok(Self(EigenDa::new(Config::celo_sepolia(Some(cache_dir)), Arc::new(KonaL1::new(l1)))?))
    }
}

#[async_trait::async_trait]
impl AltDaResolver for CeloAltDa {
    async fn resolve(&self, data: &Bytes, inclusion_block: u64) -> AltDaOutcome {
        match self.0.resolve(data, inclusion_block).await {
            Outcome::Data(batch) => AltDaOutcome::Data(batch),
            Outcome::Skip => AltDaOutcome::Skip,
            Outcome::Drop(reason) => {
                tracing::warn!(inclusion_block, reason, "an EigenDA commitment is dropped");
                AltDaOutcome::Skip
            }
            Outcome::Retry(why) => {
                tracing::debug!(inclusion_block, %why, "an EigenDA commitment isn't resolved yet");
                AltDaOutcome::Retry(why)
            }
            Outcome::Halt(why) => AltDaOutcome::Halt(why),
        }
    }
}

/// `keccak256("EscrowSeeded(address,uint256)")`: Celo's gas bridge seeded the portal's escrow.
const ESCROW_SEEDED: B256 = b256!("72912711e0dfcb1e457e32744afaae70f87ec629dbcd99f031d2f993c3a875fe");
/// `keccak256("CgtV2RetryRequested(bytes32,uint256)")`: a retry of the pinned bundle.
const RETRY_REQUESTED: B256 = b256!("6d93e9ece09f410b7248e3842e125e8a651ee10ed28ccb2d1c866d2e9616497c");

/// The event that starts a CGTv2 attempt, with the migrated amount it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trigger {
    /// The bridge's `EscrowSeeded` naming the portal: the first attempt.
    Initial(U256),
    /// `CgtV2RetryRequested` naming the pinned bundle's hash.
    Retry(U256),
}

/// Finds the event that starts a CGTv2 attempt in an origin's receipts: the first, in log order
/// over the successful receipts, that is the bridge's `EscrowSeeded` naming the portal or a retry
/// naming the pinned bundle hash (an unset or zero pin matches none). A malformed event of either
/// kind before it, or any pre-Byzantium receipt, is an error.
fn cgt_v2_trigger(
    receipts: &[Receipt],
    bridge: Address,
    portal: Address,
    pinned_bundle_hash: Option<B256>,
    origin: B256,
) -> Result<Option<Trigger>, &'static str> {
    if receipts.iter().any(|r| !matches!(r.status, alloy_consensus::Eip658Value::Eip658(_))) {
        return Err("CGTv2 origin receipt has noncanonical poststate");
    }
    let pinned = pinned_bundle_hash.filter(|hash| !hash.is_zero());
    for receipt in receipts.iter().filter(|r| r.status.as_eip658() == Some(true)) {
        for log in receipt.logs.iter().filter(|log| log.address == bridge) {
            let topics = log.topics();
            let well_formed = topics.len() == 2 && log.data.data.len() == 32;
            match topics.first() {
                Some(&ESCROW_SEEDED) => {
                    if !well_formed {
                        return Err("malformed CGTv2 EscrowSeeded event");
                    }
                    if topics[1] == portal.into_word() {
                        return Ok(Some(Trigger::Initial(U256::from_be_slice(&log.data.data))));
                    }
                }
                Some(&RETRY_REQUESTED) => {
                    if !well_formed {
                        return Err("malformed CGTv2 retry event");
                    }
                    if pinned == Some(topics[1]) {
                        return Ok(Some(Trigger::Retry(U256::from_be_slice(&log.data.data))));
                    }
                    tracing::warn!(?origin, requested = ?topics[1], ?pinned_bundle_hash, "skipping a CGTv2 retry request for an unrecognized bundle");
                }
                _ => {}
            }
        }
    }
    Ok(None)
}

/// CGTv2's L1-triggered upgrade group for kona.
#[derive(Debug, Clone, Copy)]
pub struct CgtV2 {
    chain_id: u64,
    /// The portal (the rollup's deposit contract) the initial event names.
    portal: Address,
}

impl CgtV2 {
    pub const fn new(chain_id: u64, portal: Address) -> Self {
        Self { chain_id, portal }
    }
}

impl TriggeredUpgrade for CgtV2 {
    fn configured(&self) -> bool {
        cgt_v2_params(self.chain_id).is_ok()
    }

    fn trigger(&self, receipts: &[Receipt], origin: B256) -> Result<Option<U256>, String> {
        let params = cgt_v2_params(self.chain_id).map_err(|e| e.to_string())?;
        match cgt_v2_trigger(receipts, params.celo_gas_bridge_l1, self.portal, params.retry_bundle_hash, origin)? {
            None => Ok(None),
            Some(Trigger::Initial(amount)) => Ok(Some(amount)),
            Some(Trigger::Retry(amount)) => {
                let local = CgtV2UpgradeGroup::bundle_hash(self.chain_id).map_err(|e| e.to_string())?;
                if Some(local) != params.retry_bundle_hash {
                    return Err("local CGTv2 retry artifact does not match protocol hash".into());
                }
                Ok(Some(amount))
            }
        }
    }

    fn deposits(&self, amount: U256) -> Result<Vec<Bytes>, String> {
        let group = CgtV2UpgradeGroup::deposits(self.chain_id, amount).map_err(|e| e.to_string())?;
        Ok(group.into_iter().map(|tx| Bytes::from(op_alloy::consensus::OpTxEnvelope::Deposit(alloy_primitives::Sealed::new(tx)).encoded_2718())).collect())
    }

    fn gas_limit(&self) -> Result<u64, String> {
        CgtV2UpgradeGroup::gas_limit(self.chain_id).map_err(|e| e.to_string())
    }

    fn is_activation(&self, tx: &op_alloy::consensus::OpTxEnvelope) -> bool {
        CgtV2UpgradeGroup::is_activation_transaction(tx)
    }
}

/// What Celo adds to kona's derivation: EigenDA (keeping its payloads and the SRS under
/// `eigenda_dir`), Espresso's batch authentication and CGTv2.
pub fn extensions(
    rollup: &kona_genesis::RollupConfig,
    l1: &L1Source,
    eigenda_dir: PathBuf,
) -> eyre::Result<DeriveExtensions> {
    let chain_id = rollup.l2_chain_id.id();
    let alt_da: Arc<dyn AltDaResolver> = match chain_id {
        crate::chainspec::CELO_MAINNET => Arc::new(CeloAltDa::mainnet(l1, eigenda_dir)?),
        crate::chainspec::CELO_SEPOLIA => Arc::new(CeloAltDa::sepolia(l1, eigenda_dir)?),
        _ => eyre::bail!("no EigenDA network for Celo chain {chain_id}"),
    };
    Ok(DeriveExtensions {
        alt_da: Some(alt_da),
        batch_auth: crate::node::spec::batch_auth(chain_id)?,
        upgrade: Some(Arc::new(CgtV2::new(chain_id, rollup.deposit_contract_address))),
        mantle_da: None,
    })
}

/// The block methods of kona's view of the node, without Celo's CIP-64 transactions (which OP's
/// RPC types can't parse): kona reads a block's header and L1 info from them, and its readers of a
/// whole transaction list check the header's transactions root (kona-protocol's `is_complete`),
/// failing closed on these blocks. `source` serves the full blocks.
pub fn kona_block_view(
    module: &mut jsonrpsee::RpcModule<()>,
    source: jsonrpsee::RpcModule<()>,
) -> eyre::Result<()> {
    use jsonrpsee::core::params::ArrayParams;
    use jsonrpsee::types::ErrorObjectOwned;
    use serde_json::Value;

    for method in ["eth_getBlockByNumber", "eth_getBlockByHash"] {
        module.remove_method(method);
        let source = source.clone();
        module.register_async_method(method, move |params, _, _| {
            let source = source.clone();
            async move {
                let internal = |e: &dyn std::fmt::Display| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>);
                let (block, full): (Value, Value) = params.parse()?;
                let mut args = ArrayParams::new();
                args.insert(block).map_err(|e| internal(&e))?;
                args.insert(full).map_err(|e| internal(&e))?;
                let mut result: Value = source.call(method, args).await.map_err(|e| internal(&e))?;
                if let Some(txs) = result.get_mut("transactions").and_then(Value::as_array_mut) {
                    txs.retain(|tx| tx.get("type").and_then(Value::as_str) != Some("0x7b"));
                }
                Ok::<_, ErrorObjectOwned>(result)
            }
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Eip658Value;
    use alloy_eips::BlockNumHash;
    use alloy_primitives::{Log, LogData};
    use kona_protocol::L2BlockInfo;

    fn escrow(bridge: Address, portal: Address, amount: U256) -> Receipt {
        Receipt {
            status: Eip658Value::Eip658(true),
            logs: vec![Log {
                address: bridge,
                data: LogData::new_unchecked(vec![ESCROW_SEEDED, portal.into_word()], amount.to_be_bytes::<32>().to_vec().into()),
            }],
            ..Default::default()
        }
    }

    /// celo-kona's receipt-scan vectors, which op-node runs too (the file's keccak is pinned in both).
    #[test]
    fn cgt_v2_receipt_scan_vectors() {
        const VECTORS: &str = include_str!("../tests/fixtures/cgtv2-receipt-scan.json");
        assert_eq!(
            alloy_primitives::keccak256(VECTORS),
            b256!("f281a29ec2c2c611320df3795a5ee879418d6d0f9fba549845c127764a99a4a4"),
        );
        let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
        let bridge: Address = text(&vectors["bridge"]).parse().unwrap();
        let portal: Address = text(&vectors["portal"]).parse().unwrap();
        let pinned_hash: B256 = text(&vectors["pinnedHash"]).parse().unwrap();
        let cases = vectors["cases"].as_array().unwrap();
        assert!(!cases.is_empty());
        let mut failures = Vec::new();
        for case in cases {
            let name = text(&case["name"]);
            let receipts: Vec<Receipt> = case["receipts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|receipt| Receipt {
                    status: Eip658Value::Eip658(receipt["success"].as_bool().unwrap()),
                    logs: receipt["logs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|log| Log {
                            address: text(&log["address"]).parse().unwrap(),
                            data: LogData::new_unchecked(
                                log["topics"].as_array().unwrap().iter().map(|t| text(t).parse().unwrap()).collect(),
                                text(&log["data"]).parse().unwrap(),
                            ),
                        })
                        .collect(),
                    ..Default::default()
                })
                .collect();
            let pin = case["pinned"].as_bool().unwrap().then_some(pinned_hash);
            let got = cgt_v2_trigger(&receipts, bridge, portal, pin, B256::ZERO);
            let expect = &case["expect"];
            let amount = || text(&expect["amount"]).parse::<U256>().unwrap();
            let matches = match expect["kind"].as_str().unwrap() {
                "none" => got == Ok(None),
                "escrow" => got == Ok(Some(Trigger::Initial(amount()))),
                "retry" => got == Ok(Some(Trigger::Retry(amount()))),
                "error" => got.is_err_and(|msg| msg.contains(&text(&expect["message"]))),
                kind => panic!("{name}: unknown expect kind {kind}"),
            };
            if !matches {
                failures.push(format!("{name}: expected {expect}, got {got:?}"));
            }
        }
        assert!(failures.is_empty(), "failing cases:\n{}", failures.join("\n"));
    }

    #[test]
    fn cgt_v2_poststate_receipt_is_rejected_anywhere() {
        let (bridge, portal) = (Address::with_last_byte(0xcc), Address::with_last_byte(0x44));
        let valid = escrow(bridge, portal, U256::from(600));
        let poststate = Receipt { status: Eip658Value::PostState(B256::ZERO), ..Default::default() };
        for receipts in [[valid.clone(), poststate.clone()], [poststate, valid]] {
            assert!(cgt_v2_trigger(&receipts, bridge, portal, None, B256::ZERO).is_err());
        }
    }

    /// The trigger on the fixture chain (1337, celo-alloy's synthetic CGTv2 profile): only the first
    /// block of the event's origin, the group appended after the other deposits with its gas, and
    /// the system config recovered from the activation block without it.
    #[tokio::test]
    async fn cgt_v2_activation_on_the_fixture_chain() {
        let portal = Address::with_last_byte(0x44);
        let bridge = cgt_v2_params(1337).unwrap().celo_gas_bridge_l1;
        let parent_hash = B256::with_last_byte(1);
        let header = alloy_consensus::Header { parent_hash, number: 11, ..Default::default() };
        let epoch = BlockNumHash::new(11, header.hash_slow());
        let mut provider = kona_derive::test_utils::TestChainProvider::default();
        provider.headers.push((epoch.hash, header));
        provider.receipts.push((epoch.hash, vec![escrow(bridge, portal, U256::from(600))]));
        let upgrade = CgtV2::new(1337, portal);
        let mut parent = L2BlockInfo { l1_origin: BlockNumHash::new(10, parent_hash), ..Default::default() };
        let amount = kona_derive::triggered_amount(&mut provider, &upgrade, parent, epoch).await.unwrap();
        assert_eq!(amount, Some(U256::from(600)));
        // the next epoch's other blocks aren't activation blocks
        parent.l1_origin = epoch;
        assert_eq!(kona_derive::triggered_amount(&mut provider, &upgrade, parent, epoch).await.unwrap(), None);
        // a gap in the origins is an error
        parent.l1_origin = BlockNumHash::new(9, parent_hash);
        assert!(kona_derive::triggered_amount(&mut provider, &upgrade, parent, epoch).await.is_err());

        let earlier = vec![Bytes::from_static(b"info"), Bytes::from_static(b"deposit")];
        let mut attributes = op_alloy::rpc_types_engine::OpPayloadAttributes {
            transactions: Some(earlier.clone()),
            gas_limit: Some(30_000_000),
            ..Default::default()
        };
        kona_derive::append_group(&upgrade, U256::from(600), &mut attributes).unwrap();
        let txs = attributes.transactions.clone().unwrap();
        assert_eq!(&txs[..2], earlier.as_slice());
        let group: Vec<Bytes> = CgtV2UpgradeGroup::deposits(1337, U256::from(600))
            .unwrap()
            .into_iter()
            .map(|tx| Bytes::from(op_alloy::consensus::OpTxEnvelope::Deposit(alloy_primitives::Sealed::new(tx)).encoded_2718()))
            .collect();
        assert_eq!(&txs[2..], group.as_slice());
        assert_eq!(attributes.gas_limit, Some(70_600_000));
        assert_eq!(attributes.no_tx_pool, Some(true));
        // an amount the reserve can't be seeded with fails the attributes
        let mut overflow = op_alloy::rpc_types_engine::OpPayloadAttributes { gas_limit: Some(u64::MAX), ..Default::default() };
        assert!(kona_derive::append_group(&upgrade, U256::from(600), &mut overflow).is_err());

        let block = op_alloy::consensus::OpBlock {
            header: alloy_consensus::Header { number: 12, ..Default::default() },
            body: alloy_consensus::BlockBody {
                transactions: txs[2..]
                    .iter()
                    .map(|tx| <op_alloy::consensus::OpTxEnvelope as alloy_eips::Decodable2718>::decode_2718_exact(tx).unwrap())
                    .collect(),
                ..Default::default()
            },
        };
        let mut config = kona_genesis::SystemConfig { gas_limit: 70_600_000, ..Default::default() };
        kona_derive::recover_system_config(&mut config, &block, 0, Some(&upgrade)).unwrap();
        assert_eq!(config.gas_limit, 30_000_000);
        // the genesis block is never an activation block
        let mut genesis = kona_genesis::SystemConfig { gas_limit: 70_600_000, ..Default::default() };
        kona_derive::recover_system_config(&mut genesis, &block, 12, Some(&upgrade)).unwrap();
        assert_eq!(genesis.gas_limit, 70_600_000);
    }

    /// Mainnet's CGTv2 bridge is a placeholder and its bundle unconfigured: nothing triggers.
    #[test]
    fn mainnet_cgt_v2_is_not_scheduled() {
        let upgrade = CgtV2::new(crate::chainspec::CELO_MAINNET, Address::with_last_byte(0x44));
        assert!(upgrade.configured());
        assert!(upgrade.gas_limit().is_err());
        assert_eq!(crate::node::spec::batch_auth(crate::chainspec::CELO_MAINNET).unwrap(), None);
        assert!(crate::node::spec::batch_auth(crate::node::spec::CELO_CHAOS).unwrap().is_some());
    }

    #[tokio::test]
    async fn konas_view_leaves_cip64_out() {
        let mut source = jsonrpsee::RpcModule::new(());
        for method in ["eth_getBlockByNumber", "eth_getBlockByHash"] {
            source
                .register_method(method, |_, _, _| {
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(serde_json::json!({
                        "number": "0x1",
                        "transactions": [{"type": "0x7e"}, {"type": "0x7b"}, {"type": "0x2"}],
                    }))
                })
                .unwrap();
        }
        let mut view = source.clone();
        kona_block_view(&mut view, source).unwrap();
        let rpc = megarpc_node_core::InProcessRpc::new(view);
        let block: serde_json::Value =
            rpc.provider().raw_request("eth_getBlockByNumber".into(), ("0x1", true)).await.unwrap();
        let types: Vec<&str> = block["transactions"].as_array().unwrap().iter().map(|t| t["type"].as_str().unwrap()).collect();
        assert_eq!(types, ["0x7e", "0x2"]);
    }
}
