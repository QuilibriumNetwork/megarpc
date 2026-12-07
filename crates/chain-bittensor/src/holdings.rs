//! Bittensor holdings, read from the node's state at the store's head (the last finalized block
//! the follower applied, so holdings and activity agree): what wallets show, as the runtime keeps
//! it, with nothing copied into the store.
//!
//! - TAO (`native`): the account's free and reserved balance (`System::Account`); stake is alpha.
//! - Alpha (`alpha:<netuid>/<hotkey>`): what the coldkey has staked through each hotkey on each
//!   subnet, as the runtime's `StakeInfoRuntimeApi` computes it from its share pools. Emissions
//!   change it every epoch without touching the coldkey's own storage, so it is never stored.
//!   Its asset info is the subnet's name and token symbol, as the runtime's
//!   `SubnetInfoRuntimeApi` reports them, in alpha's nine decimals.

use alloy_primitives::{B256, U256};
use megarpc_store::{HoldingsStore, StateHoldings, StoreError};
use megarpc_types::{AccountId, AssetId, AssetInfo, Holding};
use parity_scale_codec::{Compact, Decode, Encode};
use sc_client_api::StorageProvider;
use sp_api::ProvideRuntimeApi;
use sp_core::H256;
use sp_runtime::AccountId32;
use sp_storage::StorageKey;
use subtensor_custom_rpc_runtime_api::{StakeInfoRuntimeApi, SubnetInfoRuntimeApi};

use crate::node::client::FullClient;
use crate::node::tap::storage_key;
use crate::node::{Handles, HandlesCell};

type AccountInfo = frame_system::AccountInfo<
    subtensor_runtime_common::Nonce,
    pallet_balances::AccountData<subtensor_runtime_common::Balance>,
>;

/// `pallet_subtensor`'s `StakeInfo` (frozen: its fields are private, so its encoding is read).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct StakeInfo {
    pub hotkey: [u8; 32],
    pub coldkey: [u8; 32],
    pub netuid: Compact<u16>,
    pub stake: Compact<u64>,
    pub locked: Compact<u64>,
    pub emission: Compact<u64>,
    pub tao_emission: Compact<u64>,
    pub drain: Compact<u64>,
    pub is_registered: bool,
}

/// The first fields of `pallet_subtensor`'s `DynamicInfo` (frozen, as `StakeInfo` is), which
/// name the subnet; the rest of its encoding isn't read.
#[derive(Clone, Debug, PartialEq, Eq, Decode)]
pub struct SubnetHead {
    pub netuid: Compact<u16>,
    pub owner_hotkey: [u8; 32],
    pub owner_coldkey: [u8; 32],
    pub subnet_name: Vec<Compact<u8>>,
    pub token_symbol: Vec<Compact<u8>>,
}

/// Alpha's decimals (rao).
pub const ALPHA_DECIMALS: u8 = 9;

pub struct BittensorHoldings {
    node: HandlesCell,
}

impl BittensorHoldings {
    pub fn new(node: HandlesCell) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self { node })
    }

    /// The node, and the store's head to read it at.
    fn at(&self, store: &HoldingsStore) -> megarpc_store::Result<Option<(Handles, H256)>> {
        let Some(head) = store.sync_state()? else { return Ok(None) };
        let node = self.node.get().ok_or_else(|| StoreError::Invalid("the Bittensor node is restarting".to_owned()))?;
        Ok(Some((node, H256(head.last_hash.0))))
    }
}

fn account32(account: &AccountId) -> Option<AccountId32> {
    <[u8; 32]>::try_from(account.as_bytes()).ok().map(AccountId32::new)
}

fn unavailable(what: &str, e: impl std::fmt::Display) -> StoreError {
    StoreError::Invalid(format!("reading {what} from the Bittensor node: {e}"))
}

/// The account's free and reserved TAO.
pub fn tao(client: &FullClient, at: H256, account: &AccountId32) -> megarpc_store::Result<u64> {
    let raw: &[u8] = account.as_ref();
    let key = [storage_key("System", "Account"), sp_core::blake2_128(raw).to_vec(), raw.to_vec()].concat();
    let Some(data) = client.storage(at, &StorageKey(key)).map_err(|e| unavailable("an account", e))? else {
        return Ok(0);
    };
    let info = AccountInfo::decode(&mut &data.0[..]).map_err(|e| unavailable("an account", e))?;
    Ok(u64::from(info.data.free).saturating_add(u64::from(info.data.reserved)))
}

/// The coldkey's stake on every subnet, through every hotkey.
pub fn stakes(client: &FullClient, at: H256, coldkey: &AccountId32) -> megarpc_store::Result<Vec<StakeInfo>> {
    let infos =
        client.runtime_api().get_stake_info_for_coldkey(at, coldkey.clone()).map_err(|e| unavailable("stake", e))?;
    infos.iter().map(|i| StakeInfo::decode(&mut &i.encode()[..]).map_err(|e| unavailable("stake", e))).collect()
}

/// A subnet's name and token symbol, if it exists.
pub fn subnet(client: &FullClient, at: H256, netuid: u16) -> megarpc_store::Result<Option<SubnetHead>> {
    let info = client.runtime_api().get_dynamic_info(at, netuid.into()).map_err(|e| unavailable("a subnet", e))?;
    info.map(|i| SubnetHead::decode(&mut &i.encode()[..]).map_err(|e| unavailable("a subnet", e))).transpose()
}

fn text(chars: &[Compact<u8>]) -> String {
    String::from_utf8_lossy(&chars.iter().map(|c| c.0).collect::<Vec<u8>>()).into_owned()
}

impl StateHoldings for BittensorHoldings {
    fn asset_info(&self, store: &HoldingsStore, asset: &AssetId) -> megarpc_store::Result<Option<AssetInfo>> {
        let AssetId::Alpha { netuid, .. } = asset else { return Ok(None) };
        let Some((node, at)) = self.at(store)? else { return Ok(None) };
        Ok(subnet(&node.client, at, *netuid)?.map(|s| AssetInfo {
            name: text(&s.subnet_name),
            symbol: text(&s.token_symbol),
            decimals: ALPHA_DECIMALS,
        }))
    }

    fn holdings(&self, store: &HoldingsStore, account: &AccountId) -> megarpc_store::Result<Vec<Holding>> {
        let (Some((node, at)), Some(who)) = (self.at(store)?, account32(account)) else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        let native = tao(&node.client, at, &who)?;
        if native > 0 {
            out.push(Holding { asset: AssetId::Native, amount: U256::from(native) });
        }
        for s in stakes(&node.client, at, &who)? {
            if s.stake.0 > 0 {
                out.push(Holding {
                    asset: AssetId::Alpha { netuid: s.netuid.0, hotkey: B256::from(s.hotkey) },
                    amount: U256::from(s.stake.0),
                });
            }
        }
        Ok(out)
    }

    fn balance(
        &self,
        store: &HoldingsStore,
        account: &AccountId,
        asset: &AssetId,
    ) -> megarpc_store::Result<Option<U256>> {
        if !matches!(asset, AssetId::Native | AssetId::Alpha { .. }) {
            return Ok(None);
        }
        let (Some((node, at)), Some(who)) = (self.at(store)?, account32(account)) else {
            return Ok(Some(U256::ZERO));
        };
        let amount = match asset {
            AssetId::Native => tao(&node.client, at, &who)?,
            AssetId::Alpha { netuid, hotkey } => stakes(&node.client, at, &who)?
                .iter()
                .find(|s| s.netuid.0 == *netuid && s.hotkey == hotkey.0)
                .map_or(0, |s| s.stake.0),
            _ => unreachable!("checked above"),
        };
        Ok(Some(U256::from(amount)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pallet_subtensor::rpc_info::dynamic_info::DynamicInfo;

    /// `SubnetInfoRuntimeApi_get_dynamic_info` as opentensor's public finney node answered it
    /// (2026-11-26): the runtime's own type decodes the whole answer, and the head megarpc reads
    /// is its first fields.
    #[test]
    fn subnet_names_and_symbols_decode_from_finneys_answers() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!("testdata/dynamic-info.json")).unwrap();
        for (netuid, answer) in fixture["subnets"].as_object().unwrap() {
            let bytes = hex::decode(answer.as_str().unwrap().trim_start_matches("0x")).unwrap();
            let mut full = &bytes[..];
            let info = Option::<DynamicInfo<AccountId32>>::decode(&mut full).unwrap().unwrap();
            assert!(full.is_empty(), "subnet {netuid}: the runtime's type left bytes over");
            let head = SubnetHead::decode(&mut &info.encode()[..]).unwrap();
            assert_eq!(head.netuid.0.to_string(), *netuid);
            let (name, symbol) = (text(&head.subnet_name), text(&head.token_symbol));
            assert!(!symbol.is_empty(), "subnet {netuid}");
            assert!(!name.contains('\u{fffd}') && !symbol.contains('\u{fffd}'), "{name:?} {symbol:?}");
            eprintln!("subnet {netuid}: {name:?} {symbol:?}");
        }
    }
}
