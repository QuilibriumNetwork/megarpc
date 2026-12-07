//! JSON for the chain-neutral queries, shared by REST (snake_case keys) and JSON-RPC
//! (camelCase). Chains appear as the APIs always showed them: an EVM chain's number, any other
//! chain's CAIP-2 id. Amounts are decimal strings.

use megarpc_types::{AccountId, AssetId, AssetInfo, BalanceAt, ChainId};
use serde_json::{Map, Value, json};

use crate::encode::{self, dec};
use crate::service::{ActivityPage, Holdings, UtxoPage};

#[derive(Clone, Copy)]
pub(crate) enum Case {
    Snake,
    Camel,
}

impl Case {
    fn key(self, snake: &str) -> String {
        match self {
            Self::Snake => snake.to_owned(),
            Self::Camel => {
                let mut out = String::with_capacity(snake.len());
                let mut upper = false;
                for c in snake.chars() {
                    if c == '_' {
                        upper = true;
                    } else if upper {
                        out.extend(c.to_uppercase());
                        upper = false;
                    } else {
                        out.push(c);
                    }
                }
                out
            }
        }
    }

    fn object<const N: usize>(self, fields: [(&str, Value); N]) -> Value {
        Value::Object(fields.into_iter().map(|(k, v)| (self.key(k), v)).collect::<Map<_, _>>())
    }
}

fn info_fields(case: Case, v: &mut Value, info: &Option<AssetInfo>) {
    if let Some(info) = info {
        v[case.key("name")] = json!(info.name);
        v[case.key("symbol")] = json!(info.symbol);
        v[case.key("decimals")] = json!(info.decimals);
    }
}

pub(crate) fn holdings(case: Case, chain: ChainId, account: &AccountId, h: &Holdings) -> Value {
    let items: Vec<Value> = h
        .holdings
        .iter()
        .map(|a| {
            let mut v = case.object([
                ("asset", json!(encode::asset_str(chain, &a.asset))),
                ("kind", json!(a.asset.kind())),
                ("amount", json!(dec(&a.amount))),
            ]);
            info_fields(case, &mut v, &a.info);
            v
        })
        .collect();
    case.object([
        ("chain_id", json!(chain)),
        ("address", json!(encode::account_str(chain, account))),
        ("block_number", json!(h.block_number)),
        ("holdings", Value::Array(items)),
    ])
}

pub(crate) fn balance(case: Case, chain: ChainId, account: &AccountId, asset: &AssetId, b: &BalanceAt) -> Value {
    case.object([
        ("chain_id", json!(chain)),
        ("address", json!(encode::account_str(chain, account))),
        ("asset", json!(encode::asset_str(chain, asset))),
        ("balance", json!(dec(&b.balance))),
        ("block_number", json!(b.block_number)),
    ])
}

pub(crate) fn utxos(case: Case, chain: ChainId, account: &AccountId, page: &UtxoPage) -> Value {
    let items: Vec<Value> = page
        .utxos
        .iter()
        .map(|u| {
            case.object([
                ("txid", json!(encode::txid(chain, &u.outpoint.txid))),
                ("index", json!(u.outpoint.index)),
                ("value", json!(u.value.to_string())),
                ("height", json!(u.height)),
                ("coinbase", json!(u.coinbase)),
            ])
        })
        .collect();
    case.object([
        ("chain_id", json!(chain)),
        ("address", json!(encode::account_str(chain, account))),
        ("block_number", json!(page.block_number)),
        ("utxos", Value::Array(items)),
        ("next", page.next.map_or(Value::Null, |o| json!(encode::outpoint_str(chain, &o)))),
    ])
}

pub(crate) fn activity(case: Case, chain: ChainId, account: &AccountId, page: &ActivityPage) -> Value {
    let items: Vec<Value> = page
        .entries
        .iter()
        .map(|e| {
            case.object([
                ("block_number", json!(e.block)),
                ("timestamp", json!(e.timestamp)),
                ("txid", json!(encode::txid(chain, &e.activity.txid))),
                ("tx_index", json!(e.activity.tx_index)),
                ("asset", json!(encode::asset_str(chain, &e.activity.asset))),
                ("received", json!(dec(&e.activity.received))),
                ("sent", json!(dec(&e.activity.sent))),
            ])
        })
        .collect();
    case.object([
        ("chain_id", json!(chain)),
        ("address", json!(encode::account_str(chain, account))),
        ("window_seconds", json!(page.window.as_secs())),
        ("since_block", json!(page.since_block)),
        ("activity", Value::Array(items)),
        ("next", page.next.map_or(Value::Null, |(block, tx)| json!(format!("{block}:{tx}")))),
    ])
}

pub(crate) fn owner(case: Case, chain: ChainId, asset: &AssetId, owner: &Option<AccountId>) -> Value {
    case.object([
        ("chain_id", json!(chain)),
        ("asset", json!(encode::asset_str(chain, asset))),
        ("owner", owner.as_ref().map_or(Value::Null, |o| json!(encode::account_str(chain, o)))),
    ])
}

#[cfg(test)]
mod tests {
    use super::Case;

    #[test]
    fn keys_follow_the_transport() {
        assert_eq!(Case::Camel.key("block_number"), "blockNumber");
        assert_eq!(Case::Camel.key("window_seconds"), "windowSeconds");
        assert_eq!(Case::Snake.key("tx_index"), "tx_index");
    }
}
