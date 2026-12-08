use std::collections::BTreeMap;

use alloy_primitives::{Address, I256, U256};
use megarpc_types::{BalanceDelta, ChainId, TokenType, Transfer};

/// The net balance change per (owner, asset) for a block's transfers, one
/// delta per key, ordered deterministically. Mints and burns only change
/// the other side (see [`Transfer::debits_sender`]). `native` seeds
/// native-currency changes made outside transfers (fees, rewards); pass
/// `None` to leave native balances out entirely.
pub fn compute_deltas(
    chain_id: ChainId,
    block_number: u64,
    transfers: &[Transfer],
    native: Option<&BTreeMap<Address, I256>>,
) -> Vec<BalanceDelta> {
    type Key = (Address, Address, Option<U256>, TokenType);
    let mut deltas: BTreeMap<Key, I256> = BTreeMap::new();

    if let Some(native) = native {
        for (owner, change) in native {
            let delta = deltas.entry((*owner, Address::ZERO, None, TokenType::Native)).or_default();
            *delta = delta.wrapping_add(*change);
        }
    }
    for t in transfers {
        if t.token_type == TokenType::Native && native.is_none() {
            continue;
        }
        // a Transfer's value is any uint256, so balances are sums mod 2^256: a value of 2^255 or
        // more is a negative I256, and the sums wrap
        let value = I256::from_raw(t.value);
        if t.debits_sender() {
            let delta = deltas.entry((t.from, t.token_address, t.token_id, t.token_type)).or_default();
            *delta = delta.wrapping_sub(value);
        }
        if t.credits_recipient() {
            let delta = deltas.entry((t.to, t.token_address, t.token_id, t.token_type)).or_default();
            *delta = delta.wrapping_add(value);
        }
    }

    deltas
        .into_iter()
        .map(|((owner, token_address, token_id, token_type), delta)| BalanceDelta {
            chain_id,
            owner,
            token_address,
            token_id,
            token_type,
            delta,
            block_number,
        })
        .collect()
}
