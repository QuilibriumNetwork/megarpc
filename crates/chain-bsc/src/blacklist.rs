//! Nano's blacklist (reth-bsc v0.1.4-hotfix's `evm/blacklist.rs`, MIT): the accounts of the October
//! 2022 bridge exploit, which may neither send nor receive a transaction.

use alloy_primitives::{Address, address};

pub const NANO_BLACKLIST: [Address; 3] = [
    address!("0x489A8756C18C0b8B24EC2a2b9FF3D4d447F79BEc"),
    address!("0xFd6042Df3D74ce9959922FeC559d7995F3933c55"),
    // (upstream's test account)
    address!("0xdb789Eb5BDb4E559beD199B8b82dED94e1d056C9"),
];

/// Whether a transaction from `from` to `to` involves a blacklisted account.
pub fn blocks(from: Address, to: Option<Address>) -> bool {
    NANO_BLACKLIST.contains(&from) || to.is_some_and(|to| NANO_BLACKLIST.contains(&to))
}
