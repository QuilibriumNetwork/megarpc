//! Fraxtal's irregular state changes (fraxtal-op-geth v1.101701.0-frax-1.3.0's
//! `consensus/misc/{frxusd,fraxtokensproxies,fraxisthmus}`, LGPL-3.0, ported): at the block whose
//! timestamp is exactly a fork's time, before its system calls and transactions, contracts are put
//! behind Fraxtal's proxy.
//!
//! Putting a contract behind the proxy moves its code to its implementation address (its address
//! with the first three bytes `fc c0 d3`), gives it the proxy's code (that of `0xfc…0a`), and sets
//! EIP-1967's admin slot to `0xfc…0a` and implementation slot to the implementation address.
//!
//! - Granite: frxUSD (`0xfc…01`) and sfrxUSD (`0xfc…08`), their implementations' code first patched
//!   with their L1 tokens' addresses at three offsets, and their names and symbols (slots 3 and 4)
//!   set.
//! - Holocene: FXS, FPI, FPIS, sfrxETH, wfrxETH, frxBTC and the four FXB bonds; then fifteen
//!   contracts' code patched and 82 slots set ([`crate::naming`]: tokens renamed).
//! - Isthmus: two oracles.
//!
//! Each change reads the state the ones before it left (a patched contract may have just been
//! moved).

use std::collections::BTreeMap;

use alloy_primitives::{Address, Bytes, U256, address, hex, uint};
use evm2::bytecode::Bytecode;
use evm2::evm::PendingState;
use evm2::evm::AccountInfo;

/// Fraxtal mainnet.
pub const FRAXTAL_MAINNET: u64 = 252;

/// The proxy whose code proxied contracts get, and their admin.
const PROXY: Address = address!("0xfc0000000000000000000000000000000000000a");
/// EIP-1967's admin and implementation slots.
const ADMIN_SLOT: U256 = uint!(0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103_U256);
const IMPLEMENTATION_SLOT: U256 = uint!(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc_U256);

const FRXUSD: Address = address!("0xfc00000000000000000000000000000000000001");
const SFRXUSD: Address = address!("0xfc00000000000000000000000000000000000008");
const FRXUSD_L1: [u8; 20] = hex!("CAcd6fd266aF91b8AeD52aCCc382b4e165586E29");
const SFRXUSD_L1: [u8; 20] = hex!("cf62F905562626CfcDD2261162a51fd02Fc9c5b6");
/// Where the L1 token's address is written into the implementations' code.
const L1_TOKEN_OFFSETS: [usize; 3] = [2137, 6850, 7218];
const FRXUSD_NAME: U256 = uint!(0x4672617820555344000000000000000000000000000000000000000000000010_U256); // Frax USD
const FRXUSD_SYMBOL: U256 = uint!(0x667278555344000000000000000000000000000000000000000000000000000c_U256); // frxUSD
const SFRXUSD_NAME: U256 = uint!(0x5374616b6564204672617820555344000000000000000000000000000000001e_U256); // Staked Frax USD
const SFRXUSD_SYMBOL: U256 = uint!(0x736672785553440000000000000000000000000000000000000000000000000e_U256); // sfrxUSD

/// Holocene's tokens on mainnet.
const HOLOCENE_TOKENS: [Address; 10] = [
    address!("0xfc00000000000000000000000000000000000002"), // FXS
    address!("0xfc00000000000000000000000000000000000003"), // FPI
    address!("0xfc00000000000000000000000000000000000004"), // FPIS
    address!("0xfc00000000000000000000000000000000000005"), // sfrxETH
    address!("0xfc00000000000000000000000000000000000006"), // wfrxETH
    address!("0xfc00000000000000000000000000000000000007"), // frxBTC
    address!("0xacA9A33698cF96413A40A4eB9E87906ff40fC6CA"), // FXB2025
    address!("0x6c9f4E6089c8890AfEE2bcBA364C2712f88fA818"), // FXB2027
    address!("0xF1e2b576aF4C6a7eE966b14C810b772391e92153"), // FXB2029
    address!("0xc38173D34afaEA88Bc482813B3CD267bc8A1EA83"), // FXB2055
];

/// Isthmus's oracles on mainnet.
const ISTHMUS_ORACLES: [Address; 2] =
    [address!("0xf750636e1df115e3b334ed06e5b45c375107fc60"), address!("0x1B680F4385f24420D264D78cab7C58365ED3F1FF")];

/// The forks whose activation block migrates state, by time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MigrationTimes {
    pub granite: Option<u64>,
    pub holocene: Option<u64>,
    pub isthmus: Option<u64>,
}

/// A contract's implementation address: its address with the first three bytes `fc c0 d3`.
pub fn implementation_of(address: Address) -> Address {
    let mut implementation = address;
    implementation.0[..3].copy_from_slice(&[0xfc, 0xc0, 0xd3]);
    implementation
}

/// The changes made so far, over the state.
struct Changes<'s, 'a> {
    state: &'s mut evm2::evm::State<'a>,
    accounts: BTreeMap<Address, (Option<AccountInfo>, AccountInfo)>,
    /// `(address, slot) -> (original, current)`, in the order first written.
    storage: Vec<((Address, U256), (U256, U256))>,
}

type DbResult<T> = Result<T, evm2::DatabaseError>;

impl Changes<'_, '_> {
    fn account(&mut self, address: Address) -> DbResult<&mut (Option<AccountInfo>, AccountInfo)> {
        if !self.accounts.contains_key(&address) {
            let before = self.state.account_info_untracked(&address)?;
            let mut after = before.clone().unwrap_or_default();
            if after.code.is_none() && !after.is_empty_code_hash() {
                after.code = Some(self.state.code_untracked(&address)?);
            }
            self.accounts.insert(address, (before, after));
        }
        Ok(self.accounts.get_mut(&address).expect("inserted"))
    }

    fn code(&mut self, address: Address) -> DbResult<Vec<u8>> {
        let (_, after) = self.account(address)?;
        Ok(after.code.as_ref().map(|code| code.original_byte_slice().to_vec()).unwrap_or_default())
    }

    fn set_code(&mut self, address: Address, code: Vec<u8>) -> DbResult<()> {
        let (_, after) = self.account(address)?;
        *after = after.clone().with_code(Bytecode::new_raw(Bytes::from(code)));
        Ok(())
    }

    fn set_storage(&mut self, address: Address, slot: U256, value: U256) -> DbResult<()> {
        self.account(address)?;
        if let Some((_, (_, current))) = self.storage.iter_mut().find(|(key, _)| *key == (address, slot)) {
            *current = value;
            return Ok(());
        }
        let original = self.state.storage_slot_untracked(&address, &slot)?;
        self.storage.push(((address, slot), (original, value)));
        Ok(())
    }

    /// `address` behind the proxy, its implementation's code `implementation_code` (its own, or
    /// a patched copy).
    fn proxy(&mut self, address: Address, implementation_code: Vec<u8>) -> DbResult<()> {
        let implementation = implementation_of(address);
        let proxy_code = self.code(PROXY)?;
        self.set_code(implementation, implementation_code)?;
        self.set_code(address, proxy_code)?;
        self.set_storage(address, ADMIN_SLOT, U256::from_be_slice(PROXY.as_slice()))?;
        self.set_storage(address, IMPLEMENTATION_SLOT, U256::from_be_slice(implementation.as_slice()))
    }

    fn into_pending(self) -> PendingState {
        let mut pending = PendingState::default();
        for (address, (before, after)) in self.accounts {
            pending.insert_account(address, before, Some(after));
        }
        for ((address, slot), (original, current)) in self.storage {
            pending.insert_storage(address, slot, original, current);
        }
        pending
    }
}

/// Copies `bytes` into `code` from `offset`, as Go's `copy` does (as many as fit).
fn patch(code: &mut [u8], offset: usize, bytes: &[u8]) {
    let end = (offset + bytes.len()).min(code.len());
    if offset < end {
        code[offset..end].copy_from_slice(&bytes[..end - offset]);
    }
}

/// The state changes of the block at `timestamp`, if it is a migration's.
pub fn migrations(
    state: &mut evm2::evm::State<'_>,
    chain_id: u64,
    times: MigrationTimes,
    timestamp: u64,
) -> DbResult<Option<PendingState>> {
    if chain_id != FRAXTAL_MAINNET {
        return Ok(None);
    }
    let mut changes = Changes { state, accounts: BTreeMap::new(), storage: Vec::new() };
    let mut any = false;
    if times.granite == Some(timestamp) {
        any = true;
        for (token, l1, name, symbol) in
            [(FRXUSD, FRXUSD_L1, FRXUSD_NAME, FRXUSD_SYMBOL), (SFRXUSD, SFRXUSD_L1, SFRXUSD_NAME, SFRXUSD_SYMBOL)]
        {
            let mut code = changes.code(token)?;
            for offset in L1_TOKEN_OFFSETS {
                patch(&mut code, offset, &l1);
            }
            changes.proxy(token, code)?;
            changes.set_storage(token, U256::from(3), name)?;
            changes.set_storage(token, U256::from(4), symbol)?;
        }
    }
    if times.holocene == Some(timestamp) {
        any = true;
        for token in HOLOCENE_TOKENS {
            let code = changes.code(token)?;
            changes.proxy(token, code)?;
        }
        for (address, offset, bytes) in crate::naming::BYTECODE_CHANGES {
            let mut code = changes.code(address)?;
            patch(&mut code, offset, &bytes);
            changes.set_code(address, code)?;
        }
        for (address, slot, value) in crate::naming::STORAGE_CHANGES {
            changes.set_storage(address, U256::from_be_bytes(slot.0), U256::from_be_bytes(value.0))?;
        }
    }
    if times.isthmus == Some(timestamp) {
        any = true;
        for oracle in ISTHMUS_ORACLES {
            let code = changes.code(oracle)?;
            changes.proxy(oracle, code)?;
        }
    }
    Ok(any.then(|| changes.into_pending()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn implementations_take_fraxtals_prefix() {
        assert_eq!(implementation_of(FRXUSD), address!("0xfcc0d30000000000000000000000000000000001"));
        assert_eq!(implementation_of(SFRXUSD), address!("0xfcc0d30000000000000000000000000000000008"));
        assert_eq!(
            implementation_of(address!("0xacA9A33698cF96413A40A4eB9E87906ff40fC6CA")),
            address!("0xfcc0d33698cF96413A40A4eB9E87906ff40fC6CA")
        );
    }

    #[test]
    fn patches_copy_what_fits() {
        let mut code = vec![0u8; 6];
        patch(&mut code, 4, &[1, 2, 3]);
        assert_eq!(code, [0, 0, 0, 0, 1, 2]);
        patch(&mut code, 9, &[7]);
        assert_eq!(code, [0, 0, 0, 0, 1, 2]);
    }

    #[test]
    fn names_are_short_strings() {
        // (Solidity's short-string layout: the bytes, then twice the length in the last byte)
        assert_eq!(&FRXUSD_NAME.to_be_bytes::<32>()[..8], b"Frax USD");
        assert_eq!(FRXUSD_NAME.to_be_bytes::<32>()[31], 16);
        assert_eq!(&SFRXUSD_SYMBOL.to_be_bytes::<32>()[..7], b"sfrxUSD");
    }
}
