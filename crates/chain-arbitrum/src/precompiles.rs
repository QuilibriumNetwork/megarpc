//! ArbOS's precompiles: system contracts at low addresses that ArbOS implements natively.

use alloy_primitives::{Address, address};

pub const ARB_SYS: Address = address!("0x0000000000000000000000000000000000000064");
pub const ARB_INFO: Address = address!("0x0000000000000000000000000000000000000065");
pub const ARB_ADDRESS_TABLE: Address = address!("0x0000000000000000000000000000000000000066");
pub const ARB_BLS: Address = address!("0x0000000000000000000000000000000000000067");
pub const ARB_FUNCTION_TABLE: Address = address!("0x0000000000000000000000000000000000000068");
pub const ARBOS_TEST: Address = address!("0x0000000000000000000000000000000000000069");
pub const ARB_OWNER_PUBLIC: Address = address!("0x000000000000000000000000000000000000006b");
pub const ARB_GAS_INFO: Address = address!("0x000000000000000000000000000000000000006c");
pub const ARB_AGGREGATOR: Address = address!("0x000000000000000000000000000000000000006d");
pub const ARB_RETRYABLE_TX: Address = address!("0x000000000000000000000000000000000000006e");
pub const ARB_STATISTICS: Address = address!("0x000000000000000000000000000000000000006f");
pub const ARB_OWNER: Address = address!("0x0000000000000000000000000000000000000070");
/// Stylus's (ArbOS 30 on).
pub const ARB_WASM: Address = address!("0x0000000000000000000000000000000000000071");
pub const ARB_WASM_CACHE: Address = address!("0x0000000000000000000000000000000000000072");
/// The precompiles ArbOS 30 brings, which its upgrade step gives code.
pub const ARBOS_30_PRECOMPILES: [Address; 2] = [ARB_WASM, ARB_WASM_CACHE];
/// ArbOS 41 on.
pub const ARB_NATIVE_TOKEN_MANAGER: Address = address!("0x0000000000000000000000000000000000000073");
/// ArbOS 60 on.
pub const ARB_FILTERED_TRANSACTIONS_MANAGER: Address = address!("0x0000000000000000000000000000000000000074");

/// The ArbOS precompiles that arrive with `version`: the upgrade step to it gives them INVALID
/// code. The original set's is genesis's.
pub fn arriving_at(version: u64) -> &'static [Address] {
    match version {
        30 => &ARBOS_30_PRECOMPILES,
        41 => &[ARB_NATIVE_TOKEN_MANAGER],
        60 => &[ARB_FILTERED_TRANSACTIONS_MANAGER],
        _ => &[],
    }
}
pub const NODE_INTERFACE: Address = address!("0x00000000000000000000000000000000000000c8");
pub const NODE_INTERFACE_DEBUG: Address = address!("0x00000000000000000000000000000000000000c9");
pub const ARB_DEBUG: Address = address!("0x00000000000000000000000000000000000000ff");
