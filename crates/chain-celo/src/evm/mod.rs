//! Celo's EVM: OP's (op-revm, ported to evm2) with Celo's rules (celo-revm, celo-kona `main`,
//! MIT) as its transaction handlers, precompiles and per-EVM state:
//!
//! - CIP-64 transactions (type `0x7b`) pay gas in a registered ERC-20 ([`handler`]): the fee is
//!   debited from the currency before execution and the refund, tip and base fee credited after,
//!   through the currency's `debitGasFees`/`creditGasFees` ([`system`]); the currency's intrinsic
//!   gas is added to the transaction's.
//! - Transactions paying in CELO send the base fee to the FeeHandler instead of OP's vault.
//! - The transfer precompile (`0xfd`) moves native CELO for CELO's ERC-20 ([`precompiles`]).
//! - Contracts may be 64 KiB.
//!
//! The fee-currency context (exchange rates, intrinsic gas) is read once per block from the
//! block's first state, and kept in the EVM's chain state ([`CeloState`]).

pub mod handler;
pub mod precompiles;
pub mod system;

use std::sync::Arc;

use evm2::{ExecutionConfig, Version, env::BlockEnv, evm::DynDatabase};
use op_revm::{ChainState, OpEvm, OpEvmExt, OpEvmTypes, OpSpecId};

use crate::chainspec::{CeloAddresses, CeloChain};

/// celo-revm's `CELO_MAX_CODE_SIZE`.
pub const CELO_MAX_CODE_SIZE: usize = 0x10000;

/// Celo's per-EVM state.
#[derive(Clone, Debug)]
pub struct CeloState {
    pub chain_id: u64,
    pub addresses: CeloAddresses,
    pub fee_currencies: system::FeeCurrencyContext,
}

impl ChainState for CeloState {
    fn clone_box(&self) -> Box<dyn ChainState> {
        Box::new(self.clone())
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
        self
    }
}

/// The EVM's Celo state (none on an OP EVM).
pub fn celo_state<'e>(host: &'e OpEvm<'_>) -> Option<&'e CeloState> {
    host.ext().chain::<CeloState>()
}

pub fn celo_state_mut<'e>(host: &'e mut OpEvm<'_>) -> Option<&'e mut CeloState> {
    host.ext_mut().chain_mut::<CeloState>()
}

/// Celo's addresses on the EVM's chain (mainnet's for a chain without Celo state, as celo-revm's
/// `get_addresses` falls back).
pub fn addresses(host: &OpEvm<'_>) -> CeloAddresses {
    celo_state(host).map_or_else(|| CeloChain::mainnet().addresses, |state| state.addresses)
}

/// The version an OP spec runs, with Celo's contract size limit.
pub fn celo_version(spec: OpSpecId, mut version: Version) -> Version {
    let _ = spec;
    version.max_code_size = CELO_MAX_CODE_SIZE;
    version
}

/// A Celo EVM for `chain` at `spec`.
pub fn celo_evm<'a>(
    chain: &Arc<CeloChain>,
    spec: OpSpecId,
    version: Version,
    block: BlockEnv<OpEvmTypes>,
    db: impl DynDatabase + 'a,
) -> OpEvm<'a> {
    let ext = OpEvmExt {
        chain: Some(Box::new(CeloState {
            chain_id: chain.chain_id,
            addresses: chain.addresses,
            fee_currencies: system::FeeCurrencyContext::default(),
        })),
        ..OpEvmExt::default()
    };
    OpEvm::new_with_execution_config_and_ext(
        ExecutionConfig::for_spec_and_version(spec, celo_version(spec, version)),
        spec,
        block,
        handler::celo_tx_registry(spec),
        db,
        precompiles::CeloPrecompiles::new(spec, chain.addresses.celo_token),
        ext,
    )
}
