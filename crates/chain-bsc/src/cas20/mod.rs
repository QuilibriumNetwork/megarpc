//! CAS20 stateful precompiles (BEP-702), enabled at Jenner (reth-bsc v0.1.4-hotfix's
//! `evm/precompiles/cas20/`, MIT, ported from go-bsc's core/vm/cas20*.go; `sigs` and its fixture
//! pin selectors and storage layout), on evm2: the factory, the registries and the `0xCA52…`
//! token addresses, routed by prefix ([`crate::precompiles::BscPrecompiles`]).
//!
//! Left out: reth-bsc's metrics observer and `eth_createAccessList` capture, and the token-info
//! RPC (megarpc serves its own).

mod abi;
mod activation;
mod admin;
mod asset;
pub(crate) mod ctx;
mod errors;
mod factory;
mod memo;
mod metadata;
mod permit;
mod policy;
mod sigs;
mod stablecoin;
mod storage;
mod token;

#[cfg(test)]
mod test_host;
#[cfg(test)]
mod tests;

use self::{
    ctx::{Ctx, EvmState, Frame, had_no_code},
    errors::{Cas20Err, Outcome, R, complete, rev},
    sigs::{ERR_NON_PAYABLE, FEATURE_ASSET, FEATURE_STABLECOIN, MARKER_CODE_HASH},
    token::Token,
};
use crate::evm::BscEvmTypes;
use alloy_primitives::{Address, B256, Bytes, U256, address};
use evm2::bytecode::Bytecode;
use evm2::evm::precompile::PrecompileOutput;
use evm2::interpreter::{GasTracker, Message};
use evm2::precompiles::{PrecompileError, PrecompileHalt};
use evm2::Evm;

/// Opens every CAS20 token address.
pub(crate) const MARKER_PREFIX: [u8; 2] = [0xca, 0x52];

pub(crate) const VARIANT_ASSET: u8 = 0x00;
pub(crate) const VARIANT_STABLECOIN: u8 = 0x01;
pub(crate) const VARIANT_MAX: u8 = VARIANT_STABLECOIN;

pub(crate) const FACTORY_ADDRESS: Address = address!("CA5F000000000000000000000000000000000000");
pub(crate) const ACTIVATION_REGISTRY_ADDRESS: Address =
    address!("7020000000000000000000000000000000000001");
pub(crate) const POLICY_REGISTRY_ADDRESS: Address = address!("7020000000000000000000000000000000000002");

/// Undeployable under EIP-3541; nonempty code prevents EIP-161 account clearing.
pub(crate) const MARKER_CODE: [u8; 1] = [0xEF];

/// type(uint128).max: the supply cap a token is created with.
pub(crate) const NO_SUPPLY_CAP: U256 = U256::from_limbs([u64::MAX, u64::MAX, 0, 0]);

pub(crate) fn marker_bytecode() -> Bytecode {
    Bytecode::new_raw(Bytes::from_static(&MARKER_CODE))
}

/// byte[0:2] == 0xCA52 and byte[2:10] all zero.
pub(crate) fn is_cas20_address(addr: Address) -> bool {
    addr[0] == MARKER_PREFIX[0]
        && addr[1] == MARKER_PREFIX[1]
        && addr[2..10].iter().all(|&b| b == 0)
}

/// One entry per ordinal, so routing and feature gating cannot disagree.
pub(crate) fn variant_feature(variant: u8) -> Option<B256> {
    match variant {
        VARIANT_ASSET => Some(FEATURE_ASSET),
        VARIANT_STABLECOIN => Some(FEATURE_STABLECOIN),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Factory,
    Policy,
    Activation,
    Asset,
    Stablecoin,
}

/// Leaves fork gating to the caller.
fn resolve(addr: Address) -> Option<Kind> {
    match [addr[0], addr[1]] {
        [0xca, 0x52] if is_cas20_address(addr) => match addr[10] {
            VARIANT_ASSET => Some(Kind::Asset),
            VARIANT_STABLECOIN => Some(Kind::Stablecoin),
            _ => None,
        },
        [0xca, 0x5f] if addr == FACTORY_ADDRESS => Some(Kind::Factory),
        [0x70, 0x20] => match addr {
            POLICY_REGISTRY_ADDRESS => Some(Kind::Policy),
            ACTIVATION_REGISTRY_ADDRESS => Some(Kind::Activation),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn is_cas20_precompile(address: Address) -> bool {
    resolve(address).is_some()
}

/// Runs the CAS20 precompile at the message's callee, if there's one there.
pub(crate) fn execute_at(
    evm: &mut Evm<'_, BscEvmTypes>,
    message: &Message<BscEvmTypes>,
    gas: &mut GasTracker,
) -> Option<Result<PrecompileOutput, PrecompileError>> {
    let kind = resolve(message.call_target)?;
    Some(run(kind, evm, message, gas))
}

fn run(
    kind: Kind,
    evm: &mut Evm<'_, BscEvmTypes>,
    message: &Message<BscEvmTypes>,
    gas: &mut GasTracker,
) -> Result<PrecompileOutput, PrecompileError> {
    let data = evm.message_input(message).to_vec();
    // A call that runs the token's own frame (not DELEGATECALL's or CALLCODE's).
    let direct_call = message.destination == message.call_target;
    let mut state = EvmState { evm };
    let mut frame = Frame::new(&mut state, gas.remaining());
    let ctx = Ctx {
        frame: &mut frame,
        self_addr: message.call_target,
        caller: message.caller,
        read_only: message.is_static(),
        direct_call,
        value: message.value,
        admin_renounced: false,
    };
    let result = execute(kind, ctx, &data);
    let (outcome, used, refund) = complete(&mut frame, result);
    match outcome {
        Outcome::Return(bytes) => {
            gas.spend(used).map_err(|_| PrecompileError::Halt(PrecompileHalt::OutOfGas))?;
            gas.record_refund(refund);
            Ok(PrecompileOutput::new(bytes.into()))
        }
        Outcome::Revert(bytes) => {
            gas.spend(used).map_err(|_| PrecompileError::Halt(PrecompileHalt::OutOfGas))?;
            Err(PrecompileError::Revert(bytes.into()))
        }
        Outcome::OutOfGas => Err(PrecompileError::Halt(PrecompileHalt::OutOfGas)),
        Outcome::Fatal(msg) => Err(PrecompileError::Fatal(msg.into())),
    }
}

/// One CAS20 call, from the entry prologue to the exit shape, over any host state.
fn execute(kind: Kind, mut ctx: Ctx<'_, '_>, data: &[u8]) -> R<Vec<u8>> {
    if !ctx.direct_call {
        return Err(Cas20Err::DelegateCall);
    }
    if !ctx.value.is_zero() {
        return Err(rev(ERR_NON_PAYABLE, &[]));
    }
    if !ctx.charge_calldata(data) {
        return Err(Cas20Err::OutOfGas);
    }
    match kind {
        Kind::Factory => factory::run_factory(&mut ctx, data),
        Kind::Policy => policy::run_policy(&mut ctx, data),
        Kind::Activation => activation::run_activation(&mut ctx, data),
        Kind::Asset | Kind::Stablecoin => {
            let address = ctx.self_addr;
            if !initialized_metered(&mut ctx, address) {
                return Err(errors::revert());
            }
            let decimals = if kind == Kind::Stablecoin { 6 } else { 0 };
            let mut token = Token::new(ctx, decimals);
            if kind == Kind::Asset {
                asset::asset_dispatch(&mut token, data)
            } else {
                stablecoin::stablecoin_dispatch(&mut token, data)
            }
        }
    }
}

/// Exact-hash, not non-empty: foreign code is not a token.
pub(crate) fn initialized_metered(ctx: &mut Ctx<'_, '_>, addr: Address) -> bool {
    match ctx.charge_account_access(addr) {
        Some(hash) => hash == MARKER_CODE_HASH,
        None => false,
    }
}

/// Any code counts, not just the sentinel: overwriting foreign code would destroy it.
pub(crate) fn address_occupied(ctx: &mut Ctx<'_, '_>, addr: Address) -> bool {
    match ctx.charge_account_access(addr) {
        // True is the safe answer when the frame can no longer pay to find out.
        None => true,
        Some(hash) => !had_no_code(hash),
    }
}
