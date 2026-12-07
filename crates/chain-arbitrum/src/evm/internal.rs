//! ArbOS's internal transactions (Nitro v2.0.8 `arbos/internal_tx.go`): `startBlock`, first in
//! every block, records the L1 block, reaps two expired retryables, reprices L2 gas for the time
//! passed and runs a scheduled ArbOS upgrade; `batchPostingReport` charges a batch's L1 cost to
//! the L1 pricing pool.

use alloy_primitives::{B256, U256};
use alloy_sol_types::{SolCall, sol};

use super::ArbEvmTypes;
use crate::arbos::math::{saturating_cast, saturating_ucast};
use crate::arbos::{ArbError, ArbosState, Ctx, Res};

sol! {
    function startBlock(uint256 l1BaseFee, uint64 l1BlockNumber, uint64 l2BlockNumber, uint64 timePassed);
    function batchPostingReport(
        uint256 batchTimestamp,
        address batchPosterAddress,
        uint64 batchNumber,
        uint64 batchDataGas,
        uint256 l1BaseFeeWei
    );
    function batchPostingReportV2(
        uint256 batchTimestamp,
        address batchPosterAddress,
        uint64 batchNumber,
        uint64 batchCalldataLength,
        uint64 batchCalldataNonZeros,
        uint64 batchExtraGas,
        uint256 l1BaseFeeWei
    );
}

/// EIP-2935 on Arbitrum (ArbOS 40 on): the system address calls the history contract with the
/// parent's hash, unpaid; the transaction's context is put back after (nothing after it in the
/// start-block transaction runs EVM code).
fn record_parent_hash(evm: &mut evm2::Evm<'_, ArbEvmTypes>, parent_hash: B256) -> Res<()> {
    use crate::arbos::state::HISTORY_STORAGE_ADDRESS;
    let tx_env = evm.tx_env().clone();
    let result = evm.execute_system_call(evm2::evm::SystemTx::new(
        HISTORY_STORAGE_ADDRESS,
        alloy_primitives::Bytes::copy_from_slice(parent_hash.as_slice()),
    ));
    *evm.tx_env_mut() = tx_env;
    match result {
        Ok(result) if result.status => Ok(()),
        Ok(result) => Err(ArbError::Fatal(format!("the history contract failed: {:?}", result.stop))),
        Err(e) => Err(ArbError::Fatal(format!("the history contract: {e}"))),
    }
}

/// Applies an internal transaction (`ApplyInternalTxUpdate`).
pub fn apply(evm: &mut evm2::Evm<'_, ArbEvmTypes>, data: &[u8]) -> Res<()> {
    if data.len() < 4 {
        return Err(ArbError::State(format!(
            "internal tx data is too short (only {} bytes, at least 4 required)",
            data.len()
        )));
    }
    let selector: [u8; 4] = data[..4].try_into().expect("four bytes");
    let number = u64::try_from(evm.block().number).unwrap_or(u64::MAX);
    let now = u64::try_from(evm.block().timestamp).unwrap_or(u64::MAX);
    match selector {
        startBlockCall::SELECTOR => {
            let call =
                startBlockCall::abi_decode_raw(&data[4..]).map_err(|e| ArbError::State(format!("startBlock: {e}")))?;
            // The parent's hash goes into the "L1" ring (ArbOS has no L1 hashes).
            let prev_hash = if number > 0 { crate::arbos::Host::l2_block_hash(evm, number - 1)? } else { B256::ZERO };
            let version = {
                let mut ctx = Ctx::system(evm);
                let state = ArbosState::open(&mut ctx)?;
                // The block-start commit of the per-resource fees, made here: nothing reads them
                // between the block's start and its first transaction.
                if state.version >= 60 {
                    state
                        .l2_pricing()
                        .commit_resource_fees(&mut ctx, state.version)
                        .map_err(|e| ArbError::Fatal(e.to_string()))?;
                }
                state.version
            };
            if version >= 40 {
                record_parent_hash(evm, prev_hash)?;
            }
            let mut ctx = Ctx::system(evm);
            let mut state = ArbosState::open(&mut ctx)?;
            let mut l1_block_number = call.l1BlockNumber;
            // Nitro's ++ wraps.
            let mut time_passed = call.timePassed;
            if state.version < 3 {
                time_passed = call.l2BlockNumber;
            }
            if state.version < 8 {
                l1_block_number = l1_block_number.wrapping_add(1);
            }
            // The system's storage work can't fail but on a broken state (`Restrict`).
            let fatal = |e: ArbError| ArbError::Fatal(e.to_string());
            let old = state.blockhashes().l1_block_number(&mut ctx).map_err(fatal)?;
            if l1_block_number > old {
                state
                    .blockhashes()
                    .record_new_l1_block(&mut ctx, l1_block_number - 1, prev_hash, state.version)
                    .map_err(fatal)?;
            }
            // Reaping failures don't stop the block (`_ =` in Nitro).
            let _ = state.retryables().try_to_reap_one(&mut ctx, now);
            let _ = state.retryables().try_to_reap_one(&mut ctx, now);
            state.l2_pricing().update_pricing_model(&mut ctx, time_passed, state.version).map_err(fatal)?;
            state.upgrade_if_necessary(&mut ctx, now)?;
            // From ArbOS 60 opening ArbOS's state gives the filtered-transaction account nonce 1;
            // in an upgrade block that's just after this transaction, which nothing in between
            // sees.
            if state.version >= 60 {
                use crate::arbos::state::FILTERED_TRANSACTIONS_ADDRESS;
                if ctx.host.nonce(FILTERED_TRANSACTIONS_ADDRESS)? == 0 {
                    ctx.host.set_nonce(FILTERED_TRANSACTIONS_ADDRESS, 1)?;
                }
            }
            drop(ctx);
            evm.ext_mut().arbos_version = state.version;
            Ok(())
        }
        batchPostingReportCall::SELECTOR => {
            let call = batchPostingReportCall::abi_decode_raw(&data[4..])
                .map_err(|e| ArbError::State(format!("batchPostingReport: {e}")))?;
            let mut ctx = Ctx::system(evm);
            let state = ArbosState::open(&mut ctx)?;
            let l1 = state.l1_pricing();
            let per_batch_gas = l1.per_batch_gas_cost(&mut ctx).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "L1 pricing per-batch gas");
                0
            });
            let gas_spent = per_batch_gas.saturating_add(saturating_cast(call.batchDataGas));
            let wei_spent = call.l1BaseFeeWei * U256::from(saturating_ucast(gas_spent));
            // `big.Int.Uint64` keeps the low 64 bits.
            let update_time = call.batchTimestamp.as_limbs()[0];
            // A failed update only warns (`UpdateForSequencerSpending failed`).
            if let Err(e) = l1.update_for_batch_poster_spending(
                &mut ctx,
                state.version,
                update_time,
                now,
                call.batchPosterAddress,
                wei_spent,
                call.l1BaseFeeWei,
            ) {
                tracing::warn!(error = %e, "L1 pricing update for batch poster spending");
            }
            Ok(())
        }
        batchPostingReportV2Call::SELECTOR => {
            let call = batchPostingReportV2Call::abi_decode_raw(&data[4..])
                .map_err(|e| ArbError::State(format!("batchPostingReportV2: {e}")))?;
            let mut ctx = Ctx::system(evm);
            let state = ArbosState::open(&mut ctx)?;
            let l1 = state.l1_pricing();
            let per_batch_gas = l1.per_batch_gas_cost(&mut ctx).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "L1 pricing per-batch gas");
                0
            });
            // The batch's gas from its counts, its extra gas and the per-batch cost (a negative one
            // counting as none), at least the floor from ArbOS 50.
            let stats = crate::message::BatchDataStats {
                length: call.batchCalldataLength,
                nonzeros: call.batchCalldataNonZeros,
            };
            let sum = u128::from(stats.legacy_gas())
                + u128::from(call.batchExtraGas)
                + u128::from(per_batch_gas.max(0) as u64);
            let mut gas = u64::try_from(sum).unwrap_or(u64::MAX);
            if state.version >= 50 {
                let floor_per_token = l1.parent_gas_floor_per_token(&mut ctx, state.version)?;
                let tokens = stats.length.wrapping_add(stats.nonzeros.wrapping_mul(3)).wrapping_add(172);
                gas = gas.max(floor_per_token.wrapping_mul(tokens).wrapping_add(21_000));
            }
            let wei_spent = call.l1BaseFeeWei * U256::from(gas);
            let update_time = call.batchTimestamp.as_limbs()[0];
            if let Err(e) = l1.update_for_batch_poster_spending(
                &mut ctx,
                state.version,
                update_time,
                now,
                call.batchPosterAddress,
                wei_spent,
                call.l1BaseFeeWei,
            ) {
                tracing::warn!(error = %e, "L1 pricing update for batch poster spending");
            }
            Ok(())
        }
        _ => Err(ArbError::State(format!(
            "unknown internal tx method selector: {}",
            alloy_primitives::hex::encode(selector)
        ))),
    }
}
