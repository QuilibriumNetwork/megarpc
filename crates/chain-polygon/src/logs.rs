//! Bor's value-transfer logs (`core/bor_fee_log.go`), from POL's token contract at `0x…1010`:
//!
//! - `LogTransfer` wherever value moves in the EVM: a call's value (a transaction's own
//!   included) and a create's endowment, not `CALLCODE`'s or a self-destruct's. Bor adds it at
//!   the transfer, before the callee runs, and it reverts with the callee's frame. It carries the
//!   amount, both sides' balances before, and both after (as the state reads after the transfer:
//!   a self-transfer's are unchanged).
//! - `LogFeeTransfer` after each transaction: the sender pays the block's fee recipient the tip.
//!   Its balances are the sender's before the transaction (before buying gas) and the
//!   recipient's, with the outputs computed from them (inputs less and plus the tip), not read.
//!
//! Neither is emitted for a zero amount. evm2 has no hook at its value transfers, so
//! [`TransferLogs`], an inspector, rebuilds the transaction's logs with Bor's in place: it keeps
//! a log list per frame, starting with the frame's transfer, appends the frame's logs, and folds
//! a frame into its parent when it succeeds or drops it when it doesn't, as the journal does.

use std::sync::{Arc, Mutex};

use alloy_primitives::{Address, B256, Bytes, Log, U256, address, b256};
use evm2::Inspector;
use evm2::InspectorConfig;
use evm2::interpreter::{Interpreter, Message, MessageKind, MessageResult};

use crate::evm::PolygonEvmTypes;

/// POL's token contract (MATIC's before), which Bor's transfer logs are from.
pub const FEE_ADDRESS: Address = address!("0x0000000000000000000000000000000000001010");
/// `LogTransfer(address,address,address,uint256,uint256,uint256,uint256,uint256)`.
pub const TRANSFER_LOG: B256 = b256!("0xe6497e3ee548a3372136af2fcb0696db31fc6cf20260707645068bd3fe97f3c4");
/// `LogFeeTransfer(address,address,address,uint256,uint256,uint256,uint256,uint256)`.
pub const FEE_TRANSFER_LOG: B256 = b256!("0x4dfe1bbbcf077ddc3e01291eea2d5c70c2b422b415d95645b9adcfd678cb1d63");

/// The balances a Bor transfer log reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balances {
    pub input1: U256,
    pub input2: U256,
    pub output1: U256,
    pub output2: U256,
}

/// A Bor transfer log (`addTransferLog`), or none for a zero amount. Values are big-endian words,
/// as Go's `LeftPadBytes(v.Bytes(), 32)` writes them (a negative's magnitude, which balances
/// never are).
pub fn transfer_log(signature: B256, from: Address, to: Address, amount: U256, balances: Balances) -> Option<Log> {
    if amount.is_zero() {
        return None;
    }
    let Balances { input1, input2, output1, output2 } = balances;
    let mut data = Vec::with_capacity(5 * 32);
    for value in [amount, input1, input2, output1, output2] {
        data.extend_from_slice(&value.to_be_bytes::<32>());
    }
    Some(Log::new_unchecked(
        FEE_ADDRESS,
        vec![signature, FEE_ADDRESS.into_word(), from.into_word(), to.into_word()],
        Bytes::from(data),
    ))
}

/// A transaction's `LogFeeTransfer`: `sender` paying `recipient` `tip`, from their balances before
/// the transaction.
pub fn fee_log(
    sender: Address,
    recipient: Address,
    tip: U256,
    sender_before: U256,
    recipient_before: U256,
) -> Option<Log> {
    let balances = Balances {
        input1: sender_before,
        input2: recipient_before,
        output1: sender_before.abs_diff(tip),
        output2: recipient_before.wrapping_add(tip),
    };
    transfer_log(FEE_TRANSFER_LOG, sender, recipient, tip, balances)
}

#[derive(Debug, Default)]
struct Frames {
    /// The open frames' logs, innermost last.
    open: Vec<Vec<Log>>,
    /// The last finished top-level message's logs, if it succeeded.
    finished: Vec<Log>,
    /// A balance that couldn't be read.
    error: Option<String>,
}

/// The inspector rebuilding transactions' logs with Bor's transfer logs. Clones share the logs.
#[derive(Clone, Debug, Default)]
pub struct TransferLogs(Arc<Mutex<Frames>>);

impl TransferLogs {
    fn frames(&self) -> std::sync::MutexGuard<'_, Frames> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Clears what an earlier message left.
    pub fn reset(&self) {
        let mut frames = self.frames();
        frames.open.clear();
        frames.finished.clear();
        frames.error = None;
    }

    /// The last top-level message's logs, transfer logs in place (none if it failed), or why
    /// they couldn't be built.
    pub fn take(&self) -> Result<Vec<Log>, String> {
        let mut frames = self.frames();
        if let Some(error) = frames.error.take() {
            return Err(error);
        }
        frames.open.clear();
        Ok(std::mem::take(&mut frames.finished))
    }

    /// Opens a frame for `message`, starting with its transfer log.
    fn open(&self, interp: &mut Interpreter<'_, '_, PolygonEvmTypes>, message: &Message<PolygonEvmTypes>) {
        let transfers = !message.value.is_zero()
            && matches!(message.kind, MessageKind::Call | MessageKind::Create | MessageKind::Create2);
        let mut logs = Vec::new();
        if transfers {
            let (from, to, value) = (message.caller, message.destination, message.value);
            let host = interp.host();
            let mut balance = |address: &Address| {
                host.read_account_info(address).map(|info| info.map(|i| i.balance).unwrap_or_default())
            };
            match (balance(&from), balance(&to)) {
                (Ok(input1), Ok(input2)) => {
                    let balances = if from == to {
                        Balances { input1, input2, output1: input1, output2: input2 }
                    } else {
                        Balances {
                            input1,
                            input2,
                            output1: input1.wrapping_sub(value),
                            output2: input2.wrapping_add(value),
                        }
                    };
                    logs.extend(transfer_log(TRANSFER_LOG, from, to, value, balances));
                }
                (Err(e), _) | (_, Err(e)) => {
                    self.frames().error.get_or_insert_with(|| format!("reading a balance for a transfer log: {e}"));
                }
            }
        }
        self.frames().open.push(logs);
    }

    /// Closes the innermost frame, folding its logs into its parent's if it succeeded.
    fn close(&self, success: bool) {
        let mut frames = self.frames();
        let Some(logs) = frames.open.pop() else { return };
        match frames.open.last_mut() {
            Some(parent) if success => parent.extend(logs),
            Some(_) => {}
            None => frames.finished = if success { logs } else { Vec::new() },
        }
    }
}

impl Inspector<PolygonEvmTypes> for TransferLogs {
    fn inspector_config(&self) -> InspectorConfig {
        InspectorConfig::without_steps()
    }

    fn log(&mut self, log: &Log, _host: &mut evm2::Evm<'_, PolygonEvmTypes>) {
        if let Some(frame) = self.frames().open.last_mut() {
            frame.push(log.clone());
        }
    }

    fn call(
        &mut self,
        interp: &mut Interpreter<'_, '_, PolygonEvmTypes>,
        message: &mut Message<PolygonEvmTypes>,
    ) -> Option<MessageResult<PolygonEvmTypes>> {
        self.open(interp, message);
        None
    }

    fn call_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, PolygonEvmTypes>,
        _message: &Message<PolygonEvmTypes>,
        result: &mut MessageResult<PolygonEvmTypes>,
    ) {
        self.close(result.is_success());
    }

    fn create(
        &mut self,
        interp: &mut Interpreter<'_, '_, PolygonEvmTypes>,
        message: &mut Message<PolygonEvmTypes>,
    ) -> Option<MessageResult<PolygonEvmTypes>> {
        self.open(interp, message);
        None
    }

    fn create_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, PolygonEvmTypes>,
        _message: &Message<PolygonEvmTypes>,
        result: &mut MessageResult<PolygonEvmTypes>,
    ) {
        self.close(result.is_success());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_are_bors() {
        let (a, b) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb));
        assert!(fee_log(a, b, U256::ZERO, U256::from(5), U256::ZERO).is_none());
        let log = fee_log(a, b, U256::from(3), U256::from(10), U256::from(1)).unwrap();
        assert_eq!(log.address, FEE_ADDRESS);
        assert_eq!(log.topics(), [FEE_TRANSFER_LOG, FEE_ADDRESS.into_word(), a.into_word(), b.into_word()]);
        let words: Vec<U256> = log.data.data.chunks(32).map(U256::from_be_slice).collect();
        assert_eq!(words, [3, 10, 1, 7, 4].map(U256::from));
    }
}
