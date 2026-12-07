//! What the chain reads from Ethereum (Nitro v2.0.8 `arbnode/sequencer_inbox.go`, `delayed.go`):
//! the sequencer's batches from the SequencerInbox's `SequencerBatchDelivered` events (their
//! data in the posting transaction's input, or a `SequencerBatchData` event), and the delayed
//! messages from the Bridge's `MessageDelivered` events (their data in the inbox's
//! `InboxMessageDelivered` event, or the input of a `sendL2MessageFromOrigin` call). Each batch
//! and message extends an accumulator the Bridge keeps, which checks the data read.

use alloy_primitives::{Address, B256, Bytes, LogData, U256, address, keccak256};
use alloy_sol_types::{SolCall, SolEvent, sol};

use crate::message::{L1IncomingMessage, L1IncomingMessageHeader};

/// Arbitrum One's contracts on Ethereum.
pub const SEQUENCER_INBOX: Address = address!("0x1c479675ad559DC151F6Ec7ed3FbF8ceE79582B6");
pub const BRIDGE: Address = address!("0x8315177aB297bA92A06054cE80a67Ed4DBd7ed3a");
pub const INBOX: Address = address!("0x4Dbd4fc535Ac27206064B68FfCf827b0A60BAB3f");
/// Arbitrum One's rollup (its proxy), where validators asserted the chain's state until BoLD.
pub const ROLLUP: Address = address!("0x5eF0D09d1E6204141B4d37530808eD19f60FBa35");
/// Arbitrum One's BoLD rollup, a new contract that took over from [`ROLLUP`] in L1 block
/// [`BOLD_TRANSITION_BLOCK`].
pub const BOLD_ROLLUP: Address = address!("0x4DCeB440657f21083db8aDd07665f8ddBe1DCfc0");
/// The L1 block of the move to BoLD: the old rollup emits nothing after it.
pub const BOLD_TRANSITION_BLOCK: u64 = 21_830_860;

sol! {
    #[derive(Debug, PartialEq, Eq)]
    struct TimeBounds {
        uint64 minTimestamp;
        uint64 maxTimestamp;
        uint64 minBlockNumber;
        uint64 maxBlockNumber;
    }

    event SequencerBatchDelivered(
        uint256 indexed batchSequenceNumber,
        bytes32 indexed beforeAcc,
        bytes32 indexed afterAcc,
        bytes32 delayedAcc,
        uint256 afterDelayedMessagesRead,
        TimeBounds timeBounds,
        uint8 dataLocation
    );
    event SequencerBatchData(uint256 indexed batchSequenceNumber, bytes data);

    event MessageDelivered(
        uint256 indexed messageIndex,
        bytes32 indexed beforeInboxAcc,
        address inbox,
        uint8 kind,
        address sender,
        bytes32 messageDataHash,
        uint256 baseFeeL1,
        uint64 timestamp
    );
    event InboxMessageDelivered(uint256 indexed messageNum, bytes data);
    event InboxMessageDeliveredFromOrigin(uint256 indexed messageNum);

    interface SequencerInboxV1 {
        function addSequencerL2BatchFromOrigin(
            uint256 sequenceNumber,
            bytes data,
            uint256 afterDelayedMessagesRead,
            address gasRefunder
        ) external;
    }

    interface SequencerInboxV2 {
        function addSequencerL2BatchFromOrigin(
            uint256 sequenceNumber,
            bytes data,
            uint256 afterDelayedMessagesRead,
            address gasRefunder,
            uint256 prevMessageCount,
            uint256 newMessageCount
        ) external;
    }

    function sendL2MessageFromOrigin(bytes messageData) external returns (uint256);
}

/// Where a batch's data is (`BatchDataLocation`).
pub const BATCH_DATA_TX_INPUT: u8 = 0;
pub const BATCH_DATA_SEPARATE_EVENT: u8 = 1;
pub const BATCH_DATA_NONE: u8 = 2;
/// In the posting transaction's blobs (from Atlas; [`crate::blobs`]).
pub const BATCH_DATA_BLOB: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct L1Error(pub String);

fn error(message: impl Into<String>) -> L1Error {
    L1Error(message.into())
}

/// A batch's delivery, from its event (`SequencerInboxBatch`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerBatch {
    pub block_number: u64,
    pub block_hash: B256,
    pub transaction_hash: B256,
    pub sequence_number: u64,
    pub before_acc: B256,
    pub after_acc: B256,
    pub delayed_acc: B256,
    pub after_delayed_count: u64,
    pub time_bounds: TimeBounds,
    pub data_location: u8,
}

impl SequencerBatch {
    pub fn from_log(
        data: &LogData,
        block_number: u64,
        block_hash: B256,
        transaction_hash: B256,
    ) -> Result<Self, L1Error> {
        let event = SequencerBatchDelivered::decode_log_data(data).map_err(|e| error(e.to_string()))?;
        let sequence_number = u64::try_from(event.batchSequenceNumber)
            .map_err(|_| error("sequencer inbox event has non-uint64 sequence number"))?;
        let after_delayed_count = u64::try_from(event.afterDelayedMessagesRead)
            .map_err(|_| error("sequencer inbox event has non-uint64 delayed messages read"))?;
        Ok(Self {
            block_number,
            block_hash,
            transaction_hash,
            sequence_number,
            before_acc: event.beforeAcc,
            after_acc: event.afterAcc,
            delayed_acc: event.delayedAcc,
            after_delayed_count,
            time_bounds: event.timeBounds,
            data_location: event.dataLocation,
        })
    }

    /// The batch as the inbox reads it (`Serialize`): its 40-byte header (time and block bounds,
    /// delayed messages read) and its data.
    pub fn serialize(&self, data: &[u8]) -> Vec<u8> {
        let bounds = &self.time_bounds;
        let mut out = Vec::with_capacity(40 + data.len());
        for v in [
            bounds.minTimestamp,
            bounds.maxTimestamp,
            bounds.minBlockNumber,
            bounds.maxBlockNumber,
            self.after_delayed_count,
        ] {
            out.extend(v.to_be_bytes());
        }
        out.extend(data);
        out
    }

    /// Whether `serialized` is what the Bridge accumulated: `afterAcc = keccak(beforeAcc ‖
    /// keccak(serialized) ‖ delayedAcc)`.
    pub fn verify(&self, serialized: &[u8]) -> bool {
        let data_hash = keccak256(serialized);
        keccak256([self.before_acc.as_slice(), data_hash.as_slice(), self.delayed_acc.as_slice()].concat())
            == self.after_acc
    }
}

/// A batch's data from its posting transaction's input (either `addSequencerL2BatchFromOrigin`).
pub fn batch_data_from_input(input: &[u8]) -> Result<Bytes, L1Error> {
    let selector: [u8; 4] = input.get(..4).ok_or_else(|| error("input too short"))?.try_into().expect("four bytes");
    match selector {
        SequencerInboxV1::addSequencerL2BatchFromOriginCall::SELECTOR => {
            Ok(SequencerInboxV1::addSequencerL2BatchFromOriginCall::abi_decode(input)
                .map_err(|e| error(e.to_string()))?
                .data)
        }
        SequencerInboxV2::addSequencerL2BatchFromOriginCall::SELECTOR => {
            Ok(SequencerInboxV2::addSequencerL2BatchFromOriginCall::abi_decode(input)
                .map_err(|e| error(e.to_string()))?
                .data)
        }
        _ => Err(error(format!("batch posted by an unknown method {}", alloy_primitives::hex::encode(selector)))),
    }
}

/// A batch's data from its `SequencerBatchData` event.
pub fn batch_data_from_event(data: &LogData) -> Result<Bytes, L1Error> {
    Ok(SequencerBatchData::decode_log_data(data).map_err(|e| error(e.to_string()))?.data)
}

/// A delayed message's delivery, from the Bridge's event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelayedDelivery {
    pub block_number: u64,
    pub block_hash: B256,
    pub message_index: u64,
    pub before_inbox_acc: B256,
    pub inbox: Address,
    pub kind: u8,
    pub sender: Address,
    pub message_data_hash: B256,
    pub base_fee_l1: U256,
    pub timestamp: u64,
}

impl DelayedDelivery {
    pub fn from_log(data: &LogData, block_number: u64, block_hash: B256) -> Result<Self, L1Error> {
        let event = MessageDelivered::decode_log_data(data).map_err(|e| error(e.to_string()))?;
        Ok(Self {
            block_number,
            block_hash,
            message_index: u64::try_from(event.messageIndex).map_err(|_| error("non-uint64 delayed message index"))?,
            before_inbox_acc: event.beforeInboxAcc,
            inbox: event.inbox,
            kind: event.kind,
            sender: event.sender,
            message_data_hash: event.messageDataHash,
            base_fee_l1: event.baseFeeL1,
            timestamp: event.timestamp,
        })
    }

    /// The message, given its data (which must hash to what the event says).
    pub fn message(&self, data: Bytes) -> Result<L1IncomingMessage, L1Error> {
        if keccak256(&data) != self.message_data_hash {
            return Err(error("found message data with mismatched hash"));
        }
        Ok(L1IncomingMessage {
            header: L1IncomingMessageHeader {
                kind: self.kind,
                poster: self.sender,
                block_number: self.block_number,
                timestamp: self.timestamp,
                request_id: Some(B256::from(U256::from(self.message_index))),
                l1_base_fee: Some(self.base_fee_l1),
            },
            l2_msg: data,
            batch_gas_cost: None,
            batch_data_stats: None,
        })
    }
}

/// The delayed inbox's accumulator after `message` (`AfterInboxAcc`).
pub fn after_inbox_acc(before: B256, message: &L1IncomingMessage) -> B256 {
    let header = &message.header;
    let message_hash = keccak256(
        [
            &[header.kind][..],
            header.poster.as_slice(),
            &header.block_number.to_be_bytes(),
            &header.timestamp.to_be_bytes(),
            header.request_id.unwrap_or_default().as_slice(),
            &header.l1_base_fee.unwrap_or_default().to_be_bytes::<32>(),
            keccak256(&message.l2_msg).as_slice(),
        ]
        .concat(),
    );
    keccak256([before.as_slice(), message_hash.as_slice()].concat())
}

/// A delayed message's data from the inbox's event: its index and data, or (for
/// `InboxMessageDeliveredFromOrigin`) its index alone, the data being the posting call's.
pub fn delayed_data_from_event(data: &LogData) -> Result<(u64, Option<Bytes>), L1Error> {
    let index = |n: U256| u64::try_from(n).map_err(|_| error("non-uint64 delayed message number"));
    match data.topics().first() {
        Some(&InboxMessageDelivered::SIGNATURE_HASH) => {
            let event = InboxMessageDelivered::decode_log_data(data).map_err(|e| error(e.to_string()))?;
            Ok((index(event.messageNum)?, Some(event.data)))
        }
        Some(&InboxMessageDeliveredFromOrigin::SIGNATURE_HASH) => {
            let event = InboxMessageDeliveredFromOrigin::decode_log_data(data).map_err(|e| error(e.to_string()))?;
            Ok((index(event.messageNum)?, None))
        }
        _ => Err(error("not an inbox message event")),
    }
}

/// A `sendL2MessageFromOrigin` call's message.
pub fn delayed_data_from_input(input: &[u8]) -> Result<Bytes, L1Error> {
    Ok(sendL2MessageFromOriginCall::abi_decode(input).map_err(|e| error(e.to_string()))?.messageData)
}

sol! {
    /// The state a rollup node asserts (`GlobalState.sol`): the block hash and send root after
    /// the messages before inbox position (batch, position in batch).
    #[derive(Debug, PartialEq, Eq)]
    struct GlobalState {
        bytes32[2] bytes32Vals;
        uint64[2] u64Vals;
    }

    /// `RollupLib.ExecutionState`: a global state and the machine's status (`MachineStatus`).
    #[derive(Debug, PartialEq, Eq)]
    struct ExecutionState {
        GlobalState globalState;
        uint8 machineStatus;
    }

    /// `RollupLib.Assertion`.
    #[derive(Debug, PartialEq, Eq)]
    struct Assertion {
        ExecutionState beforeState;
        ExecutionState afterState;
        uint64 numBlocks;
    }

    /// `IRollupCore`'s node events (the rollup before BoLD).
    event NodeCreated(
        uint64 indexed nodeNum,
        bytes32 indexed parentNodeHash,
        bytes32 indexed nodeHash,
        bytes32 executionHash,
        Assertion assertion,
        bytes32 afterInboxBatchAcc,
        bytes32 wasmModuleRoot,
        uint256 inboxMaxCount
    );
    event NodeConfirmed(uint64 indexed nodeNum, bytes32 blockHash, bytes32 sendRoot);
    event NodeRejected(uint64 indexed nodeNum);

    /// BoLD's assertion types.
    #[derive(Debug, PartialEq, Eq)]
    struct ConfigData {
        bytes32 wasmModuleRoot;
        uint256 requiredStake;
        address challengeManager;
        uint64 confirmPeriodBlocks;
        uint64 nextInboxPosition;
    }

    #[derive(Debug, PartialEq, Eq)]
    struct BeforeStateData {
        bytes32 prevPrevAssertionHash;
        bytes32 sequencerBatchAcc;
        ConfigData configData;
    }

    #[derive(Debug, PartialEq, Eq)]
    struct AssertionState {
        GlobalState globalState;
        uint8 machineStatus;
        bytes32 endHistoryRoot;
    }

    #[derive(Debug, PartialEq, Eq)]
    struct AssertionInputs {
        BeforeStateData beforeStateData;
        AssertionState beforeState;
        AssertionState afterState;
    }

    /// BoLD's rollup events.
    event AssertionCreated(
        bytes32 indexed assertionHash,
        bytes32 indexed parentAssertionHash,
        AssertionInputs assertion,
        bytes32 afterInboxBatchAcc,
        uint256 inboxMaxCount,
        bytes32 wasmModuleRoot,
        uint256 requiredStake,
        address challengeManager,
        uint64 confirmPeriodBlocks
    );
    event AssertionConfirmed(bytes32 indexed assertionHash, bytes32 blockHash, bytes32 sendRoot);
    /// Logic replaced (event formats may change) and pauses: logged, not acted on.
    event Upgraded(address indexed implementation);
    event UpgradedSecondary(address indexed implementation);
    event Paused(address account);
    event Unpaused(address account);
}

/// A BoLD assertion state (`AssertionState`): a global state, the machine's status and the
/// history root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct BoldState {
    pub block_hash: B256,
    pub send_root: B256,
    pub batch: u64,
    pub pos_in_batch: u64,
    /// 0 running, 1 finished, 2 errored.
    pub machine_status: u8,
    pub end_history_root: B256,
}

impl BoldState {
    /// The machine finished: every honest after-state's status.
    pub const FINISHED: u8 = 1;
    pub const ERRORED: u8 = 2;

    fn from_sol(state: &AssertionState) -> Self {
        let global = &state.globalState;
        Self {
            block_hash: global.bytes32Vals[0],
            send_root: global.bytes32Vals[1],
            batch: global.u64Vals[0],
            pos_in_batch: global.u64Vals[1],
            machine_status: state.machineStatus,
            end_history_root: state.endHistoryRoot,
        }
    }

    /// The global state's hash.
    pub fn global_state_hash(&self) -> B256 {
        global_state_hash(self.block_hash, self.send_root, self.batch, self.pos_in_batch)
    }

    /// The ABI encoding of the state, hashed.
    pub fn state_hash(&self) -> B256 {
        let mut buf = [0u8; 192];
        buf[..32].copy_from_slice(self.block_hash.as_slice());
        buf[32..64].copy_from_slice(self.send_root.as_slice());
        buf[88..96].copy_from_slice(&self.batch.to_be_bytes());
        buf[120..128].copy_from_slice(&self.pos_in_batch.to_be_bytes());
        buf[159] = self.machine_status;
        buf[160..].copy_from_slice(self.end_history_root.as_slice());
        keccak256(buf)
    }
}

/// A global state's hash (v2.0.8's too).
pub fn global_state_hash(block_hash: B256, send_root: B256, batch: u64, pos_in_batch: u64) -> B256 {
    let mut buf = Vec::with_capacity(93);
    buf.extend_from_slice(b"Global state:");
    buf.extend_from_slice(block_hash.as_slice());
    buf.extend_from_slice(send_root.as_slice());
    buf.extend_from_slice(&batch.to_be_bytes());
    buf.extend_from_slice(&pos_in_batch.to_be_bytes());
    keccak256(buf)
}

/// An assertion's hash from its parent, after-state and inbox accumulator.
pub fn assertion_hash(parent: B256, after: &BoldState, inbox_acc: B256) -> B256 {
    let mut buf = [0u8; 96];
    buf[..32].copy_from_slice(parent.as_slice());
    buf[32..64].copy_from_slice(after.state_hash().as_slice());
    buf[64..].copy_from_slice(inbox_acc.as_slice());
    keccak256(buf)
}

/// A BoLD assertion as its creation event states it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BoldAssertion {
    pub hash: B256,
    pub parent: B256,
    /// The parent's after-state.
    pub before: BoldState,
    /// The parent's parent and the parent's inbox accumulator (the before-state data).
    pub prev_prev: B256,
    pub before_inbox_acc: B256,
    /// The parent's inbox max count (its children's next inbox position): the batch this
    /// assertion's after-state must reach.
    pub parent_inbox_max_count: u64,
    pub after: BoldState,
    pub after_inbox_acc: B256,
    /// The batch position its children must reach.
    pub inbox_max_count: u64,
    pub l1_block: u64,
}

/// What the rollup says about the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollupEvent {
    /// A node asserting the chain's block hash and send root at an inbox position.
    Created { node: u64, batch: u64, pos_in_batch: u64, block_hash: B256, send_root: B256, l1_block: u64 },
    /// A node past its challenge period: its assertion holds.
    Confirmed { node: u64, block_hash: B256, send_root: B256 },
    /// A node turned down.
    Rejected { node: u64 },
    /// A BoLD assertion created.
    AssertionCreated(Box<BoldAssertion>),
    /// A BoLD assertion confirmed, with the block hash and send root it claims.
    AssertionConfirmed { hash: B256, block_hash: B256, send_root: B256, l1_block: u64 },
    /// A rollup's logic replaced, or the rollup paused or unpaused: logged.
    Admin { event: &'static str, l1_block: u64 },
}

/// The topics of [`RollupEvent`]'s events.
pub const ROLLUP_TOPICS: [B256; 9] = [
    NodeCreated::SIGNATURE_HASH,
    NodeConfirmed::SIGNATURE_HASH,
    NodeRejected::SIGNATURE_HASH,
    AssertionCreated::SIGNATURE_HASH,
    AssertionConfirmed::SIGNATURE_HASH,
    Upgraded::SIGNATURE_HASH,
    UpgradedSecondary::SIGNATURE_HASH,
    Paused::SIGNATURE_HASH,
    Unpaused::SIGNATURE_HASH,
];

impl RollupEvent {
    /// A rollup log's event, if it is one of the node events.
    pub fn from_log(log: &LogData, l1_block: u64) -> Result<Option<Self>, L1Error> {
        let decode = |e: alloy_sol_types::Error| error(e.to_string());
        Ok(Some(match log.topics().first() {
            Some(&NodeCreated::SIGNATURE_HASH) => {
                let event = NodeCreated::decode_log_data(log).map_err(decode)?;
                let after = &event.assertion.afterState.globalState;
                Self::Created {
                    node: event.nodeNum,
                    batch: after.u64Vals[0],
                    pos_in_batch: after.u64Vals[1],
                    block_hash: after.bytes32Vals[0],
                    send_root: after.bytes32Vals[1],
                    l1_block,
                }
            }
            Some(&NodeConfirmed::SIGNATURE_HASH) => {
                let event = NodeConfirmed::decode_log_data(log).map_err(decode)?;
                Self::Confirmed { node: event.nodeNum, block_hash: event.blockHash, send_root: event.sendRoot }
            }
            Some(&NodeRejected::SIGNATURE_HASH) => {
                Self::Rejected { node: NodeRejected::decode_log_data(log).map_err(decode)?.nodeNum }
            }
            Some(&AssertionCreated::SIGNATURE_HASH) => {
                let event = AssertionCreated::decode_log_data(log).map_err(decode)?;
                let inputs = &event.assertion;
                Self::AssertionCreated(Box::new(BoldAssertion {
                    hash: event.assertionHash,
                    parent: event.parentAssertionHash,
                    before: BoldState::from_sol(&inputs.beforeState),
                    prev_prev: inputs.beforeStateData.prevPrevAssertionHash,
                    before_inbox_acc: inputs.beforeStateData.sequencerBatchAcc,
                    parent_inbox_max_count: inputs.beforeStateData.configData.nextInboxPosition,
                    after: BoldState::from_sol(&inputs.afterState),
                    after_inbox_acc: event.afterInboxBatchAcc,
                    inbox_max_count: event
                        .inboxMaxCount
                        .try_into()
                        .map_err(|_| error(format!("inbox max count {}", event.inboxMaxCount)))?,
                    l1_block,
                }))
            }
            Some(&AssertionConfirmed::SIGNATURE_HASH) => {
                let event = AssertionConfirmed::decode_log_data(log).map_err(decode)?;
                Self::AssertionConfirmed {
                    hash: event.assertionHash,
                    block_hash: event.blockHash,
                    send_root: event.sendRoot,
                    l1_block,
                }
            }
            Some(&Upgraded::SIGNATURE_HASH) => Self::Admin { event: "Upgraded", l1_block },
            Some(&UpgradedSecondary::SIGNATURE_HASH) => Self::Admin { event: "UpgradedSecondary", l1_block },
            Some(&Paused::SIGNATURE_HASH) => Self::Admin { event: "Paused", l1_block },
            Some(&Unpaused::SIGNATURE_HASH) => Self::Admin { event: "Unpaused", l1_block },
            _ => return Ok(None),
        }))
    }
}
