//! EVM config for vanilla optimism.
//!
//! megarpc: ported to reth v2.11, whose execution traits are evm2's. The EVM is op-revm on evm2
//! and the block executor is alloy-op-evm's (both ported); upstream builds on alloy-evm and revm.
//! Lagoon's SDM post-exec refunds are verified and settled; a producing block refunds nothing, as
//! under upstream's default refund policy (see `alloy_op_evm::post_exec`).

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/paradigmxyz/reth/main/assets/reth-docs.png",
    html_favicon_url = "https://avatars0.githubusercontent.com/u/97369466?s=256",
    issue_tracker_base_url = "https://github.com/paradigmxyz/reth/issues/"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]

extern crate alloc;

use alloc::{string::ToString, sync::Arc};
use alloy_consensus::{BlockHeader, Header};
use alloy_op_evm::{
    NextEvmEnvAttributes, OpEvmEnv, OpEvmTypes, OpReceiptBuilder, evm_env_for_op_block,
    evm_env_for_op_next_block,
};
use alloy_primitives::B256;
use core::fmt::Debug;
use op_alloy_consensus::{
    EIP1559ParamError, OpTransaction as OpConsensusTransaction, PostExecPayloadValidationError,
    parse_post_exec_payload_from_transactions, validate_post_exec_entry_count,
};
use reth_chainspec::EthChainSpec;
use reth_evm::{BlockExecutorFactory, ConfigureEvm, FromTxWithEncoded, TransactionEnvMut};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_forks::OpHardforks;
use reth_optimism_primitives::{DepositReceipt, OpPrimitives};
use reth_primitives_traits::{NodePrimitives, SealedBlock, SealedHeader, SignedTransaction};

#[allow(unused_imports)]
use {
    alloy_eips::Decodable2718,
    alloy_primitives::Bytes,
    op_alloy_rpc_types_engine::OpExecutionData,
    reth_evm::{EvmEnvFor, ExecutionCtxFor},
    reth_primitives_traits::{TxTy, WithEncoded},
    reth_storage_errors::any::AnyError,
};

#[cfg(feature = "std")]
use {
    alloy_op_evm::evm_env_for_op_payload,
    reth_evm::{ConfigureEngineEvm, ExecutableTxIterator},
};

mod config;
pub use config::{OpNextBlockEnvAttributes, revm_spec, revm_spec_by_timestamp_after_bedrock};
mod execute;
pub use execute::*;
pub mod l1;
pub use l1::*;
mod receipts;
pub use receipts::*;
mod build;
pub use build::OpBlockAssembler;

mod error;
pub use error::{L1BlockInfoError, OpBlockExecutionError};

pub mod tx;
pub use tx::{OpTxEnvConverter, OpTxEnvelope};

pub use alloy_op_evm::{
    OpBlockExecutionCtx, OpBlockExecutor, OpBlockExecutorFactory, OpEvm, OpEvmFactory,
    PostExecAdjustment, PostExecExecutorExt, PostExecMode, PreRefundGasUsed,
};

mod post_exec_ext;
pub use post_exec_ext::ConfigurePostExecEvm;

mod sdm_metrics;
pub use sdm_metrics::report_post_exec_validation_failure;

/// Optimism-related EVM configuration.
///
/// megarpc: the EVM factory is fixed to alloy-op-evm's [`OpEvmFactory`] (op-revm on evm2);
/// upstream is generic over an alloy-evm factory, used to install SDM refund policies.
#[derive(Debug)]
pub struct OpEvmConfig<
    ChainSpec = OpChainSpec,
    N: NodePrimitives = OpPrimitives,
    R = OpRethReceiptBuilder,
> {
    /// Inner [`OpBlockExecutorFactory`].
    pub executor_factory: OpBlockExecutorFactory<R, Arc<ChainSpec>>,
    /// Optimism block assembler.
    pub block_assembler: OpBlockAssembler<ChainSpec>,
    #[doc(hidden)]
    pub _pd: core::marker::PhantomData<N>,
}

impl<ChainSpec, N: NodePrimitives, R: Clone> Clone for OpEvmConfig<ChainSpec, N, R> {
    fn clone(&self) -> Self {
        Self {
            executor_factory: self.executor_factory.clone(),
            block_assembler: self.block_assembler.clone(),
            _pd: self._pd,
        }
    }
}

impl<ChainSpec: EthChainSpec<Header = Header> + OpHardforks> OpEvmConfig<ChainSpec> {
    /// Creates a new [`OpEvmConfig`] with the given chain spec for OP chains.
    pub fn optimism(chain_spec: Arc<ChainSpec>) -> Self {
        Self::new(chain_spec, OpRethReceiptBuilder::default())
    }
}

impl<ChainSpec, N: NodePrimitives, R> OpEvmConfig<ChainSpec, N, R> {
    /// Creates a new [`OpEvmConfig`] with an explicit EVM factory.
    pub fn new_with_evm_factory(
        chain_spec: Arc<ChainSpec>,
        receipt_builder: R,
        evm_factory: OpEvmFactory,
    ) -> Self {
        sdm_metrics::register_sdm_metrics_at_zero();
        Self {
            block_assembler: OpBlockAssembler::new(chain_spec.clone()),
            executor_factory: OpBlockExecutorFactory::new(receipt_builder, chain_spec, evm_factory),
            _pd: core::marker::PhantomData,
        }
    }

    /// Creates a new [`OpEvmConfig`] with the given chain spec.
    pub fn new(chain_spec: Arc<ChainSpec>, receipt_builder: R) -> Self {
        Self::new_with_evm_factory(chain_spec, receipt_builder, OpEvmFactory::default())
    }
}

/// Returns true when SDM post-exec transactions are consensus-active at `timestamp`.
///
/// Defers to the hardfork where SDM is activated, matching op-node's `IsSDM` and kona's
/// `is_sdm_active`.
///
/// Single source of truth for the SDM protocol gate: call sites holding only a chain spec should
/// route through this rather than calling the underlying fork accessor directly.
pub fn is_sdm_active_at_timestamp(chain_spec: &impl OpHardforks, timestamp: u64) -> bool {
    chain_spec.is_lagoon_active_at_timestamp(timestamp)
}

fn post_exec_mode_from_transactions<'a, I, T>(
    transactions: I,
    block_number: u64,
    sdm_active: bool,
) -> PostExecMode
where
    I: IntoIterator<Item = &'a T>,
    T: OpConsensusTransaction + 'a,
{
    match parse_post_exec_payload_from_transactions(transactions, block_number, sdm_active) {
        Ok(parsed) => parsed
            .inspect(|_| sdm_metrics::report_post_exec_validation_ok())
            .map_or_else(PostExecMode::default, |parsed| PostExecMode::Verify(parsed.payload)),
        Err(error) => {
            sdm_metrics::report_post_exec_validation_failure(block_number, error);
            PostExecMode::Invalid(error.to_string())
        }
    }
}

/// Runs the encoded-transaction preflight for an Engine API payload; a rejection is counted
/// under its failed rule before the parse ever runs, so the preflight's reasons reach the same
/// counters as the parse path's.
#[cfg(feature = "std")]
pub(crate) fn preflight_post_exec_payload(
    transactions: &[Bytes],
    block_number: u64,
) -> Result<(), PostExecPayloadValidationError> {
    validate_post_exec_entry_count(transactions).inspect_err(|error| {
        sdm_metrics::report_post_exec_validation_failure(block_number, *error);
    })
}

/// Runs the encoded-transaction preflight for payload-builder attributes
/// (`forkchoiceUpdated` with transactions); a rejection is logged against the parent block hash
/// and counted under the failed rule and as a failed validation.
pub fn validate_post_exec_attributes(
    transactions: &[Bytes],
    parent_hash: B256,
) -> Result<(), PostExecPayloadValidationError> {
    validate_post_exec_entry_count(transactions).inspect_err(|error| {
        sdm_metrics::report_post_exec_attributes_rejection(parent_hash, *error);
    })
}

impl<ChainSpec, N, R> OpEvmConfig<ChainSpec, N, R>
where
    ChainSpec: OpHardforks,
    N: NodePrimitives,
{
    /// Returns the chain spec associated with this configuration.
    pub const fn chain_spec(&self) -> &Arc<ChainSpec> {
        self.executor_factory.spec()
    }

    /// Returns true when SDM post-exec transactions are consensus-active at `timestamp`.
    ///
    /// See the free [`is_sdm_active_at_timestamp`] function, which this delegates to.
    pub fn is_sdm_active_at_timestamp(&self, timestamp: u64) -> bool {
        crate::is_sdm_active_at_timestamp(self.chain_spec(), timestamp)
    }

    /// Builds a block execution context with an optional post-exec mode override.
    pub fn context_for_block_with_post_exec_mode(
        &self,
        block: &SealedBlock<N::Block>,
        post_exec_mode: Option<PostExecMode>,
    ) -> OpBlockExecutionCtx {
        OpBlockExecutionCtx {
            parent_hash: block.header().parent_hash(),
            // No parent header on this path to detect fork-activation blocks, so the executor's
            // check is skipped; the derivation layer enforces the rule instead.
            no_user_tx_activation_block: false,
            parent_beacon_block_root: block.header().parent_beacon_block_root(),
            extra_data: block.header().extra_data().clone(),
            post_exec_mode: post_exec_mode.unwrap_or_default(),
        }
    }

    /// Builds a next-block execution context with the provided post-exec mode.
    pub fn context_for_next_block_with_post_exec_mode(
        &self,
        parent: &SealedHeader<N::BlockHeader>,
        attributes: OpNextBlockEnvAttributes,
        post_exec_mode: PostExecMode,
    ) -> OpBlockExecutionCtx {
        OpBlockExecutionCtx {
            parent_hash: parent.hash(),
            no_user_tx_activation_block: self
                .chain_spec()
                .is_no_user_tx_activation_block(parent.timestamp(), attributes.timestamp),
            parent_beacon_block_root: attributes.parent_beacon_block_root,
            extra_data: attributes.extra_data,
            post_exec_mode,
        }
    }
}

/// UPSTREAM-MIRROR(copy): reth@op-v2.7.0-1 `reth_evm_ethereum::EthEvmConfig`
///
/// Mirrors upstream `ConfigureEvm` plumbing with OP environments and execution context.
/// megarpc: on reth v2.11's `ConfigureEvm`, whose environment is evm2's.
impl<ChainSpec, N, R> ConfigureEvm for OpEvmConfig<ChainSpec, N, R>
where
    ChainSpec: EthChainSpec<Header = Header> + OpHardforks,
    N: NodePrimitives<
            Receipt = R::Receipt,
            SignedTx = R::Transaction,
            BlockHeader = Header,
            BlockBody = alloy_consensus::BlockBody<R::Transaction>,
            Block = alloy_consensus::Block<R::Transaction>,
        >,
    OpTxEnvelope: FromTxWithEncoded<N::SignedTx> + TransactionEnvMut,
    N::SignedTx: OpConsensusTransaction,
    R: OpReceiptBuilder<
            Receipt: DepositReceipt,
            Transaction: SignedTransaction + OpConsensusTransaction,
        >,
    OpBlockExecutorFactory<R, Arc<ChainSpec>>: for<'a> BlockExecutorFactory<
            EvmTypes = OpEvmTypes,
            EvmEnv = OpEvmEnv,
            ExecutionCtx<'a> = OpBlockExecutionCtx,
            Transaction = R::Transaction,
            Receipt = R::Receipt,
        >,
    Self: Send + Sync + Unpin + Clone + 'static,
{
    type Primitives = N;
    type Error = EIP1559ParamError;
    type NextBlockEnvCtx = OpNextBlockEnvAttributes;
    type BlockExecutorFactory = OpBlockExecutorFactory<R, Arc<ChainSpec>>;
    type BlockAssembler = OpBlockAssembler<ChainSpec>;

    fn block_executor_factory(&self) -> &Self::BlockExecutorFactory {
        &self.executor_factory
    }

    fn block_assembler(&self) -> &Self::BlockAssembler {
        &self.block_assembler
    }

    fn evm_env(&self, header: &Header) -> Result<OpEvmEnv, Self::Error> {
        Ok(evm_env_for_op_block(header, self.chain_spec(), self.chain_spec().chain().id()))
    }

    fn next_evm_env(
        &self,
        parent: &Header,
        attributes: &Self::NextBlockEnvCtx,
    ) -> Result<OpEvmEnv, Self::Error> {
        Ok(evm_env_for_op_next_block(
            parent,
            NextEvmEnvAttributes {
                timestamp: attributes.timestamp,
                suggested_fee_recipient: attributes.suggested_fee_recipient,
                prev_randao: attributes.prev_randao,
                gas_limit: attributes.gas_limit,
            },
            self.chain_spec().next_block_base_fee(parent, attributes.timestamp).unwrap_or_default(),
            self.chain_spec(),
            self.chain_spec().chain().id(),
        ))
    }

    fn context_for_block<'a>(
        &self,
        block: &'a SealedBlock<N::Block>,
    ) -> Result<OpBlockExecutionCtx, Self::Error>
    where
        Self: 'a,
    {
        let post_exec_mode = post_exec_mode_from_transactions(
            block.body().transactions(),
            block.header().number(),
            self.is_sdm_active_at_timestamp(block.header().timestamp()),
        );

        Ok(self.context_for_block_with_post_exec_mode(block, Some(post_exec_mode)))
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<N::BlockHeader>,
        attributes: Self::NextBlockEnvCtx,
    ) -> Result<OpBlockExecutionCtx, Self::Error> {
        Ok(self.context_for_next_block_with_post_exec_mode(
            parent,
            attributes,
            PostExecMode::default(),
        ))
    }

    /// UPSTREAM-MIRROR(override): reth@op-v2.8.1-0 `reth_evm::ConfigureEvm::reuses_prewarm_results`
    ///
    /// Always `false`: OP execution adds per-transaction fee and post-exec work that a speculative
    /// prewarm result does not capture, so committing one would diverge from executing the
    /// transaction. `prewarm_tx_result` and `speculative_next_evm_env` are only called when this
    /// returns `true`, so their defaults never run.
    fn reuses_prewarm_results(&self) -> bool {
        false
    }
}

/// UPSTREAM-MIRROR(copy): reth@op-v2.8.1-0 `reth_evm_ethereum::EthEvmConfig`
///
/// Mirrors upstream payload-to-EVM configuration with OP payload and fork semantics.
/// `tx_iterator_for_payload` recovers senders directly; upstream routes the same recovery through
/// an optional `SenderRecoveryCache`, which only memoizes `try_recover` and so returns the same
/// signer.
#[cfg(feature = "std")]
impl<ChainSpec, N, R> ConfigureEngineEvm<OpExecutionData> for OpEvmConfig<ChainSpec, N, R>
where
    ChainSpec: EthChainSpec<Header = Header> + OpHardforks,
    N: NodePrimitives<
            Receipt = R::Receipt,
            SignedTx = R::Transaction,
            BlockHeader = Header,
            BlockBody = alloy_consensus::BlockBody<R::Transaction>,
            Block = alloy_consensus::Block<R::Transaction>,
        >,
    OpTxEnvelope: FromTxWithEncoded<N::SignedTx> + TransactionEnvMut,
    N::SignedTx: Decodable2718 + OpConsensusTransaction,
    R: OpReceiptBuilder<
            Receipt: DepositReceipt,
            Transaction: SignedTransaction + OpConsensusTransaction,
        >,
    OpBlockExecutorFactory<R, Arc<ChainSpec>>: for<'a> BlockExecutorFactory<
            EvmTypes = OpEvmTypes,
            EvmEnv = OpEvmEnv,
            ExecutionCtx<'a> = OpBlockExecutionCtx,
            Transaction = R::Transaction,
            Receipt = R::Receipt,
        >,
    Self: Send + Sync + Unpin + Clone + 'static,
{
    fn evm_env_for_payload(
        &self,
        payload: &OpExecutionData,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        Ok(evm_env_for_op_payload(
            &payload.payload,
            self.chain_spec(),
            self.chain_spec().chain().id(),
        ))
    }

    fn context_for_payload<'a>(
        &self,
        payload: &'a OpExecutionData,
    ) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        let block_number = payload.payload.block_number();
        let post_exec_mode = preflight_post_exec_payload(payload.payload.transactions(), block_number)
            .map_err(|error| error.to_string())
            .and_then(|()| {
                payload
                    .payload
                    .transactions()
                    .iter()
                    .map(|encoded| TxTy::<Self::Primitives>::decode_2718_exact(encoded.as_ref()))
                    .collect::<Result<alloc::vec::Vec<_>, _>>()
                    .map_err(|error| {
                        tracing::warn!(block_number, %error, "payload rejected: transaction failed to decode");
                        // Defensive: the engine's payload-to-block conversion normally reports
                        // decoding failures first. Use Invalid to retain validation classification
                        // here even for non-PostExec transactions; the reason identifies the source.
                        alloc::format!("transaction envelope decoding failed: {error}")
                    })
            })
            .map_or_else(PostExecMode::Invalid, |transactions| {
                post_exec_mode_from_transactions(
                    transactions.iter(),
                    block_number,
                    self.is_sdm_active_at_timestamp(payload.payload.timestamp()),
                )
            });

        Ok(OpBlockExecutionCtx {
            parent_hash: payload.payload.parent_hash(),
            // No parent header on this path to detect fork-activation blocks, so the executor's
            // check is skipped; the derivation layer enforces the rule instead.
            no_user_tx_activation_block: false,
            parent_beacon_block_root: payload.sidecar.parent_beacon_block_root(),
            extra_data: payload.payload.as_v1().extra_data.clone(),
            post_exec_mode,
        })
    }

    fn tx_iterator_for_payload(
        &self,
        payload: &OpExecutionData,
    ) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        // Background conversion can start before context_for_payload runs. Keep the raw
        // entry-count guard here too, but defer errors to iterator items so the execution
        // context can reject the block with PostExecMode::Invalid.
        let preflight = validate_post_exec_entry_count(payload.payload.transactions());
        let transactions = payload.payload.transactions().clone();
        let convert = move |encoded: Bytes| {
            preflight.map_err(AnyError::new)?;
            let tx = TxTy::<Self::Primitives>::decode_2718_exact(encoded.as_ref())
                .map_err(AnyError::new)?;
            let signer = tx.try_recover().map_err(AnyError::new)?;
            Ok::<_, AnyError>(WithEncoded::new(encoded, tx.with_signer(signer)))
        };

        Ok((transactions, convert))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Block, BlockBody, Header, Sealable};
    use alloy_genesis::Genesis;
    use alloy_primitives::{U256, bytes};
    use evm2::evm::InMemoryDB;
    use op_alloy_consensus::{SDMGasEntry, TxDeposit, build_post_exec_tx};
    use op_alloy_rpc_types_engine::OpExecutionPayload;
    use op_revm::OpSpecId;
    use reth_chainspec::ChainSpec;
    use reth_optimism_chainspec::{OP_MAINNET, OpChainSpec, OpChainSpecBuilder};
    use reth_optimism_primitives::{OpBlock, OpTransactionSigned};
    use reth_primitives_traits::SealedBlock;
    use std::sync::Arc;

    fn test_evm_config() -> OpEvmConfig {
        OpEvmConfig::optimism(OP_MAINNET.clone())
    }

    fn lagoon_at_timestamp_chain_spec(activation: u64) -> Arc<OpChainSpec> {
        Arc::new(
            OpChainSpecBuilder::default()
                .chain(10.into())
                .genesis(Genesis::default())
                .with_fork(
                    reth_optimism_forks::OpHardfork::Lagoon,
                    reth_chainspec::ForkCondition::Timestamp(activation),
                )
                .build(),
        )
    }

    #[test]
    fn never_reuses_prewarm_results() {
        assert!(!test_evm_config().reuses_prewarm_results());
    }

    #[test]
    fn sdm_rides_lagoon_activation() {
        // SDM follows Lagoon: inactive before activation, active at and after it.
        let evm_config = OpEvmConfig::optimism(lagoon_at_timestamp_chain_spec(100));

        assert!(!evm_config.is_sdm_active_at_timestamp(0));
        assert!(!evm_config.is_sdm_active_at_timestamp(99));
        assert!(evm_config.is_sdm_active_at_timestamp(100));
        assert!(evm_config.is_sdm_active_at_timestamp(101));
        assert!(evm_config.is_sdm_active_at_timestamp(u64::MAX));
    }

    #[test]
    fn sdm_inactive_without_lagoon_schedule() {
        // Without a Lagoon schedule, SDM never activates — even at far-future timestamps.
        let chain_spec = Arc::new(
            OpChainSpecBuilder::default().chain(10.into()).genesis(Genesis::default()).build(),
        );
        let evm_config = OpEvmConfig::optimism(chain_spec);

        assert!(!evm_config.is_sdm_active_at_timestamp(0));
        assert!(!evm_config.chain_spec().is_lagoon_active_at_timestamp(u64::MAX));
        assert!(!evm_config.is_sdm_active_at_timestamp(u64::MAX));
    }

    fn block_with_post_exec_tx(
        number: u64,
        timestamp: u64,
        tx_block_number: u64,
    ) -> SealedBlock<OpBlock> {
        SealedBlock::new_unhashed(Block::<OpTransactionSigned> {
            header: Header { number, timestamp, ..Default::default() },
            body: BlockBody {
                transactions: vec![
                    OpTransactionSigned::Deposit(TxDeposit::default().seal_slow()),
                    OpTransactionSigned::PostExec(
                        build_post_exec_tx(
                            tx_block_number,
                            vec![SDMGasEntry { index: 0, gas_refund: 1 }],
                        )
                        .seal_slow(),
                    ),
                ],
                ..Default::default()
            },
        })
    }

    // Valid payloads enter Verify mode; parser failures become `Invalid` for the executor.
    #[test]
    fn context_for_block_applies_sdm_post_exec_mode() {
        let disabled_ctx = test_evm_config()
            .context_for_block(&block_with_post_exec_tx(7, 123, 7))
            .expect("infallible");
        assert!(matches!(disabled_ctx.post_exec_mode, PostExecMode::Invalid(_)));

        let evm_config = OpEvmConfig::optimism(lagoon_at_timestamp_chain_spec(0));
        let ctx = evm_config
            .context_for_block(&block_with_post_exec_tx(7, 123, 7))
            .expect("SDM-enabled block parses");
        let PostExecMode::Verify(payload) = ctx.post_exec_mode else {
            panic!("expected Verify mode");
        };
        assert_eq!(payload.block_number, 7);
        assert_eq!(payload.gas_refund_entries, vec![SDMGasEntry { index: 0, gas_refund: 1 }]);

        let mismatch_ctx =
            evm_config.context_for_block(&block_with_post_exec_tx(7, 123, 8)).expect("infallible");
        assert!(matches!(mismatch_ctx.post_exec_mode, PostExecMode::Invalid(_)));
    }

    #[test]
    fn context_for_payload_defers_parse_failure() {
        let block = block_with_post_exec_tx(7, 123, 8).into_block();
        let (payload, sidecar) = OpExecutionPayload::from_block_slow(&block);
        let execution_data = OpExecutionData::new(payload, sidecar);
        let context = OpEvmConfig::optimism(lagoon_at_timestamp_chain_spec(0))
            .context_for_payload(&execution_data)
            .expect("infallible");

        assert!(matches!(context.post_exec_mode, PostExecMode::Invalid(_)));
    }

    #[test]
    fn context_for_payload_defers_malformed_post_exec_bytes() {
        let block = block_with_post_exec_tx(7, 123, 7).into_block();
        let (payload, sidecar) = OpExecutionPayload::from_block_slow(&block);
        let evm_config = OpEvmConfig::optimism(lagoon_at_timestamp_chain_spec(0));

        let unsupported_version = op_alloy_consensus::PostExecPayload {
            version: op_alloy_consensus::POST_EXEC_PAYLOAD_VERSION + 1,
            block_number: 7,
            gas_refund_entries: vec![SDMGasEntry { index: 0, gas_refund: 1 }],
        };
        let mut encoded_version = vec![op_alloy_consensus::POST_EXEC_TX_TYPE_ID];
        encoded_version.extend_from_slice(&unsupported_version.to_rlp_bytes());
        for encoded in [bytes!("7dc0"), encoded_version.into()] {
            let mut payload = payload.clone();
            *payload.as_v1_mut().transactions.last_mut().expect("block includes PostExec") =
                encoded;
            let execution_data = OpExecutionData::new(payload, sidecar.clone());
            let context = evm_config.context_for_payload(&execution_data).expect("infallible");
            assert!(matches!(context.post_exec_mode, PostExecMode::Invalid(_)));
            assert!(evm_config.tx_iterator_for_payload(&execution_data).is_ok());
        }
    }

    #[test]
    fn context_for_payload_defers_non_post_exec_decode_failure() {
        let mut block = block_with_post_exec_tx(7, 123, 7).into_block();
        block.body.transactions.pop();
        let (mut payload, sidecar) = OpExecutionPayload::from_block_slow(&block);
        payload.as_v1_mut().transactions[0] = bytes!("02c0");
        let execution_data = OpExecutionData::new(payload, sidecar);
        let evm_config = test_evm_config();
        assert!(!evm_config.is_sdm_active_at_timestamp(123));

        let context = evm_config.context_for_payload(&execution_data).expect("infallible");
        let PostExecMode::Invalid(reason) = context.post_exec_mode else {
            panic!("expected Invalid mode for an undecodable non-PostExec transaction");
        };
        assert!(reason.starts_with("transaction envelope decoding failed: "));
        assert!(evm_config.tx_iterator_for_payload(&execution_data).is_ok());
    }

    #[test]
    fn tx_iterator_for_payload_preflights_post_exec_entries() {
        use reth_evm::{ConvertTx, ExecutableTxTuple};

        let evm_config = OpEvmConfig::optimism(lagoon_at_timestamp_chain_spec(0));
        for entry_count in [1, 2, 1024] {
            let mut block = block_with_post_exec_tx(7, 123, 7).into_block();
            *block.body.transactions.last_mut().unwrap() = OpTransactionSigned::PostExec(
                build_post_exec_tx(7, vec![SDMGasEntry { index: 0, gas_refund: 1 }; entry_count])
                    .seal_slow(),
            );
            let (payload, sidecar) = OpExecutionPayload::from_block_slow(&block);
            let execution_data = OpExecutionData::new(payload, sidecar);
            let context = evm_config.context_for_payload(&execution_data).expect("infallible");
            let iterator = evm_config
                .tx_iterator_for_payload(&execution_data)
                .expect("preflight failures are deferred to iterator items");
            let (transactions, convert) = iterator.into_parts();

            if entry_count == 1 {
                assert!(matches!(context.post_exec_mode, PostExecMode::Verify(_)));
                for encoded in transactions {
                    assert!(convert.convert(encoded).is_ok());
                }
            } else {
                assert!(matches!(context.post_exec_mode, PostExecMode::Invalid(_)));
                // Preflight stops at the first excess entry, so the count is a lower bound.
                let expected_reason = PostExecPayloadValidationError::TooManyGasRefundEntries {
                    entry_count: 2,
                    preceding_transaction_count: 1,
                }
                .to_string();
                // Even the valid deposit must fail preflight: the background converter must
                // not decode any envelopes from a payload with an oversized refund list.
                for encoded in transactions {
                    let error =
                        convert.convert(encoded).err().expect("preflight rejects conversion");
                    assert_eq!(error.to_string(), expected_reason);
                }
            }
        }
    }

    #[test]
    fn test_fill_cfg_and_block_env() {
        // Create a default header
        let header = Header::default();

        // Build the ChainSpec for Ethereum mainnet, activating London, Paris, and Shanghai
        // hardforks
        let chain_spec = ChainSpec::builder()
            .chain(0.into())
            .genesis(Genesis::default())
            .london_activated()
            .paris_activated()
            .shanghai_activated()
            .build();

        // Use the `OpEvmConfig` to create the environment based on the ChainSpec and Header
        // (megarpc: the chain id lives in evm2's `Version`, upstream's in revm's `CfgEnv`).
        let evm_env = OpEvmConfig::optimism(Arc::new(OpChainSpec { inner: chain_spec.clone() }))
            .evm_env(&header)
            .unwrap();

        // Assert that the chain ID is correctly set to the chain ID of the ChainSpec
        assert_eq!(evm_env.version.chain_id, chain_spec.chain().id());
    }

    #[test]
    fn test_evm_with_env_default_spec() {
        let evm_config = test_evm_config();

        let evm_env = OpEvmEnv::default();

        let evm = evm_config.evm_with_env(InMemoryDB::default(), evm_env.clone());

        // Check that the EVM environment
        assert_eq!(evm.config_spec_id(), evm_env.spec);
        assert_eq!(evm.version().chain_id, evm_env.version.chain_id);
        assert_eq!(evm.block(), &evm_env.block);
    }

    #[test]
    fn test_evm_with_env_custom_cfg() {
        let evm_config = test_evm_config();

        // Create a custom configuration environment with a chain ID of 111
        let mut evm_env = OpEvmEnv::default();
        evm_env.version.chain_id = 111;

        let evm = evm_config.evm_with_env(InMemoryDB::default(), evm_env);

        // Check that the EVM environment is initialized with the custom environment
        assert_eq!(evm.version().chain_id, 111);
    }

    #[test]
    fn test_evm_with_env_custom_block_and_tx() {
        let evm_config = test_evm_config();

        // Create customs block and tx env
        let mut evm_env = OpEvmEnv::default();
        evm_env.block.basefee = U256::from(1000);
        evm_env.block.gas_limit = U256::from(10_000_000);
        evm_env.block.number = U256::from(42);

        let evm = evm_config.evm_with_env(InMemoryDB::default(), evm_env.clone());

        // Verify that the block and transaction environments are set correctly
        assert_eq!(evm.block(), &evm_env.block);
    }

    #[test]
    fn test_evm_with_spec_id() {
        let evm_config = test_evm_config();

        let evm_env = OpEvmEnv::new(OpSpecId::ECOTONE, Default::default(), 10);

        let evm = evm_config.evm_with_env(InMemoryDB::default(), evm_env);

        assert_eq!(evm.config_spec_id(), OpSpecId::ECOTONE);
        assert_eq!(evm.version().chain_id, 10);
    }

    /// The environments built from a header and from a parent with the next block's attributes
    /// agree on the same block (megarpc addition).
    #[test]
    fn header_and_next_block_environments_agree() {
        let evm_config = test_evm_config();
        let chain_spec = evm_config.chain_spec().clone();
        let parent = Header {
            number: 1,
            timestamp: 1_764_691_201, // OP mainnet Jovian
            gas_limit: 40_000_000,
            base_fee_per_gas: Some(1_000_000),
            extra_data: bytes!("0100000032000000080000000000000000"),
            ..Default::default()
        };
        let attributes = OpNextBlockEnvAttributes {
            timestamp: parent.timestamp + 2,
            suggested_fee_recipient: alloy_primitives::Address::repeat_byte(0x11),
            prev_randao: B256::repeat_byte(0x22),
            gas_limit: parent.gas_limit,
            parent_beacon_block_root: Some(B256::repeat_byte(0x33)),
            extra_data: parent.extra_data.clone(),
        };
        let next = evm_config.next_evm_env(&parent, &attributes).unwrap();
        let header = Header {
            number: 2,
            timestamp: attributes.timestamp,
            beneficiary: attributes.suggested_fee_recipient,
            mix_hash: attributes.prev_randao,
            gas_limit: attributes.gas_limit,
            base_fee_per_gas: Some(next.block.basefee.saturating_to()),
            ..Default::default()
        };
        let from_header = evm_config.evm_env(&header).unwrap();
        assert_eq!(next.spec, from_header.spec);
        assert_eq!(next.block, from_header.block);
        assert_eq!(next.version.chain_id, chain_spec.chain().id());
        assert_eq!(next.block.blob_basefee, U256::from(1));
    }
}
