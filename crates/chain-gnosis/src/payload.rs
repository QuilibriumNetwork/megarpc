//! Building Gnosis blocks from the transaction pool, for development and
//! test chains (megarpc follows real chains; it doesn't produce blocks for
//! them). A trimmed port of reth's `default_ethereum_payload` (MIT/Apache):
//! no blob transactions and no background state-root job.

use std::sync::Arc;

use alloy_consensus::{BlockHeader, Transaction};
use alloy_primitives::U256;
use reth_basic_payload_builder::{
    BuildArguments, BuildOutcome, MissingPayloadBehaviour, PayloadBuilder, PayloadConfig, is_better_payload,
};
use reth_chainspec::ChainSpecProvider;
use reth_ethereum_engine_primitives::{EthBuiltPayload, EthPayloadAttributes};
use reth_ethereum_primitives::TransactionSigned;
use reth_evm::database::StateProviderDatabase;
use reth_evm::execute::{BlockBuilder, BlockBuilderOutcome, BlockExecutionError, BlockExecutor, BlockValidationError};
use reth_evm::{ConfigureEvm, EvmEnv, NextBlockEnvAttributes};
use reth_node_api::{FullNodeTypes, PayloadBuilderError};
use reth_node_builder::components::PayloadBuilderBuilder;
use reth_node_builder::{BuilderContext, PayloadBuilderConfig};
use reth_payload_primitives::PayloadAttributes;
use reth_primitives_traits::transaction::error::InvalidTransactionError;
use reth_storage_api::StateProvider;
use reth_storage_api::StateProviderFactory;
use reth_transaction_pool::error::{Eip4844PoolTransactionError, InvalidPoolTransactionError};
use reth_transaction_pool::{BestTransactions, BestTransactionsAttributes, PoolTransaction, TransactionPool};

use crate::GnosisChainSpec;
use crate::engine::GnosisBuiltPayload;
use crate::evm::GnosisEvmConfig;
use crate::node::GnosisNode;

/// Builds [`GnosisPayloadBuilder`].
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct GnosisPayloadBuilderBuilder;

impl<N, Pool> PayloadBuilderBuilder<N, Pool, GnosisEvmConfig> for GnosisPayloadBuilderBuilder
where
    N: FullNodeTypes<Types = GnosisNode>,
    Pool: TransactionPool<Transaction: PoolTransaction<Consensus = TransactionSigned>> + Unpin + 'static,
{
    type PayloadBuilder = GnosisPayloadBuilder<Pool, N::Provider>;

    async fn build_payload_builder(
        self,
        ctx: &BuilderContext<N>,
        pool: Pool,
        evm_config: GnosisEvmConfig,
    ) -> eyre::Result<Self::PayloadBuilder> {
        let conf = ctx.payload_builder_config();
        Ok(GnosisPayloadBuilder { client: ctx.provider().clone(), pool, evm_config, extra_data: conf.extra_data() })
    }
}

/// Builds Gnosis blocks from the pool's best transactions, keeping the
/// parent's gas limit.
#[derive(Clone, Debug)]
pub struct GnosisPayloadBuilder<Pool, Client> {
    client: Client,
    pool: Pool,
    evm_config: GnosisEvmConfig,
    extra_data: alloy_primitives::Bytes,
}

impl<Pool, Client> GnosisPayloadBuilder<Pool, Client>
where
    Client: StateProviderFactory + ChainSpecProvider<ChainSpec = GnosisChainSpec> + Clone,
    Pool: TransactionPool<Transaction: PoolTransaction<Consensus = TransactionSigned>>,
{
    fn build(
        &self,
        args: BuildArguments<EthPayloadAttributes, GnosisBuiltPayload>,
        with_transactions: bool,
    ) -> Result<BuildOutcome<GnosisBuiltPayload>, PayloadBuilderError> {
        let BuildArguments { mut cached_reads, config, cancel, best_payload, .. } = args;
        let PayloadConfig { parent_header, attributes, .. } = config;

        let state_provider = self.client.state_by_block_hash(parent_header.hash())?;
        let evm_state_provider = (&state_provider).into_evm_state_provider();
        let state = StateProviderDatabase::new(&evm_state_provider);
        let db = cached_reads.as_db_mut(state);

        let mut builder = self
            .evm_config
            .builder_for_next_block(
                db,
                &parent_header,
                NextBlockEnvAttributes {
                    timestamp: attributes.timestamp(),
                    suggested_fee_recipient: attributes.suggested_fee_recipient,
                    prev_randao: attributes.prev_randao,
                    gas_limit: parent_header.gas_limit(),
                    parent_beacon_block_root: attributes.parent_beacon_block_root(),
                    withdrawals: attributes.withdrawals.clone().map(Into::into),
                    extra_data: self.extra_data.clone(),
                    slot_number: attributes.slot_number(),
                },
            )
            .map_err(PayloadBuilderError::other)?;
        // From Amsterdam the block commits to its access list (EIP-7928).
        if reth_chainspec::EthereumHardforks::is_amsterdam_active_at_timestamp(
            &*self.client.chain_spec(),
            attributes.timestamp(),
        ) {
            builder.executor_mut().enable_block_access_list_builder();
        }
        builder.apply_pre_execution_changes().map_err(|err| PayloadBuilderError::Internal(err.into()))?;

        let block_gas_limit: u64 = builder.evm_env().block_env().gas_limit.saturating_to();
        let base_fee = builder.evm_env().block_base_fee();
        let mut gas_used = 0;
        let mut total_fees = U256::ZERO;
        if with_transactions {
            let mut best_txs =
                self.pool.best_transactions_with_attributes(BestTransactionsAttributes::new(base_fee, None));
            while let Some(pool_tx) = best_txs.next() {
                if pool_tx.gas_limit() > block_gas_limit.saturating_sub(gas_used) {
                    best_txs.mark_invalid(
                        &pool_tx,
                        InvalidPoolTransactionError::ExceedsGasLimit(pool_tx.gas_limit(), block_gas_limit - gas_used),
                    );
                    continue;
                }
                if cancel.is_cancelled() {
                    return Ok(BuildOutcome::Cancelled);
                }
                let tx = pool_tx.to_consensus();
                if tx.blob_count().is_some() {
                    best_txs.mark_invalid(
                        &pool_tx,
                        InvalidPoolTransactionError::Eip4844(Eip4844PoolTransactionError::MissingEip4844BlobSidecar),
                    );
                    continue;
                }
                let miner_fee = tx.effective_tip_per_gas(base_fee).unwrap_or_default();
                match builder.execute_transaction(tx) {
                    Ok(gas) => {
                        let used = gas.tx_gas_used();
                        gas_used += used;
                        total_fees += U256::from(miner_fee) * U256::from(used);
                    }
                    Err(BlockExecutionError::Validation(BlockValidationError::InvalidTx { .. })) => {
                        best_txs.mark_invalid(
                            &pool_tx,
                            InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported),
                        );
                    }
                    Err(err) => return Err(PayloadBuilderError::evm(err)),
                }
            }
            if !is_better_payload(best_payload.as_ref(), total_fees) {
                drop(builder);
                return Ok(BuildOutcome::Aborted { fees: total_fees, cached_reads });
            }
        }

        let BlockBuilderOutcome { execution_result, block, block_access_list, .. } =
            builder.finish(&state_provider, None)?;
        let requests = reth_chainspec::EthereumHardforks::is_prague_active_at_timestamp(
            &*self.client.chain_spec(),
            attributes.timestamp(),
        )
        .then_some(execution_result.requests);
        let block_access_list = block_access_list.map(|bal| bal.split().1);
        let payload =
            GnosisBuiltPayload(EthBuiltPayload::new(Arc::new(block), total_fees, requests, block_access_list));
        Ok(BuildOutcome::Better { payload, cached_reads })
    }
}

impl<Pool, Client> PayloadBuilder for GnosisPayloadBuilder<Pool, Client>
where
    Client: StateProviderFactory + ChainSpecProvider<ChainSpec = GnosisChainSpec> + Clone,
    Pool: TransactionPool<Transaction: PoolTransaction<Consensus = TransactionSigned>>,
{
    type Attributes = EthPayloadAttributes;
    type BuiltPayload = GnosisBuiltPayload;

    fn try_build(
        &self,
        args: BuildArguments<EthPayloadAttributes, GnosisBuiltPayload>,
    ) -> Result<BuildOutcome<GnosisBuiltPayload>, PayloadBuilderError> {
        self.build(args, true)
    }

    fn on_missing_payload(
        &self,
        _args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> MissingPayloadBehaviour<Self::BuiltPayload> {
        MissingPayloadBehaviour::AwaitInProgress
    }

    fn build_empty_payload(
        &self,
        config: PayloadConfig<EthPayloadAttributes, crate::GnosisHeader>,
    ) -> Result<GnosisBuiltPayload, PayloadBuilderError> {
        let args = BuildArguments::new(Default::default(), Default::default(), None, config, Default::default(), None);
        self.build(args, false)?.into_payload().ok_or(PayloadBuilderError::MissingPayload)
    }
}
