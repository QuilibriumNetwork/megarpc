//! Monad's EVM configuration for reth: [`crate::executor`]'s factory, environments from headers by
//! revision, and blocks assembled from execution output (reth needs an assembler; megarpc doesn't
//! produce Monad blocks).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use alloy_consensus::proofs::{calculate_receipt_root, calculate_transaction_root};
use alloy_consensus::{BlockHeader, EMPTY_OMMER_ROOT_HASH, Header, TxReceipt};
use alloy_primitives::{Address, B256, Bloom, U256};
use alloy_trie::EMPTY_ROOT_HASH;
use reth_ethereum_primitives::{Block, BlockBody, EthPrimitives};
use reth_evm::{
    BlockAssembler, BlockAssemblerInput, BlockExecutionError, ConfigureEvm, EvmEnvFor, ExecutionCtxFor,
    NextBlockEnvAttributes,
};
use reth_evm_ethereum::EthEvmEnv;
use reth_primitives_traits::{SealedBlock, SealedHeader};

use crate::chainspec::{MIN_BASE_FEE, MonadChain};
use crate::evm::{MonadBlockExt, MonadEvmTypes, MonadSpecId, version_of};
use crate::executor::{MonadBlockExecutorFactory, MonadExecutionCtx, evm_env};
use crate::reserve::ChainContext;

/// Assembles Monad blocks (for simulations; consensus forms real ones).
#[derive(Clone, Debug, Default)]
pub struct MonadBlockAssembler;

impl BlockAssembler<MonadBlockExecutorFactory> for MonadBlockAssembler {
    type Block = Block;

    fn assemble_block(
        &self,
        input: BlockAssemblerInput<'_, '_, MonadBlockExecutorFactory, Header>,
    ) -> Result<Block, BlockExecutionError> {
        let BlockAssemblerInput { evm_env, parent, transactions, output, state_root, .. } = input;
        let receipts_with_bloom: Vec<_> = output.receipts.iter().map(TxReceipt::with_bloom_ref).collect();
        let logs_bloom = receipts_with_bloom.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.bloom_ref());
        let header = Header {
            parent_hash: parent.hash(),
            ommers_hash: EMPTY_OMMER_ROOT_HASH,
            beneficiary: evm_env.block.beneficiary,
            state_root,
            transactions_root: calculate_transaction_root(&transactions),
            receipts_root: calculate_receipt_root(&receipts_with_bloom),
            logs_bloom,
            number: evm_env.block.number.saturating_to(),
            gas_limit: evm_env.block.gas_limit.saturating_to(),
            gas_used: output.gas_used,
            timestamp: evm_env.block.timestamp.saturating_to(),
            mix_hash: evm_env.block.prevrandao.into(),
            base_fee_per_gas: Some(evm_env.block.basefee.saturating_to()),
            withdrawals_root: Some(EMPTY_ROOT_HASH),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            requests_hash: Some(B256::ZERO),
            ..Default::default()
        };
        Ok(Block {
            header,
            body: BlockBody { transactions, ommers: Vec::new(), withdrawals: Some(Default::default()) },
        })
    }
}

/// A block's senders and authorities, as one set.
pub type SenderSet = Arc<HashSet<Address>>;

/// A recent block: its parent, number and senders.
#[derive(Clone, Debug)]
struct Recent {
    parent: B256,
    number: u64,
    senders: SenderSet,
}

/// Recent blocks' senders and authorities, by hash, with each one's parent (for the reserve
/// balance's chain context).
#[derive(Clone, Debug, Default)]
pub struct RecentSenders(Arc<Mutex<HashMap<B256, Recent>>>);

impl RecentSenders {
    /// Blocks kept (the context looks two back).
    const KEEP: u64 = 64;

    pub fn remember(&self, hash: B256, parent: B256, number: u64, senders: SenderSet) {
        let mut recent = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        recent.insert(hash, Recent { parent, number, senders });
        recent.retain(|_, r| r.number + Self::KEEP >= number);
    }

    /// The parent's and grandparent's sets of a block whose parent is `parent` (empty where
    /// unknown).
    pub fn parents(&self, parent: B256) -> (SenderSet, SenderSet) {
        let recent = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(p) = recent.get(&parent) else { return Default::default() };
        let grandparent = recent.get(&p.parent).map(|g| g.senders.clone()).unwrap_or_default();
        (p.senders.clone(), grandparent)
    }
}

/// Each transaction's authorities (`None` where one doesn't recover).
pub type Authorities = Vec<Vec<Option<Address>>>;

/// A block's transactions' senders and authorities.
pub fn senders_and_authorities(
    transactions: &[reth_ethereum_primitives::TransactionSigned],
) -> Result<(Vec<Address>, Authorities), alloy_consensus::crypto::RecoveryError> {
    use alloy_consensus::Transaction as _;
    use alloy_consensus::transaction::SignerRecoverable as _;
    let mut senders = Vec::with_capacity(transactions.len());
    let mut authorities = Vec::with_capacity(transactions.len());
    for tx in transactions {
        senders.push(tx.recover_signer()?);
        authorities.push(
            tx.authorization_list()
                .map(|list| list.iter().map(|a| a.recover_authority().ok()).collect())
                .unwrap_or_default(),
        );
    }
    Ok((senders, authorities))
}

/// Monad's EVM configuration.
#[derive(Clone, Debug)]
pub struct MonadEvmConfig {
    factory: MonadBlockExecutorFactory,
    assembler: MonadBlockAssembler,
    pub recent: RecentSenders,
}

impl MonadEvmConfig {
    pub fn new(chain: Arc<MonadChain>) -> Self {
        Self {
            factory: MonadBlockExecutorFactory::new(chain),
            assembler: MonadBlockAssembler,
            recent: RecentSenders::default(),
        }
    }

    pub fn chain(&self) -> &Arc<MonadChain> {
        self.factory.chain()
    }

    /// The chain context of `block`, recording its own senders for the blocks after it.
    pub fn chain_context(
        &self,
        block: &SealedBlock<Block>,
    ) -> Result<Arc<ChainContext>, alloy_consensus::crypto::RecoveryError> {
        let (senders, authorities) = senders_and_authorities(&block.body().transactions)?;
        let set = Arc::new(crate::reserve::block_set(&senders, &authorities));
        let header = block.header();
        let (parent, grandparent) = self.recent.parents(header.parent_hash);
        self.recent.remember(block.hash(), header.parent_hash, header.number, set);
        Ok(Arc::new(ChainContext::new(senders, authorities, parent, grandparent)))
    }
}

impl ConfigureEvm for MonadEvmConfig {
    type Primitives = EthPrimitives;
    type Error = alloy_consensus::crypto::RecoveryError;
    type NextBlockEnvCtx = NextBlockEnvAttributes;
    type BlockExecutorFactory = MonadBlockExecutorFactory;
    type BlockAssembler = MonadBlockAssembler;

    fn block_executor_factory(&self) -> &MonadBlockExecutorFactory {
        &self.factory
    }

    fn block_assembler(&self) -> &MonadBlockAssembler {
        &self.assembler
    }

    fn evm_env(&self, header: &Header) -> Result<EvmEnvFor<Self>, Self::Error> {
        Ok(evm_env(self.chain(), header))
    }

    /// The next block's environment, for simulations: the lowest base fee.
    fn next_evm_env(
        &self,
        parent: &Header,
        attributes: &NextBlockEnvAttributes,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        let chain = self.chain();
        let revision = chain.revision(attributes.timestamp);
        let block = evm2::env::BlockEnvExt {
            number: U256::from(parent.number() + 1),
            beneficiary: attributes.suggested_fee_recipient,
            timestamp: U256::from(attributes.timestamp),
            gas_limit: U256::from(attributes.gas_limit),
            basefee: U256::from(MIN_BASE_FEE),
            prevrandao: attributes.prev_randao.into(),
            blob_basefee: U256::from(1),
            ext: MonadBlockExt { revision },
            ..Default::default()
        };
        Ok(EthEvmEnv::<MonadEvmTypes>::new_with_version(MonadSpecId::of(revision), block, version_of(chain, revision)))
    }

    fn context_for_block<'a>(&self, block: &'a SealedBlock<Block>) -> Result<ExecutionCtxFor<'a, Self>, Self::Error>
    where
        Self: 'a,
    {
        let chain_ctx = self.chain_context(block)?;
        Ok(MonadExecutionCtx::for_header(block.header(), block.body().transactions.len(), chain_ctx))
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<Header>,
        attributes: NextBlockEnvAttributes,
    ) -> Result<ExecutionCtxFor<'_, Self>, Self::Error> {
        Ok(MonadExecutionCtx {
            parent_hash: parent.hash(),
            number: parent.number() + 1,
            timestamp: attributes.timestamp,
            parent_beacon_block_root: attributes.parent_beacon_block_root,
            tx_count_hint: None,
            chain_ctx: Default::default(),
        })
    }
}

/// Recovers a block's transaction's sender.
fn recover(
    tx: reth_ethereum_primitives::TransactionSigned,
) -> Result<
    alloy_consensus::transaction::Recovered<reth_ethereum_primitives::TransactionSigned>,
    alloy_consensus::crypto::RecoveryError,
> {
    use alloy_consensus::transaction::SignerRecoverable as _;
    let signer = tx.recover_signer()?;
    Ok(alloy_consensus::transaction::Recovered::new_unchecked(tx, signer))
}

impl reth_evm::ConfigureEngineEvm<crate::engine::MonadExecutionData> for MonadEvmConfig {
    fn evm_env_for_payload(&self, payload: &crate::engine::MonadExecutionData) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.evm_env(payload.block.header())
    }

    fn context_for_payload<'a>(
        &self,
        payload: &'a crate::engine::MonadExecutionData,
    ) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        self.context_for_block(&payload.block)
    }

    fn tx_iterator_for_payload(
        &self,
        payload: &crate::engine::MonadExecutionData,
    ) -> Result<impl reth_evm::ExecutableTxIterator<Self>, Self::Error> {
        let txs: Vec<reth_ethereum_primitives::TransactionSigned> = payload.block.body().transactions.clone();
        Ok((txs, recover as fn(_) -> _))
    }
}
