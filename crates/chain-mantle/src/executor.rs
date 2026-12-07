//! Mantle's block executor: OP's (alloy-op-evm's port) over Mantle's EVMs, with a fork schedule
//! that has no Canyon (mantle-v2's alloy-op-evm drops Canyon's Create2Deployer insertion and gives
//! deposit receipts no receipt version; Mantle schedules Canyon at Arsia for its other rules), and
//! OP's receipts over Mantle's transaction types.

use alloy_consensus::Eip658Value;
use alloy_op_evm::{OpBlockExecutionCtx, OpBlockExecutor, OpBlockExecutorFactory, OpEvmFactory, OpReceiptBuilder};
use alloy_hardforks::{EthereumHardfork, EthereumHardforks, ForkCondition};
use alloy_op_hardforks::{OpHardfork, OpHardforks};
use alloy_primitives::U256;
use op_alloy::consensus::{OpDepositReceipt, OpReceiptEnvelope};
use op_revm::{OpEvm, OpEvmTypes, OpTxResult};
use reth_optimism_primitives::OpReceipt;
use reth_evm::{BlockExecutorFactory, ReceiptBuilderCtx};

use crate::evm::spec::{MAINNET_ARSIA, MAINNET_LIMB, MAINNET_SKADI, MantleSpec};
use crate::tx::{MantleTxEnvelope, MantleTxType};

/// Mantle mainnet.
pub const MANTLE_MAINNET: u64 = 5000;
/// Mantle Sepolia's chain id.
pub const MANTLE_SEPOLIA: u64 = 5003;

/// OP's receipts for Mantle's transactions.
#[derive(Clone, Copy, Debug, Default)]
pub struct MantleReceiptBuilder;

impl OpReceiptBuilder for MantleReceiptBuilder {
    type Transaction = MantleTxEnvelope;
    type Receipt = OpReceiptEnvelope;

    fn build_receipt(
        &self,
        ctx: ReceiptBuilderCtx<MantleTxType, OpTxResult>,
    ) -> Result<Self::Receipt, ReceiptBuilderCtx<MantleTxType, OpTxResult>> {
        let ty = ctx.tx_type;
        if ty == MantleTxType::Deposit {
            return Err(ctx);
        }
        let receipt = alloy_consensus::Receipt {
            status: Eip658Value::Eip658(ctx.result.is_success()),
            cumulative_gas_used: ctx.cumulative_gas_used,
            logs: ctx.result.logs,
        }
        .with_bloom();
        Ok(match ty {
            MantleTxType::Legacy => OpReceiptEnvelope::Legacy(receipt),
            MantleTxType::Eip2930 => OpReceiptEnvelope::Eip2930(receipt),
            MantleTxType::Eip1559 => OpReceiptEnvelope::Eip1559(receipt),
            MantleTxType::Eip7702 => OpReceiptEnvelope::Eip7702(receipt),
            MantleTxType::Deposit => unreachable!("deposits return above"),
        })
    }

    fn build_deposit_receipt(&self, inner: OpDepositReceipt) -> Self::Receipt {
        OpReceiptEnvelope::Deposit(inner.with_bloom())
    }

    fn strip_deposit_nonce(&self, receipt: &mut Self::Receipt) {
        if let OpReceiptEnvelope::Deposit(deposit) = receipt {
            deposit.receipt.deposit_nonce = None;
        }
    }
}

/// op-reth's receipts (no bloom) for Mantle's transactions, as the node stores them.
#[derive(Clone, Copy, Debug, Default)]
pub struct MantleNodeReceiptBuilder;

impl OpReceiptBuilder for MantleNodeReceiptBuilder {
    type Transaction = MantleTxEnvelope;
    type Receipt = OpReceipt;

    fn build_receipt(
        &self,
        ctx: ReceiptBuilderCtx<MantleTxType, OpTxResult>,
    ) -> Result<Self::Receipt, ReceiptBuilderCtx<MantleTxType, OpTxResult>> {
        let ty = ctx.tx_type;
        if ty == MantleTxType::Deposit {
            return Err(ctx);
        }
        let receipt = alloy_consensus::Receipt {
            status: Eip658Value::Eip658(ctx.result.is_success()),
            cumulative_gas_used: ctx.cumulative_gas_used,
            logs: ctx.result.logs,
        };
        Ok(match ty {
            MantleTxType::Legacy => OpReceipt::Legacy(receipt),
            MantleTxType::Eip2930 => OpReceipt::Eip2930(receipt),
            MantleTxType::Eip1559 => OpReceipt::Eip1559(receipt),
            MantleTxType::Eip7702 => OpReceipt::Eip7702(receipt),
            MantleTxType::Deposit => unreachable!("deposits return above"),
        })
    }

    fn build_deposit_receipt(&self, inner: OpDepositReceipt) -> Self::Receipt {
        OpReceipt::Deposit(inner)
    }

    fn strip_deposit_nonce(&self, receipt: &mut Self::Receipt) {
        if let OpReceipt::Deposit(deposit) = receipt {
            deposit.deposit_nonce = None;
        }
    }
}

/// The fork schedule Mantle's executor runs: mantle-reth's, without Canyon (mantle-v2's
/// alloy-op-evm neither force-deploys Canyon's Create2Deployer nor versions deposit receipts).
/// Ethereum's forks follow the OP forks Mantle pairs them with: Shanghai, Cancun and Prague at
/// Skadi with Ecotone and Isthmus, Osaka at Limb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MantleHardforks {
    pub skadi: u64,
    pub limb: u64,
    pub arsia: u64,
}

impl MantleHardforks {
    pub const MAINNET: Self = Self { skadi: MAINNET_SKADI, limb: MAINNET_LIMB, arsia: MAINNET_ARSIA };

    /// The executor's schedule for `chain_id` (mainnet's for an unknown chain).
    pub const fn of(chain_id: u64) -> Self {
        let s = crate::evm::spec::MantleSchedule::of(chain_id);
        Self { skadi: s.skadi, limb: s.limb, arsia: s.arsia }
    }
}

impl EthereumHardforks for MantleHardforks {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        use EthereumHardfork::*;
        match fork {
            Frontier | Homestead | Dao | Tangerine | SpuriousDragon | Byzantium | Constantinople
            | Petersburg | Istanbul | MuirGlacier | Berlin | London | ArrowGlacier | GrayGlacier => {
                ForkCondition::Block(0)
            }
            Paris => ForkCondition::TTD { activation_block_number: 0, fork_block: Some(0), total_difficulty: U256::ZERO },
            Shanghai | Cancun | Prague => ForkCondition::Timestamp(self.skadi),
            Osaka => ForkCondition::Timestamp(self.limb),
            _ => ForkCondition::Never,
        }
    }
}

impl OpHardforks for MantleHardforks {
    fn op_fork_activation(&self, fork: OpHardfork) -> ForkCondition {
        match fork {
            OpHardfork::Bedrock => ForkCondition::Block(0),
            OpHardfork::Regolith => ForkCondition::Timestamp(0),
            OpHardfork::Ecotone | OpHardfork::Isthmus => ForkCondition::Timestamp(self.skadi),
            OpHardfork::Fjord | OpHardfork::Granite | OpHardfork::Holocene | OpHardfork::Jovian => {
                ForkCondition::Timestamp(self.arsia)
            }
            _ => ForkCondition::Never,
        }
    }
}

/// Creates Mantle block executors: OP's, over Mantle EVMs.
#[derive(Clone, Debug)]
pub struct MantleBlockExecutorFactory<R = MantleReceiptBuilder, Spec = MantleHardforks> {
    op: OpBlockExecutorFactory<R, Spec>,
    chain_id: u64,
}

impl MantleBlockExecutorFactory {
    pub fn mainnet() -> Self {
        Self::for_chain(MANTLE_MAINNET)
    }

    /// The executors of Mantle mainnet or Mantle Sepolia.
    pub fn for_chain(chain_id: u64) -> Self {
        let op = OpBlockExecutorFactory::new(MantleReceiptBuilder, MantleHardforks::of(chain_id), OpEvmFactory::default());
        Self { op, chain_id }
    }
}

impl<R, Spec> MantleBlockExecutorFactory<R, Spec> {
    pub fn with_op(op: OpBlockExecutorFactory<R, Spec>, chain_id: u64) -> Self {
        Self { op, chain_id }
    }

    pub fn op(&self) -> &OpBlockExecutorFactory<R, Spec> {
        &self.op
    }
}

impl<R, Spec> BlockExecutorFactory for MantleBlockExecutorFactory<R, Spec>
where
    R: OpReceiptBuilder<
        Transaction: alloy_consensus::Transaction
                         + alloy_eips::Typed2718
                         + alloy_eips::Encodable2718
                         + alloy_consensus::transaction::TxHashRef
                         + op_alloy::consensus::OpTransaction
                         + core::fmt::Debug
                         + Clone
                         + Send
                         + Sync
                         + 'static,
    >,
    Spec: alloy_op_hardforks::OpHardforks,
    op_revm::OpTxEnvelope: reth_evm::FromRecoveredTx<R::Transaction>,
{
    type EvmFactory = OpEvmFactory;
    type EvmTypes = OpEvmTypes;
    type Transaction = R::Transaction;
    type Receipt = R::Receipt;
    type Evm<'a> = OpEvm<'a>;
    type EvmEnv = alloy_op_evm::OpEvmEnv;
    type ExecutionCtx<'a>
        = OpBlockExecutionCtx
    where
        Self: 'a;
    type Executor<'a>
        = OpBlockExecutor<'a, &'a R, &'a Spec>
    where
        Self: 'a;

    fn create_executor<'a>(&'a self, evm: OpEvm<'a>, ctx: OpBlockExecutionCtx) -> Self::Executor<'a>
    where
        Self: 'a,
    {
        self.op.create_executor(evm, ctx)
    }

    fn evm_factory(&self) -> &OpEvmFactory {
        self.op.evm_factory()
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: alloy_op_evm::OpEvmEnv) -> OpEvm<'a>
    where
        DB: evm2::evm::DynDatabase + 'a,
    {
        let timestamp: u64 = env.block.timestamp.saturating_to();
        crate::evm::mantle_evm(self.chain_id, MantleSpec::for_chain_at(self.chain_id, timestamp), env.block, db)
    }
}
