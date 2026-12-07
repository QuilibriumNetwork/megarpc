//! The transaction envelope the OP EVM executes (megarpc addition).
//!
//! revm's OP transaction (`OpTransaction`) was an Ethereum `TxEnv` plus the deposit fields and the
//! enveloped (EIP-2718 encoded) transaction. evm2 dispatches typed transactions instead, so this
//! envelope holds evm2's Ethereum transactions, with their signatures stripped as evm2's own
//! envelope does, next to OP's deposit and post-exec transactions, and keeps the encoding of the
//! signed transaction: the L1 data fee and the operator fee are computed from it.

use alloy_consensus::{Transaction, TxEip1559, TxEip2930, TxLegacy};
use alloy_eips::{Encodable2718, Typed2718, eip2930::AccessList, eip7702::SignedAuthorization};
use alloy_primitives::{B256, Bytes, TxKind, U256};
use evm2::ethereum::{LazyTxEip7702, TxEnvelope};
use op_alloy_consensus::{OpTxEnvelope as SignedOpTxEnvelope, TxDeposit, TxPostExec};

use crate::transaction::{DEPOSIT_TRANSACTION_TYPE, DepositTransactionParts};
use op_alloy_consensus::POST_EXEC_TX_TYPE_ID;

/// The transaction itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpTx {
    /// An Ethereum transaction (legacy, EIP-2930, EIP-1559 or EIP-7702). OP has no blob
    /// transactions.
    Eth(TxEnvelope),
    /// A deposit transaction (type `0x7E`).
    Deposit(TxDeposit),
    /// A post-exec transaction (type `0x7D`). The block executor settles these; the EVM never
    /// executes one.
    PostExec(TxPostExec),
    /// Celo's CIP-64 transaction (type `0x7B`: gas paid in a fee currency; megarpc addition). OP's
    /// transaction registry has no handler for it; Celo's does (`megarpc-chain-celo`).
    Cip64(celo_alloy_consensus::TxCip64),
    /// Mantle's deposit (type `0x7E` on Mantle; megarpc addition): OP's deposit with BVM_ETH's
    /// amounts. OP's registry has no handler for it; Mantle's does (`megarpc-chain-mantle`).
    MantleDeposit(MantleDeposit),
}

/// Mantle's deposit: OP's fields, and the ETH the deposit brings as BVM_ETH (Mantle's native token
/// is MNT).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MantleDeposit {
    /// OP's deposit fields (its `mint` is MNT).
    pub deposit: TxDeposit,
    /// ETH minted to the sender as BVM_ETH (zero for none).
    pub eth_value: alloy_primitives::U256,
    /// BVM_ETH moved from the sender to the target (`None` or zero for none).
    pub eth_tx_value: Option<alloy_primitives::U256>,
}

/// Celo's CIP-64 transaction type.
pub const CIP64_TRANSACTION_TYPE: u8 = 0x7b;

/// A transaction for the OP EVM: the transaction and the EIP-2718 encoding of the signed
/// transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpTxEnvelope {
    /// The transaction.
    pub tx: OpTx,
    /// The EIP-2718 encoding of the signed transaction, which the L1 data fee and the operator
    /// fee are computed from (upstream's `enveloped_tx`). A non-deposit transaction without one is
    /// rejected; a simulated call (an RPC request) carries an empty one, as upstream's does.
    pub encoded: Option<Bytes>,
}

impl OpTxEnvelope {
    /// Wraps a transaction with the encoding of its signed form.
    pub const fn new(tx: OpTx, encoded: Bytes) -> Self {
        Self { tx, encoded: Some(encoded) }
    }

    /// Wraps a transaction that carries no encoding (only a deposit executes without one).
    pub const fn without_encoding(tx: OpTx) -> Self {
        Self { tx, encoded: None }
    }

    /// Wraps a simulated transaction (an RPC call request), which has no signed form: its L1
    /// data fee is computed over an empty encoding, as upstream's RPC conversion does.
    pub const fn simulated(tx: OpTx) -> Self {
        Self { tx, encoded: Some(Bytes::new()) }
    }

    /// Wraps a deposit transaction, encoding it.
    pub fn deposit(tx: TxDeposit) -> Self {
        let encoded = tx.encoded_2718().into();
        Self { tx: OpTx::Deposit(tx), encoded: Some(encoded) }
    }

    /// Returns the deposit transaction, if this is one.
    pub const fn as_deposit(&self) -> Option<&TxDeposit> {
        match &self.tx {
            OpTx::Deposit(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the post-exec transaction, if this is one.
    pub const fn as_post_exec(&self) -> Option<&TxPostExec> {
        match &self.tx {
            OpTx::PostExec(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the Ethereum transaction, if this is one.
    pub const fn as_eth(&self) -> Option<&TxEnvelope> {
        match &self.tx {
            OpTx::Eth(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the contained legacy transaction, if this is legacy.
    pub fn as_legacy(&self) -> Option<&TxLegacy> {
        self.as_eth().and_then(TxEnvelope::as_legacy)
    }

    /// Returns the contained EIP-2930 transaction, if this is EIP-2930.
    pub fn as_eip2930(&self) -> Option<&TxEip2930> {
        self.as_eth().and_then(TxEnvelope::as_eip2930)
    }

    /// Returns the contained EIP-1559 transaction, if this is EIP-1559.
    pub fn as_eip1559(&self) -> Option<&TxEip1559> {
        self.as_eth().and_then(TxEnvelope::as_eip1559)
    }

    /// Returns the contained EIP-7702 transaction, if this is EIP-7702.
    pub fn as_eip7702(&self) -> Option<&LazyTxEip7702> {
        self.as_eth().and_then(TxEnvelope::as_eip7702)
    }

    /// Returns Mantle's deposit, if this is one (megarpc addition).
    pub const fn as_mantle_deposit(&self) -> Option<&MantleDeposit> {
        match &self.tx {
            OpTx::MantleDeposit(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the contained CIP-64 transaction, if this is Celo's CIP-64 (megarpc addition).
    pub const fn as_cip64(&self) -> Option<&celo_alloy_consensus::TxCip64> {
        match &self.tx {
            OpTx::Cip64(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns whether this is a deposit transaction.
    pub const fn is_deposit(&self) -> bool {
        matches!(self.tx, OpTx::Deposit(_))
    }

    /// Returns the deposit fields of a deposit transaction (upstream's
    /// `OpTransaction::deposit`), or the default for any other transaction.
    pub fn deposit_parts(&self) -> DepositTransactionParts {
        match &self.tx {
            OpTx::Deposit(tx) => DepositTransactionParts::new(
                tx.source_hash,
                Some(tx.mint),
                tx.is_system_transaction,
            ),
            _ => DepositTransactionParts::default(),
        }
    }

    /// The enveloped transaction for the L1 cost, as upstream's `enveloped_tx`: `None` when no
    /// encoding is present.
    pub fn enveloped_tx(&self) -> Option<&[u8]> {
        self.encoded.as_ref().map(|encoded| encoded.as_ref())
    }
}

impl From<&SignedOpTxEnvelope> for OpTx {
    /// The transaction without its signature, as evm2's own Ethereum envelope holds it.
    fn from(signed: &SignedOpTxEnvelope) -> Self {
        match signed {
            SignedOpTxEnvelope::Legacy(tx) => Self::Eth(TxEnvelope::Legacy(tx.tx().clone())),
            SignedOpTxEnvelope::Eip2930(tx) => Self::Eth(TxEnvelope::Eip2930(tx.tx().clone())),
            SignedOpTxEnvelope::Eip1559(tx) => Self::Eth(TxEnvelope::Eip1559(tx.tx().clone())),
            // As evm2's own Ethereum envelope does: the authorities are recovered up front.
            SignedOpTxEnvelope::Eip7702(tx) => Self::Eth(TxEnvelope::Eip7702(
                LazyTxEip7702::from_recovered_authorizations(tx.tx().clone()),
            )),
            SignedOpTxEnvelope::Deposit(tx) => Self::Deposit(tx.inner().clone()),
            SignedOpTxEnvelope::PostExec(tx) => Self::PostExec(tx.inner().clone()),
        }
    }
}

impl From<&SignedOpTxEnvelope> for OpTxEnvelope {
    fn from(signed: &SignedOpTxEnvelope) -> Self {
        Self { tx: OpTx::from(signed), encoded: Some(signed.encoded_2718().into()) }
    }
}

impl From<SignedOpTxEnvelope> for OpTxEnvelope {
    fn from(signed: SignedOpTxEnvelope) -> Self {
        Self::from(&signed)
    }
}

/// Celo's signed transactions (megarpc addition), without their signatures as evm2's own
/// envelope holds them.
impl From<&celo_alloy_consensus::CeloTxEnvelope> for OpTx {
    fn from(signed: &celo_alloy_consensus::CeloTxEnvelope) -> Self {
        use celo_alloy_consensus::CeloTxEnvelope as C;
        match signed {
            C::Legacy(tx) => Self::Eth(TxEnvelope::Legacy(tx.tx().clone())),
            C::Eip2930(tx) => Self::Eth(TxEnvelope::Eip2930(tx.tx().clone())),
            C::Eip1559(tx) => Self::Eth(TxEnvelope::Eip1559(tx.tx().clone())),
            C::Eip7702(tx) => Self::Eth(TxEnvelope::Eip7702(LazyTxEip7702::from_recovered_authorizations(
                tx.tx().clone(),
            ))),
            C::Cip64(tx) => Self::Cip64(tx.tx().clone()),
            C::Deposit(tx) => Self::Deposit(tx.inner().clone()),
        }
    }
}

impl From<&celo_alloy_consensus::CeloTxEnvelope> for OpTxEnvelope {
    fn from(signed: &celo_alloy_consensus::CeloTxEnvelope) -> Self {
        Self { tx: OpTx::from(signed), encoded: Some(signed.encoded_2718().into()) }
    }
}

macro_rules! delegate {
    ($self:expr, $method:ident $(, $arg:expr)*) => {
        match &$self.tx {
            OpTx::Eth(tx) => tx.$method($($arg),*),
            OpTx::Deposit(tx) => tx.$method($($arg),*),
            OpTx::PostExec(tx) => tx.$method($($arg),*),
            OpTx::Cip64(tx) => tx.$method($($arg),*),
            OpTx::MantleDeposit(tx) => tx.deposit.$method($($arg),*),
        }
    };
}

impl Typed2718 for OpTxEnvelope {
    fn ty(&self) -> u8 {
        match &self.tx {
            OpTx::Eth(tx) => tx.ty(),
            OpTx::Deposit(_) => DEPOSIT_TRANSACTION_TYPE,
            OpTx::PostExec(_) => POST_EXEC_TX_TYPE_ID,
            OpTx::Cip64(_) => CIP64_TRANSACTION_TYPE,
            OpTx::MantleDeposit(_) => DEPOSIT_TRANSACTION_TYPE,
        }
    }
}

impl Transaction for OpTxEnvelope {
    fn chain_id(&self) -> Option<u64> {
        delegate!(self, chain_id)
    }

    fn nonce(&self) -> u64 {
        delegate!(self, nonce)
    }

    fn gas_limit(&self) -> u64 {
        delegate!(self, gas_limit)
    }

    fn gas_price(&self) -> Option<u128> {
        delegate!(self, gas_price)
    }

    fn max_fee_per_gas(&self) -> u128 {
        delegate!(self, max_fee_per_gas)
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        delegate!(self, max_priority_fee_per_gas)
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        delegate!(self, max_fee_per_blob_gas)
    }

    fn priority_fee_or_price(&self) -> u128 {
        delegate!(self, priority_fee_or_price)
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        delegate!(self, effective_gas_price, base_fee)
    }

    fn is_dynamic_fee(&self) -> bool {
        delegate!(self, is_dynamic_fee)
    }

    fn kind(&self) -> TxKind {
        delegate!(self, kind)
    }

    fn is_create(&self) -> bool {
        delegate!(self, is_create)
    }

    fn value(&self) -> U256 {
        delegate!(self, value)
    }

    fn input(&self) -> &Bytes {
        delegate!(self, input)
    }

    fn access_list(&self) -> Option<&AccessList> {
        delegate!(self, access_list)
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        delegate!(self, blob_versioned_hashes)
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        delegate!(self, authorization_list)
    }
}

/// reth-evm's conversions from the signed transaction (megarpc addition).
#[cfg(feature = "reth")]
mod reth {
    use super::*;
    use alloy_consensus::transaction::Recovered;
    use alloy_eips::eip2718::WithEncoded;
    use reth_evm::{FromRecoveredTx, FromTxWithEncoded, TransactionEnvMut};

    impl FromRecoveredTx<SignedOpTxEnvelope> for OpTxEnvelope {
        fn from_recovered_tx(tx: Recovered<SignedOpTxEnvelope>) -> Self {
            Self::from(tx.inner())
        }
    }

    impl FromRecoveredTx<celo_alloy_consensus::CeloTxEnvelope> for OpTxEnvelope {
        fn from_recovered_tx(tx: Recovered<celo_alloy_consensus::CeloTxEnvelope>) -> Self {
            Self::from(tx.inner())
        }
    }

    impl FromTxWithEncoded<celo_alloy_consensus::CeloTxEnvelope> for OpTxEnvelope {
        fn from_tx_with_encoded(tx: WithEncoded<Recovered<celo_alloy_consensus::CeloTxEnvelope>>) -> Self {
            let (encoded, tx) = tx.split();
            Self { tx: OpTx::from(tx.inner()), encoded: Some(encoded) }
        }
    }

    impl FromTxWithEncoded<SignedOpTxEnvelope> for OpTxEnvelope {
        /// Uses the encoding the block already holds instead of encoding the transaction again.
        fn from_tx_with_encoded(tx: WithEncoded<Recovered<SignedOpTxEnvelope>>) -> Self {
            let (encoded, tx) = tx.split();
            Self { tx: OpTx::from(tx.inner()), encoded: Some(encoded) }
        }
    }

    /// Ethereum transactions as OP transactions, with their encoding for the L1 data fee
    /// (megarpc addition: megarpc builds its contract calls as Ethereum transactions).
    impl FromRecoveredTx<alloy_consensus::EthereumTxEnvelope<alloy_consensus::TxEip4844>>
        for OpTxEnvelope
    {
        fn from_recovered_tx(
            tx: Recovered<alloy_consensus::EthereumTxEnvelope<alloy_consensus::TxEip4844>>,
        ) -> Self {
            let encoded = tx.inner().encoded_2718().into();
            Self::new(OpTx::Eth(TxEnvelope::from(tx.into_inner())), encoded)
        }
    }

    impl TransactionEnvMut for OpTxEnvelope {
        /// Sets the gas limit of the transaction (a post-exec transaction has none). The encoding
        /// is kept, as upstream keeps `enveloped_tx` when it adjusts the transaction environment.
        fn set_gas_limit(&mut self, gas_limit: u64) {
            match &mut self.tx {
                OpTx::Eth(tx) => tx.set_gas_limit(gas_limit),
                OpTx::Deposit(tx) => tx.gas_limit = gas_limit,
                OpTx::Cip64(tx) => tx.gas_limit = gas_limit,
                OpTx::MantleDeposit(tx) => tx.deposit.gas_limit = gas_limit,
                OpTx::PostExec(_) => {}
            }
        }

        /// Sets the access list of an Ethereum transaction. Deposit and post-exec transactions
        /// carry none.
        fn set_access_list(&mut self, access_list: AccessList) {
            match &mut self.tx {
                OpTx::Eth(tx) => tx.set_access_list(access_list),
                OpTx::Cip64(tx) => tx.access_list = access_list,
                OpTx::Deposit(_) | OpTx::MantleDeposit(_) | OpTx::PostExec(_) => {}
            }
        }
    }
}
