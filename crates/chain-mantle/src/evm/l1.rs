//! Mantle's L1 block info and fees (mantle-xyz/revm v107-mantle-arsia.2's `op-revm/src/l1block.rs`,
//! MIT): OP's L1 block info, the token ratio (ETH per MNT, the GasPriceOracle's slot 0), and
//! Mantle's cost functions, which differ from OP's at the same spec ids.
//!
//! - Before Arsia the L1 cost is `(data_gas + overhead) * l1_base_fee * scalar * token_ratio / 1e6`,
//!   data gas being calldata's Istanbul tokens times 4.
//! - From Arsia it is Fjord's, `estimated_size * l1_fee_scaled / 1e12`, times the ratio; and the
//!   operator fee is `gas * scalar * 100 + constant` (Jovian's multiplier), refunded for unused gas.

use alloy_primitives::{Address, U256, address};
use op_revm::{L1BlockInfo, OpSpecId, estimate_tx_compressed_size};

/// The GasPriceOracle predeploy, whose slot 0 holds the token ratio.
pub const GAS_ORACLE_CONTRACT: Address = address!("0x420000000000000000000000000000000000000F");
/// The token ratio's slot.
pub const TOKEN_RATIO_SLOT: U256 = U256::ZERO;

/// The L1 block info a Mantle transaction is charged with.
#[derive(Clone, Debug, Default)]
pub struct MantleL1Info {
    /// OP's fields (Bedrock's before Arsia; Ecotone's, Isthmus's and Jovian's from Arsia).
    pub op: L1BlockInfo,
    pub token_ratio: U256,
    /// The current transaction's L1 cost, once computed.
    tx_l1_cost: Option<U256>,
}

impl MantleL1Info {
    /// Reads the info for block `l2_block`: OP's fields as `arsia` has them, and the token ratio.
    pub fn fetch<DB: op_revm::l1block::L1BlockStorage>(db: &mut DB, l2_block: U256, arsia: bool) -> Result<Self, DB::Error> {
        let spec = if arsia { OpSpecId::JOVIAN } else { OpSpecId::BEDROCK };
        let mut op = L1BlockInfo::try_fetch(db, l2_block, spec)?;
        if !arsia {
            // (Bedrock's fields: OP reads them already; the empty-scalars fallback is OP's alone)
            op.empty_ecotone_scalars = false;
        }
        let token_ratio = db.storage(GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT)?;
        Ok(Self { op, token_ratio, tx_l1_cost: None })
    }

    /// The block the info is for (`None` once marked stale).
    pub fn l2_block(&self) -> Option<U256> {
        self.op.l2_block
    }

    /// Marks the info stale: a transaction to the GasPriceOracle may have set a new ratio, which the
    /// next transaction reads.
    pub fn reset_l2_block(&mut self) {
        self.op.l2_block = None;
    }

    /// The ratio as op-geth uses it in gas arithmetic: its low 64 bits, at least 1.
    pub fn token_ratio_u64(&self) -> u64 {
        self.token_ratio.as_limbs()[0].max(1)
    }

    pub fn clear_tx_l1_cost(&mut self) {
        self.tx_l1_cost = None;
    }

    /// The L1 cost of a transaction with EIP-2718 encoding `input` (zero for a deposit or an empty
    /// encoding).
    pub fn l1_cost(&mut self, input: &[u8], arsia: bool) -> U256 {
        if let Some(cost) = self.tx_l1_cost {
            return cost;
        }
        if input.is_empty() || input.first() == Some(&0x7e) {
            return U256::ZERO;
        }
        let cost = if arsia { self.l1_cost_arsia(input) } else { self.l1_cost_before_arsia(input) };
        self.tx_l1_cost = Some(cost);
        cost
    }

    fn l1_cost_before_arsia(&self, input: &[u8]) -> U256 {
        // Istanbul's calldata tokens (a zero byte 1, others 4), at 4 gas a token
        let tokens: u64 = input.iter().map(|b| if *b == 0 { 1 } else { 4 }).sum();
        U256::from(tokens.saturating_mul(4))
            .saturating_add(self.op.l1_fee_overhead.unwrap_or_default())
            .saturating_mul(self.op.l1_base_fee)
            .saturating_mul(self.op.l1_base_fee_scalar)
            .saturating_mul(self.token_ratio)
            .wrapping_div(U256::from(1_000_000))
    }

    fn l1_cost_arsia(&self, input: &[u8]) -> U256 {
        // l1BaseFee*16*l1BaseFeeScalar + l1BlobBaseFee*l1BlobBaseFeeScalar
        let scaled = self
            .op
            .l1_base_fee
            .saturating_mul(U256::from(16))
            .saturating_mul(self.op.l1_base_fee_scalar)
            .saturating_add(
                self.op.l1_blob_base_fee.unwrap_or_default().saturating_mul(self.op.l1_blob_base_fee_scalar.unwrap_or_default()),
            );
        if scaled.is_zero() {
            return U256::ZERO;
        }
        U256::from(estimate_tx_compressed_size(input))
            .saturating_mul(scaled)
            .wrapping_div(U256::from(1_000_000_000_000u64))
            .saturating_mul(self.token_ratio)
    }

    fn operator_fee(&self, gas: U256) -> U256 {
        gas.saturating_mul(self.op.operator_fee_scalar.unwrap_or_default())
            .saturating_mul(U256::from(100))
            .saturating_add(self.op.operator_fee_constant.unwrap_or_default())
    }

    /// The operator fee for `gas` (Arsia's; zero for a deposit or an empty encoding).
    pub fn operator_fee_charge(&self, input: &[u8], gas: U256) -> U256 {
        if input.is_empty() || input.first() == Some(&0x7e) {
            return U256::ZERO;
        }
        self.operator_fee(gas)
    }

    /// The operator fee given back for the gas a transaction didn't use.
    pub fn operator_fee_refund(&self, gas_limit: u64, gas_used: u64) -> U256 {
        self.operator_fee(U256::from(gas_limit)).saturating_sub(self.operator_fee(U256::from(gas_used)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> MantleL1Info {
        let mut info = MantleL1Info::default();
        info.op.l1_base_fee = U256::from(30_000_000_000u64);
        info.op.l1_fee_overhead = Some(U256::from(188));
        info.op.l1_base_fee_scalar = U256::from(684_000);
        info.token_ratio = U256::from(4_000);
        info
    }

    #[test]
    fn before_arsia_the_ratio_scales_bedrocks_cost_before_its_division() {
        let mut info = info();
        let input = [0x02u8, 0x00, 0x01];
        // tokens 4 + 1 + 4 = 9, data gas 36
        let expected = U256::from(36 + 188) * U256::from(30_000_000_000u64) * U256::from(684_000) * U256::from(4_000)
            / U256::from(1_000_000);
        assert_eq!(info.l1_cost(&input, false), expected);
        // (the cost is the transaction's until cleared)
        info.clear_tx_l1_cost();
        assert_eq!(info.l1_cost(&[0x7e, 1], false), U256::ZERO);
    }

    #[test]
    fn operator_fees_use_jovians_multiplier() {
        let mut info = info();
        info.op.operator_fee_scalar = Some(U256::from(2));
        info.op.operator_fee_constant = Some(U256::from(5));
        assert_eq!(info.operator_fee_charge(&[2], U256::from(10)), U256::from(10 * 2 * 100 + 5));
        assert_eq!(info.operator_fee_refund(10, 4), U256::from(6 * 2 * 100));
        assert_eq!(info.token_ratio_u64(), 4_000);
    }
}
