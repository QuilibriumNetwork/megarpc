//! Retryable tickets (Nitro v2.0.8 `arbos/retryables`): L1-to-L2 messages kept for a week
//! (renewable) until redeemed. Subspace 2 holds the timeout queue (subspace 0) and each ticket's
//! fields under its id; its calldata is in the ticket's subspace 1. A ticket's call value waits in
//! an escrow account derived from its id.

use alloy_primitives::{Address, B256, U256, keccak256};

use alloy_primitives::TxKind;

use super::storage::{ArbError, Ctx, Queue, Res, Space};
use crate::tx::TxRetry;

pub const RETRYABLE_LIFETIME_SECONDS: u64 = 7 * 24 * 60 * 60;
pub const RETRYABLE_REAP_PRICE: u64 = 58_000;

const NUM_TRIES: u64 = 0;
const FROM: u64 = 1;
const TO: u64 = 2;
const CALLVALUE: u64 = 3;
const BENEFICIARY: u64 = 4;
const TIMEOUT: u64 = 5;
const TIMEOUT_WINDOWS_LEFT: u64 = 6;

/// Where a ticket's call value waits.
pub fn escrow_address(ticket: B256) -> Address {
    Address::from_slice(&keccak256([b"retryable escrow".as_slice(), ticket.as_slice()].concat())[12..])
}

/// The fee for submitting a ticket with `calldata_len` bytes (`RetryableSubmissionFee`).
pub fn submission_fee(calldata_len: usize, l1_base_fee: U256) -> U256 {
    l1_base_fee * U256::from(1400 + 6 * calldata_len as u64)
}

#[derive(Debug, Clone)]
pub struct Retryables {
    space: Space,
    pub timeout_queue: Queue,
    /// The ArbOS version its state was opened at (liveness from 60).
    version: u64,
}

/// A live ticket, opened by reading its timeout; its other fields are read when asked for
/// (`Retryable`), so each read costs a precompile call what it costs Nitro.
#[derive(Debug, Clone)]
pub struct Ticket {
    pub id: B256,
    space: Space,
}

impl Ticket {
    pub fn num_tries(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.u64_at(ctx, NUM_TRIES)
    }

    /// Counts a try; the count after it.
    pub fn increment_num_tries(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.increment_at(ctx, NUM_TRIES)
    }

    pub fn from(&self, ctx: &mut Ctx<'_>) -> Res<Address> {
        self.space.address_at(ctx, FROM)
    }

    pub fn to(&self, ctx: &mut Ctx<'_>) -> Res<Option<Address>> {
        self.space.address_or_nil_at(ctx, TO)
    }

    pub fn callvalue(&self, ctx: &mut Ctx<'_>) -> Res<U256> {
        self.space.uint_at(ctx, CALLVALUE)
    }

    pub fn beneficiary(&self, ctx: &mut Ctx<'_>) -> Res<Address> {
        self.space.address_at(ctx, BENEFICIARY)
    }

    pub fn calldata(&self, ctx: &mut Ctx<'_>) -> Res<Vec<u8>> {
        self.space.sub(&[1]).bytes(ctx)
    }

    pub fn calldata_size(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        self.space.sub(&[1]).bytes_len(ctx)
    }

    /// The ticket's timeout, counting its renewals.
    pub fn calculate_timeout(&self, ctx: &mut Ctx<'_>) -> Res<u64> {
        let timeout = self.space.u64_at(ctx, TIMEOUT)?;
        let windows = self.space.u64_at(ctx, TIMEOUT_WINDOWS_LEFT)?;
        Ok(timeout + windows * RETRYABLE_LIFETIME_SECONDS)
    }

    /// The retry transaction redeeming the ticket (`MakeTx`).
    #[allow(clippy::too_many_arguments)]
    pub fn make_tx(
        &self,
        ctx: &mut Ctx<'_>,
        chain_id: U256,
        nonce: u64,
        gas_fee_cap: U256,
        gas: u64,
        refund_to: Address,
        max_refund: U256,
        submission_fee_refund: U256,
    ) -> Res<TxRetry> {
        let from = self.from(ctx)?;
        let to = self.to(ctx)?;
        let value = self.callvalue(ctx)?;
        let data = self.calldata(ctx)?;
        Ok(TxRetry {
            chain_id,
            nonce,
            from,
            gas_fee_cap,
            gas,
            to: to.map_or(TxKind::Create, TxKind::Call),
            value,
            data: data.into(),
            ticket_id: self.id,
            refund_to,
            max_refund,
            submission_fee_refund,
        })
    }
}

impl Retryables {
    pub fn open(space: Space, version: u64) -> Self {
        let timeout_queue = Queue { space: space.sub(&[0]) };
        Self { space, timeout_queue, version }
    }

    fn ticket(&self, id: B256) -> Space {
        self.space.sub(id.as_slice())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        ctx: &mut Ctx<'_>,
        id: B256,
        timeout: u64,
        from: Address,
        to: Option<Address>,
        callvalue: U256,
        beneficiary: Address,
        calldata: &[u8],
    ) -> Res<Ticket> {
        let t = self.ticket(id);
        t.set_u64_at(ctx, NUM_TRIES, 0)?;
        t.set_address_at(ctx, FROM, from)?;
        t.set_address_or_nil_at(ctx, TO, to)?;
        t.set_uint_at(ctx, CALLVALUE, callvalue)?;
        t.set_address_at(ctx, BENEFICIARY, beneficiary)?;
        t.sub(&[1]).set_bytes(ctx, calldata)?;
        t.set_u64_at(ctx, TIMEOUT, timeout)?;
        t.set_u64_at(ctx, TIMEOUT_WINDOWS_LEFT, 0)?;
        self.timeout_queue.put(ctx, id)?;
        Ok(Ticket { id, space: t })
    }

    /// A live ticket (its timeout not passed at `now`), reading only its timeout
    /// (`OpenRetryable`).
    pub fn open_ticket(&self, ctx: &mut Ctx<'_>, id: B256, now: u64) -> Res<Option<Ticket>> {
        let t = self.ticket(id);
        let timeout = t.u64_at(ctx, TIMEOUT)?;
        if timeout == 0 {
            return Ok(None);
        }
        // From ArbOS 60 a ticket past its timeout lives on while it has windows the reaper hasn't
        // moved into it yet.
        if timeout < now {
            if self.version < 60 {
                return Ok(None);
            }
            let windows = t.u64_at(ctx, TIMEOUT_WINDOWS_LEFT)?;
            if timeout.saturating_add(windows.saturating_mul(RETRYABLE_LIFETIME_SECONDS)) < now {
                return Ok(None);
            }
        }
        Ok(Some(Ticket { id, space: t }))
    }

    /// Whether the ticket is live, without reading its fields.
    pub fn exists(&self, ctx: &mut Ctx<'_>, id: B256, now: u64) -> Res<bool> {
        Ok(self.open_ticket(ctx, id, now)?.is_some())
    }

    /// The ticket's size for pricing a renewal (`RetryableSizeBytes`).
    pub fn size_bytes(&self, ctx: &mut Ctx<'_>, id: B256, now: u64) -> Res<u64> {
        let Some(ticket) = self.open_ticket(ctx, id, now)? else { return Ok(0) };
        let size = ticket.calldata_size(ctx)?;
        Ok(6 * 32 + 32 + 32 * size.div_ceil(32))
    }

    /// Deletes the ticket, paying its escrow to its beneficiary; whether it existed.
    pub fn delete(&self, ctx: &mut Ctx<'_>, id: B256) -> Res<bool> {
        let t = self.ticket(id);
        if t.get_at(ctx, TIMEOUT)?.is_zero() {
            return Ok(false);
        }
        let beneficiary = Address::from_word(t.get_at(ctx, BENEFICIARY)?);
        let escrow = escrow_address(id);
        let amount = ctx.host.balance(escrow)?;
        ctx.transfer(Some(escrow), Some(beneficiary), amount)?;
        for offset in [NUM_TRIES, FROM, TO, CALLVALUE, BENEFICIARY, TIMEOUT, TIMEOUT_WINDOWS_LEFT] {
            t.clear_at(ctx, offset)?;
        }
        t.sub(&[1]).clear_bytes(ctx)?;
        Ok(true)
    }

    /// Renews a ticket for another lifetime (`Keepalive`); its new timeout.
    pub fn keepalive(&self, ctx: &mut Ctx<'_>, id: B256, now: u64, limit_before_add: u64) -> Res<u64> {
        let Some(ticket) = self.open_ticket(ctx, id, now)? else {
            return Err(ArbError::State("ticketId not found".into()));
        };
        let timeout = ticket.calculate_timeout(ctx)?;
        if timeout > limit_before_add {
            return Err(ArbError::State("timeout too far into the future".into()));
        }
        self.timeout_queue.put(ctx, id)?;
        self.ticket(id).increment_at(ctx, TIMEOUT_WINDOWS_LEFT)?;
        ctx.burner.burn(RETRYABLE_REAP_PRICE)?;
        Ok(timeout + RETRYABLE_LIFETIME_SECONDS)
    }

    /// Reaps the ticket at the head of the timeout queue if it has timed out
    /// (`TryToReapOneRetryable`); a renewed ticket moves to its next window.
    pub fn try_to_reap_one(&self, ctx: &mut Ctx<'_>, now: u64) -> Res<()> {
        let Some(id) = self.timeout_queue.peek(ctx)? else { return Ok(()) };
        let t = self.ticket(id);
        let timeout = t.u64_at(ctx, TIMEOUT)?;
        if timeout == 0 {
            // Already deleted (redeemed): drop it from the queue.
            self.timeout_queue.get(ctx)?;
            return Ok(());
        }
        let windows_left = t.u64_at(ctx, TIMEOUT_WINDOWS_LEFT)?;
        if timeout >= now {
            return Ok(());
        }
        self.timeout_queue.get(ctx)?;
        if windows_left == 0 {
            self.delete(ctx, id)?;
            return Ok(());
        }
        t.set_u64_at(ctx, TIMEOUT, timeout + RETRYABLE_LIFETIME_SECONDS)?;
        t.set_u64_at(ctx, TIMEOUT_WINDOWS_LEFT, windows_left - 1)
    }
}
