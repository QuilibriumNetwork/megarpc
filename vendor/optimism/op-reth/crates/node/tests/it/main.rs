#![allow(missing_docs)]

mod crash_backtrace;

mod builder;

mod conditional_tx;

mod custom_pool;

mod pool_limits;

mod priority;

mod rpc;

mod custom_genesis;

mod debug_trace_post_exec;

mod invalid_post_exec;

mod lagoon;

// megarpc: upstream's `rpc_replay_settlement` tests produce SDM refunds with the hidden fixed-refund
// policy, which runs on revm inspectors and is not ported.

mod estimate_gas_7825;

mod p2p_version;

mod derived_attributes;

const fn main() {}
