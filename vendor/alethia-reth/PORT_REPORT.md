# alethia-reth port to reth v2.11.0 (evm2)

This section covers the second port, done in place in `megarpc-rs/vendor/alethia-reth`. The
v2.7.0 report follows it unchanged, as history.

## What changed underneath

reth v2.11.0 replaced revm and alloy-evm with evm2. The resolved sources:

| Crate | Resolved |
|---|---|
| reth (every `reth-*` git package) | `git+https://github.com/paradigmxyz/reth?tag=v2.11.0#b9abbcc1b982755baa9021e6874e2e58936ca65f` |
| evm2 | `git+https://github.com/DaniPopes/evm2?rev=66687c18b34d3bdbb899f5eb7605070615c03475`, through reth's `[patch]` of `alloy-rs/evm2` |
| reth-codecs / reth-primitives-traits | 0.8.2 from `paradigmxyz/reth-core@275ce4c` (reth's `[patch.crates-io]`) |
| alloy 2.x | 2.5.0 |

No revm crate is left in the graph.

The workspace manifest was already updated: `alloy-evm` became `evm2`, and `reth-revm` and
`revm-database-interface` were dropped. The port added these dependencies, with no version
changes:

- `alethia-reth-evm`: `alloy-consensus` and `reth-evm-ethereum`, for `EthEvmEnv`.
- `alethia-reth-rpc`: `evm2`; dev `reth-execution-types`, and `alethia-reth-block` with `test-utils`.
- `alethia-reth-payload`: dev `evm2`.

## Results

`CARGO_INCREMENTAL=0`, shared megarpc-rs target dir, Rust 1.100.0.

| Crate | `cargo check --all-targets` | `cargo test` | `cargo clippy --all-targets -- -D warnings` |
|---|---|---|---|
| evm | ok | 55 passed | clean |
| block | ok | 27 passed | clean |
| chainspec | ok | 17 passed | clean |
| consensus | ok | 24 passed | clean |
| db | ok | 6 passed | clean |
| node | ok | 4 passed, plus the `launch` integration test | clean |
| payload | ok | 11 passed | clean |
| primitives | ok | 11 passed | clean |
| rpc | ok | 42 passed (the six state-root tests included) | clean |
| rpc-types | ok | 0 tests | clean |

That is 198 tests, against 201 after the v2.7.0 port. The three that went away are listed under
"Tests deleted, changed or added". `cargo fmt -p` was run on evm, block, payload and rpc. It only
touched files this port edited; every other file was already clean.

## Design

### evm: a Taiko type family on evm2

revm's `Handler`/`EvmTr` customization points no longer exist. evm2 offers four extension points,
and the port uses all four:

- **Type family.** `TaikoEvmTypes` implements `evm2::EvmTypesHost`:
  - `SpecId = TaikoSpecId`. GENESIS through SHASTA map to `SHANGHAI`, UNZEN to `OSAKA`, as before.
  - `Tx = evm2::ethereum::TxEnvelope`.
  - `EvmExt = TaikoEvmExt`.
  - `ConfigSelector = TaikoConfigSelector`.

  `TaikoEvm<'a>` is `evm2::Evm<'a, TaikoEvmTypes>` itself, not a wrapper. All of reth's generic
  plumbing (`reth_evm::Evm`, the tracing inspectors, `transact_with_inspector`) therefore applies
  unchanged.
- **Per-EVM state.** `TaikoEvmExt` holds what `TaikoEvm`/`TaikoEvmWrapper` used to hold:
  - the `TaikoEvmExtraExecutionCtx` (unchanged type);
  - the `ZkGasMeter`;
  - the derive-anchor-context and per-transact-reset switches;
  - the lifted anchor balance (see below).
- **Transaction handlers.** `handler::taiko_tx_registry(spec)` registers evm2's Ethereum handlers
  (legacy, 2930, 1559, 4844, 7702, gated by the same base spec as Ethereum's registry) with
  `TaikoTxHandlerHooks`:
  - `begin_transaction`, run before each handler's `prepare_with_hooks`, does what `transact_raw`
    did: it resets in-flight zk gas when enabled and derives the anchor context for replays.
  - `before_execution` replaces the upfront charge.
  - `settle_transaction` replaces revm's `reimburse_caller` + `reward_beneficiary`.
- **Instruction table.** `TaikoConfigSelector` gives every pre-Unzen spec evm2's base Shanghai
  table. Unzen gets `UnzenZkGasConfig`: the base Osaka table with every defined opcode wrapped in
  `zk_gas::runtime::Metered<I>`.
- **Precompiles.** Unzen EVMs run `zk_gas::precompile::ZkGasPrecompiles`, a provider wrapper that
  charges precompile zk gas.

`TaikoEvmFactory::create_evm(db, TaikoEvmEnv)` builds the EVM. `TaikoEvmEnv` is
`reth_evm_ethereum::EthEvmEnv<TaikoEvmTypes>`, holding the spec, the `evm2::Version` and the
`BlockEnv`. `create_evm_with_inspector` is still provided. The old `TaikoAnchorEvm` and
`TaikoZkGasEvm` traits are implemented for `TaikoEvm`.

Removed, because they were revm plumbing:

- `execution.rs`;
- the alloy-evm `Evm` impl and `TaikoEvmWrapper`;
- `zk_gas::adapter` (`ZkGasInspector`);
- the anchor "system call" side channel (`transact_system_call(golden_touch, treasury, ..)` and
  its 16-byte encoding).

`TaikoAnchorEvm::apply_anchor_pre_execution(base_fee_share_pctg)` replaces the side channel. The
block executor now has direct access to the EVM's extension state.

### block: executor on evm2

`TaikoBlockExecutor<'a, Spec, R>` implements reth 2.11's `BlockExecutor` directly over
`TaikoEvm<'a>`:

- It accumulates a `reth_execution_types::BlockState`.
- It streams committed state to an optional state hook. reth 2.11 moved the hook from the `State`
  database to the executor; the engine's sparse trie and the payload builder need it.
- It plumbs the EIP-7928 BAL calls to the EVM state, as evm2's executor does.
- Transactions run through evm2's `execute_transaction_without_commit` /
  `commit_detached_transaction` helpers. Results are `EthTransactionResultWithState`. Receipts come
  from `RethReceiptBuilder`.

The structure is otherwise the old one:

- the block-gas check;
- the zk gas bracket: reset, intrinsic charge, execute, would-exceed pre-check, commit;
- the exhaustion latch;
- no post-execution changes;
- `Requests::default()`;
- `blob_gas_used: 0`.

`TaikoBlockExecutorFactory` implements `BlockExecutorFactory` with:

- `EvmTypes = TaikoEvmTypes`;
- `Evm<'a> = TaikoEvm<'a>`;
- `EvmEnv = TaikoEvmEnv`;
- `ExecutionCtx<'a> = TaikoBlockExecutionCtx<'a>` (unchanged);
- `evm_with_env(db, env)` delegating to the EVM factory.

evm2's `EthBlockExecutor` is deliberately not reused. Its `finish` would add Prague request
parsing, the EIP-7002/7251 system calls and withdrawals, none of which Taiko ever ran.

`TaikoEvmConfig` builds `TaikoEvmEnv`s:

- `Version::new(spec)` with the chain id.
- Osaka's 16,777,216 transaction gas cap whenever the chain spec activates Osaka, as `CfgEnv` did.
- The blob base fee is 1 wei from Cancun semantics on, 0 before.
- `prevrandao` comes from `mix_hash`.
- `difficulty` comes from the header on Unzen, 0 otherwise.
- `max_blobs_per_tx` comes from the blob params, for payloads only.

`TaikoBlockAssembler` reads the env's `BlockEnv`.

### db, chainspec, payload, rpc, node

- **db:** reth 2.11's `tables!` macro now ties each table to an entry of reth's own `Tables` enum
  (`const TABLE: Option<Tables> = Some(Tables::$name)`), so it no longer compiles for outside
  tables. `model.rs` defines the three Taiko tables and their `Tables` enum with a small local
  macro. The names, keys, values, `Tables::ALL`, `TableInfo` and `TableSet` are unchanged, and
  `TABLE` is left at its `None` default, as reth documents for outside tables.
- **chainspec:** alloy-evm's `EthExecutorSpec` is gone. `TaikoExecutorSpec` now extends
  `EthereumHardforks`. Its only method, `deposit_contract_address`, returned `None`, and evm2 never
  asks.
- **payload:**
  - The builder hands `StateProviderDatabase` (now in `reth_evm::database`) straight to
    `builder_for_next_block`. There is no `State` wrapper any more.
  - The state-root task's hook goes through `builder.set_state_hook`.
  - The block finishes with `finish_with_state_root`, as reth 2.11's Ethereum builder does, so the
    executor drops the hook before the task's root is awaited. Awaiting first would deadlock now
    that the executor owns the hook.
  - The base fee comes from `evm_env().block_base_fee()`.
- **rpc:**
  - `TaikoEthApiBuilder::EthApi` is `reth_node_builder::rpc::EthApiFor<N>`.
  - `taikoAuth_txPoolContent*` builds on `StateProviderDatabase` directly.
  - `TaikoStateRootStrategy` reads the spec through `EvmEnv::spec_id()`.
- **node:** no source changes.

## Behavior: what is preserved, and where it could differ

### Anchor transaction (no gas, no ETH)

revm's anchor path skipped the balance check, deducted nothing and reimbursed nothing. evm2's
handlers check the sender balance inside `validate_sender_and_bump_nonce`. That check cannot be
hooked, and `PreparedTx` cannot be built outside evm2. The port therefore lifts the anchor
sender's balance to `U256::MAX` in `begin_transaction`. evm2's handler then runs its nonce,
EIP-3607 and balance checks and bumps the nonce, and `before_execution` restores the exact
original balance instead of charging. Nothing reads the balance in between. Settlement skips the
reimbursement for the anchor.

- **Final state:** identical to revm's (nonce +1, balance unchanged, account touched). A failed
  validation discards the transaction state, the lift included.
- **Anchor detection:** unchanged: the caller, nonce and `to` match the context; the context is
  authoritative from the block executor and derived from the database nonce for replays.
- **Tip:** as before, the anchor's tip (always 0, which consensus enforces) is still credited to
  the coinbase.

### Base fee never burned; fee split

`settle_transaction` mirrors revm's Taiko overrides:

- **Order:** it runs evm2's `finalize_gas` (refund cap and EIP-7623 floor, the same rules), then
  reimburses `(gas_limit - gas_used) × effective_price` to non-anchor callers, then credits
  `(price - basefee) × gas_used` to the coinbase.
- **Base fee share:** only with the authoritative context and for non-anchor transactions:
  `total = basefee × gas_used`; `pctg%` goes to the coinbase and the rest to the treasury.
- **Zero amounts:** credits are made even when zero, so the EIP-161 touch semantics match revm's
  `balance_incr`.
- **Arithmetic:** U256 throughout. The old code multiplied in u128 inside `U256::from`; the
  results are identical for any realistic value.

**One deliberate difference, RPC only.** reth 2.11 removes `EvmFeatures::FEE_CHARGE` for
`eth_call` and `eth_estimateGas`, together with `BALANCE_CHECK` and `BALANCE_TOP_UP`. The hooks
honor it: no upfront charge and no settlement. revm-era Taiko ignored revm's
`disable_fee_charge`. Ignoring it under evm2 would deduct upfront with no balance check and could
mint on reimbursement. Consensus execution always has `FEE_CHARGE`.

### zk gas

**Charge rule.** `Metered<I>` charges the static gas itself, which the wrapped table sets to 0,
so it sees the gas from before the step. It then reproduces revm's per-step charge:

- **Ordinary step:** `multiplier × (gas_before − gas_after)`.
- **`OutOfGas` halt:** `multiplier × gas_before`, the spend-all, as `Interpreter::halt` did.
- **Other halts:** only the gas spent before the halt.
- **`MemoryOOG`:** evm2's failed `spend` wraps the remaining gas and records the new expansion
  cost before failing. revm's failed charge spent nothing. `memory_oog_step_gas` undoes the failed
  charge: it computes the recorded expansion cost minus the cost of the memory the frame actually
  holds. This handles the CALL case where the input resize succeeded and the output resize failed.
- **Spawns:** a CALL/CREATE-family step that completes without halting (it dispatched its
  message) is charged the schedule's spawn estimate. revm charged the estimate exactly when the
  step suspended with a `NewFrame` action: every depth, balance, collision and empty-code failure
  happens after that point in both EVMs, and every pre-dispatch failure is a halt in both.
- **Precompiles:** `ZkGasPrecompiles` charges `multiplier(call_target) × used`. `call_target` is
  revm's `bytecode_address`: the requested callee for CALLCODE/DELEGATECALL, not the delegate of
  an EIP-7702 account. `used` is the full gas limit for halts, as revm's spend-all made it.
- **Limit:** exceeding the budget aborts the transaction with `ExecutionError::Fatal(ZkGasLimitError)`,
  which the executor maps to `ZkGasLimitExceeded` as before.

**Equivalence.** The rule is in the instruction table, so metering is identical with and without
an inspector. The two-path machinery (production loop plus `ZkGasInspector`) is gone.

**Where it could differ:**

1. **Halting-step measurement relies on matching charge order.** For a step that halts mid-way
   (`MemoryOOG`, `InvalidOperandOOG`, `ReentrancySentryOOG`, stack errors), the measurement is
   only right if evm2's instruction charges the same gas, in the same order, before the failure as
   revm's did. I compared the memory-expanding instructions: KECCAK256, the *COPY family, MCOPY,
   LOGn, CALL*, CREATE*, RETURN/REVERT. evm2's are line-for-line ports of revm 43's: word or copy
   cost, then the memory resize, then account loads. Two new tests pin the MSTORE and KECCAK256
   memory-OOG values.
2. **Charge order within a transaction differs.** revm charged a CALL's spawn estimate before
   the child ran; here it is charged after the child returns. The total is the same. Only the
   point where the limit trips moves, and an exceeding transaction aborts either way.
3. **The Unzen table re-lists every Osaka instruction by hand,** mirroring evm2's `op_instr!`.
   `unzen_table_defines_exactly_the_osaka_opcodes` pins that the opcode set matches, that every
   opcode is overridden and that static gas moved into the wrapper.
   `unzen_table_executes_like_the_base_osaka_table` runs about 400 random programs on the Unzen
   table and on evm2's base Osaka table and compares status, stop, gas and output. It also checks
   that the inspected and uninspected runs meter the same zk gas.

**Reset rules:** unchanged. RPC-style EVMs reset in-flight zk gas per transaction, and the block
executor disables that and brackets each transaction itself.

**System calls.** EIP-2935/4788 system calls run on the metered table too, so they charge
in-flight zk gas that the first transaction's reset discards, as before.

### Pre-execution system calls (Unzen)

- **Gating:** like alloy-evm's `SystemCaller`, they are gated on the chain spec's Prague and
  Cancun activation at the block timestamp, which Taiko ties to Unzen.
- **Order:** EIP-2935 first, then EIP-4788, as before.
- **Gas:** the Osaka cap, 16,777,216, which Taiko's `transact_system_call` already applied.
- **Results:** reverts and halts are accepted and committed. EVM errors map to
  `BlockHashContractCall` / `BeaconRootContractCall`.
- **Genesis:** the beacon-root checks (missing root, non-zero genesis root) are copied.

evm2's system call touches only the contract's state, as Taiko's `retain(contract)` did. It leaves
`BASEFEE` at the block value instead of zeroing it, which neither contract reads.

### Anchor context (pre-execution)

`apply_anchor_pre_execution` reads the golden-touch nonce and the treasury account through the
EVM's untracked read (`read_account_info`). The reads land in the overlay cache, and therefore in
any witness-recording database. They warm nothing, so the anchor still pays cold costs.
`anchor_pre_execution_records_witness_accounts_without_warming_next_tx` checks the cache
contents, that no account is loaded, and that the anchor's gas equals a replay without the step.
The base-fee-share decoding (Shasta byte, Ontake `uint256`, else 0) is unchanged.

### State root (`TaikoStateRootStrategy`)

Kept. reth 2.11 changed none of the APIs it depends on:

- `StateRootStrategy`, `StateRootJobContext`, `OverlayStateProviderFactory` and
  `OverlayManager::overlay_builder` are unchanged.
- `PreparedStateRootJob::take_execution_hook` was removed; the strategy never used it.
- `HashedStorage` still has no `wiped` flag.
- `HashedPostState::from_bundle_state` still emits no zeroes for a destroyed account; the
  provider's `hashed_post_state` still does, through `zero_destroyed_account_storage`.
- The sparse-trie task's input changed from revm `EvmState` to evm2 `StateUpdate`s. An update
  flags the wipe (`AccountUpdate::wiped`), but `state_update_to_hashed_post_state` ignores it and
  emits no storage for a destroyed account.

So the override is still needed. `sparse_trie_task_hashed_state_carries_no_storage_deletions`
now runs a real pre-Cancun SELFDESTRUCT of a contract with storage through `TaikoBlockExecutor`
and its state hook, and pins that.

### Other differences, none consensus-visible

- **Blob limit.** `Version::new(OSAKA)` limits blob transactions to 6 blobs on the header and
  next-block environments, where revm's `CfgEnv` had no limit. Taiko consensus rejects every blob
  transaction before execution.
- **Commit.** `commit_transaction` is fallible in reth 2.11. A zk gas commit over budget, which
  `execute_transaction_without_commit` makes impossible, now returns `ZkGasLimitExceeded` instead
  of panicking.
- **Gas split.** `GasOutput` carries evm2's regular/state split (`new_with_regular`, state 0
  before Amsterdam), as evm2's executor reports it.
- **Inspectors.** System calls are not inspected (evm2's default; RPC only). evm2 inspectors see
  the remaining gas zeroed at `step_end` for out-of-gas halts; metering does not depend on it.

## Tests deleted, changed or added

| Test | Change |
|---|---|
| `zk_gas::adapter::tests::*` (5) | Removed with `ZkGasInspector`. They tested its deferred-step bookkeeping, which no longer exists. |
| `executor::test::test_encode_anchor_system_call_data` (1) | Removed with the anchor system-call encoding. |
| alethia-reth-db doctest (1) | Gone with reth's `tables!` macro: it was the macro's `tables_to_generic` doc example. |
| zk gas "production vs inspector" tests | Now compare an EVM without an inspector to one with a step-everything inspector. |
| `reset_clears_deferred_charges_*` (2) | Renamed `limit_exceeded_*_leaks_no_zk_gas_into_the_next_transaction`. Same reused-vs-fresh check. |
| alloy.rs anchor/replay tests (7) | Ported. `transact_system_call(.., encode(25, 7))` became `apply_anchor_pre_execution(25)` over a nonce-7 database. |
| `sparse_trie_task_hashed_state_carries_no_storage_deletions` | Ported to evm2 `StateUpdate`s produced by a real execution. |
| New: `metered_paths_undo_the_failed_memory_charge_of_a_memory_oog_step`, `metered_paths_keep_earlier_charges_of_a_memory_oog_step`, `unzen_table_defines_exactly_the_osaka_opcodes`, `unzen_table_executes_like_the_base_osaka_table` | Added. |

Every other test kept its assertions; only the EVM/database construction changed:
`InMemoryDB` + `TaikoEvmEnv` instead of revm `State` + `EvmEnv`, and
`ExecutorBackedBuilder::new(executor)`.

## Still owed

- **Differential replay of mainnet and Hoodi history,** against taiko-geth or the revm-era port.
  It now covers the whole EVM, not just pre-Unzen state roots. Unzen blocks deserve the most
  attention: each block's zk gas total is committed in `header.difficulty`, so any remaining
  halting-step drift would surface as a difficulty mismatch.

## Cross-client zk gas vectors (2026-11-24)

Taiko keeps a corpus of zk gas vectors in taiko-mono's `testdata/zk_gas_vectors`
(vendored with the driver in `vendor/taiko-client-rs/testdata`): Lean-generated meter vectors,
and execution vectors whose expectations alethia-reth `f5f9905` (after v1.5.0) generated and
taiko-geth checks. `evm/src/zk_gas/vectors.rs` runs two layers against this port:

- **meter:** 1,940 vectors through `ZkGasMeter`; all pass as ported.
- **harness:** 433 single-frame vectors on the Unzen EVM, plain and inspected. 422 passed as
  ported; 11 found two halting-step charges that differed from revm, the risk listed above
  under "Where it could differ" (1):
  - **Opcodes revm defines but leaves inactive before Amsterdam** (SLOTNUM, DUPN, SWAPN,
    EXCHANGE): revm's Osaka table charges their static gas, then halts `NotActivated`, so the
    step's zk gas is that gas at the fail-safe multiplier (65,535 per gas). evm2's Osaka table
    leaves them undefined, which charged nothing. Unzen's table now defines them (metered, static
    gas from evm2's Amsterdam table, then `NotActivated`). Without this, one transaction executing
    such a byte would give its block a different zk gas, and so a different difficulty, from
    Taiko's clients: the node would reject the chain's block.
  - **CREATE2 with three stack items:** revm pops the salt after charging initcode and memory,
    so the underflow halt has spent those; evm2 pops it first. Unzen's CREATE2
    (`runtime::revm_order::create2`) runs revm's order on a three-item stack and evm2's
    `create_with` otherwise.

  All 433 pass with both fixes, and every other alethia test still passes.
- **block:** `payload/src/builder/zk_gas_vectors.rs` builds each of the 25 block vectors on a
  genesis parent through the legacy-mode payload path (`execute_provided_transactions`, the path
  derivation uses), then imports it as a node does (consensus checks, execution with the
  difficulty check, an in-memory state root, post-execution checks). The included txs, the
  truncation at the block zk gas limit, the zk gas after each tx, the difficulty, the state root
  and every import verdict (the built block accepted; the built block plus the truncated tx, and
  the built block with difficulty + 1, rejected for zk gas) match: all 25 pass as ported.
  Upstream's prover-mode and traced-replay checks are not run (this port has no `prover`
  feature). `block_vectors_report_altered_expectations` shows the runner catches altered
  expectations.

---

# alethia-reth port to reth v2.7.0

## Where the port is

- **Tree:** `/private/tmp/claude-501/-Users-caheart-src-quilibrium-megarpc/1d7e80c9-a264-486c-aba5-225422893494/scratchpad/phase2/alethia-port/alethia-reth`
- **Branch:** `port-reth-v2.7.0`, cut from upstream tag `v1.4.1` (`0fb47d966f290c032e0ce88bdc8877121768d253`). Nothing is committed. Every change is staged, so `git diff --cached v1.4.1` shows the whole port. PR #241 is fetched as the local branch `pr241` (`8b7d1bd2ddc868acf1a11872e9892ef496eab519`).
- **Target dir:** `alethia-port/target`, about 15 GB after all runs. Builds used no extra RUSTFLAGS and no release profile.
- **Workspace members:** `block`, `chainspec`, `consensus`, `db`, `evm`, `node`, `payload`, `primitives`, `rpc`, `rpc-types`.
- **Unchanged crates:** `chainspec`, `consensus`, `evm`, `primitives` and `rpc-types` needed no source or manifest changes beyond the shared version bump.

## Resolved versions

`Cargo.lock` was seeded from `megarpc-rs/Cargo.lock`. Every package the two graphs share resolves to exactly the version in the megarpc-rs lock (checked with a script over both locks: 0 mismatches). The only package megarpc-rs does not already have is `op-alloy-flz 0.13.1` (MIT OR Apache-2.0), which `block::tx_selection` uses.

| Crate | Resolved |
|---|---|
| reth (all 98 `reth-*` git packages) | `git+https://github.com/paradigmxyz/reth?tag=v2.7.0#3d592ece6de8c4559987416a544fc215fd6d6921`, the only reth source |
| revm | 43.0.3 (one version in the graph). revm-handler 43.0.3, revm-interpreter 43.0.2, revm-database-interface 43.0.1 |
| revm-inspectors | 0.44.2 (what the megarpc-rs lock has; the manifest requirement is 0.44.0) |
| alloy-evm | 0.39.0 |
| alloy-consensus / alloy-eips and the rest of alloy 2.x | 2.5.0 |
| alloy-primitives / alloy-sol-types | 1.7.3 (requirement stays 1.6.1, as in reth and megarpc-rs) |
| reth-codecs / reth-primitives-traits / reth-rpc-traits | 0.8.2 |
| jsonrpsee | 0.26.1 |
| alloy-hardforks / alloy-chains | 0.4.10 / 0.2.39 |

Graph checks:

- `cargo tree -i revm` shows only `revm v43.0.3`.
- `cargo tree -d` lists no duplicate `reth*`, `revm*`, `alloy*`, `op-*` or `jsonrpsee*` crate. The duplicates it does list are ecosystem crates (`rand`, `secp256k1`, `hashbrown` and similar), at the versions megarpc-rs already resolves.
- The only other git source is reth's own `sigp/discv5@7663c00`.

## Results

All commands ran in the port directory with `CARGO_TARGET_DIR=../target` and `--locked`:

| Command | Result |
|---|---|
| `cargo build --workspace --all-targets` | ok |
| `cargo test --workspace` | ok: 201 passed, 0 failed, 0 ignored (200 unit and integration tests, 1 doctest) |
| `cargo test --workspace --all-features` (how upstream CI runs) | ok: 201 passed |
| `cargo clippy --workspace --all-targets` | ok: 0 warnings, 0 errors |
| Upstream's strict lint (`cargo clippy --workspace --all-targets --all-features --no-deps -- -D warnings -D missing_docs -D clippy::missing_docs_in_private_items`) | ok: 0 warnings |
| `cargo +nightly fmt --all --check` (upstream `rustfmt.toml`) | clean. Only the files the port touched were reformatted. |

Per-crate test counts: block 28, chainspec 17, consensus 24, db 6 (+1 doctest), evm 56, node 4 (+1 integration test), payload 11, primitives 11, rpc 42.

**New clippy warnings: none.**

## Per-crate changes

### Workspace `Cargo.toml`

- Every `reth-*` git dependency now uses `git = "https://github.com/paradigmxyz/reth", tag = "v2.7.0"`.
- Version bumps: alloy 2.x to `2.5.0`, alloy-evm to `0.39.0`, alloy-hardforks to `0.4.9`, reth-codecs and reth-primitives-traits to `0.8.1`, revm-database-interface to `43.0.0`.
- **Removed:** the `reth` umbrella crate, `reth-optimism-trie`, `reth-cli*`, `reth-chain-state`, and the cli-only `clap`, `humantime`, `reth-tracing`, `reth-trie-db` and `alloy-rpc-types-debug`.
- **Added:** direct `reth-network`, `reth-network-api` and `reth-storage-overlay`.
- **Members:** dropped `crates/cli` and `bin/alethia-reth`.
- **Profiles:** added `[profile.dev.package."*"] debug = false`. `[profile.dev] debug = "line-tables-only"` was already there upstream.

### Dropping the `reth` umbrella crate

Upstream imported `reth::{api, builder, providers, revm, payload, network, transaction_pool, args, tasks, chainspec, primitives, rpc::api}`. These now import the underlying crates directly (`reth-node-api`, `reth-node-builder`, `reth-provider`, `reth-revm`, `reth-payload-builder`, `reth-network(-api)`, `reth-transaction-pool`, `reth-node-core`, `reth-tasks`, `reth-chainspec`, `reth-primitives-traits`, `reth-rpc-api`). It is the same code, so behavior is unchanged.

The umbrella also switched on binary-level features: `jemalloc`, `otlp`, `otlp-logs`, `js-tracer`, `keccak-cache-global`, `asm-keccak`, `gmp` and `min-trace-logs`. The port no longer enables them. They control the allocator, telemetry, the JS tracer in `debug_trace*`, keccak and modexp speed, and log stripping. None of them affects consensus. The embedding binary chooses them. `reth-revm/portable` is still on through the workspace dependency.

### block

- `assembler.rs`: v2.7.0 dropped `reth_ethereum_primitives::calculate_receipt_root_no_memo`, because `Receipt` is now alloy's `EthereumReceipt`. The call is now `Receipt::calculate_receipt_root_no_memo`, the same algorithm (`ordered_trie_root_with_encoder` over `with_bloom_ref().encode_2718`).
- **Removed the `prover` feature:**
  - `derived_block.rs`;
  - the prover-gated `execute_block` override, `execute_block_with_committed_transactions`, `try_execute_filtered` and `CommittedBlockExecutionOutcome` in `executor.rs`;
  - the prover-gated test.

  It does not port faithfully. `DerivedBlockExecutionOutcome.hashed_state` relies on `HashedStorage::wiped` to tell raiko2's stateless trie to clear a destroyed account's storage. PR #241 restored that flag by hand, but **reth v2.7.0 deleted the `wiped` field from `HashedStorage` entirely**. Without parent-state access the deletion cannot be expressed in a `HashedPostState`. Keeping the feature would mean changing the outcome type, and its only consumer (raiko2) would have to change too.
- `is_recoverable_non_anchor_tx_error` is kept, with a doc fix. `tx_selection` is kept unchanged, because the payload builder and `taikoAuth_txPoolContent*` use it.

### db

- `model.rs`: imports `B256` and `U256` from `alloy-primitives` instead of `reth::revm::primitives`.
- **New `tables.rs`:** `TaikoTables` moved here from the dropped `cli` crate (upstream `crates/cli/src/tables.rs`), with its test. Upstream's CLI opens MDBX with `init_db_for::<_, TaikoTables>`. Without that, the L1-origin tables the engine API and the `taiko_` / `taikoAuth_` namespaces use do not exist.
- Dev-dependency `alloy-primitives` with `rand`. The tests call `U256::random()`, a feature the umbrella crate used to pull in.

### evm, chainspec, consensus, primitives, rpc-types

No changes. Everything compiles unchanged against revm 43, alloy-evm 0.39 and reth v2.7.0. The review of the upstream changes is under "Behavior review".

### payload

- `CancelOnDrop` moved from `reth_revm::cancelled` to `reth_tasks`.
- `builder/mod.rs`: in v2.7.0 `CachedStateProvider` and `StateProviderDatabase` only serve EVM reads (`EvmStateProvider`), and `CachedStateProvider` no longer implements `StateProvider`. EVM reads now go through `(&state_provider).into_evm_state_provider()`, optionally wrapped in the execution cache. `builder.finish(...)` roots the block on the uncached parent `StateProvider`. This mirrors reth v2.7.0's Ethereum payload builder. The upstream cache wrapper delegated its state-root calls to the inner provider, so the result is the same.
- Manifest: `alloy-signer` and `alloy-signer-local` moved to dev-dependencies, and the unused `keystore` feature was dropped. Only tests use them. This removes `eth-keystore`, `scrypt`, `salsa20`, `uuid 0.8` and `pbkdf2 0.11` from the graph. Added `reth-node-builder`, `reth-storage-api` and `reth-tasks`.

### rpc

- **Removed:** `debug.rs`, `eth/proofs.rs` and `proof_state.rs` (proof-history `debug_executionWitness*` and `eth_getProof`), their module declarations, the `eth/mod.rs` registration test, and the dependencies only they used (`reth-optimism-trie`, `alloy-rlp`, `alloy-rpc-types-debug`, `alloy-serde`, `reth-ethereum-primitives`, `serde`).
- `engine/validator.rs` ports PR #241. `EngineValidatorBuilder::build_tree_validator` takes one `OverlayManager` instead of `ChangesetCache` + `StateTrieOverlayManager`. The builder delegates to upstream's `BasicEngineValidatorBuilder` and then installs `TaikoStateRootStrategy`, which now also receives the node's provider and the shared `OverlayManager` (see "Behavior-affecting changes"). Delegating also picks up reth's opt-in `--engine.txpool-prewarming`, which is off by default, so the default behavior matches v1.4.1's hand-built validator.
- `engine/state_root.rs`: new, adapted from PR #241 and extended. See "Behavior-affecting changes".
- `eth/auth/mod.rs`: `StateProviderDatabase::new((&state_provider).into_evm_state_provider())`, for the same reason as in payload.
- Import moves: `PayloadStore` comes from `reth-payload-builder`, `IntoEngineApiRpcModule` from `reth-rpc-api`, `EthChainSpec` from `reth-chainspec`, `RecoveredBlock` from `reth-primitives-traits`, and `Runtime::test` from `reth-tasks`.
- Kept unchanged: `TaikoEngineApi` (`engine_newPayloadV2`, `engine_forkchoiceUpdatedV2`, `engine_getPayloadV2`, `engine_exchangeCapabilities`, L1-origin persistence) and the `taiko_` and `taikoAuth_` namespaces.

### node

- **Removed:** `proof_history` (about 3.6k lines) and the dependencies only it used (`reth-optimism-trie`, `reth-trie*`, `reth-db`, `reth-evm`, `reth-revm`, `reth-execution-types`, `reth-rpc-builder`, `reth-rpc-eth-api`, `alloy-consensus`, `alloy-eips`, `tokio`), plus the `prover` feature flag.
- Kept: `TaikoNode`, `TaikoAddOns`, the components and `DebugNode`, with only import changes (`reth_node_core::args::JitArgs`, `reth_network::{EthNetworkPrimitives, NetworkHandle}`, `reth_network_api::PeersInfo`).
- **New integration test `tests/launch.rs`** launches `TaikoNode` on reth v2.7.0 with:
  - a `TaikoTables` database;
  - the RPC wiring from upstream's `bin/alethia-reth/src/main.rs`;
  - `launch_with_debug_capabilities()`.

  The test then checks four things:
  1. `engine_exchangeCapabilities` returns the three Taiko V2 methods.
  2. `engine_forkchoiceUpdatedV2` on genesis returns VALID.
  3. `taikoAuth_updateL1Origin` and `taikoAuth_setHeadL1Origin` write the Taiko tables.
  4. `taiko_headL1Origin` reads the row back.

### cli and bin

Removed. They wrap reth's CLI (`reth-cli-commands`, the umbrella crate, jemalloc) and do not port trivially. Two pieces that matter for an embedding were preserved:

- `TaikoTables`, now in the db crate.
- The RPC wiring, now shown in `crates/node/tests/launch.rs`. The embedding repeats those roughly 15 lines in its own `extend_rpc_modules`.

Not carried over:

- `TaikoChainSpecParser`. Use the `TAIKO_MAINNET`, `TAIKO_HOODI` or `TAIKO_DEVNET` statics.
- The `--devnet-unzen-timestamp` flag. `TaikoChainSpec::clone_with_devnet_unzen_timestamp` is still there.

## v2.7.0 API differences that mattered

1. `reth_ethereum_primitives::calculate_receipt_root_no_memo` was removed. Receipts are alloy `EthereumReceipt`, which provides `Receipt::calculate_receipt_root_no_memo`.
2. `reth_revm::cancelled::CancelOnDrop` became `reth_tasks::CancelOnDrop`. It gained a "finalization requested" state that the basic payload job sets when it resolves with no best payload. Taiko keeps checking only `is_cancelled()`, so it ignores the hint and finishes the build, as on reth 2.4.
3. `StateProviderDatabase` and `CachedStateProvider` require `EvmStateProvider`. Full state providers are adapted with `into_evm_state_provider()`.
4. `EngineValidatorBuilder::build_tree_validator(ctx, tree_config, OverlayManager)` (from PR #241, unchanged in v2.7.0).
5. The `StateRootStrategy` / `StateRootJob` API. `StateRootJobContext` no longer exposes the parent-state provider factory (PR #241 used `ctx.provider_builder()`). The strategy therefore builds `OverlayStateProviderFactory::new(provider, overlay_manager.overlay_builder(parent_hash))` itself, which is exactly what `BasicEngineValidator::overlay_state_provider_factory` builds for reth's own jobs.
6. `HashedStorage` lost the `wiped` field, and `HashedPostStateProvider::hashed_post_state` is fallible. This is what forces the state-root handling below and the removal of `prover`.
7. The `reth` umbrella's module paths had to be replaced by direct crate imports (a choice made in this port, not a reth change).

Verified unchanged (the code compiles and the diffs are empty or fork-gated):

- revm-handler `evm.rs`, `validate_against_state_and_deduct_caller`, `validate_account_nonce_and_code_with_components`, `reimburse_caller` and `reward_beneficiary`, from 41.0.0 to 43.0.3;
- revm-interpreter `interpreter.rs` (Taiko's `run_metered_plain` mirrors `run_plain`);
- the `Gas` accessors;
- reth-consensus traits;
- `EngineApi::new_payload_v2`, `fork_choice_updated_v2` and `validate_and_execute_forkchoice`;
- the call sites of `PayloadValidator::convert_payload_to_block` / `ensure_well_formed_payload`.

## Behavior-affecting changes and how they were verified

### Destroyed-account storage (the reth 2.5+ `HashedPostState` change)

On reth f2eecc6 (alethia v1.4.1), every engine path recorded a storage wipe for destroyed accounts:

- `HashedPostState::from_bundle_state` set `wiped` from the account status;
- the sparse-trie task's `evm_state_to_hashed_post_state` inserted `HashedStorage::new(true)` for a selfdestructed account. I checked the f2eecc6 source.

In v2.7.0 neither does, and only the providers' `hashed_post_state` writes explicit zeroes, reading the parent's slots. That leaves two engine paths that hash without a provider:

- **Synchronous job** (`--engine.state-root-fallback`, or fewer than 5 threads): roots `from_bundle_state`. This is the case PR #241 fixed.
- **Sparse-trie task:** builds its hashed state from the per-transaction EVM state and emits no storage for a destroyed account (reth's own test `existing_selfdestruct_does_not_emit_storage` asserts this). When the task's root matches the header, `payload_validator.rs` keeps that hashed state for the in-memory overlay and for persistence (`write_hashed_state` only deletes the account row). PR #241 left this path alone. Its reasoning, that a wrong root falls back to a serial path through the provider, only covers the destroy-and-re-create case where the root is wrong. A contract destroyed for good gets a correct root, but its `HashedStorages` rows survive. A later re-creation at that address then mis-roots, and the serial fallback cannot help, because that later bundle has no destroyed account to zero.

**The fix.** `TaikoStateRootStrategy` (`crates/rpc/src/engine/state_root.rs`) sends a block to `ParentStorageStateRootJob` when the tree config selects reth's synchronous job (PR #241 parity), **or** when the block's EVM spec lacks EIP-6780 (`SpecId::from(cfg_env.spec) < CANCUN`). Every pre-Unzen Taiko fork maps to SHANGHAI, Unzen to OSAKA.

That job builds the same overlay parent-state factory the validator uses and roots `provider.hashed_post_state(bundle)`, which zeroes the parent slots. It returns that hashed state in the outcome, so the validator replaces its own hashed state and re-runs the hashed-state validation. The overlay and the database then carry the deletions.

Unaffected, still on reth's default machinery:

- Unzen blocks in task mode (sparse trie). Under EIP-6780 and EIP-7610, a destroyed account can no longer have pre-existing storage.
- Trees configured to skip state roots (`TreeConfig::skip_state_root`).
- `prepare_payload_builder`. Payload building runs at the tip, which is Unzen on mainnet, Hoodi and devnet.

**Cost and trade-off.** Pre-Unzen blocks imported through the engine get a serial state root instead of the parallel sparse trie. That is slower, but it gives the same root and the same persisted state alethia v1.4.1 produced. Only historical replay through the engine is affected; the tip is Unzen everywhere. A cheaper alternative would wrap the sparse job and recompute only when a block destroys a pre-existing account. It was not done. `PreparedStateRootJob` hands its execution hook out only as a boxed `OnStateHook`, so wrapping the sparse job would need an adapter `StateRootSink` around reth internals; the override stays small instead.

**Verification.** Six tests in `state_root.rs`:

- `parent_state_matches_the_expected_root`: the fixture (from PR #241).
- `serial_root_drops_the_old_storage_of_a_contract_recreated_in_the_same_block` (from PR #241): the right root, a zeroed slot 2, and an assertion that reth's raw conversion gives a different root.
- `serial_root_deletes_the_storage_of_a_destroyed_contract` (from PR #241): destroy, persist, re-create across two blocks. The fixed path yields the right root; the raw path leaves stale slots.
- `parent_storage_job_roots_through_the_engine_overlay_provider` (new): runs the actual `StateRootJob::finish` over `OverlayStateProviderFactory` + `BlockchainProvider` + `OverlayManager`, as the engine builds them.
- `sparse_trie_task_hashed_state_carries_no_storage_deletions` (new): pins the reth v2.7.0 sparse-trie behavior the override exists for.
- `routes_pre_eip6780_and_synchronous_blocks_to_the_parent_storage_job` (replaces PR #241's `overrides_only_the_synchronous_job`): covers the task, fallback, low-parallelism and skip configurations, for SHANGHAI and OSAKA.

The node launch test exercises the wiring at runtime.

**Still owed (as for PR #241):** a differential replay of pre-Unzen history, especially SELFDESTRUCT-heavy ranges and the fork boundaries, compared against `taiko-geth` or alethia v1.4.1 roots.

### Other

- Removing the `prover` feature removes prover-mode `BlockExecutor::execute_block`, which skipped invalid transactions. Normal (node) execution never compiled that code.
- `payload` / `taikoAuth`: the EVM-read provider adapter and the uncached state root (see payload above). The roots are equal by construction.

### Behavior review: no change found

These come from diffing the sources, not from running them.

- **revm 41.0.0 to 43.0.3:** the gas accounting moved to `GasTracker`, the EIP-2780 runtime-gas phase was added, `validate()` now deducts the caller, and EIP-8037 state gas changed. All of it is equivalent before Amsterdam, and Taiko schedules no Amsterdam (it rejects it in consensus and in the payload builder). The defaults Taiko overrides are byte-identical. The inspector loop now reports logs by journal length and still materializes a halt before `step_end`.
- `is_fee_charge_disabled()` was already present in revm 41. Taiko's overrides did not check it in v1.4.1 and still do not.
- **alloy-evm 0.37.1 to 0.39.0:** the EIP-8282 system calls and the state-gas capacity check are Amsterdam-gated; `EvmFactory::Context` lost its `Db = DB` bound.
- **reth:**
  - The Bogota and Amsterdam engine version checks are gated on those forks.
  - `validate_block_post_execution` is Amsterdam-gated for BAL.
  - `EthChainSpec::next_block_base_fee` computes the same value through alloy's `next_block_base_fee`.
  - `is_optimism()` is still used the same way (the engine kind, so Taiko can reorg canonical blocks).
  - `BasicBlockBuilder::finish` now roots through the provider's fallible `hashed_post_state`, which is the correct zeroing behavior.

## Tests deleted or changed

| Test | Count | Why |
|---|---|---|
| `crates/node/src/proof_history/*` | 50 | Proof history removed |
| `crates/rpc/src/debug.rs` | 11 | Debug witness RPC removed |
| `crates/rpc/src/proof_state.rs` | 16 | Proof-state factory removed |
| `crates/rpc/src/eth/mod.rs::proof_history_eth_api_registers_get_proof_method` | 1 | `eth_getProof` override removed |
| `crates/cli/src/{lib,parser}.rs` | 9 | CLI removed |
| `crates/block/src/derived_block.rs` | 1, plus PR #241's 2 regression tests (not adopted) | `prover` dropped |
| `crates/block/src/executor.rs::execute_block_stops_after_non_anchor_zk_gas_exhaustion` | 1 | Prover-gated |

Moved: `test_taiko_tables_len` (cli to db).

Added: 6 tests in `rpc/src/engine/state_root.rs` and the node `launch` integration test.

No other test was changed. Every kept file has the same number of tests as in v1.4.1.

## `vendor/UPSTREAMS.toml` changes summary

alethia-reth v1.4.1 (`0fb47d966f290c032e0ce88bdc8877121768d253`, MIT) ported from reth `f2eecc65` (2.4.x) to reth tag v2.7.0 (`3d592ece`), with revm 43.0.3, alloy-evm 0.39.0, alloy 2.5.0 and reth-codecs / primitives-traits 0.8.

- **Kept:** chainspec, primitives, evm, block, consensus, payload, db, rpc (engine validator, Taiko engine API V2, `taiko_` / `taikoAuth_`), rpc-types and node (`TaikoNode`, components, add-ons, `DebugNode`).
- **Removed:**
  - the proof-history sidecar, `rpc/src/{debug.rs, eth/proofs.rs, proof_state.rs}` and the `reth-optimism-trie` dependency;
  - the `cli` crate and the `alethia-reth` binary (`TaikoTables` moved to `alethia-reth-db::tables`);
  - the `prover` feature (`block::derived_block` and the prover-mode executor), because reth v2.7.0 removed `HashedStorage::wiped`, which its output relies on;
  - the `reth` umbrella dependency, replaced by direct reth crates (the binary chooses jemalloc, otlp, js-tracer, asm-keccak and gmp).
- **API adaptations:** `Receipt::calculate_receipt_root_no_memo`, `reth_tasks::CancelOnDrop`, `into_evm_state_provider()` for `StateProviderDatabase` and `CachedStateProvider`, and the single-`OverlayManager` `build_tree_validator` (from PR #241).
- **Behavior fix:** `TaikoStateRootStrategy` is ported from PR #241 and extended. Blocks that reth would give its synchronous job, and every pre-EIP-6780 (pre-Unzen) block, are rooted through the parent state provider's `hashed_post_state`, so destroyed-account storage is zeroed in the root, the overlay and the database. This restores reth 2.4 behavior on both the synchronous and the sparse-trie paths.
- **Manifest cleanup:** test-only signer deps moved to dev-deps (no keystore); orphaned deps pruned.
- **Profiles:** `dev` uses `line-tables-only`, and dependencies build without debug info.
- **New tests:** 6 state-root tests and a node launch test.
- **Still owed:** a differential replay of pre-Unzen history.

## Notes for vendoring

- The crate manifests use `workspace = true` for these dependencies, which the host workspace must define at the versions above:

  alloy-chains, alloy-consensus, alloy-eips, alloy-evm, alloy-genesis, alloy-hardforks, alloy-json-rpc, alloy-primitives, alloy-rlp, alloy-rpc-types-engine, alloy-rpc-types-eth, alloy-serde, alloy-signer (dev), alloy-signer-local (dev), alloy-sol-types, async-trait, auto_impl, derive_more, eyre, flate2, futures-util, jsonrpsee (`macros`, `server`, `client`), jsonrpsee-core, jsonrpsee-types, op-alloy-flz, the reth-* crates listed in the root `Cargo.toml` (reth-storage-overlay, reth-network, reth-network-api and reth-rpc-engine-api among them), revm-database-interface, serde, serde_json, serde_with, sha2, tempfile, thiserror, tokio, tracing.

  The root manifest sets `alloy-primitives` with `map-foldhash`, `alloy-rlp` with `core-net`, and `reth-revm` with `portable`.
- Open the node database with `reth_db::mdbx::init_db_for::<_, alethia_reth_db::tables::TaikoTables>`. Otherwise the engine API's L1-origin writes fail.
- Upstream's non-Rust files are untouched and still refer to the removed bin and cli: `Dockerfile`, `justfile`, `.github/`, `README.md`, `AGENTS.md` and `CLAUDE.md`. `.github/scripts/check_reth_pin.sh` still passes, since there is a single paradigmxyz/reth revision.
