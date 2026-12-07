//! Checking the chain the node derives against what the rollup's validators assert on Ethereum.
//!
//! Until L1 block 21,830,860 the node-based rollup (Nitro v2.0.8's `IRollupCore`,
//! `validator/l1_validator.go`'s `blockNumberFromGlobalState`): each rollup node claims the block
//! hash and send root after the messages before an inbox position (a batch and a position in it),
//! and a confirmed node's claim has outlived its challenge period. From then on BoLD's rollup: each
//! assertion claims the state at its parent's inbox max count (or 2^26 messages on, if that's
//! nearer), named by a hash that commits to its parent, its after-state and the inbox accumulator;
//! one is confirmed by time when no rival challenged it. A block the node made that a confirmed
//! claim contradicts means the node's chain is wrong, and it stops; an unconfirmed claim's
//! contradiction is only a warning until it is confirmed (a wrong claim is challenged and loses, or
//! stays pending forever).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use alloy_primitives::{B256, keccak256};
use eyre::{bail, ensure};

use crate::l1::{BoldAssertion, BoldState, RollupEvent, assertion_hash};

/// A node's claim, waiting for the node's chain to reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Claim {
    batch: u64,
    pos_in_batch: u64,
    block_hash: B256,
    send_root: B256,
    confirmed: bool,
}

/// What became of a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The node's block at the claim's position has its hash and send root.
    Matches { node: u64, block: u64 },
    /// It doesn't, and the claim is unconfirmed.
    Differs { node: u64, block: u64 },
    /// A BoLD assertion's claim agrees with the node's chain in every field.
    AssertionMatches { hash: B256, block: u64 },
    /// It doesn't, and the assertion is unconfirmed.
    AssertionDiffers { hash: B256, block: u64, reason: &'static str },
}

/// A block's hash and send root, as the node has it.
pub type Block = (B256, B256);

/// The messages one assertion may cover at most.
pub const MAX_ASSERTION_MESSAGES: u64 = 1 << 26;

/// BoLD's assertions, as far as the check needs them.
#[derive(Debug, Default)]
struct Bold {
    /// Every non-genesis assertion read, by hash, with whether it was checked.
    assertions: HashMap<B256, (BoldAssertion, Checked)>,
    /// Assertions waiting for the chain to reach their claims, in creation order.
    unchecked: Vec<B256>,
    /// Confirmed assertions.
    confirmed: HashSet<B256>,
    latest_confirmed: Option<B256>,
    /// Where assertions and confirmations are kept across restarts.
    log: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Checked {
    No,
    Matches,
    Differs,
}

/// A line of the assertion log.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum LogLine {
    Created(Box<BoldAssertion>),
    Checked { hash: B256, matches: bool },
    Confirmed { hash: B256 },
}

#[derive(Debug, Default)]
pub struct AssertionChecker {
    /// Nitro's genesis block (message 0's).
    genesis_block: u64,
    /// The messages after each batch (`GetBatchMessageCount`) and its accumulator.
    batches: BTreeMap<u64, (u64, B256)>,
    /// The batches by the messages after them.
    by_messages: BTreeMap<u64, u64>,
    /// The latest after-state batch any claim read so far names: later claims start from it or
    /// later, so batches well before it can go.
    latest_claim_batch: u64,
    /// Claims not checked yet, by node.
    pending: BTreeMap<u64, Claim>,
    /// Unconfirmed claims the chain contradicts, by node: their block.
    differing: BTreeMap<u64, u64>,
    bold: Bold,
}

impl AssertionChecker {
    pub fn new(genesis_block: u64) -> Self {
        Self { genesis_block, ..Self::default() }
    }

    /// Keeps BoLD's assertions in `path` across restarts (a confirmation can come days after the
    /// assertion, past a restart's rescan), reading those kept there.
    pub fn with_log(mut self, path: &Path) -> eyre::Result<Self> {
        if path.exists() {
            for line in std::io::BufReader::new(std::fs::File::open(path)?).lines() {
                let line = line?;
                // A torn last line (a crash mid-write) is dropped.
                let Ok(entry) = serde_json::from_str::<LogLine>(&line) else { continue };
                match entry {
                    LogLine::Created(assertion) => {
                        self.bold.unchecked.push(assertion.hash);
                        self.bold.assertions.insert(assertion.hash, (*assertion, Checked::No));
                    }
                    LogLine::Checked { hash, matches } => {
                        if let Some((_, checked)) = self.bold.assertions.get_mut(&hash) {
                            *checked = if matches { Checked::Matches } else { Checked::Differs };
                        }
                    }
                    LogLine::Confirmed { hash } => {
                        self.bold.confirmed.insert(hash);
                        self.bold.latest_confirmed = Some(hash);
                    }
                }
            }
            let assertions = &self.bold.assertions;
            self.bold.unchecked.retain(|h| assertions.get(h).is_some_and(|(_, c)| *c == Checked::No));
        }
        self.bold.log = Some(path.to_owned());
        Ok(self)
    }

    fn write(&self, line: &LogLine) -> eyre::Result<()> {
        if let Some(path) = &self.bold.log {
            let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
            writeln!(file, "{}", serde_json::to_string(line)?)?;
        }
        Ok(())
    }

    /// Batch `number` made the messages up to `messages` (exclusive), its accumulator `acc`.
    pub fn record_batch(&mut self, number: u64, messages: u64, acc: B256) {
        self.batches.insert(number, (messages, acc));
        self.by_messages.insert(messages, number);
    }

    /// Forgets batches no claim waiting or to come can need: those before every pending claim's
    /// start and the latest claim's.
    fn prune(&mut self) {
        let pending = self.pending.values().map(|c| c.batch);
        let bold = self.bold.unchecked.iter().map(|h| self.bold.assertions[h].0.before.batch);
        let Some(floor) = pending.chain(bold).chain([self.latest_claim_batch]).min() else { return };
        // The batch before a claim's start gives its message count.
        let keep = floor.saturating_sub(1);
        if self.batches.first_key_value().is_some_and(|(first, _)| *first < keep) {
            self.batches = self.batches.split_off(&keep);
            let low = self.batches.first_key_value().map_or(0, |(_, (messages, _))| *messages);
            self.by_messages = self.by_messages.split_off(&low);
        }
    }

    fn messages_after(&self, batch: Option<u64>) -> Option<u64> {
        match batch {
            None => Some(0),
            Some(batch) => self.batches.get(&batch).map(|(messages, _)| *messages),
        }
    }

    /// The block whose state a node's claim at (`batch`, `pos_in_batch`) is of, once the batch is
    /// known; a position past the batch's end (an invalid claim) is its last block's.
    fn block_of(&self, batch: u64, pos_in_batch: u64) -> Option<u64> {
        let before = self.messages_after(batch.checked_sub(1))?;
        let count = if pos_in_batch > 0 {
            let after = self.messages_after(Some(batch))?;
            if pos_in_batch >= after - before { after } else { before + pos_in_batch }
        } else {
            before
        };
        self.block_of_count(count)
    }

    /// `MessageCountToBlockNumber`: count messages make blocks up to genesis + count - 1.
    fn block_of_count(&self, count: u64) -> Option<u64> {
        (count > 0).then(|| self.genesis_block + count - 1)
    }

    /// The message count at position (`batch`, `pos`): the messages before the batch and `pos` of
    /// it.
    fn count_at(&self, batch: u64, pos: u64) -> Option<u64> {
        Some(self.messages_after(batch.checked_sub(1))? + pos)
    }

    /// The position of message count `count`: the batch holding message `count` (the next
    /// batch's start when `count` ends one), and its offset into it.
    fn position_of(&self, count: u64) -> Option<(u64, u64)> {
        // The first batch whose messages reach past `count`.
        let (_, &batch) = self.by_messages.range(count + 1..).next()?;
        Some((batch, count - self.messages_after(batch.checked_sub(1))?))
    }

    /// Takes in what the rollup said.
    pub fn add(&mut self, event: RollupEvent) -> eyre::Result<()> {
        match event {
            RollupEvent::Created { node, batch, pos_in_batch, block_hash, send_root, .. } => {
                self.latest_claim_batch = self.latest_claim_batch.max(batch);
                self.pending.insert(node, Claim { batch, pos_in_batch, block_hash, send_root, confirmed: false });
            }
            RollupEvent::Confirmed { node, .. } => {
                if let Some(block) = self.differing.remove(&node) {
                    bail!("rollup node {node}, now confirmed, asserts block {block} differently from this node's");
                }
                if let Some(claim) = self.pending.get_mut(&node) {
                    claim.confirmed = true;
                }
            }
            RollupEvent::Rejected { node } => {
                self.pending.remove(&node);
                self.differing.remove(&node);
            }
            RollupEvent::AssertionCreated(assertion) => self.add_assertion(*assertion)?,
            RollupEvent::AssertionConfirmed { hash, block_hash, send_root, l1_block } => {
                self.confirm(hash, block_hash, send_root, l1_block)?
            }
            RollupEvent::Admin { event, l1_block } => {
                tracing::warn!(event, l1_block, "the rollup's owner acted; assertions' formats are checked by their hashes");
            }
        }
        Ok(())
    }

    fn add_assertion(&mut self, assertion: BoldAssertion) -> eyre::Result<()> {
        // The hash commits to the parent, the after-state and the inbox accumulator; the
        // before-state data to the parent's own.
        let hash = assertion_hash(assertion.parent, &assertion.after, assertion.after_inbox_acc);
        ensure!(hash == assertion.hash, "BoLD assertion {} hashes to {hash}: its event doesn't decode as specified", assertion.hash);
        if assertion.parent == B256::ZERO {
            // The genesis assertion, created confirmed: its claim is the node-based rollup's last
            // confirmed node's, already checked.
            tracing::info!(hash = %assertion.hash, batch = assertion.after.batch, "BoLD's genesis assertion");
            self.bold.latest_confirmed = Some(assertion.hash);
            self.bold.confirmed.insert(assertion.hash);
            self.write(&LogLine::Confirmed { hash: assertion.hash })?;
            return Ok(());
        }
        let parent = assertion_hash(assertion.prev_prev, &assertion.before, assertion.before_inbox_acc);
        ensure!(
            parent == assertion.parent,
            "BoLD assertion {}'s before-state hashes to parent {parent}, not to its parent {}",
            assertion.hash,
            assertion.parent
        );
        if self.bold.assertions.contains_key(&assertion.hash) {
            return Ok(());
        }
        self.write(&LogLine::Created(Box::new(assertion.clone())))?;
        self.latest_claim_batch = self.latest_claim_batch.max(assertion.after.batch);
        self.bold.unchecked.push(assertion.hash);
        self.bold.assertions.insert(assertion.hash, (assertion, Checked::No));
        Ok(())
    }

    fn confirm(&mut self, hash: B256, block_hash: B256, send_root: B256, l1_block: u64) -> eyre::Result<()> {
        let Some((assertion, checked)) = self.bold.assertions.get(&hash) else {
            tracing::warn!(%hash, l1_block, "a BoLD assertion confirmed whose creation wasn't read");
            return Ok(());
        };
        ensure!(
            (assertion.after.block_hash, assertion.after.send_root) == (block_hash, send_root),
            "BoLD assertion {hash}'s confirmation claims another state than its creation"
        );
        if assertion.after.machine_status == BoldState::ERRORED {
            bail!("BoLD assertion {hash}, confirmed, claims the machine errored: the rollup halted");
        }
        if *checked == Checked::Differs {
            bail!("BoLD assertion {hash}, now confirmed, claims block {block_hash} differently from this node's chain");
        }
        if self.bold.latest_confirmed.is_some_and(|latest| latest != assertion.parent) {
            // Confirmed by the owner or a fast confirmer: the confirmed chain continues from here.
            tracing::warn!(%hash, parent = %assertion.parent, l1_block, "a BoLD confirmation re-rooted the rollup");
        }
        self.bold.latest_confirmed = Some(hash);
        self.bold.confirmed.insert(hash);
        self.write(&LogLine::Confirmed { hash })?;
        Ok(())
    }

    /// Checks the claims about blocks up to `confirmed` (the last block L1 confirmed), reading
    /// the node's blocks with `block`. A confirmed claim the chain contradicts is an error.
    pub fn check(
        &mut self,
        confirmed: u64,
        mut block: impl FnMut(u64) -> eyre::Result<Block>,
    ) -> eyre::Result<Vec<Outcome>> {
        let mut outcomes = Vec::new();
        let nodes: Vec<u64> = self.pending.keys().copied().collect();
        for node in nodes {
            let claim = &self.pending[&node];
            let Some(number) = self.block_of(claim.batch, claim.pos_in_batch) else { continue };
            if number > confirmed {
                continue;
            }
            let claim = self.pending.remove(&node).expect("listed");
            let (hash, send_root) = block(number)?;
            if (hash, send_root) == (claim.block_hash, claim.send_root) {
                outcomes.push(Outcome::Matches { node, block: number });
                continue;
            }
            if claim.confirmed {
                bail!(
                    "rollup node {node} (confirmed) asserts block {number} is {} with send root {}; this node's is {hash} with {send_root}",
                    claim.block_hash,
                    claim.send_root
                );
            }
            self.differing.insert(node, number);
            outcomes.push(Outcome::Differs { node, block: number });
        }

        let unchecked = std::mem::take(&mut self.bold.unchecked);
        for hash in unchecked {
            let assertion = self.bold.assertions[&hash].0.clone();
            match self.check_assertion(&assertion, confirmed, &mut block)? {
                None => self.bold.unchecked.push(hash),
                Some((number, problem)) => {
                    let matches = problem.is_none();
                    self.bold.assertions.get_mut(&hash).expect("listed").1 =
                        if matches { Checked::Matches } else { Checked::Differs };
                    self.write(&LogLine::Checked { hash, matches })?;
                    match problem {
                        None => outcomes.push(Outcome::AssertionMatches { hash, block: number }),
                        Some(reason) if self.bold.confirmed.contains(&hash) => {
                            bail!("BoLD assertion {hash} (confirmed) disagrees with this node's chain at block {number}: {reason}")
                        }
                        Some(reason) => outcomes.push(Outcome::AssertionDiffers { hash, block: number, reason }),
                    }
                }
            }
        }
        self.prune();
        Ok(outcomes)
    }

    /// Compares an assertion with the state an honest node expects of a child of its parent: `None`
    /// until the node has the batches and blocks it needs, else the block of its claim and what, if
    /// anything, differs.
    fn check_assertion(
        &self,
        assertion: &BoldAssertion,
        confirmed: u64,
        block: &mut impl FnMut(u64) -> eyre::Result<Block>,
    ) -> eyre::Result<Option<(u64, Option<&'static str>)>> {
        let n = assertion.parent_inbox_max_count;
        let Some(last_batch) = n.checked_sub(1) else { return Ok(Some((0, Some("its parent's inbox max count is 0")))) };
        let (Some(c0), Some(c1)) = (self.count_at(assertion.before.batch, assertion.before.pos_in_batch), self.messages_after(Some(last_batch)))
        else {
            return Ok(None);
        };
        let expected_count = c1.min(c0 + MAX_ASSERTION_MESSAGES);
        let Some(number) = self.block_of_count(expected_count) else { return Ok(Some((0, Some("it claims no messages")))) };
        if number > confirmed {
            return Ok(None);
        }
        let expected_position = if expected_count == c1 {
            (n, 0)
        } else {
            match self.position_of(expected_count) {
                Some(position) => position,
                None => return Ok(None),
            }
        };
        let after = &assertion.after;
        if after.machine_status != BoldState::FINISHED {
            return Ok(Some((number, Some("its machine didn't finish"))));
        }
        if (after.batch, after.pos_in_batch) != expected_position {
            return Ok(Some((number, Some("its position isn't the parent's inbox max count"))));
        }
        if block(number)? != (after.block_hash, after.send_root) {
            return Ok(Some((number, Some("its block hash or send root differs"))));
        }
        // The accumulator after the batch before its position binds it to the batches' data.
        match after.batch.checked_sub(1).and_then(|b| self.batches.get(&b)) {
            Some((_, acc)) if *acc == assertion.after_inbox_acc => {}
            Some(_) => return Ok(Some((number, Some("its inbox accumulator differs")))),
            None => return Ok(None),
        }
        // The history root over every state it covers, when it ends at its after-state.
        if expected_count == c1 || expected_position.1 == 0 {
            let root = self.history_root(assertion, c0, expected_count, block)?;
            if root != after.end_history_root {
                return Ok(Some((number, Some("its history root differs"))));
            }
        }
        Ok(Some((number, None)))
    }

    /// The history root: the root over the states at message counts `c0..=end`, the first the
    /// assertion's before-state and the last its after-state.
    fn history_root(
        &self,
        assertion: &BoldAssertion,
        c0: u64,
        end: u64,
        block: &mut impl FnMut(u64) -> eyre::Result<Block>,
    ) -> eyre::Result<B256> {
        let k = end - c0;
        let mut leaves = Vec::with_capacity(k as usize + 1);
        for i in 0..=k {
            let state_hash = if i == 0 {
                assertion.before.global_state_hash()
            } else if i == k {
                assertion.after.global_state_hash()
            } else {
                let count = c0 + i;
                let (batch, pos) = self.position_of(count).ok_or_else(|| eyre::eyre!("no batch holds message {count}"))?;
                let number = self.block_of_count(count).expect("past the before-state");
                let (hash, send_root) = block(number)?;
                crate::l1::global_state_hash(hash, send_root, batch, pos)
            };
            leaves.push(history_leaf(state_hash));
        }
        Ok(history_root(&leaves))
    }
}

/// A history leaf: the hash of the machine hash of a finished machine at a global state.
fn history_leaf(global_state_hash: B256) -> B256 {
    let mut buf = Vec::with_capacity(49);
    buf.extend_from_slice(b"Machine finished:");
    buf.extend_from_slice(global_state_hash.as_slice());
    keccak256(keccak256(buf))
}

/// The history tree over 2^27 slots: `leaves` padded to 2^26 + 1 with the last, zero beyond.
fn history_root(leaves: &[B256]) -> B256 {
    const SLOTS_LOG: u32 = 27;
    let valid: u64 = MAX_ASSERTION_MESSAGES + 1;
    let k = leaves.len() as u64 - 1;
    let last = leaves[k as usize];
    // Values of whole subtrees of padding.
    let mut padding = vec![last];
    for j in 1..=SLOTS_LOG as usize {
        let below = padding[j - 1];
        padding.push(pair(below, below));
    }
    fn node(a: u64, j: u32, leaves: &[B256], padding: &[B256], k: u64, valid: u64) -> B256 {
        if a >= valid {
            return B256::ZERO;
        }
        if j == 0 {
            return leaves.get(a as usize).copied().unwrap_or(padding[0]);
        }
        if a > k && a + (1u64 << j) <= valid {
            return padding[j as usize];
        }
        let half = 1u64 << (j - 1);
        pair(node(a, j - 1, leaves, padding, k, valid), node(a + half, j - 1, leaves, padding, k, valid))
    }
    node(0, SLOTS_LOG, leaves, &padding, k, valid)
}

fn pair(left: B256, right: B256) -> B256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left.as_slice());
    buf[32..].copy_from_slice(right.as_slice());
    keccak256(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: u64 = 22_207_817;

    fn created(node: u64, batch: u64, pos_in_batch: u64, block_hash: B256) -> RollupEvent {
        RollupEvent::Created { node, batch, pos_in_batch, block_hash, send_root: B256::ZERO, l1_block: 0 }
    }

    /// Arbitrum One's: batch 0 is the init message, batch 1 makes messages 1–721.
    fn checker() -> AssertionChecker {
        let mut checker = AssertionChecker::new(GENESIS);
        checker.record_batch(0, 1, B256::ZERO);
        checker.record_batch(1, 722, B256::ZERO);
        checker
    }

    #[test]
    fn claims_map_to_blocks_as_nitro_maps_them() {
        let checker = checker();
        // Rollup node 2: batch 1, position 68, block 22,207,885; node 3: batch 2, position 0,
        // the last of batch 1.
        assert_eq!(checker.block_of(1, 68), Some(22_207_885));
        assert_eq!(checker.block_of(2, 0), Some(22_208_538));
        // Past the batch's end: its last block.
        assert_eq!(checker.block_of(1, 5_000), Some(22_208_538));
        // Not known yet.
        assert_eq!(checker.block_of(3, 0), None);
        assert_eq!(checker.block_of(2, 1), None);
    }

    #[test]
    fn a_confirmed_contradiction_stops_and_an_unconfirmed_one_waits() {
        let ours = |number: u64| Ok((B256::with_last_byte((number % 251) as u8), B256::ZERO));
        let mut checker = checker();
        checker.add(created(2, 1, 68, ours(22_207_885).unwrap().0)).unwrap();
        checker.add(created(3, 2, 0, B256::repeat_byte(0xee))).unwrap();
        checker.add(created(4, 3, 0, B256::repeat_byte(0xee))).unwrap();
        // Up to block 22,208,000 only node 2's claim is checked.
        assert_eq!(checker.check(22_208_000, ours).unwrap(), [Outcome::Matches { node: 2, block: 22_207_885 }]);
        // Node 3 differs, unconfirmed: a warning, then an error once confirmed.
        assert_eq!(checker.check(22_208_538, ours).unwrap(), [Outcome::Differs { node: 3, block: 22_208_538 }]);
        let confirmed = RollupEvent::Confirmed { node: 3, block_hash: B256::repeat_byte(0xee), send_root: B256::ZERO };
        assert!(checker.add(confirmed).is_err());
        // Node 4's position isn't known until batch 2 is.
        checker.record_batch(2, 1_362, B256::ZERO);
        checker.add(RollupEvent::Confirmed { node: 4, block_hash: B256::ZERO, send_root: B256::ZERO }).unwrap();
        assert!(checker.check(22_209_178, ours).is_err(), "confirmed before it was checked");
        // A rejected node is dropped.
        let mut checker = self::checker();
        checker.add(created(5, 1, 3, B256::repeat_byte(1))).unwrap();
        checker.add(RollupEvent::Rejected { node: 5 }).unwrap();
        assert!(checker.check(u64::MAX, ours).unwrap().is_empty());
    }

    mod bold {
        use alloy_primitives::{LogData, b256};

        use super::*;
        use crate::l1::{BoldAssertion, BoldState, assertion_hash};

        /// An Arbitrum One assertion over batch 1,124,556 (415 messages, blocks 418,690,429 to
        /// 418,690,843), with its history root.
        fn vector() -> BoldAssertion {
            BoldAssertion {
                hash: b256!("0x836a29f4af6e7428a2cbe0fec8a75d815a59df8030290cb5028d6f8c22edb6cb"),
                parent: b256!("0x49ecc9497dc397a5ffb9043b7db887568bb60f6bef748895e9d37b74b8a9e857"),
                prev_prev: b256!("0x394f0a85a572bc1215edd241c17a354c12bd04f3a717fd951e0d5f317ef527c2"),
                before_inbox_acc: b256!("0x668e3588055e47b16dfeb0667f090b912bd760aaf47d3d885ab66fc76fde731a"),
                parent_inbox_max_count: 1_124_557,
                before: BoldState {
                    block_hash: b256!("0xb7e57fec55874cea62e564736579cda2a278044da327423e54d4e949f82a6055"),
                    send_root: b256!("0xf4793e42f189177c2add6b7ce7d17c2bf439965e1138feb486b54428f6903c0d"),
                    batch: 1_124_556,
                    pos_in_batch: 0,
                    machine_status: BoldState::FINISHED,
                    end_history_root: b256!("0x1f9df4a58878ec02763a61278c3a3863dbafcda626a0ebea9aae70dd38eb75f8"),
                },
                after: BoldState {
                    block_hash: b256!("0xd5a15d8b73b70668b6df407e11817a291d53c13da03e5286efb6d6def9b6d4d8"),
                    send_root: b256!("0xf4793e42f189177c2add6b7ce7d17c2bf439965e1138feb486b54428f6903c0d"),
                    batch: 1_124_557,
                    pos_in_batch: 0,
                    machine_status: BoldState::FINISHED,
                    end_history_root: b256!("0xecc94df9cc3551ac199dbd097cd52a88332c1159665c0b792eb91ae84ea74087"),
                },
                after_inbox_acc: b256!("0xaefe556aaaee04dc6e2d58ea8f9203e7a5195de19145010c0b1a08d17da9a40e"),
                inbox_max_count: 1_124_558,
                l1_block: 24_180_125,
            }
        }

        /// The vector's blocks 418,690,428 to 418,690,843 as Arbitrum One has them.
        fn chain() -> HashMap<u64, Block> {
            include_str!("../tests/fixtures/bold-history-418690428.txt")
                .lines()
                .map(|line| {
                    let mut parts = line.split(' ');
                    let number = parts.next().unwrap().parse().unwrap();
                    (number, (parts.next().unwrap().parse().unwrap(), parts.next().unwrap().parse().unwrap()))
                })
                .collect()
        }

        /// The checker with the vector's batches: the messages before batch 1,124,556 make blocks
        /// to 418,690,428, the batch 415 more.
        fn checker() -> AssertionChecker {
            let mut checker = AssertionChecker::new(GENESIS);
            checker.record_batch(1_124_555, 418_690_428 - GENESIS + 1, B256::repeat_byte(1));
            checker.record_batch(1_124_556, 418_690_843 - GENESIS + 1, vector().after_inbox_acc);
            checker
        }

        #[test]
        fn hashes_match_arbitrum_ones() {
            // Arbitrum One's genesis assertion.
            let genesis = BoldState {
                block_hash: b256!("0xf1db6249cd3f0e3100b5e96dbd6b2b9764b211aa5cc7baf1cf0dd96053384b62"),
                send_root: b256!("0x256dda16f20b77feea0b01706dc50f9030707e89c15b42790775b22de7a4847e"),
                batch: 811_428,
                pos_in_batch: 0,
                machine_status: BoldState::FINISHED,
                end_history_root: B256::ZERO,
            };
            assert_eq!(
                genesis.global_state_hash(),
                b256!("0xb910cec169dc620d1000e6f84cb7b0a5ff07a2fe11f437480756dca1f2a6ea68")
            );
            assert_eq!(genesis.state_hash(), b256!("0xf12018ef08883216909f79c5bae91907239a955472b603b9e361041932fc6708"));
            assert_eq!(
                assertion_hash(B256::ZERO, &genesis, B256::ZERO),
                b256!("0xf631513085d80b11588f37e9e9540ae71e9c288ef17cbb7f10a12cbc92d4c746")
            );
            // The assertion's own hash and parent link.
            let v = vector();
            assert_eq!(assertion_hash(v.parent, &v.after, v.after_inbox_acc), v.hash);
            assert_eq!(assertion_hash(v.prev_prev, &v.before, v.before_inbox_acc), v.parent);
        }

        #[test]
        fn the_first_assertion_decodes_from_its_log() {
            // Ethereum block 21,831,032, log 500.
            let log: serde_json::Value =
                serde_json::from_str(include_str!("../tests/fixtures/bold-assertion-created.json")).unwrap();
            let topics: Vec<B256> = serde_json::from_value(log["topics"].clone()).unwrap();
            let data: alloy_primitives::Bytes = serde_json::from_value(log["data"].clone()).unwrap();
            let event = RollupEvent::from_log(&LogData::new_unchecked(topics, data), 21_831_032).unwrap().unwrap();
            let RollupEvent::AssertionCreated(assertion) = event else { panic!("{event:?}") };
            assert_eq!(assertion.hash, b256!("0x2cc395bf53a507e07feb143cc26211b452e2ca9a77344e7f5ad67476f4c80f3c"));
            assert_eq!(assertion.parent, b256!("0xf631513085d80b11588f37e9e9540ae71e9c288ef17cbb7f10a12cbc92d4c746"));
            assert_eq!((assertion.after.batch, assertion.after.pos_in_batch), (815_576, 0));
            assert_eq!(assertion.parent_inbox_max_count, 815_576);
            assert_eq!(assertion.inbox_max_count, 815_648);
            assert_eq!(
                assertion.after.block_hash,
                b256!("0x66a799af84a641a3c7a03c2245ebf416647f082e603908b47a773caa7be1fbd7")
            );
            assert_eq!(
                assertion.after_inbox_acc,
                b256!("0xdfd143500b7b12434ab3c725efed8f873798bdf2cdca4ed26ce4d554f1d6d935")
            );
            // Its hashes check, and its parent links to the genesis (all-zero before-state data).
            let mut checker = AssertionChecker::new(GENESIS);
            checker.add(RollupEvent::AssertionCreated(assertion)).unwrap();
        }

        #[test]
        fn an_assertion_is_checked_in_every_field_and_its_history() {
            let chain = chain();
            let block = |number: u64| chain.get(&number).copied().ok_or_else(|| eyre::eyre!("no block {number}"));
            let mut checker = checker();
            checker.add(RollupEvent::AssertionCreated(Box::new(vector()))).unwrap();
            // Not before the node has its block.
            assert!(checker.check(418_690_842, block).unwrap().is_empty());
            assert_eq!(
                checker.check(418_690_843, block).unwrap(),
                [Outcome::AssertionMatches { hash: vector().hash, block: 418_690_843 }]
            );
            checker.add(RollupEvent::AssertionConfirmed {
                hash: vector().hash,
                block_hash: vector().after.block_hash,
                send_root: vector().after.send_root,
                l1_block: 24_226_028,
            })
            .unwrap();

            // A block between the ends that differs is caught by the history root alone.
            let mut changed = chain.clone();
            changed.get_mut(&418_690_600).unwrap().0 = B256::repeat_byte(7);
            let block = |number: u64| changed.get(&number).copied().ok_or_else(|| eyre::eyre!("no block {number}"));
            let mut checker = self::checker();
            checker.add(RollupEvent::AssertionCreated(Box::new(vector()))).unwrap();
            let outcomes = checker.check(u64::MAX, block).unwrap();
            assert_eq!(
                outcomes,
                [Outcome::AssertionDiffers { hash: vector().hash, block: 418_690_843, reason: "its history root differs" }]
            );
            // Once confirmed, that stops the node.
            let confirmed = RollupEvent::AssertionConfirmed {
                hash: vector().hash,
                block_hash: vector().after.block_hash,
                send_root: vector().after.send_root,
                l1_block: 24_226_028,
            };
            assert!(checker.add(confirmed).is_err());
        }

        #[test]
        fn a_bad_hash_or_an_errored_confirmation_stops_the_check() {
            let mut checker = checker();
            let mut forged = vector();
            forged.after.block_hash = B256::repeat_byte(9);
            assert!(checker.add(RollupEvent::AssertionCreated(Box::new(forged))).is_err());

            let mut errored = vector();
            errored.after.machine_status = BoldState::ERRORED;
            errored.hash = assertion_hash(errored.parent, &errored.after, errored.after_inbox_acc);
            checker.add(RollupEvent::AssertionCreated(Box::new(errored.clone()))).unwrap();
            let confirmed = RollupEvent::AssertionConfirmed {
                hash: errored.hash,
                block_hash: errored.after.block_hash,
                send_root: errored.after.send_root,
                l1_block: 1,
            };
            assert!(checker.add(confirmed).unwrap_err().to_string().contains("halted"));
        }

        #[test]
        fn assertions_outlive_a_restart() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("checkpoints.assertions");
            let chain = chain();
            let block = |number: u64| chain.get(&number).copied().ok_or_else(|| eyre::eyre!("no block {number}"));
            {
                let mut checker = AssertionChecker::new(GENESIS).with_log(&path).unwrap();
                checker.add(RollupEvent::AssertionCreated(Box::new(vector()))).unwrap();
            }
            // Read back unchecked: checked once the batches are known again, then confirmed.
            let mut checker = AssertionChecker::new(GENESIS).with_log(&path).unwrap();
            checker.record_batch(1_124_555, 418_690_428 - GENESIS + 1, B256::repeat_byte(1));
            checker.record_batch(1_124_556, 418_690_843 - GENESIS + 1, vector().after_inbox_acc);
            assert_eq!(checker.check(u64::MAX, block).unwrap().len(), 1);
            checker
                .add(RollupEvent::AssertionConfirmed {
                    hash: vector().hash,
                    block_hash: vector().after.block_hash,
                    send_root: vector().after.send_root,
                    l1_block: 24_226_028,
                })
                .unwrap();
            let again = AssertionChecker::new(GENESIS).with_log(&path).unwrap();
            assert!(again.bold.unchecked.is_empty());
            assert!(again.bold.confirmed.contains(&vector().hash));
        }
    }

}
