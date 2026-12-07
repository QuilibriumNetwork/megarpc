//! A chain's indexing progress and health, shared by the execution
//! extension, the trace worker and the API backend.

use parking_lot::Mutex;
use tokio::sync::watch;

#[derive(Debug)]
pub struct ChainStatus {
    indexed: watch::Sender<u64>,
    safe: watch::Sender<u64>,
    error: Mutex<Option<String>>,
    head_problem: Mutex<Option<String>>,
    trust: Mutex<Option<String>>,
}

impl ChainStatus {
    /// `indexed` is the last block already in the store.
    pub fn new(indexed: u64) -> Self {
        Self {
            indexed: watch::channel(indexed).0,
            safe: watch::channel(0).0,
            error: Mutex::new(None),
            head_problem: Mutex::new(None),
            trust: Mutex::new(None),
        }
    }

    /// The newest indexed block that is safe from reorgs.
    pub fn safe(&self) -> u64 {
        *self.safe.borrow()
    }

    pub fn set_safe(&self, block: u64) {
        self.safe.send_if_modified(|current| std::mem::replace(current, block) != block);
    }

    /// Notified whenever the safe block moves.
    pub fn subscribe_safe(&self) -> watch::Receiver<u64> {
        self.safe.subscribe()
    }

    pub fn indexed(&self) -> u64 {
        *self.indexed.borrow()
    }

    pub fn set_indexed(&self, block: u64) {
        self.indexed.send_if_modified(|current| std::mem::replace(current, block) != block);
    }

    /// Notified whenever the indexed head moves.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.indexed.subscribe()
    }

    /// Records why the chain stopped indexing.
    pub fn fail(&self, error: impl Into<String>) {
        *self.error.lock() = Some(error.into());
    }

    pub fn error(&self) -> Option<String> {
        self.error.lock().clone()
    }

    /// Records why the chain head isn't being followed normally (a stalled
    /// head source), or clears it.
    pub fn set_head_problem(&self, problem: Option<String>) {
        *self.head_problem.lock() = problem;
    }

    pub fn head_problem(&self) -> Option<String> {
        self.head_problem.lock().clone()
    }

    /// States what the chain's data rests on beyond the node's own checks (HyperEVM: HyperCore's
    /// answers as hl-node recorded them), for its health to say.
    pub fn set_trust(&self, trust: impl Into<String>) {
        *self.trust.lock() = Some(trust.into());
    }

    pub fn trust(&self) -> Option<String> {
        self.trust.lock().clone()
    }
}
