//! The chain's own state rows (the holdings store's chain-state keyspace) as the token
//! protocols read and write them while a step's blocks are applied: the step's writes over the
//! stored rows, each block's collected as its [`StateWrite`]s so the store undoes them with it.

use std::collections::{BTreeMap, HashMap};

use megarpc_store::{HoldingsStore, StoreError};
use megarpc_types::StateWrite;

pub struct StateView<'a> {
    store: &'a HoldingsStore,
    /// What earlier blocks of the step (and this one) wrote.
    overlay: HashMap<Vec<u8>, Option<Vec<u8>>>,
    /// This block's writes, by key.
    block: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl<'a> StateView<'a> {
    pub fn new(store: &'a HoldingsStore) -> Self {
        Self { store, overlay: HashMap::new(), block: BTreeMap::new() }
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        match self.overlay.get(key) {
            Some(v) => Ok(v.clone()),
            None => self.store.state(key),
        }
    }

    pub fn set(&mut self, key: Vec<u8>, value: Option<Vec<u8>>) {
        self.overlay.insert(key.clone(), value.clone());
        self.block.insert(key, value);
    }

    /// The rows under `prefix` as the step sees them, in key order, each read by `f`.
    pub fn scan<T>(
        &self,
        prefix: &[u8],
        mut f: impl FnMut(&[u8], &[u8]) -> Result<T, StoreError>,
    ) -> Result<Vec<T>, StoreError> {
        let mut rows: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        self.store.scan_state(prefix, |key, value| {
            rows.insert(key.to_vec(), value.to_vec());
            Ok(true)
        })?;
        for (key, value) in self.overlay.iter().filter(|(key, _)| key.starts_with(prefix)) {
            match value {
                Some(value) => rows.insert(key.clone(), value.clone()),
                None => rows.remove(key),
            };
        }
        rows.iter().map(|(key, value)| f(key, value)).collect()
    }

    /// The block's writes, for its [`HoldingsBlock`](megarpc_types::HoldingsBlock).
    pub fn take_block(&mut self) -> Vec<StateWrite> {
        std::mem::take(&mut self.block)
            .into_iter()
            .map(|(key, value)| StateWrite { key: key.into(), value: value.map(Into::into) })
            .collect()
    }
}
