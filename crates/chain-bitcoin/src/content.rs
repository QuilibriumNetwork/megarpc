//! Inscription content on demand: megarpc keeps no inscription's body, so it is read again
//! from its reveal transaction's block (the kernel's, or a peer's checked against its header:
//! [`crate::blocks`]) and its envelope, as ord parses it. An inscription with a delegate serves
//! its delegate's content, as ord's `/content` does.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bitcoin::hashes::Hash;
use megarpc_store::HoldingsStore;
use megarpc_types::{Content, InscriptionId};

use crate::blocks::Blocks;
use crate::ord::envelope::ParsedEnvelope;
use crate::ord::state::stored_entry;

/// How long a request waits for a peer's copy of a pruned block.
const PEER_WAIT: Duration = Duration::from_secs(30);

pub struct ContentSource {
    store: Arc<HoldingsStore>,
    blocks: Arc<Blocks>,
}

impl ContentSource {
    pub fn new(store: Arc<HoldingsStore>, blocks: Arc<Blocks>) -> Arc<Self> {
        Arc::new(Self { store, blocks })
    }

    /// An indexed inscription's content (its delegate's, if it has one); `None` for an
    /// inscription megarpc hasn't indexed.
    pub fn inscription(&self, id: &InscriptionId) -> Result<Option<Content>, String> {
        let Some(entry) = stored_entry(&self.store, id).map_err(|e| e.to_string())? else { return Ok(None) };
        let (id, entry) = match entry.delegate {
            Some(delegate) => match stored_entry(&self.store, &delegate).map_err(|e| e.to_string())? {
                Some(e) => (delegate, e),
                // ord serves nothing for a delegate it hasn't indexed.
                None => return Ok(None),
            },
            None => (*id, entry),
        };
        let block = self.blocks.block(entry.height, Some(Instant::now() + PEER_WAIT))?;
        let txid = bitcoin::Txid::from_byte_array(id.txid.0);
        let tx = block
            .txdata
            .iter()
            .find(|tx| tx.compute_txid() == txid)
            .ok_or_else(|| format!("{txid} isn't in block {}", entry.height))?;
        let envelope = ParsedEnvelope::from_transaction(tx)
            .into_iter()
            .nth(id.index as usize)
            .ok_or_else(|| format!("{txid} has no envelope {}", id.index))?;
        let p = envelope.payload;
        let text = |b: Option<Vec<u8>>| b.and_then(|b| String::from_utf8(b).ok());
        Ok(Some(Content {
            content_type: text(p.content_type),
            content_encoding: text(p.content_encoding),
            body: p.body.unwrap_or_default().into(),
        }))
    }
}
