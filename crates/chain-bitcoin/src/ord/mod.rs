//! Ordinals inscriptions, by ord's rules (ord 0.29.1, CC0): which envelopes are inscriptions,
//! how they are numbered (blessed and cursed, and vindicated after the jubilee) and where each
//! one is, from the network's first inscription height on. Each inscription is a unique item
//! held by the script of the output it's on.

pub mod envelope;
pub mod state;
pub mod updater;

pub use state::{Counters, Entry, OrdRows, SatPoint};
pub use updater::{Created, Movement, OrdHeights, brc20_content_type, index_block};
