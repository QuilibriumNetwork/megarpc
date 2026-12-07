//! Inscriptions through a block, by ord's rules: ported from ord 0.29.1's
//! `index/updater.rs` (the block's transactions, the coinbase last) and
//! `index/updater/inscription_updater.rs` (`index_inscriptions`, `update_inscription_location`);
//! CC0-1.0.
//!
//! Each transaction's inputs bring the inscriptions on the outputs they spend, at their offsets
//! into the transaction's input value; its envelopes create new ones (numbered blessed or
//! cursed, at their input's offset or their pointer's); every inscription then lands on the
//! output its offset falls in. Inscriptions whose sats go to fees move to the coinbase, and are
//! lost if the coinbase doesn't claim them. What megarpc keeps of each is in
//! [`super::state`]; ord's sat, gallery, home-page and children tables aren't kept (ord keeps
//! no sats by default either, and the rest serve its explorer).
//!
//! Each inscription's owner is the script of the output it's on, held as a unique item in the
//! holdings store; a move between scripts is activity of the transaction that made it.
//!
//! The block's inscription events, in the order ord emits them (its `InscriptionCreated` and
//! `InscriptionTransferred`), are what BRC-20 reads: see [`Movement`].

use std::collections::{BTreeMap, HashSet};

use alloy_primitives::{B256, I256, U256};
use bitcoin::hashes::Hash;
use megarpc_store::StoreError;
use megarpc_types::{AccountId, Activity, AssetId, HoldingChange, HoldingsBlock, InscriptionId};
use ordinals::{Charm, Height};

use super::envelope::ParsedEnvelope;
use super::state::{Counters, Entry, OrdRows, SatPoint};
use crate::convert::unspendable;
use crate::kernel::ConnectedBlock;

/// Why an inscription is cursed (ord's `Curse`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Curse {
    DuplicateField,
    IncompleteField,
    NotAtOffsetZero,
    NotInFirstInput,
    Pointer,
    Pushnum,
    Reinscription,
    Stutter,
    UnrecognizedEvenField,
}

#[derive(Clone, Debug)]
enum Origin {
    New {
        cursed: bool,
        fee: u64,
        parents: Vec<InscriptionId>,
        reinscription: bool,
        unbound: bool,
        vindicated: bool,
        entry: Box<Entry>,
        /// Its body, kept when BRC-20 may read it (see [`brc20_content_type`]).
        body: Option<Vec<u8>>,
    },
    Old {
        sequence: u32,
        /// The script of the output it was on.
        owner: Vec<u8>,
    },
}

/// An inscription between its inputs and its output (ord's `Flotsam`).
#[derive(Clone, Debug)]
struct Flotsam {
    id: InscriptionId,
    offset: u64,
    origin: Origin,
    /// The transaction that moves it (its reveal, for a new one), also once it waits for the
    /// coinbase.
    mover: u32,
}

/// One inscription event of a block, in the order ord emits them: each transaction's
/// inscriptions as they land on its outputs, then, at the coinbase, those whose sats went to
/// fees, in the order of the transactions that paid them.
///
/// These are what OPI's journal reads from ord (its `InscriptionCreated` and
/// `InscriptionTransferred` events) to feed BRC-20; a creation is reported only when BRC-20 can
/// read it: bound to a sat, with a text/plain or application/json content type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Movement {
    pub id: InscriptionId,
    /// The transaction that moved it: its reveal for a creation, the spender for a transfer.
    pub mover: u32,
    /// Its sats went to fees: it landed on the coinbase's outputs or was lost.
    pub fee: bool,
    /// The script of the output it landed on; empty when it was lost.
    pub script: Vec<u8>,
    /// `None` for a transfer.
    pub created: Option<Created>,
}

/// What a creation tells BRC-20.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Created {
    /// Cursed, or vindicated (a cursed inscription after the jubilee): BRC-20 ignores either.
    pub cursed: bool,
    /// Its first parent that is indexed.
    pub parent: Option<InscriptionId>,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Whether BRC-20 can read an inscription with this content type: text/plain or
/// application/json, with or without parameters (OPI's rule).
pub fn brc20_content_type(content_type: &str) -> bool {
    ["text/plain", "application/json"]
        .iter()
        .any(|t| content_type.strip_prefix(t).is_some_and(|rest| rest.is_empty() || rest.starts_with(';')))
}

/// The heights ord's rules turn on, per network (ord's `Chain`).
#[derive(Clone, Copy, Debug)]
pub struct OrdHeights {
    /// The first block ord indexes inscriptions in.
    pub first_inscription: u64,
    /// From here on cursed inscriptions are numbered as blessed ones ("vindicated").
    pub jubilee: u64,
}

impl OrdHeights {
    pub fn of(network: crate::Network) -> Self {
        use crate::Network::*;
        let (first_inscription, jubilee) = match network {
            Mainnet => (767_430, 824_544),
            Testnet3 => (2_413_343, 2_544_192),
            Testnet4 => (0, 0),
            Signet => (112_402, 175_392),
            Regtest => (0, 110),
        };
        Self { first_inscription, jubilee }
    }
}

fn txid_of(tx: &bitcoin::Transaction) -> B256 {
    B256::from(tx.compute_txid().to_byte_array())
}

/// A block's inscription changes, applied to `rows` and added to `out` (its holdings changes
/// and activity); with `movements`, its inscription events are collected there.
pub fn index_block(
    connected: &ConnectedBlock,
    heights: OrdHeights,
    rows: &mut OrdRows<'_, '_>,
    out: &mut HoldingsBlock,
    movements: Option<&mut Vec<Movement>>,
) -> Result<(), StoreError> {
    let height = connected.height;
    if height < heights.first_inscription {
        return Ok(());
    }
    let mut u = Updater {
        counters: rows.counters()?,
        flotsam: Vec::new(),
        height,
        jubilant: height >= heights.jubilee,
        reward: Height(height as u32).subsidy(),
        timestamp: connected.block.header.time,
        rows,
        changes: Vec::new(),
        moves: BTreeMap::new(),
        movements,
    };
    let txs = &connected.block.txdata;
    for (index, tx) in txs.iter().enumerate().skip(1).chain(txs.iter().enumerate().take(1)) {
        let coins = if index == 0 { &[][..] } else { connected.spent[index - 1].as_slice() };
        u.index_transaction(tx, index as u32, coins)?;
    }
    let counters = u.counters;
    u.rows.set_counters(&counters);
    let Updater { changes, moves, .. } = u;
    out.changes.extend(changes);
    for ((tx_index, account, id), (received, sent)) in moves {
        if received == sent {
            continue;
        }
        out.activity.push(Activity {
            txid: txid_of(&txs[tx_index as usize]),
            tx_index,
            account,
            asset: AssetId::Inscription(id),
            received: U256::from(received),
            sent: U256::from(sent),
        });
    }
    Ok(())
}

struct Updater<'r, 'v, 'a> {
    counters: Counters,
    /// Inscriptions on sats paid as fees, waiting for the coinbase (offsets into the block's
    /// reward).
    flotsam: Vec<Flotsam>,
    height: u64,
    jubilant: bool,
    /// The block's subsidy and the fees so far.
    reward: u64,
    timestamp: u32,
    rows: &'r mut OrdRows<'v, 'a>,
    changes: Vec<HoldingChange>,
    /// Per transaction, account and inscription: received, sent.
    moves: BTreeMap<(u32, AccountId, InscriptionId), (u8, u8)>,
    movements: Option<&'r mut Vec<Movement>>,
}

impl Updater<'_, '_, '_> {
    fn index_transaction(
        &mut self,
        tx: &bitcoin::Transaction,
        tx_index: u32,
        coins: &[crate::kernel::SpentCoin],
    ) -> Result<(), StoreError> {
        let txid = txid_of(tx);
        let mut floating: Vec<Flotsam> = Vec::new();
        let mut id_counter = 0u32;
        let mut inscribed_offsets: BTreeMap<u64, (InscriptionId, u32)> = BTreeMap::new();
        let mut total_input_value = 0u64;
        let total_output_value: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        let mut envelopes = ParsedEnvelope::from_transaction(tx).into_iter().peekable();

        for (input_index, txin) in tx.input.iter().enumerate() {
            if txin.previous_output.is_null() {
                total_input_value += Height(self.height as u32).subsidy();
                continue;
            }
            let coin = &coins[input_index];
            let prev_txid = B256::from(txin.previous_output.txid.to_byte_array());
            let mut transferred = self.rows.take_located(&prev_txid, txin.previous_output.vout)?;
            transferred.sort_by_key(|(sequence, ..)| *sequence);
            for (sequence, id, old_offset) in transferred {
                let offset = total_input_value + old_offset;
                floating.push(Flotsam {
                    id,
                    offset,
                    origin: Origin::Old { sequence, owner: coin.script.clone() },
                    mover: tx_index,
                });
                inscribed_offsets.entry(offset).or_insert((id, 0)).1 += 1;
            }
            let offset = total_input_value;
            let input_value = coin.value;
            total_input_value += input_value;

            while let Some(envelope) = envelopes.peek() {
                if envelope.input != input_index as u32 {
                    break;
                }
                let envelope = envelopes.next().expect("peeked");
                let id = InscriptionId { txid, index: id_counter };
                let p = &envelope.payload;
                let curse = if p.unrecognized_even_field {
                    Some(Curse::UnrecognizedEvenField)
                } else if p.duplicate_field {
                    Some(Curse::DuplicateField)
                } else if p.incomplete_field {
                    Some(Curse::IncompleteField)
                } else if envelope.input != 0 {
                    Some(Curse::NotInFirstInput)
                } else if envelope.offset != 0 {
                    Some(Curse::NotAtOffsetZero)
                } else if p.pointer.is_some() {
                    Some(Curse::Pointer)
                } else if envelope.pushnum {
                    Some(Curse::Pushnum)
                } else if envelope.stutter {
                    Some(Curse::Stutter)
                } else if let Some((first, count)) = inscribed_offsets.get(&offset) {
                    if *count > 1 {
                        Some(Curse::Reinscription)
                    } else {
                        let entry = self.rows.entry(first)?.ok_or_else(|| missing(first))?;
                        let cursed_or_vindicated = entry.number < 0 || Charm::Vindicated.is_set(entry.charms);
                        if cursed_or_vindicated { None } else { Some(Curse::Reinscription) }
                    }
                } else {
                    None
                };
                let offset = p.pointer().filter(|&pointer| pointer < total_output_value).unwrap_or(offset);
                let body = (self.movements.is_some() && p.content_type().is_some_and(brc20_content_type))
                    .then(|| p.body.clone().unwrap_or_default());
                floating.push(Flotsam {
                    id,
                    offset,
                    mover: tx_index,
                    origin: Origin::New {
                        body,
                        cursed: curse.is_some() && !self.jubilant,
                        fee: 0,
                        parents: p.parents(),
                        reinscription: inscribed_offsets.contains_key(&offset),
                        unbound: input_value == 0
                            || curse == Some(Curse::UnrecognizedEvenField)
                            || p.unrecognized_even_field,
                        vindicated: curse.is_some() && self.jubilant,
                        entry: Box::new(Entry {
                            content_type: p.content_type().map(str::to_owned),
                            content_encoding: p
                                .content_encoding
                                .as_deref()
                                .and_then(|c| std::str::from_utf8(c).ok())
                                .map(str::to_owned),
                            content_length: p.content_length().map(|l| l as u64),
                            metaprotocol: p.metaprotocol().map(str::to_owned),
                            delegate: p.delegate(),
                            ..Default::default()
                        }),
                    },
                });
                inscribed_offsets.entry(offset).or_insert((id, 0)).1 += 1;
                id_counter += 1;
            }
        }

        // Parents must be spent in the transaction (inscriptions it moves or makes), once each.
        let potential_parents: HashSet<InscriptionId> = floating.iter().map(|f| f.id).collect();
        for f in &mut floating {
            if let Origin::New { parents, .. } = &mut f.origin {
                let mut seen = HashSet::new();
                parents.retain(|p| seen.insert(*p) && potential_parents.contains(p));
            }
        }
        if id_counter > 0 {
            let fee = (total_input_value - total_output_value) / u64::from(id_counter);
            for f in &mut floating {
                if let Origin::New { fee: f_fee, .. } = &mut f.origin {
                    *f_fee = fee;
                }
            }
        }

        let is_coinbase = tx.input.first().is_some_and(|i| i.previous_output.is_null());
        if is_coinbase {
            floating.append(&mut self.flotsam);
        }
        floating.sort_by_key(|f| f.offset);
        let mut inscriptions = floating.into_iter().peekable();
        let mut new_locations = Vec::new();
        let mut output_value = 0u64;
        for (vout, txout) in tx.output.iter().enumerate() {
            let end = output_value + txout.value.to_sat();
            while let Some(f) = inscriptions.peek() {
                if f.offset >= end {
                    break;
                }
                let satpoint = SatPoint { txid, vout: vout as u32, offset: f.offset - output_value };
                let f = inscriptions.next().expect("peeked");
                new_locations.push((satpoint, f, txout.script_pubkey.as_bytes()));
            }
            output_value = end;
        }
        for (satpoint, f, script) in new_locations {
            self.update_location(f, satpoint, Some(script), tx_index)?;
        }

        if is_coinbase {
            for f in inscriptions {
                let satpoint = SatPoint {
                    txid: B256::ZERO,
                    vout: u32::MAX,
                    offset: self.counters.lost_sats + f.offset - output_value,
                };
                self.update_location(f, satpoint, None, tx_index)?;
            }
            self.counters.lost_sats += self.reward.saturating_sub(output_value);
        } else {
            let reward = self.reward;
            self.flotsam.extend(inscriptions.map(|f| Flotsam { offset: reward + f.offset - output_value, ..f }));
            self.reward += total_input_value - output_value;
        }
        Ok(())
    }

    fn moved(&mut self, tx_index: u32, account: AccountId, id: InscriptionId, received: bool, delta: i64) {
        self.changes.push(HoldingChange::Delta {
            account: account.clone(),
            asset: AssetId::Inscription(id),
            delta: I256::try_from(delta).expect("one"),
        });
        let m = self.moves.entry((tx_index, account, id)).or_default();
        if received {
            m.0 += 1;
        } else {
            m.1 += 1;
        }
    }

    /// Puts an inscription at `satpoint`: on an output whose script is `script`, or (`None`)
    /// lost to the null outpoint.
    fn update_location(
        &mut self,
        f: Flotsam,
        satpoint: SatPoint,
        script: Option<&[u8]>,
        tx_index: u32,
    ) -> Result<(), StoreError> {
        let op_return = script.is_some_and(|s| s.first() == Some(&0x6a));
        let id = f.id;
        // Only the coinbase places inscriptions from other transactions: those paid as fees.
        let movement = |created| Movement {
            id,
            mover: f.mover,
            fee: tx_index == 0,
            script: script.map(<[u8]>::to_vec).unwrap_or_default(),
            created,
        };
        let (unbound, sequence) = match f.origin {
            Origin::Old { sequence, owner } => {
                if op_return {
                    let mut entry = self.rows.entry(&id)?.ok_or_else(|| missing(&id))?;
                    Charm::Burned.set(&mut entry.charms);
                    self.rows.set_entry(&id, &entry);
                }
                self.moved(tx_index, AccountId::new(owner), id, false, -1);
                if let Some(movements) = self.movements.as_deref_mut() {
                    movements.push(movement(None));
                }
                (false, sequence)
            }
            Origin::New { cursed, fee, parents, reinscription, unbound, vindicated, entry, body } => {
                let number = if cursed {
                    let n = i32::try_from(self.counters.cursed).expect("fewer than 2^31 cursed");
                    self.counters.cursed += 1;
                    -(n + 1)
                } else {
                    let n = i32::try_from(self.counters.blessed).expect("fewer than 2^31 blessed");
                    self.counters.blessed += 1;
                    n
                };
                let sequence = self.counters.next_sequence;
                self.counters.next_sequence += 1;
                let mut charms = 0u16;
                if cursed {
                    Charm::Cursed.set(&mut charms);
                }
                if reinscription {
                    Charm::Reinscription.set(&mut charms);
                }
                if op_return {
                    Charm::Burned.set(&mut charms);
                }
                if satpoint.is_null() {
                    Charm::Lost.set(&mut charms);
                }
                if unbound {
                    Charm::Unbound.set(&mut charms);
                }
                if vindicated {
                    Charm::Vindicated.set(&mut charms);
                }
                // A parent counts once it is indexed (an inscription the transaction makes later
                // isn't yet), as ord's lookup has it.
                let mut kept = Vec::new();
                for parent in parents {
                    if self.rows.entry(&parent)?.is_some() {
                        kept.push(parent);
                    }
                }
                if let (Some(movements), Some(body), false) = (self.movements.as_deref_mut(), body, unbound) {
                    movements.push(movement(Some(Created {
                        cursed: cursed || vindicated,
                        parent: kept.first().copied(),
                        content_type: entry.content_type.clone().unwrap_or_default(),
                        body,
                    })));
                }
                let entry = Entry {
                    sequence,
                    number,
                    height: self.height,
                    fee,
                    timestamp: self.timestamp,
                    charms,
                    parents: kept,
                    ..*entry
                };
                self.rows.set_entry(&id, &entry);
                (unbound, sequence)
            }
        };
        let satpoint = if unbound {
            let s = SatPoint { txid: B256::ZERO, vout: 0, offset: self.counters.unbound };
            self.counters.unbound += 1;
            s
        } else {
            satpoint
        };
        self.rows.set_satpoint(&id, &satpoint);
        // Only an output that can be spent again needs to know what is on it, and has an owner.
        if !unbound
            && let Some(script) = script
            && !unspendable(script)
        {
            self.rows.push_located(&satpoint.txid, satpoint.vout, (sequence, id, satpoint.offset))?;
            self.moved(tx_index, AccountId::new(script.to_vec()), id, true, 1);
        }
        Ok(())
    }
}

fn missing(id: &InscriptionId) -> StoreError {
    StoreError::Corrupt { what: "inscription entry", detail: format!("{}i{} isn't indexed", id.txid, id.index) }
}
