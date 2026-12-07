//! A block's BRC-20 and BRC2.0 operations, as OPI's indexer runs them (ported from opi-brc20's
//! `indexer/brc20_indexer.rs` `generate_and_process_events`, `event_generator.rs`,
//! `event_processor.rs` and `brc20_swap_refund.rs`, OPI v4.2.0, Apache-2.0).
//!
//! The block's records are its inscriptions' creations and first transfers, in OPI's order (see
//! [`super::feed`]). Each is checked and acted on in turn: an event is added to the block's
//! event string, balances and tickers change, and BRC2.0's operations go to its engine with the
//! block's running transaction index. Where OPI stops on an error that can't happen on a
//! consistent chain, so does this (as [`Brc20Error::Inconsistent`]); where OPI would stop on an
//! inscription's content (see [`Indexer::withdraw_transfer`]), this skips it and says so.

use std::collections::BTreeMap;

use alloy_primitives::{B256, U256};
use megarpc_store::StoreError;
use megarpc_types::{AccountId, Activity, AssetId, AssetInfo, HoldingsBlock};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::Brc20Heights;
use super::amount::{self, MAX_AMOUNT};
use super::engine::{Call, Engine};
use super::events::{BlockEvents, Event};
use super::feed::Record;
use super::state::{self, Balance, Brc20Rows, Head, Pending, PendingKind, Predeploy, Ticker};

/// `OP_RETURN "BRC20PROG"`: BRC2.0's module, where deposits go.
pub const PROG_SCRIPT: &[u8] = b"\x6a\x09BRC20PROG";
/// A bare `OP_RETURN`: a transfer there burns the tokens.
const BURN_SCRIPT: &[u8] = b"\x6a";
/// Predeploys count this many blocks before BRC2.0's first height.
const PREDEPLOY_ACCEPTANCE: i64 = 10;
/// A six-byte deploy's predeploy must be at least this many blocks older.
const PREDEPLOY_DELAY: u64 = 3;

#[derive(Debug, thiserror::Error)]
pub enum Brc20Error {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("BRC2.0's engine: {0}")]
    Engine(String),
    /// What OPI stops on and a consistent chain never gives it.
    #[error("BRC-20 state is inconsistent: {0}")]
    Inconsistent(String),
}

pub type Result<T, E = Brc20Error> = std::result::Result<T, E>;

impl From<String> for Brc20Error {
    fn from(e: String) -> Self {
        Self::Engine(e)
    }
}

/// The block being indexed.
pub struct BlockContext<'a> {
    pub height: u64,
    /// The block hash, in its display order (hex), as OPI passes it to the engine.
    pub hash: &'a str,
    pub time: u64,
    /// The block's transaction ids, for activity.
    pub txids: &'a [B256],
}

fn sha256_hex(s: &str) -> String {
    alloy_primitives::hex::encode(Sha256::digest(s.as_bytes()))
}

fn hex(script: &[u8]) -> String {
    alloy_primitives::hex::encode(script)
}

fn get_str<'v>(content: &'v Value, key: &str) -> Option<&'v str> {
    content.get(key).and_then(Value::as_str)
}

/// Hex digits, either case, of even length: what the `hex` crate OPI uses decodes (no `0x`).
fn strict_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    alloy_primitives::hex::decode(s).ok()
}

/// OPI's `is_alphanumerical_or_dash`.
fn alphanumeric_or_dash(ticker: &str) -> bool {
    ticker.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// The inscription id OPI gives the swap refund of a ticker: "BRC20SWAPREFUND" and the ticker
/// in hex, padded with zeros to 64 digits, then `i0`.
fn refund_inscription_id(ticker: &str) -> String {
    let mut id = format!("{}{}", hex(b"BRC20SWAPREFUND"), hex(ticker.as_bytes()));
    while id.len() < 64 {
        id.push('0');
    }
    format!("{id}i0")
}

/// One block's indexing.
pub struct Indexer<'r, 'v, 'a, 'e> {
    pub(super) heights: &'r Brc20Heights,
    pub(super) rows: &'r mut Brc20Rows<'v, 'a>,
    pub(super) engine: Option<&'e mut dyn Engine>,
    pub(super) ctx: BlockContext<'r>,
    events: BlockEvents,
    /// BRC2.0's transaction index in the block.
    prog_tx: u64,
    /// Per transaction, account and ticker: overall balance received and sent.
    moves: BTreeMap<(u32, Vec<u8>, String), (u128, u128)>,
    assets: Vec<(AssetId, AssetInfo)>,
}

impl<'r, 'v, 'a, 'e> Indexer<'r, 'v, 'a, 'e> {
    pub fn new(
        heights: &'r Brc20Heights,
        rows: &'r mut Brc20Rows<'v, 'a>,
        engine: Option<&'e mut dyn Engine>,
        ctx: BlockContext<'r>,
    ) -> Self {
        Self {
            heights,
            rows,
            engine,
            ctx,
            events: BlockEvents::default(),
            prog_tx: 0,
            moves: BTreeMap::new(),
            assets: Vec::new(),
        }
    }

    fn prog_active(&self) -> bool {
        self.ctx.height >= self.heights.prog_phase_one
    }

    fn engine(&mut self) -> Result<&mut (dyn Engine + 'e)> {
        self.engine
            .as_deref_mut()
            .ok_or_else(|| Brc20Error::Engine("BRC2.0 is active but its engine isn't open".into()))
    }

    /// The engine call for inscription `id`, at the block's next BRC2.0 transaction.
    fn call<'c>(&self, id: &'c str) -> Call<'c>
    where
        'r: 'c,
    {
        Call { time: self.ctx.time, hash: self.ctx.hash, tx_idx: self.prog_tx, inscription_id: id }
    }

    fn push(&mut self, event: &Event, id: &str, decimals: u8) {
        self.events.push(event, id, decimals);
    }

    /// Changes a script's balance, recording the overall change as activity of `tx`.
    fn adjust(
        &mut self,
        ticker: &str,
        script: &[u8],
        tx: u32,
        change: impl FnOnce(&mut Balance) -> Option<()>,
    ) -> Result<()> {
        let mut balance = self.rows.balance(ticker, script)?;
        let before = balance.overall;
        change(&mut balance).ok_or_else(|| {
            Brc20Error::Inconsistent(format!("{ticker} balance of {} would go negative", hex(script)))
        })?;
        self.rows.set_balance(ticker, script, balance);
        let m = self.moves.entry((tx, script.to_vec(), ticker.to_owned())).or_default();
        if balance.overall >= before {
            m.0 += balance.overall - before;
        } else {
            m.1 += before - balance.overall;
        }
        Ok(())
    }

    fn update_ticker(&mut self, ticker: &str, change: impl FnOnce(&mut Ticker) -> Option<()>) -> Result<()> {
        let mut t = self
            .rows
            .ticker(ticker)?
            .ok_or_else(|| Brc20Error::Inconsistent(format!("ticker {ticker} isn't deployed")))?;
        change(&mut t)
            .ok_or_else(|| Brc20Error::Inconsistent(format!("ticker {ticker}'s supply would go negative")))?;
        self.rows.set_ticker(&t);
        Ok(())
    }

    /// BRC-20's swap module refund (bp08), at its height before the block's records: every
    /// ticker the swap module's script holds goes to the refund address, as a transfer
    /// inscribed and sent at once.
    pub fn swap_refund(&mut self) -> Result<()> {
        let Some(refund) = &self.heights.swap_refund else { return Ok(()) };
        if self.ctx.height != refund.height {
            return Ok(());
        }
        let (module, to) = (refund.module_script.clone(), refund.address_script.clone());
        let balances = self.rows.balances_of(&module)?;
        tracing::info!(height = self.ctx.height, tickers = balances.len(), "BRC-20 swap module refund");
        for (ticker, balance) in balances {
            if balance.overall == 0 {
                continue;
            }
            let t = self
                .rows
                .ticker(&ticker)?
                .ok_or_else(|| Brc20Error::Inconsistent(format!("the swap module holds undeployed {ticker}")))?;
            let id = refund_inscription_id(&t.ticker);
            let amount = balance.overall;
            if balance.available < amount {
                return Err(Brc20Error::Inconsistent(format!(
                    "the swap module's {ticker} is held by transfer inscriptions; OPI stops here"
                )));
            }
            let inscribe = Event::TransferInscribe {
                source: hex(&module),
                ticker: t.ticker.clone(),
                original: t.original.clone(),
                amount,
            };
            self.push(&inscribe, &id, t.decimals);
            self.adjust(&t.ticker, &module, 0, |b| {
                b.available = b.available.checked_sub(amount)?;
                Some(())
            })?;
            let transfer = Event::TransferTransfer {
                source: hex(&module),
                spent: Some(hex(&to)),
                ticker: t.ticker.clone(),
                original: t.original.clone(),
                amount,
            };
            self.push(&transfer, &id, t.decimals);
            self.adjust(&t.ticker, &module, 0, |b| {
                b.overall = b.overall.checked_sub(amount)?;
                Some(())
            })?;
            self.adjust(&t.ticker, &to, 0, |b| {
                b.available = b.available.checked_add(amount)?;
                b.overall = b.overall.checked_add(amount)?;
                Some(())
            })?;
        }
        Ok(())
    }

    /// Acts on one record: OPI's loop body.
    pub fn record(&mut self, r: &Record) -> Result<()> {
        if r.sent_as_fee && !r.transfer {
            return Ok(());
        }
        let content = &r.content;
        let Some(protocol) = get_str(content, "p") else { return Ok(()) };
        if !matches!(protocol, "brc-20" | "brc20-prog" | "brc20-module") {
            return Ok(());
        }
        let Some(op) = get_str(content, "op") else { return Ok(()) };

        if protocol == "brc20-prog" {
            if !self.prog_active() {
                return Ok(());
            }
            let (data, base64) = (get_str(content, "d"), get_str(content, "b"));
            if data.is_some() == base64.is_some() {
                return Ok(());
            }
            match op {
                "deploy" | "d" => {
                    if r.transfer {
                        self.prog_transfer(r, PendingKind::ProgDeploy, data, base64)?;
                    } else {
                        self.prog_inscribe(r, PendingKind::ProgDeploy, data, base64);
                    }
                }
                "call" | "c" => {
                    if content.get("c").is_none() && content.get("i").is_none() {
                        return Ok(());
                    }
                    if r.transfer {
                        self.prog_transfer(r, PendingKind::ProgCall, data, base64)?;
                    } else {
                        self.prog_inscribe(r, PendingKind::ProgCall, data, base64);
                    }
                }
                "transact" | "t" => {
                    if r.transfer {
                        self.prog_transfer(r, PendingKind::ProgTransact, data, base64)?;
                    } else {
                        self.prog_inscribe(r, PendingKind::ProgTransact, data, base64);
                    }
                }
                _ => {}
            }
            return Ok(());
        }

        if op == "predeploy" && !r.transfer {
            if (self.ctx.height as i64) < self.heights.prog_phase_one as i64 - PREDEPLOY_ACCEPTANCE {
                return Ok(());
            }
            let Some(hash) = get_str(content, "hash") else { return Ok(()) };
            let event = Event::PredeployInscribe {
                predeployer: hex(&r.script),
                hash: hash.to_owned(),
                height: self.ctx.height,
            };
            self.push(&event, &r.id_string, 0);
            self.rows.set_predeploy(
                &r.id,
                &Predeploy { script: r.script.clone(), hash: hash.to_owned(), height: self.ctx.height },
            );
            return Ok(());
        }

        let Some(original) = get_str(content, "tick") else { return Ok(()) };
        let ticker = original.to_lowercase();
        if ticker.contains('\0') || original.contains('\0') {
            return Ok(());
        }
        let length = original.len();
        if !(length == 4 || length == 5 || (length == 6 && alphanumeric_or_dash(&ticker) && self.prog_active())) {
            return Ok(());
        }

        if protocol == "brc20-module" {
            let Some(deployed) = self.rows.ticker(&ticker)? else { return Ok(()) };
            let Some(module) = get_str(content, "module") else { return Ok(()) };
            if module != "BRC20PROG" || op != "withdraw" {
                return Ok(());
            }
            let Some(amount) = amount::amount(get_str(content, "amt"), deployed.decimals, false) else {
                return Ok(());
            };
            if r.transfer {
                self.withdraw_transfer(r, &deployed, original, amount)?;
            } else {
                let event = Event::ProgWithdrawInscribe {
                    source: hex(&r.script),
                    ticker: deployed.ticker.clone(),
                    original: original.to_owned(),
                    amount,
                };
                self.push(&event, &r.id_string, deployed.decimals);
                self.set_pending(r, PendingKind::Withdraw);
            }
            return Ok(());
        }

        match op {
            "deploy" if !r.transfer => self.deploy(r, &ticker, original, length),
            "mint" if !r.transfer => self.mint(r, &ticker, original),
            "transfer" => {
                let Some(deployed) = self.rows.ticker(&ticker)? else { return Ok(()) };
                let Some(amount) = amount::amount(get_str(content, "amt"), deployed.decimals, false) else {
                    return Ok(());
                };
                if r.transfer {
                    self.transfer_transfer(r, &deployed, original, amount)
                } else {
                    self.transfer_inscribe(r, &deployed, original, amount)
                }
            }
            _ => Ok(()),
        }
    }

    /// The inscribe event awaits the inscription's first transfer.
    fn set_pending(&mut self, r: &Record, kind: PendingKind) {
        self.rows.set_pending(&r.id, Some(&Pending { kind, source: r.script.clone(), body: r.body.clone() }));
    }

    /// The source of the inscribe event a transfer acts on, if it is of `kind` (OPI's transfer
    /// validity: one such inscribe event and no transfer yet).
    fn inscribed(r: &Record, kind: PendingKind) -> Option<&[u8]> {
        r.pending.as_ref().filter(|p| p.kind == kind).map(|p| p.source.as_slice())
    }

    fn deploy(&mut self, r: &Record, ticker: &str, original: &str, length: usize) -> Result<()> {
        let content = &r.content;
        if self.rows.ticker(ticker)?.is_some() {
            return Ok(());
        }
        let Some(decimals) = amount::decimals(get_str(content, "dec")) else { return Ok(()) };
        let Some(mut max_supply) = amount::amount(get_str(content, "max"), decimals, true) else { return Ok(()) };
        let mut limit_per_mint = match amount::amount(get_str(content, "lim"), decimals, false) {
            Some(limit) => limit,
            None if content.get("lim").is_none() => max_supply,
            None => return Ok(()),
        };
        let mut self_mint = false;
        if length == 5 {
            if self.ctx.height < self.heights.self_mint {
                return Ok(());
            }
            if get_str(content, "self_mint") != Some("true") {
                return Ok(());
            }
            self_mint = true;
            if max_supply == 0 {
                max_supply = MAX_AMOUNT;
                if limit_per_mint == 0 {
                    limit_per_mint = MAX_AMOUNT;
                }
            }
        } else if length == 6 {
            if !self.prog_active() {
                return Ok(());
            }
            let Some(salt) = get_str(content, "salt") else { return Ok(()) };
            let Some(parent) = r.parent else { return Ok(()) };
            let Some(predeploy) = self.rows.predeploy(&parent)? else { return Ok(()) };
            if predeploy.height + PREDEPLOY_DELAY > self.ctx.height {
                return Ok(());
            }
            let Some(salt) = strict_hex(salt) else { return Ok(()) };
            let salted = [original.as_bytes(), &salt, &predeploy.script].concat();
            let hash = alloy_primitives::hex::encode(Sha256::digest(Sha256::digest(&salted)));
            if predeploy.hash != hash {
                return Ok(());
            }
            self_mint = get_str(content, "self_mint") == Some("true");
            if self_mint && max_supply == 0 {
                max_supply = MAX_AMOUNT;
                if limit_per_mint == 0 {
                    limit_per_mint = MAX_AMOUNT;
                }
            }
        }
        if max_supply == 0 {
            return Ok(());
        }
        let event = Event::DeployInscribe {
            deployer: hex(&r.script),
            ticker: ticker.to_owned(),
            original: original.to_owned(),
            max_supply,
            limit_per_mint,
            decimals,
            self_mint,
        };
        self.push(&event, &r.id_string, decimals);
        self.rows.set_ticker(&Ticker {
            ticker: ticker.to_owned(),
            original: original.to_owned(),
            max_supply,
            remaining_supply: max_supply,
            burned_supply: 0,
            limit_per_mint,
            decimals,
            self_mint,
            deploy_height: self.ctx.height,
            deploy_inscription: r.id_string.clone(),
        });
        if let Some(t) = megarpc_types::Ticker::new(ticker) {
            self.assets.push((
                AssetId::Brc20(t),
                AssetInfo { name: original.to_owned(), symbol: original.to_owned(), decimals },
            ));
        }
        Ok(())
    }

    fn mint(&mut self, r: &Record, ticker: &str, original: &str) -> Result<()> {
        let Some(deployed) = self.rows.ticker(ticker)? else { return Ok(()) };
        let Some(mut amount) = amount::amount(get_str(&r.content, "amt"), deployed.decimals, false) else {
            return Ok(());
        };
        let parent = r.parent.map(|p| state::id_string(&p));
        if deployed.self_mint && parent.as_deref() != Some(deployed.deploy_inscription.as_str()) {
            return Ok(());
        }
        if deployed.remaining_supply == 0 || amount > deployed.limit_per_mint {
            return Ok(());
        }
        amount = amount.min(deployed.remaining_supply);
        let event = Event::MintInscribe {
            minted: hex(&r.script),
            ticker: deployed.ticker.clone(),
            original: original.to_owned(),
            amount,
            parent: parent.unwrap_or_default(),
        };
        self.push(&event, &r.id_string, deployed.decimals);
        self.update_ticker(&deployed.ticker, |t| {
            t.remaining_supply = t.remaining_supply.checked_sub(amount)?;
            Some(())
        })?;
        self.adjust(&deployed.ticker, &r.script, r.mover, |b| {
            b.overall = b.overall.checked_add(amount)?;
            b.available = b.available.checked_add(amount)?;
            Some(())
        })
    }

    fn transfer_inscribe(&mut self, r: &Record, deployed: &Ticker, original: &str, amount: u128) -> Result<()> {
        if self.rows.balance(&deployed.ticker, &r.script)?.available < amount {
            return Ok(());
        }
        let event = Event::TransferInscribe {
            source: hex(&r.script),
            ticker: deployed.ticker.clone(),
            original: original.to_owned(),
            amount,
        };
        self.push(&event, &r.id_string, deployed.decimals);
        self.set_pending(r, PendingKind::Transfer);
        self.adjust(&deployed.ticker, &r.script, r.mover, |b| {
            b.available = b.available.checked_sub(amount)?;
            Some(())
        })
    }

    fn transfer_transfer(&mut self, r: &Record, deployed: &Ticker, original: &str, amount: u128) -> Result<()> {
        let Some(source) = Self::inscribed(r, PendingKind::Transfer).map(<[u8]>::to_vec) else { return Ok(()) };
        let spent = (!r.sent_as_fee).then(|| r.script.clone());
        let event = Event::TransferTransfer {
            source: hex(&source),
            spent: spent.as_deref().map(hex),
            ticker: deployed.ticker.clone(),
            original: original.to_owned(),
            amount,
        };
        self.push(&event, &r.id_string, deployed.decimals);
        let ticker = deployed.ticker.as_str();
        let tx = r.mover;
        match spent.as_deref() {
            // Sent as a fee (or lost): the amount is the sender's again.
            None | Some([]) => self.adjust(ticker, &source, tx, |b| {
                b.available = b.available.checked_add(amount)?;
                Some(())
            }),
            Some(PROG_SCRIPT) => {
                let early =
                    (self.ctx.height < self.heights.prog_all_tickers && original.len() < 6) || !self.prog_active();
                self.adjust(ticker, &source, tx, |b| {
                    b.overall = b.overall.checked_sub(amount)?;
                    Some(())
                })?;
                if early {
                    // BRC2.0 doesn't take this ticker yet: the deposit burns it.
                    return self.update_ticker(ticker, |t| {
                        t.burned_supply = t.burned_supply.checked_add(amount)?;
                        Some(())
                    });
                }
                self.adjust(ticker, PROG_SCRIPT, tx, |b| {
                    b.available = b.available.checked_add(amount)?;
                    b.overall = b.overall.checked_add(amount)?;
                    Some(())
                })?;
                let (call, source) = (self.call(&r.id_string), hex(&source));
                match self.engine()?.deposit(&call, &source, ticker, amount) {
                    Ok(()) => self.prog_tx += 1,
                    // OPI counts no transaction when the deposit fails.
                    Err(e) => tracing::warn!(inscription = %r.id_string, error = %e, "BRC2.0 deposit failed"),
                }
                Ok(())
            }
            Some(BURN_SCRIPT) => {
                self.adjust(ticker, &source, tx, |b| {
                    b.overall = b.overall.checked_sub(amount)?;
                    Some(())
                })?;
                self.update_ticker(ticker, |t| {
                    t.burned_supply = t.burned_supply.checked_add(amount)?;
                    Some(())
                })
            }
            Some(to) => {
                self.adjust(ticker, &source, tx, |b| {
                    b.overall = b.overall.checked_sub(amount)?;
                    Some(())
                })?;
                self.adjust(ticker, to, tx, |b| {
                    b.available = b.available.checked_add(amount)?;
                    b.overall = b.overall.checked_add(amount)?;
                    Some(())
                })
            }
        }
    }

    /// A brc20-module withdraw's first transfer: BRC2.0 burns the amount from the inscriber's
    /// address and, if it could, the script the inscription went to receives it.
    ///
    /// OPI stops on two such transfers, whatever the chain (its indexer could never pass the
    /// block): one whose inscribe event is missing (inscribed before its ticker was deployed),
    /// and one sent as a fee whose withdraw succeeds. megarpc skips the first and burns the
    /// second, and logs both.
    fn withdraw_transfer(&mut self, r: &Record, deployed: &Ticker, original: &str, amount: u128) -> Result<()> {
        let Some(source) = Self::inscribed(r, PendingKind::Withdraw).map(<[u8]>::to_vec) else {
            if r.pending.is_none() {
                tracing::warn!(inscription = %r.id_string, "a withdraw's first transfer without its inscribe event (OPI stops here); skipped");
            }
            return Ok(());
        };
        let spent = (!r.sent_as_fee).then(|| r.script.clone());
        let event = Event::ProgWithdrawTransfer {
            source: hex(&source),
            spent: spent.as_deref().map(hex),
            ticker: deployed.ticker.clone(),
            original: original.to_owned(),
            amount,
        };
        self.push(&event, &r.id_string, deployed.decimals);
        if spent.as_deref().is_some_and(|s| s.first() == Some(&0x6a)) {
            return Ok(());
        }
        let call = self.call(&r.id_string);
        let source_hex = hex(&source);
        let ticker = deployed.ticker.as_str();
        let withdrawn = self.engine()?.withdraw(&call, &source_hex, ticker, amount)?;
        self.prog_tx += 1;
        if withdrawn {
            self.adjust(ticker, PROG_SCRIPT, r.mover, |b| {
                b.overall = b.overall.checked_sub(amount)?;
                b.available = b.available.checked_sub(amount)?;
                Some(())
            })?;
            match spent {
                Some(to) => self.adjust(ticker, &to, r.mover, |b| {
                    b.overall = b.overall.checked_add(amount)?;
                    b.available = b.available.checked_add(amount)?;
                    Some(())
                })?,
                None => tracing::warn!(inscription = %r.id_string,
                    "a withdraw sent as a fee succeeded (OPI stops here); its amount is burned"),
            }
        }
        Ok(())
    }

    fn prog_inscribe(&mut self, r: &Record, kind: PendingKind, data: Option<&str>, base64: Option<&str>) {
        let (source, data, base64) = (hex(&r.script), data.map(str::to_owned), base64.map(str::to_owned));
        let event = match kind {
            PendingKind::ProgDeploy => Event::ProgDeployInscribe { source, data, base64 },
            PendingKind::ProgTransact => Event::ProgTransactInscribe { source, data, base64 },
            _ => Event::ProgCallInscribe {
                source,
                contract_address: get_str(&r.content, "c").unwrap_or_default().to_owned(),
                contract_inscription_id: get_str(&r.content, "i").unwrap_or_default().to_owned(),
                data,
                base64,
            },
        };
        self.push(&event, &r.id_string, 0);
        self.set_pending(r, kind);
    }

    /// A BRC2.0 deploy, call or transact inscription's first transfer: it runs if it went to
    /// BRC2.0's script.
    fn prog_transfer(&mut self, r: &Record, kind: PendingKind, data: Option<&str>, base64: Option<&str>) -> Result<()> {
        let Some(source) = Self::inscribed(r, kind).map(hex) else { return Ok(()) };
        if r.script != PROG_SCRIPT {
            return Ok(());
        }
        let btc_txid = (self.ctx.height >= self.heights.prog_prague).then(|| state::txid_string(&r.txid));
        let (spent, byte_len) = (hex(&r.script), r.byte_len);
        let (data_s, base64_s) = (data.map(str::to_owned), base64.map(str::to_owned));
        let event = match kind {
            PendingKind::ProgDeploy => Event::ProgDeployTransfer {
                source: source.clone(),
                spent,
                data: data_s,
                base64: base64_s,
                byte_len,
                btc_txid: btc_txid.clone(),
            },
            PendingKind::ProgTransact => Event::ProgTransactTransfer {
                source: source.clone(),
                spent,
                data: data_s,
                base64: base64_s,
                byte_len,
                btc_txid: btc_txid.clone(),
            },
            _ => Event::ProgCallTransfer {
                source: source.clone(),
                spent,
                contract_address: get_str(&r.content, "c").map(str::to_owned),
                contract_inscription_id: get_str(&r.content, "i").map(str::to_owned),
                data: data_s,
                base64: base64_s,
                byte_len,
                btc_txid: btc_txid.clone(),
            },
        };
        self.push(&event, &r.id_string, 0);
        let call = self.call(&r.id_string);
        let txid = btc_txid.as_deref();
        let executed = match kind {
            PendingKind::ProgDeploy => self.engine()?.deploy(&call, &source, data, base64, byte_len, txid)?,
            PendingKind::ProgTransact => self.engine()?.transact(&call, data, base64, byte_len, txid)?,
            _ => {
                let (c, i) = (get_str(&r.content, "c"), get_str(&r.content, "i"));
                self.engine()?.call(&call, &source, c, i, data, base64, byte_len, txid)?
            }
        };
        self.prog_tx += executed;
        Ok(())
    }

    /// Ends the block: BRC2.0's block, the block's hashes, and its activity and assets in `out`.
    pub fn finish(mut self, out: &mut HoldingsBlock) -> Result<Head> {
        let prog = self.prog_active();
        let height = self.ctx.height;
        if prog {
            let (time, hash, txs) = (self.ctx.time, self.ctx.hash, self.prog_tx);
            self.engine()?.finalise(time, hash, txs)?;
        }
        let block_traces = if prog { self.engine()?.trace_hash(height)? } else { String::new() };
        if prog {
            let engine = self.engine.as_deref_mut().expect("checked above");
            super::tokens::index_block(self.rows, engine, height, &mut self.assets)?;
        }
        let previous = self.rows.head()?;
        let previous = match previous {
            Some(head) if head.height + 1 == height => Some(head),
            Some(head) => {
                return Err(Brc20Error::Inconsistent(format!(
                    "BRC-20's last block is {}, not the one before {height}",
                    head.height
                )));
            }
            // A chain from genesis: genesis, which the store never applies, had no events.
            None if height == 1 && self.heights.first_inscription == 0 => Some(Head {
                height: 0,
                block_events: sha256_hex(""),
                cumulative_events: sha256_hex(""),
                ..Head::default()
            }),
            None => None,
        };
        let block_events = sha256_hex(self.events.text());
        let cumulative_events = match &previous {
            Some(p) => sha256_hex(&format!("{}{block_events}", p.cumulative_events)),
            None => block_events.clone(),
        };
        let cumulative_traces = if block_traces.is_empty() {
            String::new()
        } else {
            let before = previous.as_ref().map(|p| p.cumulative_traces.as_str()).unwrap_or_default();
            sha256_hex(&format!("{before}{block_traces}"))
        };
        let head = Head { height, block_events, cumulative_events, block_traces, cumulative_traces };
        self.rows.set_head(&head);

        for ((tx, script, ticker), (received, sent)) in std::mem::take(&mut self.moves) {
            let Some(t) = megarpc_types::Ticker::new(&ticker) else { continue };
            if received == sent {
                continue;
            }
            out.activity.push(Activity {
                txid: self.ctx.txids.get(tx as usize).copied().unwrap_or_default(),
                tx_index: tx,
                account: AccountId::new(script),
                asset: AssetId::Brc20(t),
                received: U256::from(received),
                sent: U256::from(sent),
            });
        }
        out.assets.append(&mut self.assets);
        Ok(head)
    }

    /// How many events the block has so far.
    pub fn event_count(&self) -> usize {
        self.events.count
    }
}

impl Brc20Rows<'_, '_> {
    /// Every ticker a script holds, in ticker order, with its balance.
    pub fn balances_of(&self, script: &[u8]) -> Result<Vec<(String, Balance)>, StoreError> {
        self.view.scan(&[state::BALANCE, &state::account_key(script)].concat(), |key, value| {
            let ticker = String::from_utf8_lossy(&key[2 + 32..]).into_owned();
            Ok((ticker, state::decode_balance(value)?))
        })
    }
}
