//! The client: megarpc's signed settings and layouts, tokens, registrations and lookups.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy_primitives::{Address, B256, U256};
use megarpc_private_proto::envelope;
use megarpc_private_proto::pir::{Query, Response, SecretKey};
use megarpc_private_proto::signed::{Context, Signed, Verifier};
use megarpc_private_proto::tables::{
    AccountRecord, Entry, Holding, HoldingsPage, OWNER_BYTES, Placement, TableKind, TailPointer, account_key,
    decode_bin, digest_place, find, holdings_key, owner_of, row_of, tail_key,
};
use megarpc_private_proto::token::{self, Digest, Secret, SpendProof};
use megarpc_private_proto::verify::verify_answer;
use megarpc_private_proto::wire::{
    self, Answer, ErrorKind, ItemSpec, Location, PROTOCOL_VERSION, Pseudonym, Reply, Request, Roots, ServerInfo,
    TableParams, UPLOAD_CHUNK,
};
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::transport::{Platform, Transport};
use crate::{Error, Result};

/// Seconds before its expiry a token is no longer spent: it could expire on the way.
const SPEND_MARGIN: u64 = 60;

/// What a saved state starts with since states carry a version: ten 0xff bytes, which postcard
/// can't read as a length (what a state saved before starts with), then the version.
const STATE_HEADER: [u8; 10] = [0xff; 10];
const STATE_VERSION: u8 = 3;
/// States of this version or before kept registrations for holdings laid out in bins.
const BINS_VERSION: u8 = 2;

/// How a [`Client`] behaves.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// The chain the client reads (its EIP-155 id).
    pub chain_id: u64,
    /// megarpc's Falcon-512 verifying key, pinned: nothing megarpc signs is taken otherwise.
    pub verifying_key: Vec<u8>,
    /// Use a transport that doesn't hide the sender (tests, or a deliberate choice). Without it,
    /// private and visible requests fail closed on such a transport.
    pub allow_direct: bool,
    /// A random delay before each request to megarpc, between these bounds, so a wallet's
    /// requests don't arrive together. Zero disables it.
    pub jitter: (Duration, Duration),
    /// The key tokens are issued under (over the direct connection).
    pub api_key: Option<String>,
    /// Tokens to keep proved and ready.
    pub pool_target: usize,
    /// Send each lookup whole (a token and the full query every time) instead of registering:
    /// megarpc can't even tell two lookups concern one record.
    pub one_shot: bool,
}

impl ClientConfig {
    pub fn new(chain_id: u64, verifying_key: Vec<u8>) -> Self {
        Self {
            chain_id,
            verifying_key,
            allow_direct: false,
            jitter: (Duration::from_millis(20), Duration::from_millis(250)),
            api_key: None,
            pool_target: 16,
            one_shot: false,
        }
    }
}

/// An account as the private path reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountState {
    pub nonce: u64,
    pub balance: U256,
    pub code_hash: Option<B256>,
    /// The block it's at.
    pub block_number: u64,
}

/// What a registration holds: an account's bin and an owner's holdings row (page 0), or the
/// rows of an owner's tail (pages 1 on, one per row).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RegItem {
    table: TableKind,
    page: u16,
    spec: ItemSpec,
    /// The bin (laid out in bins) or row (in rows) it reads.
    bin: u32,
}

/// What a lookup found: the records it read (a bin's, or each of a row's bins), the bucket's
/// stash and row index, and the block they're at.
struct Found {
    records: Vec<Vec<u8>>,
    stash: Vec<u8>,
    rows: Vec<u64>,
    block_number: u64,
}

impl Found {
    /// Every entry of the records read and the stash.
    fn entries(&self) -> Result<Vec<Entry>> {
        let mut out = decode_bin(&self.stash)?;
        for record in &self.records {
            out.extend(decode_bin(record)?);
        }
        Ok(out)
    }
}

/// A registration under a pseudonym: the RLWE secret its queries were made with, and its items.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Registration {
    address: [u8; 20],
    pseudonym: Pseudonym,
    secret: Vec<u8>,
    items: Vec<RegItem>,
    expires_at: u64,
    /// Lookups megarpc allows under it (not known for registrations saved before it was kept).
    lookups_allowed: Option<u64>,
    /// Lookups sent under it.
    lookups_sent: u64,
}

impl Registration {
    /// A registration of an owner's tail (not of its account and row).
    fn is_tail(&self) -> bool {
        !self.items.is_empty() && self.items.iter().all(|i| i.table == TableKind::Holdings && i.page > 0)
    }

    fn lookups_left(&self) -> Option<u64> {
        self.lookups_allowed.map(|allowed| allowed.saturating_sub(self.lookups_sent))
    }

    /// Unexpired, with lookups left (as far as is known).
    fn live(&self, now: u64) -> bool {
        self.expires_at > now && self.lookups_left() != Some(0)
    }
}

/// Tokens issued but not yet spendable: their epoch hasn't closed.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pending {
    epoch: u64,
    secrets: Vec<[u8; 32]>,
    indices: Vec<u32>,
    /// When the epoch closes at the latest (unix seconds): it was open when they were issued (not
    /// known for tokens saved before it was kept).
    closes_by: Option<u64>,
}

/// A proved token.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pooled {
    proof: SpendProof,
    /// When megarpc stops accepting it (unix seconds; not known for tokens saved before it was
    /// kept until the next refill looks it up).
    expires_at: Option<u64>,
}

impl Pooled {
    fn spendable(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|expires| expires > now + SPEND_MARGIN)
    }
}

/// What a client keeps between sessions (secrets among it: store it as such).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Saved {
    registrations: Vec<Registration>,
    pool: Vec<Pooled>,
    pending: Vec<Pending>,
}

impl Saved {
    fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = STATE_HEADER.to_vec();
        bytes.push(STATE_VERSION);
        bytes.extend(wire::encode(self)?);
        Ok(bytes)
    }

    /// A saved state, of this version or before: registrations saved before holdings were laid
    /// out in rows are left out (their tables are gone), their tokens kept.
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut saved: Self = match bytes.strip_prefix(&STATE_HEADER[..]) {
            Some([STATE_VERSION, rest @ ..]) => return Ok(wire::decode(rest)?),
            Some([BINS_VERSION, rest @ ..]) => wire::decode(rest)?,
            Some(_) => return Err(Error::Protocol("a saved state from a newer client".to_owned())),
            None => wire::decode::<legacy::Saved>(bytes)?.into(),
        };
        saved.registrations.clear();
        Ok(saved)
    }
}

/// States saved before they carried a version.
mod legacy {
    use megarpc_private_proto::token::SpendProof;
    use megarpc_private_proto::wire::Pseudonym;
    use serde::{Deserialize, Serialize};

    use super::RegItem;

    #[derive(Serialize, Deserialize)]
    pub(super) struct Saved {
        pub(super) registrations: Vec<Registration>,
        pub(super) pool: Vec<SpendProof>,
        pub(super) pending: Vec<Pending>,
    }

    #[derive(Serialize, Deserialize)]
    pub(super) struct Registration {
        pub(super) address: [u8; 20],
        pub(super) pseudonym: Pseudonym,
        pub(super) secret: Vec<u8>,
        pub(super) items: Vec<RegItem>,
        pub(super) expires_at: u64,
    }

    #[derive(Serialize, Deserialize)]
    pub(super) struct Pending {
        pub(super) epoch: u64,
        pub(super) secrets: Vec<[u8; 32]>,
        pub(super) indices: Vec<u32>,
    }

    impl From<Saved> for super::Saved {
        fn from(old: Saved) -> Self {
            Self {
                registrations: old
                    .registrations
                    .into_iter()
                    .map(|r| super::Registration {
                        address: r.address,
                        pseudonym: r.pseudonym,
                        secret: r.secret,
                        items: r.items,
                        expires_at: r.expires_at,
                        lookups_allowed: None,
                        lookups_sent: 0,
                    })
                    .collect(),
                pool: old.pool.into_iter().map(|proof| super::Pooled { proof, expires_at: None }).collect(),
                pending: old
                    .pending
                    .into_iter()
                    .map(|p| super::Pending { epoch: p.epoch, secrets: p.secrets, indices: p.indices, closes_by: None })
                    .collect(),
            }
        }
    }
}

/// What a client can do now, from its own state alone: finding out sends nothing and spends
/// nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// Tokens proved and ready to spend.
    pub tokens_ready: usize,
    /// Tokens issued whose epoch hasn't closed.
    pub tokens_waiting: usize,
    /// The tokens the client keeps ready.
    pub pool_target: usize,
    /// When the first waiting tokens' epoch closes at the latest (unix seconds): the first refill
    /// after it makes them ready. `None` if none are waiting (or the time isn't known).
    pub ready_by: Option<u64>,
    /// The address asked about, if one was.
    pub address: Option<AddressStatus>,
}

/// Whether a private lookup for one address can go out now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressStatus {
    pub address: Address,
    /// Registered, unexpired and with lookups left: its lookups spend no token. A new layout of
    /// megarpc's tables, or holdings outgrowing a row (whose tail is registered on its own),
    /// still take a new registration (a token).
    pub registered: bool,
    /// Lookups the registration has left, if registered and known.
    pub lookups_left: Option<u64>,
    /// When the registration ends (unix seconds), if registered.
    pub expires_at: Option<u64>,
    /// Whether a lookup can go out now: the transport is allowed, and the address is registered or
    /// a token is ready to register it with (sending lookups whole, a token for each).
    pub can_query: bool,
}

#[derive(Default)]
struct State {
    info: Option<ServerInfo>,
    params: HashMap<TableKind, TableParams>,
    saved: Saved,
}

/// A client of megarpc's private endpoint for one chain.
pub struct Client {
    cfg: ClientConfig,
    anon: Arc<dyn Transport>,
    direct: Option<Arc<dyn Transport>>,
    platform: Arc<dyn Platform>,
    verifier: Verifier,
    rng: Mutex<StdRng>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").field("chain_id", &self.cfg.chain_id).finish_non_exhaustive()
    }
}

/// Which class a request is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// Hidden from megarpc by PIR.
    Private,
    /// Seen by megarpc, not tied to its sender.
    Visible,
    /// The same for everyone.
    Public,
}

impl Client {
    /// A client sending queries over `anonymous` and asking for tokens over `direct` (or the
    /// anonymous transport, if there is no direct one).
    pub fn new(
        cfg: ClientConfig,
        anonymous: Arc<dyn Transport>,
        direct: Option<Arc<dyn Transport>>,
        platform: Arc<dyn Platform>,
    ) -> Result<Self> {
        let verifier = Verifier::new(&cfg.verifying_key)?;
        let mut seed = [0u8; 32];
        platform.random(&mut seed);
        Ok(Self {
            cfg,
            anon: anonymous,
            direct,
            platform,
            verifier,
            rng: Mutex::new(StdRng::from_seed(seed)),
            state: Mutex::new(State::default()),
        })
    }

    pub fn config(&self) -> &ClientConfig {
        &self.cfg
    }

    fn random<const N: usize>(&self) -> [u8; N] {
        let mut out = [0u8; N];
        self.rng.lock().expect("rng").fill_bytes(&mut out);
        out
    }

    /// Everything to keep between sessions: registrations (with their RLWE secrets), proved
    /// tokens and issued tokens' secrets. Store it as secret.
    pub fn export_state(&self) -> Result<Vec<u8>> {
        self.state.lock().expect("state").saved.encode()
    }

    /// Takes up a state [`Client::export_state`] gave, from this version or an earlier one.
    pub fn import_state(&self, bytes: &[u8]) -> Result<()> {
        self.state.lock().expect("state").saved = Saved::decode(bytes)?;
        Ok(())
    }

    /// Each registration: its address, pseudonym and a fingerprint of its RLWE secret (never
    /// the secret).
    pub fn registrations(&self) -> Vec<(Address, Pseudonym, [u8; 32])> {
        self.state
            .lock()
            .expect("state")
            .saved
            .registrations
            .iter()
            .map(|r| (Address::from(r.address), r.pseudonym, megarpc_private_proto::tables::keccak(&r.secret)))
            .collect()
    }

    /// Tokens proved and ready (unexpired).
    pub fn tokens_ready(&self) -> usize {
        let now = self.platform.now();
        self.state.lock().expect("state").saved.pool.iter().filter(|t| t.spendable(now)).count()
    }

    /// What the client can do now, and with `address` whether a private lookup for it can go
    /// out, from its own state: finding out sends nothing and spends nothing.
    pub fn status(&self, address: Option<Address>) -> Status {
        let now = self.platform.now();
        let allowed = self.guard(Class::Private).is_ok();
        let state = self.state.lock().expect("state");
        let saved = &state.saved;
        let tokens_ready = saved.pool.iter().filter(|t| t.spendable(now)).count();
        let address = address.map(|address| {
            let live = saved
                .registrations
                .iter()
                .find(|r| r.address == address.0.0 && !r.is_tail() && r.live(now))
                .filter(|_| !self.cfg.one_shot);
            AddressStatus {
                address,
                registered: live.is_some(),
                lookups_left: live.and_then(Registration::lookups_left),
                expires_at: live.map(|r| r.expires_at),
                can_query: allowed && (live.is_some() || tokens_ready > 0),
            }
        });
        Status {
            tokens_ready,
            tokens_waiting: saved.pending.iter().map(|p| p.secrets.len()).sum(),
            pool_target: self.cfg.pool_target,
            ready_by: saved.pending.iter().filter_map(|p| p.closes_by).min(),
            address,
        }
    }

    /// megarpc's signed settings (fetched once).
    pub async fn info(&self) -> Result<ServerInfo> {
        // fetched again once its key's period is over (megarpc rotates the key)
        if let Some(info) = self.state.lock().expect("state").info.clone()
            && info.kem_valid_until > self.platform.now()
        {
            return Ok(info);
        }
        let signed: Signed = wire::decode(&self.anon.info().await?)?;
        let info: ServerInfo = self.verifier.open(Context::ServerInfo, &signed)?;
        if info.protocol != PROTOCOL_VERSION {
            return Err(Error::Protocol(format!(
                "megarpc speaks protocol {}, this client {PROTOCOL_VERSION}",
                info.protocol
            )));
        }
        self.state.lock().expect("state").info = Some(info.clone());
        Ok(info)
    }

    /// Seals `request`, sends it, opens the reply. Private and visible requests fail closed on
    /// a transport that doesn't hide the sender, unless the config allows it.
    pub(crate) async fn call(&self, request: &Request, class: Class) -> Result<Reply> {
        self.guard(class)?;
        self.jitter().await;
        self.send(&*self.anon.clone(), request).await
    }

    /// Sends over the direct connection (issuance).
    async fn call_direct(&self, request: &Request) -> Result<Reply> {
        let transport = self.direct.clone().unwrap_or_else(|| self.anon.clone());
        self.send(&*transport, request).await
    }

    async fn send(&self, transport: &dyn Transport, request: &Request) -> Result<Reply> {
        let plain = wire::encode(request)?;
        let mut body = None;
        for attempt in 0..2 {
            let info = self.info().await?;
            let (sealed, key) = envelope::seal(&info.kem_key, &plain, self.random())?;
            match transport.post(sealed, true).await {
                Ok(b) => {
                    body = Some((b, key));
                    break;
                }
                // sealed to a key megarpc has rotated out: fetch its info and seal again
                Err(Error::Transport(m)) if attempt == 0 && m.contains("421") => {
                    self.state.lock().expect("state").info = None;
                }
                Err(e) => return Err(e),
            }
        }
        let (body, key) = body.ok_or(Error::Unexpected)?;
        let reply: Reply = wire::decode(&key.open(&body)?)?;
        match reply {
            Reply::Error { kind, message } => Err(Error::Server { kind, message }),
            reply => Ok(reply),
        }
    }

    /// Refuses private and visible requests on a transport that doesn't hide the sender, unless
    /// the config allows it: checked before anything is sent.
    fn guard(&self, class: Class) -> Result<()> {
        if class != Class::Public && !self.anon.is_anonymous() && !self.cfg.allow_direct {
            return Err(Error::NotAnonymous);
        }
        Ok(())
    }

    async fn jitter(&self) {
        let (lo, hi) = self.cfg.jitter;
        if hi.is_zero() {
            return;
        }
        let d = {
            let mut rng = self.rng.lock().expect("rng");
            Duration::from_micros(rng.random_range(lo.as_micros() as u64..=hi.as_micros() as u64))
        };
        self.platform.sleep(d).await;
    }

    /// A table's signed layout.
    pub async fn params(&self, table: TableKind, refresh: bool) -> Result<TableParams> {
        if !refresh && let Some(p) = self.state.lock().expect("state").params.get(&table).cloned() {
            return Ok(p);
        }
        let reply = self.call(&Request::Params { chain_id: self.cfg.chain_id, table }, Class::Public).await?;
        let Reply::Params(signed) = reply else { return Err(Error::Unexpected) };
        let params: TableParams = self.verifier.open(Context::TableParams, &signed)?;
        if params.chain_id != self.cfg.chain_id || params.table != table {
            return Err(Error::Protocol("megarpc sent another table's layout".to_owned()));
        }
        self.state.lock().expect("state").params.insert(table, params.clone());
        Ok(params)
    }

    /// The roots tokens can be spent against (fetched anonymously, so megarpc can't single this
    /// client out with roots of its own).
    pub async fn roots(&self) -> Result<Roots> {
        let Reply::Roots(signed) = self.call(&Request::Roots, Class::Public).await? else {
            return Err(Error::Unexpected);
        };
        Ok(self.verifier.open(Context::Roots, &signed)?)
    }

    /// Proves tokens whose epoch has closed and asks for more until the pool reaches its target.
    /// Run it in the background, never on demand for a waiting request.
    pub async fn refill(&self) -> Result<usize> {
        let api_key = self.cfg.api_key.clone().ok_or(Error::NoApiKey)?;
        let info = self.info().await?;
        let now = self.platform.now();
        self.state.lock().expect("state").saved.pool.retain(|t| t.spendable(now));
        // pending batches whose epoch closed
        let pending = std::mem::take(&mut self.state.lock().expect("state").saved.pending);
        let mut still = Vec::new();
        let mut roots = None;
        for batch in pending {
            let reply = self
                .call_direct(&Request::Paths {
                    api_key: api_key.clone(),
                    epoch: batch.epoch,
                    indices: batch.indices.clone(),
                })
                .await;
            let paths = match reply {
                Ok(Reply::Paths(paths)) => paths,
                Err(Error::Server { kind: ErrorKind::IssuanceOpen, .. }) => {
                    still.push(batch);
                    continue;
                }
                Ok(_) => return Err(Error::Unexpected),
                Err(e) => {
                    still.push(batch);
                    self.state.lock().expect("state").saved.pending.extend(still);
                    return Err(e);
                }
            };
            if roots.is_none() {
                roots = Some(self.roots().await?);
            }
            let entry = roots
                .as_ref()
                .and_then(|r| r.roots.iter().find(|r| r.epoch == batch.epoch))
                .ok_or(Error::Protocol("no published root for the tokens' epoch".to_owned()))?;
            let (root, expires_at) = (entry.root, entry.expires_at);
            let mut proved = Vec::with_capacity(paths.len());
            for (secret, path) in batch.secrets.iter().zip(&paths) {
                let secret = Secret::from_bytes(secret)?;
                // the root megarpc publishes to everyone must be the one this path leads to
                if path.root_from(&secret.leaf())? != root {
                    return Err(Error::Protocol("megarpc's tree for these tokens isn't its published one".to_owned()));
                }
                let proof = token::prove(&secret, path, &root, self.random())?;
                proved.push(Pooled { proof, expires_at: Some(expires_at) });
            }
            self.state.lock().expect("state").saved.pool.extend(proved);
        }
        // tokens proved before their expiry was kept: the roots say it, and leave out those expired
        if self.state.lock().expect("state").saved.pool.iter().any(|t| t.expires_at.is_none()) {
            let roots = match roots {
                Some(roots) => roots,
                None => self.roots().await?,
            };
            let mut state = self.state.lock().expect("state");
            for t in &mut state.saved.pool {
                if t.expires_at.is_none() {
                    t.expires_at =
                        Some(roots.roots.iter().find(|r| r.root == t.proof.root).map_or(0, |r| r.expires_at));
                }
            }
            state.saved.pool.retain(|t| t.spendable(now));
        }
        let waiting: usize = still.iter().map(|b| b.secrets.len()).sum();
        self.state.lock().expect("state").saved.pending.extend(still);
        // ask for more
        let mut ready = self.tokens_ready();
        let mut in_flight = waiting;
        while ready + in_flight < self.cfg.pool_target {
            let secrets: Vec<[u8; 32]> =
                (0..info.issuance_batch).map(|_| Secret::from_randomness(self.random()).to_bytes()).collect();
            let leaves: Vec<Digest> =
                secrets.iter().map(|s| Secret::from_bytes(s).map(|s| s.leaf())).collect::<Result<_, _>>()?;
            let Reply::Issued { epoch, indices } =
                self.call_direct(&Request::Issue { api_key: api_key.clone(), leaves }).await?
            else {
                return Err(Error::Unexpected);
            };
            in_flight += secrets.len();
            let closes_by = Some(self.platform.now() + info.issuance_epoch_secs);
            self.state.lock().expect("state").saved.pending.push(Pending { epoch, secrets, indices, closes_by });
        }
        ready = self.tokens_ready();
        Ok(ready)
    }

    /// The next token, leaving out any that expired.
    pub(crate) fn take_token(&self) -> Result<SpendProof> {
        let now = self.platform.now();
        let mut state = self.state.lock().expect("state");
        while let Some(token) = state.saved.pool.pop() {
            if token.spendable(now) {
                return Ok(token.proof);
            }
        }
        Err(Error::NoTokens)
    }

    /// Counts a lookup against its registration.
    fn lookup_sent(&self, pseudonym: Pseudonym) {
        let mut state = self.state.lock().expect("state");
        if let Some(r) = state.saved.registrations.iter_mut().find(|r| r.pseudonym == pseudonym) {
            r.lookups_sent += 1;
        }
    }

    /// `address`'s registration: its account and holdings row, or (`tail`) its holdings' tail.
    fn registration_of(&self, address: Address, tail: bool) -> Option<Registration> {
        let state = self.state.lock().expect("state");
        state.saved.registrations.iter().find(|r| r.address == address.0.0 && r.is_tail() == tail).cloned()
    }

    fn registration(&self, address: Address) -> Option<Registration> {
        self.registration_of(address, false)
    }

    fn forget(&self, address: Address, tail: bool) {
        self.state
            .lock()
            .expect("state")
            .saved
            .registrations
            .retain(|r| r.address != address.0.0 || r.is_tail() != tail);
    }

    /// Drops `address`'s registration (or its tail's) at megarpc and here.
    async fn drop_registration(&self, address: Address, tail: bool) {
        if let Some(old) = self.registration_of(address, tail) {
            let _ = self.call(&Request::Unregister { pseudonym: old.pseudonym }, Class::Private).await;
        }
        self.forget(address, tail);
    }

    /// Where `address`'s holdings row is: its bucket (its account's, narrowed) and the row the
    /// bucket's row index puts it in. Fetching the index shows megarpc the bucket, as registering
    /// does.
    async fn owner_row(&self, params: &TableParams, address: Address) -> Result<Location> {
        let key = holdings_key(&address.0.0, 0);
        let bucket = params.owner_bucket(&key);
        let request = Request::Rows { chain_id: self.cfg.chain_id, table: params.table, bucket };
        let Reply::Rows { epoch, generation, rows } = self.call(&request, Class::Private).await? else {
            return Err(Error::Unexpected);
        };
        if epoch != params.epoch {
            return Err(Error::Server { kind: ErrorKind::EpochGone, message: "the table was laid out anew".into() });
        }
        Ok(Location { bucket, generation, bin: row_of(&rows, &key) })
    }

    /// Where `address`'s record of `table` is, as an item to register: the account's bin, or the
    /// holdings row.
    async fn item_for(&self, params: &TableParams, address: Address) -> Result<RegItem> {
        let at = match params.placement {
            Placement::Bins => params.locate(&account_key(&address.0.0))?,
            Placement::Rows => self.owner_row(params, address).await?,
        };
        let spec = ItemSpec { table: params.table, epoch: params.epoch, bucket: at.bucket, generation: at.generation };
        Ok(RegItem { table: params.table, page: 0, spec, bin: at.bin as u32 })
    }

    /// Registers queries for `address`'s account and its holdings row under a fresh pseudonym,
    /// spending a token, and uploads them: every address registers the same, whatever it holds.
    async fn register(&self, address: Address) -> Result<Registration> {
        let mut wanted = Vec::with_capacity(2);
        for table in TableKind::ALL {
            // a table the endpoint doesn't serve for this chain is left out (reads of it fail)
            let params = match self.params(table, false).await {
                Ok(p) => p,
                Err(Error::Server { kind: ErrorKind::NotReady, .. }) => continue,
                Err(e) => return Err(e),
            };
            if params.placement != table.placement() {
                continue;
            }
            wanted.push((self.item_for(&params, address).await?, params));
        }
        if wanted.is_empty() {
            return Err(Error::Server {
                kind: ErrorKind::NotReady,
                message: "megarpc serves no private tables yet".into(),
            });
        }
        self.register_items(address, wanted).await
    }

    /// Registers `wanted` items under a fresh pseudonym, spending a token, and uploads their
    /// queries.
    async fn register_items(&self, address: Address, wanted: Vec<(RegItem, TableParams)>) -> Result<Registration> {
        let now = self.platform.now();
        let sk = SecretKey::generate(&mut *self.rng.lock().expect("rng"));
        let mut queries = Vec::with_capacity(wanted.len());
        for (item, params) in &wanted {
            queries.push(self.queries(params, &sk, item.bin as usize)?);
        }
        let items: Vec<RegItem> = wanted.into_iter().map(|(item, _)| item).collect();
        let pseudonym: Pseudonym = self.random();
        let token = self.take_token()?;
        let reply = self
            .call(
                &Request::Register {
                    token,
                    pseudonym,
                    chain_id: self.cfg.chain_id,
                    items: items.iter().map(|i| i.spec).collect(),
                },
                Class::Private,
            )
            .await?;
        let Reply::Registered { expires_at, lookups } = reply else { return Err(Error::Unexpected) };
        for (i, query) in queries.iter().enumerate() {
            for (c, chunk) in query.chunks(UPLOAD_CHUNK).enumerate() {
                let mut data = chunk.to_vec();
                data.resize(UPLOAD_CHUNK, 0);
                let request = Request::Upload { pseudonym, item: i as u16, chunk: c as u32, data };
                // a dropped chunk is sent again; what arrived stays
                let mut tries = 0;
                loop {
                    match self.call(&request, Class::Private).await {
                        Ok(_) => break,
                        Err(Error::Transport(_)) if tries < 3 => tries += 1,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        let registration = Registration {
            address: address.0.0,
            pseudonym,
            secret: sk.to_bytes(),
            items,
            expires_at: expires_at.max(now),
            lookups_allowed: Some(lookups),
            lookups_sent: 0,
        };
        let tail = registration.is_tail();
        let mut state = self.state.lock().expect("state");
        state.saved.registrations.retain(|r| r.address != address.0.0 || r.is_tail() != tail);
        state.saved.registrations.push(registration.clone());
        Ok(registration)
    }

    /// A lookup's query: the bin's (or row's), then its digest record's (for checking the answer).
    fn queries(&self, params: &TableParams, sk: &SecretKey, index: usize) -> Result<Vec<u8>> {
        let rows = params.pir_params()?.rows();
        let (digest, _) = digest_place(params.placement, rows, index);
        let mut rng = self.rng.lock().expect("rng");
        let mut bytes = Query::new(&params.query_params()?, sk, index, &mut *rng)?.to_bytes();
        bytes.extend(Query::new(&params.digest_params()?, sk, digest, &mut *rng)?.to_bytes());
        Ok(bytes)
    }

    /// Decodes an answer and checks it against megarpc's signed root before anything in it is
    /// used. A failed check is reported, never retried: retrying would tell megarpc which answers
    /// a client rejects.
    async fn open_answer(&self, table: TableKind, sk: &SecretKey, at: Location, answer: Answer) -> Result<Found> {
        let mut params = self.params(table, false).await?;
        if params.epoch != answer.epoch {
            params = self.params(table, true).await?;
        }
        let size = params.query_params()?.response_bytes();
        if answer.response.is_empty() || !answer.response.len().is_multiple_of(size) {
            return Err(Error::Protocol("an answer of the wrong size".to_owned()));
        }
        let records = answer
            .response
            .chunks(size)
            .map(|r| Ok(Response::from_bytes(r)?.decode(sk)))
            .collect::<Result<Vec<_>>>()?;
        let digest = Response::from_bytes(&answer.proof.digest_response)?.decode(sk);
        verify_answer(&params, &self.verifier, at, &answer, &records, &digest)?;
        Ok(Found { records, stash: answer.stash, rows: answer.rows, block_number: answer.block_number })
    }

    /// `address`'s registration for its account and holdings row, made if there's none live.
    async fn registered(&self, address: Address) -> Result<Registration> {
        if let Some(r) = self.registration(address)
            && r.live(self.platform.now())
        {
            return Ok(r);
        }
        self.drop_registration(address, false).await;
        self.register(address).await
    }

    /// Looks registered item `index` up.
    async fn lookup(&self, r: &Registration, index: usize) -> Result<Found> {
        self.lookup_sent(r.pseudonym);
        let reply = self.call(&Request::Lookup { pseudonym: r.pseudonym, item: index as u16 }, Class::Private).await?;
        let Reply::Answer(answer) = reply else { return Err(Error::Unexpected) };
        let item = &r.items[index];
        if answer.epoch != item.spec.epoch || answer.generation != item.spec.generation {
            return Err(Error::Protocol("an answer for another layout".to_owned()));
        }
        let sk = SecretKey::from_bytes(&r.secret)?;
        let at = Location { bucket: item.spec.bucket, generation: item.spec.generation, bin: item.bin as usize };
        self.open_answer(item.table, &sk, at, answer).await
    }

    /// `address`'s record of `table` (its account's bin, or its holdings row), read privately.
    async fn read(&self, address: Address, table: TableKind) -> Result<Found> {
        self.guard(Class::Private)?;
        for attempt in 0..2 {
            if self.cfg.one_shot {
                let params = self.params(table, attempt > 0).await?;
                match self.one_shot(&params, self.item_for(&params, address).await?).await {
                    Err(Error::Server { kind: ErrorKind::EpochGone, .. }) if attempt == 0 => continue,
                    found => return found,
                }
            }
            let r = self.registered(address).await?;
            let Some(index) = r.items.iter().position(|i| i.table == table) else {
                // registered while the table wasn't served: register again if it is now
                if attempt == 0 && self.params(table, true).await.is_ok() {
                    self.drop_registration(address, false).await;
                    continue;
                }
                return Err(Error::Server {
                    kind: ErrorKind::NotReady,
                    message: format!("megarpc serves no {} table for this chain", table.as_str()),
                });
            };
            match self.lookup(&r, index).await {
                Ok(found) => return Ok(found),
                Err(Error::Server {
                    kind: ErrorKind::EpochGone | ErrorKind::UnknownPseudonym | ErrorKind::Quota,
                    ..
                }) if attempt == 0 => {
                    // the layout moved on, or the registration ran out: start over
                    self.drop_registration(address, false).await;
                    self.state.lock().expect("state").params.clear();
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::Protocol("the table's layout keeps changing".to_owned()))
    }

    /// Sends one lookup whole, unregistered: a token and the full query.
    async fn one_shot(&self, params: &TableParams, item: RegItem) -> Result<Found> {
        let sk = SecretKey::generate(&mut *self.rng.lock().expect("rng"));
        let query = self.queries(params, &sk, item.bin as usize)?;
        let token = self.take_token()?;
        let request = Request::OneShot { token, chain_id: self.cfg.chain_id, item: item.spec, query };
        let Reply::Answer(answer) = self.call(&request, Class::Private).await? else {
            return Err(Error::Unexpected);
        };
        let at = Location { bucket: item.spec.bucket, generation: item.spec.generation, bin: item.bin as usize };
        self.open_answer(params.table, &sk, at, answer).await
    }

    /// `address`'s account (zero if it has none), read privately.
    pub async fn account(&self, address: Address) -> Result<AccountState> {
        let found = self.read(address, TableKind::Accounts).await?;
        let key = account_key(&address.0.0);
        let bin = decode_bin(found.records.first().ok_or(Error::Unexpected)?)?;
        let stash = decode_bin(&found.stash)?;
        let block_number = found.block_number;
        let Some(value) = find(&key, &bin, &stash) else {
            return Ok(AccountState { block_number, ..Default::default() });
        };
        let record = AccountRecord::decode(value)?;
        Ok(AccountState {
            nonce: record.nonce,
            balance: U256::from_be_slice(&record.balance),
            code_hash: record.code_hash.map(B256::from),
            block_number,
        })
    }

    /// `address`'s token holdings, read privately: its holdings row whatever it holds, and for an
    /// owner too large for a row its tail's rows as well (registered on their own). An owner
    /// larger than megarpc keeps privately is [`Error::Truncated`]: ask in the clear.
    pub async fn holdings(&self, address: Address) -> Result<(Vec<Holding>, u64)> {
        let found = self.read(address, TableKind::Holdings).await?;
        let params = self.params(TableKind::Holdings, false).await?;
        let key = holdings_key(&address.0.0, 0);
        let row = self.registration(address).and_then(|r| r.items.into_iter().find(|i| i.table == TableKind::Holdings));
        if let Some(item) = row.filter(|_| !self.cfg.one_shot)
            && row_of(&found.rows, &key) != item.bin as usize
        {
            // the bucket's row index moved the owner without a new generation: register again
            self.forget(address, false);
            return Err(Error::Protocol("the owner's row moved within its bucket's layout".to_owned()));
        }
        let owner = owner_of(&key);
        let pointer_key = tail_key(&owner);
        let mut entries: Vec<Entry> = found.entries()?.into_iter().filter(|(k, _)| owner_of(k) == owner).collect();
        let pointer =
            entries.iter().find(|(k, _)| *k == pointer_key).map(|(_, v)| TailPointer::decode(v)).transpose()?;
        match pointer {
            Some(p) if p.truncated => return Err(Error::Truncated),
            Some(p) => entries.extend(self.read_tail(address, &params, &p).await?),
            None => {
                if self.registration_of(address, true).is_some() {
                    self.drop_registration(address, true).await;
                }
            }
        }
        let mut pages = std::collections::BTreeMap::new();
        for (k, v) in entries.iter().filter(|(k, _)| *k != pointer_key && owner_of(k) == owner) {
            let number = u16::from_be_bytes([k[OWNER_BYTES], k[OWNER_BYTES + 1]]);
            pages.insert(number, HoldingsPage::decode(v, params.records)?);
        }
        let Some(count) = pages.get(&0).map(|p| p.pages) else { return Ok((Vec::new(), found.block_number)) };
        let mut holdings = Vec::new();
        for n in 0..count {
            let page = pages.remove(&n).ok_or(Error::Protocol("a holdings page is missing".to_owned()))?;
            holdings.extend(page.holdings);
        }
        Ok((holdings, found.block_number))
    }

    /// The records of an owner's tail `pointer` points at: every row of it, registered on their
    /// own (a pseudonym and token of their own), so megarpc can't tie them to the owner's row
    /// by registration.
    async fn read_tail(&self, address: Address, params: &TableParams, pointer: &TailPointer) -> Result<Vec<Entry>> {
        let at = params.tail_rows(pointer)?;
        let item = |(j, at): (usize, &Location)| RegItem {
            table: TableKind::Holdings,
            page: j as u16 + 1,
            spec: ItemSpec {
                table: TableKind::Holdings,
                epoch: params.epoch,
                bucket: at.bucket,
                generation: at.generation,
            },
            bin: at.bin as u32,
        };
        let wanted: Vec<RegItem> = at.iter().enumerate().map(item).collect();
        let mut entries = Vec::new();
        if self.cfg.one_shot {
            for w in wanted {
                entries.extend(self.one_shot(params, w).await?.entries()?);
            }
            return Ok(entries);
        }
        for attempt in 0..2 {
            let r = match self.registration_of(address, true) {
                Some(r) if r.live(self.platform.now()) && r.items == wanted => r,
                _ => {
                    self.drop_registration(address, true).await;
                    let with_params = wanted.iter().map(|w| (w.clone(), params.clone())).collect();
                    self.register_items(address, with_params).await?
                }
            };
            entries.clear();
            let mut failed = None;
            for index in 0..r.items.len() {
                match self.lookup(&r, index).await {
                    Ok(found) => entries.extend(found.entries()?),
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            match failed {
                None => return Ok(entries),
                Some(Error::Server {
                    kind: ErrorKind::EpochGone | ErrorKind::UnknownPseudonym | ErrorKind::Quota,
                    ..
                }) if attempt == 0 => self.drop_registration(address, true).await,
                Some(e) => return Err(e),
            }
        }
        Err(Error::Protocol("the table's layout keeps changing".to_owned()))
    }

    /// A JSON-RPC request in the clear (megarpc sees it, not its sender), spending a token.
    pub async fn visible(&self, body: serde_json::Value) -> Result<serde_json::Value> {
        self.guard(Class::Visible)?;
        let token = self.take_token()?;
        let reply = self
            .call(&Request::Rpc { token, chain_id: self.cfg.chain_id, body: body.to_string() }, Class::Visible)
            .await?;
        let Reply::Rpc(response) = reply else { return Err(Error::Unexpected) };
        serde_json::from_str(&response).map_err(|e| Error::Protocol(format!("megarpc's JSON-RPC reply: {e}")))
    }

    /// A public JSON-RPC request (the same answer for everyone), without a token.
    pub async fn public(&self, body: serde_json::Value) -> Result<serde_json::Value> {
        let reply =
            self.call(&Request::Public { chain_id: self.cfg.chain_id, body: body.to_string() }, Class::Public).await?;
        let Reply::Rpc(response) = reply else { return Err(Error::Unexpected) };
        serde_json::from_str(&response).map_err(|e| Error::Protocol(format!("megarpc's JSON-RPC reply: {e}")))
    }

    /// Forgets `address`'s registrations (its row's and its tail's) at megarpc and here.
    pub async fn unregister(&self, address: Address) -> Result<()> {
        for tail in [false, true] {
            if let Some(r) = self.registration_of(address, tail) {
                self.call(&Request::Unregister { pseudonym: r.pseudonym }, Class::Private).await?;
            }
            self.forget(address, tail);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use megarpc_private_proto::token::Digest;

    use super::*;

    fn token(n: u32) -> SpendProof {
        SpendProof { nullifier: Digest([n; 8]), root: Digest([7; 8]), proof: vec![n as u8; 3] }
    }

    fn legacy_state() -> legacy::Saved {
        let spec = ItemSpec { table: TableKind::Accounts, epoch: 4, bucket: 5, generation: 6 };
        legacy::Saved {
            registrations: vec![legacy::Registration {
                address: [1; 20],
                pseudonym: [2; 32],
                secret: vec![3; 5],
                items: vec![RegItem { table: TableKind::Accounts, page: 0, spec, bin: 7 }],
                expires_at: 8,
            }],
            pool: vec![token(1), token(2)],
            pending: vec![legacy::Pending { epoch: 9, secrets: vec![[10; 32]], indices: vec![11] }],
        }
    }

    #[test]
    fn a_state_saved_before_versions_still_loads() {
        let saved = Saved::decode(&wire::encode(&legacy_state()).unwrap()).unwrap();
        // its tokens; its registrations were for holdings laid out in bins, which are gone
        assert!(saved.registrations.is_empty());
        let pool: Vec<_> = saved.pool.iter().map(|t| (t.proof.nullifier, t.expires_at)).collect();
        assert_eq!(pool, [(Digest([1; 8]), None), (Digest([2; 8]), None)]);
        assert_eq!(
            (saved.pending[0].epoch, saved.pending[0].indices.clone(), saved.pending[0].closes_by),
            (9, vec![11], None)
        );

        // saved again it's in the current format, and reads back the same
        let bytes = saved.encode().unwrap();
        assert!(bytes.starts_with(&STATE_HEADER));
        assert_eq!(format!("{:?}", Saved::decode(&bytes).unwrap()), format!("{saved:?}"));
    }

    #[test]
    fn registrations_saved_while_holdings_were_in_bins_are_left_out() {
        let spec = ItemSpec { table: TableKind::Holdings, epoch: 4, bucket: 5, generation: 6 };
        let registration = Registration {
            address: [1; 20],
            pseudonym: [2; 32],
            secret: vec![3; 5],
            items: vec![RegItem { table: TableKind::Holdings, page: 0, spec, bin: 7 }],
            expires_at: 8,
            lookups_allowed: Some(9),
            lookups_sent: 1,
        };
        let state = Saved { registrations: vec![registration], pool: vec![], pending: vec![] };
        let mut bytes = STATE_HEADER.to_vec();
        bytes.push(BINS_VERSION);
        bytes.extend(wire::encode(&state).unwrap());
        assert!(Saved::decode(&bytes).unwrap().registrations.is_empty());
        // saved now, they stay
        assert_eq!(Saved::decode(&state.encode().unwrap()).unwrap().registrations.len(), 1);
    }

    #[test]
    fn versioned_states_cannot_be_mistaken_for_older_ones() {
        // no state saved before starts like a versioned one: its header isn't a length
        let mut bytes = STATE_HEADER.to_vec();
        bytes.extend(wire::encode(&legacy_state()).unwrap());
        assert!(wire::decode::<legacy::Saved>(&bytes).is_err());
        // a later version is refused, not misread
        let mut later = STATE_HEADER.to_vec();
        later.push(STATE_VERSION + 1);
        later.extend(wire::encode(&Saved::default()).unwrap());
        assert!(matches!(Saved::decode(&later), Err(Error::Protocol(_))));
    }
}
