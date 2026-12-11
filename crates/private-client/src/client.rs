//! The client: megarpc's signed settings and layouts, tokens, registrations and lookups.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy_primitives::{Address, B256, U256};
use megarpc_private_proto::envelope;
use megarpc_private_proto::pir::{Query, Response, SecretKey};
use megarpc_private_proto::signed::{Context, Signed, Verifier};
use megarpc_private_proto::tables::{
    AccountRecord, DIGEST_ARITY, Holding, HoldingsPage, Key, TableKind, account_key, decode_bin, find, holdings_key,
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

/// The holdings pages a registration covers, in turn, as an owner's count grows (so the number
/// registered shows only which step of the schedule it reached).
const PAGE_SCHEDULE: [u16; 5] = [1, 2, 4, 8, 16];

/// Seconds before its expiry a token is no longer spent: it could expire on the way.
const SPEND_MARGIN: u64 = 60;

/// What a saved state starts with since states carry a version: ten 0xff bytes, which postcard
/// can't read as a length (what a state saved before starts with), then the version.
const STATE_HEADER: [u8; 10] = [0xff; 10];
const STATE_VERSION: u8 = 2;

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

/// What a registration holds: one item per (table, page).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RegItem {
    table: TableKind,
    page: u16,
    spec: ItemSpec,
    /// The bin its key is in.
    bin: u32,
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
    fn holdings_pages(&self) -> u16 {
        self.items.iter().filter(|i| i.table == TableKind::Holdings).count() as u16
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

    fn decode(bytes: &[u8]) -> Result<Self> {
        match bytes.strip_prefix(&STATE_HEADER[..]) {
            Some([STATE_VERSION, rest @ ..]) => Ok(wire::decode(rest)?),
            Some(_) => Err(Error::Protocol("a saved state from a newer client".to_owned())),
            None => Ok(wire::decode::<legacy::Saved>(bytes)?.into()),
        }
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
    /// megarpc's tables, or holdings outgrowing the pages registered, still take a new
    /// registration (a token).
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
                .find(|r| r.address == address.0.0 && r.live(now))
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

    fn registration(&self, address: Address) -> Option<Registration> {
        self.state.lock().expect("state").saved.registrations.iter().find(|r| r.address == address.0.0).cloned()
    }

    fn forget(&self, address: Address) {
        self.state.lock().expect("state").saved.registrations.retain(|r| r.address != address.0.0);
    }

    /// Registers queries for `address`'s account and its first `pages` holdings pages under a
    /// fresh pseudonym, spending a token, and uploads them.
    async fn register(&self, address: Address, pages: u16) -> Result<Registration> {
        let now = self.platform.now();
        let mut wanted: Vec<(TableKind, u16, Key)> = vec![(TableKind::Accounts, 0, account_key(&address.0.0))];
        wanted.extend((0..pages).map(|p| (TableKind::Holdings, p, holdings_key(&address.0.0, p))));
        let sk = SecretKey::generate(&mut *self.rng.lock().expect("rng"));
        let mut items = Vec::with_capacity(wanted.len());
        let mut queries = Vec::with_capacity(wanted.len());
        for (table, page, key) in wanted {
            // a table the endpoint doesn't serve for this chain is left out (reads of it fail)
            let params = match self.params(table, false).await {
                Ok(p) => p,
                Err(Error::Server { kind: ErrorKind::NotReady, .. }) if pages > 0 => continue,
                Err(e) => return Err(e),
            };
            let at = params.locate(&key)?;
            queries.push(self.queries(&params, &sk, at.bin)?);
            items.push(RegItem { table, page, spec: params.item(&key)?, bin: at.bin as u32 });
        }
        if items.is_empty() {
            return Err(Error::Server {
                kind: ErrorKind::NotReady,
                message: "megarpc serves no private tables yet".into(),
            });
        }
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
        let mut state = self.state.lock().expect("state");
        state.saved.registrations.retain(|r| r.address != address.0.0);
        state.saved.registrations.push(registration.clone());
        Ok(registration)
    }

    /// A lookup's query: the bin's, then its digest record's (for checking the answer).
    fn queries(&self, params: &TableParams, sk: &SecretKey, bin: usize) -> Result<Vec<u8>> {
        let mut rng = self.rng.lock().expect("rng");
        let mut bytes = Query::new(&params.pir_params()?, sk, bin, &mut *rng)?.to_bytes();
        bytes.extend(Query::new(&params.digest_params()?, sk, bin / DIGEST_ARITY, &mut *rng)?.to_bytes());
        Ok(bytes)
    }

    /// Decodes an answer and checks it against megarpc's signed root before anything in it is
    /// used. A failed check is reported, never retried: retrying would tell megarpc which answers
    /// a client rejects.
    async fn open_answer(
        &self,
        table: TableKind,
        sk: &SecretKey,
        at: Location,
        answer: &Answer,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut params = self.params(table, false).await?;
        if params.epoch != answer.epoch {
            params = self.params(table, true).await?;
        }
        let bin = Response::from_bytes(&answer.response)?.decode(sk);
        let digest = Response::from_bytes(&answer.proof.digest_response)?.decode(sk);
        verify_answer(&params, &self.verifier, at, answer, &bin, &digest)?;
        Ok((bin, answer.stash.clone()))
    }

    /// A registration for `address` covering at least `pages` holdings pages.
    async fn registered(&self, address: Address, pages: u16) -> Result<Registration> {
        if let Some(r) = self.registration(address)
            && r.live(self.platform.now())
            && (r.holdings_pages() >= pages || !r.items.iter().any(|i| i.table == TableKind::Holdings))
        {
            return Ok(r);
        }
        let step = PAGE_SCHEDULE.iter().copied().find(|&s| s >= pages).unwrap_or(*PAGE_SCHEDULE.last().unwrap_or(&1));
        if let Some(old) = self.registration(address) {
            let _ = self.call(&Request::Unregister { pseudonym: old.pseudonym }, Class::Private).await;
        }
        self.register(address, step).await
    }

    /// The value under `key` in `table`, and the block it's at.
    async fn read(&self, address: Address, table: TableKind, page: u16, key: Key) -> Result<(Option<Vec<u8>>, u64)> {
        self.guard(Class::Private)?;
        if self.cfg.one_shot {
            return self.read_one_shot(table, key).await;
        }
        for attempt in 0..2 {
            let r = self.registered(address, page + u16::from(table == TableKind::Holdings)).await?;
            let Some(index) = r.items.iter().position(|i| i.table == table && i.page == page) else {
                // registered while the table wasn't served: register again if it is now
                if attempt == 0 && self.params(table, true).await.is_ok() {
                    let _ = self.call(&Request::Unregister { pseudonym: r.pseudonym }, Class::Private).await;
                    self.forget(address);
                    continue;
                }
                return Err(Error::Server {
                    kind: ErrorKind::NotReady,
                    message: format!("megarpc serves no {} table for this chain", table.as_str()),
                });
            };
            self.lookup_sent(r.pseudonym);
            match self.call(&Request::Lookup { pseudonym: r.pseudonym, item: index as u16 }, Class::Private).await {
                Ok(Reply::Answer(answer)) => {
                    let item = &r.items[index];
                    let spec = item.spec;
                    if answer.epoch != spec.epoch || answer.generation != spec.generation {
                        return Err(Error::Protocol("an answer for another layout".to_owned()));
                    }
                    let sk = SecretKey::from_bytes(&r.secret)?;
                    let at = Location { bucket: spec.bucket, generation: spec.generation, bin: item.bin as usize };
                    let (bin, stash) = self.open_answer(table, &sk, at, &answer).await?;
                    let (bin, stash) = (decode_bin(&bin)?, decode_bin(&stash)?);
                    return Ok((find(&key, &bin, &stash).map(<[u8]>::to_vec), answer.block_number));
                }
                Ok(_) => return Err(Error::Unexpected),
                Err(Error::Server {
                    kind: ErrorKind::EpochGone | ErrorKind::UnknownPseudonym | ErrorKind::Quota,
                    ..
                }) if attempt == 0 => {
                    // the layout moved on, or the registration ran out: start over
                    let _ = self.call(&Request::Unregister { pseudonym: r.pseudonym }, Class::Private).await;
                    self.forget(address);
                    self.state.lock().expect("state").params.clear();
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::Protocol("the table's layout keeps changing".to_owned()))
    }

    async fn read_one_shot(&self, table: TableKind, key: Key) -> Result<(Option<Vec<u8>>, u64)> {
        for attempt in 0..2 {
            let params = self.params(table, attempt > 0).await?;
            let at = params.locate(&key)?;
            let sk = SecretKey::generate(&mut *self.rng.lock().expect("rng"));
            let query = self.queries(&params, &sk, at.bin)?;
            let token = self.take_token()?;
            let request = Request::OneShot { token, chain_id: self.cfg.chain_id, item: params.item(&key)?, query };
            match self.call(&request, Class::Private).await {
                Ok(Reply::Answer(answer)) => {
                    let (bin, stash) = self.open_answer(table, &sk, at, &answer).await?;
                    let (bin, stash) = (decode_bin(&bin)?, decode_bin(&stash)?);
                    return Ok((find(&key, &bin, &stash).map(<[u8]>::to_vec), answer.block_number));
                }
                Ok(_) => return Err(Error::Unexpected),
                Err(Error::Server { kind: ErrorKind::EpochGone, .. }) if attempt == 0 => {}
                Err(e) => return Err(e),
            }
        }
        Err(Error::Protocol("the table's layout keeps changing".to_owned()))
    }

    /// `address`'s account (zero if it has none), read privately.
    pub async fn account(&self, address: Address) -> Result<AccountState> {
        let (value, block_number) = self.read(address, TableKind::Accounts, 0, account_key(&address.0.0)).await?;
        let Some(value) = value else { return Ok(AccountState { block_number, ..Default::default() }) };
        let record = AccountRecord::decode(&value)?;
        Ok(AccountState {
            nonce: record.nonce,
            balance: U256::from_be_slice(&record.balance),
            code_hash: record.code_hash.map(B256::from),
            block_number,
        })
    }

    /// `address`'s token holdings, read privately: every registered page, every time (so the
    /// number of lookups doesn't depend on what the owner holds).
    pub async fn holdings(&self, address: Address) -> Result<(Vec<Holding>, u64)> {
        let (first, block) = self.read(address, TableKind::Holdings, 0, holdings_key(&address.0.0, 0)).await?;
        let records = self.params(TableKind::Holdings, false).await?.records;
        let first = first.map(|v| HoldingsPage::decode(&v, records)).transpose()?;
        let pages = first.as_ref().map_or(1, |p| p.pages.max(1));
        let mut holdings = first.map(|p| p.holdings).unwrap_or_default();
        let registered = self.registration(address).map_or(pages, |r| r.holdings_pages().max(pages));
        for page in 1..registered {
            let (value, _) = self.read(address, TableKind::Holdings, page, holdings_key(&address.0.0, page)).await?;
            if page < pages {
                let value = value.ok_or(Error::Protocol("a holdings page is missing".to_owned()))?;
                let p = HoldingsPage::decode(&value, records)?;
                holdings.extend(p.holdings);
            }
        }
        Ok((holdings, block))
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

    /// Forgets `address`'s registration at megarpc and here.
    pub async fn unregister(&self, address: Address) -> Result<()> {
        if let Some(r) = self.registration(address) {
            self.call(&Request::Unregister { pseudonym: r.pseudonym }, Class::Private).await?;
        }
        self.forget(address);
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
        let r = &saved.registrations[0];
        assert_eq!((r.address, r.pseudonym, r.expires_at, r.items[0].bin), ([1; 20], [2; 32], 8, 7));
        assert_eq!((r.lookups_allowed, r.lookups_sent, r.lookups_left()), (None, 0, None));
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
