//! The private endpoint: opens sealed requests, answers them, seals the replies.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use megarpc_config::PrivateConfig;
use megarpc_private_proto::pir::Query;
use megarpc_private_proto::signed::{Context, Signed};
use megarpc_private_proto::token::SpendProof;
use megarpc_private_proto::wire::{
    self, Answer, ErrorKind, ItemSpec, PROTOCOL_VERSION, Reply, Request, Roots, ServerInfo,
};
use parking_lot::Mutex;
use tokio::sync::watch;

use crate::chain::ChainTables;
use crate::keys::ServerKeys;
use crate::registry::Registry;
use crate::tokens::{IssuanceSettings, Tokens};
use crate::{Error, Result};

/// Answers the visible class: JSON-RPC requests megarpc sees in the clear (from senders it
/// can't identify).
#[async_trait]
pub trait RpcHandler: Send + Sync {
    async fn handle(&self, chain_id: u64, body: String) -> String;
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The private endpoint's state.
pub struct PrivateService {
    keys: ServerKeys,
    /// The signed [`ServerInfo`], re-signed when the KEM key rotates.
    info: parking_lot::RwLock<Signed>,
    /// What the info says besides the key.
    info_template: ServerInfo,
    tokens: Arc<Tokens>,
    registry: Arc<Registry>,
    chains: HashMap<u64, Arc<ChainTables>>,
    rpc: Option<Arc<dyn RpcHandler>>,
    /// The last roots signed, and their signature.
    roots: Mutex<Option<(Roots, Signed)>>,
}

impl std::fmt::Debug for PrivateService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateService")
            .field("chains", &self.chains.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl PrivateService {
    /// Opens the endpoint's state under `cfg.data_dir`, with the keys there (made on first use).
    pub fn open(
        cfg: &PrivateConfig,
        keys: ServerKeys,
        chains: Vec<Arc<ChainTables>>,
        rpc: Option<Arc<dyn RpcHandler>>,
    ) -> Result<Self> {
        std::fs::create_dir_all(&cfg.data_dir).map_err(|e| Error::Storage(e.to_string()))?;
        let issuance = IssuanceSettings {
            api_keys: cfg.issuance.api_keys.clone(),
            batch: cfg.issuance.batch,
            epoch_secs: cfg.issuance.epoch.as_secs().max(1),
            validity_secs: cfg.issuance.token_validity.as_secs().max(1),
            daily_limit: cfg.issuance.daily_limit,
        };
        let tokens = Tokens::open(&cfg.data_dir.join("tokens.db"), issuance.clone(), now())?;
        let registry = Registry::open(
            &cfg.data_dir.join("registrations.db"),
            cfg.registration_ttl.as_secs(),
            cfg.lookups_per_registration,
        )?;
        let info_template = ServerInfo {
            protocol: PROTOCOL_VERSION,
            kem_key: Vec::new(),
            kem_valid_until: 0,
            issued_at: now(),
            registration_ttl: cfg.registration_ttl.as_secs(),
            lookups_per_registration: cfg.lookups_per_registration,
            issuance_batch: issuance.batch,
            issuance_epoch_secs: issuance.epoch_secs,
            token_validity_secs: issuance.validity_secs,
            chains: chains.iter().map(|c| c.chain_id).collect(),
        };
        let info = sign_info(&keys, &info_template)?;
        Ok(Self {
            keys,
            info: parking_lot::RwLock::new(info),
            info_template,
            tokens: Arc::new(tokens),
            registry: Arc::new(registry),
            chains: chains.into_iter().map(|c| (c.chain_id, c)).collect(),
            rpc,
            roots: Mutex::new(None),
        })
    }

    /// The verifying key clients pin.
    pub fn verifying_key(&self) -> Vec<u8> {
        self.keys.signer.verifying_key()
    }

    /// The signed [`ServerInfo`], as `GET /v1/info` serves it.
    pub fn info_bytes(&self) -> Vec<u8> {
        wire::encode(&*self.info.read()).unwrap_or_default()
    }

    /// Rotates the KEM key if its period is over, re-signing the info.
    pub fn rotate_keys(&self) -> Result<bool> {
        if !self.keys.kem.rotate(now())? {
            return Ok(false);
        }
        *self.info.write() = sign_info(&self.keys, &self.info_template)?;
        tracing::info!("private endpoint's KEM key rotated");
        Ok(true)
    }

    pub fn tokens(&self) -> &Tokens {
        &self.tokens
    }

    pub fn chain(&self, chain_id: u64) -> Option<&Arc<ChainTables>> {
        self.chains.get(&chain_id)
    }

    /// Opens a sealed request, answers it and seals the reply. Fails (without a reply) only when
    /// the envelope doesn't open.
    pub async fn handle_sealed(&self, envelope: &[u8]) -> Result<Vec<u8>> {
        let (plain, reply_key) = self.keys.kem.open(envelope)?;
        let reply = match wire::decode::<Request>(&plain) {
            Ok(request) => self.dispatch(request).await,
            Err(e) => error_reply(&Error::from(e)),
        };
        Ok(reply_key.seal(&wire::encode(&reply)?))
    }

    /// Answers a request.
    pub async fn dispatch(&self, request: Request) -> Reply {
        match self.answer(request).await {
            Ok(reply) => reply,
            Err(e) => error_reply(&e),
        }
    }

    async fn answer(&self, request: Request) -> Result<Reply> {
        match request {
            Request::Info => Ok(Reply::Info(self.info.read().clone())),
            Request::Params { chain_id, table } => {
                let chain = self.chains.get(&chain_id).ok_or(Error::UnknownChain)?;
                Ok(Reply::Params(chain.signed_params(table).ok_or(Error::NotReady)?))
            }
            Request::Rows { chain_id, table, bucket } => {
                let chain = self.chains.get(&chain_id).ok_or(Error::UnknownChain)?;
                let table = chain.table(table).ok_or(Error::NotReady)?;
                let (generation, rows) = table.row_index(bucket)?;
                Ok(Reply::Rows { epoch: table.epoch, generation, rows })
            }
            Request::Roots => Ok(Reply::Roots(self.signed_roots().await?)),
            Request::Issue { api_key, leaves } => {
                let tokens = self.tokens.clone();
                let (epoch, indices) = blocking(move || tokens.issue(&api_key, &leaves, now())).await?;
                Ok(Reply::Issued { epoch, indices })
            }
            Request::Paths { api_key, epoch, indices } => {
                let tokens = self.tokens.clone();
                Ok(Reply::Paths(blocking(move || tokens.paths(&api_key, epoch, &indices, now())).await?))
            }
            Request::Register { token, pseudonym, chain_id, items } => {
                let chain = self.chains.get(&chain_id).ok_or(Error::UnknownChain)?;
                let mut sized = Vec::with_capacity(items.len());
                for item in &items {
                    sized.push((*item, self.query_len(chain, item)?));
                }
                self.spend(token).await?;
                let registry = self.registry.clone();
                let (expires_at, lookups) =
                    blocking(move || registry.register(&pseudonym, chain_id, &sized, now())).await?;
                Ok(Reply::Registered { expires_at, lookups })
            }
            Request::Upload { pseudonym, item, chunk, data } => {
                let registry = self.registry.clone();
                let (chunks_received, complete) =
                    blocking(move || registry.upload(&pseudonym, item, chunk, &data, now())).await?;
                Ok(Reply::Uploaded { item, chunks_received, complete })
            }
            Request::Lookup { pseudonym, item } => {
                let registry = self.registry.clone();
                let registered = blocking(move || registry.take(&pseudonym, item, now())).await?;
                let chain = self.chains.get(&registered.chain_id).ok_or(Error::UnknownChain)?;
                Ok(Reply::Answer(self.run_query(chain, registered.item, registered.query).await?))
            }
            Request::Unregister { pseudonym } => {
                let registry = self.registry.clone();
                blocking(move || registry.unregister(&pseudonym)).await?;
                Ok(Reply::Unregistered)
            }
            Request::OneShot { token, chain_id, item, query } => {
                let chain = self.chains.get(&chain_id).ok_or(Error::UnknownChain)?;
                if query.len() != self.query_len(chain, &item)? {
                    return Err(Error::BadRequest("the query doesn't fit the table's parameters"));
                }
                self.spend(token).await?;
                Ok(Reply::Answer(self.run_query(chain, item, query).await?))
            }
            Request::Rpc { token, chain_id, body } => {
                let rpc = self.rpc.clone().ok_or(Error::BadRequest("this endpoint answers no JSON-RPC"))?;
                if !self.chains.contains_key(&chain_id) {
                    return Err(Error::UnknownChain);
                }
                self.spend(token).await?;
                Ok(Reply::Rpc(rpc.handle(chain_id, body).await))
            }
            Request::Public { chain_id, body } => {
                let rpc = self.rpc.clone().ok_or(Error::BadRequest("this endpoint answers no JSON-RPC"))?;
                if !self.chains.contains_key(&chain_id) {
                    return Err(Error::UnknownChain);
                }
                let request: serde_json::Value =
                    serde_json::from_str(&body).map_err(|_| Error::BadRequest("not a JSON-RPC request"))?;
                let public = request
                    .get("method")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|m| wire::PUBLIC_METHODS.contains(&m));
                if !public || request.is_array() {
                    return Err(Error::BadRequest("only public methods go without a token"));
                }
                Ok(Reply::Rpc(rpc.handle(chain_id, body).await))
            }
        }
    }

    /// A query's length for `item`, checking it names the table's current layout.
    fn query_len(&self, chain: &ChainTables, item: &ItemSpec) -> Result<usize> {
        let table = chain.table(item.table).ok_or(Error::NotReady)?;
        if item.epoch != table.epoch || table.generation(item.bucket) != Some(item.generation) {
            return Err(Error::EpochGone);
        }
        Ok(table.shape().query_bytes())
    }

    async fn run_query(&self, chain: &ChainTables, item: ItemSpec, query: Vec<u8>) -> Result<Answer> {
        let table = chain.table(item.table).ok_or(Error::NotReady)?;
        if item.epoch != table.epoch {
            return Err(Error::EpochGone);
        }
        blocking(move || {
            // the bin's (or row's) query, then its digest record's
            let main = table.shape().query_params().query_bytes();
            if query.len() <= main {
                return Err(Error::BadRequest("a registered query is the bin's (or row's) and its digest's"));
            }
            let (bin, digest) = query.split_at(main);
            table.answer(item.bucket, item.generation, &Query::from_bytes(bin)?, &Query::from_bytes(digest)?)
        })
        .await
    }

    async fn spend(&self, token: SpendProof) -> Result<()> {
        let tokens = self.tokens.clone();
        blocking(move || tokens.spend(&token, now())).await
    }

    async fn signed_roots(&self) -> Result<Signed> {
        let tokens = self.tokens.clone();
        let roots = blocking(move || tokens.roots(now())).await?;
        let mut cached = self.roots.lock();
        if let Some((r, signed)) = cached.as_ref()
            && *r == roots
        {
            return Ok(signed.clone());
        }
        let signed = self.keys.signer.sign(Context::Roots, &roots)?;
        *cached = Some((roots, signed.clone()));
        Ok(signed)
    }

    /// Rotates the KEM key when its period ends (checked every minute) and drops expired
    /// registrations and spent nullifiers of expired roots (hourly), until `shutdown`.
    pub async fn maintain(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut minutes = 0u64;
        loop {
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(60)) => {}
                r = shutdown.changed() => if r.is_err() || *shutdown.borrow() { return },
            }
            if let Err(e) = self.rotate_keys() {
                tracing::warn!(error = %e, "rotating the private endpoint's key failed");
            }
            minutes += 1;
            if !minutes.is_multiple_of(60) {
                continue;
            }
            let (registry, tokens) = (self.registry.clone(), self.tokens.clone());
            let pruned = blocking(move || Ok((registry.prune(now())?, tokens.prune(now())?))).await;
            match pruned {
                Ok((r, t)) => tracing::debug!(registrations = r, nullifiers = t, "private endpoint pruned"),
                Err(e) => tracing::warn!(error = %e, "pruning the private endpoint's state failed"),
            }
        }
    }
}

fn sign_info(keys: &ServerKeys, template: &ServerInfo) -> Result<Signed> {
    let (kem_key, kem_valid_until) = keys.kem.current();
    let info = ServerInfo { kem_key, kem_valid_until, ..template.clone() };
    Ok(keys.signer.sign(Context::ServerInfo, &info)?)
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| Error::Failed(e.to_string()))?
}

fn error_reply(e: &Error) -> Reply {
    let kind = match e {
        Error::BadRequest(_) | Error::Proto(_) | Error::Pir(_) => ErrorKind::BadRequest,
        Error::NotReady => ErrorKind::NotReady,
        Error::UnknownChain => ErrorKind::UnknownChain,
        Error::EpochGone => ErrorKind::EpochGone,
        Error::UnknownPseudonym => ErrorKind::UnknownPseudonym,
        Error::Incomplete => ErrorKind::Incomplete,
        Error::Quota => ErrorKind::Quota,
        Error::TokenInvalid(_) | Error::Token(_) => ErrorKind::TokenInvalid,
        Error::TokenSpent => ErrorKind::TokenSpent,
        Error::TokenRootUnknown => ErrorKind::TokenRootUnknown,
        Error::Unauthorized => ErrorKind::Unauthorized,
        Error::IssuanceOpen => ErrorKind::IssuanceOpen,
        _ => ErrorKind::Internal,
    };
    // internal details stay in the log
    let message = if kind == ErrorKind::Internal {
        tracing::warn!(error = %e, "private endpoint request failed");
        "internal error".to_owned()
    } else {
        e.to_string()
    };
    Reply::Error { kind, message }
}
