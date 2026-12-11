//! megarpc's private-query client for JavaScript.
//!
//! The host supplies the transport (an object with `post(bytes, unlinkable)`, `info()` and
//! `isAnonymous`, the first two returning promises of `Uint8Array`) and a platform (`sleep(ms)`
//! returning a promise, `random(n)` returning `n` bytes from a cryptographically secure source).
//! `packages/megarpc-private` wraps this as an EIP-1193 provider and a viem transport.
// wasm-bindgen's generated glue uses `unsafe` internally; this crate writes none itself.
#![allow(unsafe_code)]
// Only for WebAssembly: elsewhere the host's JavaScript objects don't exist (and aren't `Send`).
#![cfg(target_arch = "wasm32")]

use std::rc::Rc;
use std::time::Duration;

use js_sys::{Promise, Uint8Array};
use megarpc_private_client::{Client, ClientConfig, Error, Platform, RpcError, Transport};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, future_to_promise};

#[wasm_bindgen]
extern "C" {
    /// The host's transport to megarpc's private endpoint.
    pub type JsTransport;

    #[wasm_bindgen(method)]
    fn post(this: &JsTransport, body: Uint8Array, unlinkable: bool) -> Promise;

    #[wasm_bindgen(method)]
    fn info(this: &JsTransport) -> Promise;

    #[wasm_bindgen(method, getter, js_name = isAnonymous)]
    fn is_anonymous(this: &JsTransport) -> bool;

    /// The host's clock and randomness.
    pub type JsPlatform;

    #[wasm_bindgen(method)]
    fn sleep(this: &JsPlatform, ms: f64) -> Promise;

    #[wasm_bindgen(method)]
    fn random(this: &JsPlatform, n: u32) -> Uint8Array;
}

fn js_err(e: JsValue) -> Error {
    Error::Transport(e.as_string().unwrap_or_else(|| format!("{e:?}")))
}

struct HostTransport(JsTransport);

#[async_trait::async_trait(?Send)]
impl Transport for HostTransport {
    async fn post(&self, body: Vec<u8>, unlinkable: bool) -> megarpc_private_client::Result<Vec<u8>> {
        let promise = self.0.post(Uint8Array::from(body.as_slice()), unlinkable);
        Ok(Uint8Array::new(&JsFuture::from(promise).await.map_err(js_err)?).to_vec())
    }

    async fn info(&self) -> megarpc_private_client::Result<Vec<u8>> {
        Ok(Uint8Array::new(&JsFuture::from(self.0.info()).await.map_err(js_err)?).to_vec())
    }

    fn is_anonymous(&self) -> bool {
        self.0.is_anonymous()
    }
}

struct HostPlatform(JsPlatform);

#[async_trait::async_trait(?Send)]
impl Platform for HostPlatform {
    async fn sleep(&self, d: Duration) {
        let _ = JsFuture::from(self.0.sleep(d.as_secs_f64() * 1000.0)).await;
    }

    fn now(&self) -> u64 {
        (js_sys::Date::now() / 1000.0) as u64
    }

    fn random(&self, out: &mut [u8]) {
        let bytes = self.0.random(out.len() as u32).to_vec();
        assert_eq!(bytes.len(), out.len(), "the platform's random() returned the wrong length");
        out.copy_from_slice(&bytes);
    }
}

fn to_js(v: &serde_json::Value) -> Result<JsValue, JsValue> {
    js_sys::JSON::parse(&v.to_string())
}

fn from_js(v: &JsValue) -> Result<serde_json::Value, JsValue> {
    if v.is_undefined() || v.is_null() {
        return Ok(serde_json::Value::Null);
    }
    let text: String = js_sys::JSON::stringify(v)?.into();
    serde_json::from_str(&text).map_err(|e| JsValue::from_str(&e.to_string()))
}

fn error_value(e: &Error) -> JsValue {
    JsValue::from_str(&e.to_string())
}

/// A JSON-RPC error as an object (`code`, `message`, `data`), as EIP-1193 providers throw them.
fn rpc_error(e: &RpcError) -> Result<JsValue, JsValue> {
    let err = js_sys::Object::new();
    js_sys::Reflect::set(&err, &"code".into(), &JsValue::from_f64(e.code as f64))?;
    js_sys::Reflect::set(&err, &"message".into(), &JsValue::from_str(&e.message))?;
    if let Some(data) = &e.data {
        js_sys::Reflect::set(&err, &"data".into(), &to_js(data)?)?;
    }
    Ok(err.into())
}

/// A private-query client for one chain.
#[wasm_bindgen]
pub struct PrivateClient {
    inner: Rc<Client>,
}

#[wasm_bindgen]
impl PrivateClient {
    /// `config`: `{ chainId, verifyingKey (Uint8Array), allowDirect?, jitterMs?: [min, max],
    /// apiKey?, poolTarget?, oneShot? }`.
    #[wasm_bindgen(constructor)]
    // the client takes `Arc`s (it is thread-safe natively); WebAssembly here runs one thread
    #[allow(clippy::arc_with_non_send_sync)]
    pub fn new(
        config: JsValue,
        transport: JsTransport,
        direct: Option<JsTransport>,
        platform: JsPlatform,
    ) -> Result<PrivateClient, JsValue> {
        let get = |k: &str| js_sys::Reflect::get(&config, &JsValue::from_str(k)).unwrap_or(JsValue::UNDEFINED);
        let chain_id = get("chainId").as_f64().ok_or_else(|| JsValue::from_str("config.chainId is required"))? as u64;
        let key = get("verifyingKey");
        if !key.is_instance_of::<Uint8Array>() {
            return Err(JsValue::from_str(
                "config.verifyingKey must be a Uint8Array (megarpc's pinned Falcon-512 key)",
            ));
        }
        let mut cfg = ClientConfig::new(chain_id, Uint8Array::new(&key).to_vec());
        cfg.allow_direct = get("allowDirect").as_bool().unwrap_or(false);
        if let Some(jitter) = get("jitterMs").dyn_ref::<js_sys::Array>() {
            let at = |i: u32| Duration::from_secs_f64(jitter.get(i).as_f64().unwrap_or(0.0) / 1000.0);
            cfg.jitter = (at(0), at(1));
        }
        cfg.api_key = get("apiKey").as_string();
        if let Some(target) = get("poolTarget").as_f64() {
            cfg.pool_target = target as usize;
        }
        cfg.one_shot = get("oneShot").as_bool().unwrap_or(false);
        let client = Client::new(
            cfg,
            std::sync::Arc::new(HostTransport(transport)),
            direct.map(|d| std::sync::Arc::new(HostTransport(d)) as std::sync::Arc<dyn Transport>),
            std::sync::Arc::new(HostPlatform(platform)),
        )
        .map_err(|e| error_value(&e))?;
        Ok(PrivateClient { inner: Rc::new(client) })
    }

    /// Answers a JSON-RPC request; rejects with `{ code, message, data }` on a JSON-RPC error.
    pub fn request(&self, method: String, params: JsValue) -> Promise {
        let client = self.inner.clone();
        future_to_promise(async move {
            let params = from_js(&params)?;
            match client.request(&method, params).await {
                Ok(result) => to_js(&result),
                Err(e) => Err(rpc_error(&e)?),
            }
        })
    }

    /// Proves tokens whose epoch closed and asks for more; resolves to the tokens ready.
    pub fn refill(&self) -> Promise {
        let client = self.inner.clone();
        future_to_promise(async move {
            client.refill().await.map(|n| JsValue::from_f64(n as f64)).map_err(|e| error_value(&e))
        })
    }

    #[wasm_bindgen(js_name = tokensReady)]
    pub fn tokens_ready(&self) -> u32 {
        self.inner.tokens_ready() as u32
    }

    /// What the client can do now (as `megarpc_privateStatus` answers), and with `address`
    /// whether a private lookup for it can go out: from its own state, so finding out sends
    /// nothing and spends nothing.
    pub fn status(&self, address: Option<String>) -> Result<JsValue, JsValue> {
        match self.inner.status_json(address.as_deref()) {
            Ok(status) => to_js(&status),
            Err(e) => Err(rpc_error(&e)?),
        }
    }

    /// Registrations, tokens and their secrets, for the host to keep (as secrets) between
    /// sessions.
    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&self) -> Result<Uint8Array, JsValue> {
        self.inner.export_state().map(|b| Uint8Array::from(b.as_slice())).map_err(|e| error_value(&e))
    }

    #[wasm_bindgen(js_name = importState)]
    pub fn import_state(&self, bytes: Uint8Array) -> Result<(), JsValue> {
        self.inner.import_state(&bytes.to_vec()).map_err(|e| error_value(&e))
    }
}
