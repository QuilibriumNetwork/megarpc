//! Running Kasplex's KRC-20 contracts as Kasplex's node does: on LuaJIT, in go-lyncs's sandbox,
//! with its `mpz` and `crypt` libraries. Ported from go-lyncs (github.com/kasplex/go-lyncs,
//! 4950a12); Copyright (c) 2025 Kasplex, MIT license.
//!
//! Each contract is one Lua state: the standard libraries go-lyncs opens, less what it removes
//! (loading code, the debug library, raw access, `pcall`, metatables, randomness), then go-lyncs's
//! sandbox (vendor/kasplex/go-lyncs/sandbox.lua) with the `krc20` helpers ahead of it, which makes
//! every library and global read-only, and then the contract's code, run with the read-only
//! globals as its environment. A contract defines `init` and `run`.
//!
//! A call sets the globals `session` (the block, transaction and operation, as string fields)
//! and `state` (the state rows the operation may read, as tables of string fields), calls the
//! function, and reads the table it returns: `op`, `opParams`, `opRules`, `keyRules` and `exData`
//! (string fields) and `state` (rows). As go-lyncs passes them through C, field names end at a
//! NUL going in, and names and values end at a NUL coming back; only string fields come back.

mod crypt;
mod mpz;

use std::collections::{BTreeMap, HashMap};

use bstr::{BString, ByteSlice};
use mlua::{Function, Lua, LuaOptions, StdLib, Table, Value};

pub(crate) use crypt::{decode as decode_bech32, encode as encode_bech32};

/// A contract's string fields (Go's `map[string]string`).
pub(crate) type Fields = BTreeMap<BString, BString>;

const SANDBOX: &str = include_str!("../../../../../vendor/kasplex/go-lyncs/sandbox.lua");
const KRC20: &str = include_str!("../../../../../vendor/kasplex/go-krc20d/contract/krc20.lua");

/// Kasplex's genesis contracts, by operation: what each `KRC-20_<op>` runs unless the state
/// holds a newer contract (which no operation writes yet).
pub(crate) const GENESIS: [(&str, &str); 9] = [
    ("blacklist", include_str!("../../../../../vendor/kasplex/go-krc20d/contract/KRC-20/blacklist.lua")),
    ("burn", include_str!("../../../../../vendor/kasplex/go-krc20d/contract/KRC-20/burn.lua")),
    ("chown", include_str!("../../../../../vendor/kasplex/go-krc20d/contract/KRC-20/chown.lua")),
    ("deploy", include_str!("../../../../../vendor/kasplex/go-krc20d/contract/KRC-20/deploy.lua")),
    ("issue", include_str!("../../../../../vendor/kasplex/go-krc20d/contract/KRC-20/issue.lua")),
    ("list", include_str!("../../../../../vendor/kasplex/go-krc20d/contract/KRC-20/list.lua")),
    ("mint", include_str!("../../../../../vendor/kasplex/go-krc20d/contract/KRC-20/mint.lua")),
    ("send", include_str!("../../../../../vendor/kasplex/go-krc20d/contract/KRC-20/send.lua")),
    ("transfer", include_str!("../../../../../vendor/kasplex/go-krc20d/contract/KRC-20/transfer.lua")),
];

/// The globals and library functions go-lyncs removes before its sandbox runs.
const REMOVED: [(&str, &[&str]); 4] = [
    ("string", &["dump"]),
    ("math", &["randomseed", "random"]),
    ("table", &["foreachi", "foreach", "getn", "move", "insert", "remove"]),
    (
        "_G",
        &[
            "jit",
            "collectgarbage",
            "rawget",
            "rawset",
            "rawequal",
            "loadfile",
            "load",
            "loadstring",
            "dofile",
            "gcinfo",
            "coroutine",
            "debug",
            "getfenv",
            "setfenv",
            "pcall",
            "xpcall",
            "newproxy",
            "getmetatable",
        ],
    ),
];

/// What one call is given.
#[derive(Clone, Debug, Default)]
pub(crate) struct Session {
    pub block: Fields,
    pub tx: Fields,
    pub tx_inputs: Vec<Fields>,
    pub tx_outputs: Vec<Fields>,
    pub op: Fields,
    pub op_params: Fields,
    pub ex_data: Fields,
    /// The rows the operation may read, by key (`None`: no such row).
    pub state: BTreeMap<BString, Option<Fields>>,
}

/// What one call returned. A field is `None` where the result had no table under its name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CallResult {
    pub op: Option<Fields>,
    pub op_params: Option<Fields>,
    pub op_rules: Option<Fields>,
    pub key_rules: Option<Fields>,
    pub ex_data: Option<Fields>,
    pub state: Option<BTreeMap<BString, Fields>>,
}

#[derive(Debug, thiserror::Error)]
pub enum LuaError {
    #[error("loading contract {name}: {source}")]
    Load { name: String, source: mlua::Error },
    #[error("contract {name} has no {callback} function")]
    MissingCallback { name: String, callback: &'static str },
}

/// The sandbox's code, as go-lyncs assembles it: the builtin `krc20` helpers, then the sandbox
/// with the callbacks it lets a contract define, the read-only builtins, and a silent `print`.
fn sandbox() -> String {
    let mut code = String::with_capacity(KRC20.len() + SANDBOX.len() + 128);
    code.push_str(KRC20);
    code.push_str("\r\n");
    code.push_str(SANDBOX);
    code.replacen("--[[-code-callbacks-]]", "\tlocal fn = {[\"init\"]=true,[\"run\"]=true,}", 1)
        .replacen("--[[-code-readonly-list-]]", "\tkrc20 = _set(krc20)\r\n", 1)
        .replacen("--[[-code-debug-]]", "\tprint = function(...) end", 1)
}

/// One contract's Lua state.
pub(crate) struct Contract {
    lua: Lua,
}

impl Contract {
    pub(crate) fn load(name: &str, code: &str) -> Result<Self, LuaError> {
        let load = |source| LuaError::Load { name: name.to_owned(), source };
        let lua = Lua::new_with(
            StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::BIT | StdLib::JIT,
            LuaOptions::default(),
        )
        .map_err(load)?;
        (|| -> mlua::Result<()> {
            mpz::install(&lua)?;
            crypt::install(&lua)?;
            let globals = lua.globals();
            for (table, names) in REMOVED {
                let t: Table = if table == "_G" { globals.clone() } else { globals.raw_get(table)? };
                for n in names {
                    t.raw_set(*n, Value::Nil)?;
                }
            }
            globals.raw_set("_VERSION", "LuaJIT 2.1 Lyncs")?;
            lua.load(sandbox()).set_name("=sandbox").exec()?;
            let env: Table = globals.raw_get("_G")?;
            lua.load(code).set_name(format!("={name}")).set_environment(env).exec()
        })()
        .map_err(load)?;
        for callback in ["init", "run"] {
            if !matches!(lua.globals().raw_get::<Value>(callback), Ok(Value::Function(_))) {
                return Err(LuaError::MissingCallback { name: name.to_owned(), callback });
            }
        }
        Ok(Self { lua })
    }

    /// Calls `init` or `run` with a session. An error is the contract's (or its sandbox's).
    pub(crate) fn call(&self, function: &str, session: &Session) -> Result<CallResult, String> {
        self.try_call(function, session).map_err(|e| e.to_string())
    }

    fn try_call(&self, function: &str, session: &Session) -> mlua::Result<CallResult> {
        let lua = &self.lua;
        let globals = lua.globals();
        globals.raw_set("session", session_table(lua, session)?)?;
        globals.raw_set("state", state_table(lua, &session.state)?)?;
        let f: Function = globals.raw_get(function)?;
        let result = f.call::<Value>(());
        globals.raw_set("session", Value::Nil)?;
        globals.raw_set("state", Value::Nil)?;
        let Value::Table(t) = result? else {
            return Err(mlua::Error::runtime("not a table @stateGetResult"));
        };
        read_result(&t)
    }
}

/// Field names as C strings: up to a NUL.
fn c_name(name: &[u8]) -> &[u8] {
    &name[..name.find_byte(0).unwrap_or(name.len())]
}

fn fields_table(lua: &Lua, fields: &Fields) -> mlua::Result<Table> {
    let t = lua.create_table_with_capacity(0, fields.len())?;
    for (k, v) in fields {
        t.raw_set(lua.create_string(c_name(k))?, lua.create_string(v.as_bytes())?)?;
    }
    Ok(t)
}

fn session_table(lua: &Lua, s: &Session) -> mlua::Result<Table> {
    let t = lua.create_table_with_capacity(0, 8)?;
    for (name, fields) in
        [("block", &s.block), ("tx", &s.tx), ("op", &s.op), ("opParams", &s.op_params), ("exData", &s.ex_data)]
    {
        if !fields.is_empty() {
            t.raw_set(name, fields_table(lua, fields)?)?;
        }
    }
    for (name, list) in [("txInputs", &s.tx_inputs), ("txOutputs", &s.tx_outputs)] {
        if list.is_empty() {
            continue;
        }
        let l = lua.create_table_with_capacity(list.len(), 0)?;
        for (i, fields) in list.iter().enumerate() {
            if !fields.is_empty() {
                l.raw_set(i + 1, fields_table(lua, fields)?)?;
            }
        }
        t.raw_set(name, l)?;
    }
    Ok(t)
}

fn state_table(lua: &Lua, state: &BTreeMap<BString, Option<Fields>>) -> mlua::Result<Table> {
    let t = lua.create_table_with_capacity(0, state.len())?;
    for (key, row) in state {
        if let Some(fields) = row.as_ref().filter(|f| !f.is_empty()) {
            t.raw_set(lua.create_string(c_name(key))?, fields_table(lua, fields)?)?;
        }
    }
    Ok(t)
}

/// A string's bytes as Go reads them back through C: up to a NUL.
fn go_string(s: &mlua::LuaString) -> BString {
    let b = s.as_bytes();
    BString::from(c_name(&b))
}

/// A table's string-to-string pairs, or `None` if it isn't a table.
fn read_fields(v: &Value) -> mlua::Result<Option<Fields>> {
    let Value::Table(t) = v else { return Ok(None) };
    let mut out = Fields::new();
    for pair in t.pairs::<Value, Value>() {
        if let (Value::String(k), Value::String(v)) = pair? {
            out.insert(go_string(&k), go_string(&v));
        }
    }
    Ok(Some(out))
}

fn read_result(t: &Table) -> mlua::Result<CallResult> {
    let mut r = CallResult::default();
    for pair in t.pairs::<Value, Value>() {
        let (Value::String(k), v) = pair? else { continue };
        match go_string(&k).as_slice() {
            b"op" => r.op = read_fields(&v)?,
            b"opParams" => r.op_params = read_fields(&v)?,
            b"opRules" => r.op_rules = read_fields(&v)?,
            b"exData" => r.ex_data = read_fields(&v)?,
            b"keyRules" => r.key_rules = read_fields(&v)?,
            b"state" => {
                r.state = match &v {
                    Value::Table(rows) => {
                        let mut out = BTreeMap::new();
                        for pair in rows.pairs::<Value, Value>() {
                            if let (Value::String(key), row @ Value::Table(_)) = pair? {
                                out.insert(go_string(&key), read_fields(&row)?.unwrap_or_default());
                            }
                        }
                        Some(out)
                    }
                    _ => None,
                }
            }
            _ => {}
        }
    }
    Ok(r)
}

/// The contracts by name (`KRC-20_<op>`).
pub(crate) struct Contracts {
    by_name: HashMap<String, Contract>,
}

impl Contracts {
    /// Kasplex's genesis contracts.
    pub(crate) fn genesis() -> Result<Self, LuaError> {
        let mut by_name = HashMap::new();
        for (op, code) in GENESIS {
            let name = format!("KRC-20_{op}");
            by_name.insert(name.clone(), Contract::load(&name, code)?);
        }
        Ok(Self { by_name })
    }

    pub(crate) fn get(&self, name: &[u8]) -> Option<&Contract> {
        self.by_name.get(name.to_str().ok()?)
    }
}

/// Builds fields from string pairs (for sessions and tests).
pub(crate) fn fields<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Fields {
    pairs.into_iter().map(|(k, v)| (BString::from(k), BString::from(v))).collect()
}

#[cfg(test)]
mod tests;
