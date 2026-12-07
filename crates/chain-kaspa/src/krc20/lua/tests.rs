use super::*;

fn contract(code: &str) -> Contract {
    Contract::load("test", code).unwrap()
}

fn op(r: &CallResult, k: &str) -> String {
    r.op.as_ref().unwrap().get(k.as_bytes()).unwrap().to_string()
}

#[test]
fn mpz_changes_in_place_compares_and_is_bounded() {
    let c = contract(
        r#"
function init()
  local a = mpz.new("100", 10)
  a:add(mpz.new(5)):sub(mpz.new("2"))
  local b = mpz.new(a)
  b:mul(mpz.new(3))
  local q = mpz.new(-7):div(mpz.new(2))
  local f = mpz.new(-7):divfq(mpz.new(2))
  local m = mpz.new(-7):mod(mpz.new(2))
  return {op={a=tostring(a), b=b:str(), cmp=tostring(a:cmp(103)), lt=tostring(a:cmp(b)<0),
    q=tostring(q), f=tostring(f), m=tostring(m), hex=mpz.new("255"):str(16), sgn=tostring(mpz.new(-3):sgn())}}
end
function run()
  local max = mpz.new("115792089237316195423570985008687907853269984665640564039457584007913129639935")
  max:add(mpz.new(1))
  return {op={}}
end"#,
    );
    let r = c.call("init", &Session::default()).unwrap();
    for (k, v) in [("a", "103"), ("b", "309"), ("cmp", "0"), ("lt", "true"), ("q", "-3"), ("f", "-4"), ("m", "1")] {
        assert_eq!(op(&r, k), v, "{k}");
    }
    assert_eq!(op(&r, "hex"), "ff");
    assert_eq!(op(&r, "sgn"), "-1");
    // 2^256 is past the bound: an error, as Kasplex's VM raises.
    let e = c.call("run", &Session::default()).unwrap_err();
    assert!(e.contains("gmp_zadd() overflow"), "{e}");
}

#[test]
fn the_sandbox_is_go_lyncs_s() {
    let c = contract(
        r#"
function init()
  local gone = pcall == nil and setmetatable == nil and getmetatable == nil and load == nil and os == nil
    and io == nil and require == nil and jit == nil and math.random == nil and string.dump == nil
    and table.insert == nil and math.floor == nil
  print("silent")
  return {op={gone=tostring(gone), version=_VERSION, hex=krc20.tohex("\1\255")}, keyRules={[krc20.keyToken("NACHO")]="r"}}
end
function run()
  x = 1
  return {op={}}
end"#,
    );
    let r = c.call("init", &Session::default()).unwrap();
    assert_eq!(op(&r, "gone"), "true");
    assert_eq!(op(&r, "version"), "LuaJIT 2.1 Lyncs");
    assert_eq!(op(&r, "hex"), "01ff");
    assert_eq!(r.key_rules.unwrap().get(b"sttoken_NACHO".as_slice()).unwrap(), "r");
    // Globals are read-only.
    let e = c.call("run", &Session::default()).unwrap_err();
    assert!(e.contains("read-only"), "{e}");
    // A contract may define only `init` and `run`, and needs both.
    assert!(Contract::load("t", "function init() end").is_err());
    assert!(Contract::load("t", "function init() end function run() end function other() end").is_err());
}

#[test]
fn results_come_back_as_go_reads_them() {
    let c = contract(
        r#"
function init()
  return {op={n=5, s="a\0b", ["k\0x"]="v"}, state={row={a="1", b=2}, other="x"}, opRules=7}
end
function run()
  return 5
end"#,
    );
    let r = c.call("init", &Session::default()).unwrap();
    let o = r.op.unwrap();
    // Numbers aren't strings; names and values end at a NUL.
    assert_eq!(o.get(b"n".as_slice()), None);
    assert_eq!(o.get(b"s".as_slice()).unwrap(), "a");
    assert_eq!(o.get(b"k".as_slice()).unwrap(), "v");
    let state = r.state.unwrap();
    assert_eq!(state.len(), 1);
    assert_eq!(state[b"row".as_bstr()], fields([("a", "1")]));
    assert_eq!(r.op_rules, None);
    assert!(c.call("run", &Session::default()).is_err());
}

#[test]
fn sessions_reach_the_contract() {
    let c = contract(
        r#"
function init()
  return {op={d=session.block.daaScore, n=tostring(#session.txOutputs), a=session.txOutputs[2].amount,
    s=state["sttoken_X"].tick, missing=tostring(state["sttoken_Y"]==nil)}}
end
function run() return {} end"#,
    );
    let session = Session {
        block: fields([("daaScore", "601544600")]),
        tx_outputs: vec![fields([("amount", "1")]), fields([("amount", "2")])],
        state: [(BString::from("sttoken_X"), Some(fields([("tick", "X")]))), (BString::from("sttoken_Y"), None)]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let r = c.call("init", &session).unwrap();
    for (k, v) in [("d", "601544600"), ("n", "2"), ("a", "2"), ("s", "X"), ("missing", "true")] {
        assert_eq!(op(&r, k), v, "{k}");
    }
}

#[test]
fn crypt_hashes_and_encodes_addresses() {
    let c = contract(
        r#"
function init()
  local h = crypt.blake2b256("abc")
  local addr = crypt.encbech32x("\8" .. h, "kaspa")
  return {op={h=krc20.tohex(h), addr=addr, back=krc20.tohex(crypt.decbech32x(addr)), sha=krc20.tohex(crypt.sha256(""))}}
end
function run() return {} end"#,
    );
    let r = c.call("init", &Session::default()).unwrap();
    // BLAKE2b-256("abc").
    assert_eq!(op(&r, "h"), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
    assert!(op(&r, "addr").starts_with("kaspa:p"));
    assert_eq!(op(&r, "back"), format!("08{}", op(&r, "h")));
    assert_eq!(op(&r, "sha"), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

#[test]
fn the_genesis_contracts_load() {
    let contracts = Contracts::genesis().unwrap();
    for (op, _) in GENESIS {
        assert!(contracts.get(format!("KRC-20_{op}").as_bytes()).is_some(), "{op}");
    }
    assert!(contracts.get(b"KRC-20_nope").is_none());
}
