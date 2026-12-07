//! `mpz`: the integers Kasplex's contracts compute amounts with, as its LuaJIT provides them
//! (Kasplex's `lib_gmp.c`, a GMP binding in its `kasplex/luajit2` fork). Ported from that
//! binding's behavior; Copyright (c) 2025 Kasplex, MIT license.
//!
//! An `mpz` is a userdata whose methods change it in place and return it (`a:add(b)` adds `b`
//! to `a`). Magnitudes are bounded to 256 bits: setting, adding, subtracting, multiplying, the
//! bit operations and left shifts fail on a larger result, and shifts and bit indexes of 256 or
//! more fail. The rest follows GMP:
//! - strings parse as `mpz_set_str` does: white space anywhere is ignored, base 0 reads a `0x`,
//!   `0b` or `0` prefix, bases above 36 take `0-9A-Za-z`, and the string ends at a NUL;
//! - numbers convert by truncation, both ways;
//! - right shifts truncate toward zero; bit operations treat negatives as two's complement;
//! - `div`/`rem` truncate, `divf*` floor, `divc*` ceil, and `mod` is never negative.
//!
//! Comparisons return the sign of GMP's result (-1, 0 or 1). GMP itself may return any value of
//! that sign; the contracts only test signs.

use std::cmp::Ordering;

use mlua::{AnyUserData, Lua, MetaMethod, Table, UserData, UserDataFields, UserDataMethods, Value, Variadic};
use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{Signed, ToPrimitive, Zero};

/// The largest magnitude, in bits.
const LIMIT_BITS: u64 = 256;
/// The `mpz` table, in the registry, for the userdata's `__index`.
const REGISTRY_KEY: &str = "megarpc.krc20.mpz";
/// A bit index past which clearing a negative number's bit would build a number of that many
/// bits (GMP would try).
const MAX_BIT_INDEX: u64 = 1 << 16;

pub(crate) struct Mpz(pub(crate) BigInt);

impl UserData for Mpz {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        // Methods are the `mpz` table's functions, so `z:add(b)` is `mpz.add(z, b)`.
        fields.add_meta_field_with("__index", |lua| lua.named_registry_value::<Table>(REGISTRY_KEY));
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| Ok(to_radix(&this.0, 10)));
    }
}

fn error(message: impl Into<String>) -> mlua::Error {
    mlua::Error::runtime(message.into())
}

fn over_limit(z: &BigInt) -> bool {
    z.bits() > LIMIT_BITS
}

fn limited(z: BigInt, what: &str) -> mlua::Result<BigInt> {
    if over_limit(&z) { Err(error(format!("{what} overflow"))) } else { Ok(z) }
}

/// Argument `n` (from 1) as an `mpz`.
fn arg(args: &[Value], n: usize) -> mlua::Result<&AnyUserData> {
    match args.get(n - 1) {
        Some(Value::UserData(ud)) if ud.is::<Mpz>() => Ok(ud),
        other => Err(error(format!(
            "bad argument #{n} (_gmp_zmt expected, got {})",
            other.map_or("no value", Value::type_name)
        ))),
    }
}

fn value(ud: &AnyUserData) -> mlua::Result<BigInt> {
    Ok(ud.borrow::<Mpz>()?.0.clone())
}

fn store(ud: &AnyUserData, z: BigInt) -> mlua::Result<()> {
    ud.borrow_mut::<Mpz>()?.0 = z;
    Ok(())
}

/// `luaL_checkinteger`, as an `unsigned long` (`luaL_checklong` then the C cast): a number
/// truncated, or a numeric string.
fn check_ulong(lua: &Lua, args: &[Value], n: usize) -> mlua::Result<u64> {
    let v = args.get(n - 1).cloned().unwrap_or(Value::Nil);
    let i = match v {
        Value::Integer(i) => i,
        Value::Number(d) => d as i64,
        Value::String(_) => {
            lua.coerce_number(v)?.ok_or_else(|| error(format!("bad argument #{n} (number expected, got string)")))?
                as i64
        }
        other => return Err(error(format!("bad argument #{n} (number expected, got {})", other.type_name()))),
    };
    Ok(i as u64)
}

/// `luaL_optinteger(L, n, 0)` for a base.
fn opt_base(lua: &Lua, args: &[Value], n: usize) -> mlua::Result<i64> {
    match args.get(n - 1) {
        None | Some(Value::Nil) => Ok(0),
        Some(_) => Ok(check_ulong(lua, args, n)? as i64),
    }
}

/// A C double as an integer, truncated (`mpz_set_d`).
fn from_f64(d: f64) -> mlua::Result<BigInt> {
    if !d.is_finite() {
        return Err(error("mpz: invalid operation (NaN or infinity)"));
    }
    let t = d.trunc();
    if t.abs() < 9.007_199_254_740_992e15 {
        return Ok(BigInt::from(t as i64));
    }
    let bits = t.abs().to_bits();
    let exponent = ((bits >> 52) & 0x7ff) as i64 - 1075;
    let mantissa = (bits & ((1 << 52) - 1)) | (1 << 52);
    let magnitude = BigInt::from(mantissa) << exponent as usize;
    Ok(if t < 0.0 { -magnitude } else { magnitude })
}

/// An integer as a C double, truncated toward zero (`mpz_get_d`).
fn to_f64(z: &BigInt) -> f64 {
    let bits = z.bits();
    let magnitude = if bits <= 53 {
        z.magnitude().to_u64().expect("53 bits") as f64
    } else {
        let shift = bits - 53;
        let top = (z.magnitude() >> shift).to_u64().expect("53 bits") as f64;
        top * 2f64.powi(shift as i32)
    };
    if z.is_negative() { -magnitude } else { magnitude }
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// A character's digit value in GMP's tables: the first for bases up to 36 (letters of either
/// case are 10 to 35), the second above (upper case 10 to 35, lower case 36 to 61).
fn digit(c: u8, above_36: bool) -> u32 {
    match c {
        b'0'..=b'9' => u32::from(c - b'0'),
        b'A'..=b'Z' => u32::from(c - b'A') + 10,
        b'a'..=b'z' if above_36 => u32::from(c - b'a') + 36,
        b'a'..=b'z' => u32::from(c - b'a') + 10,
        _ => u32::MAX,
    }
}

/// GMP's `mpz_set_str`: `base` is 0 or 2 to 62. `None` where GMP returns -1.
pub(crate) fn parse(text: &[u8], base: u32) -> Option<BigInt> {
    let s = &text[..text.iter().position(|&b| b == 0).unwrap_or(text.len())];
    let above_36 = base > 36;
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut base = base;
    let mut i = 0;
    let mut c = at(i);
    i += 1;
    while is_space(c) {
        c = at(i);
        i += 1;
    }
    let negative = c == b'-';
    if negative {
        c = at(i);
        i += 1;
    }
    if digit(c, above_36) >= if base == 0 { 10 } else { base } {
        return None;
    }
    if base == 0 {
        base = 10;
        if c == b'0' {
            base = 8;
            c = at(i);
            i += 1;
            if c == b'x' || c == b'X' {
                base = 16;
                c = at(i);
                i += 1;
            } else if c == b'b' || c == b'B' {
                base = 2;
                c = at(i);
                i += 1;
            }
        }
    }
    while c == b'0' || is_space(c) {
        c = at(i);
        i += 1;
    }
    if c == 0 {
        return Some(BigInt::zero());
    }
    let mut digits = Vec::with_capacity(s.len() + 1 - i);
    for &ch in &s[i - 1..] {
        if is_space(ch) {
            continue;
        }
        let d = digit(ch, above_36);
        if d >= base {
            return None;
        }
        digits.push(d as u8);
    }
    let magnitude = BigUint::from_radix_be(&digits, base)?;
    Some(BigInt::from_biguint(if negative { Sign::Minus } else { Sign::Plus }, magnitude))
}

/// `mpz_get_str` for a base of 2 to 62: lower-case letters up to base 36, `0-9A-Za-z` above.
pub(crate) fn to_radix(z: &BigInt, base: u32) -> String {
    const LOWER: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    const MIXED: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let table = if base <= 36 { LOWER } else { MIXED };
    let mut out = String::new();
    if z.is_negative() {
        out.push('-');
    }
    for d in z.magnitude().to_radix_be(base) {
        out.push(table[d as usize] as char);
    }
    out
}

/// `_gmp_zsetto`: the value argument `n` gives, and its base after it for a string.
fn set_value(lua: &Lua, args: &[Value], n: usize) -> mlua::Result<BigInt> {
    let z = match args.get(n - 1) {
        Some(Value::String(s)) => {
            let base = opt_base(lua, args, n + 1)?;
            let base = if (2..=62).contains(&base) { base as u32 } else { 0 };
            parse(&s.as_bytes(), base).ok_or_else(|| error("_gmp_zsetto() failed"))?
        }
        Some(Value::Integer(i)) => BigInt::from(*i),
        Some(Value::Number(d)) => from_f64(*d)?,
        Some(Value::Nil) => BigInt::zero(),
        _ => value(arg(args, n)?)?,
    };
    limited(z, "_gmp_zsetto()")
}

/// GMP's comparison of an integer with a double, as a sign.
fn cmp_f64(z: &BigInt, d: f64) -> mlua::Result<Ordering> {
    if d.is_nan() {
        return Err(error("mpz: invalid operation (NaN)"));
    }
    if d.is_infinite() {
        return Ok(if d > 0.0 { Ordering::Less } else { Ordering::Greater });
    }
    let floor = d.floor();
    let below = from_f64(floor)?;
    Ok(match z.cmp(&below) {
        // Not an integer: z can't equal it, and is above it when above its floor.
        Ordering::Equal if floor != d => Ordering::Less,
        o => o,
    })
}

fn sign(o: Ordering) -> i64 {
    match o {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

/// `a op= b`, checked against the bound if `checked`.
fn binary(
    args: &[Value],
    what: &'static str,
    checked: bool,
    op: impl Fn(&BigInt, &BigInt) -> mlua::Result<BigInt>,
) -> mlua::Result<AnyUserData> {
    let a = arg(args, 1)?;
    let b = value(arg(args, 2)?)?;
    let z = op(&value(a)?, &b)?;
    store(a, if checked { limited(z, what)? } else { z })?;
    Ok(a.clone())
}

fn number(n: i64) -> mlua::Result<Value> {
    Ok(Value::Number(n as f64))
}

/// A division's result from its dividend and divisor.
type Division = fn(&BigInt, &BigInt) -> BigInt;

fn nonzero(b: &BigInt, what: &str) -> mlua::Result<()> {
    if b.is_zero() { Err(error(format!("{what} zero divisor"))) } else { Ok(()) }
}

/// Installs `mpz` as a global (the table the userdata's methods come from, `__index` itself).
pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let t = lua.create_table()?;
    lua.set_named_registry_value(REGISTRY_KEY, &t)?;
    let f = |func: fn(&Lua, &[Value]) -> mlua::Result<Value>| {
        lua.create_function(move |lua, args: Variadic<Value>| func(lua, &args))
    };

    t.set(
        "new",
        f(|lua, a| {
            let z = set_value(lua, a, 1)?;
            Ok(Value::UserData(lua.create_userdata(Mpz(z))?))
        })?,
    )?;
    t.set(
        "set",
        f(|lua, a| {
            let z = arg(a, 1)?.clone();
            let v = set_value(lua, a, 2)?;
            store(&z, v)?;
            Ok(Value::UserData(z))
        })?,
    )?;
    let str_fn = f(|lua, a| {
        let z = value(arg(a, 1)?)?;
        let base = opt_base(lua, a, 2)?;
        let base = if (2..=62).contains(&base) { base as u32 } else { 10 };
        Ok(Value::String(lua.create_string(to_radix(&z, base))?))
    })?;
    t.set("str", str_fn.clone())?;
    t.set("__tostring", str_fn)?;
    t.set("num", f(|_, a| Ok(Value::Number(to_f64(&value(arg(a, 1)?)?))))?)?;
    t.set("add", f(|_, a| Ok(Value::UserData(binary(a, "gmp_zadd()", true, |x, y| Ok(x + y))?)))?)?;
    t.set("sub", f(|_, a| Ok(Value::UserData(binary(a, "gmp_zsub()", true, |x, y| Ok(x - y))?)))?)?;
    t.set("mul", f(|_, a| Ok(Value::UserData(binary(a, "gmp_zmul()", true, |x, y| Ok(x * y))?)))?)?;
    t.set(
        "neg",
        f(|_, a| {
            let z = arg(a, 1)?;
            store(z, -value(z)?)?;
            Ok(Value::UserData(z.clone()))
        })?,
    )?;
    t.set(
        "abs",
        f(|_, a| {
            let z = arg(a, 1)?;
            store(z, value(z)?.abs())?;
            Ok(Value::UserData(z.clone()))
        })?,
    )?;
    t.set("sgn", f(|_, a| number(sign(value(arg(a, 1)?)?.cmp(&BigInt::zero()))))?)?;
    t.set("odd", f(|_, a| number(i64::from(value(arg(a, 1)?)?.magnitude().bit(0))))?)?;
    t.set("even", f(|_, a| number(i64::from(!value(arg(a, 1)?)?.magnitude().bit(0))))?)?;
    for (name, what, subtract) in [("addmul", "gmp_zaddmul()", false), ("submul", "gmp_zsubmul()", true)] {
        t.set(
            name,
            lua.create_function(move |_, args: Variadic<Value>| {
                let z = arg(&args, 1)?;
                let product = value(arg(&args, 2)?)? * value(arg(&args, 3)?)?;
                let v = value(z)?;
                store(z, limited(if subtract { v - product } else { v + product }, what)?)?;
                Ok(Value::UserData(z.clone()))
            })?,
        )?;
    }
    let division: [(&str, &str, Division); 9] = [
        ("div", "gmp_zdivtq()", |a, b| a / b),
        ("rem", "gmp_zdivtr()", |a, b| a % b),
        ("divtq", "gmp_zdivtq()", |a, b| a / b),
        ("divtr", "gmp_zdivtr()", |a, b| a % b),
        ("divfq", "gmp_zdivfq()", |a, b| a.div_floor(b)),
        ("divfr", "gmp_zdivfr()", |a, b| a.mod_floor(b)),
        ("divcq", "gmp_zdivcq()", |a, b| -((-a).div_floor(b))),
        ("divcr", "gmp_zdivcr()", |a, b| a - b * -((-a).div_floor(b))),
        ("mod", "gmp_zmod()", |a, b| a.mod_floor(&b.abs())),
    ];
    for (name, what, op) in division {
        t.set(
            name,
            lua.create_function(move |_, args: Variadic<Value>| {
                let r = binary(&args, what, false, |x, y| {
                    nonzero(y, what)?;
                    Ok(op(x, y))
                })?;
                Ok(Value::UserData(r))
            })?,
        )?;
    }
    for (name, absolute) in [("cmp", false), ("cmpabs", true)] {
        t.set(
            name,
            lua.create_function(move |_, args: Variadic<Value>| {
                let a = value(arg(&args, 1)?)?;
                let a = if absolute { a.abs() } else { a };
                let o = match args.get(1) {
                    Some(Value::Integer(i)) => {
                        let b = BigInt::from(*i);
                        a.cmp(&if absolute { b.abs() } else { b })
                    }
                    Some(Value::Number(d)) => cmp_f64(&a, if absolute { d.abs() } else { *d })?,
                    _ => {
                        let b = value(arg(&args, 2)?)?;
                        a.cmp(&if absolute { b.abs() } else { b })
                    }
                };
                Ok(Value::Number(sign(o) as f64))
            })?,
        )?;
    }
    t.set("band", f(|_, a| Ok(Value::UserData(binary(a, "gmp_zand()", true, |x, y| Ok(x & y))?)))?)?;
    t.set("bor", f(|_, a| Ok(Value::UserData(binary(a, "gmp_zor()", true, |x, y| Ok(x | y))?)))?)?;
    t.set("bxor", f(|_, a| Ok(Value::UserData(binary(a, "gmp_zxor()", true, |x, y| Ok(x ^ y))?)))?)?;
    // `a = ~b`, as GMP's `mpz_com(a, b)`.
    t.set("bcom", f(|_, a| Ok(Value::UserData(binary(a, "gmp_zcom()", true, |_, y| Ok(!y.clone()))?)))?)?;
    t.set(
        "lshift",
        f(|lua, a| {
            let z = arg(a, 1)?;
            let n = check_ulong(lua, a, 2)?;
            if n >= LIMIT_BITS {
                return Err(error("gmp_zlshift() limited"));
            }
            store(z, limited(value(z)? << n as usize, "gmp_zlshift()")?)?;
            Ok(Value::UserData(z.clone()))
        })?,
    )?;
    t.set(
        "rshift",
        f(|lua, a| {
            let z = arg(a, 1)?;
            let n = check_ulong(lua, a, 2)?;
            let v = value(z)?;
            // Truncating toward zero (`mpz_tdiv_q_2exp`), unlike an arithmetic shift.
            let shifted = if n >= v.bits() { BigUint::zero() } else { v.magnitude() >> n as usize };
            store(z, BigInt::from_biguint(v.sign(), shifted))?;
            Ok(Value::UserData(z.clone()))
        })?,
    )?;
    t.set(
        "bset",
        f(|lua, a| {
            let z = arg(a, 1)?;
            let n = check_ulong(lua, a, 2)?;
            if n >= LIMIT_BITS {
                return Err(error("gmp_zbset() limited"));
            }
            let mut v = value(z)?;
            v.set_bit(n, true);
            store(z, limited(v, "gmp_zbset()")?)?;
            Ok(Value::UserData(z.clone()))
        })?,
    )?;
    t.set(
        "bclr",
        f(|lua, a| {
            let z = arg(a, 1)?;
            let n = check_ulong(lua, a, 2)?;
            let mut v = value(z)?;
            if v.is_negative() && n > MAX_BIT_INDEX {
                return Err(error("gmp_zbclr() bit index too large for a negative number"));
            }
            if v.is_negative() || n < v.bits() {
                v.set_bit(n, false);
            }
            store(z, v)?;
            Ok(Value::UserData(z.clone()))
        })?,
    )?;
    t.set(
        "btst",
        f(|lua, a| {
            let v = value(arg(a, 1)?)?;
            let n = check_ulong(lua, a, 2)?;
            // Two's complement: a negative number's bits above its length are ones.
            Ok(Value::Boolean(v.bit(n)))
        })?,
    )?;
    t.set(
        "swap",
        f(|_, a| {
            let (x, y) = (arg(a, 1)?, arg(a, 2)?);
            let (vx, vy) = (value(x)?, value(y)?);
            store(x, vy)?;
            store(y, vx)?;
            Ok(Value::UserData(x.clone()))
        })?,
    )?;
    t.set("__index", &t)?;
    lua.globals().raw_set("mpz", t)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use num_traits::One;

    use super::*;

    #[test]
    fn strings_parse_as_gmp_reads_them() {
        let p = |s: &str, b| parse(s.as_bytes(), b).map(|z| z.to_string());
        assert_eq!(p("12345", 10).as_deref(), Some("12345"));
        assert_eq!(p("  -0x1F", 0).as_deref(), Some("-31"));
        assert_eq!(p("0b101", 0).as_deref(), Some("5"));
        assert_eq!(p("017", 0).as_deref(), Some("15"));
        assert_eq!(p("018", 0), None);
        assert_eq!(p("1 000 000", 10).as_deref(), Some("1000000"));
        assert_eq!(p("12\0garbage", 10).as_deref(), Some("12"));
        assert_eq!(p("0x", 0).as_deref(), Some("0"));
        assert_eq!(p("-0", 10).as_deref(), Some("0"));
        assert_eq!(p("", 10), None);
        assert_eq!(p("-", 10), None);
        assert_eq!(p("12a", 10), None);
        assert_eq!(p("ff", 16).as_deref(), Some("255"));
        assert_eq!(p("FF", 16).as_deref(), Some("255"));
        // Above base 36, case matters.
        assert_eq!(p("a", 62).as_deref(), Some("36"));
        assert_eq!(p("A", 62).as_deref(), Some("10"));
    }

    #[test]
    fn radix_output_follows_gmp() {
        let z = BigInt::from(-255);
        assert_eq!(to_radix(&z, 16), "-ff");
        assert_eq!(to_radix(&BigInt::from(36), 62), "a");
        assert_eq!(to_radix(&BigInt::zero(), 10), "0");
    }

    #[test]
    fn doubles_convert_by_truncation() {
        assert_eq!(from_f64(-3.9).unwrap(), BigInt::from(-3));
        assert_eq!(from_f64(1e20).unwrap().to_string(), "100000000000000000000");
        assert!(from_f64(f64::NAN).is_err());
        assert_eq!(to_f64(&BigInt::from(7)), 7.0);
        // 2^60 + 1 truncates to 2^60 (not rounds).
        let z = (BigInt::one() << 60usize) + 1;
        assert_eq!(to_f64(&z), 2f64.powi(60));
        let z = (BigInt::one() << 54usize) - 1;
        assert_eq!(to_f64(&z), 2f64.powi(54) - 2.0);
    }

    #[test]
    fn comparison_with_doubles_is_exact() {
        let z = BigInt::from(5);
        assert_eq!(cmp_f64(&z, 5.0).unwrap(), Ordering::Equal);
        assert_eq!(cmp_f64(&z, 5.5).unwrap(), Ordering::Less);
        assert_eq!(cmp_f64(&z, 4.5).unwrap(), Ordering::Greater);
        assert_eq!(cmp_f64(&BigInt::from(-5), -4.5).unwrap(), Ordering::Less);
        assert_eq!(cmp_f64(&z, f64::INFINITY).unwrap(), Ordering::Less);
    }
}
