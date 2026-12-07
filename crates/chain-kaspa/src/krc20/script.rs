//! Finding KRC-20 operations in transaction inputs, as Kasplex's node does (its
//! `explorer/script.go`, the rules in force since DAA score 408,300,500), ported from go-krc20d
//! (github.com/kasplex/go-krc20d, 6d21c86); Copyright (c) 2024 Kasplex, MIT license.
//!
//! An operation is revealed by spending a P2SH output whose redeem script is a key's (or a
//! multisig's) signature check followed by the envelope `OP_0 OP_IF "kasplex" … OP_0 <json>
//! OP_ENDIF`. Kasplex reads scripts as lower-case hex, and so does this port, step for step: a
//! push is an opcode up to 75 bytes, `OP_PUSHDATA1` or `OP_PUSHDATA2` (lengths in hex digits,
//! twice the bytes).

use alloy_primitives::hex;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};

use super::address::{Prefix, multisig_script};

/// Parses up to `n` hex digits at `i` as a number (Go's `strconv.ParseInt(.., 16, 32)`; the
/// digits are always hex here).
fn hex_num(s: &str, from: usize, to: usize) -> i64 {
    i64::from_str_radix(&s[from..to], 16).unwrap_or(0)
}

/// `_lGetScript`: a push at `i`: its length in hex digits and where its data starts.
pub(crate) fn push(s: &str, i: usize) -> Option<(usize, usize)> {
    if s.len() < i + 2 {
        return None;
    }
    let op = &s[i..i + 2];
    let mut at = i + 2;
    let len = match op {
        "4c" => {
            if s.len() < at + 2 {
                return None;
            }
            let n = hex_num(s, at, at + 2);
            at += 2;
            n
        }
        "4d" => {
            if s.len() < at + 4 {
                return None;
            }
            let le = format!("{}{}", &s[at + 2..at + 4], &s[at..at + 2]);
            at += 4;
            i64::from_str_radix(&le, 16).unwrap_or(0)
        }
        _ => {
            let n = hex_num(s, i, i + 2);
            if !(0..=75).contains(&n) {
                return None;
            }
            n
        }
    };
    Some((len as usize * 2, at))
}

/// `_nGetScript`: `OP_1` to `OP_16` at `i`, as its number.
fn small_number(s: &str, i: usize) -> Option<(i64, usize)> {
    if s.len() < i + 2 {
        return None;
    }
    let n = hex_num(s, i, i + 2);
    (81..=96).contains(&n).then_some((n - 80, i + 2))
}

/// `_dGetLastScriptRange`: in a signature script of pushes only (at most 16), the last push,
/// which must end the script and hold at least 47 bytes (a redeem script): where its opcode
/// is, where its data starts, and its length in hex digits.
pub(crate) fn last_push(s: &str) -> Option<(usize, usize, usize)> {
    let mut i = 0;
    for _ in 0..16 {
        let op_at = i;
        let (len, at) = push(s, i)?;
        if s.len() < at + len {
            return None;
        }
        if s.len() == at + len {
            return (len >= 94).then_some((op_at, at, len));
        }
        i = at + len;
    }
    None
}

/// What `parseScriptInputScriptSig` reads from a P2SH signature script: the signing key (or
/// the multisig script's hash), the redeem script's signature check as hex, whether it is a
/// multisig, and where the check ends in the script.
pub(crate) struct Signer {
    pub key: String,
    pub check_script: String,
    pub multisig: bool,
    pub end: usize,
}

/// `parseScriptInputScriptSig`.
pub(crate) fn signer(script: &str) -> Option<Signer> {
    let s = script.to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let (unlock_end, mut n, _) = last_push(&s)?;
    // The pushes before the redeem script: the signatures.
    let mut signatures = Vec::new();
    let mut i = 0;
    while i < unlock_end {
        let (len, at) = push(&s, i)?;
        if at + len > unlock_end {
            return None;
        }
        signatures.push(len);
        i = at + len;
    }
    if i != unlock_end {
        return None;
    }
    let len_script = s.len();
    let mut multisig = false;
    let mut m = 0;
    if let Some((mm, next)) = small_number(&s, n) {
        if !(1..16).contains(&mm) {
            return None;
        }
        multisig = true;
        m = mm;
        n = next;
    }
    let (key, check_script);
    if !multisig {
        let (len, at) = push(&s, n)?;
        n = at;
        let sig_op = if len_script > n + len + 2 { &s[n + len..n + len + 2] } else { "" };
        if len == 64 && sig_op == "ac" {
            key = s[n..n + 64].to_owned();
            n += 66;
            check_script = format!("20{key}{sig_op}");
        } else if len == 66 && sig_op == "ab" {
            key = s[n..n + 66].to_owned();
            n += 68;
            check_script = format!("21{key}{sig_op}");
        } else {
            return None;
        }
        if signatures.len() != 1 || signatures[0] == 0 {
            return None;
        }
    } else {
        let mut keys: Vec<String> = Vec::new();
        let mut key_len = 0;
        let mut total = 0;
        for _ in 0..16 {
            match push(&s, n) {
                None => {
                    let (nn, next) = small_number(&s, n)?;
                    if keys.len() as i64 != nn || nn < m || nn <= 0 || nn > 15 {
                        return None;
                    }
                    n = next;
                    total = nn;
                    break;
                }
                Some((len, at)) => {
                    n = at;
                    if len != 64 && len != 66 {
                        return None;
                    }
                    if len_script < n + len {
                        return None;
                    }
                    if key_len == 0 {
                        key_len = len;
                    } else if key_len != len {
                        return None;
                    }
                    keys.push(s[n..n + len].to_owned());
                    n += len;
                }
            }
        }
        if len_script < n + 2 {
            return None;
        }
        let check = &s[n..n + 2];
        n += 2;
        if !((check == "a9" && key_len == 66) || (check == "ae" && key_len == 64)) {
            return None;
        }
        let (hash, script) = multisig_script(m, &keys, total);
        if hash.is_empty() || script.is_empty() {
            return None;
        }
        if signatures.len() as i64 != m || signatures.contains(&0) {
            return None;
        }
        key = hash;
        check_script = script;
    }
    Some(Signer { key, check_script, multisig, end: n })
}

/// An operation an input reveals: its sender's address, its JSON, its extra parameter (if any:
/// `p1`, `p3`, … `p15` and the data), and the redeem script's signature check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Revealed {
    pub from: String,
    pub json: Vec<u8>,
    pub param: Option<(String, Vec<u8>)>,
    pub check_script: String,
}

/// `parseScriptInput`.
pub(crate) fn reveal(script: &str, prefix: Prefix) -> Option<Revealed> {
    let s = script.to_ascii_lowercase();
    let len_script = s.len();
    if len_script <= 138 {
        return None;
    }
    let signer = signer(&s)?;
    if signer.key.is_empty() {
        return None;
    }
    let mut n = signer.end;
    if len_script < n + 22 {
        return None;
    }
    if &s[n..n + 6] != "006307" {
        return None;
    }
    n += 6;
    let tag = hex::decode(&s[n..n + 14]).unwrap_or_default();
    n += 14;
    if !tag.eq_ignore_ascii_case(b"kasplex") {
        return None;
    }
    // `_pGet`: a push's data, or empty for a zero-length one.
    let param = |at: usize| -> Option<(Vec<u8>, usize)> {
        let (len, data) = push(&s, at)?;
        if len_script < data + len {
            return None;
        }
        if len == 0 {
            return Some((Vec::new(), data));
        }
        Some((hex::decode(&s[data..data + len]).unwrap_or_default(), data + len))
    };
    let (mut json, mut extra) = (Vec::new(), None);
    let mut ended = false;
    for _ in 0..2 {
        if len_script < n + 2 {
            return None;
        }
        let op = &s[n..n + 2];
        if op == "68" {
            n += 2;
            ended = true;
            break;
        }
        n += 2;
        if op == "00" {
            let (data, next) = param(n)?;
            json = data;
            n = next;
        } else {
            let name = match op {
                "51" => "p1",
                "53" => "p3",
                "55" => "p5",
                "57" => "p7",
                "59" => "p9",
                "5b" => "p11",
                "5d" => "p13",
                "5f" => "p15",
                _ => return None,
            };
            let (data, next) = param(n)?;
            extra = Some((name.to_owned(), data));
            n = next;
        }
    }
    if !ended {
        if len_script < n + 2 || &s[n..n + 2] != "68" {
            return None;
        }
        n += 2;
    }
    if json.is_empty() {
        return None;
    }
    if n < len_script && !flat_optional_if(&s, n) {
        return None;
    }
    let from = if signer.multisig { prefix.script_hash_address(&signer.key) } else { prefix.key_address(&signer.key) };
    Some(Revealed { from, json, param: extra, check_script: signer.check_script })
}

/// `_isFlatOptionalIf`: what follows the envelope may only be one more `OP_0 OP_IF … OP_ENDIF`
/// with no conditionals inside, ending the script.
fn flat_optional_if(s: &str, mut i: usize) -> bool {
    if s.len() < i + 6 || &s[i..i + 4] != "0063" {
        return false;
    }
    i += 4;
    while i < s.len() {
        if i + 2 > s.len() {
            return false;
        }
        match &s[i..i + 2] {
            "63" | "64" | "67" => return false,
            "68" => return i + 2 == s.len(),
            _ => {}
        }
        match push(s, i) {
            Some((len, at)) => {
                if at + len > s.len() {
                    return false;
                }
                i = at + len;
            }
            None => i += 2,
        }
    }
    false
}

/// `_isBoundP2SHRedeem`: whether an input spends a P2SH output (`spk_hex`, version 0) with the
/// redeem script its signature script ends with.
pub(crate) fn bound_p2sh(signature_script: &str, spk_version: u16, spk_hex: &str) -> bool {
    if spk_version != 0 {
        return false;
    }
    let spk = spk_hex.to_ascii_lowercase();
    if spk.len() != 70 || &spk[..4] != "aa20" || &spk[68..70] != "87" {
        return false;
    }
    let s = signature_script.to_ascii_lowercase();
    let Some((_, at, len)) = last_push(&s) else { return false };
    if at + len > s.len() {
        return false;
    }
    let Ok(redeem) = hex::decode(&s[at..at + len]) else { return false };
    spk[4..68] == hex::encode(Blake2b::<U32>::digest(&redeem))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAINNET: Prefix = Prefix { testnet: false };
    /// The transfer at op score 6015327930000 (transaction 33f3f1f7…): its one input's
    /// signature script, and the P2SH output it spends.
    const SIG: &str = "41d4245fd17fad027169b84b7e051fb1997ce572d806debf7a60fa8dbf7e0faad77451087a211dc58099594d4fb1cd2f041b8dab77ba0be82531222bbbe892de94014d1401203e11c523e2d4df6b3a124f997c01b58d14e73bf183a0b5b45da62dcbe7a615b0ac0063076b6173706c6578514c50b90003617602616200616478436b617370613a71716c707233667275743264373665367a6638656a6c71706b6b78336665656d3778703670646435746b6e7a6d6a6c383563326d716e637a766d6c7033004c917b2270223a226b72632d3230222c226f70223a227472616e73666572222c227469636b223a224e4143484f222c22616d74223a2232343731353230303030303030303030222c22746f223a226b617370613a717266356d77327275306176336467666d6b6876683068657473386b383477786361717172336a7639776466367374343468306378716c347379787438227d68";
    const SPK: &str = "aa20934bd9fc335ddc7eed3c1a65b3bb57449ebea109b8a3361204609a46ed381be587";

    #[test]
    fn a_reveal_names_its_sender_and_operation() {
        assert!(bound_p2sh(SIG, 0, SPK));
        assert!(!bound_p2sh(SIG, 1, SPK));
        assert!(!bound_p2sh(SIG, 0, &SPK.replace("aa20934b", "aa20934c")));
        let r = reveal(SIG, MAINNET).unwrap();
        assert_eq!(r.from, "kaspa:qqlpr3frut2d76e6zf8ejlqpkkx3feem7xp6pdd5tknzmjl85c2mqnczvmlp3");
        assert_eq!(
            String::from_utf8(r.json).unwrap(),
            r#"{"p":"krc-20","op":"transfer","tick":"NACHO","amt":"2471520000000000","to":"kaspa:qrf5mw2ru0av3dgfmkhvh0hets8k84wxcaqqr3jv9wdf6st44h0cxql4syxt8"}"#
        );
        let (name, _) = r.param.unwrap();
        assert_eq!(name, "p1");
        assert_eq!(r.check_script, "203e11c523e2d4df6b3a124f997c01b58d14e73bf183a0b5b45da62dcbe7a615b0ac");
    }

    #[test]
    fn anything_else_is_not_a_reveal() {
        assert!(reveal(&SIG[..200], MAINNET).is_none());
        assert!(reveal(&SIG.replace("6b6173706c6578", "6b6173706c6579"), MAINNET).is_none());
        assert!(reveal("", MAINNET).is_none());
        assert!(signer("51").is_none());
    }
}
