//! Bitcoin addresses and the output scripts they name: Base58Check P2PKH and P2SH, and native
//! segwit (BIP-173 bech32 for version 0, BIP-350 bech32m for versions 1 to 16).

use bech32::{FromBase32, ToBase32, Variant, u5};
use megarpc_types::ChainId;

use crate::{IdError, err};

const OP_DUP: u8 = 0x76;
const OP_HASH160: u8 = 0xa9;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_CHECKSIG: u8 = 0xac;
/// `OP_1`; `OP_n` is `OP_1 + n - 1`.
const OP_1: u8 = 0x51;

/// What a network's addresses are made of.
pub(crate) struct Network {
    hrp: &'static str,
    p2pkh: u8,
    p2sh: u8,
}

const MAINNET: Network = Network { hrp: "bc", p2pkh: 0x00, p2sh: 0x05 };
const TESTNET: Network = Network { hrp: "tb", p2pkh: 0x6f, p2sh: 0xc4 };
const REGTEST: Network = Network { hrp: "bcrt", p2pkh: 0x6f, p2sh: 0xc4 };

impl Network {
    pub(crate) fn of(chain: ChainId) -> Option<Self> {
        match chain {
            c if c == ChainId::BITCOIN => Some(MAINNET),
            c if c == ChainId::BITCOIN_TESTNET3 || c == ChainId::BITCOIN_TESTNET4 || c == ChainId::BITCOIN_SIGNET => {
                Some(TESTNET)
            }
            c if c == ChainId::BITCOIN_REGTEST => Some(REGTEST),
            _ => None,
        }
    }

    /// The output script an address names.
    pub(crate) fn script(&self, address: &str) -> Result<Vec<u8>, IdError> {
        let invalid = |why: &str| err(format!("invalid Bitcoin address {address:?}: {why}"));
        // A segwit address is at most 90 characters (BIP-173).
        if address.len() <= 90
            && let Ok((hrp, data, variant)) = bech32::decode(address)
        {
            if hrp != self.hrp {
                return Err(invalid(&format!("this network's segwit addresses start {}1", self.hrp)));
            }
            let (version, program) = data.split_first().ok_or_else(|| invalid("no witness version"))?;
            let version = version.to_u8();
            if version > 16 {
                return Err(invalid("witness versions go to 16"));
            }
            let program = Vec::<u8>::from_base32(program).map_err(|_| invalid("bad padding"))?;
            if !(2..=40).contains(&program.len()) {
                return Err(invalid("a witness program is 2 to 40 bytes"));
            }
            match (version, variant) {
                (0, Variant::Bech32) if matches!(program.len(), 20 | 32) => {}
                (0, Variant::Bech32) => return Err(invalid("a version 0 program is 20 or 32 bytes")),
                (0, Variant::Bech32m) => return Err(invalid("version 0 is bech32, not bech32m")),
                (_, Variant::Bech32) => return Err(invalid("versions 1 and up are bech32m, not bech32")),
                (_, Variant::Bech32m) => {}
            }
            let mut script = Vec::with_capacity(program.len() + 2);
            script.push(if version == 0 { 0 } else { OP_1 + version - 1 });
            script.push(program.len() as u8);
            script.extend_from_slice(&program);
            return Ok(script);
        }
        let payload = bs58::decode(address).with_check(None).into_vec().map_err(|_| invalid("not an address"))?;
        let [version, hash @ ..] = payload.as_slice() else { return Err(invalid("empty")) };
        if hash.len() != 20 {
            return Err(invalid("a legacy address holds a 20-byte hash"));
        }
        if *version == self.p2pkh {
            Ok([&[OP_DUP, OP_HASH160, 20], hash, &[OP_EQUALVERIFY, OP_CHECKSIG]].concat())
        } else if *version == self.p2sh {
            Ok([&[OP_HASH160, 20], hash, &[OP_EQUAL]].concat())
        } else {
            Err(invalid("an address of another network"))
        }
    }

    /// The address of a script, if it has one.
    pub(crate) fn address(&self, script: &[u8]) -> Option<String> {
        match script {
            [OP_DUP, OP_HASH160, 20, hash @ .., OP_EQUALVERIFY, OP_CHECKSIG] if hash.len() == 20 => {
                Some(bs58::encode([&[self.p2pkh], hash].concat()).with_check().into_string())
            }
            [OP_HASH160, 20, hash @ .., OP_EQUAL] if hash.len() == 20 => {
                Some(bs58::encode([&[self.p2sh], hash].concat()).with_check().into_string())
            }
            [op, len, program @ ..]
                if (*op == 0 || (OP_1..OP_1 + 16).contains(op)) && *len as usize == program.len() =>
            {
                let version = if *op == 0 { 0 } else { op - OP_1 + 1 };
                if !(2..=40).contains(&program.len()) || (version == 0 && !matches!(program.len(), 20 | 32)) {
                    return None;
                }
                let variant = if version == 0 { Variant::Bech32 } else { Variant::Bech32m };
                let mut data = vec![u5::try_from_u8(version).expect("at most 16")];
                data.extend(program.to_base32());
                bech32::encode(self.hrp, data, variant).ok()
            }
            _ => None,
        }
    }
}
