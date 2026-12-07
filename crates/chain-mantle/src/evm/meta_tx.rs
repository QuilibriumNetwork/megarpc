//! Mantle's meta transactions, before Everest (Mantle's op-geth v1.6.4 `core/types/meta_transaction.go`
//! and `core/state_transition.go`, LGPL, ported): an EIP-1559 transaction whose data starts with
//! [`PREFIX`] carries, RLP-encoded after it, an expiry height, a sponsor percent (1–100), the real
//! payload, and a gas fee sponsor's signature over the transaction's fields with the payload. The
//! sponsor pays that percent of the gas (the purchase and the refund split alike); the payload is
//! what runs.
//!
//! Versions: V1 signs the fields alone; V2 (mainnet from genesis, Mantle Sepolia from 2024-07-10)
//! adds the sender; V3 (Mantle Sepolia with V2; mainnet from Everest, when meta transactions stop)
//! takes the intrinsic gas over the whole data rather than the payload, refuses a sponsor that is
//! the sender, and logs `MetaTxSponsor(sponsor, sender, amount)` from the legacy MNT contract with
//! what the sponsor paid in the end. From Everest a prefixed EIP-1559 transaction is invalid.

use alloy_consensus::TxEip1559;
use alloy_primitives::{Address, B256, Bytes, U256, b256, hex, keccak256};
use alloy_rlp::{BufMut, Encodable, Header, RlpDecodable};

/// The data prefix that marks a meta transaction (`MantleMetaTxPrefix`, left-padded to 32 bytes).
pub const PREFIX: [u8; 32] = hex!("00000000000000000000000000004D616E746C654D6574615478507265666978");

/// The legacy MNT predeploy, which V3's `MetaTxSponsor` log comes from.
pub const LEGACY_MNT: Address = alloy_primitives::address!("0xdEAddEaDdeadDEadDEADDEAddEADDEAddead0000");

/// `keccak256("MetaTxSponsor(address,address,uint256)")`.
pub const SPONSOR_EVENT: B256 = b256!("e57e5af44e0b977ac446043abcb6b8958c04a1004c91d7342e2870761b21af95");

/// secp256k1's order and half of it (EIP-2's high-s rule).
const SECP256K1_N: U256 =
    alloy_primitives::uint!(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141_U256);
const SECP256K1_HALF_N: U256 =
    alloy_primitives::uint!(0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0_U256);

/// Why a meta transaction is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MetaTxError {
    #[error("meta transaction parameters don't decode")]
    Decode,
    #[error("invalid sponsor percent, expected range (0, 100]")]
    InvalidSponsorPercent,
    #[error("invalid gas fee sponsor signature")]
    InvalidSponsorSig,
    #[error("gas fee sponsor address is mismatch with signature")]
    SponsorMismatch,
    #[error("sponsor must not equal to tx sender")]
    SponsorIsSender,
    #[error("expired meta transaction")]
    Expired,
    #[error("meta tx is disabled")]
    Disabled,
    #[error("gas fee sponsor {sponsor} has {have}, needs {want}")]
    SponsorFunds { sponsor: Address, have: U256, want: U256 },
}

/// A meta transaction's parameters, as RLP after [`PREFIX`].
#[derive(Debug, Clone, PartialEq, Eq, RlpDecodable)]
pub struct MetaTxParams {
    pub expire_height: u64,
    pub sponsor_percent: u64,
    pub payload: Bytes,
    pub gas_fee_sponsor: Address,
    pub v: U256,
    pub r: U256,
    pub s: U256,
}

/// Whether `input` is a meta transaction's (longer than the prefix and starting with it).
pub fn has_prefix(input: &[u8]) -> bool {
    input.len() > PREFIX.len() && input[..PREFIX.len()] == PREFIX
}

/// The parameters in `input`, if it's a meta transaction's (the whole rest must decode).
pub fn decode(input: &[u8]) -> Result<Option<MetaTxParams>, MetaTxError> {
    if !has_prefix(input) {
        return Ok(None);
    }
    let mut rest = &input[PREFIX.len()..];
    let params = <MetaTxParams as alloy_rlp::Decodable>::decode(&mut rest).map_err(|_| MetaTxError::Decode)?;
    if !rest.is_empty() {
        return Err(MetaTxError::Decode);
    }
    if params.sponsor_percent == 0 || params.sponsor_percent > 100 {
        return Err(MetaTxError::InvalidSponsorPercent);
    }
    Ok(Some(params))
}

/// The hash the sponsor signs: the RLP of the transaction's fields with the payload, the expiry
/// and the percent; from V2 with the sender first.
pub fn sign_hash(tx: &TxEip1559, sender: Option<Address>, params: &MetaTxParams) -> B256 {
    let to = tx.to.to().copied();
    let fields_len = sender.map_or(0, |s| s.length())
        + U256::from(tx.chain_id).length()
        + tx.nonce.length()
        + U256::from(tx.max_priority_fee_per_gas).length()
        + U256::from(tx.max_fee_per_gas).length()
        + tx.gas_limit.length()
        + to.map_or(1, |a| a.length())
        + tx.value.length()
        + params.payload.length()
        + tx.access_list.length()
        + params.expire_height.length()
        + params.sponsor_percent.length();
    let mut out = Vec::with_capacity(fields_len + 4);
    Header { list: true, payload_length: fields_len }.encode(&mut out);
    if let Some(sender) = sender {
        sender.encode(&mut out);
    }
    U256::from(tx.chain_id).encode(&mut out);
    tx.nonce.encode(&mut out);
    U256::from(tx.max_priority_fee_per_gas).encode(&mut out);
    U256::from(tx.max_fee_per_gas).encode(&mut out);
    tx.gas_limit.encode(&mut out);
    match to {
        Some(to) => to.encode(&mut out),
        // (`rlp:"nil"`: an empty string)
        None => out.put_u8(alloy_rlp::EMPTY_STRING_CODE),
    }
    tx.value.encode(&mut out);
    params.payload.encode(&mut out);
    tx.access_list.encode(&mut out);
    params.expire_height.encode(&mut out);
    params.sponsor_percent.encode(&mut out);
    keccak256(&out)
}

/// The sponsor's signature recovered (geth's `recoverPlain` with EIP-2's rules: `v` 27 or 28,
/// `r` and `s` in range, `s` at most half the order).
fn recover(hash: B256, params: &MetaTxParams) -> Result<Address, MetaTxError> {
    let v = params.v.checked_sub(U256::from(27)).filter(|v| *v <= U256::from(1)).ok_or(MetaTxError::InvalidSponsorSig)?;
    let (r, s) = (params.r, params.s);
    if r.is_zero() || s.is_zero() || r >= SECP256K1_N || s > SECP256K1_HALF_N {
        return Err(MetaTxError::InvalidSponsorSig);
    }
    alloy_primitives::Signature::new(r, s, v == U256::from(1))
        .recover_address_from_prehash(&hash)
        .map_err(|_| MetaTxError::InvalidSponsorSig)
}

/// Checks a meta transaction's sponsor signature (`v2`: with the sender) and, from `v3`, that the
/// sponsor isn't the sender.
pub fn verify(tx: &TxEip1559, sender: Address, params: &MetaTxParams, v2: bool, v3: bool) -> Result<(), MetaTxError> {
    let hash = sign_hash(tx, v2.then_some(sender), params);
    if recover(hash, params)? != params.gas_fee_sponsor {
        return Err(MetaTxError::SponsorMismatch);
    }
    if v3 && sender == params.gas_fee_sponsor {
        return Err(MetaTxError::SponsorIsSender);
    }
    Ok(())
}

/// `amount` split into the sponsor's percent (rounded down) and the rest.
pub fn split(percent: u64, amount: U256) -> (U256, U256) {
    let sponsor = amount.saturating_mul(U256::from(percent)) / U256::from(100);
    (sponsor, amount - sponsor)
}

/// What a running meta transaction's settlement needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetaSettlement {
    pub sponsor: Address,
    pub percent: u64,
    pub v3: bool,
    /// The sponsor's share of the gas bought.
    pub sponsor_paid: U256,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{TxKind, address};
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;

    /// op-geth's test keys (`meta_transaction_test.go`).
    fn user() -> PrivateKeySigner {
        "eef77acb6c6a6eebc5b363a475ac583ec7eccdb42b6481424c60f59aa326547f".parse().unwrap()
    }
    fn sponsor_key(n: u8) -> PrivateKeySigner {
        match n {
            1 => "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291".parse().unwrap(),
            _ => "0288ef00023598499cb6c940146d050d2b1fb914198c327f76aad590bead68b6".parse().unwrap(),
        }
    }

    fn tx(data: Bytes) -> TxEip1559 {
        TxEip1559 {
            chain_id: 5000,
            nonce: 3,
            gas_limit: 21_000_000,
            max_fee_per_gas: 20_000_000,
            max_priority_fee_per_gas: 0,
            to: TxKind::Call(address!("0x00000000000000000000000000000000000000c1")),
            value: U256::from(7),
            access_list: Default::default(),
            input: data,
        }
    }

    /// Builds a meta transaction whose sponsor signs with `key` (`v2`: over the sender too).
    fn meta(key: &PrivateKeySigner, sponsor: Address, percent: u64, v2: bool) -> (TxEip1559, MetaTxParams) {
        let payload = Bytes::from_static(&hex!("a9059cbb"));
        let mut params = MetaTxParams {
            expire_height: 1_000,
            sponsor_percent: percent,
            payload,
            gas_fee_sponsor: sponsor,
            v: U256::ZERO,
            r: U256::ZERO,
            s: U256::ZERO,
        };
        let unsigned = tx(Bytes::new());
        let hash = sign_hash(&unsigned, v2.then_some(user().address()), &params);
        let sig = key.sign_hash_sync(&hash).unwrap();
        params.v = U256::from(27 + u64::from(sig.v()));
        params.r = sig.r();
        params.s = sig.s();
        let mut data = PREFIX.to_vec();
        let encoded = alloy_rlp::encode(alloy_rlp_list(&params));
        data.extend_from_slice(&encoded);
        (tx(data.into()), params)
    }

    /// The parameters' RLP (geth's struct encoding, the order of [`MetaTxParams`]).
    fn alloy_rlp_list(p: &MetaTxParams) -> RlpList {
        RlpList(p.clone())
    }
    struct RlpList(MetaTxParams);
    impl Encodable for RlpList {
        fn encode(&self, out: &mut dyn BufMut) {
            let p = &self.0;
            let len = p.expire_height.length()
                + p.sponsor_percent.length()
                + p.payload.length()
                + p.gas_fee_sponsor.length()
                + p.v.length()
                + p.r.length()
                + p.s.length();
            Header { list: true, payload_length: len }.encode(out);
            p.expire_height.encode(out);
            p.sponsor_percent.encode(out);
            p.payload.encode(out);
            p.gas_fee_sponsor.encode(out);
            p.v.encode(out);
            p.r.encode(out);
            p.s.encode(out);
        }
    }

    #[test]
    fn a_sponsored_transaction_decodes_and_verifies() {
        let sponsor = sponsor_key(1);
        for v2 in [false, true] {
            let (tx, params) = meta(&sponsor, sponsor.address(), 60, v2);
            let decoded = decode(&tx.input).unwrap().unwrap();
            assert_eq!(decoded, params);
            verify(&tx, user().address(), &decoded, v2, false).unwrap();
            // the other version's hash recovers someone else
            assert_eq!(verify(&tx, user().address(), &decoded, !v2, false), Err(MetaTxError::SponsorMismatch));
        }
    }

    #[test]
    fn a_wrong_sponsor_or_percent_fails() {
        // signed by sponsor 2 but naming sponsor 1
        let (tx, params) = meta(&sponsor_key(2), sponsor_key(1).address(), 50, true);
        assert_eq!(verify(&tx, user().address(), &params, true, false), Err(MetaTxError::SponsorMismatch));
        // a sponsor that is the sender, from V3
        let (tx, params) = meta(&user(), user().address(), 50, true);
        verify(&tx, user().address(), &params, true, false).unwrap();
        assert_eq!(verify(&tx, user().address(), &params, true, true), Err(MetaTxError::SponsorIsSender));
        // percents outside (0, 100]
        for percent in [0, 101] {
            let (tx, _) = meta(&sponsor_key(1), sponsor_key(1).address(), percent, true);
            assert_eq!(decode(&tx.input), Err(MetaTxError::InvalidSponsorPercent));
        }
        // ordinary data isn't a meta transaction
        assert_eq!(decode(&hex!("a9059cbb")), Ok(None));
        assert!(!has_prefix(&PREFIX));
    }

    #[test]
    fn amounts_split_by_percent() {
        // op-geth's CalculateSponsorPercentAmount: the sponsor's share rounds down
        assert_eq!(split(60, U256::from(1_001)), (U256::from(600), U256::from(401)));
        assert_eq!(split(100, U256::from(5)), (U256::from(5), U256::ZERO));
        assert_eq!(split(1, U256::from(99)), (U256::ZERO, U256::from(99)));
    }
}
