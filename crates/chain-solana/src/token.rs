//! The accounts megarpc's Solana holdings come from, as their programs lay them out: SPL Token
//! and Token-2022 token accounts and mints (`spl-token`'s `state.rs`; Token-2022's base layouts
//! are the same, with its extensions after an account-type byte at offset 165), Token-2022's
//! metadata extension, and Metaplex Token Metadata's `Metadata` accounts (borsh).

use hex_literal::hex;

/// `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`.
pub const TOKEN_PROGRAM: [u8; 32] = hex!("06ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a9");
/// `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`.
pub const TOKEN_2022_PROGRAM: [u8; 32] = hex!("06ddf6e1ee758fde18425dbce46ccddab61afc4d83b90d27febdf928d8a18bfc");
/// `metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s`.
pub const METADATA_PROGRAM: [u8; 32] = hex!("0b7065b1e3d17c45389d527f6b04c3cd58b86c731aa0fdb549b6d1bc03f82946");

const MINT_LEN: usize = 82;
const ACCOUNT_LEN: usize = 165;
const MULTISIG_LEN: usize = 355;
/// Token-2022's account-type byte, after the base layout padded to an account's length.
const ACCOUNT_TYPE_MINT: u8 = 1;
const ACCOUNT_TYPE_ACCOUNT: u8 = 2;
/// Token-2022's `TokenMetadata` extension.
const EXTENSION_TOKEN_METADATA: u16 = 19;

/// What a token program's account is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenState {
    Account(TokenAccount),
    Mint(Mint),
    /// A multisig, an uninitialized account, or anything else of the program's.
    Other,
}

/// An initialized token account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenAccount {
    pub mint: [u8; 32],
    pub owner: [u8; 32],
    pub amount: u64,
}

/// An initialized mint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mint {
    pub supply: u64,
    pub decimals: u8,
    /// Token-2022's metadata extension, when the mint has one.
    pub metadata: Option<Names>,
}

/// A token's display names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Names {
    pub name: String,
    pub symbol: String,
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    data.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn key_at(data: &[u8], at: usize) -> Option<[u8; 32]> {
    data.get(at..at + 32).map(|b| b.try_into().expect("32 bytes"))
}

/// A token program's account, by its program (`TOKEN_PROGRAM` or `TOKEN_2022_PROGRAM`).
pub fn parse(program: &[u8; 32], data: &[u8]) -> TokenState {
    let kind = if *program == TOKEN_PROGRAM {
        match data.len() {
            ACCOUNT_LEN => ACCOUNT_TYPE_ACCOUNT,
            MINT_LEN => ACCOUNT_TYPE_MINT,
            _ => return TokenState::Other,
        }
    } else if *program == TOKEN_2022_PROGRAM {
        match data.len() {
            MINT_LEN => ACCOUNT_TYPE_MINT,
            ACCOUNT_LEN => ACCOUNT_TYPE_ACCOUNT,
            MULTISIG_LEN => return TokenState::Other,
            n if n > ACCOUNT_LEN => data[ACCOUNT_LEN],
            _ => return TokenState::Other,
        }
    } else {
        return TokenState::Other;
    };
    match kind {
        ACCOUNT_TYPE_ACCOUNT => account(data).map_or(TokenState::Other, TokenState::Account),
        ACCOUNT_TYPE_MINT => mint(data, *program == TOKEN_2022_PROGRAM).map_or(TokenState::Other, TokenState::Mint),
        _ => TokenState::Other,
    }
}

fn account(data: &[u8]) -> Option<TokenAccount> {
    // state: 0 uninitialized, 1 initialized, 2 frozen (still held).
    match data.get(108)? {
        1 | 2 => {}
        _ => return None,
    }
    Some(TokenAccount { mint: key_at(data, 0)?, owner: key_at(data, 32)?, amount: u64_at(data, 64)? })
}

fn mint(data: &[u8], extensions: bool) -> Option<Mint> {
    if *data.get(45)? != 1 {
        return None;
    }
    let metadata =
        if extensions && data.len() > ACCOUNT_LEN + 1 { token_metadata(&data[ACCOUNT_LEN + 1..]) } else { None };
    Some(Mint { supply: u64_at(data, 36)?, decimals: *data.get(44)?, metadata })
}

/// A borsh string: a little-endian u32 length, then its bytes.
fn borsh_string(data: &[u8], at: &mut usize) -> Option<String> {
    let len = u32::from_le_bytes(data.get(*at..*at + 4)?.try_into().ok()?) as usize;
    let bytes = data.get(*at + 4..*at + 4 + len)?;
    *at += 4 + len;
    Some(String::from_utf8_lossy(bytes).trim_end_matches('\0').trim().to_owned())
}

/// Token-2022's `TokenMetadata`, among a mint's extensions (type u16, length u16, value).
fn token_metadata(mut tlv: &[u8]) -> Option<Names> {
    while tlv.len() >= 4 {
        let kind = u16::from_le_bytes([tlv[0], tlv[1]]);
        let len = usize::from(u16::from_le_bytes([tlv[2], tlv[3]]));
        let value = tlv.get(4..4 + len)?;
        if kind == EXTENSION_TOKEN_METADATA {
            // update authority, mint, then name, symbol, uri.
            let mut at = 64;
            let name = borsh_string(value, &mut at)?;
            let symbol = borsh_string(value, &mut at)?;
            return Some(Names { name, symbol });
        }
        // Type 0 is padding: nothing follows.
        if kind == 0 {
            return None;
        }
        tlv = &tlv[4 + len..];
    }
    None
}

/// Metaplex's `TokenStandard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standard {
    NonFungible,
    FungibleAsset,
    Fungible,
    NonFungibleEdition,
    ProgrammableNonFungible,
    ProgrammableNonFungibleEdition,
    Other(u8),
}

impl Standard {
    fn of(b: u8) -> Self {
        match b {
            0 => Self::NonFungible,
            1 => Self::FungibleAsset,
            2 => Self::Fungible,
            3 => Self::NonFungibleEdition,
            4 => Self::ProgrammableNonFungible,
            5 => Self::ProgrammableNonFungibleEdition,
            b => Self::Other(b),
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::NonFungible => 0,
            Self::FungibleAsset => 1,
            Self::Fungible => 2,
            Self::NonFungibleEdition => 3,
            Self::ProgrammableNonFungible => 4,
            Self::ProgrammableNonFungibleEdition => 5,
            Self::Other(b) => b,
        }
    }

    pub fn from_code(b: u8) -> Self {
        Self::of(b)
    }

    pub fn is_unique(self) -> bool {
        matches!(
            self,
            Self::NonFungible
                | Self::NonFungibleEdition
                | Self::ProgrammableNonFungible
                | Self::ProgrammableNonFungibleEdition
        )
    }
}

/// A Metaplex `Metadata` account, as far as megarpc reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub mint: [u8; 32],
    pub names: Names,
    /// `None` for metadata made before token standards.
    pub standard: Option<Standard>,
}

/// `Key::MetadataV1`.
const METADATA_V1: u8 = 4;

/// A Metaplex `Metadata` account's mint, names and token standard (borsh: key, update
/// authority, mint, data {name, symbol, uri, seller fee, creators}, primary sale, mutable,
/// edition nonce, token standard, …).
pub fn metadata(data: &[u8]) -> Option<Metadata> {
    if *data.first()? != METADATA_V1 {
        return None;
    }
    let mint = key_at(data, 33)?;
    let mut at = 65;
    let name = borsh_string(data, &mut at)?;
    let symbol = borsh_string(data, &mut at)?;
    let _uri = borsh_string(data, &mut at)?;
    at += 2; // seller_fee_basis_points
    // creators: Option<Vec<Creator { address 32, verified 1, share 1 }>>
    match *data.get(at)? {
        0 => at += 1,
        1 => {
            let n = u32::from_le_bytes(data.get(at + 1..at + 5)?.try_into().ok()?) as usize;
            at += 5 + n * 34;
        }
        _ => return None,
    }
    at += 2; // primary_sale_happened, is_mutable
    // edition_nonce: Option<u8>
    match *data.get(at)? {
        0 => at += 1,
        1 => at += 2,
        _ => return None,
    }
    let standard = match data.get(at) {
        Some(1) => Some(Standard::of(*data.get(at + 1)?)),
        _ => None,
    };
    Some(Metadata { mint, names: Names { name, symbol }, standard })
}

#[cfg(test)]
mod tests;
