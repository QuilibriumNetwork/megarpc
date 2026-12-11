//! `megarpc -config <path> holdings-census`: how holdings are spread over owners, read from each EVM
//! chain's stores (opened read-only, so megarpc can keep running), to size the private holdings
//! table: how many owners one row of a given width covers, and how many owners share each size in
//! a bucket (what the size of a registration tells megarpc about whose it is).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

use alloy_primitives::Address;
use eyre::{WrapErr, bail};
use megarpc_config::{ChainConfig, Config};
use megarpc_private_proto::tables::{NAME_MAX, PAGE_BYTES, SYMBOL_MAX, entry_bytes};
use megarpc_store::{ColdStore, HotStore, OwnerHoldings};

/// A PIR record's bytes (a bin), and what a bin holds of them.
const BIN_BYTES: usize = 3072;
const BIN_USABLE: usize = BIN_BYTES - 2;
/// How full rows given to owners are packed.
const ROW_FILL: f64 = 0.9;
/// How full a fresh layout fills its bins (the table builder's target).
const TABLE_FILL: f64 = 0.5;
/// The row widths reported (bins per row).
const WIDTHS: [usize; 3] = [16, 32, 64];
/// Owners scanned between progress reports.
const PROGRESS_EVERY: u64 = 5_000_000;

/// Holdings counts the report groups owners by (upper bounds).
const COUNT_STEPS: [(usize, &str); 10] = [
    (1, "1"),
    (16, "2–16"),
    (64, "17–64"),
    (256, "65–256"),
    (1_000, "257–1,000"),
    (2_000, "1,001–2,000"),
    (4_000, "2,001–4,000"),
    (16_000, "4,001–16,000"),
    (64_000, "16,001–64,000"),
    (usize::MAX, "over 64,000"),
];

/// Rows the report groups owners by (upper bounds), as a registration would round them.
const ROW_STEPS: [(usize, &str); 8] =
    [(1, "1"), (2, "2"), (4, "3–4"), (8, "5–8"), (16, "9–16"), (32, "17–32"), (64, "33–64"), (usize::MAX, "over 64")];

/// What the command was asked.
#[derive(Clone, Debug)]
pub(crate) struct CensusArgs {
    /// Only this chain (EIP-155 id).
    pub(crate) chain: Option<u64>,
    /// The largest owners listed.
    pub(crate) top: usize,
    /// Buckets to divide by, instead of the estimate.
    pub(crate) buckets: Option<u64>,
    pub(crate) assume: Assumptions,
}

/// What a size estimate assumes about what the store doesn't know.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Assumptions {
    /// Bytes of an NFT collection's URIs shared by its items (stored once per collection).
    pub(crate) uri_start: usize,
    /// Bytes of each NFT's URI past that.
    pub(crate) uri_rest: usize,
}

impl Default for CensusArgs {
    fn default() -> Self {
        Self { chain: None, top: 20, buckets: None, assume: Assumptions { uri_start: 60, uri_rest: 16 } }
    }
}

impl CensusArgs {
    /// Parses the command's options.
    pub(crate) fn parse(mut args: impl Iterator<Item = String>) -> eyre::Result<Self> {
        let mut out = Self::default();
        while let Some(arg) = args.next() {
            let mut value = |name: &str| -> eyre::Result<u64> {
                let v = args.next().ok_or_else(|| eyre::eyre!("{name} needs a number"))?;
                v.replace([',', '_'], "").parse().wrap_err_with(|| format!("{name} {v:?}"))
            };
            match arg.as_str() {
                "--chain" => out.chain = Some(value("--chain")?),
                "--top" => out.top = value("--top")? as usize,
                "--buckets" => out.buckets = Some(value("--buckets")?.max(1)),
                "--uri-start-bytes" => out.assume.uri_start = value("--uri-start-bytes")? as usize,
                "--uri-rest-bytes" => out.assume.uri_rest = value("--uri-rest-bytes")? as usize,
                _ => bail!(
                    "unknown argument {arg:?}; usage: megarpc [-config <path>] holdings-census [--chain <id>] \
                     [--top <n>] [--buckets <n>] [--uri-start-bytes <n>] [--uri-rest-bytes <n>]"
                ),
            }
        }
        Ok(out)
    }
}

/// Runs the census over each EVM chain the config enables (or the one asked for).
pub(crate) fn run(cfg: &Config, args: &CensusArgs) -> eyre::Result<()> {
    let chains: Vec<&ChainConfig> = cfg
        .chains
        .iter()
        .filter(|c| c.enabled && c.family.is_none_or(|f| f.is_evm()))
        .filter(|c| args.chain.is_none_or(|id| c.chain_id.eip155() == Some(id)))
        .collect();
    if chains.is_empty() {
        bail!("no enabled EVM chain in the config{}", args.chain.map_or(String::new(), |id| format!(" with id {id}")));
    }
    for chain in chains {
        let report = census(cfg, chain, args)?;
        print!("{report}");
    }
    Ok(())
}

/// One of the largest owners: holdings, estimated bytes, address, and holdings of each kind.
type Largest = (usize, usize, [u8; 20], [usize; 3]);

/// What the census counted for one chain.
#[derive(Default)]
struct Tally {
    owners: u64,
    erc20: u64,
    erc721: u64,
    erc1155: u64,
    /// Holdings whose token's symbol and name the store has.
    with_texts: u64,
    bytes: u128,
    by_count: [u64; COUNT_STEPS.len()],
    /// Per row width, owners by rows needed.
    by_rows: [[u64; ROW_STEPS.len()]; WIDTHS.len()],
    largest: BinaryHeap<Reverse<Largest>>,
}

impl Tally {
    fn add(&mut self, h: &OwnerHoldings, bytes: usize, with_texts: u64, top: usize) {
        let n = h.len();
        self.owners += 1;
        self.erc20 += h.erc20.len() as u64;
        self.erc721 += h.erc721.len() as u64;
        self.erc1155 += h.erc1155.len() as u64;
        self.with_texts += with_texts;
        self.bytes += bytes as u128;
        self.by_count[step(n, &COUNT_STEPS)] += 1;
        for (w, width) in WIDTHS.iter().enumerate() {
            self.by_rows[w][step(rows(bytes, *width), &ROW_STEPS)] += 1;
        }
        self.largest.push(Reverse((n, bytes, h.owner.0.0, [h.erc20.len(), h.erc721.len(), h.erc1155.len()])));
        if self.largest.len() > top {
            self.largest.pop();
        }
    }
}

/// The step a value falls in.
fn step(v: usize, steps: &[(usize, &str)]) -> usize {
    steps.iter().position(|(upper, _)| v <= *upper).unwrap_or(steps.len() - 1)
}

/// Bytes a row of `width` bins holds of an owner's records.
fn row_bytes(width: usize) -> usize {
    (width as f64 * BIN_USABLE as f64 * ROW_FILL) as usize
}

/// Rows of `width` bins an owner's records take.
fn rows(bytes: usize, width: usize) -> usize {
    bytes.div_ceil(row_bytes(width)).max(1)
}

/// An owner's records' bytes as the holdings table lays them out: each page lists the tokens on it
/// with their metadata (and their NFTs' shared URI start), then its holdings; each page is a
/// record with its key. Symbols and names the store hasn't are taken at `typical`'s lengths.
fn owner_bytes(
    h: &OwnerHoldings,
    texts: &HashMap<Address, (usize, usize)>,
    typical: (usize, usize),
    assume: &Assumptions,
) -> (usize, u64) {
    let mut nft_tokens = HashSet::new();
    let mut tokens = HashSet::new();
    let mut holdings = 0;
    for (token, amount) in &h.erc20 {
        tokens.insert(*token);
        // its place, kind, no id, amount
        holdings += 1 + 1 + 1 + 1 + usize::from(*amount);
    }
    for (token, id) in &h.erc721 {
        nft_tokens.insert(*token);
        // its place, kind, id, block acquired, URI past the shared start
        holdings += 1 + 1 + 1 + usize::from(*id) + 8 + 1 + assume.uri_rest;
    }
    for (token, id, amount) in &h.erc1155 {
        nft_tokens.insert(*token);
        holdings += 1 + 1 + 1 + usize::from(*id) + 1 + usize::from(*amount) + 1 + assume.uri_rest;
    }
    tokens.extend(nft_tokens.iter().copied());
    let listed: usize = tokens
        .iter()
        .map(|t| {
            let (symbol, name) = texts.get(t).map_or(typical, |&(s, n)| (s.min(SYMBOL_MAX), n.min(NAME_MAX)));
            let start = if nft_tokens.contains(t) { assume.uri_start } else { 0 };
            // address, metadata (flag, decimals, symbol, name), shared URI start
            20 + 1 + 1 + 1 + symbol + 1 + name + 1 + start
        })
        .sum();
    let held = h
        .erc20
        .iter()
        .map(|(t, _)| t)
        .chain(h.erc721.iter().map(|(t, _)| t))
        .chain(h.erc1155.iter().map(|(t, _, _)| t));
    let with_texts = held.filter(|t| texts.contains_key(*t)).count() as u64;
    let raw = listed + holdings;
    // a page's count of pages, of tokens and of holdings, and its record's key and length
    let pages = raw.div_ceil(PAGE_BYTES - 4).max(h.len().div_ceil(16)).max(1);
    (raw + pages * (4 + entry_bytes(0)), with_texts)
}

/// The census of one chain, as a report.
fn census(cfg: &Config, chain: &ChainConfig, args: &CensusArgs) -> eyre::Result<String> {
    let id = chain.chain_id;
    let hot_dir = cfg.storage.pebble.chain_dir(id);
    let hot = HotStore::open_read_only(&hot_dir, id).wrap_err_with(|| format!("opening {}", hot_dir.display()))?;
    let cold_path = cfg.storage.sqlite.chain_path(id);
    let texts: HashMap<Address, (usize, usize)> = match ColdStore::open_read_only(&cold_path, id) {
        Ok(cold) => cold.token_text_bytes()?.into_iter().map(|(a, s, n)| (a, (s, n))).collect(),
        Err(e) => {
            eprintln!(
                "chain {id}: no token metadata ({}: {e}); symbols and names taken at typical lengths",
                cold_path.display()
            );
            HashMap::new()
        }
    };
    let typical = typical_texts(&texts);

    let started = Instant::now();
    let mut tally = Tally::default();
    hot.for_each_owner(|h| {
        let (bytes, with_texts) = owner_bytes(&h, &texts, typical, &args.assume);
        tally.add(&h, bytes, with_texts, args.top);
        if tally.owners.is_multiple_of(PROGRESS_EVERY) {
            let secs = started.elapsed().as_secs_f64();
            eprintln!("chain {id}: {} owners ({:.0} a second)", n(tally.owners), tally.owners as f64 / secs);
        }
        Ok(())
    })?;
    let elapsed = started.elapsed();

    let tables = cfg.private.data_dir.join("tables").join(id.eip155().unwrap_or_default().to_string());
    let accounts_buckets = newest_buckets(&tables, "accounts");
    let holdings_buckets = newest_buckets(&tables, "holdings");
    let bucket_capacity = (1usize << cfg.private.max_bucket_bins_log2) as f64 * BIN_USABLE as f64 * TABLE_FILL;
    let estimated = ((tally.bytes as f64 / bucket_capacity).ceil() as u64).max(1);
    let buckets = args.buckets.unwrap_or_else(|| estimated.max(accounts_buckets.unwrap_or(0)));

    Ok(report(chain, &tally, &texts, typical, args, elapsed, (accounts_buckets, holdings_buckets, estimated, buckets)))
}

/// The symbol and name lengths of the tokens the store has them for (median-ish: the mean, capped).
fn typical_texts(texts: &HashMap<Address, (usize, usize)>) -> (usize, usize) {
    if texts.is_empty() {
        return (5, 14);
    }
    let (s, n) = texts.values().fold((0usize, 0usize), |(s, n), &(a, b)| (s + a.min(SYMBOL_MAX), n + b.min(NAME_MAX)));
    (s.div_ceil(texts.len()), n.div_ceil(texts.len()))
}

/// The buckets of the newest table of `kind` in `dir`, if there is one.
fn newest_buckets(dir: &Path, kind: &str) -> Option<u64> {
    let newest = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let epoch: u64 = name.strip_prefix(kind)?.strip_prefix('-')?.parse().ok()?;
            Some((epoch, e.path()))
        })
        .max_by_key(|(epoch, _)| *epoch)?;
    megarpc_private::table::manifest_buckets(&newest.1).ok().map(u64::from)
}

fn report(
    chain: &ChainConfig,
    t: &Tally,
    texts: &HashMap<Address, (usize, usize)>,
    typical: (usize, usize),
    args: &CensusArgs,
    elapsed: std::time::Duration,
    (accounts, holdings, estimated, buckets): (Option<u64>, Option<u64>, u64, u64),
) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let held = t.erc20 + t.erc721 + t.erc1155;
    let _ = writeln!(
        out,
        "\nchain {} ({}): {} owners with holdings, counted in {:.0?}",
        chain.chain_id,
        chain.name,
        n(t.owners),
        elapsed
    );
    let _ = writeln!(
        out,
        "holdings: {} ERC-20, {} ERC-721, {} ERC-1155 positions; {} of them in tokens the store has a symbol and name for \
         (tokens with them: {}; the others taken as a {}-byte symbol and {}-byte name)",
        n(t.erc20),
        n(t.erc721),
        n(t.erc1155),
        pct(t.with_texts, held),
        n(texts.len() as u64),
        typical.0,
        typical.1
    );

    let _ = writeln!(out, "\nholdings per owner        owners          share   cumulative");
    let mut cumulative = 0;
    for (i, (_, label)) in COUNT_STEPS.iter().enumerate() {
        cumulative += t.by_count[i];
        let _ = writeln!(
            out,
            "  {label:<16} {:>15} {:>9} {:>11}",
            n(t.by_count[i]),
            pct(t.by_count[i], t.owners),
            pct(cumulative, t.owners)
        );
    }

    let _ = writeln!(
        out,
        "\nestimated records: {} in all (NFT URIs taken as a {}-byte start per collection and {} bytes per item)",
        bytes(t.bytes as u64),
        args.assume.uri_start,
        args.assume.uri_rest
    );
    let shown = |b: Option<u64>| b.map_or("none on disk".to_owned(), n);
    let _ = writeln!(
        out,
        "buckets: a holdings table laid out by owner would have about {}; the accounts table has {}, the holdings table {}; \
         per-bucket figures divide by {}{}",
        n(estimated),
        shown(accounts),
        shown(holdings),
        n(buckets),
        if args.buckets.is_some() { " (as asked)" } else { " (the larger of the first two)" }
    );

    let _ = write!(out, "\n{:<14}", "rows of");
    for w in WIDTHS {
        let _ = write!(out, " │ {:<35}", format!("{w} bins ({}) each:", bytes(row_bytes(w) as u64)));
    }
    let _ = write!(out, "\n{:<14}", "per owner");
    for _ in WIDTHS {
        let _ = write!(out, " │ {:>13} {:>8} {:>12}", "owners", "cumul.", "per bucket");
    }
    let _ = writeln!(out);
    let mut cumulative = [0u64; WIDTHS.len()];
    for (i, (_, label)) in ROW_STEPS.iter().enumerate() {
        let _ = write!(out, "  {label:<12}");
        for w in 0..WIDTHS.len() {
            cumulative[w] += t.by_rows[w][i];
            let per_bucket = t.by_rows[w][i] as f64 / buckets as f64;
            let _ =
                write!(out, " │ {:>13} {:>8} {:>12.1}", n(t.by_rows[w][i]), pct(cumulative[w], t.owners), per_bucket);
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "\nlargest owners");
    let mut largest: Vec<_> = t.largest.iter().map(|Reverse(e)| *e).collect();
    largest.sort_by(|a, b| b.cmp(a));
    for (count, size, owner, kinds) in largest {
        let _ = writeln!(
            out,
            "  {} {:>12} holdings ({} ERC-20, {} ERC-721, {} ERC-1155), about {}; rows of 64 bins: {}",
            Address::from(owner),
            n(count as u64),
            n(kinds[0] as u64),
            n(kinds[1] as u64),
            n(kinds[2] as u64),
            bytes(size as u64),
            n(rows(size, 64) as u64)
        );
    }
    out
}

/// A count with thousands separated.
fn n(v: u64) -> String {
    let digits = v.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn pct(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "-".to_owned();
    }
    let p = part as f64 * 100.0 / whole as f64;
    if p > 0.0 && p < 0.01 { "<0.01%".to_owned() } else { format!("{p:.2}%") }
}

fn bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit + 1 < UNITS.len() {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{b} B") } else { format!("{v:.1} {}", UNITS[unit]) }
}

#[cfg(test)]
mod tests {
    use megarpc_private_proto::tables::{Holding, HoldingKind, HoldingsPage, TokenMeta};

    use super::*;

    /// For ERC-20s (no URIs to assume), the estimate is what the table's pages take.
    #[test]
    fn an_erc20_owners_estimate_is_its_pages() {
        let owner = Address::repeat_byte(1);
        let tokens: Vec<Address> = (1..=40u8).map(Address::repeat_byte).collect();
        let h = OwnerHoldings { owner, erc20: tokens.iter().map(|t| (*t, 9)).collect(), ..Default::default() };
        let texts: HashMap<Address, (usize, usize)> = tokens.iter().map(|t| (*t, (4, 12))).collect();
        let (estimate, with_texts) = owner_bytes(&h, &texts, (0, 0), &CensusArgs::default().assume);
        assert_eq!(with_texts, 40);

        let holdings = tokens
            .iter()
            .map(|t| Holding {
                kind: HoldingKind::Erc20,
                token: t.0.0,
                id: vec![],
                amount: vec![1; 9],
                acquired: 0,
                meta: Some(TokenMeta::new(18, "ABCD", "Twelve bytes")),
                uri: None,
            })
            .collect();
        let pages = HoldingsPage::paginate(holdings).unwrap();
        let actual: usize = pages.iter().map(|p| entry_bytes(p.encode().unwrap().len())).sum();
        assert_eq!(estimate, actual);
    }

    #[test]
    fn a_chains_report_counts_its_owners() {
        use alloy_primitives::{I256, U256};
        use megarpc_types::{BalanceDelta, ChainId, IndexedBlock, SyncState, TokenMetadata, TokenType};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().display();
        let cfg = Config::parse(&format!(
            "chains:\n  - chain_id: 1\n    enabled: true\n    rpc_url: http://node\n\
             storage:\n  pebble:\n    data_dir: {root}/hot\n  sqlite:\n    path: {root}/cold.db\n\
             private:\n  data_dir: {root}/private\n"
        ))
        .unwrap();
        let id = ChainId::evm(1);
        let store =
            megarpc_store::ChainStore::open(id, cfg.storage.pebble.chain_dir(id), cfg.storage.sqlite.chain_path(id), 8)
                .unwrap();
        let (whale, collector) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let delta = |owner, token, token_type, id: Option<u64>, amount: i64| BalanceDelta {
            chain_id: id_of(),
            owner,
            token_address: token,
            token_id: id.map(U256::from),
            token_type,
            delta: I256::try_from(amount).unwrap(),
            block_number: 1,
        };
        fn id_of() -> ChainId {
            ChainId::evm(1)
        }
        let mut deltas: Vec<BalanceDelta> =
            (10..30u8).map(|t| delta(whale, Address::repeat_byte(t), TokenType::Erc20, None, 1_000)).collect();
        deltas.push(delta(collector, Address::repeat_byte(0xc0), TokenType::Erc721, Some(7), 1));
        let block = IndexedBlock { chain_id: id, number: 1, deltas, ..Default::default() };
        store
            .apply(std::slice::from_ref(&block), &SyncState { chain_id: id, last_block: 1, ..Default::default() }, 0)
            .unwrap();
        let meta = TokenMetadata {
            chain_id: id,
            address: Address::repeat_byte(10),
            symbol: "TKN".into(),
            name: "Token".into(),
            resolved_at: 1,
            ..Default::default()
        };
        store.cold().set_token_metadata(&meta).unwrap();

        // counted while the store is still open for writing
        let report = census(&cfg, &cfg.chains[0], &CensusArgs::default()).unwrap();
        assert!(report.contains("2 owners with holdings"), "{report}");
        assert!(report.contains("holdings: 20 ERC-20, 1 ERC-721, 0 ERC-1155 positions; 4.76% of them in tokens the store has a symbol and name for (tokens with them: 1"), "{report}");
        assert!(report.contains("  1                              1    50.00%      50.00%"), "{report}");
        assert!(report.contains("  17–64                          1    50.00%     100.00%"), "{report}");
        let largest = report.lines().skip_while(|l| *l != "largest owners").nth(1).unwrap();
        assert!(
            largest.contains(&format!("{whale}")) && largest.contains("20 holdings (20 ERC-20, 0 ERC-721, 0 ERC-1155)"),
            "{report}"
        );
        drop(store);
    }

    #[test]
    fn rows_and_steps() {
        assert_eq!(rows(1, 64), 1);
        assert_eq!(rows(row_bytes(64) + 1, 64), 2);
        assert_eq!(ROW_STEPS[step(3, &ROW_STEPS)].1, "3–4");
        assert_eq!(ROW_STEPS[step(1_000, &ROW_STEPS)].1, "over 64");
        assert_eq!(COUNT_STEPS[step(17, &COUNT_STEPS)].1, "17–64");
        assert_eq!(n(1_234_567), "1,234,567");
        assert_eq!(n(12), "12");
    }

    #[test]
    fn options_parse() {
        let args =
            CensusArgs::parse(["--chain", "1", "--top", "5", "--buckets", "2,048"].map(String::from).into_iter())
                .unwrap();
        assert_eq!((args.chain, args.top, args.buckets), (Some(1), 5, Some(2_048)));
        assert!(CensusArgs::parse(["--nope"].map(String::from).into_iter()).is_err());
    }
}
