//! BRC2.0's engine as BRC-20's indexer drives it: the calls OPI's event processor makes, in the
//! block's order, each at the block's next BRC2.0 transaction index.

/// Where an engine call runs: the block and the inscription.
#[derive(Clone, Copy, Debug)]
pub struct Call<'a> {
    pub time: u64,
    /// The block hash in its display order (hex).
    pub hash: &'a str,
    pub tx_idx: u64,
    pub inscription_id: &'a str,
}

/// A log the engine's block emitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

/// BRC2.0's EVM, block by block. Scripts are hex; amounts have 18 decimals.
pub trait Engine {
    /// Deploys a contract from `source`; returns the transactions it took (one).
    #[allow(clippy::too_many_arguments)]
    fn deploy(
        &mut self,
        call: &Call<'_>,
        source: &str,
        data: Option<&str>,
        base64: Option<&str>,
        byte_len: u32,
        btc_txid: Option<&str>,
    ) -> Result<u64, String>;

    /// Calls a contract, by address or by its deploy inscription; returns the transactions it
    /// took (one).
    #[allow(clippy::too_many_arguments)]
    fn call(
        &mut self,
        call: &Call<'_>,
        source: &str,
        contract_address: Option<&str>,
        contract_inscription_id: Option<&str>,
        data: Option<&str>,
        base64: Option<&str>,
        byte_len: u32,
        btc_txid: Option<&str>,
    ) -> Result<u64, String>;

    /// Runs signed EVM transactions; returns how many.
    fn transact(
        &mut self,
        call: &Call<'_>,
        data: Option<&str>,
        base64: Option<&str>,
        byte_len: u32,
        btc_txid: Option<&str>,
    ) -> Result<u64, String>;

    /// Mints a ticker's amount to `to`'s address in the BRC20 controller.
    fn deposit(&mut self, call: &Call<'_>, to: &str, ticker: &str, amount: u128) -> Result<(), String>;

    /// Burns a ticker's amount from `from`'s address; whether it could.
    fn withdraw(&mut self, call: &Call<'_>, from: &str, ticker: &str, amount: u128) -> Result<bool, String>;

    /// Ends the block, with the BRC2.0 transactions it had.
    fn finalise(&mut self, time: u64, hash: &str, tx_count: u64) -> Result<(), String>;

    /// The block's trace hash, as OPI nodes compare it.
    fn trace_hash(&mut self, height: u64) -> Result<String, String>;

    /// The block's logs, in the order its transactions emitted them.
    fn logs(&mut self, height: u64) -> Result<Vec<Log>, String>;

    /// What a token contract's `name()` returns.
    fn token_name(&mut self, contract: [u8; 20]) -> Result<String, String>;
}
