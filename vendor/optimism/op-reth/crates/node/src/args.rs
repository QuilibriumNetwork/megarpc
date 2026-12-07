//! Additional Node command arguments.

//! clap [Args](clap::Args) for optimism rollup configuration

//!
//! megarpc: upstream's flashblocks and proofs-history arguments go with those features, which are
//! not vendored; so does the hidden SDM fixed-refund test policy, which runs on revm inspectors.

use op_alloy_consensus::interop::SafetyLevel;
use url::Url;

/// Parameters for rollup configuration
#[derive(Debug, Clone, PartialEq, Eq, clap::Args)]
#[command(next_help_heading = "Rollup")]
pub struct RollupArgs {
    /// Endpoint for the sequencer mempool (can be both HTTP and WS)
    #[arg(long = "rollup.sequencer", visible_aliases = ["rollup.sequencer-http", "rollup.sequencer-ws"])]
    pub sequencer: Option<String>,

    /// Disable transaction pool gossip
    #[arg(long = "rollup.disable-tx-pool-gossip")]
    pub disable_txpool_gossip: bool,

    /// By default the pending block equals the latest block
    /// to save resources and not leak txs from the tx-pool,
    /// this flag enables computing of the pending block
    /// from the tx-pool instead.
    ///
    /// If `compute_pending_block` is not enabled, the payload builder
    /// will use the payload attributes from the latest block. Note
    /// that this flag is not yet functional.
    #[arg(long = "rollup.compute-pending-block")]
    pub compute_pending_block: bool,

    /// Seconds between two L2 blocks, which dates the RPC's pending block
    ///
    /// The op-reth binary defaults it to the superchain registry's block time for a registry
    /// chain. Without either, the RPC uses the chain's alloy-chains hint, else 2 s.
    #[arg(
        id = "rollup_block_time",
        long = "rollup.block-time",
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub block_time: Option<u64>,

    /// enables discovery v4 if provided
    #[arg(long = "rollup.discovery.v4", default_value = "false")]
    pub discovery_v4: bool,

    /// Enable transaction conditional support on sequencer
    #[arg(long = "rollup.enable-tx-conditional", default_value = "false")]
    pub enable_tx_conditional: bool,

    /// Retain RPC-submitted transactions in the local pool after forwarding them
    /// to the sequencer.
    ///
    /// This flag only has an effect when `rollup.sequencer` is present.
    #[arg(long = "rollup.retain-forwarded-txs", default_value_t = false)]
    pub retain_forwarded_txs: bool,

    /// Local operator opt-in for SDM `PostExec` production at process boot. The admin RPC
    /// (`admin_setOperatorSdmOptIn`) can still toggle it at runtime. Defaults to disabled.
    #[arg(
        long = "rollup.operator-sdm-opt-in",
        env = "OP_RETH_OPERATOR_SDM_OPT_IN",
        action = clap::ArgAction::Set,
        default_value_t = false
    )]
    pub operator_sdm_opt_in: bool,

    /// HTTP endpoint(s) for the interop filter, used to validate the interop messages referenced
    /// by incoming transactions. Repeat the flag to configure multiple endpoints; each check is
    /// fanned out to all of them and combined by quorum agreement (see
    /// `--rollup.interop-min-responses`). When none are set, interop transaction validation is
    /// disabled: a node that builds blocks will then include transactions carrying invalid
    /// interop messages, producing invalid blocks. It is only safe to leave this unset on nodes
    /// that do not build blocks.
    #[arg(long = "rollup.interop-http", value_name = "INTEROP_HTTP_URL")]
    pub interop_http: Vec<String>,

    /// Minimum number of definitive verdicts required to decide an interop check across the
    /// configured `--rollup.interop-http` endpoints. A transaction is accepted only when this many
    /// endpoints return a definitive verdict and all of them agree it is valid; if they disagree
    /// the transaction is rejected.
    ///
    /// Defaults to the number of endpoints (unanimity, fail-closed). Note this means any single
    /// unreachable or out-of-sync endpoint blocks ALL interop admission until it recovers, so
    /// adding endpoints under the default REDUCES availability. Set a majority quorum (e.g.
    /// N/2+1) to tolerate a degraded endpoint while still only accepting on unanimous
    /// agreement among responders.
    ///
    /// Disagreement detection is best-effort: once the quorum is reached the remaining endpoints
    /// are not awaited, so a slow dissenter beyond the quorum may go unseen.
    #[arg(long = "rollup.interop-min-responses", value_name = "INTEROP_MIN_RESPONSES")]
    pub interop_min_responses: Option<usize>,

    /// Safety level for interop filter validation.
    #[arg(
        long = "rollup.interop-safety-level",
        default_value_t = SafetyLevel::CrossUnsafe,
    )]
    pub interop_safety_level: SafetyLevel,

    /// Optional headers to use when connecting to the sequencer.
    #[arg(long = "rollup.sequencer-headers", requires = "sequencer")]
    pub sequencer_headers: Vec<String>,

    /// RPC endpoint for historical data.
    #[arg(
        long = "rollup.historicalrpc",
        alias = "rollup.historical-rpc",
        value_name = "HISTORICAL_HTTP_URL"
    )]
    pub historical_rpc: Option<String>,

    /// Minimum suggested priority fee (tip) in wei, default `1_000_000`
    #[arg(long, default_value_t = 1_000_000)]
    pub min_suggested_priority_fee: u64,

    /// Maximum cumulative uncompressed (EIP-2718 encoded) block size in bytes.
    ///
    /// When set, the payload builder stops including mempool transactions once the block's total
    /// uncompressed transaction size would exceed this value. This bounds the size of the
    /// `engine_getPayload` response so it stays within the limits assumed by consensus-layer
    /// clients (e.g. the common 10 MiB JSON payload cap). Unset means no limit.
    #[arg(long = "rollup.max-uncompressed-block-size", value_name = "MAX_UNCOMPRESSED_BLOCK_SIZE")]
    pub max_uncompressed_block_size: Option<u64>,

    /// A URL pointing to a secure websocket subscription that streams out flashblocks.
    ///
    /// If given, the flashblocks are received to build pending block. All request with "pending"
    /// block tag will use the pending state based on flashblocks.
    #[arg(long, aliases = ["websocket-url", "subblocks-url"])]
    pub flashblocks_url: Option<Url>,

    /// Enable flashblock consensus client to drive the chain forward
    ///
    /// When enabled, the flashblock consensus client will process flashblock sequences and submit
    /// them to the engine API to advance the chain.
    /// Requires `flashblocks_url` to be set.
    #[arg(
        long,
        alias = "subblocks-consensus",
        default_value_t = false,
        requires = "flashblocks_url"
    )]
    pub flashblock_consensus: bool,
}

impl Default for RollupArgs {
    fn default() -> Self {
        Self {
            sequencer: None,
            disable_txpool_gossip: false,
            compute_pending_block: false,
            block_time: None,
            discovery_v4: false,
            enable_tx_conditional: false,
            retain_forwarded_txs: false,
            operator_sdm_opt_in: false,
            interop_http: Vec::new(),
            interop_min_responses: None,
            interop_safety_level: SafetyLevel::CrossUnsafe,
            sequencer_headers: Vec::new(),
            historical_rpc: None,
            min_suggested_priority_fee: 1_000_000,
            max_uncompressed_block_size: None,
            flashblocks_url: None,
            flashblock_consensus: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Args, Parser};

    /// A helper type to parse Args more easily
    #[derive(Parser)]
    struct CommandParser<T: Args> {
        #[command(flatten)]
        args: T,
    }

    #[test]
    fn test_parse_optimism_default_args() {
        let default_args = RollupArgs::default();
        let args = CommandParser::<RollupArgs>::parse_from(["reth"]).args;
        assert_eq!(args, default_args);
    }

    #[test]
    fn test_parse_optimism_block_time_args() {
        let expected_args = RollupArgs { block_time: Some(5), ..Default::default() };
        let args =
            CommandParser::<RollupArgs>::parse_from(["reth", "--rollup.block-time", "5"]).args;
        assert_eq!(args, expected_args);

        assert!(
            CommandParser::<RollupArgs>::try_parse_from(["reth", "--rollup.block-time", "0"])
                .is_err()
        );
    }

    #[test]
    fn test_parse_optimism_compute_pending_block_args() {
        let expected_args = RollupArgs { compute_pending_block: true, ..Default::default() };
        let args =
            CommandParser::<RollupArgs>::parse_from(["reth", "--rollup.compute-pending-block"])
                .args;
        assert_eq!(args, expected_args);
    }

    #[test]
    fn test_parse_optimism_discovery_v4_args() {
        let expected_args = RollupArgs { discovery_v4: true, ..Default::default() };
        let args = CommandParser::<RollupArgs>::parse_from(["reth", "--rollup.discovery.v4"]).args;
        assert_eq!(args, expected_args);
    }

    #[test]
    fn test_parse_optimism_sequencer_http_args() {
        let expected_args =
            RollupArgs { sequencer: Some("http://host:port".into()), ..Default::default() };
        let args = CommandParser::<RollupArgs>::parse_from([
            "reth",
            "--rollup.sequencer-http",
            "http://host:port",
        ])
        .args;
        assert_eq!(args, expected_args);
    }

    #[test]
    fn test_parse_optimism_disable_txpool_args() {
        let expected_args = RollupArgs { disable_txpool_gossip: true, ..Default::default() };
        let args =
            CommandParser::<RollupArgs>::parse_from(["reth", "--rollup.disable-tx-pool-gossip"])
                .args;
        assert_eq!(args, expected_args);
    }

    #[test]
    fn test_parse_optimism_enable_tx_conditional() {
        let expected_args = RollupArgs { enable_tx_conditional: true, ..Default::default() };
        let args =
            CommandParser::<RollupArgs>::parse_from(["reth", "--rollup.enable-tx-conditional"])
                .args;
        assert_eq!(args, expected_args);
    }

    #[test]
    fn test_parse_optimism_enable_txpool_admission() {
        assert!(!RollupArgs::default().retain_forwarded_txs);

        let expected_args = RollupArgs { retain_forwarded_txs: true, ..Default::default() };
        let args =
            CommandParser::<RollupArgs>::parse_from(["reth", "--rollup.retain-forwarded-txs"]).args;
        assert_eq!(args, expected_args);
    }

    #[test]
    fn test_parse_interop_multiple_endpoints() {
        let expected_args = RollupArgs {
            interop_http: vec!["http://a:1".into(), "http://b:2".into(), "http://c:3".into()],
            interop_min_responses: Some(2),
            ..Default::default()
        };
        let args = CommandParser::<RollupArgs>::parse_from([
            "reth",
            "--rollup.interop-http",
            "http://a:1",
            "--rollup.interop-http",
            "http://b:2",
            "--rollup.interop-http",
            "http://c:3",
            "--rollup.interop-min-responses",
            "2",
        ])
        .args;
        assert_eq!(args, expected_args);
    }

    #[test]
    fn test_parse_subblocks_aliases() {
        let expected_args = RollupArgs {
            flashblocks_url: Some("wss://localhost:8546".parse().unwrap()),
            flashblock_consensus: true,
            ..Default::default()
        };
        let args = CommandParser::<RollupArgs>::parse_from([
            "reth",
            "--subblocks-url",
            "wss://localhost:8546",
            "--subblocks-consensus",
        ])
        .args;
        assert_eq!(args, expected_args);
    }

    #[test]
    fn test_parse_max_uncompressed_block_size() {
        let expected_args =
            RollupArgs { max_uncompressed_block_size: Some(7_340_032), ..Default::default() };
        let args = CommandParser::<RollupArgs>::parse_from([
            "reth",
            "--rollup.max-uncompressed-block-size",
            "7340032",
        ])
        .args;
        assert_eq!(args, expected_args);
    }

    #[test]
    fn test_parse_optimism_operator_sdm_opt_in() {
        let expected_args = RollupArgs { operator_sdm_opt_in: true, ..Default::default() };
        let args = CommandParser::<RollupArgs>::parse_from([
            "reth",
            "--rollup.operator-sdm-opt-in",
            "true",
        ])
        .args;
        assert_eq!(args, expected_args);
    }

    /// The opt-in is also configurable via the `OP_RETH_OPERATOR_SDM_OPT_IN` environment variable.
    /// Asserted through clap's arg metadata rather than by setting the variable in the process,
    /// which would race with the other `RollupArgs` parse tests running in parallel.
    #[test]
    fn test_operator_sdm_opt_in_is_bound_to_env_var() {
        use clap::CommandFactory;
        let command = CommandParser::<RollupArgs>::command();
        let arg = command
            .get_arguments()
            .find(|arg| arg.get_id().as_str() == "operator_sdm_opt_in")
            .expect("operator_sdm_opt_in arg should exist");
        assert_eq!(arg.get_env(), Some(std::ffi::OsStr::new("OP_RETH_OPERATOR_SDM_OPT_IN")));
    }

    #[test]
    fn test_parse_optimism_many_args() {
        let expected_args = RollupArgs {
            disable_txpool_gossip: true,
            compute_pending_block: true,
            enable_tx_conditional: true,
            sequencer: Some("http://host:port".into()),
            ..Default::default()
        };
        let args = CommandParser::<RollupArgs>::parse_from([
            "reth",
            "--rollup.disable-tx-pool-gossip",
            "--rollup.compute-pending-block",
            "--rollup.enable-tx-conditional",
            "--rollup.sequencer-http",
            "http://host:port",
        ])
        .args;
        assert_eq!(args, expected_args);
    }
}
