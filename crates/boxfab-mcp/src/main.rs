//! Local `stdio` CLI entrypoint for the official BoxFab MCP server.
//!
//! Runs strictly over newline-delimited JSON-RPC 2.0 on stdin/stdout (zero listening sockets;
//! all diagnostics are written to stderr). Supports both `boxfab-mcp` (default `stdio`) and
//! `boxfab-mcp stdio`.

#![forbid(unsafe_code)]

mod stdio;

use std::process::ExitCode;
use std::sync::Arc;

use boxfab_mcp_core::McpServer;
use boxfab_mcp_core::config::{
    CoreConfig, DEFAULT_CONTROL_URL, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_REQUEST_TIMEOUT_SECS,
};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "boxfab-mcp",
    version,
    about = "Official BoxFab MCP server (stdio) for AI-agent microVM sandboxes"
)]
struct Cli {
    /// BoxFab API base URL (used for automatic rack discovery, usage_cost_summary, and secret_list).
    #[arg(long, env = "BOXFAB_CONTROL_URL", default_value = DEFAULT_CONTROL_URL, global = true)]
    control_url: String,

    /// Optional explicit rack Native API base URL override for direct or local rack access.
    /// When unset, target racks are discovered automatically via BOXFAB_CONTROL_URL.
    #[arg(long, env = "BOXFAB_RACK_URL", global = true)]
    rack_url: Option<String>,

    /// Optional preferred rack ID when your account leases multiple racks.
    #[arg(long, env = "BOXFAB_RACK_ID", global = true)]
    rack_id: Option<String>,

    /// BoxFab API key (`fab_...`) used to authenticate sandbox and account requests.
    #[arg(long, env = "BOXFAB_API_KEY", hide_env_values = true, global = true)]
    api_key: Option<String>,

    /// Optional control-plane bearer token override (defaults to BOXFAB_API_KEY).
    #[arg(
        long,
        env = "BOXFAB_CONTROL_TOKEN",
        hide_env_values = true,
        global = true
    )]
    control_token: Option<String>,

    /// Optional explicit tenant ID to avoid `/v1/me` lookup on control-plane tools.
    #[arg(long, env = "BOXFAB_TENANT_ID", global = true)]
    tenant_id: Option<String>,

    /// Maximum bytes preserved per stdout/stderr/file output before truncating.
    #[arg(
        long,
        env = "BOXFAB_MCP_MAX_OUTPUT_BYTES",
        default_value_t = DEFAULT_MAX_OUTPUT_BYTES,
        global = true
    )]
    max_output_bytes: usize,

    /// Default outbound HTTP timeout in seconds.
    #[arg(
        long,
        env = "BOXFAB_MCP_TIMEOUT_SECONDS",
        default_value_t = DEFAULT_REQUEST_TIMEOUT_SECS,
        global = true
    )]
    timeout_seconds: u64,

    /// Optional subcommand (defaults to `stdio`).
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
enum Command {
    /// Run MCP server over newline-delimited JSON-RPC 2.0 on stdin/stdout (default).
    Stdio,
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let cli = Cli::parse();
    let _ = cli.command.unwrap_or(Command::Stdio);

    let config = CoreConfig::with_control_url(cli.control_url)
        .with_rack_url(cli.rack_url)
        .with_rack_id(cli.rack_id)
        .with_default_api_key(cli.api_key)
        .with_default_control_token(cli.control_token)
        .with_default_tenant_id(cli.tenant_id)
        .with_max_output_bytes(cli.max_output_bytes)
        .with_request_timeout_secs(cli.timeout_seconds);

    let server = match McpServer::new(config) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize BoxFab HTTP clients");
            return ExitCode::FAILURE;
        }
    };

    match stdio::run_stdio(server).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "boxfab-mcp exited with error");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("boxfab_mcp=info"));
    // Always write logs strictly to stderr so stdout stays pure JSON-RPC in stdio mode.
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_defaults_to_stdio_and_accepts_explicit_stdio_subcommand() {
        let bare = Cli::try_parse_from(["boxfab-mcp"]).expect("bare invocation");
        assert!(bare.command.is_none());
        assert_eq!(bare.control_url, DEFAULT_CONTROL_URL);
        assert!(bare.rack_url.is_none());

        let explicit = Cli::try_parse_from(["boxfab-mcp", "stdio"]).expect("stdio subcommand");
        assert_eq!(explicit.command, Some(Command::Stdio));

        let with_flags = Cli::try_parse_from([
            "boxfab-mcp",
            "--rack-url",
            "https://us-west-1.boxfab.dev",
            "--rack-id",
            "us-west-1",
            "--timeout-seconds",
            "90",
            "stdio",
        ])
        .expect("flags + stdio");
        assert_eq!(
            with_flags.rack_url.as_deref(),
            Some("https://us-west-1.boxfab.dev")
        );
        assert_eq!(with_flags.rack_id.as_deref(), Some("us-west-1"));
        assert_eq!(with_flags.timeout_seconds, 90);
        assert_eq!(with_flags.command, Some(Command::Stdio));

        // Local CLI has zero HTTP server subcommands.
        assert!(Cli::try_parse_from(["boxfab-mcp", "serve"]).is_err());
    }
}
