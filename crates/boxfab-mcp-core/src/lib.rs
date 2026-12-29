//! Core Model Context Protocol (MCP) library for BoxFab isolated microVM sandboxes.
//!
//! This crate provides the transport-agnostic building blocks shared by the local `stdio`
//! `boxfab-mcp` CLI and hosted MCP servers:
//! - [`tools`]: All 17 BoxFab MCP tool definitions, JSON Schemas, argument validation,
//!   multi-rack resource hint routing, and plane dispatch.
//! - [`client`]: Isolated data-plane (`RackClient`) and control-plane (`ControlClient`) HTTP
//!   clients with UTF-8-safe and base64-safe bounded output truncation.
//! - [`rack_access`]: Pluggable [`rack_access::RackAccessResolver`] trait and default
//!   [`rack_access::ApiKeyRackResolver`] supporting automatic rack discovery via
//!   `https://api.boxfab.io` or direct rack overrides.
//! - [`mcp`]: Stateless MCP `2025-03-26` JSON-RPC 2.0 dispatcher with batch size bounds.
//! - [`config`] and [`error`]: Redacted credentials, request authentication context, and
//!   structured MCP error payloads.
//!
//! # Architectural Invariants
//! - **Strict plane separation:** Data-plane tools (`sandbox_*`, `snapshot_*`, `template_build`)
//!   communicate directly with the target rack API; control-plane tools (`usage_cost_summary`,
//!   `secret_list`) communicate with `BOXFAB_CONTROL_URL` (`https://api.boxfab.io`).
//! - **Zero HTTP server dependencies:** This crate contains no listening sockets or HTTP server
//!   frameworks.
//! - **Credential hygiene:** Bearer tokens and API keys are wrapped in [`config::RedactedSecret`],
//!   indexed in caches strictly by BLAKE3 digest, and never emitted in logs or `Debug` output.

#![forbid(unsafe_code)]

pub mod client;
pub mod config;
pub mod error;
pub mod mcp;
pub mod rack_access;
pub mod tools;

pub use config::{CoreConfig, RedactedSecret, RequestAuth};
pub use mcp::{HandleOutcome, MAX_JSONRPC_BATCH_SIZE, MCP_PROTOCOL_VERSION, McpServer};
pub use rack_access::{ApiKeyRackResolver, RackAccessResolver, RackCacheKey, ResolvedRackAccess};
