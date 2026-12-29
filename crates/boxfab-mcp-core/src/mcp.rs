//! MCP JSON-RPC 2.0 protocol router (`2025-03-26`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::BoxFabClients;
use crate::config::{CoreConfig, RequestAuth};
use crate::error::ToolError;
use crate::tools::{execute_tool, tool_definitions};

/// Supported Model Context Protocol revision.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Maximum number of JSON-RPC messages permitted in a single batch array.
pub const MAX_JSONRPC_BATCH_SIZE: usize = 32;

pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// Outcome of handling a Streamable HTTP JSON-RPC request or batch.
#[derive(Debug, Clone)]
pub enum HandleOutcome {
    /// One or more JSON-RPC responses to serialize with `HTTP 200 OK`.
    Response(Value),
    /// All messages were notifications requiring no JSON-RPC response (`HTTP 202 Accepted`).
    NoContent,
    /// Upstream control plane or rack rejected the caller's bearer token with `401 Unauthorized`
    /// (after any single-retry refresh of a minted rack token). HTTP transport propagates this as
    /// `HTTP 401 Unauthorized` with `WWW-Authenticate: Bearer ..., error="invalid_token"`.
    Unauthorized {
        message: String,
        plane: &'static str,
        upstream_error: Option<String>,
    },
}

enum SingleOutcome {
    Response(JsonRpcResponse),
    NoContent,
    Unauthorized {
        message: String,
        plane: &'static str,
        upstream_error: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct CallToolParams {
    name: String,
    #[serde(default)]
    arguments: Value,
}

/// Stateless MCP server handling JSON-RPC 2.0 requests across transports.
#[derive(Debug, Clone)]
pub struct McpServer {
    config: CoreConfig,
    clients: BoxFabClients,
}

impl McpServer {
    /// Creates a new [`McpServer`] with isolated data-plane and control-plane HTTP clients
    /// backed by the default [`crate::rack_access::ApiKeyRackResolver`].
    pub fn new(config: CoreConfig) -> Result<Self, reqwest::Error> {
        let clients = BoxFabClients::from_config(&config)?;
        Ok(Self { config, clients })
    }

    /// Creates a new [`McpServer`] backed by caller-provided [`BoxFabClients`] (for example,
    /// using a custom [`crate::rack_access::RackAccessResolver`]).
    pub fn with_clients(config: CoreConfig, clients: BoxFabClients) -> Self {
        Self { config, clients }
    }

    /// Returns the core server configuration.
    pub fn config(&self) -> &CoreConfig {
        &self.config
    }

    /// Returns the underlying isolated data-plane and control-plane clients.
    pub fn clients(&self) -> &BoxFabClients {
        &self.clients
    }

    /// Handles a JSON-RPC payload for Streamable HTTP, propagating upstream `401 Unauthorized`
    /// failures as [`HandleOutcome::Unauthorized`] so OAuth 2.1 clients refresh expired tokens.
    pub async fn handle_http_json_value(
        &self,
        payload: Value,
        auth: &RequestAuth,
    ) -> HandleOutcome {
        self.handle_json_value_inner(payload, auth, true).await
    }

    /// Handles a raw JSON payload (either a single JSON-RPC message or a JSON-RPC batch array)
    /// for `stdio` and direct programmatic callers.
    ///
    /// Returns `None` when all messages in the payload were notifications requiring no reply.
    pub async fn handle_json_value(&self, payload: Value, auth: &RequestAuth) -> Option<Value> {
        match self.handle_json_value_inner(payload, auth, false).await {
            HandleOutcome::Response(v) => Some(v),
            HandleOutcome::NoContent => None,
            HandleOutcome::Unauthorized { .. } => None,
        }
    }

    async fn handle_json_value_inner(
        &self,
        payload: Value,
        auth: &RequestAuth,
        propagate_unauthorized: bool,
    ) -> HandleOutcome {
        match payload {
            Value::Array(items) => {
                if items.is_empty() {
                    return HandleOutcome::Response(
                        serde_json::to_value(JsonRpcResponse::err(
                            Value::Null,
                            JSONRPC_INVALID_REQUEST,
                            "JSON-RPC batch must not be empty",
                            None,
                        ))
                        .unwrap_or(Value::Null),
                    );
                }
                if items.len() > MAX_JSONRPC_BATCH_SIZE {
                    return HandleOutcome::Response(
                        serde_json::to_value(JsonRpcResponse::err(
                            Value::Null,
                            JSONRPC_INVALID_REQUEST,
                            format!(
                                "JSON-RPC batch size {} exceeds maximum of {MAX_JSONRPC_BATCH_SIZE}",
                                items.len()
                            ),
                            None,
                        ))
                        .unwrap_or(Value::Null),
                    );
                }

                let mut responses = Vec::new();
                for item in items {
                    match self
                        .handle_single_inner(item, auth, propagate_unauthorized)
                        .await
                    {
                        SingleOutcome::Response(resp) => {
                            responses.push(serde_json::to_value(resp).unwrap_or(Value::Null));
                        }
                        SingleOutcome::NoContent => {}
                        SingleOutcome::Unauthorized {
                            message,
                            plane,
                            upstream_error,
                        } => {
                            return HandleOutcome::Unauthorized {
                                message,
                                plane,
                                upstream_error,
                            };
                        }
                    }
                }
                if responses.is_empty() {
                    HandleOutcome::NoContent
                } else {
                    HandleOutcome::Response(Value::Array(responses))
                }
            }
            other => match self
                .handle_single_inner(other, auth, propagate_unauthorized)
                .await
            {
                SingleOutcome::Response(resp) => {
                    HandleOutcome::Response(serde_json::to_value(resp).unwrap_or(Value::Null))
                }
                SingleOutcome::NoContent => HandleOutcome::NoContent,
                SingleOutcome::Unauthorized {
                    message,
                    plane,
                    upstream_error,
                } => HandleOutcome::Unauthorized {
                    message,
                    plane,
                    upstream_error,
                },
            },
        }
    }

    /// Handles a single JSON-RPC 2.0 message object.
    pub async fn handle_single_value(
        &self,
        raw: Value,
        auth: &RequestAuth,
    ) -> Option<JsonRpcResponse> {
        match self.handle_single_inner(raw, auth, false).await {
            SingleOutcome::Response(resp) => Some(resp),
            SingleOutcome::NoContent | SingleOutcome::Unauthorized { .. } => None,
        }
    }

    async fn handle_single_inner(
        &self,
        raw: Value,
        auth: &RequestAuth,
        propagate_unauthorized: bool,
    ) -> SingleOutcome {
        let Some(obj) = raw.as_object() else {
            return SingleOutcome::Response(JsonRpcResponse::err(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "JSON-RPC request must be a JSON object",
                None,
            ));
        };

        let id = obj.get("id").cloned();

        let jsonrpc_ok = obj
            .get("jsonrpc")
            .and_then(Value::as_str)
            .is_some_and(|v| v == "2.0");
        if !jsonrpc_ok {
            return SingleOutcome::Response(JsonRpcResponse::err(
                id.unwrap_or(Value::Null),
                JSONRPC_INVALID_REQUEST,
                "field 'jsonrpc' must equal \"2.0\"",
                None,
            ));
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return SingleOutcome::Response(JsonRpcResponse::err(
                id.unwrap_or(Value::Null),
                JSONRPC_INVALID_REQUEST,
                "missing string field 'method'",
                None,
            ));
        };

        let params = obj.get("params").cloned().unwrap_or(Value::Null);

        // Notifications omit `id` and never produce a JSON-RPC reply.
        if id.is_none() {
            match method {
                "notifications/initialized" | "notifications/cancelled" => {
                    tracing::debug!(method, "received MCP notification");
                }
                other => {
                    tracing::debug!(method = other, "ignoring unknown MCP notification");
                }
            }
            return SingleOutcome::NoContent;
        }

        let req_id = id.unwrap_or(Value::Null);
        match method {
            "initialize" => SingleOutcome::Response(JsonRpcResponse::ok(
                req_id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "boxfab-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "BoxFab MCP server for isolated bare-metal microVM sandboxes. Data-plane tools (sandbox_*, snapshot_*, template_build) call the target rack Native API directly and support optional multi-rack routing via rack_id (follow-up calls automatically reuse cached sandbox/snapshot rack hints); control-plane tools (usage_cost_summary, secret_list) call the BoxFab control plane. Start from official Debian 13 templates (base, code-interpreter-python, code-interpreter-js, java-25, agent-claude, agent-codex, agent-antigravity) or a reusable snapshot via sandbox_create, or build custom templates asynchronously from a Dockerfile, OCI image, or declarative packages via template_build. Omit compute or egress fields on sandbox_create to inherit template, snapshot, or tenant defaults; set egress_preset (deny/packages/ai_apis/web/open), allow_domains, or placement (shared/dedicated) only when overriding. Always call secret_list and prefer host-side secret_bindings (secrets never enter guest RAM), live-scale CPU/RAM without restart via sandbox_scale (up to 64 vCPU), and capture or manage reusable memory & disk snapshots via snapshot_create/snapshot_list/snapshot_delete, sandbox_pause/sandbox_resume, and sandbox_fork."
                }),
            )),
            "notifications/initialized" => {
                SingleOutcome::Response(JsonRpcResponse::ok(req_id, json!({})))
            }
            "ping" => SingleOutcome::Response(JsonRpcResponse::ok(req_id, json!({}))),
            "tools/list" => SingleOutcome::Response(JsonRpcResponse::ok(
                req_id,
                json!({
                    "tools": tool_definitions()
                }),
            )),
            "tools/call" => {
                self.handle_tools_call(req_id, params, auth, propagate_unauthorized)
                    .await
            }
            other => SingleOutcome::Response(JsonRpcResponse::err(
                req_id,
                JSONRPC_METHOD_NOT_FOUND,
                format!("method not found: {other}"),
                None,
            )),
        }
    }

    async fn handle_tools_call(
        &self,
        id: Value,
        params: Value,
        auth: &RequestAuth,
        propagate_unauthorized: bool,
    ) -> SingleOutcome {
        let parsed: CallToolParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(err) => {
                return SingleOutcome::Response(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    format!("invalid tools/call params: {err}"),
                    None,
                ));
            }
        };

        tracing::debug!(tool = %parsed.name, "dispatching MCP tool call");

        match execute_tool(&self.clients, auth, &parsed.name, parsed.arguments).await {
            Ok(data) => {
                let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| "{}".to_owned());
                SingleOutcome::Response(JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [
                            {
                                "type": "text",
                                "text": text
                            }
                        ],
                        "isError": false
                    }),
                ))
            }
            Err(ToolError::UpstreamHttp {
                plane,
                status,
                upstream_error,
                message,
                ..
            }) if propagate_unauthorized && status == reqwest::StatusCode::UNAUTHORIZED => {
                SingleOutcome::Unauthorized {
                    message,
                    plane,
                    upstream_error,
                }
            }
            Err(err) => {
                let payload = err.to_payload();
                let text = serde_json::to_string_pretty(&payload)
                    .unwrap_or_else(|_| r#"{"error":"internal_error"}"#.to_owned());
                SingleOutcome::Response(JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [
                            {
                                "type": "text",
                                "text": text
                            }
                        ],
                        "isError": true
                    }),
                ))
            }
        }
    }
}
