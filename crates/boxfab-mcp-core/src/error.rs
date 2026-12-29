//! Structured MCP tool errors and UTF-8-safe output bounding helpers.

use reqwest::StatusCode;
use serde::Serialize;
use serde_json::{Value, json};

/// Structured, agent-friendly error payload returned inside MCP `isError: true` tool results.
#[derive(Debug, Clone, Serialize)]
pub struct ToolErrorPayload {
    pub error: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plane: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

/// Typed errors raised while validating arguments or calling BoxFab rack/control APIs.
#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("unknown tool `{0}`")]
    UnknownTool(String),

    #[error("invalid arguments: {0}")]
    InvalidArguments(String),

    #[error("upstream {plane} HTTP error ({status}): {message}")]
    UpstreamHttp {
        plane: &'static str,
        status: StatusCode,
        upstream_error: Option<String>,
        message: String,
        had_bearer_token: bool,
    },

    #[error("upstream {plane} request failed: {message}")]
    UpstreamTransport {
        plane: &'static str,
        message: String,
        is_timeout: bool,
    },

    #[error("upstream {plane} returned unexpected response: {message}")]
    UpstreamDecode {
        plane: &'static str,
        message: String,
    },

    #[error("template build `{build_id}` failed: {message}")]
    TemplateBuildFailed {
        build_id: String,
        template_name: String,
        message: String,
        duration_ms: u64,
        logs: Vec<Value>,
        logs_truncated: bool,
    },

    #[error("no tenant found for authenticated caller")]
    NoTenantFound,

    #[error("requested rack `{rack_id}` is not leased to this tenant")]
    RackNotFound {
        rack_id: String,
        available: Vec<String>,
    },

    #[error("no active rack is leased to this tenant")]
    NoRackAvailable { tenant_id: Option<String> },
}

impl ToolError {
    /// Returns `true` when upstream rejected authentication with HTTP `401 Unauthorized`.
    pub fn is_unauthorized(&self) -> bool {
        matches!(
            self,
            Self::UpstreamHttp {
                status: StatusCode::UNAUTHORIZED,
                ..
            }
        )
    }

    /// Converts this error into an actionable, safe JSON payload for MCP `isError: true` responses.
    pub fn to_payload(&self) -> ToolErrorPayload {
        match self {
            Self::UnknownTool(name) => ToolErrorPayload {
                error: "unknown_tool".to_owned(),
                message: format!("unknown tool '{name}'"),
                plane: None,
                status: None,
                upstream_error: None,
                hint: Some("Call tools/list to inspect supported BoxFab MCP tools.".to_owned()),
                details: None,
            },
            Self::InvalidArguments(msg) => ToolErrorPayload {
                error: "invalid_arguments".to_owned(),
                message: msg.clone(),
                plane: None,
                status: None,
                upstream_error: None,
                hint: Some(
                    "Check the tool's inputSchema and retry with valid arguments.".to_owned(),
                ),
                details: None,
            },
            Self::UpstreamHttp {
                plane,
                status,
                upstream_error,
                message,
                had_bearer_token,
            } => {
                let (code, hint) = match *status {
                    StatusCode::UNAUTHORIZED => {
                        let hint = if *had_bearer_token {
                            "Authentication failed. Re-authenticate your BoxFab OAuth 2.1 session or verify BOXFAB_API_KEY / BOXFAB_CONTROL_TOKEN / Authorization Bearer token."
                        } else {
                            "No bearer token was supplied. Authenticate with BoxFab OAuth 2.1, set BOXFAB_API_KEY (stdio), or pass Authorization: Bearer <token> (HTTP)."
                        };
                        ("unauthorized", Some(hint.to_owned()))
                    }
                    StatusCode::FORBIDDEN => (
                        "forbidden",
                        Some("Access denied by rack/tenant policy (check placement or tenant permissions).".to_owned()),
                    ),
                    StatusCode::NOT_FOUND => (
                        "not_found",
                        Some("Resource not found. Verify sandbox_id, snapshot_id, path, or tenant_id.".to_owned()),
                    ),
                    StatusCode::CONFLICT => (
                        "conflict",
                        Some("Sandbox state conflict (for example, scaling/exec requires a running sandbox, resume requires paused).".to_owned()),
                    ),
                    StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => (
                        "bad_request",
                        Some("Upstream rejected the request parameters; inspect message for details.".to_owned()),
                    ),
                    StatusCode::TOO_MANY_REQUESTS => (
                        "rate_limited",
                        Some("Rate limit or quota reached; back off and retry.".to_owned()),
                    ),
                    s if s.is_server_error() => (
                        "upstream_error",
                        Some("Upstream BoxFab service error; retry or check service health.".to_owned()),
                    ),
                    _ => ("http_error", None),
                };

                ToolErrorPayload {
                    error: code.to_owned(),
                    message: message.clone(),
                    plane: Some(*plane),
                    status: Some(status.as_u16()),
                    upstream_error: upstream_error.clone(),
                    hint,
                    details: None,
                }
            }
            Self::UpstreamTransport {
                plane,
                message,
                is_timeout,
            } => ToolErrorPayload {
                error: if *is_timeout {
                    "upstream_timeout"
                } else {
                    "upstream_unreachable"
                }
                .to_owned(),
                message: message.clone(),
                plane: Some(*plane),
                status: None,
                upstream_error: None,
                hint: Some(if *is_timeout {
                    "Request timed out waiting for upstream BoxFab service.".to_owned()
                } else if *plane == "data" {
                    "Verify the target rack URL (discovered via BOXFAB_CONTROL_URL or overridden via BOXFAB_RACK_URL) is reachable.".to_owned()
                } else {
                    "Verify BOXFAB_CONTROL_URL is reachable.".to_owned()
                }),
                details: None,
            },
            Self::UpstreamDecode { plane, message } => ToolErrorPayload {
                error: "upstream_decode_error".to_owned(),
                message: message.clone(),
                plane: Some(*plane),
                status: None,
                upstream_error: None,
                hint: None,
                details: None,
            },
            Self::TemplateBuildFailed {
                build_id,
                template_name,
                message,
                duration_ms,
                logs,
                logs_truncated,
            } => ToolErrorPayload {
                error: "template_build_failed".to_owned(),
                message: message.clone(),
                plane: Some("data"),
                status: None,
                upstream_error: None,
                hint: Some(
                    "Inspect details.logs for the failing Dockerfile/package step and retry template_build."
                        .to_owned(),
                ),
                details: Some(json!({
                    "build_id": build_id,
                    "template_name": template_name,
                    "status": "failed",
                    "duration_ms": duration_ms,
                    "logs": logs,
                    "logs_truncated": logs_truncated,
                })),
            },
            Self::NoTenantFound => ToolErrorPayload {
                error: "no_tenant_found".to_owned(),
                message: "No tenant is associated with the authenticated identity.".to_owned(),
                plane: Some("control"),
                status: None,
                upstream_error: None,
                hint: Some(
                    "Set BOXFAB_TENANT_ID or authenticate with a user belonging to a tenant."
                        .to_owned(),
                ),
                details: None,
            },
            Self::RackNotFound { rack_id, available } => {
                let hint = if available.is_empty() {
                    "This tenant has no leased racks available.".to_owned()
                } else {
                    format!(
                        "Select one of the available leased racks ({}) or omit rack_id to use the tenant default.",
                        available.join(", ")
                    )
                };
                ToolErrorPayload {
                    error: "rack_not_found".to_owned(),
                    message: format!("Requested rack '{rack_id}' is not leased to this tenant."),
                    plane: Some("control"),
                    status: None,
                    upstream_error: None,
                    hint: Some(hint),
                    details: None,
                }
            }
            Self::NoRackAvailable { tenant_id } => {
                let message = match tenant_id {
                    Some(tid) => format!("No active rack is leased to tenant '{tid}'."),
                    None => "No active rack is leased to this tenant.".to_owned(),
                };
                ToolErrorPayload {
                    error: "no_rack_available".to_owned(),
                    message,
                    plane: Some("control"),
                    status: None,
                    upstream_error: None,
                    hint: Some(
                        "Ensure the tenant has an active rack lease in BoxFab or set BOXFAB_RACK_URL to target a rack directly."
                            .to_owned(),
                    ),
                    details: None,
                }
            }
        }
    }
}

/// Truncates a string to at most `max_bytes` on a valid UTF-8 character boundary.
///
/// Returns `(bounded_string, was_truncated, omitted_bytes)`.
pub fn truncate_utf8(input: &str, max_bytes: usize) -> (String, bool, usize) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false, 0);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let omitted = input.len() - end;
    (input[..end].to_owned(), true, omitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_preserves_multibyte_boundaries() {
        let s = "hello 🚀 world";
        let (out, truncated, omitted) = truncate_utf8(s, 8);
        assert!(truncated);
        // "hello " is 6 bytes, 🚀 is 4 bytes (bytes 6..10), so boundary must back up to 6.
        assert_eq!(out, "hello ");
        assert_eq!(omitted, s.len() - 6);

        let (full, trunc2, om2) = truncate_utf8(s, 100);
        assert!(!trunc2);
        assert_eq!(om2, 0);
        assert_eq!(full, s);
    }

    #[test]
    fn unauthorized_error_payload_uses_boxfab_wording() {
        let err = ToolError::UpstreamHttp {
            plane: "control",
            status: StatusCode::UNAUTHORIZED,
            upstream_error: Some("unauthorized".to_owned()),
            message: "token expired".to_owned(),
            had_bearer_token: true,
        };
        assert!(err.is_unauthorized());
        let payload = err.to_payload();
        let hint = payload.hint.expect("hint").to_ascii_lowercase();
        assert!(hint.contains("boxfab oauth 2.1"));
        assert!(hint.contains("boxfab_api_key"));
    }
}
