//! Shared configuration and redacted credential types for `boxfab-mcp-core`.

use std::fmt;

/// Default maximum bytes preserved per stream/file body in MCP tool outputs.
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 65_536;

/// Default HTTP request timeout for standard rack and control-plane requests.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 150;

/// Default BoxFab control-plane API base URL.
pub const DEFAULT_CONTROL_URL: &str = "https://api.boxfab.io";

/// A secret bearer token or API key whose value is strictly redacted in `Debug` and `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    /// Creates a new redacted secret if the trimmed input is non-empty.
    pub fn new(raw: impl Into<String>) -> Option<Self> {
        let trimmed = raw.into().trim().to_owned();
        if trimmed.is_empty() {
            None
        } else {
            Some(Self(trimmed))
        }
    }

    /// Explicitly exposes the raw secret solely for constructing outbound `Authorization` headers
    /// or computing cryptographic cache hashes.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Core transport-agnostic configuration for BoxFab MCP clients and tool dispatch.
#[derive(Debug, Clone)]
pub struct CoreConfig {
    /// Optional explicit rack Native API base URL override (data plane: `sandbox_*`, `snapshot_*`,
    /// `template_build`).
    ///
    /// When `None` (the default), the target rack URL is discovered dynamically via `control_url`.
    pub rack_url: Option<String>,
    /// Central control-plane API base URL (default: `https://api.boxfab.io`).
    pub control_url: String,
    /// Optional default `fab_...` API key (used in `stdio` mode or single-tenant setups).
    pub default_api_key: Option<RedactedSecret>,
    /// Optional default control-plane bearer token (falls back to `default_api_key`).
    pub default_control_token: Option<RedactedSecret>,
    /// Optional default tenant ID to bypass `/v1/me` lookup on control-plane tools.
    pub default_tenant_id: Option<String>,
    /// Optional preferred rack ID when the tenant has multiple leased racks.
    pub default_rack_id: Option<String>,
    /// Maximum bytes returned per stdout, stderr, or file content field before truncating.
    pub max_output_bytes: usize,
    /// Default outbound HTTP timeout in seconds.
    pub request_timeout_secs: u64,
}

impl CoreConfig {
    /// Constructs a configuration targeting the given control-plane URL with dynamic rack
    /// discovery enabled (`rack_url = None`).
    ///
    /// Falls back to [`DEFAULT_CONTROL_URL`] (`https://api.boxfab.io`) if `control_url` is blank.
    pub fn with_control_url(control_url: impl Into<String>) -> Self {
        let control = normalize_base_url(&control_url.into());
        Self {
            rack_url: None,
            control_url: if control.is_empty() {
                DEFAULT_CONTROL_URL.to_owned()
            } else {
                control
            },
            default_api_key: None,
            default_control_token: None,
            default_tenant_id: None,
            default_rack_id: None,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
        }
    }

    /// Constructs a configuration targeting `https://api.boxfab.io` with dynamic rack discovery.
    pub fn with_defaults() -> Self {
        Self::with_control_url(DEFAULT_CONTROL_URL)
    }

    /// Constructs a configuration with an optional rack URL override (blank string -> `None`)
    /// and a control-plane URL (blank string -> [`DEFAULT_CONTROL_URL`]).
    pub fn new(rack_url: impl Into<String>, control_url: impl Into<String>) -> Self {
        let rack = normalize_base_url(&rack_url.into());
        let rack_opt = if rack.is_empty() { None } else { Some(rack) };
        Self::with_control_url(control_url).with_rack_url(rack_opt)
    }

    /// Sets an optional direct rack Native API base URL override.
    pub fn with_rack_url(mut self, rack_url: Option<String>) -> Self {
        self.rack_url = rack_url
            .map(|u| normalize_base_url(&u))
            .filter(|u| !u.is_empty());
        self
    }

    /// Sets an optional preferred rack ID for tenants with multiple leased racks.
    pub fn with_rack_id(mut self, rack_id: Option<String>) -> Self {
        self.default_rack_id = rack_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        self
    }

    /// Sets the default API key (redacted).
    pub fn with_default_api_key(mut self, key: Option<String>) -> Self {
        self.default_api_key = key.and_then(RedactedSecret::new);
        self
    }

    /// Sets the default control-plane bearer token (redacted).
    pub fn with_default_control_token(mut self, token: Option<String>) -> Self {
        self.default_control_token = token.and_then(RedactedSecret::new);
        self
    }

    /// Sets the default tenant ID.
    pub fn with_default_tenant_id(mut self, tenant_id: Option<String>) -> Self {
        self.default_tenant_id = tenant_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        self
    }

    /// Sets the bounded output limit in bytes (minimum 256 bytes).
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes.max(256);
        self
    }

    /// Sets the default HTTP timeout in seconds (minimum 5 seconds).
    pub fn with_request_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.request_timeout_secs = timeout_secs.max(5);
        self
    }

    /// Builds default request credentials for `stdio` mode or direct callers.
    pub fn default_request_auth(&self) -> RequestAuth {
        RequestAuth {
            rack_bearer: self
                .default_api_key
                .clone()
                .or_else(|| self.default_control_token.clone()),
            control_bearer: self
                .default_control_token
                .clone()
                .or_else(|| self.default_api_key.clone()),
            tenant_id: self.default_tenant_id.clone(),
            rack_id: self.default_rack_id.clone(),
            placement: None,
        }
    }
}

/// Per-request authentication context resolved for a single MCP call.
#[derive(Debug, Clone, Default)]
pub struct RequestAuth {
    /// Caller bearer token used for data-plane access (`fab_...` API key or OAuth 2.1 token).
    pub rack_bearer: Option<RedactedSecret>,
    /// Caller bearer token forwarded to `BOXFAB_CONTROL_URL` (control plane).
    pub control_bearer: Option<RedactedSecret>,
    /// Optional explicit tenant ID for control-plane calls and rack discovery.
    pub tenant_id: Option<String>,
    /// Optional target rack ID when the tenant has multiple leased racks.
    pub rack_id: Option<String>,
    /// Optional compute placement class (`"shared"` or `"dedicated"`).
    pub placement: Option<String>,
}

impl RequestAuth {
    /// Returns `true` when `token` is a BoxFab tenant API key (`fab_...`).
    pub fn is_api_key_token(token: &str) -> bool {
        token.trim().starts_with("fab_")
    }

    /// Returns `true` if either data-plane or control-plane bearer credentials are present.
    pub fn has_any_credential(&self) -> bool {
        self.rack_bearer.is_some() || self.control_bearer.is_some()
    }

    /// Returns a cloned [`RequestAuth`] with `rack_id` overridden when a non-empty value is supplied.
    pub fn with_rack_id_override(&self, rack_id: Option<&str>) -> Self {
        let mut cloned = self.clone();
        if let Some(id) = rack_id.map(str::trim).filter(|s| !s.is_empty()) {
            cloned.rack_id = Some(id.to_owned());
        }
        cloned
    }

    /// Returns a cloned [`RequestAuth`] with `placement` overridden when a non-empty value is supplied.
    pub fn with_placement_override(&self, placement: Option<&str>) -> Self {
        let mut cloned = self.clone();
        if let Some(p) = placement.map(str::trim).filter(|s| !s.is_empty()) {
            cloned.placement = Some(p.to_ascii_lowercase());
        }
        cloned
    }
}

/// Trims whitespace and trailing slashes from an HTTP base URL.
pub fn normalize_base_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_owned()
}

/// Extracts a redacted bearer token from an HTTP `Authorization` header value.
pub fn parse_bearer_header(raw: &str) -> Option<RedactedSecret> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
    if scheme.eq_ignore_ascii_case("bearer") {
        RedactedSecret::new(rest)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_secret_never_leaks_in_debug_or_display() {
        let raw_key = "fab_live_supersecret_999999";
        let raw_jwt = "eyJhbGciOiJSUzI1NiJ9.very_sensitive_jwt.signature";

        let secret = RedactedSecret::new(raw_key).expect("non-empty secret");
        assert_eq!(format!("{secret:?}"), "\"<redacted>\"");
        assert_eq!(format!("{secret}"), "<redacted>");
        assert!(!format!("{secret:?}").contains("fab_live"));
        assert!(!format!("{secret:?}").contains("999999"));

        let config = CoreConfig::new("https://us-west-1.boxfab.dev/", "https://api.boxfab.io/")
            .with_default_api_key(Some(raw_key.to_owned()))
            .with_default_control_token(Some(raw_jwt.to_owned()))
            .with_default_tenant_id(Some("ten_123".to_owned()))
            .with_rack_id(Some("us-west-1".to_owned()));

        let cfg_debug = format!("{config:?}");
        assert!(!cfg_debug.contains("fab_live"));
        assert!(!cfg_debug.contains("supersecret"));
        assert!(!cfg_debug.contains("very_sensitive_jwt"));
        assert!(cfg_debug.contains("<redacted>"));
        assert_eq!(
            config.rack_url.as_deref(),
            Some("https://us-west-1.boxfab.dev")
        );
        assert_eq!(config.control_url, "https://api.boxfab.io");
        assert_eq!(config.default_rack_id.as_deref(), Some("us-west-1"));

        let auth = config.default_request_auth();
        let auth_debug = format!("{auth:?}");
        assert!(!auth_debug.contains("fab_live"));
        assert!(!auth_debug.contains("very_sensitive_jwt"));
        assert!(auth_debug.contains("<redacted>"));
        assert!(auth.has_any_credential());
        assert_eq!(auth.rack_id.as_deref(), Some("us-west-1"));
        assert!(auth.placement.is_none());
    }

    #[test]
    fn parse_bearer_header_handles_case_and_rejects_non_bearer() {
        let tok = parse_bearer_header("Bearer fab_live_abc_123").expect("bearer");
        assert_eq!(tok.expose(), "fab_live_abc_123");

        let lower = parse_bearer_header("  bearer   jwt_tok  ").expect("lowercase bearer");
        assert_eq!(lower.expose(), "jwt_tok");

        assert!(parse_bearer_header("Basic dXNlcjpwYXNz").is_none());
        assert!(parse_bearer_header("Bearer    ").is_none());
        assert!(parse_bearer_header("").is_none());
    }

    #[test]
    fn default_control_url_uses_dynamic_rack_discovery() {
        assert_eq!(DEFAULT_CONTROL_URL, "https://api.boxfab.io");

        let defaults = CoreConfig::with_defaults();
        assert_eq!(defaults.control_url, "https://api.boxfab.io");
        assert!(defaults.rack_url.is_none());
        assert!(!defaults.default_request_auth().has_any_credential());

        let blank_fallback = CoreConfig::new("   ", "   ");
        assert_eq!(blank_fallback.control_url, "https://api.boxfab.io");
        assert!(blank_fallback.rack_url.is_none());

        let overridden = CoreConfig::new("http://127.0.0.1:3000/", "http://127.0.0.1:8080/");
        assert_eq!(overridden.control_url, "http://127.0.0.1:8080");
        assert_eq!(
            overridden.rack_url.as_deref(),
            Some("http://127.0.0.1:3000")
        );
    }

    #[test]
    fn request_auth_token_classification_and_overrides() {
        assert!(RequestAuth::is_api_key_token("fab_live_123"));
        assert!(RequestAuth::is_api_key_token("  fab_test_abc  "));
        assert!(!RequestAuth::is_api_key_token(
            "eyJhbGciOiJSUzI1NiJ9.payload.sig"
        ));
        assert!(!RequestAuth::is_api_key_token(""));

        let empty = RequestAuth::default();
        assert!(!empty.has_any_credential());

        let overridden = empty
            .with_rack_id_override(Some("  eu-central-1  "))
            .with_placement_override(Some(" Dedicated "));
        assert_eq!(overridden.rack_id.as_deref(), Some("eu-central-1"));
        assert_eq!(overridden.placement.as_deref(), Some("dedicated"));
    }
}
