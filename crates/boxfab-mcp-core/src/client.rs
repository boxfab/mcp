//! HTTP clients with compile-time plane separation:
//! - [`RackClient`] talks directly to the resolved rack Native API (`sandbox_*`, `snapshot_*`,
//!   `template_build`), delegating endpoint & credential resolution to a pluggable
//!   [`crate::rack_access::RackAccessResolver`], plus bounded `sandbox_id`/`snapshot_id` ->
//!   `rack_id` hint caches.
//! - [`ControlClient`] talks strictly to `BOXFAB_CONTROL_URL` (`usage_cost_summary`, `secret_list`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::Instant as TokioInstant;

use crate::config::{CoreConfig, RedactedSecret, RequestAuth};
use crate::error::{ToolError, truncate_utf8};
use crate::rack_access::{ApiKeyRackResolver, RackAccessResolver, ResolvedRackAccess};

/// RFC 3986 unreserved characters remain unencoded; everything else is percent-encoded.
const UNRESERVED_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const MAX_ERROR_BODY_BYTES: usize = 512;

/// Maximum number of resource-to-rack hint entries retained per hint cache.
pub const MAX_RACK_HINT_ENTRIES: usize = 4096;

/// Retention duration for cached `sandbox_id -> rack_id` and `snapshot_id -> rack_id` hints.
const RACK_HINT_TTL: Duration = Duration::from_secs(24 * 3600);

/// Default maximum wait duration in seconds for asynchronous template builds.
pub const DEFAULT_TEMPLATE_BUILD_WAIT_SECS: u64 = 300;

/// Maximum SSE log lines retained in memory for a single `template_build` call.
const MAX_COLLECTED_BUILD_LOGS: usize = 2000;

/// Maximum single SSE line buffer size in bytes (1 MiB).
const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Bounded Resource -> Rack Hint Cache
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RackHintEntry {
    rack_id: String,
    tenant_id: Option<String>,
    updated_at: Instant,
}

/// Bounded in-memory cache mapping resource IDs (`sandbox_id` or `snapshot_id`) to the `rack_id`
/// that owns them so follow-up calls route to the right rack without repeating `rack_id`.
#[derive(Debug, Clone)]
pub struct RackHintCache {
    entries: Arc<RwLock<HashMap<String, RackHintEntry>>>,
    max_entries: usize,
}

impl Default for RackHintCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RackHintCache {
    /// Creates an empty hint cache capped at [`MAX_RACK_HINT_ENTRIES`].
    pub fn new() -> Self {
        Self::with_capacity(MAX_RACK_HINT_ENTRIES)
    }

    /// Creates an empty hint cache with an explicit entry limit (minimum 1).
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            max_entries: max_entries.max(1),
        }
    }

    /// Returns the number of currently stored hints.
    pub fn len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` when the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Records a `resource_id -> rack_id` hint (optionally scoped to `tenant_id`).
    pub fn record(&self, resource_id: &str, rack_id: &str, tenant_id: Option<&str>) {
        let key = resource_id.trim();
        let rid = rack_id.trim();
        if key.is_empty() || rid.is_empty() {
            return;
        }
        let tid = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let Ok(mut guard) = self.entries.write() else {
            return;
        };
        let now = Instant::now();
        if guard.len() >= self.max_entries && !guard.contains_key(key) {
            guard.retain(|_, v| now.saturating_duration_since(v.updated_at) < RACK_HINT_TTL);
        }
        if guard.len() >= self.max_entries
            && !guard.contains_key(key)
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.updated_at)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(
            key.to_owned(),
            RackHintEntry {
                rack_id: rid.to_owned(),
                tenant_id: tid,
                updated_at: now,
            },
        );
    }

    /// Looks up a cached `rack_id` for `resource_id`, enforcing tenant-scope compatibility when
    /// both the request and the stored hint carry a `tenant_id`.
    pub fn lookup(&self, resource_id: &str, tenant_id: Option<&str>) -> Option<String> {
        let key = resource_id.trim();
        if key.is_empty() {
            return None;
        }
        let guard = self.entries.read().ok()?;
        let entry = guard.get(key)?;
        if Instant::now().saturating_duration_since(entry.updated_at) >= RACK_HINT_TTL {
            return None;
        }
        if let (Some(req_tid), Some(entry_tid)) = (
            tenant_id.map(str::trim).filter(|s| !s.is_empty()),
            entry.tenant_id.as_deref(),
        ) && req_tid != entry_tid
        {
            return None;
        }
        Some(entry.rack_id.clone())
    }

    /// Evicts a single resource hint (for example after `sandbox_destroy` or `404`).
    pub fn remove(&self, resource_id: &str) {
        let key = resource_id.trim();
        if key.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.entries.write() {
            guard.remove(key);
        }
    }
}

/// Combined client container maintaining strict separation between data and control planes.
#[derive(Debug, Clone)]
pub struct BoxFabClients {
    rack: RackClient,
    control: ControlClient,
}

impl BoxFabClients {
    /// Builds the shared outbound HTTP client configured from [`CoreConfig`].
    pub fn build_http_client(config: &CoreConfig) -> Result<Client, reqwest::Error> {
        Client::builder()
            .user_agent(concat!("boxfab-mcp/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(config.request_timeout_secs))
            .build()
    }

    /// Builds both isolated plane clients from [`CoreConfig`] using the default
    /// [`ApiKeyRackResolver`] (static `BOXFAB_RACK_URL` override or cached `GET /v1/racks`
    /// discovery).
    pub fn from_config(config: &CoreConfig) -> Result<Self, reqwest::Error> {
        let http = Self::build_http_client(config)?;
        let auth_resolver: Arc<dyn RackAccessResolver> = Arc::new(ApiKeyRackResolver::new(
            config.control_url.clone(),
            config.rack_url.clone(),
            http.clone(),
        ));
        Ok(Self::from_config_with_resolver(config, http, auth_resolver))
    }

    /// Builds both isolated plane clients with a caller-supplied [`RackAccessResolver`].
    pub fn from_config_with_resolver(
        config: &CoreConfig,
        http: Client,
        auth_resolver: Arc<dyn RackAccessResolver>,
    ) -> Self {
        Self {
            rack: RackClient {
                auth_resolver,
                http: http.clone(),
                max_output_bytes: config.max_output_bytes,
                sandbox_hints: RackHintCache::new(),
                snapshot_hints: RackHintCache::new(),
            },
            control: ControlClient {
                base_url: config.control_url.clone(),
                http,
            },
        }
    }

    /// Accesses the data-plane rack client (direct to discovered or overridden rack URL).
    pub fn rack(&self) -> &RackClient {
        &self.rack
    }

    /// Accesses the control-plane client (`BOXFAB_CONTROL_URL`).
    pub fn control(&self) -> &ControlClient {
        &self.control
    }
}

// ---------------------------------------------------------------------------
// Data-Plane Wire Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeSpecWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpu_milli: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_vcpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_mem_mib: Option<u32>,
}

impl ComputeSpecWire {
    /// Returns `true` when no compute overrides were supplied.
    pub fn is_empty(&self) -> bool {
        self.vcpu_milli.is_none()
            && self.max_vcpus.is_none()
            && self.mem_mib.is_none()
            && self.max_mem_mib.is_none()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressConfigWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_domains: Vec<String>,
}

/// Sandbox resource returned by rack Native API endpoints
/// (`sandbox_create`, `sandbox_list`, `sandbox_scale`, `sandbox_fork`, `sandbox_resume`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxWire {
    pub sandbox_id: String,
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_compute: Option<ComputeSpecWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_plugged_mem_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<EgressConfigWire>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretBindingWire {
    pub env_var: String,
    pub secret_ref: String,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateSandboxWireRequest {
    pub template: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compute: Option<ComputeSpecWire>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress: Option<EgressConfigWire>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretBindingWire>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placement: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecWireRequest {
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub timeout_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScaleWireRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_vcpu_milli: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_mem_mib: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ForkWireRequest {
    pub count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub branch_env_overrides: Vec<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResumeWireRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateSnapshotWireRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub memory: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WriteFileWireRequest {
    pub path: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExposePortWireRequest {
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclarativeSpecWire {
    pub base_image: String,
    #[serde(default)]
    pub apt_packages: Vec<String>,
    #[serde(default)]
    pub pip_packages: Vec<String>,
    #[serde(default)]
    pub npm_packages: Vec<String>,
    #[serde(default)]
    pub run_commands: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source_type", rename_all = "snake_case")]
pub enum TemplateSourceWire {
    OciImage { oci_image_ref: String },
    Dockerfile { dockerfile: String },
    Declarative { declarative: DeclarativeSpecWire },
}

impl TemplateSourceWire {
    fn source_type_str(&self) -> &'static str {
        match self {
            Self::OciImage { .. } => "oci_image",
            Self::Dockerfile { .. } => "dockerfile",
            Self::Declarative { .. } => "declarative",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTemplateWireRequest {
    pub name: String,
    #[serde(flatten)]
    pub source: TemplateSourceWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_vcpu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_mem_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_vcpu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_mem_mib: Option<u32>,
}

/// Template metadata returned by rack Native API template endpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateWire {
    pub template_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default)]
    pub has_warm_snapshot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prewarm_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_vcpu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_mem_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_vcpu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_mem_mib: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BuildLogLineWire {
    #[serde(default)]
    timestamp_unix: i64,
    #[serde(default)]
    stage: String,
    #[serde(default)]
    line: String,
}

#[derive(Debug, Clone, Deserialize)]
struct TemplateBuildWire {
    build_id: String,
    #[serde(default)]
    template_name: String,
    #[serde(default)]
    template_id: Option<String>,
    #[serde(default)]
    status: String,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    logs: Vec<BuildLogLineWire>,
    #[serde(default)]
    default_vcpu: Option<u32>,
    #[serde(default)]
    default_mem_mib: Option<u32>,
    #[serde(default)]
    max_vcpu: Option<u32>,
    #[serde(default)]
    max_mem_mib: Option<u32>,
    #[serde(default)]
    template: Option<TemplateWire>,
}

#[derive(Debug, Clone, Deserialize)]
struct BuildStatusEventWire {
    status: String,
    #[serde(default)]
    template_id: Option<String>,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    default_vcpu: Option<u32>,
    #[serde(default)]
    default_mem_mib: Option<u32>,
    #[serde(default)]
    max_vcpu: Option<u32>,
    #[serde(default)]
    max_mem_mib: Option<u32>,
    #[serde(default)]
    template: Option<TemplateWire>,
}

// ---------------------------------------------------------------------------
// Control-Plane Wire Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct TenantSummaryWire {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub billing_mode: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MeWireResponse {
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub tenants: Vec<TenantSummaryWire>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TenantUsageWireResponse {
    pub tenant_id: String,
    pub month: String,
    #[serde(default)]
    pub allocated_vcpu_hours: f64,
    #[serde(default)]
    pub consumed_vcpu_hours: f64,
    #[serde(default)]
    pub allocated_mem_gib_hours: f64,
    #[serde(default)]
    pub active_mem_gib_hours: f64,
    #[serde(default)]
    pub storage_gib_months: f64,
    #[serde(default)]
    pub egress_bytes: u64,
    #[serde(default)]
    pub peak_running_sandboxes: u32,
    #[serde(default)]
    pub peak_paused_sandboxes: u32,
    #[serde(default = "default_zero_usd")]
    pub shared_usage_usd: String,
    #[serde(default = "default_zero_usd")]
    pub dedicated_usage_usd: String,
    #[serde(default = "default_zero_usd")]
    pub dedicated_subscription_usd: String,
    #[serde(default = "default_zero_usd")]
    pub tier_base_fee_usd: String,
    #[serde(default = "default_zero_usd")]
    pub estimated_total_usd: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CreditBalanceWire {
    pub total_credits_usd: String,
    pub accrued_spend_usd: String,
    pub remaining_usd: String,
    pub utilization_pct: f64,
    pub alert_state: String,
    pub billing_hold: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TenantBillingWireResponse {
    pub tenant_id: String,
    pub month: String,
    pub billing_mode: String,
    #[serde(default)]
    pub billing_visible: bool,
    #[serde(default = "default_zero_usd")]
    pub shared_usage_usd: String,
    #[serde(default = "default_zero_usd")]
    pub dedicated_subscription_usd: String,
    #[serde(default = "default_zero_usd")]
    pub tier_base_fee_usd: String,
    #[serde(default = "default_zero_usd")]
    pub estimated_month_spend_usd: String,
    #[serde(default = "default_zero_usd")]
    pub burn_rate_usd_per_day: String,
    #[serde(default)]
    pub credits: Option<CreditBalanceWire>,
}

fn default_zero_usd() -> String {
    "0.00".to_owned()
}

/// Write-only tenant secret metadata returned by `GET /v1/tenants/{id}/secrets`.
///
/// Intentionally omits any secret value or ciphertext fields so secret material is
/// discarded during deserialization and can never be forwarded to MCP clients.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TenantSecretMetadataWire {
    pub name: String,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum TenantSecretsEnvelopeWire {
    Wrapped {
        secrets: Vec<TenantSecretMetadataWire>,
    },
    Bare(Vec<TenantSecretMetadataWire>),
}

impl TenantSecretsEnvelopeWire {
    fn into_secrets(self) -> Vec<TenantSecretMetadataWire> {
        match self {
            Self::Wrapped { secrets } | Self::Bare(secrets) => secrets,
        }
    }
}

// ---------------------------------------------------------------------------
// Data-Plane Client (Direct to Discovered or Overridden Rack Native API)
// ---------------------------------------------------------------------------

/// Direct data-plane client targeting a tenant's BoxFab rack.
///
/// Resolves `(rack_url, rack_bearer)` via [`RackAccessResolver`] and sends all sandbox,
/// snapshot, and template traffic directly to the target rack Native API.
#[derive(Debug, Clone)]
pub struct RackClient {
    auth_resolver: Arc<dyn RackAccessResolver>,
    http: Client,
    max_output_bytes: usize,
    sandbox_hints: RackHintCache,
    snapshot_hints: RackHintCache,
}

impl RackClient {
    /// Looks up a previously cached `rack_id` for `sandbox_id`.
    pub fn lookup_sandbox_rack_hint(
        &self,
        sandbox_id: &str,
        tenant_id: Option<&str>,
    ) -> Option<String> {
        self.sandbox_hints.lookup(sandbox_id, tenant_id)
    }

    /// Evicts a cached `sandbox_id -> rack_id` hint.
    pub fn evict_sandbox_rack_hint(&self, sandbox_id: &str) {
        self.sandbox_hints.remove(sandbox_id);
    }

    /// Looks up a previously cached `rack_id` for `snapshot_id`.
    pub fn lookup_snapshot_rack_hint(
        &self,
        snapshot_id: &str,
        tenant_id: Option<&str>,
    ) -> Option<String> {
        self.snapshot_hints.lookup(snapshot_id, tenant_id)
    }

    /// Evicts a cached `snapshot_id -> rack_id` hint.
    pub fn evict_snapshot_rack_hint(&self, snapshot_id: &str) {
        self.snapshot_hints.remove(snapshot_id);
    }

    pub async fn create_sandbox(
        &self,
        auth: &RequestAuth,
        req: &CreateSandboxWireRequest,
    ) -> Result<Value, ToolError> {
        let (value, access) = self
            .send_rack_json_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes");
                build_request(http, Method::POST, &url, bearer).json(req)
            })
            .await?;

        if let (Some(rid), Some(sid)) = (
            access.rack_id.as_deref(),
            value.get("sandbox_id").and_then(Value::as_str),
        ) {
            self.sandbox_hints
                .record(sid, rid, access.tenant_id.as_deref());
        }
        Ok(value)
    }

    pub async fn exec_sandbox(
        &self,
        auth: &RequestAuth,
        sandbox_id: &str,
        req: &ExecWireRequest,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(sandbox_id, "sandbox_id")?;
        let timeout = Duration::from_secs(u64::from(req.timeout_seconds).saturating_add(15));
        let (mut value, _) = self
            .send_rack_json_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes/{id}/exec");
                build_request(http, Method::POST, &url, bearer)
                    .timeout(timeout)
                    .json(req)
            })
            .await?;
        bound_exec_response(&mut value, self.max_output_bytes);
        Ok(value)
    }

    pub async fn scale_sandbox(
        &self,
        auth: &RequestAuth,
        sandbox_id: &str,
        req: &ScaleWireRequest,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (value, _) = self
            .send_rack_json_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes/{id}/scale");
                build_request(http, Method::POST, &url, bearer).json(req)
            })
            .await?;
        Ok(value)
    }

    pub async fn fork_sandbox(
        &self,
        auth: &RequestAuth,
        sandbox_id: &str,
        req: &ForkWireRequest,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (value, access) = self
            .send_rack_json_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes/{id}/fork");
                build_request(http, Method::POST, &url, bearer).json(req)
            })
            .await?;

        if let Some(rid) = access.rack_id.as_deref() {
            self.sandbox_hints
                .record(sandbox_id, rid, access.tenant_id.as_deref());
            if let Some(branches) = value.get("branches").and_then(Value::as_array) {
                for branch in branches {
                    if let Some(child_id) = branch.get("sandbox_id").and_then(Value::as_str) {
                        self.sandbox_hints
                            .record(child_id, rid, access.tenant_id.as_deref());
                    }
                }
            }
        }
        Ok(value)
    }

    pub async fn pause_sandbox(
        &self,
        auth: &RequestAuth,
        sandbox_id: &str,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (value, _) = self
            .send_rack_json_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes/{id}/pause");
                build_request(http, Method::POST, &url, bearer)
            })
            .await?;
        Ok(value)
    }

    pub async fn resume_sandbox(
        &self,
        auth: &RequestAuth,
        sandbox_id: &str,
        req: &ResumeWireRequest,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (value, _) = self
            .send_rack_json_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes/{id}/resume");
                build_request(http, Method::POST, &url, bearer).json(req)
            })
            .await?;
        Ok(value)
    }

    pub async fn read_file(
        &self,
        auth: &RequestAuth,
        sandbox_id: &str,
        path: &str,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(sandbox_id, "sandbox_id")?;
        let encoded_path = encode_query_value(path);
        let (raw, _) = self
            .send_rack_text_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes/{id}/files?path={encoded_path}");
                build_request(http, Method::GET, &url, bearer)
            })
            .await?;

        if let Ok(mut parsed) = serde_json::from_str::<Value>(&raw) {
            if let Some(obj) = parsed.as_object_mut() {
                bound_read_file_response(obj, self.max_output_bytes);
                obj.entry("path".to_owned())
                    .or_insert_with(|| Value::String(path.to_owned()));
            }
            return Ok(parsed);
        }

        let sandbox_id_trimmed = sandbox_id.trim();
        let (bounded, truncated, omitted) = truncate_utf8(&raw, self.max_output_bytes);
        let mut out = json!({
            "sandbox_id": sandbox_id_trimmed,
            "path": path,
            "content": bounded,
            "truncated": truncated,
        });
        if truncated && let Some(obj) = out.as_object_mut() {
            obj.insert("bytes_omitted".to_owned(), json!(omitted));
        }
        Ok(out)
    }

    pub async fn write_file(
        &self,
        auth: &RequestAuth,
        sandbox_id: &str,
        req: &WriteFileWireRequest,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (raw, _) = self
            .send_rack_text_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes/{id}/files");
                build_request(http, Method::PUT, &url, bearer).json(req)
            })
            .await?;
        if raw.trim().is_empty() {
            return Ok(json!({
                "ok": true,
                "sandbox_id": sandbox_id.trim(),
                "path": req.path,
                "bytes_written": req.content.len(),
            }));
        }
        serde_json::from_str(&raw).map_err(|err| ToolError::UpstreamDecode {
            plane: "data",
            message: format!("failed to decode write_file response JSON: {err}"),
        })
    }

    pub async fn expose_port(
        &self,
        auth: &RequestAuth,
        sandbox_id: &str,
        port: u16,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(sandbox_id, "sandbox_id")?;
        let payload = ExposePortWireRequest { port };
        let (value, _) = self
            .send_rack_json_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes/{id}/ports");
                build_request(http, Method::POST, &url, bearer).json(&payload)
            })
            .await?;
        Ok(value)
    }

    pub async fn list_sandboxes(
        &self,
        auth: &RequestAuth,
        state_filter: Option<&str>,
    ) -> Result<Value, ToolError> {
        let suffix = match state_filter {
            Some(state) if !state.trim().is_empty() => {
                format!("/v1/sandboxes?state={}", encode_query_value(state.trim()))
            }
            _ => "/v1/sandboxes".to_owned(),
        };
        let (value, access) = self
            .send_rack_json_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}{suffix}");
                build_request(http, Method::GET, &url, bearer)
            })
            .await?;

        if let Some(rid) = access.rack_id.as_deref()
            && let Some(sandboxes) = value.get("sandboxes").and_then(Value::as_array)
        {
            for item in sandboxes {
                if let Some(sid) = item.get("sandbox_id").and_then(Value::as_str) {
                    self.sandbox_hints
                        .record(sid, rid, access.tenant_id.as_deref());
                }
            }
        }
        Ok(value)
    }

    pub async fn destroy_sandbox(
        &self,
        auth: &RequestAuth,
        sandbox_id: &str,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(sandbox_id, "sandbox_id")?;
        let res = self
            .send_rack_text_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes/{id}");
                build_request(http, Method::DELETE, &url, bearer)
            })
            .await;

        match res {
            Ok((raw, _)) => {
                self.sandbox_hints.remove(sandbox_id);
                if raw.trim().is_empty() {
                    return Ok(json!({
                        "destroyed": true,
                        "sandbox_id": sandbox_id.trim(),
                    }));
                }
                serde_json::from_str(&raw).map_err(|err| ToolError::UpstreamDecode {
                    plane: "data",
                    message: format!("failed to decode destroy_sandbox response JSON: {err}"),
                })
            }
            Err(err) => {
                if matches!(
                    err,
                    ToolError::UpstreamHttp {
                        status: StatusCode::NOT_FOUND,
                        ..
                    }
                ) {
                    self.sandbox_hints.remove(sandbox_id);
                }
                Err(err)
            }
        }
    }

    pub async fn create_snapshot(
        &self,
        auth: &RequestAuth,
        sandbox_id: &str,
        req: &CreateSnapshotWireRequest,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (value, access) = self
            .send_rack_json_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/sandboxes/{id}/snapshots");
                build_request(http, Method::POST, &url, bearer).json(req)
            })
            .await?;

        if let (Some(rid), Some(snap_id)) = (
            access.rack_id.as_deref(),
            value.get("snapshot_id").and_then(Value::as_str),
        ) {
            self.snapshot_hints
                .record(snap_id, rid, access.tenant_id.as_deref());
        }
        Ok(value)
    }

    pub async fn list_snapshots(
        &self,
        auth: &RequestAuth,
        sandbox_id: Option<&str>,
        name: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Value, ToolError> {
        let mut params = Vec::new();
        if let Some(sid) = sandbox_id.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("sandbox_id={}", encode_query_value(sid)));
        }
        if let Some(n) = name.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("name={}", encode_query_value(n)));
        }
        if let Some(lim) = limit {
            params.push(format!("limit={lim}"));
        }
        let suffix = if params.is_empty() {
            "/v1/snapshots".to_owned()
        } else {
            format!("/v1/snapshots?{}", params.join("&"))
        };

        let (value, access) = self
            .send_rack_json_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}{suffix}");
                build_request(http, Method::GET, &url, bearer)
            })
            .await?;

        if let Some(rid) = access.rack_id.as_deref()
            && let Some(snaps) = value.get("snapshots").and_then(Value::as_array)
        {
            for snap in snaps {
                if let Some(snap_id) = snap.get("snapshot_id").and_then(Value::as_str) {
                    self.snapshot_hints
                        .record(snap_id, rid, access.tenant_id.as_deref());
                }
            }
        }
        Ok(value)
    }

    pub async fn delete_snapshot(
        &self,
        auth: &RequestAuth,
        snapshot_id: &str,
    ) -> Result<Value, ToolError> {
        let id = encode_path_segment(snapshot_id, "snapshot_id")?;
        let res = self
            .send_rack_text_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/snapshots/{id}");
                build_request(http, Method::DELETE, &url, bearer)
            })
            .await;

        match res {
            Ok((raw, _)) => {
                self.snapshot_hints.remove(snapshot_id);
                if raw.trim().is_empty() {
                    return Ok(json!({
                        "deleted": true,
                        "snapshot_id": snapshot_id.trim(),
                    }));
                }
                serde_json::from_str(&raw).map_err(|err| ToolError::UpstreamDecode {
                    plane: "data",
                    message: format!("failed to decode delete_snapshot response JSON: {err}"),
                })
            }
            Err(err) => {
                if matches!(
                    err,
                    ToolError::UpstreamHttp {
                        status: StatusCode::NOT_FOUND,
                        ..
                    }
                ) {
                    self.snapshot_hints.remove(snapshot_id);
                }
                Err(err)
            }
        }
    }

    /// Starts an asynchronous template build via `POST /v1/templates/builds`, streams progress
    /// via `GET /v1/templates/builds/{build_id}/logs` (SSE), and falls back to polling
    /// `GET /v1/templates/builds/{build_id}` until completion or wait timeout.
    pub async fn build_template(
        &self,
        auth: &RequestAuth,
        req: &BuildTemplateWireRequest,
        wait_timeout_secs: u64,
    ) -> Result<Value, ToolError> {
        let (initial_raw, _) = self
            .send_rack_text_with_access(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/templates/builds");
                build_request(http, Method::POST, &url, bearer).json(req)
            })
            .await?;

        let mut build: TemplateBuildWire =
            serde_json::from_str(&initial_raw).map_err(|err| ToolError::UpstreamDecode {
                plane: "data",
                message: format!("failed to decode async template build response: {err}"),
            })?;

        if build.template_name.trim().is_empty() {
            build.template_name = req.name.clone();
        }

        let deadline = TokioInstant::now() + Duration::from_secs(wait_timeout_secs.max(1));

        if !is_terminal_build_status(&build.status) {
            // Primary path: stream SSE build logs & status events until terminal state.
            match self
                .stream_template_build_sse(auth, &build.build_id, deadline)
                .await
            {
                Ok(sse_update) => {
                    if !sse_update.logs.is_empty() {
                        build.logs = sse_update.logs;
                    }
                    if let Some(status_ev) = sse_update.last_status {
                        build.status = status_ev.status;
                        if status_ev.template_id.is_some() {
                            build.template_id = status_ev.template_id;
                        }
                        if status_ev.duration_ms > 0 {
                            build.duration_ms = status_ev.duration_ms;
                        }
                        if status_ev.error.is_some() {
                            build.error = status_ev.error;
                        }
                        if status_ev.default_vcpu.is_some() {
                            build.default_vcpu = status_ev.default_vcpu;
                        }
                        if status_ev.default_mem_mib.is_some() {
                            build.default_mem_mib = status_ev.default_mem_mib;
                        }
                        if status_ev.max_vcpu.is_some() {
                            build.max_vcpu = status_ev.max_vcpu;
                        }
                        if status_ev.max_mem_mib.is_some() {
                            build.max_mem_mib = status_ev.max_mem_mib;
                        }
                        if status_ev.template.is_some() {
                            build.template = status_ev.template;
                        }
                    }
                }
                Err(err) if err.is_unauthorized() => return Err(err),
                Err(err) => {
                    tracing::debug!(
                        build_id = %build.build_id,
                        error = %err,
                        "template build SSE stream did not complete; falling back to status polling"
                    );
                }
            }
        }

        // Fallback path: poll GET /v1/templates/builds/{build_id} until terminal status or deadline.
        if !is_terminal_build_status(&build.status) && TokioInstant::now() < deadline {
            let encoded_id = encode_path_segment(&build.build_id, "build_id")?;
            let mut backoff_ms: u64 = 150;
            while TokioInstant::now() < deadline {
                let (poll_raw, _) = self
                    .send_rack_text_with_access(auth, |http, base_url, bearer| {
                        let url = format!("{base_url}/v1/templates/builds/{encoded_id}");
                        build_request(http, Method::GET, &url, bearer)
                    })
                    .await?;
                let polled: TemplateBuildWire =
                    serde_json::from_str(&poll_raw).map_err(|err| ToolError::UpstreamDecode {
                        plane: "data",
                        message: format!("failed to decode template build status JSON: {err}"),
                    })?;
                let prev_default_vcpu = build.default_vcpu;
                let prev_default_mem_mib = build.default_mem_mib;
                let prev_max_vcpu = build.max_vcpu;
                let prev_max_mem_mib = build.max_mem_mib;
                let prev_template = build.template.take();
                build = polled;
                build.default_vcpu = build.default_vcpu.or(prev_default_vcpu);
                build.default_mem_mib = build.default_mem_mib.or(prev_default_mem_mib);
                build.max_vcpu = build.max_vcpu.or(prev_max_vcpu);
                build.max_mem_mib = build.max_mem_mib.or(prev_max_mem_mib);
                build.template = build.template.or(prev_template);
                if build.template_name.trim().is_empty() {
                    build.template_name = req.name.clone();
                }
                if is_terminal_build_status(&build.status) {
                    break;
                }
                let remaining = deadline.saturating_duration_since(TokioInstant::now());
                if remaining.is_zero() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms).min(remaining)).await;
                backoff_ms = (backoff_ms * 2).min(2000);
            }
        }

        let (bounded_logs, logs_truncated, logs_omitted) =
            bound_build_logs(&build.logs, self.max_output_bytes);

        if build.status.eq_ignore_ascii_case("failed") {
            let msg = build
                .error
                .filter(|e| !e.trim().is_empty())
                .unwrap_or_else(|| "template build failed".to_owned());
            return Err(ToolError::TemplateBuildFailed {
                build_id: build.build_id,
                template_name: build.template_name,
                message: msg,
                duration_ms: build.duration_ms,
                logs: bounded_logs,
                logs_truncated,
            });
        }

        let effective_template_id = build.template_id.clone().or_else(|| {
            build
                .template
                .as_ref()
                .map(|t| t.template_id.clone())
                .filter(|id| !id.trim().is_empty())
        });
        let default_vcpu = build
            .default_vcpu
            .or_else(|| build.template.as_ref().and_then(|t| t.default_vcpu));
        let default_mem_mib = build
            .default_mem_mib
            .or_else(|| build.template.as_ref().and_then(|t| t.default_mem_mib));
        let max_vcpu = build
            .max_vcpu
            .or_else(|| build.template.as_ref().and_then(|t| t.max_vcpu));
        let max_mem_mib = build
            .max_mem_mib
            .or_else(|| build.template.as_ref().and_then(|t| t.max_mem_mib));

        let mut out = json!({
            "build_id": build.build_id,
            "template_id": effective_template_id,
            "name": build.template_name,
            "template_name": build.template_name,
            "status": build.status,
            "source_type": req.source.source_type_str(),
            "has_warm_snapshot": req.ready_command.is_some(),
            "duration_ms": build.duration_ms,
            "logs": bounded_logs,
            "logs_truncated": logs_truncated,
        });
        if let Some(obj) = out.as_object_mut() {
            if let Some(v) = default_vcpu {
                obj.insert("default_vcpu".to_owned(), json!(v));
            }
            if let Some(v) = default_mem_mib {
                obj.insert("default_mem_mib".to_owned(), json!(v));
            }
            if let Some(v) = max_vcpu {
                obj.insert("max_vcpu".to_owned(), json!(v));
            }
            if let Some(v) = max_mem_mib {
                obj.insert("max_mem_mib".to_owned(), json!(v));
            }
            if logs_omitted > 0 {
                obj.insert("logs_lines_omitted".to_owned(), json!(logs_omitted));
            }
            if !is_terminal_build_status(&build.status) {
                obj.insert("in_progress".to_owned(), Value::Bool(true));
                obj.insert(
                    "message".to_owned(),
                    Value::String(
                        "Template build is still running asynchronously on the rack.".to_owned(),
                    ),
                );
            }
        }
        Ok(out)
    }

    async fn stream_template_build_sse(
        &self,
        auth: &RequestAuth,
        build_id: &str,
        deadline: TokioInstant,
    ) -> Result<SseBuildOutcome, ToolError> {
        let encoded_id = encode_path_segment(build_id, "build_id")?;
        let remaining = deadline.saturating_duration_since(TokioInstant::now());
        if remaining.is_zero() {
            return Ok(SseBuildOutcome::default());
        }

        let response = self
            .send_rack_response_for_stream(auth, |http, base_url, bearer| {
                let url = format!("{base_url}/v1/templates/builds/{encoded_id}/logs");
                build_request(http, Method::GET, &url, bearer)
                    .header("accept", "text/event-stream")
                    .timeout(remaining)
            })
            .await?;

        let mut resp = response;
        let mut outcome = SseBuildOutcome::default();
        let mut parser = SseFrameParser::default();

        while let Ok(chunk_res) = tokio::time::timeout_at(deadline, resp.chunk()).await {
            match chunk_res {
                Ok(Some(bytes)) => {
                    if parser.push_bytes(&bytes, &mut outcome) {
                        break;
                    }
                }
                Ok(None) => {
                    parser.finish(&mut outcome);
                    break;
                }
                Err(err) => {
                    tracing::debug!(error = %err.without_url(), "SSE stream read interrupted");
                    break;
                }
            }
        }

        Ok(outcome)
    }

    async fn send_rack_response_for_stream<F>(
        &self,
        auth: &RequestAuth,
        make_request: F,
    ) -> Result<reqwest::Response, ToolError>
    where
        F: Fn(&Client, &str, Option<&RedactedSecret>) -> RequestBuilder,
    {
        let access = self.auth_resolver.resolve(auth, false).await?;
        match send_streaming_response(
            "data",
            make_request(&self.http, &access.rack_url, access.rack_bearer.as_ref()),
            access.rack_bearer.is_some(),
        )
        .await
        {
            Ok(resp) => Ok(resp),
            Err(ToolError::UpstreamHttp {
                status: StatusCode::UNAUTHORIZED,
                ..
            }) if access.is_minted_rack_token => {
                if let (Some(key), Some(bearer)) = (&access.cache_key, &access.rack_bearer) {
                    self.auth_resolver.evict_for_token_and_bearer(key, bearer);
                }
                let refreshed = self.auth_resolver.resolve(auth, false).await?;
                let retry_res = send_streaming_response(
                    "data",
                    make_request(
                        &self.http,
                        &refreshed.rack_url,
                        refreshed.rack_bearer.as_ref(),
                    ),
                    refreshed.rack_bearer.is_some(),
                )
                .await;
                if matches!(
                    retry_res,
                    Err(ToolError::UpstreamHttp {
                        status: StatusCode::UNAUTHORIZED,
                        ..
                    })
                ) && let (Some(key), Some(bearer)) =
                    (&refreshed.cache_key, &refreshed.rack_bearer)
                {
                    self.auth_resolver.evict_for_token_and_bearer(key, bearer);
                }
                retry_res
            }
            Err(err @ ToolError::UpstreamTransport { .. }) => {
                if let Some(ref key) = access.cache_key {
                    self.auth_resolver
                        .evict_for_token_and_url(key, &access.rack_url);
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Executes a direct data-plane request with automatic 401 self-heal for minted Ed25519
    /// rack tokens (evict stale cached token, mint fresh token once, and retry once) and
    /// automatic cache eviction on upstream transport failures.
    async fn send_rack_text_with_access<F>(
        &self,
        auth: &RequestAuth,
        make_request: F,
    ) -> Result<(String, ResolvedRackAccess), ToolError>
    where
        F: Fn(&Client, &str, Option<&RedactedSecret>) -> RequestBuilder,
    {
        let access = self.auth_resolver.resolve(auth, false).await?;
        let builder = make_request(&self.http, &access.rack_url, access.rack_bearer.as_ref());

        match send_text("data", builder, access.rack_bearer.is_some()).await {
            Ok(body) => Ok((body, access)),
            Err(ToolError::UpstreamHttp {
                status: StatusCode::UNAUTHORIZED,
                ..
            }) if access.is_minted_rack_token => {
                if let (Some(key), Some(bearer)) = (&access.cache_key, &access.rack_bearer) {
                    self.auth_resolver.evict_for_token_and_bearer(key, bearer);
                }
                tracing::debug!(
                    "rack returned 401 for minted Ed25519 rack token; evicting cache and retrying once"
                );
                let refreshed = self.auth_resolver.resolve(auth, false).await?;
                let retry_builder = make_request(
                    &self.http,
                    &refreshed.rack_url,
                    refreshed.rack_bearer.as_ref(),
                );
                match send_text("data", retry_builder, refreshed.rack_bearer.is_some()).await {
                    Ok(body) => Ok((body, refreshed)),
                    Err(err) => {
                        if matches!(
                            err,
                            ToolError::UpstreamHttp {
                                status: StatusCode::UNAUTHORIZED,
                                ..
                            }
                        ) && let (Some(key), Some(bearer)) =
                            (&refreshed.cache_key, &refreshed.rack_bearer)
                        {
                            self.auth_resolver.evict_for_token_and_bearer(key, bearer);
                        } else if matches!(err, ToolError::UpstreamTransport { .. })
                            && let Some(ref key) = refreshed.cache_key
                        {
                            self.auth_resolver
                                .evict_for_token_and_url(key, &refreshed.rack_url);
                        }
                        Err(err)
                    }
                }
            }
            Err(err @ ToolError::UpstreamTransport { .. }) => {
                if let Some(ref key) = access.cache_key {
                    self.auth_resolver
                        .evict_for_token_and_url(key, &access.rack_url);
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    async fn send_rack_json_with_access<F>(
        &self,
        auth: &RequestAuth,
        make_request: F,
    ) -> Result<(Value, ResolvedRackAccess), ToolError>
    where
        F: Fn(&Client, &str, Option<&RedactedSecret>) -> RequestBuilder,
    {
        let (body, access) = self.send_rack_text_with_access(auth, make_request).await?;
        let parsed = serde_json::from_str(&body).map_err(|err| ToolError::UpstreamDecode {
            plane: "data",
            message: format!("failed to decode JSON response: {err}"),
        })?;
        Ok((parsed, access))
    }
}

#[derive(Debug, Default)]
struct SseBuildOutcome {
    logs: Vec<BuildLogLineWire>,
    last_status: Option<BuildStatusEventWire>,
}

#[derive(Debug, Default)]
struct SseFrameParser {
    pending: Vec<u8>,
    event_name: Option<String>,
    data_lines: Vec<String>,
}

impl SseFrameParser {
    /// Consumes a chunk of raw bytes; returns `true` when a terminal `status` event was received.
    fn push_bytes(&mut self, bytes: &[u8], out: &mut SseBuildOutcome) -> bool {
        for &b in bytes {
            if b == b'\n' {
                let mut line_bytes = std::mem::take(&mut self.pending);
                if line_bytes.last() == Some(&b'\r') {
                    line_bytes.pop();
                }
                let line = String::from_utf8_lossy(&line_bytes);
                if self.process_line(&line, out) {
                    return true;
                }
            } else if self.pending.len() < MAX_SSE_LINE_BYTES {
                self.pending.push(b);
            }
        }
        false
    }

    fn finish(&mut self, out: &mut SseBuildOutcome) {
        if !self.pending.is_empty() {
            let mut line_bytes = std::mem::take(&mut self.pending);
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes);
            let _ = self.process_line(&line, out);
        }
        let _ = self.flush_event(out);
    }

    fn process_line(&mut self, line: &str, out: &mut SseBuildOutcome) -> bool {
        if line.is_empty() {
            return self.flush_event(out);
        }
        if line.starts_with(':') {
            return false;
        }
        if let Some(ev) = line.strip_prefix("event:") {
            self.event_name = Some(ev.trim().to_owned());
        } else if let Some(data) = line.strip_prefix("data:") {
            self.data_lines
                .push(data.strip_prefix(' ').unwrap_or(data).to_owned());
        }
        false
    }

    fn flush_event(&mut self, out: &mut SseBuildOutcome) -> bool {
        let ev = self.event_name.take();
        if self.data_lines.is_empty() {
            return false;
        }
        let payload = self.data_lines.join("\n");
        self.data_lines.clear();

        match ev.as_deref() {
            Some("log") => {
                if let Ok(line) = serde_json::from_str::<BuildLogLineWire>(&payload) {
                    if out.logs.len() >= MAX_COLLECTED_BUILD_LOGS {
                        out.logs.remove(0);
                    }
                    out.logs.push(line);
                }
                false
            }
            Some("status") => {
                if let Ok(status_ev) = serde_json::from_str::<BuildStatusEventWire>(&payload) {
                    let terminal = is_terminal_build_status(&status_ev.status);
                    out.last_status = Some(status_ev);
                    return terminal;
                }
                false
            }
            _ => false,
        }
    }
}

fn is_terminal_build_status(status: &str) -> bool {
    status.eq_ignore_ascii_case("ready") || status.eq_ignore_ascii_case("failed")
}

/// Bounds template build logs to `max_output_bytes`, retaining the most recent tail lines.
fn bound_build_logs(
    logs: &[BuildLogLineWire],
    max_output_bytes: usize,
) -> (Vec<Value>, bool, usize) {
    let mut kept_rev: Vec<Value> = Vec::new();
    let mut used_bytes: usize = 0;

    for entry in logs.iter().rev() {
        let val = json!({
            "timestamp_unix": entry.timestamp_unix,
            "stage": entry.stage,
            "line": entry.line,
        });
        let item_bytes = serde_json::to_string(&val).map(|s| s.len()).unwrap_or(64) + 2;
        if !kept_rev.is_empty() && used_bytes.saturating_add(item_bytes) > max_output_bytes {
            break;
        }
        if kept_rev.is_empty() && item_bytes > max_output_bytes {
            let (bounded_line, _, _) =
                truncate_utf8(&entry.line, max_output_bytes.saturating_sub(64));
            kept_rev.push(json!({
                "timestamp_unix": entry.timestamp_unix,
                "stage": entry.stage,
                "line": bounded_line,
            }));
            break;
        }
        used_bytes = used_bytes.saturating_add(item_bytes);
        kept_rev.push(val);
    }

    kept_rev.reverse();
    let omitted = logs.len().saturating_sub(kept_rev.len());
    (kept_rev, omitted > 0, omitted)
}

fn bound_read_file_response(obj: &mut serde_json::Map<String, Value>, max_output_bytes: usize) {
    let Some(content) = obj
        .get("content")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
    else {
        return;
    };

    let is_base64 = obj
        .get("encoding")
        .and_then(Value::as_str)
        .is_some_and(|enc| enc.trim().eq_ignore_ascii_case("base64"));

    let upstream_trunc = obj
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if is_base64 {
        if content.len() <= max_output_bytes {
            obj.insert("truncated".to_owned(), Value::Bool(upstream_trunc));
            return;
        }

        match BASE64_STANDARD.decode(content.trim().as_bytes()) {
            Ok(decoded) => {
                // Every 3 raw bytes encode to 4 base64 characters without padding drift.
                let max_raw_bytes = (max_output_bytes / 4) * 3;
                if decoded.len() > max_raw_bytes {
                    let omitted = decoded.len() - max_raw_bytes;
                    let reencoded = BASE64_STANDARD.encode(&decoded[..max_raw_bytes]);
                    obj.insert("content".to_owned(), Value::String(reencoded));
                    obj.insert("truncated".to_owned(), Value::Bool(true));
                    obj.insert("bytes_omitted".to_owned(), json!(omitted));
                } else {
                    let reencoded = BASE64_STANDARD.encode(&decoded);
                    obj.insert("content".to_owned(), Value::String(reencoded));
                    obj.insert("truncated".to_owned(), Value::Bool(upstream_trunc));
                }
            }
            Err(_) => {
                obj.insert("content".to_owned(), Value::String(String::new()));
                obj.insert("truncated".to_owned(), Value::Bool(true));
                obj.insert("bytes_omitted".to_owned(), json!(content.len()));
                obj.insert(
                    "truncation_note".to_owned(),
                    Value::String(
                        "Binary base64 payload exceeded max_output_bytes and could not be decoded for byte-aligned truncation."
                            .to_owned(),
                    ),
                );
            }
        }
        return;
    }

    let (bounded, was_trunc, omitted) = truncate_utf8(&content, max_output_bytes);
    obj.insert("content".to_owned(), Value::String(bounded));
    obj.insert(
        "truncated".to_owned(),
        Value::Bool(upstream_trunc || was_trunc),
    );
    if was_trunc {
        obj.insert("bytes_omitted".to_owned(), json!(omitted));
    }
}

fn build_request(
    http: &Client,
    method: Method,
    url: &str,
    bearer: Option<&RedactedSecret>,
) -> RequestBuilder {
    let mut req = http.request(method, url);
    if let Some(secret) = bearer {
        req = req.bearer_auth(secret.expose());
    }
    req
}

// ---------------------------------------------------------------------------
// Control-Plane Client (`BOXFAB_CONTROL_URL` ONLY)
// ---------------------------------------------------------------------------

/// Control-plane client targeting `BOXFAB_CONTROL_URL`.
///
/// By construction, this type has no access to `BOXFAB_RACK_URL`.
#[derive(Debug, Clone)]
pub struct ControlClient {
    base_url: String,
    http: Client,
}

impl ControlClient {
    pub async fn get_me(&self, auth: &RequestAuth) -> Result<MeWireResponse, ToolError> {
        let url = format!("{}/v1/me", self.base_url);
        let builder = self.request(Method::GET, &url, auth.control_bearer.as_ref());
        send_typed("control", builder, auth.control_bearer.is_some()).await
    }

    pub async fn get_tenant_usage(
        &self,
        auth: &RequestAuth,
        tenant_id: &str,
        month: Option<&str>,
    ) -> Result<TenantUsageWireResponse, ToolError> {
        let id = encode_path_segment(tenant_id, "tenant_id")?;
        let url = match month {
            Some(m) => format!(
                "{}/v1/tenants/{id}/usage?month={}",
                self.base_url,
                encode_query_value(m)
            ),
            None => format!("{}/v1/tenants/{id}/usage", self.base_url),
        };
        let builder = self.request(Method::GET, &url, auth.control_bearer.as_ref());
        send_typed("control", builder, auth.control_bearer.is_some()).await
    }

    /// Best-effort fetch of `/v1/tenants/{id}/billing`; returns `None` when not available.
    pub async fn get_tenant_billing_if_available(
        &self,
        auth: &RequestAuth,
        tenant_id: &str,
        month: Option<&str>,
    ) -> Option<TenantBillingWireResponse> {
        let id = encode_path_segment(tenant_id, "tenant_id").ok()?;
        let url = match month {
            Some(m) => format!(
                "{}/v1/tenants/{id}/billing?month={}",
                self.base_url,
                encode_query_value(m)
            ),
            None => format!("{}/v1/tenants/{id}/billing", self.base_url),
        };
        let builder = self.request(Method::GET, &url, auth.control_bearer.as_ref());
        match builder.send().await {
            Ok(resp) if resp.status().is_success() => {
                match resp.json::<TenantBillingWireResponse>().await {
                    Ok(parsed) => Some(parsed),
                    Err(err) => {
                        tracing::debug!(error = %err, "optional tenant billing response decode skipped");
                        None
                    }
                }
            }
            Ok(resp) => {
                tracing::debug!(
                    status = resp.status().as_u16(),
                    "optional tenant billing endpoint unavailable"
                );
                None
            }
            Err(err) => {
                tracing::debug!(error = %err, "optional tenant billing fetch skipped");
                None
            }
        }
    }

    /// Lists write-only tenant secret metadata from `GET /v1/tenants/{id}/secrets`.
    ///
    /// Decodes metadata-only fields (`name`, `allowed_hosts`, `header_name`, `version`,
    /// `updated_at`); secret values are never deserialized or exposed.
    pub async fn list_tenant_secrets(
        &self,
        auth: &RequestAuth,
        tenant_id: &str,
    ) -> Result<Vec<TenantSecretMetadataWire>, ToolError> {
        let id = encode_path_segment(tenant_id, "tenant_id")?;
        let url = format!("{}/v1/tenants/{id}/secrets", self.base_url);
        let builder = self.request(Method::GET, &url, auth.control_bearer.as_ref());
        let envelope: TenantSecretsEnvelopeWire =
            send_typed("control", builder, auth.control_bearer.is_some()).await?;
        Ok(envelope.into_secrets())
    }

    fn request(
        &self,
        method: Method,
        url: &str,
        bearer: Option<&RedactedSecret>,
    ) -> RequestBuilder {
        let mut req = self.http.request(method, url);
        if let Some(secret) = bearer {
            req = req.bearer_auth(secret.expose());
        }
        req
    }
}

// ---------------------------------------------------------------------------
// Shared HTTP & Encoding Helpers
// ---------------------------------------------------------------------------

/// Validates and percent-encodes a single URL path segment, rejecting path traversal characters.
pub fn encode_path_segment(raw: &str, field_name: &str) -> Result<String, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ToolError::InvalidArguments(format!(
            "'{field_name}' must not be empty"
        )));
    }
    if trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ToolError::InvalidArguments(format!(
            "'{field_name}' contains invalid path characters"
        )));
    }
    Ok(utf8_percent_encode(trimmed, UNRESERVED_ENCODE_SET).to_string())
}

/// Percent-encodes a URL query parameter value safely.
pub fn encode_query_value(raw: &str) -> String {
    utf8_percent_encode(raw, UNRESERVED_ENCODE_SET).to_string()
}

fn bound_exec_response(value: &mut Value, max_output_bytes: usize) {
    let Some(obj) = value.as_object_mut() else {
        return;
    };

    let upstream_truncated = obj
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut any_truncated = upstream_truncated;

    for (field, flag_key, omitted_key) in [
        ("stdout", "stdout_truncated", "stdout_bytes_omitted"),
        ("stderr", "stderr_truncated", "stderr_bytes_omitted"),
    ] {
        if let Some(text) = obj
            .get(field)
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        {
            let (bounded, was_trunc, omitted) = truncate_utf8(&text, max_output_bytes);
            if was_trunc {
                any_truncated = true;
                obj.insert(field.to_owned(), Value::String(bounded));
                obj.insert(flag_key.to_owned(), Value::Bool(true));
                obj.insert(omitted_key.to_owned(), json!(omitted));
            }
        }
    }

    obj.insert("truncated".to_owned(), Value::Bool(any_truncated));
}

async fn send_streaming_response(
    plane: &'static str,
    builder: RequestBuilder,
    had_bearer_token: bool,
) -> Result<reqwest::Response, ToolError> {
    let response = builder
        .send()
        .await
        .map_err(|err| ToolError::UpstreamTransport {
            plane,
            is_timeout: err.is_timeout(),
            message: err.without_url().to_string(),
        })?;

    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        return Err(parse_http_error(plane, status, &body, had_bearer_token));
    }

    Ok(response)
}

async fn send_text(
    plane: &'static str,
    builder: RequestBuilder,
    had_bearer_token: bool,
) -> Result<String, ToolError> {
    let response = builder
        .send()
        .await
        .map_err(|err| ToolError::UpstreamTransport {
            plane,
            is_timeout: err.is_timeout(),
            message: err.without_url().to_string(),
        })?;

    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|err| ToolError::UpstreamTransport {
            plane,
            is_timeout: err.is_timeout(),
            message: format!("failed reading response body: {}", err.without_url()),
        })?;

    if !status.is_success() {
        return Err(parse_http_error(plane, status, &body, had_bearer_token));
    }

    Ok(body)
}

/// Sends an outbound request and decodes the JSON response into `T`, mapping non-2xx responses
/// and transport errors into structured [`ToolError`] values.
pub async fn send_typed<T: for<'de> Deserialize<'de>>(
    plane: &'static str,
    builder: RequestBuilder,
    had_bearer_token: bool,
) -> Result<T, ToolError> {
    let body = send_text(plane, builder, had_bearer_token).await?;
    serde_json::from_str(&body).map_err(|err| ToolError::UpstreamDecode {
        plane,
        message: format!("failed to decode typed JSON response: {err}"),
    })
}

fn parse_http_error(
    plane: &'static str,
    status: StatusCode,
    body: &str,
    had_bearer_token: bool,
) -> ToolError {
    #[derive(Deserialize)]
    struct UpstreamErrJson {
        #[serde(default)]
        error: Option<String>,
        #[serde(default)]
        message: Option<String>,
    }

    if let Ok(parsed) = serde_json::from_str::<UpstreamErrJson>(body) {
        let message = parsed
            .message
            .filter(|m| !m.trim().is_empty())
            .or_else(|| parsed.error.clone())
            .unwrap_or_else(|| status.canonical_reason().unwrap_or("HTTP error").to_owned());
        let (bounded_msg, _, _) = truncate_utf8(&message, MAX_ERROR_BODY_BYTES);
        return ToolError::UpstreamHttp {
            plane,
            status,
            upstream_error: parsed.error,
            message: bounded_msg,
            had_bearer_token,
        };
    }

    let trimmed = body.trim();
    let message = if trimmed.is_empty() {
        status.canonical_reason().unwrap_or("HTTP error").to_owned()
    } else {
        let (bounded, _, _) = truncate_utf8(trimmed, MAX_ERROR_BODY_BYTES);
        bounded
    };

    ToolError::UpstreamHttp {
        plane,
        status,
        upstream_error: None,
        message,
        had_bearer_token,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segment_rejects_traversal_and_encodes_safely() {
        assert!(encode_path_segment("../templates", "sandbox_id").is_err());
        assert!(encode_path_segment("sb/123", "sandbox_id").is_err());
        assert!(encode_path_segment("..", "sandbox_id").is_err());
        assert!(encode_path_segment("   ", "sandbox_id").is_err());
        assert_eq!(
            encode_path_segment("sb-019abc_1.2", "sandbox_id").expect("valid id"),
            "sb-019abc_1.2"
        );
    }

    #[test]
    fn query_value_encodes_paths_with_spaces_and_symbols() {
        assert_eq!(
            encode_query_value("/workspace/a b?c=1&d#e"),
            "%2Fworkspace%2Fa%20b%3Fc%3D1%26d%23e"
        );
    }

    #[test]
    fn rack_hint_cache_enforces_capacity_and_tenant_isolation() {
        let cache = RackHintCache::with_capacity(2);
        cache.record("sb-1", "us-west1", Some("ten-a"));
        cache.record("sb-2", "eu-central-1", Some("ten-b"));
        assert_eq!(cache.len(), 2);

        assert_eq!(
            cache.lookup("sb-1", Some("ten-a")).as_deref(),
            Some("us-west1")
        );
        assert_eq!(cache.lookup("sb-1", None).as_deref(), Some("us-west1"));
        assert!(cache.lookup("sb-1", Some("ten-b")).is_none());

        cache.record("sb-3", "ap-east-1", Some("ten-a"));
        assert_eq!(cache.len(), 2);
        cache.remove("sb-3");
        assert!(cache.lookup("sb-3", Some("ten-a")).is_none());
    }

    #[test]
    fn base64_read_file_truncation_preserves_valid_decodable_base64() {
        let original: Vec<u8> = (0u8..=255).cycle().take(1000).collect();
        let encoded = BASE64_STANDARD.encode(&original);
        let mut obj = json!({
            "path": "/tmp/blob.bin",
            "content": encoded,
            "encoding": "base64",
            "truncated": false
        })
        .as_object()
        .expect("object")
        .clone();

        bound_read_file_response(&mut obj, 256);

        assert_eq!(obj["truncated"], true);
        assert_eq!(obj["encoding"], "base64");
        let truncated_b64 = obj["content"].as_str().expect("b64");
        assert!(truncated_b64.len() <= 256);
        let decoded = BASE64_STANDARD
            .decode(truncated_b64.as_bytes())
            .expect("truncated base64 must remain valid");
        assert_eq!(decoded, &original[..192]);
        assert_eq!(obj["bytes_omitted"], 1000 - 192);
    }

    #[test]
    fn secret_metadata_wire_strips_secret_values_for_wrapped_and_bare_payloads() {
        let wrapped = r#"{
            "tenant_id": "ten-001",
            "secrets": [
                {
                    "name": "OPENAI_API_KEY",
                    "allowed_hosts": ["api.openai.com"],
                    "header_name": "Authorization",
                    "version": 2,
                    "updated_at": "2026-12-26T16:00:00Z",
                    "value": "sk-NEVER-EXPOSED",
                    "ciphertext": "cipher-NEVER-EXPOSED"
                }
            ]
        }"#;
        let parsed_wrapped: TenantSecretsEnvelopeWire =
            serde_json::from_str(wrapped).expect("wrapped envelope");
        let list = parsed_wrapped.into_secrets();
        assert_eq!(list.len(), 1);
        let serialized = serde_json::to_string(&list[0]).expect("serialize metadata");
        assert!(!serialized.contains("sk-NEVER-EXPOSED"));
        assert!(!serialized.contains("cipher-NEVER-EXPOSED"));
        assert!(!serialized.contains("\"value\""));
        assert!(!serialized.contains("\"ciphertext\""));
        let val: Value = serde_json::from_str(&serialized).expect("metadata json");
        assert_eq!(val["name"], "OPENAI_API_KEY");
        assert_eq!(val["allowed_hosts"], json!(["api.openai.com"]));
        assert_eq!(val["header_name"], "Authorization");
        assert_eq!(val["version"], 2);
        assert_eq!(val["updated_at"], "2026-12-26T16:00:00Z");

        let bare = r#"[
            {
                "name": "GITHUB_TOKEN",
                "allowed_hosts": ["api.github.com"],
                "header_name": null,
                "version": 1,
                "updated_at": "2026-12-25T10:00:00Z",
                "secret_value": "ghp_NEVER-EXPOSED"
            }
        ]"#;
        let parsed_bare: TenantSecretsEnvelopeWire =
            serde_json::from_str(bare).expect("bare envelope");
        let bare_list = parsed_bare.into_secrets();
        assert_eq!(bare_list.len(), 1);
        let bare_serialized = serde_json::to_string(&bare_list[0]).expect("serialize metadata");
        assert!(!bare_serialized.contains("ghp_NEVER-EXPOSED"));
        assert!(!bare_serialized.contains("secret_value"));
    }

    #[test]
    fn sandbox_wire_preserves_and_omits_optional_egress() {
        let with_egress_json = json!({
            "sandbox_id": "sb-001",
            "template": "agent-claude",
            "state": "running",
            "host_id": "worker-01",
            "requested_compute": {
                "vcpu_milli": 4000,
                "max_vcpus": 16,
                "mem_mib": 4096,
                "max_mem_mib": 16384
            },
            "actual_plugged_mem_mib": 4096,
            "placement": "shared",
            "base_url": "https://sb-001.us-west1.boxfab.dev",
            "egress": {
                "preset": "ai_apis",
                "allow_domains": ["mcp.context7.com"]
            }
        });
        let parsed: SandboxWire =
            serde_json::from_value(with_egress_json).expect("parse SandboxWire with egress");
        assert_eq!(
            parsed.egress,
            Some(EgressConfigWire {
                preset: Some("ai_apis".to_owned()),
                allow_domains: vec!["mcp.context7.com".to_owned()],
            })
        );
        let serialized = serde_json::to_value(&parsed).expect("serialize SandboxWire");
        assert_eq!(serialized["egress"]["preset"], "ai_apis");
        assert_eq!(
            serialized["egress"]["allow_domains"],
            json!(["mcp.context7.com"])
        );

        let without_egress: SandboxWire = serde_json::from_value(json!({
            "sandbox_id": "sb-002",
            "template": "base",
            "state": "running"
        }))
        .expect("parse SandboxWire without egress");
        assert!(without_egress.egress.is_none());
        let serialized_min = serde_json::to_value(&without_egress).expect("serialize minimal");
        assert!(serialized_min.get("egress").is_none());
    }

    #[test]
    fn template_wire_parses_and_omits_optional_compute_defaults() {
        let with_defaults: TemplateWire = serde_json::from_value(json!({
            "template_id": "tpl-001",
            "name": "ml-worker",
            "has_warm_snapshot": true,
            "default_vcpu": 4,
            "default_mem_mib": 4096,
            "max_vcpu": 16,
            "max_mem_mib": 16384
        }))
        .expect("parse TemplateWire with compute defaults");
        assert_eq!(with_defaults.default_vcpu, Some(4));
        assert_eq!(with_defaults.default_mem_mib, Some(4096));
        assert_eq!(with_defaults.max_vcpu, Some(16));
        assert_eq!(with_defaults.max_mem_mib, Some(16384));
        let serialized = serde_json::to_value(&with_defaults).expect("serialize TemplateWire");
        assert_eq!(serialized["default_vcpu"], 4);
        assert_eq!(serialized["default_mem_mib"], 4096);
        assert_eq!(serialized["max_vcpu"], 16);
        assert_eq!(serialized["max_mem_mib"], 16384);

        let without_defaults: TemplateWire = serde_json::from_value(json!({
            "template_id": "tpl-002",
            "name": "plain"
        }))
        .expect("parse TemplateWire without compute defaults");
        assert!(without_defaults.default_vcpu.is_none());
        assert!(without_defaults.default_mem_mib.is_none());
        assert!(without_defaults.max_vcpu.is_none());
        assert!(without_defaults.max_mem_mib.is_none());
        let serialized_min = serde_json::to_value(&without_defaults).expect("serialize minimal");
        for key in ["default_vcpu", "default_mem_mib", "max_vcpu", "max_mem_mib"] {
            assert!(
                serialized_min.get(key).is_none(),
                "unset {key} should be omitted"
            );
        }
    }

    #[test]
    fn exec_and_build_template_wire_requests_omit_unset_optional_fields() {
        let exec_without_user = ExecWireRequest {
            command: vec!["sh".to_owned(), "-lc".to_owned(), "id".to_owned()],
            cwd: None,
            timeout_seconds: 60,
            user: None,
        };
        let exec_json = serde_json::to_value(&exec_without_user).expect("serialize exec");
        assert!(exec_json.get("user").is_none());

        let exec_with_user = ExecWireRequest {
            user: Some("sandbox".to_owned()),
            ..exec_without_user
        };
        let exec_with_user_json = serde_json::to_value(&exec_with_user).expect("serialize exec");
        assert_eq!(exec_with_user_json["user"], "sandbox");

        let build_minimal = BuildTemplateWireRequest {
            name: "plain".to_owned(),
            source: TemplateSourceWire::OciImage {
                oci_image_ref: "debian:trixie-slim".to_owned(),
            },
            ready_command: None,
            default_vcpu: None,
            default_mem_mib: None,
            max_vcpu: None,
            max_mem_mib: None,
        };
        let build_min_json = serde_json::to_value(&build_minimal).expect("serialize build");
        for key in ["default_vcpu", "default_mem_mib", "max_vcpu", "max_mem_mib"] {
            assert!(build_min_json.get(key).is_none());
        }

        let build_sized = BuildTemplateWireRequest {
            default_vcpu: Some(4),
            default_mem_mib: Some(4096),
            max_vcpu: Some(16),
            max_mem_mib: Some(16384),
            ..build_minimal
        };
        let build_sized_json = serde_json::to_value(&build_sized).expect("serialize build");
        assert_eq!(build_sized_json["default_vcpu"], 4);
        assert_eq!(build_sized_json["default_mem_mib"], 4096);
        assert_eq!(build_sized_json["max_vcpu"], 16);
        assert_eq!(build_sized_json["max_mem_mib"], 16384);
    }
}
