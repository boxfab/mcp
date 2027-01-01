//! All 17 BoxFab MCP tool definitions, complete JSON Schema `inputSchema` descriptors,
//! argument validation, multi-rack hint routing, and strict plane dispatch.

use std::collections::BTreeMap;

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::{
    BoxFabClients, BuildTemplateWireRequest, ComputeSpecWire, CreateSandboxWireRequest,
    CreateSnapshotWireRequest, DEFAULT_TEMPLATE_BUILD_WAIT_SECS, DeclarativeSpecWire,
    EgressConfigWire, ExecWireRequest, ForkWireRequest, ResumeWireRequest, ScaleWireRequest,
    SecretBindingWire, TemplateSourceWire, WriteFileWireRequest,
};
use crate::config::RequestAuth;
use crate::error::ToolError;

/// Optional MCP 2025-03-26 tool behavior hints.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

/// MCP `tools/list` tool definition.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
}

/// Canonical list of all 17 BoxFab MCP tools.
pub const ALL_TOOL_NAMES: [&str; 17] = [
    "sandbox_create",
    "sandbox_exec",
    "sandbox_scale",
    "sandbox_fork",
    "sandbox_pause",
    "sandbox_resume",
    "sandbox_files_read",
    "sandbox_files_write",
    "sandbox_expose_port",
    "sandbox_list",
    "sandbox_destroy",
    "snapshot_create",
    "snapshot_list",
    "snapshot_delete",
    "template_build",
    "usage_cost_summary",
    "secret_list",
];

fn rack_id_property_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "description": "Optional target rack ID when the tenant leases multiple racks (overrides cached sandbox/snapshot hints, X-BoxFab-Rack-Id, and BOXFAB_RACK_ID)."
    })
}

/// Returns all 17 BoxFab MCP tools with complete JSON Schema `inputSchema` definitions.
pub fn tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "sandbox_create",
            description: "Create a Native BoxFab isolated microVM sandbox from an official Debian 13 template (base, code-interpreter-python, code-interpreter-js, java-25, agent-claude, agent-codex, agent-antigravity), a custom template built with template_build, or a reusable snapshot ID/name from snapshot_create. Supports live-scalable compute bounds (including large VMs up to 64 vCPU), granular egress controls (deny/packages/ai_apis/web/open + allow_domains), shared or dedicated placement, and host-side secret injection so credentials never enter guest RAM. Omit compute or egress fields to inherit template, snapshot, or tenant defaults. Call secret_list to discover available secret_ref names for secret_bindings.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "template": {
                        "type": "string",
                        "default": "base",
                        "description": "Official Debian 13 BoxFab template slug (base, code-interpreter-python, code-interpreter-js, java-25, agent-claude, agent-codex, agent-antigravity), custom Native template name/digest built via template_build, or reusable snapshot ID/name (default: \"base\")."
                    },
                    "vcpu": {
                        "type": "number",
                        "minimum": 0.1,
                        "maximum": 64,
                        "description": "Optional initial live vCPU quota; live-scalable without restart via sandbox_scale. Omit to inherit template, snapshot, or rack defaults."
                    },
                    "max_vcpus": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 64,
                        "description": "Optional static vCPU burst ceiling (1..64; set >8 for large VMs). Omit to inherit template, snapshot, or rack defaults."
                    },
                    "mem_mib": {
                        "type": "integer",
                        "minimum": 2,
                        "multipleOf": 2,
                        "description": "Optional initial RAM MiB (multiple of 2); live-scalable without restart via sandbox_scale. Omit to inherit template, snapshot, or rack defaults."
                    },
                    "max_mem_mib": {
                        "type": "integer",
                        "minimum": 2,
                        "multipleOf": 2,
                        "description": "Optional dynamic RAM ceiling MiB (multiple of 2) for live RAM scaling without restart. Omit to inherit template, snapshot, or rack defaults."
                    },
                    "ttl_seconds": {
                        "type": "integer",
                        "default": 1800,
                        "minimum": 1,
                        "description": "Sandbox lifetime in seconds (default: 1800)."
                    },
                    "egress_preset": {
                        "type": "string",
                        "enum": ["deny", "packages", "ai_apis", "web", "open"],
                        "description": "Optional outbound egress policy preset: 'deny' (isolated/allowlist-only), 'packages' (curated package registries + allow_domains), 'ai_apis' (curated package registries + operator-managed curated AI/LLM API endpoints on HTTPS :443 + allow_domains), 'web' (public DNS + HTTP/HTTPS), or 'open' (subject to operator global egress policy). Omit to inherit template or tenant lease defaults."
                    },
                    "allow_domains": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional additional outbound domains allowlisted alongside the effective egress policy."
                    },
                    "placement": {
                        "type": "string",
                        "enum": ["shared", "dedicated"],
                        "description": "Optional compute placement class ('shared' fleet or tenant 'dedicated' hosts). Omit to use the tenant default."
                    },
                    "secret_bindings": {
                        "type": "array",
                        "description": "Secret names or host-injected secret binding specs injected by host egress proxy on allowlisted domains (real credentials never enter guest RAM). Call secret_list first to discover available secret_ref names.",
                        "items": {
                            "oneOf": [
                                { "type": "string" },
                                {
                                    "type": "object",
                                    "required": ["env_var"],
                                    "properties": {
                                        "env_var": { "type": "string", "description": "Guest environment variable receiving scoped placeholder." },
                                        "secret_ref": { "type": "string", "description": "Tenant secret name discovered via secret_list (defaults to env_var)." },
                                        "allowed_hosts": {
                                            "type": "array",
                                            "items": { "type": "string" },
                                            "description": "Allowlisted TLS hosts permitted to receive real secret."
                                        },
                                        "header_name": { "type": "string", "description": "Optional HTTP header restriction (e.g. Authorization)." }
                                    },
                                    "additionalProperties": false
                                }
                            ]
                        }
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "sandbox_exec",
            description: "Run a command inside a sandbox with structured stdout, stderr, exit code, and timeout.",
            input_schema: json!({
                "type": "object",
                "required": ["sandbox_id", "command"],
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target sandbox ID."
                    },
                    "command": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Shell command to execute via `sh -lc`."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory inside the sandbox."
                    },
                    "user": {
                        "type": "string",
                        "description": "Optional Unix username or uid[:gid] resolved inside the sandbox (defaults to root when omitted)."
                    },
                    "timeout_seconds": {
                        "type": "integer",
                        "default": 120,
                        "minimum": 1,
                        "maximum": 3600,
                        "description": "Command timeout in seconds (default: 120)."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "sandbox_scale",
            description: "Live-scale a running sandbox's vCPU quota (up to max_vcpus / 64 vCPU) and/or dynamic RAM without restart.",
            input_schema: json!({
                "type": "object",
                "required": ["sandbox_id"],
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target running sandbox ID."
                    },
                    "vcpu": {
                        "type": "number",
                        "minimum": 0.1,
                        "maximum": 64,
                        "description": "Target live vCPU quota (converted to target_vcpu_milli)."
                    },
                    "mem_mib": {
                        "type": "integer",
                        "minimum": 2,
                        "multipleOf": 2,
                        "description": "Target live RAM in MiB (multiple of 2)."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "sandbox_fork",
            description: "Clone 1..16 parallel sandboxes from a live sandbox in <100 ms using copy-on-write memory and disk snapshots, with optional TTL and per-branch environment overrides.",
            input_schema: json!({
                "type": "object",
                "required": ["sandbox_id"],
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Source sandbox ID to fork."
                    },
                    "count": {
                        "type": "integer",
                        "default": 2,
                        "minimum": 1,
                        "maximum": 16,
                        "description": "Number of parallel sandbox clones (1..16, default: 2)."
                    },
                    "ttl_seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional lifetime in seconds for forked branches."
                    },
                    "branch_env_overrides": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": { "type": "string" }
                        },
                        "description": "Optional per-branch environment variable overrides (one object per forked branch, up to count)."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "sandbox_pause",
            description: "Pause a running sandbox into a sparse memory & disk snapshot for instant demand-paged resume across rack workers.",
            input_schema: json!({
                "type": "object",
                "required": ["sandbox_id"],
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target running sandbox ID."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "sandbox_resume",
            description: "Resume a paused sandbox from its memory & disk snapshot transparently with demand paging and optional TTL refresh.",
            input_schema: json!({
                "type": "object",
                "required": ["sandbox_id"],
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target paused sandbox ID."
                    },
                    "ttl_seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional refreshed TTL in seconds after resume."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "sandbox_files_read",
            description: "Read a file from the sandbox filesystem (UTF-8 text or base64-encoded binary with safe bounded output).",
            input_schema: json!({
                "type": "object",
                "required": ["sandbox_id", "path"],
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target sandbox ID."
                    },
                    "path": {
                        "type": "string",
                        "minLength": 1,
                        "description": "File path inside the sandbox."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "sandbox_files_write",
            description: "Write file contents into the sandbox filesystem.",
            input_schema: json!({
                "type": "object",
                "required": ["sandbox_id", "path", "content"],
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target sandbox ID."
                    },
                    "path": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Destination file path inside the sandbox."
                    },
                    "content": {
                        "type": "string",
                        "description": "UTF-8 file contents to write."
                    },
                    "mode": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 511,
                        "description": "Optional POSIX permission bits (e.g. 420 for 0644)."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "sandbox_expose_port",
            description: "Expose an HTTP port on *.boxfab.dev for live preview or testing.",
            input_schema: json!({
                "type": "object",
                "required": ["sandbox_id", "port"],
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target sandbox ID."
                    },
                    "port": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65535,
                        "description": "TCP port inside the sandbox to expose."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "sandbox_list",
            description: "List running and paused sandboxes for the current tenant.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "state": {
                        "type": "string",
                        "enum": ["running", "paused"],
                        "description": "Optional state filter."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "sandbox_destroy",
            description: "Destroy a sandbox and release compute immediately.",
            input_schema: json!({
                "type": "object",
                "required": ["sandbox_id"],
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target sandbox ID to destroy."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "snapshot_create",
            description: "Capture a persistent reusable memory & disk (or disk-only) snapshot of a sandbox that can be spawned repeatedly across rack workers via sandbox_create (pass snapshot_id or name as template).",
            input_schema: json!({
                "type": "object",
                "required": ["sandbox_id"],
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Source running or paused sandbox ID."
                    },
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Optional human-friendly snapshot alias (unique per tenant; rebinds if already assigned)."
                    },
                    "memory": {
                        "type": "boolean",
                        "default": true,
                        "description": "Capture full live RAM + vCPU state alongside disk for instant restore (default: true). Set false for disk-only snapshot."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "snapshot_list",
            description: "List persistent reusable sandbox snapshots available to the current tenant on the target rack.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sandbox_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional source sandbox ID filter."
                    },
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional snapshot alias filter."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 5000,
                        "description": "Optional maximum number of snapshots to return."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "snapshot_delete",
            description: "Delete a persistent reusable sandbox snapshot by snapshot_id or alias name across rack workers.",
            input_schema: json!({
                "type": "object",
                "required": ["snapshot_id"],
                "properties": {
                    "snapshot_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target snapshot ID or alias name to delete."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "template_build",
            description: "Build a custom BoxFab template asynchronously from a standard Dockerfile, OCI image, or declarative package spec and stream build logs until ready. Custom templates unlock host-side secret injection, granular egress presets, live RAM/vCPU scaling without restart, large VMs (>8 vCPU), and reusable warm memory & disk snapshots across rack workers.",
            input_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target Native template name to pass to sandbox_create."
                    },
                    "base_image": {
                        "type": "string",
                        "description": "OCI image reference (e.g. python:3.15-slim-trixie or debian:trixie-slim) for direct OCI or declarative builds (mutually exclusive with dockerfile)."
                    },
                    "dockerfile": {
                        "type": "string",
                        "description": "Raw standard Dockerfile source (mutually exclusive with base_image/packages)."
                    },
                    "apt_packages": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Debian/Ubuntu apt packages to layer declaratively on base_image."
                    },
                    "pip_packages": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Python pip packages to layer declaratively on base_image."
                    },
                    "npm_packages": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Global npm packages to layer declaratively on base_image."
                    },
                    "default_vcpu": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 64,
                        "description": "Optional default vCPU count inherited by sandboxes created from this template (1..=64)."
                    },
                    "default_mem_mib": {
                        "type": "integer",
                        "minimum": 128,
                        "maximum": 131072,
                        "multipleOf": 2,
                        "description": "Optional default RAM in MiB inherited by sandboxes created from this template (128..=131072, multiple of 2)."
                    },
                    "max_vcpu": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 64,
                        "description": "Optional maximum live-scaling vCPU ceiling for this template (1..=64, must be >= default_vcpu)."
                    },
                    "max_mem_mib": {
                        "type": "integer",
                        "minimum": 128,
                        "maximum": 131072,
                        "multipleOf": 2,
                        "description": "Optional maximum live-scaling RAM ceiling in MiB for this template (128..=131072, multiple of 2, must be >= default_mem_mib)."
                    },
                    "ready_command": {
                        "type": "string",
                        "description": "Optional command to pre-warm a reusable memory & disk snapshot across rack workers."
                    },
                    "timeout_seconds": {
                        "type": "integer",
                        "default": 300,
                        "minimum": 1,
                        "maximum": 900,
                        "description": "Optional maximum wait time in seconds for streaming/polling async build completion (default: 300)."
                    },
                    "rack_id": rack_id_property_schema()
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: false,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "usage_cost_summary",
            description: "Show current month compute (allocated and consumed vCPU-hours), memory, storage usage, tier base fee, and estimated USD spend for this tenant.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "month": {
                        "type": "string",
                        "pattern": "^[0-9]{4}-(0[1-9]|1[0-2])$",
                        "description": "Optional billing month in YYYY-MM format (defaults to current UTC month)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: true,
            },
        },
        ToolDefinition {
            name: "secret_list",
            description: "List write-only tenant secret metadata (name, allowed_hosts, header_name, version) for host-side egress injection; secret values are never exposed.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tenant_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional tenant ID (defaults to BOXFAB_TENANT_ID, X-BoxFab-Tenant-Id header, or primary tenant from /v1/me)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations {
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: true,
            },
        },
    ]
}

// ---------------------------------------------------------------------------
// Tool Argument Deserialization Structs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SecretBindingInput {
    Name(String),
    Full {
        env_var: String,
        #[serde(default)]
        secret_ref: Option<String>,
        #[serde(default)]
        allowed_hosts: Vec<String>,
        #[serde(default)]
        header_name: Option<String>,
    },
}

impl SecretBindingInput {
    fn into_wire(self) -> Result<SecretBindingWire, ToolError> {
        match self {
            Self::Name(raw) => {
                let name = raw.trim().to_owned();
                if name.is_empty() {
                    return Err(ToolError::InvalidArguments(
                        "secret_bindings entries must not be empty".to_owned(),
                    ));
                }
                Ok(SecretBindingWire {
                    env_var: name.clone(),
                    secret_ref: name,
                    allowed_hosts: Vec::new(),
                    header_name: None,
                })
            }
            Self::Full {
                env_var,
                secret_ref,
                allowed_hosts,
                header_name,
            } => {
                let env_var = env_var.trim().to_owned();
                if env_var.is_empty() {
                    return Err(ToolError::InvalidArguments(
                        "secret_bindings[].env_var must not be empty".to_owned(),
                    ));
                }
                let secret_ref = secret_ref
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| env_var.clone());
                let header_name = header_name
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                Ok(SecretBindingWire {
                    env_var,
                    secret_ref,
                    allowed_hosts,
                    header_name,
                })
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxCreateArgs {
    #[serde(default = "default_template")]
    template: String,
    #[serde(default)]
    vcpu: Option<f64>,
    #[serde(default)]
    max_vcpus: Option<u32>,
    #[serde(default)]
    mem_mib: Option<u32>,
    #[serde(default)]
    max_mem_mib: Option<u32>,
    #[serde(default = "default_ttl_seconds")]
    ttl_seconds: u32,
    #[serde(default)]
    egress_preset: Option<String>,
    #[serde(default)]
    allow_domains: Option<Vec<String>>,
    #[serde(default)]
    placement: Option<String>,
    #[serde(default)]
    secret_bindings: Vec<SecretBindingInput>,
    #[serde(default)]
    rack_id: Option<String>,
}

fn default_template() -> String {
    "base".to_owned()
}
fn default_ttl_seconds() -> u32 {
    1800
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxExecArgs {
    sandbox_id: String,
    command: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default = "default_exec_timeout")]
    timeout_seconds: u32,
    #[serde(default)]
    rack_id: Option<String>,
}

fn default_exec_timeout() -> u32 {
    120
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxScaleArgs {
    sandbox_id: String,
    #[serde(default)]
    vcpu: Option<f64>,
    #[serde(default)]
    mem_mib: Option<u32>,
    #[serde(default)]
    rack_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxForkArgs {
    sandbox_id: String,
    #[serde(default = "default_fork_count")]
    count: u32,
    #[serde(default)]
    ttl_seconds: Option<u32>,
    #[serde(default)]
    branch_env_overrides: Vec<BTreeMap<String, String>>,
    #[serde(default)]
    rack_id: Option<String>,
}

fn default_fork_count() -> u32 {
    2
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxIdArgs {
    sandbox_id: String,
    #[serde(default)]
    rack_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxResumeArgs {
    sandbox_id: String,
    #[serde(default)]
    ttl_seconds: Option<u32>,
    #[serde(default)]
    rack_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxFilesReadArgs {
    sandbox_id: String,
    path: String,
    #[serde(default)]
    rack_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxFilesWriteArgs {
    sandbox_id: String,
    path: String,
    content: String,
    #[serde(default)]
    mode: Option<u32>,
    #[serde(default)]
    rack_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxExposePortArgs {
    sandbox_id: String,
    port: u16,
    #[serde(default)]
    rack_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxListArgs {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    rack_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotCreateArgs {
    sandbox_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default = "default_snapshot_memory")]
    memory: bool,
    #[serde(default)]
    rack_id: Option<String>,
}

fn default_snapshot_memory() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotListArgs {
    #[serde(default)]
    sandbox_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    rack_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotDeleteArgs {
    snapshot_id: String,
    #[serde(default)]
    rack_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateBuildArgs {
    name: String,
    #[serde(default)]
    base_image: Option<String>,
    #[serde(default)]
    dockerfile: Option<String>,
    #[serde(default)]
    apt_packages: Vec<String>,
    #[serde(default)]
    pip_packages: Vec<String>,
    #[serde(default)]
    npm_packages: Vec<String>,
    #[serde(default)]
    default_vcpu: Option<u32>,
    #[serde(default)]
    default_mem_mib: Option<u32>,
    #[serde(default)]
    max_vcpu: Option<u32>,
    #[serde(default)]
    max_mem_mib: Option<u32>,
    #[serde(default)]
    ready_command: Option<String>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    rack_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UsageCostSummaryArgs {
    #[serde(default)]
    month: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretListArgs {
    #[serde(default)]
    tenant_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Tool Execution & Plane Dispatch
// ---------------------------------------------------------------------------

/// Executes one of the 17 BoxFab MCP tools, strictly enforcing data-plane vs control-plane routing.
pub async fn execute_tool(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    name: &str,
    arguments: Value,
) -> Result<Value, ToolError> {
    let args = match arguments {
        Value::Null => json!({}),
        Value::Object(_) => arguments,
        _ => {
            return Err(ToolError::InvalidArguments(
                "tool arguments must be a JSON object".to_owned(),
            ));
        }
    };

    match name {
        // ---- Data Plane: strictly routes to clients.rack() (discovered or BOXFAB_RACK_URL) ----
        "sandbox_create" => handle_sandbox_create(clients, auth, args).await,
        "sandbox_exec" => handle_sandbox_exec(clients, auth, args).await,
        "sandbox_scale" => handle_sandbox_scale(clients, auth, args).await,
        "sandbox_fork" => handle_sandbox_fork(clients, auth, args).await,
        "sandbox_pause" => handle_sandbox_pause(clients, auth, args).await,
        "sandbox_resume" => handle_sandbox_resume(clients, auth, args).await,
        "sandbox_files_read" => handle_sandbox_files_read(clients, auth, args).await,
        "sandbox_files_write" => handle_sandbox_files_write(clients, auth, args).await,
        "sandbox_expose_port" => handle_sandbox_expose_port(clients, auth, args).await,
        "sandbox_list" => handle_sandbox_list(clients, auth, args).await,
        "sandbox_destroy" => handle_sandbox_destroy(clients, auth, args).await,
        "snapshot_create" => handle_snapshot_create(clients, auth, args).await,
        "snapshot_list" => handle_snapshot_list(clients, auth, args).await,
        "snapshot_delete" => handle_snapshot_delete(clients, auth, args).await,
        "template_build" => handle_template_build(clients, auth, args).await,

        // ---- Control Plane: strictly routes to clients.control() (BOXFAB_CONTROL_URL) ----
        "usage_cost_summary" => handle_usage_cost_summary(clients, auth, args).await,
        "secret_list" => handle_secret_list(clients, auth, args).await,

        other => Err(ToolError::UnknownTool(other.to_owned())),
    }
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, ToolError> {
    serde_json::from_value(args).map_err(|err| ToolError::InvalidArguments(err.to_string()))
}

fn vcpu_to_milli(vcpu: f64) -> Result<u32, ToolError> {
    if !vcpu.is_finite() || !(0.1..=64.0).contains(&vcpu) {
        return Err(ToolError::InvalidArguments(format!(
            "vcpu ({vcpu}) must be a finite number in 0.1..=64.0"
        )));
    }
    let milli = (vcpu * 1000.0).round() as u32;
    if !(100..=64_000).contains(&milli) {
        return Err(ToolError::InvalidArguments(format!(
            "vcpu ({vcpu}) converted to invalid vcpu_milli ({milli})"
        )));
    }
    Ok(milli)
}

async fn handle_sandbox_create(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxCreateArgs = parse_args(args)?;

    let template = input.template.trim().to_owned();
    if template.is_empty() {
        return Err(ToolError::InvalidArguments(
            "'template' must not be empty".to_owned(),
        ));
    }

    let vcpu_milli = match input.vcpu {
        Some(v) => Some(vcpu_to_milli(v)?),
        None => None,
    };

    if let Some(max_vcpus) = input.max_vcpus {
        if max_vcpus == 0 || max_vcpus > 64 {
            return Err(ToolError::InvalidArguments(format!(
                "max_vcpus ({max_vcpus}) must be in 1..=64"
            )));
        }
        if let Some(milli) = vcpu_milli
            && milli > max_vcpus * 1000
        {
            return Err(ToolError::InvalidArguments(format!(
                "vcpu ({}) exceeds max_vcpus ({max_vcpus})",
                input.vcpu.unwrap_or_default()
            )));
        }
    }

    if let Some(mem_mib) = input.mem_mib
        && (mem_mib == 0 || !mem_mib.is_multiple_of(2))
    {
        return Err(ToolError::InvalidArguments(format!(
            "mem_mib ({mem_mib}) must be a non-zero multiple of 2"
        )));
    }

    if let Some(max_mem_mib) = input.max_mem_mib {
        if max_mem_mib == 0 || !max_mem_mib.is_multiple_of(2) {
            return Err(ToolError::InvalidArguments(format!(
                "max_mem_mib ({max_mem_mib}) must be a non-zero multiple of 2"
            )));
        }
        if let Some(mem_mib) = input.mem_mib
            && max_mem_mib < mem_mib
        {
            return Err(ToolError::InvalidArguments(format!(
                "max_mem_mib ({max_mem_mib}) must be >= mem_mib ({mem_mib})"
            )));
        }
    }

    let compute_spec = ComputeSpecWire {
        vcpu_milli,
        max_vcpus: input.max_vcpus,
        mem_mib: input.mem_mib,
        max_mem_mib: input.max_mem_mib,
    };
    let compute = if compute_spec.is_empty() {
        None
    } else {
        Some(compute_spec)
    };

    if input.ttl_seconds == 0 {
        return Err(ToolError::InvalidArguments(
            "ttl_seconds must be >= 1".to_owned(),
        ));
    }

    let egress_preset = match input.egress_preset {
        Some(raw) => {
            let normalized = raw.trim().to_ascii_lowercase();
            if !matches!(
                normalized.as_str(),
                "deny" | "packages" | "ai_apis" | "web" | "open"
            ) {
                return Err(ToolError::InvalidArguments(format!(
                    "egress_preset ({raw:?}) must be one of 'deny', 'packages', 'ai_apis', 'web', or 'open'"
                )));
            }
            Some(normalized)
        }
        None => None,
    };

    let mut allow_domains = Vec::new();
    if let Some(domains) = input.allow_domains {
        for raw in domains {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ToolError::InvalidArguments(
                    "allow_domains entries must not be empty".to_owned(),
                ));
            }
            allow_domains.push(trimmed.to_owned());
        }
    }

    let egress = if egress_preset.is_some() || !allow_domains.is_empty() {
        Some(EgressConfigWire {
            preset: egress_preset,
            allow_domains,
        })
    } else {
        None
    };

    let placement = match input.placement {
        Some(raw) => {
            let normalized = raw.trim().to_ascii_lowercase();
            if !matches!(normalized.as_str(), "shared" | "dedicated") {
                return Err(ToolError::InvalidArguments(format!(
                    "placement ({raw:?}) must be 'shared' or 'dedicated'"
                )));
            }
            Some(normalized)
        }
        None => None,
    };

    let mut secrets = Vec::with_capacity(input.secret_bindings.len());
    for binding in input.secret_bindings {
        secrets.push(binding.into_wire()?);
    }

    let req = CreateSandboxWireRequest {
        template,
        compute,
        ttl_seconds: Some(input.ttl_seconds),
        egress,
        secrets,
        placement: placement.clone(),
    };

    let mut effective_auth = apply_optional_rack_id(auth, input.rack_id.as_deref())?;
    if let Some(ref p) = placement {
        effective_auth = effective_auth.with_placement_override(Some(p));
    }

    clients.rack().create_sandbox(&effective_auth, &req).await
}

async fn handle_sandbox_exec(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxExecArgs = parse_args(args)?;
    if input.command.trim().is_empty() {
        return Err(ToolError::InvalidArguments(
            "'command' must not be empty".to_owned(),
        ));
    }
    if input.timeout_seconds == 0 || input.timeout_seconds > 3600 {
        return Err(ToolError::InvalidArguments(format!(
            "timeout_seconds ({}) must be in 1..=3600",
            input.timeout_seconds
        )));
    }

    let user = input
        .user
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let req = ExecWireRequest {
        command: vec!["sh".to_owned(), "-lc".to_owned(), input.command],
        cwd: input.cwd.filter(|s| !s.trim().is_empty()),
        timeout_seconds: input.timeout_seconds,
        user,
    };

    let (effective_auth, used_hint) =
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), &input.sandbox_id)?;
    let res = clients
        .rack()
        .exec_sandbox(&effective_auth, &input.sandbox_id, &req)
        .await;
    evict_stale_sandbox_hint_on_not_found(clients, &input.sandbox_id, used_hint, &res);
    res
}

async fn handle_sandbox_scale(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxScaleArgs = parse_args(args)?;
    if input.vcpu.is_none() && input.mem_mib.is_none() {
        return Err(ToolError::InvalidArguments(
            "provide at least one of 'vcpu' or 'mem_mib'".to_owned(),
        ));
    }

    let target_vcpu_milli = match input.vcpu {
        Some(v) => Some(vcpu_to_milli(v)?),
        None => None,
    };
    if let Some(mem) = input.mem_mib
        && (mem == 0 || !mem.is_multiple_of(2))
    {
        return Err(ToolError::InvalidArguments(format!(
            "mem_mib ({mem}) must be a non-zero multiple of 2"
        )));
    }

    let req = ScaleWireRequest {
        target_vcpu_milli,
        target_mem_mib: input.mem_mib,
    };

    let (effective_auth, used_hint) =
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), &input.sandbox_id)?;
    let res = clients
        .rack()
        .scale_sandbox(&effective_auth, &input.sandbox_id, &req)
        .await;
    evict_stale_sandbox_hint_on_not_found(clients, &input.sandbox_id, used_hint, &res);
    res
}

async fn handle_sandbox_fork(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxForkArgs = parse_args(args)?;
    if !(1..=16).contains(&input.count) {
        return Err(ToolError::InvalidArguments(format!(
            "count ({}) must be in 1..=16",
            input.count
        )));
    }
    if matches!(input.ttl_seconds, Some(0)) {
        return Err(ToolError::InvalidArguments(
            "ttl_seconds must be >= 1".to_owned(),
        ));
    }
    if input.branch_env_overrides.len() > input.count as usize {
        return Err(ToolError::InvalidArguments(format!(
            "branch_env_overrides length ({}) must not exceed count ({})",
            input.branch_env_overrides.len(),
            input.count
        )));
    }
    for (idx, env_map) in input.branch_env_overrides.iter().enumerate() {
        for key in env_map.keys() {
            if key.trim().is_empty() {
                return Err(ToolError::InvalidArguments(format!(
                    "branch_env_overrides[{idx}] contains an empty environment variable name"
                )));
            }
        }
    }

    let req = ForkWireRequest {
        count: input.count,
        ttl_seconds: input.ttl_seconds,
        branch_env_overrides: input.branch_env_overrides,
    };

    let (effective_auth, used_hint) =
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), &input.sandbox_id)?;
    let res = clients
        .rack()
        .fork_sandbox(&effective_auth, &input.sandbox_id, &req)
        .await;
    evict_stale_sandbox_hint_on_not_found(clients, &input.sandbox_id, used_hint, &res);
    res
}

async fn handle_sandbox_pause(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxIdArgs = parse_args(args)?;
    let (effective_auth, used_hint) =
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), &input.sandbox_id)?;
    let res = clients
        .rack()
        .pause_sandbox(&effective_auth, &input.sandbox_id)
        .await;
    evict_stale_sandbox_hint_on_not_found(clients, &input.sandbox_id, used_hint, &res);
    res
}

async fn handle_sandbox_resume(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxResumeArgs = parse_args(args)?;
    if matches!(input.ttl_seconds, Some(0)) {
        return Err(ToolError::InvalidArguments(
            "ttl_seconds must be >= 1".to_owned(),
        ));
    }
    let req = ResumeWireRequest {
        ttl_seconds: input.ttl_seconds,
    };

    let (effective_auth, used_hint) =
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), &input.sandbox_id)?;
    let res = clients
        .rack()
        .resume_sandbox(&effective_auth, &input.sandbox_id, &req)
        .await;
    evict_stale_sandbox_hint_on_not_found(clients, &input.sandbox_id, used_hint, &res);
    res
}

async fn handle_sandbox_files_read(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxFilesReadArgs = parse_args(args)?;
    if input.path.trim().is_empty() {
        return Err(ToolError::InvalidArguments(
            "'path' must not be empty".to_owned(),
        ));
    }

    let (effective_auth, used_hint) =
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), &input.sandbox_id)?;
    let res = clients
        .rack()
        .read_file(&effective_auth, &input.sandbox_id, &input.path)
        .await;
    evict_stale_sandbox_hint_on_not_found(clients, &input.sandbox_id, used_hint, &res);
    res
}

async fn handle_sandbox_files_write(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxFilesWriteArgs = parse_args(args)?;
    if input.path.trim().is_empty() {
        return Err(ToolError::InvalidArguments(
            "'path' must not be empty".to_owned(),
        ));
    }
    if let Some(mode) = input.mode
        && mode > 0o777
    {
        return Err(ToolError::InvalidArguments(format!(
            "mode ({mode}) must be in 0..=511 (0o777)"
        )));
    }
    let req = WriteFileWireRequest {
        path: input.path,
        content: input.content,
        mode: input.mode,
    };

    let (effective_auth, used_hint) =
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), &input.sandbox_id)?;
    let res = clients
        .rack()
        .write_file(&effective_auth, &input.sandbox_id, &req)
        .await;
    evict_stale_sandbox_hint_on_not_found(clients, &input.sandbox_id, used_hint, &res);
    res
}

async fn handle_sandbox_expose_port(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxExposePortArgs = parse_args(args)?;
    if input.port == 0 {
        return Err(ToolError::InvalidArguments(
            "port must be in 1..=65535".to_owned(),
        ));
    }

    let (effective_auth, used_hint) =
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), &input.sandbox_id)?;
    let res = clients
        .rack()
        .expose_port(&effective_auth, &input.sandbox_id, input.port)
        .await;
    evict_stale_sandbox_hint_on_not_found(clients, &input.sandbox_id, used_hint, &res);
    res
}

async fn handle_sandbox_list(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxListArgs = parse_args(args)?;
    if let Some(ref st) = input.state
        && !matches!(st.as_str(), "running" | "paused")
    {
        return Err(ToolError::InvalidArguments(format!(
            "state ({st:?}) must be 'running' or 'paused'"
        )));
    }
    let effective_auth = apply_optional_rack_id(auth, input.rack_id.as_deref())?;
    clients
        .rack()
        .list_sandboxes(&effective_auth, input.state.as_deref())
        .await
}

async fn handle_sandbox_destroy(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SandboxIdArgs = parse_args(args)?;
    let (effective_auth, _) =
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), &input.sandbox_id)?;
    clients
        .rack()
        .destroy_sandbox(&effective_auth, &input.sandbox_id)
        .await
}

async fn handle_snapshot_create(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SnapshotCreateArgs = parse_args(args)?;
    let name = match input.name {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ToolError::InvalidArguments(
                    "'name' must not be empty".to_owned(),
                ));
            }
            if trimmed.len() > 128 {
                return Err(ToolError::InvalidArguments(
                    "'name' must be at most 128 characters".to_owned(),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

    let req = CreateSnapshotWireRequest {
        name,
        memory: input.memory,
    };

    let (effective_auth, used_hint) =
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), &input.sandbox_id)?;
    let res = clients
        .rack()
        .create_snapshot(&effective_auth, &input.sandbox_id, &req)
        .await;
    evict_stale_sandbox_hint_on_not_found(clients, &input.sandbox_id, used_hint, &res);
    res
}

async fn handle_snapshot_list(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SnapshotListArgs = parse_args(args)?;
    if let Some(lim) = input.limit
        && !(1..=5000).contains(&lim)
    {
        return Err(ToolError::InvalidArguments(format!(
            "limit ({lim}) must be in 1..=5000"
        )));
    }

    let sandbox_id = match input.sandbox_id {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ToolError::InvalidArguments(
                    "'sandbox_id' must not be empty".to_owned(),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    let name = match input.name {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ToolError::InvalidArguments(
                    "'name' must not be empty".to_owned(),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

    let effective_auth = if let Some(ref sid) = sandbox_id {
        resolve_sandbox_auth(clients, auth, input.rack_id.as_deref(), sid)?.0
    } else {
        apply_optional_rack_id(auth, input.rack_id.as_deref())?
    };

    clients
        .rack()
        .list_snapshots(
            &effective_auth,
            sandbox_id.as_deref(),
            name.as_deref(),
            input.limit,
        )
        .await
}

async fn handle_snapshot_delete(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SnapshotDeleteArgs = parse_args(args)?;
    let effective_auth =
        resolve_snapshot_auth(clients, auth, input.rack_id.as_deref(), &input.snapshot_id)?;
    clients
        .rack()
        .delete_snapshot(&effective_auth, &input.snapshot_id)
        .await
}

const MIN_TEMPLATE_VCPU: u32 = 1;
const MAX_TEMPLATE_VCPU: u32 = 64;
const MIN_TEMPLATE_MEM_MIB: u32 = 128;
const MAX_TEMPLATE_MEM_MIB: u32 = 131_072;

fn validate_template_compute_defaults(
    default_vcpu: Option<u32>,
    default_mem_mib: Option<u32>,
    max_vcpu: Option<u32>,
    max_mem_mib: Option<u32>,
) -> Result<(), ToolError> {
    if let Some(vcpu) = default_vcpu
        && !(MIN_TEMPLATE_VCPU..=MAX_TEMPLATE_VCPU).contains(&vcpu)
    {
        return Err(ToolError::InvalidArguments(format!(
            "default_vcpu ({vcpu}) must be in {MIN_TEMPLATE_VCPU}..={MAX_TEMPLATE_VCPU}"
        )));
    }
    if let Some(vcpu) = max_vcpu
        && !(MIN_TEMPLATE_VCPU..=MAX_TEMPLATE_VCPU).contains(&vcpu)
    {
        return Err(ToolError::InvalidArguments(format!(
            "max_vcpu ({vcpu}) must be in {MIN_TEMPLATE_VCPU}..={MAX_TEMPLATE_VCPU}"
        )));
    }
    if let (Some(def), Some(max)) = (default_vcpu, max_vcpu)
        && def > max
    {
        return Err(ToolError::InvalidArguments(format!(
            "default_vcpu ({def}) must be <= max_vcpu ({max})"
        )));
    }

    if let Some(mem) = default_mem_mib {
        if !(MIN_TEMPLATE_MEM_MIB..=MAX_TEMPLATE_MEM_MIB).contains(&mem) {
            return Err(ToolError::InvalidArguments(format!(
                "default_mem_mib ({mem}) must be in {MIN_TEMPLATE_MEM_MIB}..={MAX_TEMPLATE_MEM_MIB}"
            )));
        }
        if !mem.is_multiple_of(2) {
            return Err(ToolError::InvalidArguments(format!(
                "default_mem_mib ({mem}) must be a multiple of 2 MiB"
            )));
        }
    }
    if let Some(mem) = max_mem_mib {
        if !(MIN_TEMPLATE_MEM_MIB..=MAX_TEMPLATE_MEM_MIB).contains(&mem) {
            return Err(ToolError::InvalidArguments(format!(
                "max_mem_mib ({mem}) must be in {MIN_TEMPLATE_MEM_MIB}..={MAX_TEMPLATE_MEM_MIB}"
            )));
        }
        if !mem.is_multiple_of(2) {
            return Err(ToolError::InvalidArguments(format!(
                "max_mem_mib ({mem}) must be a multiple of 2 MiB"
            )));
        }
    }
    if let (Some(def), Some(max)) = (default_mem_mib, max_mem_mib)
        && def > max
    {
        return Err(ToolError::InvalidArguments(format!(
            "default_mem_mib ({def}) must be <= max_mem_mib ({max})"
        )));
    }

    Ok(())
}

async fn handle_template_build(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: TemplateBuildArgs = parse_args(args)?;
    let name = input.name.trim().to_owned();
    if name.is_empty() {
        return Err(ToolError::InvalidArguments(
            "'name' must not be empty".to_owned(),
        ));
    }

    validate_template_compute_defaults(
        input.default_vcpu,
        input.default_mem_mib,
        input.max_vcpu,
        input.max_mem_mib,
    )?;

    let wait_timeout_secs = match input.timeout_seconds {
        Some(secs) if (1..=900).contains(&secs) => secs,
        Some(secs) => {
            return Err(ToolError::InvalidArguments(format!(
                "timeout_seconds ({secs}) must be in 1..=900"
            )));
        }
        None => DEFAULT_TEMPLATE_BUILD_WAIT_SECS,
    };

    let dockerfile = input
        .dockerfile
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let base_image = input
        .base_image
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let has_packages = !input.apt_packages.is_empty()
        || !input.pip_packages.is_empty()
        || !input.npm_packages.is_empty();

    let source = match (dockerfile, base_image) {
        (Some(_), Some(_)) => {
            return Err(ToolError::InvalidArguments(
                "provide either 'dockerfile' or 'base_image', not both".to_owned(),
            ));
        }
        (Some(_), None) if has_packages => {
            return Err(ToolError::InvalidArguments(
                "'apt_packages'/'pip_packages'/'npm_packages' cannot be combined with 'dockerfile'; use 'base_image' instead".to_owned(),
            ));
        }
        (Some(dockerfile), None) => TemplateSourceWire::Dockerfile { dockerfile },
        (None, Some(base_image)) if has_packages => TemplateSourceWire::Declarative {
            declarative: DeclarativeSpecWire {
                base_image,
                apt_packages: input.apt_packages,
                pip_packages: input.pip_packages,
                npm_packages: input.npm_packages,
                run_commands: Vec::new(),
            },
        },
        (None, Some(oci_image_ref)) => TemplateSourceWire::OciImage { oci_image_ref },
        (None, None) => {
            return Err(ToolError::InvalidArguments(
                "provide either 'dockerfile' or 'base_image' to build a template".to_owned(),
            ));
        }
    };

    let req = BuildTemplateWireRequest {
        name,
        source,
        ready_command: input
            .ready_command
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        default_vcpu: input.default_vcpu,
        default_mem_mib: input.default_mem_mib,
        max_vcpu: input.max_vcpu,
        max_mem_mib: input.max_mem_mib,
    };

    let effective_auth = apply_optional_rack_id(auth, input.rack_id.as_deref())?;
    clients
        .rack()
        .build_template(&effective_auth, &req, wait_timeout_secs)
        .await
}

fn apply_optional_rack_id(
    auth: &RequestAuth,
    rack_id: Option<&str>,
) -> Result<RequestAuth, ToolError> {
    match rack_id {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ToolError::InvalidArguments(
                    "'rack_id' must not be empty".to_owned(),
                ));
            }
            Ok(auth.with_rack_id_override(Some(trimmed)))
        }
        None => Ok(auth.clone()),
    }
}

fn resolve_sandbox_auth(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    explicit_rack_id: Option<&str>,
    sandbox_id: &str,
) -> Result<(RequestAuth, bool), ToolError> {
    if explicit_rack_id.is_some() {
        return Ok((apply_optional_rack_id(auth, explicit_rack_id)?, false));
    }
    if let Some(hinted_rack_id) = clients
        .rack()
        .lookup_sandbox_rack_hint(sandbox_id, auth.tenant_id.as_deref())
    {
        return Ok((auth.with_rack_id_override(Some(&hinted_rack_id)), true));
    }
    Ok((auth.clone(), false))
}

fn resolve_snapshot_auth(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    explicit_rack_id: Option<&str>,
    snapshot_id: &str,
) -> Result<RequestAuth, ToolError> {
    if explicit_rack_id.is_some() {
        return apply_optional_rack_id(auth, explicit_rack_id);
    }
    if let Some(hinted_rack_id) = clients
        .rack()
        .lookup_snapshot_rack_hint(snapshot_id, auth.tenant_id.as_deref())
    {
        return Ok(auth.with_rack_id_override(Some(&hinted_rack_id)));
    }
    Ok(auth.clone())
}

fn evict_stale_sandbox_hint_on_not_found(
    clients: &BoxFabClients,
    sandbox_id: &str,
    used_hint: bool,
    result: &Result<Value, ToolError>,
) {
    if used_hint
        && matches!(
            result,
            Err(ToolError::UpstreamHttp {
                status: StatusCode::NOT_FOUND,
                ..
            })
        )
    {
        clients.rack().evict_sandbox_rack_hint(sandbox_id);
    }
}

async fn resolve_tenant(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    explicit_tenant_id: Option<&str>,
) -> Result<(String, Option<String>, usize), ToolError> {
    if let Some(id) = explicit_tenant_id {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(ToolError::InvalidArguments(
                "'tenant_id' must not be empty".to_owned(),
            ));
        }
        return Ok((trimmed.to_owned(), None, 0));
    }

    match auth.tenant_id.as_deref() {
        Some(id) if !id.trim().is_empty() => Ok((id.trim().to_owned(), None, 0)),
        _ => {
            let me = clients.control().get_me(auth).await?;
            let first = me.tenants.first().ok_or(ToolError::NoTenantFound)?;
            Ok((
                first.id.clone(),
                first.name.clone(),
                me.tenants.len().saturating_sub(1),
            ))
        }
    }
}

async fn handle_usage_cost_summary(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: UsageCostSummaryArgs = parse_args(args)?;
    let month = input
        .month
        .map(|m| m.trim().to_owned())
        .filter(|m| !m.is_empty());

    if let Some(ref m) = month
        && !is_valid_year_month(m)
    {
        return Err(ToolError::InvalidArguments(format!(
            "month ({m:?}) must be in YYYY-MM format (e.g. '2027-01')"
        )));
    }

    let (tenant_id, tenant_name, extra_tenants) = resolve_tenant(clients, auth, None).await?;

    let usage = clients
        .control()
        .get_tenant_usage(auth, &tenant_id, month.as_deref())
        .await?;

    let billing = clients
        .control()
        .get_tenant_billing_if_available(auth, &tenant_id, month.as_deref())
        .await;

    let effective_tier_base_fee_usd =
        if usage.tier_base_fee_usd != "0.00" && !usage.tier_base_fee_usd.trim().is_empty() {
            usage.tier_base_fee_usd.clone()
        } else if let Some(ref b) = billing
            && !b.tier_base_fee_usd.trim().is_empty()
        {
            b.tier_base_fee_usd.clone()
        } else {
            usage.tier_base_fee_usd.clone()
        };

    let mut summary_text = format!(
        "Month {}: estimated spend ${} USD (allocated {:.2} vCPU-h, consumed {:.2} vCPU-h, {:.2} GiB-h RAM, {:.2} GiB-mo storage",
        usage.month,
        usage.estimated_total_usd,
        usage.allocated_vcpu_hours,
        usage.consumed_vcpu_hours,
        usage.allocated_mem_gib_hours,
        usage.storage_gib_months,
    );
    if effective_tier_base_fee_usd != "0.00" && !effective_tier_base_fee_usd.trim().is_empty() {
        summary_text.push_str(&format!(
            ", tier base fee ${effective_tier_base_fee_usd} USD"
        ));
    }
    summary_text.push(')');

    if let Some(ref b) = billing
        && let Some(ref credits) = b.credits
    {
        summary_text.push_str(&format!(
            "; credits remaining ${} USD ({:.1}% used, state={})",
            credits.remaining_usd, credits.utilization_pct, credits.alert_state
        ));
    }

    let mut result = json!({
        "tenant_id": usage.tenant_id,
        "month": usage.month,
        "summary": summary_text,
        "estimated_total_usd": usage.estimated_total_usd,
        "cost_usd": {
            "shared_usage_usd": usage.shared_usage_usd,
            "dedicated_usage_usd": usage.dedicated_usage_usd,
            "dedicated_subscription_usd": usage.dedicated_subscription_usd,
            "tier_base_fee_usd": effective_tier_base_fee_usd,
            "estimated_total_usd": usage.estimated_total_usd,
        },
        "compute": {
            "allocated_vcpu_hours": usage.allocated_vcpu_hours,
            "consumed_vcpu_hours": usage.consumed_vcpu_hours,
            "allocated_mem_gib_hours": usage.allocated_mem_gib_hours,
            "active_mem_gib_hours": usage.active_mem_gib_hours,
            "peak_running_sandboxes": usage.peak_running_sandboxes,
            "peak_paused_sandboxes": usage.peak_paused_sandboxes,
        },
        "storage_and_egress": {
            "storage_gib_months": usage.storage_gib_months,
            "egress_bytes": usage.egress_bytes,
        },
    });

    if let Some(obj) = result.as_object_mut() {
        if let Some(name) = tenant_name {
            obj.insert("tenant_name".to_owned(), Value::String(name));
        }
        if extra_tenants > 0 {
            obj.insert(
                "note".to_owned(),
                Value::String(format!(
                    "Showing primary tenant ({extra_tenants} additional tenant(s) available; set BOXFAB_TENANT_ID to select another)."
                )),
            );
        }
        if let Some(b) = billing {
            let mut billing_obj = json!({
                "billing_mode": b.billing_mode,
                "billing_visible": b.billing_visible,
                "tier_base_fee_usd": b.tier_base_fee_usd,
                "burn_rate_usd_per_day": b.burn_rate_usd_per_day,
            });
            if let Some(credits) = b.credits
                && let Some(map) = billing_obj.as_object_mut()
            {
                map.insert("credits".to_owned(), json!(credits));
            }
            obj.insert("billing".to_owned(), billing_obj);
        }
    }

    Ok(result)
}

async fn handle_secret_list(
    clients: &BoxFabClients,
    auth: &RequestAuth,
    args: Value,
) -> Result<Value, ToolError> {
    let input: SecretListArgs = parse_args(args)?;
    let (tenant_id, tenant_name, extra_tenants) =
        resolve_tenant(clients, auth, input.tenant_id.as_deref()).await?;

    let secrets = clients
        .control()
        .list_tenant_secrets(auth, &tenant_id)
        .await?;

    let mut result = json!({
        "tenant_id": tenant_id,
        "count": secrets.len(),
        "secrets": secrets,
    });

    if let Some(obj) = result.as_object_mut() {
        if let Some(name) = tenant_name {
            obj.insert("tenant_name".to_owned(), Value::String(name));
        }
        if extra_tenants > 0 {
            obj.insert(
                "note".to_owned(),
                Value::String(format!(
                    "Showing primary tenant ({extra_tenants} additional tenant(s) available; pass tenant_id or set BOXFAB_TENANT_ID to select another)."
                )),
            );
        }
    }

    Ok(result)
}

fn is_valid_year_month(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 7 || bytes[4] != b'-' {
        return false;
    }
    let year_ok = bytes[0..4].iter().all(u8::is_ascii_digit);
    let month_ok = bytes[5..7].iter().all(u8::is_ascii_digit);
    if !year_ok || !month_ok {
        return false;
    }
    matches!(raw[5..7].parse::<u32>(), Ok(1..=12))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn tool_catalog_has_all_17_tools_with_valid_object_schemas_and_no_vendor_branding() {
        let defs = tool_definitions();
        assert_eq!(defs.len(), 17);

        let actual: BTreeSet<&str> = defs.iter().map(|t| t.name).collect();
        let expected: BTreeSet<&str> = ALL_TOOL_NAMES.into_iter().collect();
        assert_eq!(actual, expected);

        let control_only = BTreeSet::from(["usage_cost_summary", "secret_list"]);

        for tool in &defs {
            assert!(!tool.description.is_empty());
            assert_eq!(tool.input_schema["type"], "object");
            assert!(tool.input_schema["properties"].is_object());

            if !control_only.contains(tool.name) {
                assert!(
                    tool.input_schema["properties"]["rack_id"].is_object(),
                    "data-plane tool {} must expose optional rack_id",
                    tool.name
                );
            }

            let serialized = serde_json::to_string(tool)
                .expect("serialize tool")
                .to_ascii_lowercase();
            for forbidden in [
                concat!("fire", "cracker"),
                concat!("work", "os"),
                concat!("auth", "kit"),
                concat!("e", "2b"),
            ] {
                assert!(
                    !serialized.contains(forbidden),
                    "tool {} must not contain forbidden internal/vendor branding",
                    tool.name
                );
            }
        }

        let sandbox_create = defs
            .iter()
            .find(|t| t.name == "sandbox_create")
            .expect("sandbox_create");
        assert_eq!(
            sandbox_create.input_schema["properties"]["egress_preset"]["enum"],
            json!(["deny", "packages", "ai_apis", "web", "open"])
        );
        let egress_desc = sandbox_create.input_schema["properties"]["egress_preset"]["description"]
            .as_str()
            .expect("egress_preset description");
        assert!(egress_desc.contains("'ai_apis'"));
        assert!(egress_desc.contains(
            "'ai_apis' (curated package registries + operator-managed curated AI/LLM API endpoints on HTTPS :443 + allow_domains)"
        ));
        assert!(!egress_desc.contains("13 AI/LLM"));
        assert!(
            sandbox_create.input_schema["properties"]["egress_preset"]
                .get("default")
                .is_none()
        );
        assert!(
            sandbox_create.input_schema["properties"]["vcpu"]
                .get("default")
                .is_none()
        );
        assert!(
            sandbox_create.input_schema["properties"]["mem_mib"]
                .get("default")
                .is_none()
        );
        assert!(sandbox_create.input_schema["properties"]["allow_domains"].is_object());
        assert_eq!(
            sandbox_create.input_schema["properties"]["placement"]["enum"],
            json!(["shared", "dedicated"])
        );

        let secret_list = defs
            .iter()
            .find(|t| t.name == "secret_list")
            .expect("secret_list tool definition");
        assert!(secret_list.annotations.read_only_hint);
        assert!(!secret_list.annotations.destructive_hint);
        assert!(secret_list.annotations.idempotent_hint);
        assert!(secret_list.input_schema["properties"]["tenant_id"].is_object());
        assert!(secret_list.input_schema.get("required").is_none());
    }

    #[test]
    fn sandbox_create_hints_at_secret_list_for_secret_bindings() {
        let defs = tool_definitions();
        let sandbox_create = defs
            .iter()
            .find(|t| t.name == "sandbox_create")
            .expect("sandbox_create tool definition");

        assert!(sandbox_create.description.contains("secret_list"));
        let bindings_desc =
            sandbox_create.input_schema["properties"]["secret_bindings"]["description"]
                .as_str()
                .expect("secret_bindings description");
        assert!(bindings_desc.contains("secret_list"));

        let secret_ref_desc = sandbox_create.input_schema["properties"]["secret_bindings"]["items"]
            ["oneOf"][1]["properties"]["secret_ref"]["description"]
            .as_str()
            .expect("secret_ref description");
        assert!(secret_ref_desc.contains("secret_list"));
    }

    #[test]
    fn native_template_and_sandbox_descriptions_guide_agents_to_native_capabilities() {
        let defs = tool_definitions();
        let template_build = defs
            .iter()
            .find(|t| t.name == "template_build")
            .expect("template_build tool definition");
        assert!(template_build.description.contains("Dockerfile"));
        assert!(template_build.description.contains("OCI"));
        assert!(
            template_build
                .description
                .contains("custom BoxFab template")
        );
        assert!(template_build.description.contains("host-side secret"));
        assert!(template_build.description.contains("live RAM/vCPU scaling"));
        assert!(template_build.description.contains("snapshots"));

        let sandbox_create = defs
            .iter()
            .find(|t| t.name == "sandbox_create")
            .expect("sandbox_create tool definition");
        assert!(sandbox_create.description.contains("Debian 13"));
        assert!(sandbox_create.description.contains("template_build"));
        assert!(sandbox_create.description.contains("64 vCPU"));
        assert!(sandbox_create.description.contains("egress"));
        assert!(sandbox_create.description.contains("host-side secret"));
        assert!(sandbox_create.description.contains("packages"));
        assert!(sandbox_create.description.contains("ai_apis"));
    }

    #[test]
    fn secret_list_args_parsing_accepts_optional_tenant_id_and_rejects_unknown_fields() {
        let empty: SecretListArgs = parse_args(json!({})).expect("empty args");
        assert!(empty.tenant_id.is_none());

        let with_tenant: SecretListArgs =
            parse_args(json!({ "tenant_id": "ten-123" })).expect("explicit tenant_id");
        assert_eq!(with_tenant.tenant_id.as_deref(), Some("ten-123"));

        assert!(parse_args::<SecretListArgs>(json!({ "value": "secret" })).is_err());
    }

    #[test]
    fn year_month_validation_accepts_valid_and_rejects_malformed() {
        assert!(is_valid_year_month("2027-01"));
        assert!(is_valid_year_month("2026-12"));
        assert!(!is_valid_year_month("2027-00"));
        assert!(!is_valid_year_month("2027-13"));
        assert!(!is_valid_year_month("2027-1"));
        assert!(!is_valid_year_month("2027/01"));
        assert!(!is_valid_year_month("jan-2027"));
    }

    #[test]
    fn vcpu_conversion_rounds_cleanly_and_validates_bounds() {
        assert_eq!(vcpu_to_milli(2.0).expect("2.0"), 2000);
        assert_eq!(vcpu_to_milli(0.5).expect("0.5"), 500);
        assert_eq!(vcpu_to_milli(1.25).expect("1.25"), 1250);
        assert!(vcpu_to_milli(0.0).is_err());
        assert!(vcpu_to_milli(-1.0).is_err());
        assert!(vcpu_to_milli(65.0).is_err());
        assert!(vcpu_to_milli(f64::NAN).is_err());
        assert!(vcpu_to_milli(f64::INFINITY).is_err());
    }

    #[test]
    fn tool_schemas_expose_exec_user_and_template_build_compute_defaults() {
        let defs = tool_definitions();

        let sandbox_exec = defs
            .iter()
            .find(|t| t.name == "sandbox_exec")
            .expect("sandbox_exec");
        let exec_user = &sandbox_exec.input_schema["properties"]["user"];
        assert_eq!(exec_user["type"], "string");
        let user_desc = exec_user["description"].as_str().expect("user description");
        assert!(user_desc.contains("uid[:gid]"));
        assert!(user_desc.contains("defaults to root when omitted"));
        let exec_required = sandbox_exec.input_schema["required"]
            .as_array()
            .expect("required");
        assert!(!exec_required.iter().any(|v| v == "user"));

        let template_build = defs
            .iter()
            .find(|t| t.name == "template_build")
            .expect("template_build");
        let props = &template_build.input_schema["properties"];
        assert_eq!(props["default_vcpu"]["type"], "integer");
        assert_eq!(props["default_vcpu"]["minimum"], 1);
        assert_eq!(props["default_vcpu"]["maximum"], 64);

        assert_eq!(props["max_vcpu"]["type"], "integer");
        assert_eq!(props["max_vcpu"]["minimum"], 1);
        assert_eq!(props["max_vcpu"]["maximum"], 64);

        assert_eq!(props["default_mem_mib"]["type"], "integer");
        assert_eq!(props["default_mem_mib"]["minimum"], 128);
        assert_eq!(props["default_mem_mib"]["maximum"], 131_072);
        assert_eq!(props["default_mem_mib"]["multipleOf"], 2);

        assert_eq!(props["max_mem_mib"]["type"], "integer");
        assert_eq!(props["max_mem_mib"]["minimum"], 128);
        assert_eq!(props["max_mem_mib"]["maximum"], 131_072);
        assert_eq!(props["max_mem_mib"]["multipleOf"], 2);

        let build_required = template_build.input_schema["required"]
            .as_array()
            .expect("required");
        for key in ["default_vcpu", "default_mem_mib", "max_vcpu", "max_mem_mib"] {
            assert!(!build_required.iter().any(|v| v == key));
        }
    }

    #[test]
    fn template_build_compute_default_validation_enforces_bounds() {
        assert!(validate_template_compute_defaults(None, None, None, None).is_ok());
        assert!(
            validate_template_compute_defaults(Some(1), Some(128), Some(64), Some(131_072)).is_ok()
        );
        assert!(
            validate_template_compute_defaults(Some(4), Some(4096), Some(4), Some(4096)).is_ok()
        );
        assert!(validate_template_compute_defaults(Some(4), None, None, None).is_ok());
        assert!(validate_template_compute_defaults(None, Some(2048), None, Some(8192)).is_ok());

        // Out-of-range vCPU
        assert!(validate_template_compute_defaults(Some(0), None, None, None).is_err());
        assert!(validate_template_compute_defaults(Some(65), None, None, None).is_err());
        assert!(validate_template_compute_defaults(None, None, Some(0), None).is_err());
        assert!(validate_template_compute_defaults(None, None, Some(65), None).is_err());
        // default_vcpu > max_vcpu
        assert!(validate_template_compute_defaults(Some(16), None, Some(8), None).is_err());

        // Out-of-range or odd memory
        assert!(validate_template_compute_defaults(None, Some(126), None, None).is_err());
        assert!(validate_template_compute_defaults(None, Some(129), None, None).is_err());
        assert!(validate_template_compute_defaults(None, Some(131_074), None, None).is_err());
        assert!(validate_template_compute_defaults(None, None, None, Some(126)).is_err());
        assert!(validate_template_compute_defaults(None, None, None, Some(257)).is_err());
        assert!(validate_template_compute_defaults(None, None, None, Some(131_074)).is_err());
        // default_mem_mib > max_mem_mib
        assert!(validate_template_compute_defaults(None, Some(8192), None, Some(4096)).is_err());
    }
}
