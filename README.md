# BoxFab MCP

Official **Model Context Protocol (MCP)** server and Rust core library for [BoxFab](https://boxfab.io)
bare-metal microVM sandboxes (`MCP 2025-03-26`, JSON-RPC 2.0).

Give AI coding agents instant, hardware-isolated Linux sandboxes with live CPU/RAM scaling up to
64 vCPU, sub-second fork and memory snapshots, granular egress controls, host-side secret
injection (credentials never enter guest RAM), and asynchronous `Dockerfile` / OCI template builds.

---

## Option 1: Hosted Remote MCP (Recommended — OAuth 2.1, Zero API Keys)

Connect any OAuth 2.1-capable MCP client directly to **`https://mcp.boxfab.io/mcp`**. On the first
request, your client automatically prompts browser sign-in with BoxFab — no local install, no
manual API key rotation, and automatic multi-rack routing.

### Claude Code

```bash
claude mcp add --transport http boxfab https://mcp.boxfab.io/mcp
```

### Cursor

Add to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "boxfab": {
      "url": "https://mcp.boxfab.io/mcp"
    }
  }
}
```

### Claude Desktop

Open **Settings -> Connectors -> Add custom connector** and enter:

- **Name:** `BoxFab`
- **Remote MCP server URL:** `https://mcp.boxfab.io/mcp`

*(For API-key or offline local workflows in Claude Desktop, you can also configure the local
`stdio` launcher below in `claude_desktop_config.json`.)*

### OpenAI Codex

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.boxfab]
url = "https://mcp.boxfab.io/mcp"
```

### Antigravity

Add to `mcp_config.json`:

```json
{
  "mcpServers": {
    "boxfab": {
      "serverUrl": "https://mcp.boxfab.io/mcp"
    }
  }
}
```

### VS Code

Add to `.vscode/mcp.json`:

```json
{
  "servers": {
    "boxfab": {
      "type": "http",
      "url": "https://mcp.boxfab.io/mcp"
    }
  }
}
```

### Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "boxfab": {
      "serverUrl": "https://mcp.boxfab.io/mcp"
    }
  }
}
```

### Headless / CI Access (`Bearer fab_...` API Key)

Need non-interactive access in CI pipelines or headless runners? Pass your BoxFab API key directly
to the hosted endpoint:

```bash
claude mcp add --transport http boxfab https://mcp.boxfab.io/mcp \
  --header "Authorization: Bearer fab_live_..."
```

Optional per-request HTTP headers on the hosted endpoint:
- `X-BoxFab-Tenant-Id`: select a specific tenant when your account belongs to multiple tenants.
- `X-BoxFab-Rack-Id`: target a specific leased rack when your tenant leases multiple racks.

---

## Option 2: Local `stdio` Server (Local, Air-Gapped, or Direct-Rack Workflows)

Run the lightweight, zero-socket `boxfab-mcp` binary locally over newline-delimited JSON-RPC 2.0
on `stdin`/`stdout` (all diagnostic logs go strictly to `stderr`, with a 4 MiB frame cap).

Only `BOXFAB_API_KEY` is required — `boxfab-mcp` automatically discovers your leased rack(s) via
`https://api.boxfab.io` and routes sandbox calls directly to your rack. Set `BOXFAB_RACK_URL` to
connect directly to a private or air-gapped rack with zero control-plane calls.

### Zero-Install via `npx` (`@boxfab/mcp`)

On first run, `@boxfab/mcp` downloads the SHA-256 verified native binary from
[GitHub Releases](https://github.com/boxfab/mcp/releases), caches it locally, and executes it with
full `stdio` passthrough (`linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`, `win32-x64`):

```json
{
  "mcpServers": {
    "boxfab": {
      "command": "npx",
      "args": ["-y", "@boxfab/mcp"],
      "env": {
        "BOXFAB_API_KEY": "fab_live_..."
      }
    }
  }
}
```

### Homebrew (macOS / Linux)

```bash
brew install boxfab/tap/boxfab-mcp
```

### Cargo (From Source)

```bash
cargo install --git https://github.com/boxfab/mcp boxfab-mcp --locked
```

### Running Directly

Both bare `boxfab-mcp` and `boxfab-mcp stdio` start the `stdio` server:

```bash
export BOXFAB_API_KEY="fab_live_..."
# Optional: override API endpoint (default: https://api.boxfab.io)
# export BOXFAB_CONTROL_URL="https://api.boxfab.io"
# Optional: direct rack override (bypasses automatic rack discovery)
# export BOXFAB_RACK_URL="https://us-west1.boxfab.dev"
# Optional: preferred rack ID when leasing multiple racks
# export BOXFAB_RACK_ID="us-west1"

boxfab-mcp
```

Pre-built archives and `SHA256SUMS.txt` are also published on every
[GitHub Release](https://github.com/boxfab/mcp/releases).

---

## Official Debian 13 Templates & Sandbox Workflows

Seven official Debian 13 (Trixie) templates are pre-built and ready on every BoxFab rack:

| Template | Included Stack |
|---|---|
| `base` | Debian 13 + Python 3.15 + `uv` + core CLI tools (`git`, `rg`, `jq`, `curl`) |
| `code-interpreter-python` | Stateful Python 3.15 + Jupyter/Data Science (`polars`, `duckdb`, `numpy`, `pandas`, `matplotlib`, `scikit-learn`) |
| `code-interpreter-js` | Lightweight Bun 1.5 JS/TS & Bash Code Interpreter |
| `java-25` | Eclipse Temurin Java 25 LTS (AOT cache, Compact Object Headers, Maven & Gradle) |
| `agent-claude` | Hardened non-root Claude Code sandbox + Context7 MCP |
| `agent-codex` | Hardened non-root OpenAI Codex CLI sandbox + Context7 MCP |
| `agent-antigravity` | Hardened non-root Google Antigravity (`agy` CLI + Python SDK) sandbox + Context7 MCP |

Example workflow: discover write-only tenant secrets via `secret_list`, launch a sandbox with
host-injected credentials and granular egress (`deny`, `packages`, `ai_apis`, `web`, `open` +
`allow_domains`), live-scale CPU/RAM without restart, or capture a reusable memory & disk snapshot:

```json
{
  "tool": "sandbox_create",
  "arguments": {
    "template": "agent-claude",
    "vcpu": 4,
    "max_vcpus": 16,
    "mem_mib": 4096,
    "max_mem_mib": 16384,
    "egress_preset": "ai_apis",
    "allow_domains": ["mcp.context7.com"],
    "secret_bindings": ["ANTHROPIC_API_KEY", "CONTEXT7_API_KEY"]
  }
}
```

Build custom templates asynchronously from a standard `Dockerfile`, an OCI image, or a
declarative package list via `template_build` (with live SSE log streaming):

```json
{
  "tool": "template_build",
  "arguments": {
    "name": "ml-worker",
    "base_image": "python:3.15-slim-trixie",
    "apt_packages": ["git", "ripgrep"],
    "pip_packages": ["polars", "duckdb", "httpx"],
    "ready_command": "python3 -c 'import polars, duckdb'"
  }
}
```

---

## Complete Tool Reference (17 Tools)

Every data-plane tool accepts an optional `rack_id` for multi-rack tenants. `sandbox_create`,
`sandbox_list`, `sandbox_fork`, `snapshot_create`, and `snapshot_list` automatically cache
resource-to-rack hints in memory so follow-up calls route to the right rack without repeating
`rack_id`.

| Tool | Plane | Upstream Route | Summary |
|---|---|---|---|
| `sandbox_create` | `data` | `POST /v1/sandboxes` | Launch an isolated sandbox from an official Debian 13 template, custom template, or snapshot with optional live-scalable compute bounds (up to 64 vCPU), granular `egress_preset` (`deny`/`packages`/`ai_apis`/`web`/`open`) + `allow_domains`, optional `placement` (`shared`/`dedicated`), `rack_id`, and host-injected `secret_bindings` |
| `sandbox_exec` | `data` | `POST /v1/sandboxes/{id}/exec` | Run a shell command (`sh -lc`) with bounded stdout/stderr, truncation flags, optional `user`, timeout, and optional `rack_id` |
| `sandbox_scale` | `data` | `POST /v1/sandboxes/{id}/scale` | Live-scale `vcpu` (up to `64 vCPU`) and/or `mem_mib` without restarting the sandbox |
| `sandbox_fork` | `data` | `POST /v1/sandboxes/{id}/fork` | Clone 1..16 parallel sandboxes in `<100 ms` with optional `ttl_seconds` and per-branch `branch_env_overrides` |
| `sandbox_pause` | `data` | `POST /v1/sandboxes/{id}/pause` | Pause a running sandbox into a sparse memory & disk snapshot across rack workers |
| `sandbox_resume` | `data` | `POST /v1/sandboxes/{id}/resume` | Resume a paused sandbox from snapshot with demand paging and optional TTL refresh |
| `sandbox_files_read` | `data` | `GET /v1/sandboxes/{id}/files?path=...` | Read sandbox files with UTF-8-safe and byte-aligned base64-safe bounded output and truncation flag |
| `sandbox_files_write` | `data` | `PUT /v1/sandboxes/{id}/files` | Write UTF-8 file contents (and optional POSIX `mode`) into a sandbox |
| `sandbox_expose_port` | `data` | `POST /v1/sandboxes/{id}/ports` | Expose a sandbox TCP/HTTP port on `*.boxfab.dev` for live previews and testing |
| `sandbox_list` | `data` | `GET /v1/sandboxes` | List running and paused sandboxes for the tenant (optional `state`, `rack_id`) |
| `sandbox_destroy` | `data` | `DELETE /v1/sandboxes/{id}` | Destroy a sandbox and release compute immediately |
| `snapshot_create` | `data` | `POST /v1/sandboxes/{id}/snapshots` | Capture a persistent reusable memory & disk (or disk-only) snapshot of a sandbox |
| `snapshot_list` | `data` | `GET /v1/snapshots` | List persistent reusable snapshots for the tenant (optional `sandbox_id`, `name`, `limit`, `rack_id`) |
| `snapshot_delete` | `data` | `DELETE /v1/snapshots/{id}` | Delete a persistent reusable snapshot across rack workers |
| `template_build` | `data` | `POST /v1/templates/builds`, `GET .../logs` | Asynchronous Dockerfile/OCI template build with optional compute defaults (`default_vcpu`, `default_mem_mib`, `max_vcpu`, `max_mem_mib`), live SSE log streaming, and status polling fallback |
| `usage_cost_summary` | `control` | `GET /v1/me`, `/v1/tenants/{id}/usage`, `/billing` | Current-month allocated & consumed vCPU-hours, memory/storage usage, tier base fee, and estimated USD spend |
| `secret_list` | `control` | `GET /v1/me`, `/v1/tenants/{id}/secrets` | List write-only tenant secret metadata (`name`, `allowed_hosts`, `header_name`, `version`, `updated_at`); secret values are never exposed |

---

## Using `boxfab-mcp-core` as a Rust Library

Embed the full 17-tool catalog, JSON-RPC 2.0 dispatcher, and strict data/control plane clients in
custom Rust agents or servers via `boxfab-mcp-core`:

- `#![forbid(unsafe_code)]` enforced workspace-wide
- Zero HTTP server dependencies (no `axum`, `tower`, or `governor`)
- Pluggable `RackAccessResolver` trait for custom multi-tenant authentication or rack routing

```toml
[dependencies]
boxfab-mcp-core = { git = "https://github.com/boxfab/mcp.git" }
```

---

## Environment Variables (`stdio` CLI)

| Variable | Default | Purpose |
|---|---|---|
| `BOXFAB_API_KEY` | *(required for `stdio`)* | BoxFab API key (`fab_...`) |
| `BOXFAB_CONTROL_URL` | `https://api.boxfab.io` | BoxFab API base URL (rack discovery, usage, secret metadata) |
| `BOXFAB_RACK_URL` | *(unset — auto-discovered)* | Optional direct rack URL override for local or air-gapped setups |
| `BOXFAB_RACK_ID` | *(tenant default)* | Optional preferred rack ID when leasing multiple racks |
| `BOXFAB_CONTROL_TOKEN` | *(defaults to `BOXFAB_API_KEY`)* | Optional separate control-plane bearer token |
| `BOXFAB_TENANT_ID` | *(resolved via `/v1/me`)* | Optional explicit tenant ID for `usage_cost_summary` and `secret_list` |
| `BOXFAB_MCP_MAX_OUTPUT_BYTES` | `65536` | Max bytes returned per stdout/stderr/file/build-log output field |
| `BOXFAB_MCP_TIMEOUT_SECONDS` | `150` | Default outbound HTTP request timeout in seconds |

## Security

- **Strict plane separation:** Sandbox, snapshot, and template operations always communicate
  directly with your target rack — never tunneled through the control plane.
- **Zero listening sockets:** The local `boxfab-mcp` binary speaks strictly over `stdin`/`stdout`
  and opens no network listeners.
- **Credential hygiene:** Tokens are wrapped in `RedactedSecret`, indexed in caches strictly by
  BLAKE3 hash, and never emitted in logs or `Debug` output.
- **Host-side secret injection:** Prefer `secret_bindings` in `sandbox_create` so real credentials
  stay in the host egress proxy and never enter guest RAM.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cd npm/boxfab-mcp && npm test
```

## License

MIT — see [LICENSE](./LICENSE).
