# `@boxfab/mcp`

Zero-install npm launcher for the official [BoxFab MCP server](https://github.com/boxfab/mcp) (`stdio`).

On first run, `@boxfab/mcp` downloads the native `boxfab-mcp` binary for your platform from
[GitHub Releases](https://github.com/boxfab/mcp/releases), verifies its SHA-256 checksum against
`SHA256SUMS.txt`, caches it locally, and executes it with full `stdin`/`stdout` passthrough.

> **Prefer zero API keys?** Connect directly to the hosted BoxFab MCP server at
> `https://mcp.boxfab.io/mcp` with OAuth 2.1 — see the
> [main README](https://github.com/boxfab/mcp#readme) for setup snippets across Claude Code,
> Cursor, Claude Desktop, OpenAI Codex, Antigravity, VS Code, and Windsurf.

## Quick Start (`stdio`)

```bash
export BOXFAB_API_KEY="fab_live_..."
npx -y @boxfab/mcp
```

### MCP Client JSON Configuration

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

## Supported Platforms

- `linux-x64`
- `linux-arm64`
- `darwin-arm64`
- `darwin-x64`
- `win32-x64`

## Environment Variables

| Variable | Description |
|---|---|
| `BOXFAB_API_KEY` | BoxFab API key (`fab_...`) |
| `BOXFAB_CONTROL_URL` | Optional API base URL (default: `https://api.boxfab.io`) |
| `BOXFAB_RACK_URL` | Optional direct rack URL override |
| `BOXFAB_RACK_ID` | Optional preferred rack ID |
| `BOXFAB_MCP_BIN` | Optional path to a pre-installed `boxfab-mcp` binary |
| `BOXFAB_MCP_CACHE_DIR` | Optional binary cache directory override |

## License

MIT
