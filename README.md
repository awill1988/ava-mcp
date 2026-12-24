# ava-mcp

AWS Verified Access (AVA) OAuth cookie manager and generic Model Context Protocol (MCP) launcher.

`ava-mcp` captures AWS Verified Access session cookies (`IDCSessionToken`) from your browser and injects them into:

- **HTTP MCP servers** via `ava-mcp headers` (for Claude Code `headersHelper` or compatible clients)
- **stdio MCP servers** via `ava-mcp exec` (injecting the `Cookie` header into an environment variable before `exec`ing the MCP server process)

Python 3.9+ standard library only (macOS and Linux). Zero third-party Python dependencies.

## Features

- **Official Firefox profile integration**: Prefers official Mozilla Firefox (`org.mozilla.firefox` on macOS, `firefox` on Linux) and resolves matching user profiles via `profiles.ini`, Firefox Profile Groups SQLite metadata, and `signedInUser.json`.
- **Zero-popup passive cookie harvesting**: Reads live session cookies from `sessionstore-backups/recovery.jsonlz4` (pure-stdlib `mozLz40` decoder) and persistent cookies from `cookies.sqlite` (`+ -wal`), reusing an already-authenticated browser session in `<0.5s` without opening a tab.
- **Non-intrusive tab sign-in**: Opens OAuth inside the matched running Firefox profile via `--profile <dir> --new-tab <url>` without terminating your browser or attaching a remote debugging port. Falls back to an isolated WebDriver BiDi / CDP sign-in window when needed.
- **Safe detached background login**: Uses `subprocess.Popen` (`fork+exec`) with inherited `flock` single-flight handoff and atomic `0600` file replacement.

## Installation

### Nix Flake (`nix profile` / `nix run`)

```bash
# Install into your Nix profile
nix profile install github:awill1988/ava-mcp

# Or install via explicit git URL
nix profile install git+https://github.com/awill1988/ava-mcp.git

# Run directly without installing
nix run github:awill1988/ava-mcp -- --help
```

### Nix Flake Input + Overlay (Home Manager / NixOS / nix-darwin)

```nix
{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-25.11";
    ava-mcp = {
      url = "github:awill1988/ava-mcp";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, ava-mcp, ... }: {
    # Apply `ava-mcp.overlays.default` to expose `pkgs.ava-mcp`
    # or reference `ava-mcp.packages.${system}.default` directly.
  };
}
```

### Python (`uv` / `pipx`)

```bash
uv tool install git+https://github.com/awill1988/ava-mcp.git
# or
pipx install git+https://github.com/awill1988/ava-mcp.git
```

## Usage

### Sign In & Check Status

```bash
export AVA_MCP_PERIMETER="https://staff.example.com"
export AVA_MCP_PROBE_PATH="/ops/grafana/api/health"
export AVA_MCP_FIREFOX_PROFILE="example.com"

ava-mcp status
ava-mcp login
ava-mcp logout
```

### stdio MCP Server (`exec`)

Inject the AVA cookie as a JSON header map into `GRAFANA_EXTRA_HEADERS` (e.g., for `mcp-grafana`). Pass `--watch-cookie` when running under a long-lived bridge supervisor so the child process exits cleanly whenever the saved session cookie rotates or expires:

```json
{
  "mcpServers": {
    "grafana": {
      "command": "ava-mcp",
      "args": [
        "exec",
        "--perimeter", "https://staff.example.com",
        "--probe-path", "/ops/grafana/api/health",
        "--firefox-profile", "example.com",
        "--cookie-env", "GRAFANA_EXTRA_HEADERS",
        "--cookie-format", "json-header",
        "--unset-env", "GRAFANA_SERVICE_ACCOUNT_TOKEN",
        "--",
        "uvx", "mcp-grafana@2.2.0"
      ],
      "env": {
        "GRAFANA_URL": "https://staff.example.com/ops/grafana"
      }
    }
  }
}
```

### Streamable HTTP MCP Server (`headers`)

Emit `{"Cookie": "...", "Authorization": "Basic ..."}` for Claude Code's `headersHelper`:

```bash
ava-mcp keys --name service-prod
```

```json
{
  "mcpServers": {
    "service-prod": {
      "type": "http",
      "url": "https://staff.example.com/ops/service/mcp",
      "headersHelper": "ava-mcp headers --perimeter https://staff.example.com --probe-path /ops/service/health --firefox-profile example.com --basic-file ~/.config/ava-mcp/service-prod.basic"
    }
  }
}
```

## Environment Variables

| Variable | Description |
| --- | --- |
| `AVA_MCP_PERIMETER` | Default AVA perimeter base URL (e.g., `https://staff.example.com`) |
| `AVA_MCP_PROBE_PATH` | Default health probe path (default: `/`) |
| `AVA_MCP_STATE_DIR` | State directory for `session-cookie`, lock, logs, and `.basic` files (default: `$XDG_CONFIG_HOME/ava-mcp`) |
| `AVA_MCP_FIREFOX_PROFILE` | Firefox profile path, display name, or email/domain match (e.g., `example.com`) |
| `AVA_MCP_BROWSER` | Explicit browser executable override |
| `AVA_MCP_AUTO_SIGN_IN` | Set to `0` to disable automatic browser sign-in during `headers` / `exec` |

## Development

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
nix flake check
nix build .#default
```

## License

MIT — see [LICENSE](LICENSE).
