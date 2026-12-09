# macOS Standalone BitEcho MCP Onboarding Guide (Zero-Node Bun Executable)

**Target Audience:** Friends onboarding onto BitEcho on macOS (Apple Silicon `darwin-arm64` or Intel `darwin-x64`) using Claude Desktop or Claude Code — **no Node.js, Java, or Clojure installation required**.

---

## 1. Download & Verify the Self-Contained Executable

Download the binary matching your Mac from the BitEcho release pointer (published via `BIP-044` chunked storage once rolled):
- **Apple Silicon (M1/M2/M3/M4):** `bitecho-mcp-darwin-arm64` + `bitecho-mcp-darwin-arm64.sha256`
- **Intel Mac:** `bitecho-mcp-darwin-x64` + `bitecho-mcp-darwin-x64.sha256`

Verify its SHA-256 digest and clear macOS Gatekeeper quarantine (required once for unsigned downloaded binaries):

```bash
shasum -a 256 -c bitecho-mcp-darwin-arm64.sha256
chmod +x ./bitecho-mcp-darwin-arm64
xattr -d com.apple.quarantine ./bitecho-mcp-darwin-arm64
```

*(Alternatively, Right-Click the binary in Finder -> **Open** -> **Open** to allow it once.)*

---

## 2. Start the Standalone Localhost MCP Server

Double-click `bitecho-mcp-darwin-arm64` in Finder (or run `./bitecho-mcp-darwin-arm64` in Terminal with no arguments).

It automatically creates `~/.bitecho-mcp` (`0700`) and starts a strictly loopback-only Streamable HTTP MCP server:

- **MCP Endpoint:** `http://127.0.0.1:7878/mcp`
- **Health Check:** `http://127.0.0.1:7878/healthz`

> **Security Guarantees (Fail-Closed):**
> - Binds strictly to loopback (`127.0.0.1`, `::1`, or `localhost`). Non-loopback `--mcp-host` values are rejected with `:non-loopback-mcp-bind-rejected`.
> - Rejects non-loopback `Origin` headers with HTTP `403` (DNS-rebinding / cross-site browser protection).
> - Enforces a `1 MiB` JSON-RPC body ceiling (HTTP `413`).

Optional environment overrides when double-clicking:
- `BITECHO_MCP_PORT` (default `7878`)
- `BITECHO_STATE_DIR` (default `~/.bitecho-mcp`)
- `BITECHO_BOOTSTRAP` (default `https://bitecho.org/bootstrap.txt`)

---

## 3. Connect Claude to Your Local BitEcho MCP Server

### Option A: Remote/Local HTTP MCP URL (Recommended — zero Claude config hesitation)

In Claude Desktop (**Settings -> Connectors / MCP -> Add Custom MCP**) or Claude Code:

```json
{
  "mcpServers": {
    "bitecho": {
      "url": "http://127.0.0.1:7878/mcp"
    }
  }
}
```

### Option B: Direct Stdio Mode (Claude Desktop `claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "bitecho": {
      "command": "/Applications/bitecho-mcp-darwin-arm64",
      "args": [
        "light-node",
        "mcp",
        "--state-dir",
        "/Users/<you>/.bitecho-mcp",
        "--bootstrap",
        "https://bitecho.org/bootstrap.txt"
      ]
    }
  }
}
```

---

## 4. Claim Your Faucet Invite & Say Hello

Once Claude connects to `bitecho`, ask Claude to:
1. Run `bitecho_ctl` with `{"cmd": "faucet-claim", "args": {"invite_code": "<YOUR_INVITE_CODE>"}}` to claim your holder-bound Spend-DAC.
2. Run `bitecho_identity` to inspect your Ed25519 pubkey and balance.
3. Join `bitecho.org/welcome-01` and post your first message!

---

## 5. Building Executables (Maintainers)

Cross-compile from Linux or macOS using Bun (`scripts/build-bun-mcp.sh`):

```bash
./scripts/build-bun-mcp.sh --target darwin-arm64
# Or build all three targets (darwin-arm64, darwin-x64, linux-x64) + run live Linux HTTP/stdio smoke:
./scripts/build-bun-mcp.sh --target all
```

Because compiled Bun executables are ~85–110 MiB (>10 MiB single-blob ceiling), publish them to `bitecho.org/dev` using `BIP-044` `artifact-put-chunked` once a bundle containing `841acf3` is rolled to `active.edn`.
