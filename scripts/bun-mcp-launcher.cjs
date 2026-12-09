#!/usr/bin/env node
// ONBOARDING-DAVE-BUN-MCP — Zero-arg double-click launcher for Bun self-contained MCP executables.
// - If invoked with zero arguments (e.g. macOS Finder double-click), starts the standalone
//   localhost Streamable HTTP MCP server on http://127.0.0.1:7878/mcp using ~/.bitecho-mcp.
// - If invoked with explicit CLI arguments, forwards them directly to dist/bitecho-light-node.cjs.

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const userArgs = process.argv.slice(2);
if (userArgs.length === 0) {
  const port = process.env.BITECHO_MCP_PORT || "7878";
  const host = process.env.BITECHO_MCP_HOST || "127.0.0.1";
  const stateDir =
    process.env.BITECHO_STATE_DIR || path.join(os.homedir(), ".bitecho-mcp");
  const bootstrap =
    process.env.BITECHO_BOOTSTRAP || "https://bitecho.org/bootstrap.txt";

  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  process.stderr.write(
    [
      "=== BitEcho Standalone MCP Server ===",
      `Endpoint:  http://${host}:${port}/mcp`,
      `Healthz:   http://${host}:${port}/healthz`,
      `State dir: ${stateDir}`,
      "Press Ctrl+C to stop.",
      "",
    ].join("\n")
  );
  process.argv = [
    process.argv[0],
    process.argv[1],
    "light-node",
    "mcp",
    "--mcp-host",
    host,
    "--mcp-port",
    String(port),
    "--state-dir",
    stateDir,
    "--bootstrap",
    bootstrap,
  ];
}

require("../dist/bitecho-light-node.cjs");
