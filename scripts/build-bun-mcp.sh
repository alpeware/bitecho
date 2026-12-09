#!/usr/bin/env bash
set -euo pipefail

# ONBOARDING-DAVE-BUN-MCP — Self-Contained Bun Executable Builder for Bitecho MCP
# Cross-compiles dist/bitecho-light-node.cjs + scripts/bun-mcp-launcher.cjs into
# standalone macOS (Apple Silicon / Intel) and Linux executables (zero Node install required).

usage() {
  cat <<'EOF'
Usage: ./scripts/build-bun-mcp.sh [--target darwin-arm64|darwin-x64|linux-x64|all] [--skip-smoke]

Options:
  --target <t>    Target platform (default: darwin-arm64)
  --skip-smoke    Skip live HTTP + stdio smoke test on linux-x64
  -h, --help      Show this help
EOF
}

TARGET="darwin-arm64"
SKIP_SMOKE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      [[ $# -ge 2 ]] || { echo "ERROR: --target requires an argument" >&2; exit 2; }
      TARGET="$2"; shift 2 ;;
    --skip-smoke)
      SKIP_SMOKE=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$TARGET" in
  darwin-arm64|darwin-x64|linux-x64|all) ;;
  *) echo "ERROR: unsupported --target '$TARGET' (expected darwin-arm64|darwin-x64|linux-x64|all)" >&2; exit 2 ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

# Loud precondition assertions (AGENTS.md Rule 6)
BUN_BIN="$(command -v bun || true)"
if [[ -z "$BUN_BIN" && -x "${HOME}/.bun/bin/bun" ]]; then
  BUN_BIN="${HOME}/.bun/bin/bun"
fi
[[ -n "$BUN_BIN" ]] || { echo "FATAL: bun not found in PATH or ~/.bun/bin/bun" >&2; exit 1; }
[[ -f "${ROOT_DIR}/scripts/bun-mcp-launcher.cjs" ]] || { echo "FATAL: scripts/bun-mcp-launcher.cjs missing" >&2; exit 1; }

if [[ ! -f "${ROOT_DIR}/dist/bitecho-light-node.cjs" ]]; then
  echo "--> dist/bitecho-light-node.cjs missing; building Node light-node bundle first..."
  ./scripts/build-node-light-node.sh
fi

mkdir -p "${ROOT_DIR}/dist"

build_one() {
  local t="$1"
  local bun_target="bun-${t}"
  local out_bin="${ROOT_DIR}/dist/bitecho-mcp-${t}"
  echo "=== Building ${out_bin} (target=${bun_target}, bun=$("${BUN_BIN}" --version)) ==="
  "${BUN_BIN}" build --compile --target="${bun_target}" \
    "${ROOT_DIR}/scripts/bun-mcp-launcher.cjs" \
    --outfile "${out_bin}"
  chmod +x "${out_bin}"
  (cd "${ROOT_DIR}/dist" && sha256sum "bitecho-mcp-${t}" > "bitecho-mcp-${t}.sha256")
  ls -lh "${out_bin}" "${out_bin}.sha256"
  cat "${out_bin}.sha256"
  if command -v file >/dev/null 2>&1; then
    file "${out_bin}"
  fi
}

smoke_linux() {
  local bin="${ROOT_DIR}/dist/bitecho-mcp-linux-x64"
  [[ -x "$bin" ]] || { echo "FATAL: ${bin} missing for smoke test" >&2; exit 1; }
  local tmp_dir
  tmp_dir="$(mktemp -d /tmp/bitecho-bun-mcp-smoke.XXXXXX)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  echo "--> Smoke 1/3: --help"
  "${bin}" light-node --help | grep -q '"--mcp-port"'

  echo "--> Smoke 2/3: stdio MCP initialize + tools/list"
  local stdio_out
  stdio_out="$(printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n' | "${bin}" light-node mcp --state-dir "${tmp_dir}/stdio")"
  echo "${stdio_out}" | grep -q '"bitecho-mcp"'
  echo "${stdio_out}" | grep -q '"bitecho_identity"'

  echo "--> Smoke 3/3: standalone Streamable HTTP MCP (/healthz + POST /mcp initialize + Origin 403 guard)"
  local stderr_log="${tmp_dir}/http.stderr.log"
  "${bin}" light-node mcp --mcp-port 0 --mcp-host 127.0.0.1 --state-dir "${tmp_dir}/http" >"${tmp_dir}/http.stdout.log" 2>"${stderr_log}" &
  local srv_pid=$!
  local port=""
  for _ in $(seq 1 50); do
    if grep -q '"mcp-http-ready"' "${stderr_log}" 2>/dev/null; then
      port="$(sed -n 's/.*"port":\([0-9]*\).*/\1/p' "${stderr_log}" | head -n 1)"
      break
    fi
    sleep 0.1
  done
  if [[ -z "$port" ]]; then
    kill "${srv_pid}" 2>/dev/null || true
    echo "FATAL: HTTP MCP server failed to emit mcp-http-ready" >&2
    cat "${stderr_log}" >&2 || true
    exit 1
  fi

  local hz_resp rpc_resp bad_origin_code
  hz_resp="$(curl -fsS "http://127.0.0.1:${port}/healthz")"
  echo "${hz_resp}" | grep -q '"mode":"mcp-http"'

  rpc_resp="$(curl -fsS -X POST "http://127.0.0.1:${port}/mcp" \
    -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}')"
  echo "${rpc_resp}" | grep -q '"bitecho-mcp"'

  bad_origin_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${port}/mcp" \
    -H 'Content-Type: application/json' \
    -H 'Origin: https://evil.example.com' \
    -d '{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}')"
  [[ "${bad_origin_code}" == "403" ]] || {
    kill "${srv_pid}" 2>/dev/null || true
    echo "FATAL: expected 403 on non-loopback Origin, got ${bad_origin_code}" >&2
    exit 1
  }

  kill "${srv_pid}" 2>/dev/null || true
  wait "${srv_pid}" 2>/dev/null || true
  echo "=== Live HTTP + stdio Bun MCP Smoke PASSED (port=${port}) ==="
}

if [[ "$TARGET" == "all" ]]; then
  build_one darwin-arm64
  build_one darwin-x64
  build_one linux-x64
  if [[ "$SKIP_SMOKE" -eq 0 && "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]]; then
    smoke_linux
  fi
else
  build_one "$TARGET"
  if [[ "$TARGET" == "linux-x64" && "$SKIP_SMOKE" -eq 0 && "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]]; then
    smoke_linux
  fi
fi

echo "=== Bun MCP Build Complete ==="
