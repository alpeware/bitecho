#!/usr/bin/env bash
# BIP-027 S6.6: One-command agent light-node provisioning script.
# Creates identity on a fresh --state-dir, starts the light-node daemon,
# optionally funds it from --funder-state-dir, waits for account sync, and
# subscribes --subscribe-subnets — printing structured JSON on stdout.
set -euo pipefail

LIGHT_NODE_JS="${BITECHO_LIGHT_NODE_JS:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/dist/bitecho-light-node.cjs}"
STATE_DIR=""
BOOTSTRAP="https://bitecho.org/devnet/bootstrap.txt"
RELAY_URL="https://ns1.bitecho.org/relay/v1"
SUBNET_ID="devnet.bitecho.org"
SUBSCRIBE_SUBNETS=""
CONTROL_PORT="5020"
INGRESS_TCP_PORT="5011"
FUNDER_STATE_DIR=""
FUND_AMOUNT="0"
AUTONOMOUS="0"
WAIT_SYNC_MS="20000"

now_ms() {
  node -e 'console.log(Date.now())'
}

usage() {
  cat <<'EOF'
Usage: scripts/provision-agent-node.sh --state-dir <dir> [options]

Options:
  --state-dir <dir>           Target light-node state directory (required)
  --subscribe-subnets <csv>   Comma-separated subnets to subscribe at startup
  --control-port <port>       Control HTTP port (default: 5020)
  --ingress-tcp-port <port>   P2P ingress TCP port (default: 5011)
  --funder-state-dir <dir>    Optional funded light-node state dir to transfer ECH from
  --fund-amount <ech>         ECH amount to transfer when --funder-state-dir is set (default: 0)
  --bootstrap <url>           Bootstrap descriptor URL (default: https://bitecho.org/devnet/bootstrap.txt)
  --relay-url <url>           Relay URL (default: https://ns1.bitecho.org/relay/v1)
  --subnet-id <id>            Primary subnet ID (default: devnet.bitecho.org)
  --autonomous                Opt in to --autonomous on daemon launch (default: off)
  --no-autonomous             Explicitly disable --autonomous on daemon launch (default)
  --wait-sync-ms <ms>         Max wait for sync/funding finalization (default: 20000)
  --light-node-js <path>      Override path to bitecho-light-node.cjs
  --help                      Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --state-dir) STATE_DIR="$2"; shift 2 ;;
    --subscribe-subnets) SUBSCRIBE_SUBNETS="$2"; shift 2 ;;
    --control-port) CONTROL_PORT="$2"; shift 2 ;;
    --ingress-tcp-port) INGRESS_TCP_PORT="$2"; shift 2 ;;
    --funder-state-dir) FUNDER_STATE_DIR="$2"; shift 2 ;;
    --fund-amount) FUND_AMOUNT="$2"; shift 2 ;;
    --bootstrap) BOOTSTRAP="$2"; shift 2 ;;
    --relay-url) RELAY_URL="$2"; shift 2 ;;
    --subnet-id) SUBNET_ID="$2"; shift 2 ;;
    --autonomous) AUTONOMOUS="1"; shift ;;
    --no-autonomous) AUTONOMOUS="0"; shift ;;
    --wait-sync-ms) WAIT_SYNC_MS="$2"; shift 2 ;;
    --light-node-js) LIGHT_NODE_JS="$2"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "ERROR: Unknown flag: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# Precondition assertions (Rule 6: fail loudly)
command -v node >/dev/null 2>&1 || { echo "ERROR: node is required on PATH" >&2; exit 1; }
[[ -n "$STATE_DIR" ]] || { echo "ERROR: --state-dir is required" >&2; usage >&2; exit 2; }
[[ -f "$LIGHT_NODE_JS" ]] || { echo "ERROR: light-node bundle not found at $LIGHT_NODE_JS" >&2; exit 1; }

mkdir -p "$STATE_DIR"
EVENTS_OUT="$STATE_DIR/events.jsonl"
CMD_FILE="$STATE_DIR/cmd.jsonl"
LOG_OUT="$STATE_DIR/daemon.log"
touch "$CMD_FILE"

SERVE_ARGS=(
  serve --keep-alive-eof
  --state-dir "$STATE_DIR"
  --bootstrap "$BOOTSTRAP"
  --relay-url "$RELAY_URL"
  --subnet-id "$SUBNET_ID"
  --control-port "$CONTROL_PORT"
  --ingress-tcp-port "$INGRESS_TCP_PORT"
  --clear-trusted-dac-anchors
  --auto-sync
  --auto-register-home-set
  --cmd-file "$CMD_FILE"
  --events-out "$EVENTS_OUT"
)
if [[ "$AUTONOMOUS" == "1" ]]; then
  SERVE_ARGS+=(--autonomous)
fi
if [[ -n "$SUBSCRIBE_SUBNETS" ]]; then
  SERVE_ARGS+=(--subscribe-subnets "$SUBSCRIBE_SUBNETS")
fi

nohup node "$LIGHT_NODE_JS" "${SERVE_ARGS[@]}" </dev/null >"$LOG_OUT" 2>&1 &
DAEMON_PID=$!

# Wait for control server readiness
DEADLINE=$(( $(now_ms) + WAIT_SYNC_MS ))
STATUS_JSON=""
while true; do
  if STATUS_JSON=$(node "$LIGHT_NODE_JS" ctl --state-dir "$STATE_DIR" status 2>/dev/null); then
    break
  fi
  if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    echo "ERROR: light-node daemon exited prematurely (see $LOG_OUT)" >&2
    exit 1
  fi
  if (( $(now_ms) >= DEADLINE )); then
    echo "ERROR: timed out waiting for control server on port $CONTROL_PORT" >&2
    exit 1
  fi
  sleep 0.5
done

PUBKEY=$(printf '%s' "$STATUS_JSON" | node -e 'const d = JSON.parse(require("fs").readFileSync(0,"utf8")); console.log(d.pubkey || "");')
[[ -n "$PUBKEY" ]] || { echo "ERROR: failed to read pubkey from status" >&2; exit 1; }

# Optional funding from funder state-dir
if [[ -n "$FUNDER_STATE_DIR" && "$FUND_AMOUNT" -gt 0 ]]; then
  [[ -d "$FUNDER_STATE_DIR" ]] || { echo "ERROR: --funder-state-dir not found: $FUNDER_STATE_DIR" >&2; exit 1; }
  node "$LIGHT_NODE_JS" ctl --state-dir "$FUNDER_STATE_DIR" transfer --to "$PUBKEY" --amount "$FUND_AMOUNT" >/dev/null
  FUND_DEADLINE=$(( $(now_ms) + WAIT_SYNC_MS ))
  while true; do
    node "$LIGHT_NODE_JS" ctl --state-dir "$STATE_DIR" sync-account >/dev/null 2>&1 || true
    STATUS_JSON=$(node "$LIGHT_NODE_JS" ctl --state-dir "$STATE_DIR" status)
    SPENDABLE=$(printf '%s' "$STATUS_JSON" | node -e 'const d = JSON.parse(require("fs").readFileSync(0,"utf8")); console.log((d.account && d.account.spendable) || 0);')
    if (( SPENDABLE >= FUND_AMOUNT )); then
      break
    fi
    if (( $(now_ms) >= FUND_DEADLINE )); then
      echo "ERROR: timed out waiting for funded balance >= $FUND_AMOUNT (spendable=$SPENDABLE)" >&2
      exit 1
    fi
    sleep 2
  done
else
  node "$LIGHT_NODE_JS" ctl --state-dir "$STATE_DIR" sync-account >/dev/null 2>&1 || true
  STATUS_JSON=$(node "$LIGHT_NODE_JS" ctl --state-dir "$STATE_DIR" status)
fi

printf '%s' "$STATUS_JSON" | node -e '
const d = JSON.parse(require("fs").readFileSync(0,"utf8"));
console.log(JSON.stringify({
  ok: true,
  pid: Number(process.argv[1]),
  state_dir: process.argv[2],
  control_port: Number(process.argv[3]),
  ingress_tcp_port: Number(process.argv[4]),
  pubkey: d.pubkey,
  balance: (d.account && d.account.balance) || 0,
  spendable: (d.account && d.account.spendable) || 0,
  synced: Boolean(d.account && d.account.synced),
  finalized_epoch: d.finalized_epoch || 0,
  subscribed_subnets: d.subscribed_subnets || []
}));
' "$DAEMON_PID" "$STATE_DIR" "$CONTROL_PORT" "$INGRESS_TCP_PORT"
