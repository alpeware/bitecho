#!/usr/bin/env bash
# BIP-033 Item 6 (Rule 6): Atomically publish a dist bundle AND its companion `.sha256`
# to `bitecho.org/infra`, then verify fail-closed across all 3 infra relays (`ns1..ns3`)
# that `GET /<dist-path>.sha256 == sha256(GET /<dist-path>) == local sha256`.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <local-bundle-path> <remote-dist-path> [state-dir] [light-node-cjs]" >&2
  echo "Example: $0 dist/bitecho-light-node.cjs dist/bitecho-light-node.cjs" >&2
  exit 2
fi

BUNDLE_FILE="$1"
DIST_PATH="$2"
STATE_DIR="${3:-/tmp/antigravity-light-node}"
LIGHT_NODE_CJS="${4:-${STATE_DIR}/bitecho-light-node.cjs}"
SUBNET_ID="${BITECHO_INFRA_SUBNET:-bitecho.org/infra}"

# Loud precondition assertions (AGENTS.md Rule 6)
for bin in node curl sha256sum awk mktemp; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: required binary missing: $bin" >&2; exit 1; }
done
[[ -s "$BUNDLE_FILE" ]] || { echo "ERROR: bundle file missing or empty: $BUNDLE_FILE" >&2; exit 1; }
[[ -s "$LIGHT_NODE_CJS" ]] || { echo "ERROR: light-node bundle missing: $LIGHT_NODE_CJS" >&2; exit 1; }
[[ -d "$STATE_DIR" ]] || { echo "ERROR: light-node state dir missing: $STATE_DIR" >&2; exit 1; }

EXPECTED_SHA="$(sha256sum "$BUNDLE_FILE" | awk '{print $1}')"
BASENAME="$(basename "$DIST_PATH")"
TMP_SHA_FILE="$(mktemp)"
TMP_GET_FILE="$(mktemp)"
trap 'rm -f "$TMP_SHA_FILE" "$TMP_GET_FILE"' EXIT
printf '%s  %s\n' "$EXPECTED_SHA" "$BASENAME" > "$TMP_SHA_FILE"

echo "[publish-dist-bundle] Publishing ${DIST_PATH} (sha256=${EXPECTED_SHA}) to ${SUBNET_ID}..."
PUT_OUT="$(node "$LIGHT_NODE_CJS" ctl put \
  --state-dir "$STATE_DIR" \
  --subnet-id "$SUBNET_ID" \
  --path "$DIST_PATH" \
  --file "$BUNDLE_FILE")"
echo "$PUT_OUT"
IS_CHUNKED="$(node -e 'const d = JSON.parse(process.argv[1]); console.log(d.chunked ? "true" : "false");' "$PUT_OUT" 2>/dev/null || echo "false")"
STORED_TARGET_CID="$(node -e 'const d = JSON.parse(process.argv[1]); console.log((d.pointer && d.pointer.target) || d.cid || "");' "$PUT_OUT" 2>/dev/null || true)"
EXPECTED_HTTP_SHA="$EXPECTED_SHA"
if [[ "$IS_CHUNKED" == "true" && -n "$STORED_TARGET_CID" ]]; then
  EXPECTED_HTTP_SHA="$STORED_TARGET_CID"
  echo "[publish-dist-bundle] BIP-017a chunked bundle detected: stored manifest CID=${STORED_TARGET_CID} (use this CID for :light-node-manifest-cid!)"
fi

echo "[publish-dist-bundle] Publishing ${DIST_PATH}.sha256 to ${SUBNET_ID}..."
node "$LIGHT_NODE_CJS" ctl put \
  --state-dir "$STATE_DIR" \
  --subnet-id "$SUBNET_ID" \
  --path "${DIST_PATH}.sha256" \
  --file "$TMP_SHA_FILE"

MAX_VERIFY_ATTEMPTS="${BITECHO_VERIFY_ATTEMPTS:-5}"
VERIFY_SLEEP_SECS="${BITECHO_VERIFY_SLEEP_SECS:-2}"
RELAYS=("https://ns1.bitecho.org" "https://ns2.bitecho.org" "https://ns3.bitecho.org")
for relay in "${RELAYS[@]}"; do
  url_bundle="${relay}/${DIST_PATH}"
  url_sha="${relay}/${DIST_PATH}.sha256"
  echo "[publish-dist-bundle] Verifying ${relay} (up to ${MAX_VERIFY_ATTEMPTS} attempts)..."
  verified=0
  for attempt in $(seq 1 "$MAX_VERIFY_ATTEMPTS"); do
    got_sha_txt="$(curl -fsSL "$url_sha" 2>/dev/null | awk '{print $1}' || true)"
    got_bundle_sha="$(curl -fsSL "$url_bundle" 2>/dev/null | sha256sum | awk '{print $1}' || true)"
    if [[ "$got_sha_txt" == "$EXPECTED_SHA" && "$got_bundle_sha" == "$EXPECTED_HTTP_SHA" ]]; then
      verified=1
      break
    fi
    if [[ "$attempt" -lt "$MAX_VERIFY_ATTEMPTS" ]]; then
      echo "[publish-dist-bundle] Attempt ${attempt}/${MAX_VERIFY_ATTEMPTS} pending on ${relay} (sha=${got_sha_txt:-none}, target=${got_bundle_sha:-none}); retrying in ${VERIFY_SLEEP_SECS}s..."
      sleep "$VERIFY_SLEEP_SECS"
    fi
  done
  if [[ "$verified" -ne 1 ]]; then
    echo "ERROR: ${relay} verification failed after ${MAX_VERIFY_ATTEMPTS} attempts: expected_sha=${EXPECTED_SHA} expected_http=${EXPECTED_HTTP_SHA} sha=${got_sha_txt:-none} target=${got_bundle_sha:-none}" >&2
    exit 1
  fi
  echo "[publish-dist-bundle] OK ${relay}: .sha256=${EXPECTED_SHA} target=${EXPECTED_HTTP_SHA}"
done

if [[ "$IS_CHUNKED" == "true" ]]; then
  echo "[publish-dist-bundle] Verifying byte-exact BIP-017a chunked reassembly via ctl get..."
  node "$LIGHT_NODE_CJS" ctl get \
    --state-dir "$STATE_DIR" \
    --subnet-id "$SUBNET_ID" \
    --path "$DIST_PATH" \
    --out "$TMP_GET_FILE"
  got_reassembled_sha="$(sha256sum "$TMP_GET_FILE" | awk '{print $1}')"
  if [[ "$got_reassembled_sha" != "$EXPECTED_SHA" ]]; then
    echo "ERROR: chunked ctl get reassembly SHA mismatch: expected=${EXPECTED_SHA} got=${got_reassembled_sha}" >&2
    exit 1
  fi
  echo "[publish-dist-bundle] OK byte-exact BIP-017a chunked reassembly: ${got_reassembled_sha}"
fi

echo "[publish-dist-bundle] 3/3 relays verified fail-closed for ${DIST_PATH} (${EXPECTED_SHA})."
