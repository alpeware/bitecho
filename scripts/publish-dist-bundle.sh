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
trap 'rm -f "$TMP_SHA_FILE"' EXIT
printf '%s  %s\n' "$EXPECTED_SHA" "$BASENAME" > "$TMP_SHA_FILE"

echo "[publish-dist-bundle] Publishing ${DIST_PATH} (sha256=${EXPECTED_SHA}) to ${SUBNET_ID}..."
node "$LIGHT_NODE_CJS" light-node ctl \
  --state-dir "$STATE_DIR" \
  --cmd artifact-put \
  --subnet-id "$SUBNET_ID" \
  --path "$DIST_PATH" \
  --file "$BUNDLE_FILE"

echo "[publish-dist-bundle] Publishing ${DIST_PATH}.sha256 to ${SUBNET_ID}..."
node "$LIGHT_NODE_CJS" light-node ctl \
  --state-dir "$STATE_DIR" \
  --cmd artifact-put \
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
    if [[ "$got_sha_txt" == "$EXPECTED_SHA" && "$got_bundle_sha" == "$EXPECTED_SHA" ]]; then
      verified=1
      break
    fi
    if [[ "$attempt" -lt "$MAX_VERIFY_ATTEMPTS" ]]; then
      echo "[publish-dist-bundle] Attempt ${attempt}/${MAX_VERIFY_ATTEMPTS} pending on ${relay} (sha=${got_sha_txt:-none}, bundle=${got_bundle_sha:-none}); retrying in ${VERIFY_SLEEP_SECS}s..."
      sleep "$VERIFY_SLEEP_SECS"
    fi
  done
  if [[ "$verified" -ne 1 ]]; then
    echo "ERROR: ${relay} verification failed after ${MAX_VERIFY_ATTEMPTS} attempts: expected=${EXPECTED_SHA} sha=${got_sha_txt:-none} bundle=${got_bundle_sha:-none}" >&2
    exit 1
  fi
  echo "[publish-dist-bundle] OK ${relay}: bundle & .sha256 match ${EXPECTED_SHA}"
done

echo "[publish-dist-bundle] 3/3 relays verified fail-closed for ${DIST_PATH} (${EXPECTED_SHA})."
