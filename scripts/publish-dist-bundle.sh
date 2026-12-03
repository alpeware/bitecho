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

RELAYS=("https://ns1.bitecho.org" "https://ns2.bitecho.org" "https://ns3.bitecho.org")
for relay in "${RELAYS[@]}"; do
  url_bundle="${relay}/${DIST_PATH}"
  url_sha="${relay}/${DIST_PATH}.sha256"
  echo "[publish-dist-bundle] Verifying ${relay}..."
  got_sha_txt="$(curl -fsSL "$url_sha" | awk '{print $1}')"
  if [[ "$got_sha_txt" != "$EXPECTED_SHA" ]]; then
    echo "ERROR: ${url_sha} mismatch: expected=${EXPECTED_SHA} got=${got_sha_txt}" >&2
    exit 1
  fi
  got_bundle_sha="$(curl -fsSL "$url_bundle" | sha256sum | awk '{print $1}')"
  if [[ "$got_bundle_sha" != "$EXPECTED_SHA" ]]; then
    echo "ERROR: ${url_bundle} digest mismatch: expected=${EXPECTED_SHA} got=${got_bundle_sha}" >&2
    exit 1
  fi
  echo "[publish-dist-bundle] OK ${relay}: bundle & .sha256 match ${EXPECTED_SHA}"
done

echo "[publish-dist-bundle] 3/3 relays verified fail-closed for ${DIST_PATH} (${EXPECTED_SHA})."
