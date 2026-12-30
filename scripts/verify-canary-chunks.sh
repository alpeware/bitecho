#!/usr/bin/env bash
# BIP-067 Wave 1 (Lumen 1067, AGENTS.md Rule 6):
# Pre-Canary N/N Chunk-Completeness Check across ns1, ns2, and ns3.
# Fetches the BIP-017a chunk manifest blob from ns3, extracts every chunk CID,
# and asserts HTTP 200 presence for the manifest + N/N chunks on ns1, ns2, and ns3.
# Exits non-zero loudly if any chunk is missing on any relay.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: scripts/verify-canary-chunks.sh <manifest-blob-cid> [options]

Options:
  --manifest-relay <url>   Relay base URL to fetch manifest from (default: https://ns3.bitecho.org)
  --relays <csv>           Comma-separated relay base URLs to verify (default: https://ns1.bitecho.org,https://ns2.bitecho.org,https://ns3.bitecho.org)
  --timeout <secs>         Per-request curl max-time in seconds (default: 15)
EOF
  exit 2
}

[[ $# -ge 1 ]] || usage
[[ "$1" == "-h" || "$1" == "--help" ]] && usage

MANIFEST_CID="$1"
shift

MANIFEST_RELAY="${BITECHO_MANIFEST_RELAY:-https://ns3.bitecho.org}"
RELAYS_CSV="${BITECHO_CANARY_RELAYS:-https://ns1.bitecho.org,https://ns2.bitecho.org,https://ns3.bitecho.org}"
TIMEOUT_SECS="${BITECHO_CANARY_TIMEOUT_SECS:-15}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest-relay) MANIFEST_RELAY="$2"; shift 2 ;;
    --relays) RELAYS_CSV="$2"; shift 2 ;;
    --timeout) TIMEOUT_SECS="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "ERROR: unknown option: $1" >&2; usage ;;
  esac
done

# Loud precondition assertions (AGENTS.md Rule 6)
for bin in curl node mktemp; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: required binary missing: $bin" >&2; exit 1; }
done
[[ "$MANIFEST_CID" =~ ^[0-9a-f]{64}$ ]] || {
  echo "ERROR: manifest-blob-cid must be 64 lowercase hex chars, got: $MANIFEST_CID" >&2
  exit 2
}
[[ "$TIMEOUT_SECS" =~ ^[0-9]+$ && "$TIMEOUT_SECS" -gt 0 ]] || {
  echo "ERROR: --timeout must be a positive integer, got: $TIMEOUT_SECS" >&2
  exit 2
}

MANIFEST_RELAY="${MANIFEST_RELAY%/}"
IFS=',' read -r -a RELAYS <<< "$RELAYS_CSV"
[[ "${#RELAYS[@]}" -gt 0 ]] || { echo "ERROR: --relays must specify at least one relay URL" >&2; exit 2; }

TMP_MANIFEST="$(mktemp)"
trap 'rm -f "$TMP_MANIFEST"' EXIT

MANIFEST_URL="${MANIFEST_RELAY}/artifact/v1/blob/${MANIFEST_CID}"
echo "[verify-canary-chunks] Fetching chunk manifest from ${MANIFEST_URL}..."
HTTP_CODE="$(curl -sS --max-time "$TIMEOUT_SECS" -o "$TMP_MANIFEST" -w '%{http_code}' "$MANIFEST_URL" || echo "000")"
if [[ "$HTTP_CODE" != "200" ]]; then
  echo "ERROR: failed to fetch manifest ${MANIFEST_CID} from ${MANIFEST_URL} (HTTP ${HTTP_CODE})" >&2
  exit 1
fi

mapfile -t CHUNK_CIDS < <(node -e '
const fs = require("fs");
let raw = fs.readFileSync(process.argv[1], "utf8");
let doc;
try {
  doc = JSON.parse(raw);
} catch (e) {
  console.error("ERROR: manifest blob is not valid JSON:", e.message);
  process.exit(1);
}
const manifest = (doc && doc.manifest && Array.isArray(doc.manifest.chunks)) ? doc.manifest : doc;
if (!manifest || !Array.isArray(manifest.chunks) || manifest.chunks.length === 0) {
  console.error("ERROR: manifest JSON has no non-empty chunks array");
  process.exit(1);
}
const hex64 = /^[0-9a-f]{64}$/;
for (let i = 0; i < manifest.chunks.length; i++) {
  const entry = manifest.chunks[i];
  const cid = (typeof entry === "string") ? entry : (entry && entry.cid);
  if (typeof cid !== "string" || !hex64.test(cid)) {
    console.error(`ERROR: invalid chunk CID at index ${i}: ${JSON.stringify(cid)}`);
    process.exit(1);
  }
  console.log(cid);
}
' "$TMP_MANIFEST")

TOTAL_CHUNKS="${#CHUNK_CIDS[@]}"
if [[ "$TOTAL_CHUNKS" -le 0 ]]; then
  echo "ERROR: extracted 0 chunk CIDs from manifest ${MANIFEST_CID}" >&2
  exit 1
fi
echo "[verify-canary-chunks] Manifest ${MANIFEST_CID} declares ${TOTAL_CHUNKS} chunks."

check_blob_http_200() {
  local url="$1"
  local code
  code="$(curl -sS --max-time "$TIMEOUT_SECS" -I -o /dev/null -w '%{http_code}' "$url" || echo "000")"
  if [[ "$code" == "200" ]]; then
    echo "200"
    return 0
  fi
  # Fallback for relays that do not allow HEAD on /artifact/v1/blob/<cid>
  if [[ "$code" == "405" || "$code" == "501" ]]; then
    code="$(curl -sS --max-time "$TIMEOUT_SECS" -r 0-0 -o /dev/null -w '%{http_code}' "$url" || echo "000")"
    if [[ "$code" == "200" || "$code" == "206" ]]; then
      echo "200"
      return 0
    fi
  fi
  echo "$code"
  return 1
}

MISSING_TOTAL=0

for raw_relay in "${RELAYS[@]}"; do
  relay="${raw_relay%/}"
  [[ -n "$relay" ]] || continue

  # 1. Verify manifest blob itself is present on this relay
  m_url="${relay}/artifact/v1/blob/${MANIFEST_CID}"
  m_code="$(check_blob_http_200 "$m_url" || true)"
  if [[ "$m_code" != "200" ]]; then
    echo "ERROR: [${relay}] MISSING manifest blob ${MANIFEST_CID} (HTTP ${m_code})" >&2
    MISSING_TOTAL=$((MISSING_TOTAL + 1))
  fi

  # 2. Verify every chunk 1..N is present on this relay
  present=0
  idx=0
  for cid in "${CHUNK_CIDS[@]}"; do
    c_url="${relay}/artifact/v1/blob/${cid}"
    c_code="$(check_blob_http_200 "$c_url" || true)"
    if [[ "$c_code" == "200" ]]; then
      present=$((present + 1))
    else
      echo "ERROR: [${relay}] MISSING chunk #${idx}/${TOTAL_CHUNKS} cid=${cid} (HTTP ${c_code})" >&2
      MISSING_TOTAL=$((MISSING_TOTAL + 1))
    fi
    idx=$((idx + 1))
  done

  echo "[verify-canary-chunks] ${relay}: ${present}/${TOTAL_CHUNKS} chunks present (manifest HTTP ${m_code})"
done

if [[ "$MISSING_TOTAL" -gt 0 ]]; then
  echo "ERROR: Pre-canary chunk completeness check FAILED (${MISSING_TOTAL} missing blob/chunk check(s) across ${#RELAYS[@]} relays)." >&2
  exit 1
fi

echo "[verify-canary-chunks] OK: ${TOTAL_CHUNKS}/${TOTAL_CHUNKS} chunks + manifest verified HTTP 200 across ${#RELAYS[@]}/${#RELAYS[@]} relays."
