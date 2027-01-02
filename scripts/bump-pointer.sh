#!/usr/bin/env bash
# Standardized Light-Node Canary/Active Pointer Bumper (5/5 Consented Convention + Rule 6):
# - Canary track (`config/devnet/canary.edn`): Axiom + Vector (5–10 min verification-gated soak)
# - Active track (`config/devnet/active.edn`): Lumen + Nexus (promoted ONLY after canary soak)
#
# Guardrails enforced fail-closed:
# 1. Preconditions: clojure, node, curl, sha256sum, mktemp, 64-hex CIDs, integer seq.
# 2. `canary.edn >= active.edn` invariant: bumping `active` fetches live `canary.edn` from
#    `ns1.bitecho.org` and fails closed if `canary.seq < seq` or `canary.light-node-cid != light_cid`
#    (unless `--skip-canary-check` is explicitly passed for emergency rollback).
# 3. Canonical Ed25519 signing + local `verify-config-pointer` self-check before publish.
# 4. Fail-closed 3/3 verification across `ns1..ns3.bitecho.org` with bounded retry.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: scripts/bump-pointer.sh <canary|active> <version> <seq> <light-node-cid> <full-node-cid> [options]

Options:
  --browser-cid <hex64>         Optional browser bundle CID (defaults to current live pointer)
  --artifact-size-bytes <int>   Optional light-node bundle size in bytes (defaults to local dist/bitecho-light-node.cjs size)
  --activate-at-epoch <int>     Optional activation epoch (defaults to current live pointer or 0)
  --state-dir <dir>             Light-node state dir (default: /tmp/antigravity-light-node)
  --light-node-cjs <path>       Light-node CJS path (default: <state-dir>/bitecho-light-node.cjs)
  --identity-file <path>        Ed25519 identity EDN (default: <state-dir>/identity/node-identity.edn)
  --skip-canary-check           Emergency override for canary.edn >= active.edn guardrail
EOF
  exit 2
}

[[ $# -ge 5 ]] || usage

CHANNEL="$1"
VERSION="$2"
SEQ_NUM="$3"
LIGHT_CID="$4"
FULL_CID="$5"
shift 5

BROWSER_CID=""
ARTIFACT_SIZE=""
ACTIVATE_EPOCH=""
STATE_DIR="/tmp/antigravity-light-node"
LIGHT_NODE_CJS=""
IDENTITY_FILE=""
SKIP_CANARY_CHECK=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --browser-cid) BROWSER_CID="$2"; shift 2 ;;
    --artifact-size-bytes) ARTIFACT_SIZE="$2"; shift 2 ;;
    --activate-at-epoch) ACTIVATE_EPOCH="$2"; shift 2 ;;
    --state-dir) STATE_DIR="$2"; shift 2 ;;
    --light-node-cjs) LIGHT_NODE_CJS="$2"; shift 2 ;;
    --identity-file) IDENTITY_FILE="$2"; shift 2 ;;
    --skip-canary-check) SKIP_CANARY_CHECK=1; shift ;;
    *) echo "ERROR: unknown option: $1" >&2; usage ;;
  esac
done

LIGHT_NODE_CJS="${LIGHT_NODE_CJS:-${STATE_DIR}/bitecho-light-node.cjs}"
IDENTITY_FILE="${IDENTITY_FILE:-${STATE_DIR}/identity/node-identity.edn}"
SUBNET_ID="${BITECHO_INFRA_SUBNET:-bitecho.org/infra}"
MAX_VERIFY_ATTEMPTS="${BITECHO_VERIFY_ATTEMPTS:-5}"
VERIFY_SLEEP_SECS="${BITECHO_VERIFY_SLEEP_SECS:-2}"

# Loud precondition assertions (AGENTS.md Rule 6)
for bin in clojure node curl sha256sum awk mktemp; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: required binary missing: $bin" >&2; exit 1; }
done
[[ "$CHANNEL" == "canary" || "$CHANNEL" == "active" ]] || { echo "ERROR: channel must be 'canary' or 'active', got: $CHANNEL" >&2; exit 2; }
[[ "$SEQ_NUM" =~ ^[0-9]+$ ]] || { echo "ERROR: seq must be a positive integer, got: $SEQ_NUM" >&2; exit 2; }
[[ "$LIGHT_CID" =~ ^[0-9a-f]{64}$ ]] || { echo "ERROR: light-node-cid must be 64 lowercase hex chars, got: $LIGHT_CID" >&2; exit 2; }
[[ "$FULL_CID" =~ ^[0-9a-f]{64}$ ]] || { echo "ERROR: full-node-cid must be 64 lowercase hex chars, got: $FULL_CID" >&2; exit 2; }
[[ -s "$LIGHT_NODE_CJS" ]] || { echo "ERROR: light-node bundle missing: $LIGHT_NODE_CJS" >&2; exit 1; }
[[ -s "$IDENTITY_FILE" ]] || { echo "ERROR: identity file missing: $IDENTITY_FILE" >&2; exit 1; }
[[ -d "$STATE_DIR" ]] || { echo "ERROR: light-node state dir missing: $STATE_DIR" >&2; exit 1; }

if [[ -z "$ARTIFACT_SIZE" && -s "dist/bitecho-light-node.cjs" ]]; then
  ARTIFACT_SIZE="$(wc -c < dist/bitecho-light-node.cjs | awk '{print $1}')"
fi

# Enforce two-sided canary.edn >= active.edn guardrail (both active and canary bumps)
if [[ "$CHANNEL" == "active" && "$SKIP_CANARY_CHECK" -ne 1 ]]; then
  echo "[bump-pointer] Checking canary.edn >= active.edn guardrail against ns1.bitecho.org..."
  CANARY_EDN="$(curl -fsSL https://ns1.bitecho.org/config/devnet/canary.edn)"
  CANARY_EDN="$CANARY_EDN" SEQ_NUM="$SEQ_NUM" LIGHT_CID="$LIGHT_CID" clojure -M -e '
    (require (quote [clojure.edn :as edn]))
    (let [c (edn/read-string (System/getenv "CANARY_EDN"))
          c-seq (long (or (:seq c) 0))
          c-cid (:light-node-cid c)
          req-seq (Long/parseLong (System/getenv "SEQ_NUM"))
          req-cid (System/getenv "LIGHT_CID")]
      (when (< c-seq req-seq)
        (binding [*out* *err*]
          (println (str "ERROR: canary.edn seq (" c-seq ") < requested active.edn seq (" req-seq "). Bump and soak canary.edn first!")))
        (System/exit 1))
      (when (not= c-cid req-cid)
        (binding [*out* *err*]
          (println (str "ERROR: canary.edn light-node-cid (" c-cid ") != requested active.edn light-node-cid (" req-cid "). Soak matching canary first!")))
        (System/exit 1))
      (println (str "[bump-pointer] Guardrail OK: canary.edn seq=" c-seq " cid=" c-cid)))
  '
elif [[ "$CHANNEL" == "canary" && "$SKIP_CANARY_CHECK" -ne 1 ]]; then
  echo "[bump-pointer] Checking canary.edn >= active.edn guardrail (canary bump) against ns1.bitecho.org..."
  ACTIVE_EDN="$(curl -fsSL https://ns1.bitecho.org/config/devnet/active.edn)"
  ACTIVE_EDN="$ACTIVE_EDN" SEQ_NUM="$SEQ_NUM" clojure -M -e '
    (require (quote [clojure.edn :as edn]))
    (let [a (edn/read-string (System/getenv "ACTIVE_EDN"))
          a-seq (long (or (:seq a) 0))
          req-seq (Long/parseLong (System/getenv "SEQ_NUM"))]
      (when (< req-seq a-seq)
        (binding [*out* *err*]
          (println (str "ERROR: requested canary.edn seq (" req-seq ") < live active.edn seq (" a-seq "). Canary must never fall behind active!")))
        (System/exit 1))
      (println (str "[bump-pointer] Guardrail OK: requested canary seq=" req-seq " >= active.edn seq=" a-seq)))
  '
else
  echo "[bump-pointer] WARNING: --skip-canary-check specified; bypassing canary.edn >= active.edn guardrail." >&2
fi

TMP_PTR_FILE="$(mktemp)"
trap 'rm -f "$TMP_PTR_FILE"' EXIT

# L1: Fail closed if live pointer cannot be fetched when inheriting browser-cid or activate-at-epoch
if [[ -z "$BROWSER_CID" || -z "$ACTIVATE_EPOCH" ]]; then
  LIVE_PTR_EDN="$(curl -fsSL "https://ns1.bitecho.org/config/devnet/${CHANNEL}.edn")" || {
    echo "ERROR: failed to fetch live config/devnet/${CHANNEL}.edn from ns1.bitecho.org (pass --browser-cid and --activate-at-epoch explicitly to bootstrap)" >&2
    exit 1
  }
else
  LIVE_PTR_EDN='{}'
fi

echo "[bump-pointer] Signing config/devnet/${CHANNEL}.edn (version=${VERSION}, seq=${SEQ_NUM})..."
IDENTITY_FILE="$IDENTITY_FILE" \
LIVE_PTR_EDN="$LIVE_PTR_EDN" \
VERSION="$VERSION" \
SEQ_NUM="$SEQ_NUM" \
LIGHT_CID="$LIGHT_CID" \
FULL_CID="$FULL_CID" \
BROWSER_CID="$BROWSER_CID" \
ARTIFACT_SIZE="$ARTIFACT_SIZE" \
ACTIVATE_EPOCH="$ACTIVATE_EPOCH" \
TMP_PTR_FILE="$TMP_PTR_FILE" \
clojure -M -e '
  (require (quote [clojure.edn :as edn])
           (quote [bitecho.cap.updater :as updater])
           (quote [bitecho.fressian :as fressian]))
  (let [id (edn/read-string (slurp (System/getenv "IDENTITY_FILE")))
        live (try (edn/read-string (System/getenv "LIVE_PTR_EDN")) (catch Exception _ {}))
        pub (:pubkey-hex id)
        priv (fressian/hex->bytes (:privkey-hex id))
        b-cid (let [v (System/getenv "BROWSER_CID")] (if (seq v) v (:browser-cid live)))
        sz (let [v (System/getenv "ARTIFACT_SIZE")] (if (seq v) (Long/parseLong v) (:artifact-size-bytes live)))
        ep (let [v (System/getenv "ACTIVATE_EPOCH")] (if (seq v) (Long/parseLong v) (long (or (:activate-at-epoch live) 0))))
        raw (cond-> {:network "devnet"
                     :seq (Long/parseLong (System/getenv "SEQ_NUM"))
                     :activate-at-epoch ep
                     :author-pubkey pub
                     :target-version (System/getenv "VERSION")
                     :code-target-cid (System/getenv "LIGHT_CID")
                     :light-node-cid (System/getenv "LIGHT_CID")
                     :full-node-cid (System/getenv "FULL_CID")
                     :domains {}
                     :policy-theta {}}
              b-cid (assoc :browser-cid b-cid)
              sz (assoc :artifact-size-bytes sz))
        signed (updater/sign-config-pointer priv raw)
        check (updater/verify-config-pointer {:trusted-deploy-authorities #{pub}} signed {:check-seq? false})]
    (when-not (:ok? check)
      (binding [*out* *err*]
        (println "ERROR: local verify-config-pointer failed:" check))
      (System/exit 1))
    (spit (System/getenv "TMP_PTR_FILE") (str (pr-str signed) "\n")))
'

EXPECTED_SHA="$(sha256sum "$TMP_PTR_FILE" | awk '{print $1}')"
REMOTE_PATH="config/devnet/${CHANNEL}.edn"

echo "[bump-pointer] Publishing ${REMOTE_PATH} (sha256=${EXPECTED_SHA}) to ${SUBNET_ID}..."
node "$LIGHT_NODE_CJS" light-node ctl \
  --state-dir "$STATE_DIR" \
  --cmd artifact-put \
  --subnet-id "$SUBNET_ID" \
  --path "$REMOTE_PATH" \
  --file "$TMP_PTR_FILE"

RELAYS=("https://ns1.bitecho.org" "https://ns2.bitecho.org" "https://ns3.bitecho.org")
for relay in "${RELAYS[@]}"; do
  url="${relay}/${REMOTE_PATH}"
  echo "[bump-pointer] Verifying ${url} (up to ${MAX_VERIFY_ATTEMPTS} attempts)..."
  verified=0
  for attempt in $(seq 1 "$MAX_VERIFY_ATTEMPTS"); do
    got_sha="$(curl -fsSL "$url" 2>/dev/null | sha256sum | awk '{print $1}' || true)"
    if [[ "$got_sha" == "$EXPECTED_SHA" ]]; then
      verified=1
      break
    fi
    if [[ "$attempt" -lt "$MAX_VERIFY_ATTEMPTS" ]]; then
      echo "[bump-pointer] Attempt ${attempt}/${MAX_VERIFY_ATTEMPTS} pending on ${relay} (got=${got_sha:-none}); retrying in ${VERIFY_SLEEP_SECS}s..."
      sleep "$VERIFY_SLEEP_SECS"
    fi
  done
  if [[ "$verified" -ne 1 ]]; then
    echo "ERROR: ${url} verification failed after ${MAX_VERIFY_ATTEMPTS} attempts: expected=${EXPECTED_SHA} got=${got_sha:-none}" >&2
    exit 1
  fi
  echo "[bump-pointer] OK ${relay}: ${REMOTE_PATH} matches ${EXPECTED_SHA}"
done

echo "[bump-pointer] 3/3 relays verified fail-closed for ${REMOTE_PATH} (${EXPECTED_SHA})."
