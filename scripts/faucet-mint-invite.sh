#!/usr/bin/env bash
set -euo pipefail

# GAP-FAUCET-CONFIG-RUNBOOK — Canonical Single-Use Faucet Invite Minter
# Computes the domain-separated Fressian SHA-256 hash via bitecho.core.protocol.faucet
# and emits an EDN entry ready to paste into /etc/bitecho-faucet/config.edn under [:faucet :invites].
# NEVER writes plaintext invite codes into config files.

usage() {
  cat <<'EOF'
Usage: ./scripts/faucet-mint-invite.sh [options]

Options:
  --code <plaintext>         Use an explicit invite code instead of generating one
  --prefix <prefix>          Prefix for generated invite code (default: bitecho-alpha)
  --expires-epoch <int>      Optional expiry epoch for the invite
  --max-cap-ech <int>        Optional per-invite Spend-DAC cap override (uECH)
  --max-per-epoch-bps <int>  Optional per-invite rate limit override (bps)
  -h, --help                 Show this help
EOF
}

CODE=""
PREFIX="bitecho-alpha"
EXPIRES_EPOCH=""
MAX_CAP_ECH=""
MAX_PER_EPOCH_BPS=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --code)
      [[ $# -ge 2 ]] || { echo "ERROR: --code requires an argument" >&2; exit 2; }
      CODE="$2"; shift 2 ;;
    --prefix)
      [[ $# -ge 2 ]] || { echo "ERROR: --prefix requires an argument" >&2; exit 2; }
      PREFIX="$2"; shift 2 ;;
    --expires-epoch)
      [[ $# -ge 2 ]] || { echo "ERROR: --expires-epoch requires an argument" >&2; exit 2; }
      EXPIRES_EPOCH="$2"; shift 2 ;;
    --max-cap-ech)
      [[ $# -ge 2 ]] || { echo "ERROR: --max-cap-ech requires an argument" >&2; exit 2; }
      MAX_CAP_ECH="$2"; shift 2 ;;
    --max-per-epoch-bps)
      [[ $# -ge 2 ]] || { echo "ERROR: --max-per-epoch-bps requires an argument" >&2; exit 2; }
      MAX_PER_EPOCH_BPS="$2"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2 ;;
  esac
done

# Loud precondition checks (AGENTS.md Rule 6)
command -v clojure >/dev/null 2>&1 || { echo "ERROR: 'clojure' CLI not found in PATH" >&2; exit 1; }
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
[[ -f "${REPO_ROOT}/deps.edn" ]] || { echo "ERROR: deps.edn not found in ${REPO_ROOT}" >&2; exit 1; }

if [[ -z "$CODE" ]]; then
  if command -v openssl >/dev/null 2>&1; then
    RAND_HEX="$(openssl rand -hex 6)"
  elif command -v python3 >/dev/null 2>&1; then
    RAND_HEX="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
  else
    echo "ERROR: neither openssl nor python3 available to generate random invite suffix" >&2
    exit 1
  fi
  CODE="${PREFIX}-${RAND_HEX}"
fi

[[ -n "${CODE// }" ]] || { echo "ERROR: invite code must not be blank" >&2; exit 2; }

for num_pair in "expires-epoch:${EXPIRES_EPOCH}" "max-cap-ech:${MAX_CAP_ECH}" "max-per-epoch-bps:${MAX_PER_EPOCH_BPS}"; do
  k="${num_pair%%:*}"
  v="${num_pair#*:}"
  if [[ -n "$v" && ! "$v" =~ ^[0-9]+$ ]]; then
    echo "ERROR: --${k} must be a non-negative integer, got: ${v}" >&2
    exit 2
  fi
done

cd "${REPO_ROOT}"

BITECHO_INVITE_CODE="$CODE" \
BITECHO_INVITE_EXPIRES="$EXPIRES_EPOCH" \
BITECHO_INVITE_CAP="$MAX_CAP_ECH" \
BITECHO_INVITE_BPS="$MAX_PER_EPOCH_BPS" \
clojure -M -e '
(require (quote [bitecho.core.protocol.faucet :as faucet]))
(let [code (System/getenv "BITECHO_INVITE_CODE")
      parse-opt (fn [env-k]
                  (let [s (System/getenv env-k)]
                    (when (and s (pos? (count s)))
                      (Long/parseLong s))))
      opts (cond-> {:invite-code code}
             (parse-opt "BITECHO_INVITE_EXPIRES") (assoc :expires-epoch (parse-opt "BITECHO_INVITE_EXPIRES"))
             (parse-opt "BITECHO_INVITE_CAP") (assoc :max-cap-ech (parse-opt "BITECHO_INVITE_CAP"))
             (parse-opt "BITECHO_INVITE_BPS") (assoc :max-per-epoch-bps (parse-opt "BITECHO_INVITE_BPS")))
      res (faucet/build-faucet-invite-config-entry opts)]
  (when-not (:ok? res)
    (binding [*out* *err*]
      (println "ERROR: build-faucet-invite-config-entry failed:" (pr-str res)))
    (System/exit 1))
  (let [[h rec] (:edn-pair res)]
    (println "=== Single-Use Faucet Invite (KEEP PLAINTEXT OFF CONFIG DISK) ===")
    (println (str "PLAINTEXT_CODE: " code))
    (println (str "INVITE_HASH:    " h))
    (println "CONFIG_EDN_ENTRY (paste inside [:faucet :invites] in /etc/bitecho-faucet/config.edn):")
    (println (str "  " (pr-str h) " " (pr-str rec)))))
'
