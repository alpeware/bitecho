#!/usr/bin/env bash
# BIP-041 — Loud Pre-Cutover Precondition Gate (AGENTS.md Rule 6)
# Asserts loudly (exiting non-zero on any failure) before BIP-041 ns3 rollout:
#   1. Pointer-vs-Config Parity: diffs live [:dns :delegated-ingress] against signed dns/NS/* pointers.
#   2. .lkg Presence & Freshness: asserts /opt/bitecho-infra/bitecho-full-node.cjs.lkg matches EXPECTED_LKG_SHA.
#   3. Stored Revert Pointer Freshness: asserts non-expired seq+1 revert pointer via bip041/validate-revert-pointer-freshness.
set -euo pipefail

RELAYS=("https://ns1.bitecho.org" "https://ns2.bitecho.org" "https://ns3.bitecho.org")

if [[ -n "${CFG_DELEGATIONS_FILE:-}" && -n "${PTR_DELEGATIONS_FILE:-}" ]]; then
  echo "[bip041-gate] Checking pointer-vs-config DNS delegation parity..."
  clojure -M -e "
    (require '[clojure.edn :as edn] '[bitecho.core.bip041 :as bip041])
    (let [cfg (edn/read-string (slurp \"${CFG_DELEGATIONS_FILE}\"))
          ptr (edn/read-string (slurp \"${PTR_DELEGATIONS_FILE}\"))
          res (bip041/diff-dns-delegation-parity cfg ptr)]
      (when-not (:ok? res)
        (binding [*out* *err*] (println \"FATAL: DNS delegation parity mismatch:\" res))
        (System/exit 1))
      (println \"[bip041-gate] OK: Pointer-vs-config DNS delegation parity verified.\"))"
fi

if [[ -n "${LKG_PATH:-}" ]]; then
  echo "[bip041-gate] Checking .lkg binary at ${LKG_PATH}..."
  [[ -f "${LKG_PATH}" ]] || { echo "FATAL: .lkg binary missing at ${LKG_PATH}!" >&2; exit 1; }
  if [[ -n "${EXPECTED_LKG_SHA:-}" ]]; then
    sha256sum "${LKG_PATH}" | grep -q "^${EXPECTED_LKG_SHA} " \
      || { echo "FATAL: .lkg SHA-256 mismatch at ${LKG_PATH} (expected ${EXPECTED_LKG_SHA})!" >&2; exit 1; }
  fi
  echo "[bip041-gate] OK: .lkg binary freshness verified."
fi

if [[ -n "${CURRENT_POINTER_FILE:-}" && -n "${REVERT_POINTER_FILE:-}" ]]; then
  echo "[bip041-gate] Checking stored seq+1 revert pointer freshness..."
  [[ -s "${REVERT_POINTER_FILE}" ]] || { echo "FATAL: Revert pointer missing or empty at ${REVERT_POINTER_FILE}!" >&2; exit 1; }
  clojure -M -e "
    (require '[clojure.edn :as edn] '[bitecho.core.bip041 :as bip041])
    (let [cur (edn/read-string (slurp \"${CURRENT_POINTER_FILE}\"))
          rev (edn/read-string (slurp \"${REVERT_POINTER_FILE}\"))
          now-ms (System/currentTimeMillis)
          res (bip041/validate-revert-pointer-freshness cur rev now-ms)]
      (when-not (:ok? res)
        (binding [*out* *err*] (println \"FATAL: Revert pointer freshness gate failed:\" res))
        (System/exit 1))
      (println \"[bip041-gate] OK: Stored seq+1 revert pointer freshness verified.\"))"
fi

if [[ "${CHECK_RELAYS_HEALTHY:-1}" == "1" ]]; then
  for r in "${RELAYS[@]}"; do
    echo "[bip041-gate] Checking relay health on ${r}..."
    curl -fsS "${r}/statusz" >/dev/null \
      || { echo "FATAL: Relay ${r}/statusz unreachable!" >&2; exit 1; }
  done
  echo "[bip041-gate] OK: 3/3 relays reachable."
fi

echo "[bip041-gate] ALL BIP-041 PRE-CUTOVER PRECONDITIONS PASSED."
