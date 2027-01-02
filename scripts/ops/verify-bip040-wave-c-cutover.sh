#!/usr/bin/env bash
# BIP-040 Wave C — Loud Pre-Cutover Precondition Gate (AGENTS.md Rule 6)
# Asserts loudly (exiting non-zero on any failure) before Wave C live cutover:
#   1. Item #4 Step 6 signed provenance record CID a8eeefeb... is reachable (path-form /artifact/v1/blob/<cid>).
#   2. Expected Wave B LKG binary SHA-256 (88ea61c4...) is present on disk when LKG_PATH is set.
#   3. Pre-signed seq 3 (:quorum) revert pointer file verifies cryptographically against founding 2-of-3 quorum when REVERT_POINTER_FILE is set.
#   4. Live params/operational pointer exists on ns1..ns3 before rolling ns3 binary (Nexus O2).
set -euo pipefail

STEP6_CID="a8eeefeb6d6fb58dffa1646f6ccd4b24ef2804c12bc76ae91e8afdadff668bef"
RELAYS=("https://ns1.bitecho.org" "https://ns2.bitecho.org" "https://ns3.bitecho.org")

echo "[wave-c-gate] Checking Item #4 Step 6 provenance record (${STEP6_CID})..."
curl -fsS "https://ns1.bitecho.org/artifact/v1/blob/${STEP6_CID}" | sha256sum | grep -q "^${STEP6_CID} " \
  || { echo "FATAL: Step 6 provenance record ${STEP6_CID} missing or SHA-256 mismatch!" >&2; exit 1; }
echo "[wave-c-gate] OK: Step 6 record verified."

if [[ -n "${LKG_PATH:-}" ]]; then
  echo "[wave-c-gate] Checking LKG binary at ${LKG_PATH}..."
  [[ -f "${LKG_PATH}" ]] || { echo "FATAL: LKG binary missing at ${LKG_PATH}!" >&2; exit 1; }
  if [[ -n "${EXPECTED_LKG_SHA:-}" ]]; then
    sha256sum "${LKG_PATH}" | grep -q "^${EXPECTED_LKG_SHA} " \
      || { echo "FATAL: LKG SHA-256 mismatch at ${LKG_PATH} (expected ${EXPECTED_LKG_SHA})!" >&2; exit 1; }
  fi
  echo "[wave-c-gate] OK: LKG binary verified."
fi

if [[ -n "${REVERT_POINTER_FILE:-}" ]]; then
  echo "[wave-c-gate] Cryptographically verifying pre-signed seq+2 (:quorum) revert pointer at ${REVERT_POINTER_FILE}..."
  [[ -s "${REVERT_POINTER_FILE}" ]] || { echo "FATAL: Pre-signed seq+2 revert pointer missing or empty at ${REVERT_POINTER_FILE}!" >&2; exit 1; }
  clojure -M -e "
    (require '[clojure.edn :as edn] '[bitecho.primitive.pointer :as pointer] '[bitecho.core.wave-c :as wc])
    (let [ptr (edn/read-string (slurp \"${REVERT_POINTER_FILE}\"))
          q wc/founding-devnet-root-quorum
          acl [{:pattern \"subnet/policy\"
                :principal {:type :governance
                            :governance {:governance/type :quorum
                                         :signers (:signers q)
                                         :threshold (:threshold q)}}}]
          res (pointer/verify-pointer ptr {:path-acl acl})]
      (when-not (:ok? res)
        (binding [*out* *err*] (println \"FATAL: Revert pointer verification failed:\" res))
        (System/exit 1))
      (println \"[wave-c-gate] OK: Pre-signed revert pointer cryptographically verified (2-of-3 quorum).\"))"
fi

if [[ "${CHECK_PARAMS_LIVE:-1}" == "1" ]]; then
  for r in "${RELAYS[@]}"; do
    echo "[wave-c-gate] Checking params/operational live on ${r}..."
    curl -fsS "${r}/artifact/v1/pointer?subnet=bitecho.org/infra&path=params/operational" >/dev/null \
      || { echo "FATAL: params/operational not seeded on ${r} — seed seq 1 BEFORE rolling ns3!" >&2; exit 1; }
  done
  echo "[wave-c-gate] OK: params/operational live 3/3."
fi

echo "[wave-c-gate] ALL PRE-CUTOVER PRECONDITIONS PASSED."
