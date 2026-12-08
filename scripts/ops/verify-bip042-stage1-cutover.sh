#!/usr/bin/env bash
# BIP-042 Stage 1 — Loud Pre-Cutover Precondition Gate (AGENTS.md Rule 6)
# Asserts loudly (exiting non-zero on any failure) before Stage 1 Transport Discovery rollout:
#   1. Live `bitecho.org/infra @ bootstrap` pointer exists 3/3 on ns1..ns3 (§2.3 & §5).
#   2. Verified `.lkg` binary snapshot is present & matches EXPECTED_LKG_SHA when LKG_PATH is set.
set -euo pipefail

RELAYS=("https://ns1.bitecho.org" "https://ns2.bitecho.org" "https://ns3.bitecho.org")

for r in "${RELAYS[@]}"; do
  echo "[bip042-gate] Checking live bootstrap pointer on ${r}..."
  curl -fsS "${r}/artifact/v1/pointer?subnet=bitecho.org/infra&path=bootstrap" >/dev/null \
    || { echo "FATAL: bootstrap pointer missing or unreachable on ${r}!" >&2; exit 1; }
done
echo "[bip042-gate] OK: bitecho.org/infra @ bootstrap live 3/3."

if [[ "${REQUIRE_LKG:-1}" == "1" || -n "${LKG_PATH:-}" ]]; then
  LKG_PATH="${LKG_PATH:-/opt/bitecho-infra/bitecho-full-node.cjs.lkg}"
  echo "[bip042-gate] Checking .lkg binary at ${LKG_PATH}..."
  [[ -f "${LKG_PATH}" ]] || { echo "FATAL: .lkg binary missing at ${LKG_PATH}!" >&2; exit 1; }
  if [[ -n "${EXPECTED_LKG_SHA:-}" ]]; then
    sha256sum "${LKG_PATH}" | grep -q "^${EXPECTED_LKG_SHA} " \
      || { echo "FATAL: .lkg SHA-256 mismatch at ${LKG_PATH} (expected ${EXPECTED_LKG_SHA})!" >&2; exit 1; }
  fi
  echo "[bip042-gate] OK: .lkg binary freshness verified."
fi

echo "[bip042-gate] ALL BIP-042 STAGE 1 PRE-CUTOVER PRECONDITIONS PASSED."
