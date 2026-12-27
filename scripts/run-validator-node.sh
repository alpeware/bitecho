#!/usr/bin/env bash
# scripts/run-validator-node.sh (installed to /opt/bitecho/run-node.sh)
# Runtime supervisor for bitecho.service (`BIP-010 / BIP-011: P-NODE-1`).
# Reads /opt/bitecho/active-runtime.env and enforces a fail-closed
# runtime-binary preflight gate (Node.js >= v22) before exec'ing
# `node /opt/bitecho/bitecho-full-node.cjs run /etc/bitecho/config.edn`,
# reverting cleanly to JVM if Node.js >= 22 or the bundle is missing/incompatible.

set -euo pipefail

# Option B offline maintenance pause guard (allows race-free supervise-daemon pause)
MAINT_HOLD="${BITECHO_MAINTENANCE_HOLD:-/var/lib/bitecho/.maintenance-hold}"
while [[ -f "${MAINT_HOLD}" ]]; do
  sleep 1
done

RUNTIME_ENV="${BITECHO_RUNTIME_ENV:-/opt/bitecho/active-runtime.env}"
CONFIG_FILE="${1:-${BITECHO_CONFIG:-/etc/bitecho/config.edn}}"
NODE_BUNDLE="${BITECHO_NODE_BUNDLE:-/opt/bitecho/bitecho-full-node.cjs}"
JVM_JAR="${BITECHO_JVM_JAR:-/opt/bitecho/bitecho.jar}"
JAVA_BIN="${BITECHO_JAVA_BIN:-/opt/jdk-25/bin/java}"
NETWORK="${BITECHO_NETWORK:-devnet}"
POINTER_PATH="${BITECHO_POINTER_PATH:-/var/lib/bitecho/config/${NETWORK}/active.edn}"
LKG_BUNDLE="${NODE_BUNDLE}.lkg"
RUNTIME="jvm"

if [[ -f "${RUNTIME_ENV}" ]]; then
  # shellcheck disable=SC1090
  source "${RUNTIME_ENV}"
fi

check_unified_pointer() {
  local nbin="$1"
  if [[ -f "${POINTER_PATH}" && -n "${nbin}" && -x "${nbin}" && -s "${NODE_BUNDLE}" ]]; then
    if ! "${nbin}" "${NODE_BUNDLE}" --check-pointer "${POINTER_PATH}" >/dev/null 2>&1; then
      echo "{\"event\":\"unified-pointer-verification-failed\",\"pointer\":\"${POINTER_PATH}\",\"action\":\"retain-lkg\"}" >&2
      if [[ -s "${LKG_BUNDLE}" ]]; then
        cp -f "${LKG_BUNDLE}" "${NODE_BUNDLE}"
      fi
      return 1
    fi
  fi
  return 0
}

resolve_node_bin() {
  if [[ -n "${NODE_BIN:-}" && -x "${NODE_BIN}" ]]; then
    echo "${NODE_BIN}"
    return 0
  fi
  for cand in /usr/bin/node /usr/local/bin/node "${HOME:-/home/bitecho}/.local/bin/node"; do
    if [[ -x "${cand}" ]]; then
      echo "${cand}"
      return 0
    fi
  done
  command -v node 2>/dev/null || true
}

check_node_preflight() {
  local nbin="$1"
  if [[ -z "${nbin}" || ! -x "${nbin}" ]]; then
    echo '{"event":"runtime-preflight-failed","reason":"node-binary-missing","fallback":"jvm"}' >&2
    return 1
  fi
  local ver major
  ver="$("${nbin}" --version 2>/dev/null || true)"
  major="$(echo "${ver}" | sed -n -E 's/^v([0-9]+)\..*/\1/p')"
  if [[ -z "${major}" || "${major}" -lt 22 ]]; then
    echo "{\"event\":\"runtime-preflight-failed\",\"reason\":\"node-version-incompatible\",\"version\":\"${ver}\",\"required\":\">=22\",\"fallback\":\"jvm\"}" >&2
    return 1
  fi
  if [[ ! -s "${NODE_BUNDLE}" ]]; then
    echo "{\"event\":\"runtime-preflight-failed\",\"reason\":\"node-bundle-missing\",\"bundle\":\"${NODE_BUNDLE}\",\"fallback\":\"jvm\"}" >&2
    return 1
  fi
  return 0
}

VALIDATOR_FLAGS=()
if [[ -n "${BITECHO_CELL_SHADOW_MODE:-}" ]]; then
  VALIDATOR_FLAGS+=("--cell-shadow-mode=${BITECHO_CELL_SHADOW_MODE}")
fi
if [[ "${BITECHO_ENABLE_VAULT_DAC_ISSUANCE:-false}" == "true" || "${BITECHO_ENABLE_VAULT_DAC_ISSUANCE:-false}" == "1" ]]; then
  VALIDATOR_FLAGS+=(--enable-vault-dac-issuance)
fi
if [[ "${BITECHO_ENABLE_PLUGIN_RPC:-false}" == "true" || "${BITECHO_ENABLE_PLUGIN_RPC:-false}" == "1" ]]; then
  VALIDATOR_FLAGS+=(--enable-plugin-rpc)
  if [[ "${BITECHO_PLUGIN_ALLOW_DESCRIBE:-false}" == "true" || "${BITECHO_PLUGIN_ALLOW_DESCRIBE:-false}" == "1" ]]; then
    VALIDATOR_FLAGS+=(--plugin-allow-describe)
  fi
fi
if [[ "${BITECHO_ENABLE_PEER_DEVOPS_ADMIN:-false}" == "true" ]]; then
  VALIDATOR_FLAGS+=(--enable-peer-devops-admin)
fi

if [[ "${RUNTIME}" == "nodejs" ]]; then
  RESOLVED_NODE="$(resolve_node_bin)"
  if check_node_preflight "${RESOLVED_NODE}"; then
    check_unified_pointer "${RESOLVED_NODE}" || true
    # P-OBS-5 (BIP-013 / F-SOAK-1 interim mitigation): cap V8 old-space heap to 384 MiB
    NODE_MAX_OLD_SPACE_MB="${BITECHO_NODE_MAX_OLD_SPACE_MB:-384}"
    # Exit 75 triggers OpenRC supervise-daemon respawn after unified pointer advance (P-HOST-6)
    exec "${RESOLVED_NODE}" "--max-old-space-size=${NODE_MAX_OLD_SPACE_MB}" "${NODE_BUNDLE}" run "${CONFIG_FILE}" ${VALIDATOR_FLAGS[@]+"${VALIDATOR_FLAGS[@]}"}
  else
    echo '{"event":"runtime-fallback","from":"nodejs","to":"jvm"}' >&2
    RUNTIME="jvm"
  fi
fi

if [[ ! -x "${JAVA_BIN}" ]]; then
  JAVA_BIN="$(command -v java 2>/dev/null || true)"
fi
if [[ -z "${JAVA_BIN}" || ! -x "${JAVA_BIN}" || ! -s "${JVM_JAR}" ]]; then
  echo '{"event":"runtime-fatal","reason":"no-valid-runtime-available"}' >&2
  exit 1
fi

exec "${JAVA_BIN}" \
  -Xms128m -Xmx448m -XX:MaxMetaspaceSize=112m -XX:MaxDirectMemorySize=64m \
  -XX:+UseCompactObjectHeaders -XX:+UseG1GC \
  --enable-native-access=ALL-UNNAMED \
  --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
  --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
  -jar "${JVM_JAR}" run "${CONFIG_FILE}" ${VALIDATOR_FLAGS[@]+"${VALIDATOR_FLAGS[@]}"}
