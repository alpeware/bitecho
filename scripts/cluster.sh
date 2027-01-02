#!/usr/bin/env bash
# ==============================================================================
# scripts/cluster.sh - Cluster management tooling for bitecho.org (Bitecho)
# Manages provisioning, bootstrap, deployment, operations, and status across
# 3 geographically distributed GCP e2-micro nodes (node1, node2, node3).
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

resolve_local_java() {
  if [[ -n "${JAVA_CMD:-}" && -x "${JAVA_CMD:-}" ]]; then
    echo "$JAVA_CMD"
  elif [[ -x "/opt/jdk-25/bin/java" ]]; then
    echo "/opt/jdk-25/bin/java"
  elif [[ -n "${JAVA_HOME:-}" && -x "${JAVA_HOME:-}/bin/java" ]]; then
    echo "${JAVA_HOME}/bin/java"
  elif command -v java >/dev/null 2>&1; then
    command -v java
  else
    echo "Error: Java runtime not found. Set JAVA_CMD or JAVA_HOME." >&2
    return 1
  fi
}

# Source local overrides if present
if [[ -f "${ROOT_DIR}/.cluster.env" ]]; then
  # shellcheck disable=SC1091
  source "${ROOT_DIR}/.cluster.env"
fi

BILLING_ACCOUNT="${BILLING_ACCOUNT:-00A760-ADD23B-93C934}"
SSH_USER="${SSH_USER:-bitecho}"
SSH_KEY_DIR="${ROOT_DIR}/.ssh"
CLUSTER_KEY_DIR="${CLUSTER_KEY_DIR:-${SSH_KEY_DIR}}"
SSH_KEY="${SSH_KEY_DIR}/bitecho_cluster_ed25519"
TREASURY_KEY_FILE="${SSH_KEY_DIR}/devnet_treasury_keypair.edn"
CUSTODY_KEY_FILE="${SSH_KEY_DIR}/devnet_custody_keypair.edn"
TICK_INTERVAL_MS="${TICK_INTERVAL_MS:-10000}"
LISTEN_AGENTS="${LISTEN_AGENTS:-true}"

NODES=("node1" "node2" "node3")
INFRA_NODES=("ns1" "ns2" "ns3")
ALL_NODES=("node1" "node2" "node3" "ns1" "ns2" "ns3")

declare -A DEFAULT_PROJECT=(
  [node1]="bitecho-node1"
  [node2]="bitecho-node2"
  [node3]="bitecho-node3"
  [ns1]="bitecho-ns1"
  [ns2]="bitecho-ns2"
  [ns3]="bitecho-ns3"
)

declare -A FALLBACK_PROJECT=(
  [node1]="alpeware-bitecho-node1"
  [node2]="alpeware-bitecho-node2"
  [node3]="alpeware-bitecho-node3"
  [ns1]="alpeware-bitecho-ns1"
  [ns2]="alpeware-bitecho-ns2"
  [ns3]="alpeware-bitecho-ns3"
)

declare -A REGION=(
  [node1]="us-west1"
  [node2]="us-central1"
  [node3]="us-east1"
  [ns1]="us-west1"
  [ns2]="us-central1"
  [ns3]="us-east1"
)

declare -A ZONE=(
  [node1]="us-west1-b"
  [node2]="us-central1-a"
  [node3]="us-east1-b"
  [ns1]="us-west1-b"
  [ns2]="us-central1-a"
  [ns3]="us-east1-b"
)

declare -A INSTANCE=(
  [node1]="bitecho-node1"
  [node2]="bitecho-node2"
  [node3]="bitecho-node3"
  [ns1]="bitecho-ns1"
  [ns2]="bitecho-ns2"
  [ns3]="bitecho-ns3"
)

declare -A ADDRESS_NAME=(
  [node1]="bitecho-node1-ip"
  [node2]="bitecho-node2-ip"
  [node3]="bitecho-node3-ip"
  [ns1]="bitecho-ns1-ip"
  [ns2]="bitecho-ns2-ip"
  [ns3]="bitecho-ns3-ip"
)

declare -A STATIC_IPS=(
  [ns1]="35.212.172.159"
  [ns2]="35.209.253.119"
  [ns3]="35.211.30.106"
)

# ------------------------------------------------------------------------------
# Helpers to resolve dynamic or configured properties
# ------------------------------------------------------------------------------

get_project() {
  local node="$1"
  local env_var="PROJECT_${node}"
  if [[ -n "${!env_var:-}" ]]; then
    echo "${!env_var}"
    return
  fi
  local def_proj="${DEFAULT_PROJECT[$node]}"
  if gcloud projects describe "$def_proj" &>/dev/null; then
    echo "$def_proj"
  else
    echo "${FALLBACK_PROJECT[$node]}"
  fi
}

get_ip() {
  local node="$1"
  local env_var="IP_${node}"
  if [[ -n "${!env_var:-}" ]]; then
    echo "${!env_var}"
    return
  fi
  if [[ -n "${STATIC_IPS[$node]:-}" ]]; then
    echo "${STATIC_IPS[$node]}"
    return
  fi
  local proj
  proj="$(get_project "$node")"
  local reg="${REGION[$node]}"
  local addr="${ADDRESS_NAME[$node]}"
  gcloud compute addresses describe "$addr" --project="$proj" --region="$reg" --format='value(address)' 2>/dev/null || true
}

ssh_cmd() {
  local node="$1"
  shift
  local ip
  ip="$(get_ip "$node")"
  if [[ -z "$ip" ]]; then
    echo "Error: IP address for node ${node} could not be resolved. Run 'cluster.sh init' first." >&2
    return 1
  fi
  local user="${SSH_USER}"
  local key="${SSH_KEY}"
  if [[ "$node" == ns* ]]; then
    user="${INFRA_SSH_USER:-cljweb}"
    if [[ -f "${ROOT_DIR}/../clj-web/.ssh/clj_web_ed25519" ]]; then
      key="${ROOT_DIR}/../clj-web/.ssh/clj_web_ed25519"
    fi
  fi
  ssh -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR -i "${key}" "${user}@${ip}" "$@"
}

scp_to() {
  local src="$1"
  local node="$2"
  local dest="$3"
  local ip
  ip="$(get_ip "$node")"
  if [[ -z "$ip" ]]; then
    return 1
  fi
  local user="${SSH_USER}"
  local key="${SSH_KEY}"
  if [[ "$node" == ns* ]]; then
    user="${INFRA_SSH_USER:-cljweb}"
    if [[ -f "${ROOT_DIR}/../clj-web/.ssh/clj_web_ed25519" ]]; then
      key="${ROOT_DIR}/../clj-web/.ssh/clj_web_ed25519"
    fi
  fi
  scp -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR -i "${key}" "${src}" "${user}@${ip}:${dest}"
}

ensure_firewall_rule() {
  local project="$1"
  local name="$2"
  local allow="$3"
  local ranges="$4"
  local tags="$5"
  if gcloud compute firewall-rules describe "$name" --project="$project" &>/dev/null; then
    echo "Updating firewall rule ${name} in ${project}..."
    gcloud compute firewall-rules update "$name" \
      --project="$project" \
      --allow="$allow" \
      --source-ranges="$ranges" \
      --target-tags="$tags" \
      --quiet
  else
    echo "Creating firewall rule ${name} in ${project}..."
    gcloud compute firewall-rules create "$name" \
      --project="$project" \
      --allow="$allow" \
      --source-ranges="$ranges" \
      --target-tags="$tags" \
      --quiet
  fi
}

# ------------------------------------------------------------------------------
# Subcommand: init
# ------------------------------------------------------------------------------

cmd_init() {
  echo "=== Initializing 3-Node Bitecho Devnet Cluster ==="

  # 1. SSH key generation
  echo "--> Ensuring cluster SSH key at ${SSH_KEY}..."
  mkdir -p "${SSH_KEY_DIR}"
  chmod 700 "${SSH_KEY_DIR}"
  if [[ ! -f "${SSH_KEY}" ]]; then
    ssh-keygen -t ed25519 -N "" -C "${SSH_USER}@bitecho.org" -f "${SSH_KEY}"
  fi
  chmod 600 "${SSH_KEY}"
  chmod 644 "${SSH_KEY}.pub"
  local ssh_pub
  ssh_pub="$(cat "${SSH_KEY}.pub")"
  local ssh_meta="${SSH_USER}:${ssh_pub}"

  # 2. Resolve/create projects, link billing, enable compute
  declare -A RESOLVED_PROJECTS=()
  for node in "${NODES[@]}"; do
    local def_proj="${DEFAULT_PROJECT[$node]}"
    local fb_proj="${FALLBACK_PROJECT[$node]}"
    local target_proj="$def_proj"

    echo "--> Resolving GCP project for ${node}..."
    if ! gcloud projects describe "$target_proj" &>/dev/null; then
      echo "Project ${target_proj} does not exist or is not accessible. Attempting to create..."
      if ! gcloud projects create "$target_proj" --name="$target_proj" --quiet &>/dev/null; then
        echo "Could not create ${target_proj}; attempting fallback project ${fb_proj}..."
        target_proj="$fb_proj"
        if ! gcloud projects describe "$target_proj" &>/dev/null; then
          gcloud projects create "$target_proj" --name="$target_proj" --quiet
        fi
      fi
    fi
    RESOLVED_PROJECTS[$node]="$target_proj"
    echo "Using project ${target_proj} for ${node}."

    echo "Linking billing account ${BILLING_ACCOUNT} to ${target_proj}..."
    gcloud billing projects link "$target_proj" --billing-account="${BILLING_ACCOUNT}" --quiet || true

    echo "Enabling compute.googleapis.com on ${target_proj}..."
    gcloud services enable compute.googleapis.com --project="$target_proj" --quiet
  done

  # 3. Reserve regional static external IPv4 addresses
  declare -A RESOLVED_IPS=()
  for node in "${NODES[@]}"; do
    local proj="${RESOLVED_PROJECTS[$node]}"
    local reg="${REGION[$node]}"
    local addr="${ADDRESS_NAME[$node]}"

    echo "--> Checking static external IPv4 ${addr} in ${proj} (${reg})..."
    if ! gcloud compute addresses describe "$addr" --project="$proj" --region="$reg" &>/dev/null; then
      echo "Reserving static external IPv4 ${addr} in ${proj} (${reg})..."
      gcloud compute addresses create "$addr" --project="$proj" --region="$reg" --network-tier=STANDARD --quiet
    fi
    local ip
    ip="$(gcloud compute addresses describe "$addr" --project="$proj" --region="$reg" --format='value(address)')"
    RESOLVED_IPS[$node]="$ip"
    echo "Static IP for ${node}: ${ip}"
  done

  local ip1="${RESOLVED_IPS[node1]}"
  local ip2="${RESOLVED_IPS[node2]}"
  local ip3="${RESOLVED_IPS[node3]}"
  local cluster_ranges="${ip1}/32,${ip2}/32,${ip3}/32"

  # 4. Create/update firewall rules in each project
  for node in "${NODES[@]}"; do
    local proj="${RESOLVED_PROJECTS[$node]}"
    echo "--> Configuring firewall rules in ${proj}..."
    ensure_firewall_rule "$proj" "bitecho-ssh" "tcp:22" "0.0.0.0/0" "bitecho"
    ensure_firewall_rule "$proj" "bitecho-cluster" "udp:5000-5008" "$cluster_ranges" "bitecho"
    ensure_firewall_rule "$proj" "bitecho-agent" "udp:5010,tcp:5010,tcp:443,udp:3478" "0.0.0.0/0" "bitecho"
  done

  # 5. Create e2-micro VM instances
  for node in "${NODES[@]}"; do
    local proj="${RESOLVED_PROJECTS[$node]}"
    local z="${ZONE[$node]}"
    local inst="${INSTANCE[$node]}"
    local ip="${RESOLVED_IPS[$node]}"

    echo "--> Checking VM instance ${inst} in ${proj} (${z})..."
    if ! gcloud compute instances describe "$inst" --project="$proj" --zone="$z" &>/dev/null; then
      echo "Creating VM instance ${inst}..."
      gcloud compute instances create "$inst" \
        --project="$proj" \
        --zone="$z" \
        --machine-type=e2-micro \
        --network-tier=STANDARD \
        --image-family=debian-12 \
        --image-project=debian-cloud \
        --boot-disk-size=30GB \
        --boot-disk-type=pd-standard \
        --address="$ip" \
        --tags=bitecho \
        --metadata="ssh-keys=${ssh_meta},block-project-ssh-keys=TRUE" \
        --quiet
    else
      echo "VM ${inst} exists; ensuring SSH metadata is configured..."
      gcloud compute instances add-metadata "$inst" \
        --project="$proj" \
        --zone="$z" \
        --metadata="ssh-keys=${ssh_meta},block-project-ssh-keys=TRUE" \
        --quiet
    fi
  done

  # 6. Wait for SSH readiness and run remote bootstrap
  for node in "${NODES[@]}"; do
    local ip="${RESOLVED_IPS[$node]}"
    echo "--> Waiting for SSH readiness on ${node} (${ip})..."
    local retries=30
    while (( retries > 0 )); do
      if ssh -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR -i "${SSH_KEY}" "${SSH_USER}@${ip}" "echo ssh-ok" &>/dev/null; then
        break
      fi
      sleep 5
      (( retries-- ))
    done
    if (( retries == 0 )); then
      echo "Error: SSH connection to ${node} (${ip}) timed out." >&2
      return 1
    fi

    echo "--> Running remote bootstrap script on ${node} (${ip})..."
    ssh -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o LogLevel=ERROR -i "${SSH_KEY}" "${SSH_USER}@${ip}" bash -s << 'REMOTE_BOOTSTRAP'
set -euo pipefail

# 1. Swapfile (1GB)
if ! swapon --show | grep -q '/swapfile'; then
  echo "Configuring 1GB /swapfile..."
  sudo fallocate -l 1G /swapfile || sudo dd if=/dev/zero of=/swapfile bs=1M count=1024
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile
  sudo swapon /swapfile
  if ! grep -q '/swapfile' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
  fi
fi

# 2. Package dependencies
echo "Installing prerequisites via apt..."
sudo apt-get update -y
sudo apt-get install -y --no-install-recommends curl ca-certificates rsync

# 3. OpenJDK 25
if [ ! -x /opt/jdk-25/bin/java ]; then
  echo "Installing OpenJDK 25 into /opt/jdk-25..."
  sudo mkdir -p /opt/jdk-25
  TMP_JDK="$(mktemp /tmp/jdk25-XXXXXX.tar.gz)"
  curl -fsSL -o "$TMP_JDK" "https://api.adoptium.net/v3/binary/latest/25/ga/linux/x64/jdk/hotspot/normal/eclipse"
  sudo tar -xzf "$TMP_JDK" -C /opt/jdk-25 --strip-components=1
  rm -f "$TMP_JDK"
fi

# 4. App directories (Hardened Gentoo + OpenRC supervise-daemon)
echo "Creating application directories..."
mkdir -p /opt/bitecho /etc/bitecho /var/lib/bitecho
chown -R "$(id -un):$(id -gn)" /opt/bitecho /etc/bitecho /var/lib/bitecho
REMOTE_BOOTSTRAP
  done

  # 7. Save state to .cluster.env and cluster.edn
  echo "--> Saving cluster state to .cluster.env and cluster.edn..."
  cat > "${ROOT_DIR}/.cluster.env" << ENV_EOF
# Auto-generated by cluster.sh init on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
BILLING_ACCOUNT="${BILLING_ACCOUNT}"
SSH_USER="${SSH_USER}"
PROJECT_node1="${RESOLVED_PROJECTS[node1]}"
IP_node1="${ip1}"
PROJECT_node2="${RESOLVED_PROJECTS[node2]}"
IP_node2="${ip2}"
PROJECT_node3="${RESOLVED_PROJECTS[node3]}"
IP_node3="${ip3}"
ENV_EOF

  cat > "${ROOT_DIR}/cluster.edn" << EDN_EOF
;; Auto-generated by cluster.sh init on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
{:cluster {:nodes {:node1 {:project "${RESOLVED_PROJECTS[node1]}" :region "${REGION[node1]}" :zone "${ZONE[node1]}" :ip "${ip1}"}
                   :node2 {:project "${RESOLVED_PROJECTS[node2]}" :region "${REGION[node2]}" :zone "${ZONE[node2]}" :ip "${ip2}"}
                   :node3 {:project "${RESOLVED_PROJECTS[node3]}" :region "${REGION[node3]}" :zone "${ZONE[node3]}" :ip "${ip3}"}}}}
EDN_EOF
  chmod 600 "${ROOT_DIR}/.cluster.env" "${ROOT_DIR}/cluster.edn"

  echo ""
  echo "================================================================================"
  echo "Cluster initialization complete! Run './scripts/cluster.sh deploy' to deploy."
  echo "================================================================================"
}

# ------------------------------------------------------------------------------
# Subcommand: deploy
# ------------------------------------------------------------------------------

verify_release_proof_gate() {
  local version="${1:-$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' "${ROOT_DIR}/src/bitecho/config.cljc" | head -n1)}"
  if [[ -z "${version}" ]]; then
    echo "Error: Could not determine Bitecho version from ${ROOT_DIR}/src/bitecho/config.cljc" >&2
    return 1
  fi
  local proof_file="${ROOT_DIR}/docs/releases/v${version}-proof.edn"

  echo "--> Step 0a/8: Verifying Release Proof Gate for v${version}..."
  if [[ "${RELEASE_PROOF:-}" == "skip" || "${RELEASE_PROOF:-}" == "false" ]]; then
    echo "Warning: Release Proof Gate skipped via RELEASE_PROOF=${RELEASE_PROOF}."
    return 0
  fi

  if [[ ! -f "${proof_file}" ]]; then
    echo "Error: Release proof file ${proof_file} not found. Generate it via 'clojure -M:proof ${proof_file}' before deploying." >&2
    return 1
  fi

  local passed
  passed=$(grep -o ':all-passed? true' "${proof_file}" || true)
  if [[ -z "${passed}" ]]; then
    echo "Error: Release proof in ${proof_file} does not contain ':all-passed? true'. Aborting deploy." >&2
    return 1
  fi

  local proof_commit proof_tree head_commit parent_commit head_tree parent_tree flat_proof
  flat_proof=$(tr '\n' ' ' < "${proof_file}")
  proof_commit=$(echo "${flat_proof}" | sed -n -E 's/.*:commit-sha[[:space:]]+"([^"]+)".*/\1/p')
  proof_tree=$(echo "${flat_proof}" | sed -n -E 's/.*:tree-sha[[:space:]]+"([^"]+)".*/\1/p')
  head_commit=$(git -C "${ROOT_DIR}" rev-parse HEAD 2>/dev/null || true)
  parent_commit=$(git -C "${ROOT_DIR}" rev-parse HEAD~1 2>/dev/null || true)
  head_tree=$(git -C "${ROOT_DIR}" rev-parse HEAD^{tree} 2>/dev/null || true)
  parent_tree=$(git -C "${ROOT_DIR}" rev-parse HEAD~1^{tree} 2>/dev/null || true)

  if [[ -z "${proof_commit}" || "${proof_commit}" == "uncommitted" ]]; then
    echo "Error: Release proof in ${proof_file} is missing a valid :commit-sha." >&2
    return 1
  fi
  if [[ "${proof_commit}" != "${head_commit}" && "${proof_commit}" != "${parent_commit}" ]]; then
    echo "Error: Release proof :commit-sha (${proof_commit}) does not match HEAD (${head_commit}) or HEAD~1 (${parent_commit})." >&2
    return 1
  fi
  if [[ -z "${proof_tree}" ]]; then
    echo "Error: Release proof in ${proof_file} is missing a valid :tree-sha." >&2
    return 1
  fi
  if [[ "${proof_tree}" != "${head_tree}" && "${proof_tree}" != "${parent_tree}" ]]; then
    echo "Error: Release proof :tree-sha (${proof_tree}) does not match HEAD^{tree} (${head_tree}) or HEAD~1^{tree} (${parent_tree})." >&2
    return 1
  fi

  # A-CARB-D27-2: Skip raw dist/ file comparison when dist/ is untracked
  if git -C "${ROOT_DIR}" ls-files --error-unmatch "${ROOT_DIR}/dist/bitecho-light-node.cjs" >/dev/null 2>&1; then
    local proof_node_sha actual_node_sha proof_browser_sha actual_browser_sha
    proof_node_sha=$(echo "${flat_proof}" | sed -n -E 's/.*:node-bundle-sha256[[:space:]]+"([^"]+)".*/\1/p')
    actual_node_sha=$(sha256sum "${ROOT_DIR}/dist/bitecho-light-node.cjs" | awk '{print $1}')
    if [[ "${proof_node_sha}" != "${actual_node_sha}" ]]; then
      echo "Error: Release proof :node-bundle-sha256 (${proof_node_sha}) does not match dist/bitecho-light-node.cjs (${actual_node_sha})." >&2
      return 1
    fi
    proof_browser_sha=$(echo "${flat_proof}" | sed -n -E 's/.*:browser-bundle-sha256[[:space:]]+"([^"]+)".*/\1/p')
    actual_browser_sha=$(sha256sum "${ROOT_DIR}/dist/bitecho-browser.js" | awk '{print $1}')
    if [[ "${proof_browser_sha}" != "${actual_browser_sha}" ]]; then
      echo "Error: Release proof :browser-bundle-sha256 (${proof_browser_sha}) does not match dist/bitecho-browser.js (${actual_browser_sha})." >&2
      return 1
    fi
  else
    echo "Note: dist/ is untracked (A-CARB-D27-2); verified proof :all-passed? true, commit (${proof_commit}), and tree (${proof_tree})."
  fi

  echo "Release Proof Gate PASSED (${proof_file}, commit=${proof_commit}, tree=${proof_tree})."
}

run_pre_deploy_e2e_gate() {
  echo "--> Step 0/8: Running Pre-Deploy E2E Transfer & Finalization Gate (60s bound)..."
  (cd "${ROOT_DIR}" && timeout 60s clojure \
    -J--enable-native-access=ALL-UNNAMED \
    -J--add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
    -J--add-exports=java.base/sun.security.x509=ALL-UNNAMED \
    -Sdeps '{:paths ["src" "test"] :deps {org.clojure/test.check {:mvn/version "1.1.1"}}}' \
    -M -e "
    (require '[clojure.test :as t] '[bitecho.wire-negotiation-test :as wnt])
    (let [res (t/test-vars [#'wnt/test-full-pipeline-browser-transfer-to-validator-finalization-wire-roundtrip])]
      (when (pos? (+ (:fail res 0) (:error res 0)))
        (System/exit 1)))")
  echo "Pre-Deploy E2E Transfer Gate PASSED."
}

verify_canary_slo() {
  local json_payload="${1:-}"
  if [[ -z "$json_payload" ]]; then
    echo "Error: verify_canary_slo requires JSON payload" >&2
    return 1
  fi
  local ok_flag="" save_p95="" lag_p95="" quorum_ok="" edge_ok="" lkg_ok=""
  local parsed_tsv=""
  if command -v jq >/dev/null 2>&1; then
    parsed_tsv="$(printf '%s' "$json_payload" | jq -r '[
      (if .ok == null then false else .ok end),
      (if .latency.state_save_latency_ms.p95 != null then .latency.state_save_latency_ms.p95
       elif .latency.snapshot_encode_ms.p95 != null then .latency.snapshot_encode_ms.p95
       else 999999 end),
      (if .latency.event_loop_lag_ms.p95 != null then .latency.event_loop_lag_ms.p95 else 999999 end),
      (if .quorum_ok != null then .quorum_ok else 0 end),
      (if .edge_ok != null then .edge_ok else 0 end),
      (if .lkg_recovery_ok == null then false else .lkg_recovery_ok end)
    ] | @tsv')" || return 1
  elif command -v node >/dev/null 2>&1; then
    parsed_tsv="$(printf '%s' "$json_payload" | node -e '
      const fs = require("fs");
      const d = JSON.parse(fs.readFileSync(0, "utf8"));
      if (!d || typeof d !== "object" || Array.isArray(d)) process.exit(1);
      const lat = (d.latency && typeof d.latency === "object") ? d.latency : {};
      const saveP95 = (lat.state_save_latency_ms && lat.state_save_latency_ms.p95 != null)
        ? lat.state_save_latency_ms.p95
        : ((lat.snapshot_encode_ms && lat.snapshot_encode_ms.p95 != null) ? lat.snapshot_encode_ms.p95 : 999999);
      const lagP95 = (lat.event_loop_lag_ms && lat.event_loop_lag_ms.p95 != null) ? lat.event_loop_lag_ms.p95 : 999999;
      const fields = [
        d.ok != null ? d.ok : false,
        saveP95,
        lagP95,
        d.quorum_ok != null ? d.quorum_ok : 0,
        d.edge_ok != null ? d.edge_ok : 0,
        d.lkg_recovery_ok != null ? d.lkg_recovery_ok : false
      ];
      process.stdout.write(fields.join("\t") + "\n");
    ')" || return 1
  elif command -v python3 >/dev/null 2>&1; then
    parsed_tsv="$(printf '%s' "$json_payload" | python3 -c '
import json, sys
d = json.load(sys.stdin)
if not isinstance(d, dict):
    sys.exit(1)
lat = d.get("latency") if isinstance(d.get("latency"), dict) else {}
def g(k):
    v = lat.get(k)
    return v.get("p95") if isinstance(v, dict) else None
save_p95 = g("state_save_latency_ms")
if save_p95 is None:
    save_p95 = g("snapshot_encode_ms")
if save_p95 is None:
    save_p95 = 999999
lag_p95 = g("event_loop_lag_ms")
if lag_p95 is None:
    lag_p95 = 999999
ok_val = d.get("ok") if d.get("ok") is not None else False
q_val = d.get("quorum_ok") if d.get("quorum_ok") is not None else 0
e_val = d.get("edge_ok") if d.get("edge_ok") is not None else 0
lkg_val = d.get("lkg_recovery_ok") if d.get("lkg_recovery_ok") is not None else False
def fmt(x):
    if isinstance(x, bool):
        return "true" if x else "false"
    return str(x)
print("\t".join(fmt(v) for v in (ok_val, save_p95, lag_p95, q_val, e_val, lkg_val)))
    ')" || return 1
  else
    echo "Error: jq, node, or python3 is required for verify_canary_slo" >&2
    return 1
  fi
  IFS=$'\t' read -r ok_flag save_p95 lag_p95 quorum_ok edge_ok lkg_ok <<<"$parsed_tsv"

  if [[ "$ok_flag" != "true" ]]; then
    echo "Canary SLO gate FAILED: ok=${ok_flag}" >&2
    return 1
  fi
  if ! awk -v s="$save_p95" -v l="$lag_p95" 'BEGIN { exit !(s <= 25 && l <= 50) }'; then
    echo "Canary SLO gate FAILED: save_p95=${save_p95}ms (<=25ms), lag_p95=${lag_p95}ms (<=50ms)" >&2
    return 1
  fi
  if ! awk -v q="$quorum_ok" -v e="$edge_ok" 'BEGIN { exit !(q >= 4 && e >= 1) }'; then
    echo "Canary SLO gate FAILED: quorum_ok=${quorum_ok} (>=4), edge_ok=${edge_ok} (>=1)" >&2
    return 1
  fi
  if [[ "$lkg_ok" != "true" ]]; then
    echo "Canary --lkg-recovery gate FAILED: lkg_recovery_ok=${lkg_ok}" >&2
    return 1
  fi
  echo "Canary SLO gate PASSED (save_p95=${save_p95}ms, lag_p95=${lag_p95}ms, quorum=${quorum_ok}/6, edge=${edge_ok}/3, lkg_recovery=${lkg_ok})."
  return 0
}

cmd_deploy() {
  local reset_state=false
  local skip_e2e_gate=false
  local canary_mode=false
  local rolling_mode=false
  local streamlet_validators="${STREAMLET_VALIDATORS:-node1,node2,node3,ns1,ns2,ns3}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --network)
        local net="$2"
        shift 2
        if [[ -f "${ROOT_DIR}/ops/networks/${net}.env" ]]; then
          # shellcheck disable=SC1090
          source "${ROOT_DIR}/ops/networks/${net}.env"
        fi
        ;;
      --project)
        GCP_PROJECT="$2"
        shift 2
        ;;
      --reset-state)
        reset_state=true
        shift
        ;;
      --skip-e2e-gate)
        skip_e2e_gate=true
        shift
        ;;
      --canary)
        canary_mode=true
        shift
        ;;
      --rolling)
        rolling_mode=true
        shift
        ;;
      --streamlet-validators)
        streamlet_validators="$2"
        shift 2
        ;;
      --include-infra)
        shift
        ;;
      *)
        echo "Unknown deploy option: $1" >&2
        return 1
        ;;
    esac
  done

  echo "=== Deploying Bitecho Devnet to 3-Node Cluster ==="

  if [[ "$skip_e2e_gate" != "true" ]]; then
    if ! verify_release_proof_gate; then
      echo "Error: Release Proof Gate FAILED. Aborting deploy before touching any validator node." >&2
      return 1
    fi
    if ! run_pre_deploy_e2e_gate; then
      echo "Error: Pre-Deploy E2E Transfer Gate FAILED. Aborting deploy before touching any validator node." >&2
      return 1
    fi
  fi

  # 1. Build local uberjar
  echo "--> Step 1/7: Building target/bitecho.jar locally..."
  (cd "${ROOT_DIR}" && clojure -T:build uber)

  # Check that IPs are available
  local ip1 ip2 ip3
  ip1="$(get_ip node1)"
  ip2="$(get_ip node2)"
  ip3="$(get_ip node3)"
  if [[ -z "$ip1" || -z "$ip2" || -z "$ip3" ]]; then
    echo "Error: Node static IPs could not be resolved. Ensure 'cluster.sh init' was run." >&2
    return 1
  fi

  # 2. Ensure Devnet Treasury, Custody & Directory identities exist locally
  echo "--> Step 2/7: Ensuring Treasury, Custody, and Directory Ed25519 identities..."
  mkdir -p "${SSH_KEY_DIR}"
  mkdir -p "${CLUSTER_KEY_DIR}/directory"
  local local_java
  local_java="$(resolve_local_java)"
  if [[ ! -f "${TREASURY_KEY_FILE}" ]]; then
    echo "Generating Devnet Treasury keypair at ${TREASURY_KEY_FILE}..."
    "$local_java" --enable-native-access=ALL-UNNAMED \
         --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
         --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
         -jar "${ROOT_DIR}/target/bitecho.jar" gen-keypair "${TREASURY_KEY_FILE}" >/dev/null
  fi
  if [[ ! -f "${CUSTODY_KEY_FILE}" ]]; then
    echo "Generating Devnet Custody keypair at ${CUSTODY_KEY_FILE}..."
    "$local_java" --enable-native-access=ALL-UNNAMED \
         --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
         --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
         -jar "${ROOT_DIR}/target/bitecho.jar" gen-keypair "${CUSTODY_KEY_FILE}" >/dev/null
  fi
  local DIRECTORY_KEY_FILE="${CLUSTER_KEY_DIR}/directory/identity/node-identity.edn"
  if [[ ! -f "${DIRECTORY_KEY_FILE}" && ! -f "${CLUSTER_KEY_DIR}/directory/node-identity.edn" ]]; then
    echo "Generating Devnet Directory Authority identity at ${CLUSTER_KEY_DIR}/directory..."
    "$local_java" --enable-native-access=ALL-UNNAMED \
         --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
         --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
         -cp "${ROOT_DIR}/target/bitecho.jar:$(clojure -Spath 2>/dev/null || true)" clojure.main -e \
         "(require '[bitecho.shell.identity :as id]) (id/load-or-create-node-identity! \"${CLUSTER_KEY_DIR}/directory\" :directory)" >/dev/null
  fi

  chmod 600 "${TREASURY_KEY_FILE}" "${CUSTODY_KEY_FILE}"
  if [[ -f "${DIRECTORY_KEY_FILE}" ]]; then
    chmod 600 "${DIRECTORY_KEY_FILE}"
  fi

  local TREASURY_PUB TREASURY_PRIV CUSTODY_PUB CUSTODY_PRIV DIRECTORY_PUB
  TREASURY_PUB="$(grep -o ':pubkey-hex "[^"]*"' "${TREASURY_KEY_FILE}" | head -n1 | cut -d'"' -f2)"
  TREASURY_PRIV="$(grep -o ':privkey-hex "[^"]*"' "${TREASURY_KEY_FILE}" | head -n1 | cut -d'"' -f2)"
  CUSTODY_PUB="$(grep -o ':pubkey-hex "[^"]*"' "${CUSTODY_KEY_FILE}" | head -n1 | cut -d'"' -f2)"
  CUSTODY_PRIV="$(grep -o ':privkey-hex "[^"]*"' "${CUSTODY_KEY_FILE}" | head -n1 | cut -d'"' -f2)"
  local dir_file="${DIRECTORY_KEY_FILE}"
  if [[ ! -f "${dir_file}" && -f "${CLUSTER_KEY_DIR}/directory/node-identity.edn" ]]; then
    dir_file="${CLUSTER_KEY_DIR}/directory/node-identity.edn"
  fi
  DIRECTORY_PUB="$(grep -o ':pubkey-hex "[^"]*"' "${dir_file}" | head -n1 | cut -d'"' -f2)"

  if [[ -z "${TREASURY_PUB:-}" || ! "${TREASURY_PUB}" =~ ^[0-9a-fA-F]{88}$ ]]; then
    echo "Error: Invalid or missing Treasury public key in ${TREASURY_KEY_FILE} (must be 88-char hex)." >&2
    return 1
  fi
  if [[ -z "${TREASURY_PRIV:-}" || ! "${TREASURY_PRIV}" =~ ^[0-9a-fA-F]{96}$ ]]; then
    echo "Error: Invalid or missing Treasury private key in ${TREASURY_KEY_FILE} (must be 96-char hex)." >&2
    return 1
  fi
  if [[ -z "${CUSTODY_PUB:-}" || ! "${CUSTODY_PUB}" =~ ^[0-9a-fA-F]{88}$ ]]; then
    echo "Error: Invalid or missing Custody public key in ${CUSTODY_KEY_FILE} (must be 88-char hex)." >&2
    return 1
  fi
  if [[ -z "${CUSTODY_PRIV:-}" || ! "${CUSTODY_PRIV}" =~ ^[0-9a-fA-F]{96}$ ]]; then
    echo "Error: Invalid or missing Custody private key in ${CUSTODY_KEY_FILE} (must be 96-char hex)." >&2
    return 1
  fi
  if [[ -z "${DIRECTORY_PUB:-}" || ! "${DIRECTORY_PUB}" =~ ^[0-9a-fA-F]{88}$ ]]; then
    echo "Error: Invalid or missing Directory Authority public key in ${dir_file} (must be 88-char hex)." >&2
    return 1
  fi

  echo "Treasury Pubkey:  ${TREASURY_PUB}"
  echo "Custody Pubkey:   ${CUSTODY_PUB}"
  echo "Directory Pubkey: ${DIRECTORY_PUB}"
  export DIRECTORY_PUB

  # 3. Upload uberjar and Node.js full-node bundle to all 6 VMs (node1..node3 + ns1..ns3) with .prev backup
  echo "--> Step 3/7: Uploading uberjar and Node.js full-node bundle to all 6 nodes via rsync (preserving .prev backup)..."
  for node in "${NODES[@]}"; do
    local ip
    ip="$(get_ip "$node")"
    echo "Uploading to ${node} (${ip})..."
    ssh_cmd "$node" "if [ -f /opt/bitecho/bitecho.jar ]; then cp -pf /opt/bitecho/bitecho.jar /opt/bitecho/bitecho.jar.prev; fi"
    rsync -az -e "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -i ${SSH_KEY}" \
      "${ROOT_DIR}/target/bitecho.jar" "${SSH_USER}@${ip}:/opt/bitecho/bitecho.jar"
    if [[ -f "${ROOT_DIR}/scripts/run-validator-node.sh" ]]; then
      rsync -az -e "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -i ${SSH_KEY}" \
        "${ROOT_DIR}/scripts/run-validator-node.sh" "${SSH_USER}@${ip}:/opt/bitecho/run-node.sh"
      ssh_cmd "$node" "chmod +x /opt/bitecho/run-node.sh"
    fi
    if [[ -f "${ROOT_DIR}/dist/bitecho-full-node.cjs" ]]; then
      rsync -az -e "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -i ${SSH_KEY}" \
        "${ROOT_DIR}/dist/bitecho-full-node.cjs" "${SSH_USER}@${ip}:/opt/bitecho/bitecho-full-node.cjs"
    fi
  done
  local infra_ssh_key="${ROOT_DIR}/../clj-web/.ssh/clj_web_ed25519"
  for node in "${INFRA_NODES[@]}"; do
    local ip
    ip="$(get_ip "$node")"
    echo "Uploading to ${node} (${ip})..."
    ssh_cmd "$node" "mkdir -p /opt/bitecho-infra /etc/bitecho-infra && if [ -f /opt/bitecho-infra/bitecho.jar ]; then cp -pf /opt/bitecho-infra/bitecho.jar /opt/bitecho-infra/bitecho.jar.prev; cp -pf /opt/bitecho-infra/bitecho.jar /opt/bitecho-infra/bitecho.jar.bak; fi"
    rsync -az -e "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -i ${infra_ssh_key}" \
      "${ROOT_DIR}/target/bitecho.jar" "cljweb@${ip}:/opt/bitecho-infra/bitecho.jar"
    if [[ -f "${ROOT_DIR}/scripts/run-infra-node.sh" ]]; then
      rsync -az -e "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -i ${infra_ssh_key}" \
        "${ROOT_DIR}/scripts/run-infra-node.sh" "cljweb@${ip}:/opt/bitecho-infra/run-node.sh"
      ssh_cmd "$node" "chmod +x /opt/bitecho-infra/run-node.sh"
    fi
    if [[ -f "${ROOT_DIR}/dist/bitecho-full-node.cjs" ]]; then
      rsync -az -e "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -i ${infra_ssh_key}" \
        "${ROOT_DIR}/dist/bitecho-full-node.cjs" "cljweb@${ip}:/opt/bitecho-infra/bitecho-full-node.cjs"
    fi
  done

  # 4. Fetch persistent node identities
  echo "--> Step 4/7: Fetching persistent node identities from all 6 nodes (node1..node3 + ns1..ns3)..."
  declare -A PUBKEY=()
  declare -A FINGERPRINT=()
  declare -A ICE_UFRAG=()
  declare -A ICE_PWD=()

  for node in "${ALL_NODES[@]}"; do
    local ip
    ip="$(get_ip "$node")"
    echo "Fetching identity on ${node} (${ip})..."
    local id_out
    if [[ "$node" == ns* ]]; then
      id_out="$(ssh_cmd "$node" bash -s << REMOTE_NS_ID
set -euo pipefail
TMP_CFG="/tmp/bootstrap-ns-config.edn"
echo "{:node/id :${node} :domain \"bitecho.org\" :state-dir \"/var/lib/clj-web\"}" > "\$TMP_CFG"
/opt/jdk-25/bin/java \
  -Xms64m -Xmx128m \
  --enable-native-access=ALL-UNNAMED \
  --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
  --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
  -jar /opt/bitecho-infra/bitecho.jar print-fingerprint "\$TMP_CFG"
rm -f "\$TMP_CFG"
REMOTE_NS_ID
)"
    else
      id_out="$(ssh_cmd "$node" bash -s << REMOTE_ID
set -euo pipefail
CFG_FILE="/etc/bitecho/config.edn"
if [ ! -f "\$CFG_FILE" ]; then
  TMP_CFG="/tmp/bootstrap-config.edn"
  echo "{:node/id :${node} :state-dir \"/var/lib/bitecho\"}" > "\$TMP_CFG"
  CFG_FILE="\$TMP_CFG"
fi
/opt/jdk-25/bin/java \
  -Xms128m -Xmx256m \
  --enable-native-access=ALL-UNNAMED \
  --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
  --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
  -jar /opt/bitecho/bitecho.jar print-identity "\$CFG_FILE"
rm -f /tmp/bootstrap-config.edn
REMOTE_ID
)"
    fi
    PUBKEY[$node]="$(echo "$id_out" | grep '^Ed25519 Pubkey:' | awk '{print $NF}')"
    FINGERPRINT[$node]="$(echo "$id_out" | grep '^SHA-256 Fingerprint:' | awk '{print $NF}')"
    ICE_UFRAG[$node]="$(echo "$id_out" | grep '^ICE ufrag:' | awk '{print $NF}')"
    ICE_PWD[$node]="$(echo "$id_out" | grep '^ICE pwd:' | awk '{print $NF}')"

    if [[ -z "${PUBKEY[$node]}" || -z "${FINGERPRINT[$node]}" || -z "${ICE_UFRAG[$node]}" || -z "${ICE_PWD[$node]}" ]]; then
      echo "Error: Failed to obtain complete node identity for ${node}." >&2
      echo "Raw output:" >&2
      echo "$id_out" >&2
      return 1
    fi
    echo "${node}: Pubkey=${PUBKEY[$node]:0:16}... FP=${FINGERPRINT[$node]:0:17}... ufrag=${ICE_UFRAG[$node]}"
  done

  # 5. Render and upload per-node config.edn
  echo "--> Step 5/7: Rendering and uploading /etc/bitecho/config.edn..."
  local devnet_agent_pubkeys="${DEVNET_AGENT_PUBKEYS:-"302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc 302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8"}"
  local agent_ledger_lines=""
  local agent_count=0
  for apk in $devnet_agent_pubkeys; do
    if [[ -n "$apk" ]]; then
      agent_ledger_lines="${agent_ledger_lines}                  \"${apk}\" {:balance 1000000 :seq 0 :deps []}\n"
      agent_count=$((agent_count + 1))
    fi
  done
  local custody_bal=$((4194000000 - agent_count * 1000000 - 2850000))
  local ip_ns1 ip_ns2 ip_ns3
  ip_ns1="$(get_ip ns1)"
  ip_ns2="$(get_ip ns2)"
  ip_ns3="$(get_ip ns3)"
  local validators_edn=""
  local validator_count=0
  IFS=',' read -ra STREAMLET_VAL_ARR <<< "${streamlet_validators}"
  for vnode in "${STREAMLET_VAL_ARR[@]}"; do
    vnode="$(echo "$vnode" | tr -d '[:space:]')"
    if [[ -n "$vnode" && -n "${PUBKEY[$vnode]:-}" ]]; then
      validators_edn="${validators_edn} \"${PUBKEY[$vnode]}\""
      validator_count=$((validator_count + 1))
    fi
  done
  validators_edn="${validators_edn# }"
  local quorum_threshold=$(( (2 * validator_count + 2) / 3 ))
  echo "Devnet Agent Pubkeys: ${agent_count} agent(s) configured across 6-validator mesh (Streamlet BFT validators: ${validator_count}, quorum=${quorum_threshold}; Custody allocation: ${custody_bal} ECH)."

  for node in "${NODES[@]}"; do
    local ip
    ip="$(get_ip "$node")"
    echo "Rendering config for ${node} (${ip})..."
    local tmp_cfg
    tmp_cfg="$(mktemp /tmp/config-${node}-XXXXXX.edn)"
    cat > "$tmp_cfg" << CFG_EOF
;; =========================================================================
;; /etc/bitecho/config.edn for ${node}
;;
;; DEVNET TRUST MODEL NOTICE:
;; In Devnet, treasury and custody private keys are distributed to validator
;; nodes to allow automated signing of epoch mints and custody drawdown during
;; testing. In Mainnet, treasury and custody private keys are strictly cold
;; storage keys held offline by governance signers and NEVER deployed to nodes.
;; =========================================================================
{:node/id :${node}
 :network :devnet
 :network-uri "devnet.bitecho.org"
 :state-dir "/var/lib/bitecho"
 :treasury-pubkey "${TREASURY_PUB}"
 :treasury-privkey "${TREASURY_PRIV}"
 :custody-pubkey "${CUSTODY_PUB}"
 :custody-privkey "${CUSTODY_PRIV}"
 :genesis-ledger {"${CUSTODY_PUB}" {:balance ${custody_bal} :seq 0 :deps []}
                  "genesis-core-team" {:balance 6300000000 :seq 0 :deps []}
                  "genesis-partners" {:balance 4200000000 :seq 0 :deps []}
                  "genesis-ecosystem" {:balance 4200000000 :seq 0 :deps []}
                  "${PUBKEY[node1]}" {:balance 1000000 :seq 0 :deps []}
                  "${PUBKEY[node2]}" {:balance 1000000 :seq 0 :deps []}
                  "${PUBKEY[node3]}" {:balance 1000000 :seq 0 :deps []}
                  "${PUBKEY[ns1]}" {:balance 1000000 :seq 0 :deps []}
                  "${PUBKEY[ns2]}" {:balance 1000000 :seq 0 :deps []}
                  "${PUBKEY[ns3]}" {:balance 1000000 :seq 0 :deps []}
                  "302a300506032b6570032100e6fb9542cab052ca0a766ca3e62a9710a4878b0755d6692abcbe301041d10c0e" {:balance 1000000 :seq 0 :deps []}
                  "302a300506032b65700321006642f780b64b85fac5728e8f2dd4a98e6e53b1722a2c0917c0c7ef0189c19b08" {:balance 500000 :seq 0 :deps []}
                  "302a300506032b6570032100e0c42229a77cc99152ec454b196cd5f69cd1fae9d0c80895d1e9fafe8fda1a63" {:balance 200000 :seq 0 :deps []}
                  "302a300506032b6570032100bc6b7f02c896caf209b3574b4f2b8c7f7734f86ccdec50b3b1865092b75daa62" {:balance 200000 :seq 0 :deps []}
                  "302a300506032b6570032100575926a259d0266da304dd7be98f4518e4a2beb1bee58803ff1cb379113acbb7" {:balance 150000 :seq 0 :deps []}
                  "302a300506032b65700321004585687db75ca86bcd74c302763cb78952d2603cd7595f4204332dd6346d8127" {:balance 400000 :seq 0 :deps []}
                  "302a300506032b6570032100d41ac4a9177126260efc632218f4098733973aaed6f8a0850396a294593b47ba" {:balance 300000 :seq 0 :deps []}
                  "302a300506032b657003210063560420a577848e3e9747bc7cca62f7ccd4c9c0fc515b5323de68bb3a76ecaa" {:balance 100000 :seq 0 :deps []}
$(printf "%b" "${agent_ledger_lines}")}
 :protocol {:tick-interval-ms ${TICK_INTERVAL_MS}
            :epoch-length-ms ${TICK_INTERVAL_MS}
            :nodes #{:node1 :node2 :node3 :ns1 :ns2 :ns3}
            :validator-count ${validator_count}
            :quorum-threshold ${quorum_threshold}
            :murmur-k 5
            :echo-sample-size 5
            :echo-threshold 4
            :ready-sample-size 5
            :ready-threshold 2
            :delivery-sample-size 5
            :delivery-threshold 4}
 :http {:enabled? true
        :host "127.0.0.1"
        :port 8080}
 :cluster {:port 5000
           :agent-port 5010
           :agent-tcp-port 5010
           :stun-port 3478
           :listen-agents? ${LISTEN_AGENTS:-false}
           :validators [${validators_edn}]
           :mesh-nodes {"${PUBKEY[node1]}" 1.0 "${PUBKEY[node2]}" 1.0 "${PUBKEY[node3]}" 1.0 "${PUBKEY[ns1]}" 1.0 "${PUBKEY[ns2]}" 1.0 "${PUBKEY[ns3]}" 1.0}
           :nodes {:node1 {:ip "${ip1}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :pubkey "${PUBKEY[node1]}" :fingerprint "${FINGERPRINT[node1]}" :ice-ufrag "${ICE_UFRAG[node1]}" :ice-pwd "${ICE_PWD[node1]}"}
                   :node2 {:ip "${ip2}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :pubkey "${PUBKEY[node2]}" :fingerprint "${FINGERPRINT[node2]}" :ice-ufrag "${ICE_UFRAG[node2]}" :ice-pwd "${ICE_PWD[node2]}"}
                   :node3 {:ip "${ip3}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :pubkey "${PUBKEY[node3]}" :fingerprint "${FINGERPRINT[node3]}" :ice-ufrag "${ICE_UFRAG[node3]}" :ice-pwd "${ICE_PWD[node3]}"}
                   :ns1 {:ip "${ip_ns1}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :pubkey "${PUBKEY[ns1]}" :fingerprint "${FINGERPRINT[ns1]}" :ice-ufrag "${ICE_UFRAG[ns1]}" :ice-pwd "${ICE_PWD[ns1]}"}
                   :ns2 {:ip "${ip_ns2}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :pubkey "${PUBKEY[ns2]}" :fingerprint "${FINGERPRINT[ns2]}" :ice-ufrag "${ICE_UFRAG[ns2]}" :ice-pwd "${ICE_PWD[ns2]}"}
                   :ns3 {:ip "${ip_ns3}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :pubkey "${PUBKEY[ns3]}" :fingerprint "${FINGERPRINT[ns3]}" :ice-ufrag "${ICE_UFRAG[ns3]}" :ice-pwd "${ICE_PWD[ns3]}"}}}}
CFG_EOF

    chmod 600 "$tmp_cfg"
    echo "Validating config locally for ${node}..."
    "$local_java" -jar "${ROOT_DIR}/target/bitecho.jar" validate-config "$tmp_cfg"

    rsync -az -e "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -i ${SSH_KEY}" \
      "$tmp_cfg" "${SSH_USER}@${ip}:/etc/bitecho/config.edn.new"
    rm -f "$tmp_cfg"

    ssh_cmd "$node" bash -s << REMOTE_CFG
set -euo pipefail
chmod 600 /etc/bitecho/config.edn.new
/opt/jdk-25/bin/java \
  --enable-native-access=ALL-UNNAMED \
  --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
  --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
  -jar /opt/bitecho/bitecho.jar validate-config /etc/bitecho/config.edn.new
if [ "${reset_state}" = "true" ]; then
  echo "Archiving pre-reset snapshot backup and resetting node state on ${node}..."
  sudo systemctl stop bitecho.service || true
  if [ -d /var/lib/bitecho/state ] && [ -n "$(ls -A /var/lib/bitecho/state 2>/dev/null || true)" ]; then
    sudo mkdir -p /var/lib/bitecho/state-backup
    sudo cp -af /var/lib/bitecho/state/. /var/lib/bitecho/state-backup/
  fi
  rm -rf /var/lib/bitecho/state/*
fi
if [ -f /etc/bitecho/config.edn ]; then
  cp -pf /etc/bitecho/config.edn /etc/bitecho/config.edn.prev
fi
mv -f /etc/bitecho/config.edn.new /etc/bitecho/config.edn
REMOTE_CFG
  done

  # 6. Generate local devnet/bootstrap descriptors
  echo "--> Step 6/7: Generating local devnet/bootstrap.edn and devnet/bootstrap.txt..."
  mkdir -p "${ROOT_DIR}/devnet"
  chmod 700 "${ROOT_DIR}/devnet"

  cat > "${ROOT_DIR}/devnet/bootstrap.edn" << EDN_BOOTSTRAP_EOF
;; Auto-generated by scripts/cluster.sh deploy on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
{:network :devnet
 :network-uri "devnet.bitecho.org"
 :domain "bitecho.org"
 :authority-pubkey "${DIRECTORY_PUB}"
 :issued-epoch 0
 :expires-epoch 1000000000
 :treasury-pubkey "${TREASURY_PUB}"
 :custody-pubkey "${CUSTODY_PUB}"
 :directory-pubkey "${DIRECTORY_PUB}"
 :nodes {:node1 {:ip "${ip1}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node1.ingress.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[node1]}" :fingerprint "${FINGERPRINT[node1]}" :ice-ufrag "${ICE_UFRAG[node1]}" :ice-pwd "${ICE_PWD[node1]}"}
         :node2 {:ip "${ip2}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node2.ingress.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[node2]}" :fingerprint "${FINGERPRINT[node2]}" :ice-ufrag "${ICE_UFRAG[node2]}" :ice-pwd "${ICE_PWD[node2]}"}
         :node3 {:ip "${ip3}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node3.ingress.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[node3]}" :fingerprint "${FINGERPRINT[node3]}" :ice-ufrag "${ICE_UFRAG[node3]}" :ice-pwd "${ICE_PWD[node3]}"}
         :ns1 {:ip "${ip_ns1}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns1.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[ns1]}" :fingerprint "${FINGERPRINT[ns1]}" :ice-ufrag "${ICE_UFRAG[ns1]}" :ice-pwd "${ICE_PWD[ns1]}"}
         :ns2 {:ip "${ip_ns2}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns2.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[ns2]}" :fingerprint "${FINGERPRINT[ns2]}" :ice-ufrag "${ICE_UFRAG[ns2]}" :ice-pwd "${ICE_PWD[ns2]}"}
         :ns3 {:ip "${ip_ns3}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns3.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[ns3]}" :fingerprint "${FINGERPRINT[ns3]}" :ice-ufrag "${ICE_UFRAG[ns3]}" :ice-pwd "${ICE_PWD[ns3]}"}}}
EDN_BOOTSTRAP_EOF

  local BOOTSTRAP_SIG
  BOOTSTRAP_SIG="$(cd "${ROOT_DIR}" && clojure -M -e "(require '[clojure.edn :as edn] '[bitecho.basalt.core :as basalt] '[bitecho.light-node.core :as light]) (let [id (edn/read-string (slurp \"${dir_file}\")) desc (edn/read-string (slurp \"${ROOT_DIR}/devnet/bootstrap.edn\")) signed (light/sign-bootstrap-descriptor (basalt/hex->bytes (:privkey-hex id)) desc)] (print (:signature signed)))")"

  cat > "${ROOT_DIR}/devnet/bootstrap.edn" << EDN_BOOTSTRAP_SIGNED_EOF
;; Auto-generated by scripts/cluster.sh deploy on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
{:network :devnet
 :network-uri "devnet.bitecho.org"
 :domain "bitecho.org"
 :authority-pubkey "${DIRECTORY_PUB}"
 :issued-epoch 0
 :expires-epoch 1000000000
 :signature "${BOOTSTRAP_SIG}"
 :treasury-pubkey "${TREASURY_PUB}"
 :custody-pubkey "${CUSTODY_PUB}"
 :directory-pubkey "${DIRECTORY_PUB}"
 :nodes {:node1 {:ip "${ip1}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node1.ingress.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[node1]}" :fingerprint "${FINGERPRINT[node1]}" :ice-ufrag "${ICE_UFRAG[node1]}" :ice-pwd "${ICE_PWD[node1]}"}
         :node2 {:ip "${ip2}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node2.ingress.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[node2]}" :fingerprint "${FINGERPRINT[node2]}" :ice-ufrag "${ICE_UFRAG[node2]}" :ice-pwd "${ICE_PWD[node2]}"}
         :node3 {:ip "${ip3}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node3.ingress.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[node3]}" :fingerprint "${FINGERPRINT[node3]}" :ice-ufrag "${ICE_UFRAG[node3]}" :ice-pwd "${ICE_PWD[node3]}"}
         :ns1 {:ip "${ip_ns1}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns1.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[ns1]}" :fingerprint "${FINGERPRINT[ns1]}" :ice-ufrag "${ICE_UFRAG[ns1]}" :ice-pwd "${ICE_PWD[ns1]}"}
         :ns2 {:ip "${ip_ns2}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns2.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[ns2]}" :fingerprint "${FINGERPRINT[ns2]}" :ice-ufrag "${ICE_UFRAG[ns2]}" :ice-pwd "${ICE_PWD[ns2]}"}
         :ns3 {:ip "${ip_ns3}" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns3.bitecho.org" :ingress-port 443 :pubkey "${PUBKEY[ns3]}" :fingerprint "${FINGERPRINT[ns3]}" :ice-ufrag "${ICE_UFRAG[ns3]}" :ice-pwd "${ICE_PWD[ns3]}"}}}
EDN_BOOTSTRAP_SIGNED_EOF

  cat > "${ROOT_DIR}/devnet/bootstrap.txt" << TXT_BOOTSTRAP_EOF
================================================================================
Bitecho Genesis Devnet - Bootstrap Peer & WebRTC Connection Descriptor
Generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
================================================================================

Network: devnet (6-node Streamlet BFT validator quorum, N=6, quorum=4 of 6)
Domain: bitecho.org
Authority Pubkey: ${DIRECTORY_PUB}
Issued Epoch: 0
Expires Epoch: 1000000000
Authority Signature: ${BOOTSTRAP_SIG}
Treasury Public Key: ${TREASURY_PUB}
Custody Public Key:  ${CUSTODY_PUB}
Directory Authority Public Key: ${DIRECTORY_PUB}

Bootstrap Validators:
--------------------------------------------------------------------------------
Node: node1 (us-west1)
  Cluster Address:   ${ip1}:5000 (UDP DataChannel)
  Agent Ingress:     ${ip1}:5010 (UDP DataChannel)
  Agent TCP Ingress: ${ip1}:5010 (TCP DataChannel)
  Agent HTTPS/Proxy Ingress: node1.ingress.bitecho.org:443 (TCP DataChannel)
  HTTP Diagnostics:  http://127.0.0.1:8080/healthz, /statusz, /burnsz (bound to localhost)
  Ed25519 Pubkey:    ${PUBKEY[node1]}
  DTLS Fingerprint:  ${FINGERPRINT[node1]}
  ICE Credentials:   ufrag=${ICE_UFRAG[node1]} pwd=${ICE_PWD[node1]}

Node: node2 (us-central1)
  Cluster Address:   ${ip2}:5000 (UDP DataChannel)
  Agent Ingress:     ${ip2}:5010 (UDP DataChannel)
  Agent TCP Ingress: ${ip2}:5010 (TCP DataChannel)
  Agent HTTPS/Proxy Ingress: node2.ingress.bitecho.org:443 (TCP DataChannel)
  HTTP Diagnostics:  http://127.0.0.1:8080/healthz, /statusz, /burnsz (bound to localhost)
  Ed25519 Pubkey:    ${PUBKEY[node2]}
  DTLS Fingerprint:  ${FINGERPRINT[node2]}
  ICE Credentials:   ufrag=${ICE_UFRAG[node2]} pwd=${ICE_PWD[node2]}

Node: node3 (us-east1)
  Cluster Address:   ${ip3}:5000 (UDP DataChannel)
  Agent Ingress:     ${ip3}:5010 (UDP DataChannel)
  Agent TCP Ingress: ${ip3}:5010 (TCP DataChannel)
  Agent HTTPS/Proxy Ingress: node3.ingress.bitecho.org:443 (TCP DataChannel)
  HTTP Diagnostics:  http://127.0.0.1:8080/healthz, /statusz, /burnsz (bound to localhost)
  Ed25519 Pubkey:    ${PUBKEY[node3]}
  DTLS Fingerprint:  ${FINGERPRINT[node3]}
  ICE Credentials:   ufrag=${ICE_UFRAG[node3]} pwd=${ICE_PWD[node3]}

Node: ns1 (us-west1)
  Cluster Address:   ${ip_ns1}:5000 (UDP DataChannel)
  Agent Ingress:     ${ip_ns1}:5010 (UDP DataChannel)
  Agent TCP Ingress: ${ip_ns1}:5010 (TCP DataChannel)
  Agent HTTPS/Proxy Ingress: ns1.bitecho.org:443 (TCP DataChannel)
  HTTP Diagnostics:  http://127.0.0.1:8080/healthz, /statusz, /burnsz (bound to localhost)
  Ed25519 Pubkey:    ${PUBKEY[ns1]}
  DTLS Fingerprint:  ${FINGERPRINT[ns1]}
  ICE Credentials:   ufrag=${ICE_UFRAG[ns1]} pwd=${ICE_PWD[ns1]}

Node: ns2 (us-central1)
  Cluster Address:   ${ip_ns2}:5000 (UDP DataChannel)
  Agent Ingress:     ${ip_ns2}:5010 (UDP DataChannel)
  Agent TCP Ingress: ${ip_ns2}:5010 (TCP DataChannel)
  Agent HTTPS/Proxy Ingress: ns2.bitecho.org:443 (TCP DataChannel)
  HTTP Diagnostics:  http://127.0.0.1:8080/healthz, /statusz, /burnsz (bound to localhost)
  Ed25519 Pubkey:    ${PUBKEY[ns2]}
  DTLS Fingerprint:  ${FINGERPRINT[ns2]}
  ICE Credentials:   ufrag=${ICE_UFRAG[ns2]} pwd=${ICE_PWD[ns2]}

Node: ns3 (us-east1)
  Cluster Address:   ${ip_ns3}:5000 (UDP DataChannel)
  Agent Ingress:     ${ip_ns3}:5010 (UDP DataChannel)
  Agent TCP Ingress: ${ip_ns3}:5010 (TCP DataChannel)
  Agent HTTPS/Proxy Ingress: ns3.bitecho.org:443 (TCP DataChannel)
  HTTP Diagnostics:  http://127.0.0.1:8080/healthz, /statusz, /burnsz (bound to localhost)
  Ed25519 Pubkey:    ${PUBKEY[ns3]}
  DTLS Fingerprint:  ${FINGERPRINT[ns3]}
  ICE Credentials:   ufrag=${ICE_UFRAG[ns3]} pwd=${ICE_PWD[ns3]}

Connection Instructions for Agents / Light Nodes:
Agent Ingress (UDP port 5010) is enabled on Devnet (:listen-agents? ${LISTEN_AGENTS:-true}).
Agents connect over WebRTC DataChannel (UDP port 5010) with channel name
"bitecho", authenticating via the validator's SHA-256 DTLS fingerprint and
ICE credentials above. All inbound agent events MUST be wrapped in an
Ed25519-signed envelope via wrap-agent-event.
TXT_BOOTSTRAP_EOF

  chmod 600 "${ROOT_DIR}/devnet/bootstrap.edn" "${ROOT_DIR}/devnet/bootstrap.txt"

  # Sync to CLJ_WEB_PUBLIC_DIR if present
  local clj_web_public="${CLJ_WEB_PUBLIC_DIR:-${ROOT_DIR}/../clj-web/public}"
  if [[ -d "${clj_web_public}" ]]; then
    echo "--> Syncing bootstrap descriptors to clj-web public directory..."
    mkdir -p "${clj_web_public}/devnet"
    cp -f "${ROOT_DIR}/devnet/bootstrap.txt" "${clj_web_public}/devnet/bootstrap.txt"
    cp -f "${ROOT_DIR}/devnet/bootstrap.edn" "${clj_web_public}/devnet/bootstrap.edn"
    chmod 644 "${clj_web_public}/devnet/bootstrap.txt" "${clj_web_public}/devnet/bootstrap.edn"
  fi

  # Sync bootstrap descriptors to /etc/bitecho-infra/ and /var/www/clj-web/public/devnet/ on ns1..ns3 (F-D28-1)
  for ns_node in ns1 ns2 ns3; do
    if printf '%s\n' "${NODES[@]}" | grep -qx "${ns_node}"; then
      echo "--> Syncing bootstrap descriptors to ${ns_node}..."
      scp_to "${ROOT_DIR}/devnet/bootstrap.txt" "${ns_node}" "/tmp/bitecho-bootstrap.txt" || true
      scp_to "${ROOT_DIR}/devnet/bootstrap.edn" "${ns_node}" "/tmp/bitecho-bootstrap.edn" || true
      ssh_cmd "${ns_node}" "sudo mkdir -p /etc/bitecho-infra /var/www/clj-web/public/devnet && sudo cp -f /tmp/bitecho-bootstrap.txt /etc/bitecho-infra/bootstrap.txt && sudo cp -f /tmp/bitecho-bootstrap.txt /var/www/clj-web/public/devnet/bootstrap.txt && sudo cp -f /tmp/bitecho-bootstrap.edn /var/www/clj-web/public/devnet/bootstrap.edn && sudo chmod 644 /etc/bitecho-infra/bootstrap.txt /var/www/clj-web/public/devnet/bootstrap.txt /var/www/clj-web/public/devnet/bootstrap.edn" || true
    fi
  done

  # 7. Restart service and poll healthz (W2.6 ordering: single non-validator infra canary ns3 + SLO gate -> ns2 -> ns1 -> node3 -> node2 -> node1)
  echo "--> Step 7/7: Writing bitecho.service, restarting service, and verifying healthz (canary=${canary_mode}, rolling=${rolling_mode})..."
  local deploy_failed=false
  local ordered_nodes=("${NODES[@]}")
  if [[ "$canary_mode" == "true" || "$rolling_mode" == "true" ]]; then
    ordered_nodes=("node3" "node2" "node1")
    echo "Canary Phase 1 (W2.6): Restarting SINGLE non-validator infra canary ns3..."
    ssh_cmd ns3 "rc-service bitecho-infra restart 2>/dev/null || sudo systemctl restart bitecho-infra.service 2>/dev/null || true" || true
    local ns3_ok=false
    local ns3_statusz=""
    for _ in {1..30}; do
      local hresp
      hresp="$(ssh_cmd ns3 curl -fsSL --max-time 2 http://127.0.0.1:8080/healthz 2>/dev/null || true)"
      if [[ "$hresp" == *"ok"* ]]; then
        ns3_statusz="$(ssh_cmd ns3 curl -fsSL --max-time 3 http://127.0.0.1:8080/statusz 2>/dev/null || echo '{"ok":false}')"
        ns3_ok=true
        break
      fi
      sleep 1
    done
    if [[ "$ns3_ok" != "true" ]] || ! verify_canary_slo "$ns3_statusz"; then
      echo "Error: Canary ns3 health/SLO gate FAILED; aborting BEFORE touching ns2, ns1, node3, node2, or node1 (use --lkg-recovery if rolling back)." >&2
      return 1
    fi
    if [[ "$canary_mode" == "true" ]]; then
      echo "Canary deployment of single infra node ns3 PASSED SLO gate (--canary). Run './scripts/cluster.sh deploy --rolling' to roll out ns2 -> ns1 -> node3 -> node2 -> node1."
      return 0
    fi
    echo "Canary Phase 2: Rolling out to infra nodes ns2 and ns1..."
    ssh_cmd ns2 "rc-service bitecho-infra restart 2>/dev/null || sudo systemctl restart bitecho-infra.service 2>/dev/null || true" || true
    ssh_cmd ns1 "rc-service bitecho-infra restart 2>/dev/null || sudo systemctl restart bitecho-infra.service 2>/dev/null || true" || true
  fi
  for node in "${ordered_nodes[@]}"; do
    local ip
    ip="$(get_ip "$node")"
    local target_runtime="${VALIDATOR_RUNTIME:-node}"
    echo "Updating active-runtime.env (runtime=${target_runtime}) and restarting bitecho-validator via OpenRC on ${node} (${ip})..."
    ssh_cmd "$node" bash -s << SERVICE_UNIT
set -euo pipefail
if [ ! -f /opt/bitecho/run-node.sh ]; then
  echo "FATAL: /opt/bitecho/run-node.sh missing on ${node}" >&2
  exit 1
fi
chmod +x /opt/bitecho/run-node.sh
printf 'RUNTIME=%s\n' "${target_runtime}" > /opt/bitecho/active-runtime.env
rc-service bitecho-validator restart
SERVICE_UNIT

    echo "Polling healthz on ${node}..."
    local ok=false
    for _ in {1..30}; do
      local resp
      resp="$(ssh_cmd "$node" curl -fsSL --max-time 2 http://127.0.0.1:8080/healthz 2>/dev/null || true)"
      if [[ "$resp" == *"ok"* ]]; then
        ok=true
        break
      fi
      sleep 1
    done

    if [[ "$ok" == true ]]; then
      echo "${node} is healthy (healthz ok)."
    else
      echo "Error: ${node} health check timed out. Inspecting OpenRC log..." >&2
      ssh_cmd "$node" tail -n 20 /var/log/bitecho-validator.log 2>/dev/null || true
      deploy_failed=true
    fi

    if [[ "$node" == "node3" && "$rolling_mode" == "true" && "$deploy_failed" == true ]]; then
      echo "Error: Rolling validator node3 failed health check; aborting rolling upgrade before touching node2/node1." >&2
      return 1
    fi
  done

  if [[ "$deploy_failed" == true ]]; then
    echo "Error: Devnet deployment failed because one or more nodes failed health checks." >&2
    return 1
  fi

  if [[ "$skip_e2e_gate" != "true" ]]; then
    echo "--> Step 8/8: Running Post-Deploy Live E2E Transfer & Finality Confirmation Gate..."
    local PROBE_PUB
    PROBE_PUB="302a300506032b6570032100$(openssl rand -hex 32)"
    if ! cmd_fund "${PROBE_PUB}" 1; then
      echo "Error: Post-deploy live E2E transfer gate failed to finalize fresh non-custody probe recipient within timeout." >&2
      return 1
    fi
    if ! cmd_audit; then
      echo "Error: Post-deploy cluster convergence audit failed." >&2
      return 1
    fi
  fi

  echo ""
  echo "================================================================================"
  echo "Bitecho Devnet deployment complete! Run './scripts/cluster.sh status' to inspect."
  echo "================================================================================"
}

# ------------------------------------------------------------------------------
# Subcommand: status
# ------------------------------------------------------------------------------

cmd_status() {
  local include_infra=false
  for arg in "$@"; do
    if [[ "$arg" == "--include-infra" || "$arg" == "--all" || "$arg" == "6-node" ]]; then
      include_infra=true
    fi
  done
  if [[ "${INFRA_VALIDATORS:-0}" == "1" ]]; then
    include_infra=true
  fi

  local target_nodes=("${NODES[@]}")
  if [[ "$include_infra" == true ]]; then
    target_nodes=("${ALL_NODES[@]}")
  fi

  echo "=== Bitecho Devnet Cluster Status (${#target_nodes[@]}-Node Mesh) ==="
  printf "%-6s %-16s %-10s %-8s %-12s %-16s %-12s %-6s %-12s %-8s %-25s %-10s %-18s %-16s %s\n" \
    "Node" "IP" "State" "CPU" "Memory" "Disk" "Egress(NIC)" "Epoch" "Blocks(N/F)" "Peers" "Supply / Minted / Burns" "FinEpoch" "BurnDigest" "Pending/Failed" "Conn(Drop/Stale)"
  printf "%-6s %-16s %-10s %-8s %-12s %-16s %-12s %-6s %-12s %-8s %-25s %-10s %-18s %-16s %s\n" \
    "------" "----------------" "----------" "--------" "------------" "----------------" "------------" "------" "------------" "--------" "-------------------------" "----------" "------------------" "--------------" "----------------"

  for node in "${target_nodes[@]}"; do
    local ip vm_state state cpu_usage mem_usage disk_usage egress_nic epoch blocks peers tokenomics fin_epoch burn_dig pending_failed conn_diag
    ip="$(get_ip "$node")"
    if [[ -z "$ip" ]]; then
      ip="UNRESOLVED"
      state="UNKNOWN"
      cpu_usage="N/A"
      mem_usage="N/A"
      disk_usage="N/A"
      egress_nic="N/A"
      epoch="N/A"
      blocks="N/A"
      peers="N/A"
      tokenomics="N/A"
      fin_epoch="N/A"
      burn_dig="N/A"
      pending_failed="N/A"
      conn_diag="N/A"
    else
      local proj
      proj="$(get_project "$node")"
      vm_state="$(gcloud compute instances describe "${INSTANCE[$node]}" --project="$proj" --zone="${ZONE[$node]}" --format='value(status)' 2>/dev/null || echo "UNKNOWN")"
      if [[ "$vm_state" == "RUNNING" || -n "${STATIC_IPS[$node]:-}" ]]; then
        local raw_metrics
        raw_metrics="$(ssh_cmd "$node" bash -s << 'REMOTE_STATUS' 2>/dev/null || echo "SSH_FAILED"
set -o pipefail
svc=$(if rc-service bitecho-validator status >/dev/null 2>&1 || rc-service bitecho-infra status >/dev/null 2>&1 || systemctl is-active --quiet bitecho.service 2>/dev/null || systemctl is-active --quiet bitecho-infra.service 2>/dev/null; then echo "active"; else echo "inactive"; fi)
cpu=$(ps -o %cpu= -C java,node 2>/dev/null | awk '{s+=$1} END {if (NR>0) printf "%.1f%%", s; else print "0.0%"}' || echo "N/A")
mem=$(free -m 2>/dev/null | awk '/Mem:/ {print $3 "/" $2 "M"}' || echo "N/A")
disk=$(df -h / 2>/dev/null | awk 'NR==2 {print $3 "/" $2 " (" $5 ")"}' || echo "N/A")
dev=$(ip -o -4 route show to default 2>/dev/null | awk '{print $5}' | head -n1)
dev=${dev:-ens4}
nic_raw=$(cat /sys/class/net/"$dev"/statistics/tx_bytes 2>/dev/null || echo 0)
statusz=$(curl -fsSL --max-time 2 http://127.0.0.1:8080/statusz 2>/dev/null || curl -fsSL --max-time 2 http://127.0.0.1/statusz 2>/dev/null || true)

echo "${svc}|${cpu}|${mem}|${disk}|${nic_raw}|${statusz}"
REMOTE_STATUS
)"
        if [[ -z "$raw_metrics" || "$raw_metrics" == "SSH_FAILED" ]]; then
          state="UNREACHABLE"
          cpu_usage="N/A"
          mem_usage="N/A"
          disk_usage="N/A"
          egress_nic="N/A"
          epoch="N/A"
          blocks="N/A"
          peers="N/A"
          tokenomics="N/A"
          fin_epoch="N/A"
          burn_dig="N/A"
          pending_failed="N/A"
          conn_diag="N/A"
        else
          local raw_svc raw_cpu raw_mem raw_disk raw_nic raw_statusz
          IFS='|' read -r raw_svc raw_cpu raw_mem raw_disk raw_nic raw_statusz <<< "$raw_metrics"
          state="${raw_svc:-inactive}"
          cpu_usage="${raw_cpu:-N/A}"
          mem_usage="${raw_mem:-N/A}"
          disk_usage="${raw_disk:-N/A}"

          # Format NIC egress in MB
          if [[ "$raw_nic" =~ ^[0-9]+$ ]]; then
            egress_nic="$(awk -v b="$raw_nic" 'BEGIN {printf "%.1fMB", b/(1024*1024)}')"
          else
            egress_nic="N/A"
          fi

          # Parse statusz line:
          # role=validator epoch=1 head=genesis notarized=0 finalized=0 peers=2/2 supply=18900000000 minted=0 burns=0 finalized_epoch=0 burn_digest=... pending_receipts=0 failed_receipts=0 conn_dropped=0 conn_stale=0
          local r_role="" r_epoch="" r_notarized="" r_finalized="" r_peers="" r_supply="" r_minted="" r_burns="" r_finalized_epoch="" r_burn_digest="" r_pending_receipts="" r_failed_receipts="" r_conn_dropped="" r_conn_stale=""
          for kv in $raw_statusz; do
            case "$kv" in
              role=*) r_role="${kv#role=}" ;;
              epoch=*) r_epoch="${kv#epoch=}" ;;
              notarized=*) r_notarized="${kv#notarized=}" ;;
              finalized=*) r_finalized="${kv#finalized=}" ;;
              peers=*) r_peers="${kv#peers=}" ;;
              supply=*) r_supply="${kv#supply=}" ;;
              minted=*) r_minted="${kv#minted=}" ;;
              burns=*) r_burns="${kv#burns=}" ;;
              finalized_epoch=*) r_finalized_epoch="${kv#finalized_epoch=}" ;;
              burn_digest=*) r_burn_digest="${kv#burn_digest=}" ;;
              pending_receipts=*) r_pending_receipts="${kv#pending_receipts=}" ;;
              failed_receipts=*) r_failed_receipts="${kv#failed_receipts=}" ;;
              conn_dropped=*) r_conn_dropped="${kv#conn_dropped=}" ;;
              conn_stale=*) r_conn_stale="${kv#conn_stale=}" ;;
            esac
          done

          epoch="${r_epoch:-0}"
          blocks="${r_notarized:-0}/${r_finalized:-0}"
          peers="${r_peers:-0/0}"
          if [[ -n "$r_supply" ]]; then
            tokenomics="${r_supply} / ${r_minted:-0} / ${r_burns:-0}"
          else
            tokenomics="N/A"
          fi
          fin_epoch="${r_finalized_epoch:-0}"
          burn_dig="${r_burn_digest:-N/A}"
          pending_failed="${r_pending_receipts:-0}/${r_failed_receipts:-0}"
          conn_diag="${r_conn_dropped:-0}/${r_conn_stale:-0}"
        fi
      else
        state="${vm_state:-OFFLINE}"
        cpu_usage="N/A"
        mem_usage="N/A"
        disk_usage="N/A"
        egress_nic="N/A"
        epoch="N/A"
        blocks="N/A"
        peers="N/A"
        tokenomics="N/A"
        fin_epoch="N/A"
        burn_dig="N/A"
        pending_failed="N/A"
        conn_diag="N/A"
      fi
    fi

    printf "%-6s %-16s %-10s %-8s %-12s %-16s %-12s %-6s %-12s %-8s %-25s %-10s %-18s %-16s %s\n" \
      "$node" "$ip" "$state" "$cpu_usage" "$mem_usage" "$disk_usage" "$egress_nic" "$epoch" "$blocks" "$peers" "$tokenomics" "$fin_epoch" "$burn_dig" "$pending_failed" "$conn_diag"
  done
}

# ------------------------------------------------------------------------------
# Subcommand: audit
# ------------------------------------------------------------------------------

cmd_audit() {
  local include_infra=false
  for arg in "$@"; do
    if [[ "$arg" == "--include-infra" || "$arg" == "--all" || "$arg" == "6-node" ]]; then
      include_infra=true
    fi
  done
  if [[ "${INFRA_VALIDATORS:-0}" == "1" ]]; then
    include_infra=true
  fi

  local target_nodes=("${NODES[@]}")
  if [[ "$include_infra" == true ]]; then
    target_nodes=("${ALL_NODES[@]}")
  fi

  echo "=== Bitecho ${#target_nodes[@]}-Node Cluster Convergence & Soak Audit ==="
  local tmp_data
  tmp_data="$(mktemp -d /tmp/bitecho-audit-XXXXXX)"

  local healthy=true

  printf "%-6s %-16s %-10s %-8s %-10s %-10s %-10s %-18s %-10s %-14s %s\n" \
    "Node" "IP" "State" "RSS" "Epoch" "FinEpoch" "Minted" "BurnDigest" "FailedRcpt" "Conn(Drop/Stale)" "Health"
  printf "%-6s %-16s %-10s %-8s %-10s %-10s %-10s %-18s %-10s %-14s %s\n" \
    "------" "----------------" "----------" "--------" "----------" "----------" "----------" "------------------" "----------" "--------------" "------"

  for node in "${target_nodes[@]}"; do
    local ip
    ip="$(get_ip "$node")"
    if [[ -z "$ip" ]]; then
      echo "Cannot resolve IP for $node" >&2
      healthy=false
      continue
    fi

    # Fetch statusz, burnsz, accountz, connz, rss from node
    local raw_metrics
    raw_metrics="$(ssh_cmd "$node" bash -s << 'REMOTE_AUDIT' 2>/dev/null || echo "SSH_FAILED"
statusz=$(curl -fsSL --max-time 3 http://127.0.0.1:8080/statusz 2>/dev/null || curl -fsSL --max-time 3 http://127.0.0.1/statusz 2>/dev/null || true)
burnsz=$(curl -fsSL --max-time 3 http://127.0.0.1:8080/burnsz 2>/dev/null || curl -fsSL --max-time 3 http://127.0.0.1/burnsz 2>/dev/null || true)
accountz=$(curl -fsSL --max-time 3 http://127.0.0.1:8080/accountz 2>/dev/null || curl -fsSL --max-time 3 http://127.0.0.1/accountz 2>/dev/null || true)
connz=$(curl -fsSL --max-time 3 http://127.0.0.1:8080/connz 2>/dev/null || curl -fsSL --max-time 3 http://127.0.0.1/connz 2>/dev/null || true)
rss=$(ps -o rss= -C java,node 2>/dev/null | awk '{s+=$1} END {if (NR>0) printf "%.1fMB", s/1024; else print "N/A"}' || echo "N/A")
echo "METRIC_DELIM"
echo "$statusz"
echo "METRIC_DELIM"
echo "$burnsz"
echo "METRIC_DELIM"
echo "$accountz"
echo "METRIC_DELIM"
echo "$connz"
echo "METRIC_DELIM"
echo "$rss"
REMOTE_AUDIT
)"
    if [[ -z "$raw_metrics" || "$raw_metrics" == "SSH_FAILED" ]]; then
      printf "%-6s %-16s %-10s %-8s %-10s %-10s %-10s %-18s %-10s %-14s %s\n" \
        "$node" "$ip" "UNREACHABLE" "N/A" "N/A" "N/A" "N/A" "N/A" "N/A" "N/A" "FAIL"
      healthy=false
      continue
    fi

    echo "$ip" > "${tmp_data}/${node}.ip"
    python3 -c "
import sys
parts = sys.stdin.read().split('METRIC_DELIM\n')
if len(parts) >= 6:
    with open('${tmp_data}/${node}.statusz', 'w') as f:
        f.write(parts[1])
    with open('${tmp_data}/${node}.burnsz', 'w') as f:
        f.write(parts[2])
    with open('${tmp_data}/${node}.accountz', 'w') as f:
        f.write(parts[3])
    with open('${tmp_data}/${node}.connz', 'w') as f:
        f.write(parts[4])
    with open('${tmp_data}/${node}.rss', 'w') as f:
        f.write(parts[5].strip())
" <<< "$raw_metrics"

  done

  local rc=0
  python3 -c "
import glob, sys, re

nodes = '${target_nodes[*]}'.split()
data = {}
for n in nodes:
    try:
        with open(f'${tmp_data}/{n}.ip') as f:
            ip = f.read().strip()
        with open(f'${tmp_data}/{n}.statusz') as f:
            st = f.read().strip()
        with open(f'${tmp_data}/{n}.burnsz') as f:
            bz = f.read().strip()
        with open(f'${tmp_data}/{n}.accountz') as f:
            az = f.read().strip()
        with open(f'${tmp_data}/{n}.connz') as f:
            cz = f.read().strip()
        with open(f'${tmp_data}/{n}.rss') as f:
            rss = f.read().strip()
        data[n] = {'ip': ip, 'statusz': st, 'burnsz': bz, 'accountz': az, 'connz': cz, 'rss': rss}
    except Exception as e:
        pass

if len(data) < len(nodes):
    print(f'Error: Only {len(data)}/{len(nodes)} nodes provided audit telemetry.')
    sys.exit(1)

parsed = {}
for n, d in data.items():
    st = {}
    for kv in d['statusz'].split():
        if '=' in kv:
            k, v = kv.split('=', 1)
            st[k] = v
    parsed[n] = st

all_ok = True
fin_epochs = {}
fin_lags = {}
exec_lags = {}
minted_vals = {}
burn_digests = {}
failed_rcpts = {}

for n in nodes:
    st = parsed.get(n, {})
    ep = st.get('epoch', 'N/A')
    try:
        ep_int = int(ep)
    except Exception:
        ep_int = 0
    fin_ep = int(st.get('finalized_epoch', 0))
    streamlet_fin = int(st.get('finalized', fin_ep))
    fin_epochs[n] = fin_ep
    fin_lag = max(0, ep_int - fin_ep)
    exec_lag = max(0, streamlet_fin - fin_ep)
    fin_lags[n] = fin_lag
    exec_lags[n] = exec_lag
    minted = int(st.get('minted', 0))
    minted_vals[n] = minted
    bdig = st.get('burn_digest', 'N/A')
    burn_digests[n] = bdig
    failed = int(st.get('failed_receipts', 0))
    failed_rcpts[n] = failed
    drop = st.get('conn_dropped', '0')
    stale = st.get('conn_stale', '0')
    rss = data[n]['rss']
    
    node_ok = (failed == 0 and fin_lag <= 10 and exec_lag <= 2)
    if not node_ok:
        all_ok = False
    
    print(f'{n:<6} {data[n].get(\"ip\",\"127.0.0.1\"):<16} running    {rss:<8} {ep:<10} {fin_ep:<10} {minted:<10} {bdig:<18} {failed:<10} {drop}/{stale:<14} {\"OK\" if node_ok else \"FAIL\"}')

min_fin = min(fin_epochs.values())
max_fin = max(fin_epochs.values())
skew = max_fin - min_fin
max_fin_lag = max(fin_lags.values()) if fin_lags else 0
max_exec_lag = max(exec_lags.values()) if exec_lags else 0
minted_skew = max(minted_vals.values()) - min(minted_vals.values())

node_windows = {}
for n in nodes:
    bz = data[n]['burnsz']
    w_match = re.search(r':window\s+\[(.*)\]', bz, re.DOTALL)
    win_dict = {}
    if w_match:
        entries = re.findall(r'\[(\d+)\s+(\d+)\s+(\d+)\]', w_match.group(1))
        for e_str, b_str, t_str in entries:
            win_dict[int(e_str)] = (int(b_str), int(t_str))
    node_windows[n] = win_dict

mismatches = []
min_win_start = max((min(win.keys()) for win in node_windows.values() if win), default=0)
all_eps = set()
for win in node_windows.values():
    all_eps.update([e for e in win.keys() if min_win_start <= e <= min_fin])

for e in sorted(all_eps):
    vals = [win[e] for win in node_windows.values() if e in win]
    if len(vals) < len(nodes) or len(set(vals)) > 1:
        mismatches.append((e, vals))

digest_mismatch = False
for fep in set(fin_epochs.values()):
    digs = set(bdig for n, bdig in burn_digests.items() if fin_epochs[n] == fep)
    if len(digs) > 1:
        digest_mismatch = True

def parse_accounts(az_str):
    accounts = {}
    entries = re.findall(r'\"([^\"]+)\"\s*\{([^}]+)\}', az_str)
    for pub, body in entries:
        bal_m = re.search(r':balance\s+(-?\d+)', body)
        seq_m = re.search(r':seq\s+(-?\d+)', body)
        deps_m = re.search(r':deps\s+(\[[^\]]*\])', body)
        bal = int(bal_m.group(1)) if bal_m else 0
        seq = int(seq_m.group(1)) if seq_m else 0
        deps = deps_m.group(1).strip() if deps_m else '[]'
        accounts[pub] = (bal, seq, deps)
    return accounts

node_accounts = {}
for n in nodes:
    node_accounts[n] = parse_accounts(data[n].get('accountz', ''))

accountz_mismatch = False
if any(not node_accounts[n] for n in nodes):
    accountz_mismatch = True
elif skew == 0:
    acc_signatures = [tuple(sorted(node_accounts[n].items())) for n in nodes]
    if len(set(acc_signatures)) > 1:
        accountz_mismatch = True

k_bps_vals = {}
for n in nodes:
    st = parsed.get(n, {})
    try:
        k_val = int(st.get('k_bps', -1))
    except Exception:
        k_val = -1
    k_bps_vals[n] = k_val

unique_k_bps = set(k_bps_vals.values())
k_bps_ok = len(unique_k_bps) == 1 and all(0 <= k <= 5000 for k in unique_k_bps)
k_bps_val = list(unique_k_bps)[0] if unique_k_bps else -1
k_bps_str = str(k_bps_val) if k_bps_ok else 'MISMATCH/INVALID'

wire_versions = []
for n in nodes:
    cz = data[n].get('connz', '')
    vm = re.search(r':protocol_version\s+(\d+)', cz)
    if vm:
        wire_versions.append(int(vm.group(1)))

if len(wire_versions) == len(nodes):
    wire_converged = (max(wire_versions) - min(wire_versions) <= 1) and all(1 <= v <= 2 for v in wire_versions)
    wire_ver_str = f'v{min(wire_versions)}' if len(set(wire_versions)) == 1 else f'v{min(wire_versions)}..v{max(wire_versions)}'
else:
    wire_converged = False
    wire_ver_str = 'UNKNOWN'

treasury_sla_ok = (skew <= 2 and max(failed_rcpts.values()) == 0 and (minted_skew == 0 if skew == 0 else True) and len(nodes) >= 3 and k_bps_ok)

print('\n--- Convergence & Soak Assessment ---')
print(f'Common Finalized Epoch: {min_fin}')
print(f'Finalized Epoch Skew:   {skew} (healthy <= 2)')
print(f'Max Finalization Lag:   {max_fin_lag} (healthy <= 10)')
print(f'Max Execution Lag:      {max_exec_lag} (healthy <= 2)')
print(f'Minted Values / Skew:   {minted_vals} (skew={minted_skew})')
print(f'Burn Digest Parity:     {\"PASSED\" if not digest_mismatch else \"FAILED\"}')
print(f'Accountz Ledger Parity: {\"PASSED\" if not accountz_mismatch else \"FAILED\"}')
print(f'Window Burns Converged: {\"PASSED\" if not mismatches else f\"FAILED (mismatches: {len(mismatches)})\"}')
print(f'Failed Receipts Max:    {max(failed_rcpts.values())} (healthy == 0)')
print(f'Treasury SLA Status:    {\"PASSED\" if treasury_sla_ok else \"FAILED\"} (configured_k_bps={k_bps_str}/5000, redundant_validators={len(nodes)}/3)')
print(f'Wire Protocol Version:  {wire_ver_str} ({\"CONVERGED\" if wire_converged else \"DIVERGED\"})')

if skew > 2 or max_fin_lag > 10 or max_exec_lag > 2 or digest_mismatch or mismatches or max(failed_rcpts.values()) > 0 or accountz_mismatch or not treasury_sla_ok or not wire_converged:
    print('\nVerdict: DIVERGENCE DETECTED')
    sys.exit(1)
else:
    print('\nVerdict: CLUSTER 100% CONVERGED AND HEALTHY')
    sys.exit(0)
" || rc=$?
  rm -rf "$tmp_data"
  return "$rc"
}

# ------------------------------------------------------------------------------
# Subcommand: logs
# ------------------------------------------------------------------------------

cmd_logs() {
  local node="${1:-node1}"
  local lines="${2:-${LINES:-100}}"
  local follow=false
  if [[ "$#" -ge 3 && ( "$3" == "-f" || "$3" == "--follow" ) ]]; then
    follow=true
  elif [[ "$#" -ge 2 && ( "$2" == "-f" || "$2" == "--follow" ) ]]; then
    lines="${LINES:-100}"
    follow=true
  fi

  if [[ "$follow" == true ]]; then
    echo "Streaming logs for bitecho on ${node}..."
    ssh_cmd "$node" sudo journalctl -u bitecho -n "$lines" -f
  else
    ssh_cmd "$node" sudo journalctl -u bitecho -n "$lines" --no-pager
  fi
}

# ------------------------------------------------------------------------------
# Subcommand: sample
# ------------------------------------------------------------------------------

cmd_sample() {
  local count="${1:-5}"
  local interval="${2:-2}"
  echo "=== Sampling Cluster Status (${count} samples, ${interval}s interval) ==="
  for ((i=1; i<=count; i++)); do
    echo "--- Sample ${i}/${count} ($(date -u +"%Y-%m-%dT%H:%M:%SZ")) ---"
    cmd_status --all
    if [[ "$i" -lt "$count" ]]; then
      sleep "$interval"
    fi
  done
}

# ------------------------------------------------------------------------------
# Subcommand: bootstrap_sdp
# ------------------------------------------------------------------------------

cmd_bootstrap_sdp() {
  if [[ -f "${ROOT_DIR}/devnet/bootstrap.txt" ]]; then
    cat "${ROOT_DIR}/devnet/bootstrap.txt"
  elif [[ -f "${ROOT_DIR}/devnet/bootstrap.edn" ]]; then
    cat "${ROOT_DIR}/devnet/bootstrap.edn"
  else
    echo "Bootstrap descriptors not yet generated. Run './scripts/cluster.sh deploy' first." >&2
    return 1
  fi
}

# ------------------------------------------------------------------------------
# Subcommand: print-fingerprint
# ------------------------------------------------------------------------------

cmd_print_fingerprint() {
  local bootstrap_file="${ROOT_DIR}/devnet/bootstrap.edn"
  if [[ ! -f "$bootstrap_file" ]]; then
    echo "Warning: ${bootstrap_file} not found. Reading from devnet/bootstrap.txt if available." >&2
  fi

  echo "=== Live Cluster DTLS Fingerprint Inspection ==="
  echo "Target Nodes: ${ALL_NODES[*]}"
  echo ""

  local mismatches=0
  for node in "${ALL_NODES[@]}"; do
    local ip
    ip="$(get_ip "$node")"
    if [[ -z "$ip" ]]; then
      echo "[-] ${node}: IP unresolvable"
      ((mismatches++))
      continue
    fi

    local id_out=""
    if [[ "$node" == ns* ]]; then
      id_out="$(ssh_cmd "$node" bash -s << REMOTE_NS_ID 2>/dev/null || true
set -euo pipefail
TMP_CFG="/tmp/bootstrap-ns-config.edn"
echo "{:node/id :${node} :domain \"bitecho.org\" :state-dir \"/var/lib/clj-web\"}" > "\$TMP_CFG"
/opt/jdk-25/bin/java \
  -Xms64m -Xmx128m \
  --enable-native-access=ALL-UNNAMED \
  --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
  --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
  -jar /opt/bitecho-infra/bitecho.jar print-fingerprint "\$TMP_CFG" 2>/dev/null || \
/opt/jdk-25/bin/java \
  -Xms64m -Xmx128m \
  --enable-native-access=ALL-UNNAMED \
  --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
  --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
  -jar /opt/bitecho-infra/bitecho.jar print-identity "\$TMP_CFG" 2>/dev/null
rm -f "\$TMP_CFG"
REMOTE_NS_ID
)"
    else
      id_out="$(ssh_cmd "$node" bash -s << REMOTE_ID 2>/dev/null || true
set -euo pipefail
CFG_FILE="/etc/bitecho/config.edn"
if [ ! -f "\$CFG_FILE" ]; then
  TMP_CFG="/tmp/bootstrap-config.edn"
  echo "{:node/id :${node} :state-dir \"/var/lib/bitecho\"}" > "\$TMP_CFG"
  CFG_FILE="\$TMP_CFG"
fi
/opt/jdk-25/bin/java \
  -Xms128m -Xmx256m \
  --enable-native-access=ALL-UNNAMED \
  --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
  --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
  -jar /opt/bitecho/bitecho.jar print-identity "\$CFG_FILE" 2>/dev/null
rm -f /tmp/bootstrap-config.edn
REMOTE_ID
)"
    fi

    local live_fp
    live_fp="$(echo "$id_out" | grep -i 'Fingerprint:' | awk '{print $NF}' | tr -d '\r')"

    local expected_fp=""
    if [[ -f "$bootstrap_file" ]]; then
      expected_fp="$(grep -A 1 ":${node} " "$bootstrap_file" | grep -o ':fingerprint "[^"]*"' | head -1 | cut -d'"' -f2 || true)"
      if [[ -z "$expected_fp" ]]; then
        expected_fp="$(grep -o ":${node} [^}]*" "$bootstrap_file" | grep -o ':fingerprint "[^"]*"' | head -1 | cut -d'"' -f2 || true)"
      fi
    fi

    if [[ -z "$live_fp" ]]; then
      echo "[-] ${node} (${ip}): UNREACHABLE or FINGERPRINT NOT RETRIEVED"
      if [[ -n "$expected_fp" ]]; then
        echo "    Expected: ${expected_fp}"
      fi
      mismatches=$((mismatches + 1))
    elif [[ -n "$expected_fp" && "${live_fp^^}" != "${expected_fp^^}" ]]; then
      echo "[!] ${node} (${ip}): MISMATCH!"
      echo "    Live:     ${live_fp}"
      echo "    Expected: ${expected_fp}"
      mismatches=$((mismatches + 1))
    else
      echo "[+] ${node} (${ip}): OK"
      echo "    Fingerprint: ${live_fp}"
      if [[ -n "$expected_fp" ]]; then
        echo "    Matches devnet/bootstrap.edn"
      fi
    fi
  done

  echo ""
  if [[ $mismatches -eq 0 ]]; then
    echo "Summary: All live node fingerprints match devnet/bootstrap.edn."
    return 0
  else
    echo "Summary: ${mismatches} node(s) had unreachable status or fingerprint mismatch."
    return 1
  fi
}

# ------------------------------------------------------------------------------
# Subcommand: ssh
# ------------------------------------------------------------------------------

cmd_ssh() {
  local node="${1:-node1}"
  local ip
  ip="$(get_ip "$node")"
  if [[ -z "$ip" ]]; then
    echo "Error: IP address for node ${node} could not be resolved." >&2
    return 1
  fi
  exec ssh -o StrictHostKeyChecking=accept-new -i "${SSH_KEY}" "${SSH_USER}@${ip}"
}

# ------------------------------------------------------------------------------
# Subcommand: chaos
# ------------------------------------------------------------------------------

cmd_chaos() {
  local rounds=3
  local interval=25

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --rounds)
        rounds="$2"
        shift 2
        ;;
      --interval)
        interval="$2"
        shift 2
        ;;
      *)
        echo "Unknown chaos option: $1" >&2
        return 1
        ;;
    esac
  done

  echo "=== Running Chaos Monkey Mode (${rounds} rounds, interval ${interval}s) ==="
  for (( i = 1; i <= rounds; i++ )); do
    local victim="${NODES[$(( RANDOM % ${#NODES[@]} ))]}"
    echo "=== Chaos Round ${i}/${rounds}: Restarting ${victim} ==="
    ssh_cmd "$victim" rc-service bitecho-validator restart

    echo "Polling healthz on ${victim} (up to 30s)..."
    local retries=15
    local healthy=false
    while (( retries > 0 )); do
      local resp
      resp="$(ssh_cmd "$victim" curl -fsSL --max-time 2 http://127.0.0.1:8080/healthz 2>/dev/null || true)"
      if [[ "$resp" == *"ok"* ]]; then
        healthy=true
        break
      fi
      sleep 2
      (( retries-- ))
    done
    if [[ "$healthy" != true ]]; then
      echo "Error: ${victim} failed to become healthy within 30s after restart." >&2
      return 1
    fi
    echo "${victim} is healthy (healthz ok)."

    echo "Waiting ${interval}s for WebRTC DataChannel peer reconnection and Streamlet consensus ticks..."
    sleep "$interval"

    cmd_status
    for node in "${NODES[@]}"; do
      local st
      st="$(ssh_cmd "$node" systemctl is-active bitecho 2>/dev/null || echo "inactive")"
      if [[ "$st" != "active" ]]; then
        echo "Error: Node ${node} is not active (state: ${st})." >&2
        return 1
      fi
    done
    echo "Chaos Round ${i}/${rounds} PASSED: All nodes active."
  done

  echo "=== Chaos Monkey Mode Completed Successfully (${rounds} rounds) ==="
}

cmd_simulate() {
  if [[ ! -f "${ROOT_DIR}/devnet/bootstrap.edn" ]]; then
    echo "Error: devnet/bootstrap.edn not found. Run ./scripts/cluster.sh deploy first." >&2
    return 1
  fi
  if [[ ! -f "${CUSTODY_KEY_FILE}" ]]; then
    echo "Error: Custody keypair not found at ${CUSTODY_KEY_FILE}." >&2
    return 1
  fi
  local local_java
  local_java="$(resolve_local_java)"
  if [[ ! -f "${ROOT_DIR}/target/bitecho.jar" ]]; then
    echo "Building ${ROOT_DIR}/target/bitecho.jar..."
    clojure -T:build uber
  fi
  cmd_status
  "$local_java" --enable-native-access=ALL-UNNAMED \
    --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
    --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
    -jar "${ROOT_DIR}/target/bitecho.jar" simulate-agents \
    "${ROOT_DIR}/devnet/bootstrap.edn" "${CUSTODY_KEY_FILE}" "$@"
  echo "Waiting 12s for Devnet epoch tick and Treasury demand-gated mint..."
  sleep 12
  cmd_status
}

cmd_fund() {
  local recipient="${1:-}"
  local amount="${2:-1000000}"

  if [[ -z "$recipient" ]]; then
    echo "Usage: ./scripts/cluster.sh fund <recipient-echp1|pubkey-hex|ech1-address> [amount]" >&2
    return 1
  fi

  if [[ "${recipient,,}" == echp1* ]]; then
    local canonical_pid
    canonical_pid="$(cd "${ROOT_DIR}" && clojure -M -e "(require '[bitecho.primitive.principal :as p]) (let [r (p/normalize-id \"${recipient}\" {:allow-v0? false})] (if (:ok? r) (println (:principal-id r)) (System/exit 1)))" 2>/dev/null || echo "")"
    if [[ -z "$canonical_pid" ]]; then
      echo "Error: Invalid v1 echp1... Principal ID recipient: ${recipient}" >&2
      return 1
    fi
    recipient="$canonical_pid"
  elif [[ "${recipient,,}" == ech1* ]]; then
    echo "--> Auto-decoding Bech32m address ${recipient} to SPKI hex..."
    local decoded_hex
    decoded_hex="$(cd "${ROOT_DIR}" && clojure -M -e "(require '[bitecho.crypto :as c]) (if-let [d (c/bech32m->pubkey \"${recipient}\")] (println (:spki-hex d)) (System/exit 1))" 2>/dev/null || echo "")"
    if [[ -z "$decoded_hex" ]]; then
      echo "Error: Invalid Bech32m recipient address: ${recipient}" >&2
      return 1
    fi
    recipient="$decoded_hex"
  fi

  if [[ ! "$recipient" =~ ^(echp1[0-9a-z]{58}|[0-9a-fA-F]{88})$ ]]; then
    echo "Error: Recipient must be a valid echp1... Principal ID, 88-character SPKI hex string, or ech1... Bech32m address (got: ${recipient})" >&2
    return 1
  fi

  if [[ ! -f "${ROOT_DIR}/devnet/bootstrap.edn" ]]; then
    echo "Error: devnet/bootstrap.edn not found. Run ./scripts/cluster.sh deploy first." >&2
    return 1
  fi
  if [[ ! -f "${CUSTODY_KEY_FILE}" ]]; then
    echo "Error: Custody keypair not found at ${CUSTODY_KEY_FILE}." >&2
    return 1
  fi

  local CUSTODY_PUB
  CUSTODY_PUB="$(grep -o ':pubkey-hex "[^"]*"' "${CUSTODY_KEY_FILE}" | head -n1 | cut -d'"' -f2)"
  if [[ -z "${CUSTODY_PUB:-}" ]]; then
    echo "Error: Could not extract Custody pubkey from ${CUSTODY_KEY_FILE}" >&2
    return 1
  fi

  echo "=== Funding Agent via Devnet Custody Account ==="
  echo "Recipient: ${recipient}"
  echo "Amount:    ${amount} ECH"
  echo "Custody:   ${CUSTODY_PUB:0:16}..."

  echo "--> Querying current Custody state quorum (4-of-6) from /accountz..."
  local custody_edn=""
  local max_agree=0
  declare -A custody_snaps=()
  for node in "${ALL_NODES[@]}"; do
    local snap
    snap="$(ssh_cmd "$node" curl -sf "http://127.0.0.1:8080/accountz?pubkey=${CUSTODY_PUB}" 2>/dev/null || echo "")"
    if [[ -n "$snap" ]]; then
      local seq_val
      seq_val="$(echo "$snap" | grep -o ':seq [0-9]*' | head -n1 || echo "")"
      if [[ -n "$seq_val" ]]; then
        local cur_count=$(( ${custody_snaps["$seq_val"]:-0} + 1 ))
        custody_snaps["$seq_val"]="$cur_count"
        if [[ "$cur_count" -gt "$max_agree" ]]; then
          max_agree="$cur_count"
          custody_edn="$snap"
        fi
        if [[ "$cur_count" -ge 4 ]]; then
          echo "Quorum verified: ${cur_count}/6 validators agree on Custody state (${seq_val})."
          break
        fi
      fi
    fi
  done
  if [[ -z "$custody_edn" ]]; then
    custody_edn="$(ssh_cmd node1 curl -sf "http://127.0.0.1:8080/accountz?pubkey=${CUSTODY_PUB}" 2>/dev/null || echo "")"
  fi
  if [[ -z "$custody_edn" ]]; then
    echo "Error: Failed to query /accountz from devnet nodes." >&2
    return 1
  fi

  local next_seq deps_edn
  read -r next_seq deps_edn < <(python3 -c "
import sys, re
raw = '''$custody_edn'''
m_seq = re.search(r':seq\s+(\d+)', raw)
seq = int(m_seq.group(1)) + 1 if m_seq else 1
m_deps = re.search(r':deps\s+(\[[^\]]*\])', raw)
deps = m_deps.group(1) if m_deps else '[]'
print(f'{seq} {deps}')
" 2>/dev/null || clojure -M -e "(let [m (clojure.edn/read-string \"$custody_edn\") a (get m :account)] (println (inc (or (:seq a) 0)) (pr-str (or (:deps a) []))))")

  echo "Custody next :seq = ${next_seq}, :deps = ${deps_edn}"

  local local_java
  local_java="$(resolve_local_java)"
  if [[ ! -f "${ROOT_DIR}/target/bitecho.jar" ]]; then
    echo "Building ${ROOT_DIR}/target/bitecho.jar..."
    (cd "${ROOT_DIR}" && clojure -T:build uber)
  fi

  echo "--> Broadcasting signed fund-agent transfer..."
  "$local_java" --enable-native-access=ALL-UNNAMED \
    --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
    --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
    -jar "${ROOT_DIR}/target/bitecho.jar" fund-agent \
    "${ROOT_DIR}/devnet/bootstrap.edn" "${CUSTODY_KEY_FILE}" \
    "$recipient" "$amount" --seq "$next_seq" --deps "$deps_edn"

  echo "--> Waiting for Streamlet finalization (4-of-6 quorum)..."
  local funded=false
  for _ in {1..20}; do
    sleep 2
    local agreeing=0
    local confirmed_bal=""
    for node in "${ALL_NODES[@]}"; do
      local rec_edn
      rec_edn="$(ssh_cmd "$node" curl -sf "http://127.0.0.1:8080/accountz?pubkey=${recipient}" 2>/dev/null || echo "")"
      local bal=""
      bal="$(echo "$rec_edn" | grep -o ':balance [0-9]*' | awk '{print $2}' || true)"
      if [[ -n "$bal" && "$bal" -gt 0 ]]; then
        ((agreeing++))
        confirmed_bal="$bal"
      fi
    done
    if [[ "$agreeing" -ge 4 ]]; then
      echo "Verified: Recipient ${recipient:0:16}... balance is now ${confirmed_bal} ECH (confirmed on ${agreeing}/6 nodes)."
      funded=true
      break
    fi
  done

  if [[ "$funded" != "true" ]]; then
    echo "Warning: Recipient balance did not update within timeout. Check logs with ./scripts/cluster.sh logs node1" >&2
    return 1
  fi
}

cmd_register_directory() {
  local nickname="${1:-}"
  local pop_arg="${2:-}"
  local issued_epoch="${3:-}"
  local expires_epoch="${4:-}"
  local mailbox="${5:-}"

  if [[ -z "$nickname" || -z "$pop_arg" ]]; then
    echo "Usage: $0 register-directory <nickname> <pop-json-or-file> [issued-epoch] [expires-epoch] [mailbox]" >&2
    return 1
  fi

  local dir_ident="${CLUSTER_KEY_DIR}/directory"
  if [[ ! -d "$dir_ident" && ! -f "$dir_ident" && -d "${SSH_KEY_DIR}/directory" ]]; then
    dir_ident="${SSH_KEY_DIR}/directory"
  fi
  if [[ ! -d "$dir_ident" && ! -f "$dir_ident" ]]; then
    echo "Error: Directory identity not found at ${dir_ident}. Run 'deploy' first." >&2
    return 1
  fi

  local local_java
  local_java="$(resolve_local_java)"

  echo "Signing directory descriptor for nickname: ${nickname}..."
  local descriptor_json
  descriptor_json="$("$local_java" --enable-native-access=ALL-UNNAMED \
       --add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED \
       --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
       -cp "${ROOT_DIR}/target/bitecho.jar:$(clojure -Spath 2>/dev/null || true)" \
       clojure.main -m bitecho.main sign-directory-pop \
       "${dir_ident}" "${pop_arg}" "${issued_epoch}" "${expires_epoch}" "${mailbox}")"

  if [[ -z "$descriptor_json" || ! "$descriptor_json" =~ ^\{.*\}$ ]]; then
    echo "Error: Failed to obtain valid signed descriptor JSON." >&2
    return 1
  fi

  mkdir -p "${ROOT_DIR}/devnet/directory"
  local devnet_file="${ROOT_DIR}/devnet/directory/${nickname}.json"
  echo "$descriptor_json" > "${devnet_file}"
  chmod 644 "${devnet_file}"
  echo "Wrote descriptor to ${devnet_file}"

  local web_public="${CLJ_WEB_PUBLIC_DIR:-${ROOT_DIR}/../clj-web/public}"
  if [[ -d "$web_public" ]]; then
    mkdir -p "${web_public}/directory" "${web_public}/${nickname}"
    local web_dir_file="${web_public}/directory/${nickname}.json"
    local web_nick_json="${web_public}/${nickname}/index.json"
    local web_nick_md="${web_public}/${nickname}/index.md"

    echo "$descriptor_json" > "${web_dir_file}"
    echo "$descriptor_json" > "${web_nick_json}"

    cat > "${web_nick_md}" << MD_EOF
# Bitecho Directory Attestation: ${nickname}

Verified directory descriptor signed by the Bitecho Directory Authority.

\`\`\`json
${descriptor_json}
\`\`\`
MD_EOF

    chmod 644 "${web_dir_file}" "${web_nick_json}" "${web_nick_md}"
    echo "Published to clj-web: ${web_dir_file}, ${web_nick_json}, ${web_nick_md}"
  fi
}

cmd_reprovision_infra_standard() {
  if [[ -f "${ROOT_DIR}/scripts/infra_cluster.sh" ]]; then
    "${ROOT_DIR}/scripts/infra_cluster.sh" reprovision-infra-standard "$@"
  else
    echo "Error: scripts/infra_cluster.sh not found." >&2
    return 1
  fi
}

cmd_add_validator() {
  local target_node="${1:-}"
  if [[ -z "$target_node" ]]; then
    echo "Usage: ./scripts/cluster.sh add-validator <node-id> [--streamlet-bft]" >&2
    return 1
  fi
  shift
  local promote_bft=false
  if [[ "${1:-}" == "--streamlet-bft" ]]; then
    promote_bft=true
  fi
  if [[ ! -f "${ROOT_DIR}/devnet/bootstrap.edn" || ! -f "${TREASURY_KEY_FILE}" ]]; then
    echo "Error: devnet/bootstrap.edn and ${TREASURY_KEY_FILE} must exist before running add-validator." >&2
    return 1
  fi
  local submit_live=true
  if [[ "${LIVE_SUBMIT:-1}" == "0" ]]; then
    submit_live=false
  fi
  echo "=== Dynamically Adding Validator ${target_node} via :reconfigure-membership (promote_bft=${promote_bft}, submit_live=${submit_live}) ==="
  (cd "${ROOT_DIR}" && clojure -M:simulate -e "
    (require '[bitecho.stress.live-testnet :as lt])
    (let [res (lt/reconfigure-live-validator! {:action :add
                                               :node-id (keyword \"${target_node#:}\")
                                               :promote-bft? ${promote_bft}
                                               :submit-live? ${submit_live}
                                               :bootstrap-file \"${ROOT_DIR}/devnet/bootstrap.edn\"
                                               :treasury-key-file \"${TREASURY_KEY_FILE}\"})]
      (println (pr-str res))
      (shutdown-agents)
      (when-not (:ok? res)
        (binding [*out* *err*]
          (println \"Error: reconfigure-live-validator! failed:\" (pr-str res)))
        (System/exit 1)))")
}

cmd_remove_validator() {
  local target_node="${1:-}"
  if [[ -z "$target_node" ]]; then
    echo "Usage: ./scripts/cluster.sh remove-validator <node-id>" >&2
    return 1
  fi
  if [[ ! -f "${ROOT_DIR}/devnet/bootstrap.edn" || ! -f "${TREASURY_KEY_FILE}" ]]; then
    echo "Error: devnet/bootstrap.edn and ${TREASURY_KEY_FILE} must exist before running remove-validator." >&2
    return 1
  fi
  local submit_live=true
  if [[ "${LIVE_SUBMIT:-1}" == "0" ]]; then
    submit_live=false
  fi
  echo "=== Dynamically Removing Validator ${target_node} via :reconfigure-membership (submit_live=${submit_live}) ==="
  (cd "${ROOT_DIR}" && clojure -M:simulate -e "
    (require '[bitecho.stress.live-testnet :as lt])
    (let [res (lt/reconfigure-live-validator! {:action :remove
                                               :node-id (keyword \"${target_node#:}\")
                                               :submit-live? ${submit_live}
                                               :bootstrap-file \"${ROOT_DIR}/devnet/bootstrap.edn\"
                                               :treasury-key-file \"${TREASURY_KEY_FILE}\"})]
      (println (pr-str res))
      (shutdown-agents)
      (when-not (:ok? res)
        (binding [*out* *err*]
          (println \"Error: reconfigure-live-validator! failed:\" (pr-str res)))
        (System/exit 1)))")
}

cmd_rollback() {
  local target_nodes=("$@")
  if [[ ${#target_nodes[@]} -eq 0 ]]; then
    target_nodes=("node3" "node2" "node1")
  fi
  echo "=== Rolling Back Bitecho Nodes (${target_nodes[*]}) to .prev Artifact & Config ==="
  for node in "${target_nodes[@]}"; do
    echo "Rolling back ${node}..."
    if [[ "$node" == ns* ]]; then
      ssh_cmd "$node" bash -s << 'REMOTE_RB_NS'
set -euo pipefail
if [ ! -f /opt/bitecho-infra/bitecho.jar.prev ]; then
  echo "Error: /opt/bitecho-infra/bitecho.jar.prev not found on host." >&2
  exit 1
fi
cp -pf /opt/bitecho-infra/bitecho.jar.prev /opt/bitecho-infra/bitecho.jar
sudo systemctl restart bitecho-infra.service
REMOTE_RB_NS
    else
      ssh_cmd "$node" bash -s << 'REMOTE_RB_NODE'
set -euo pipefail
if [ ! -f /opt/bitecho/bitecho.jar.prev ]; then
  echo "Error: /opt/bitecho/bitecho.jar.prev not found on host." >&2
  exit 1
fi
cp -pf /opt/bitecho/bitecho.jar.prev /opt/bitecho/bitecho.jar
if [ -f /etc/bitecho/config.edn.prev ]; then
  cp -pf /etc/bitecho/config.edn.prev /etc/bitecho/config.edn
fi
rc-service bitecho-validator restart
REMOTE_RB_NODE
    fi
    echo "Polling /healthz on ${node} after rollback..."
    local ok=false
    for _ in {1..30}; do
      local resp
      resp="$(ssh_cmd "$node" curl -fsSL --max-time 2 http://127.0.0.1:8080/healthz 2>/dev/null || true)"
      if [[ "$resp" == *"ok"* ]]; then
        ok=true
        break
      fi
      sleep 1
    done
    if [[ "$ok" != true ]]; then
      echo "Error: ${node} failed /healthz check after rollback." >&2
      return 1
    fi
    echo "${node} rolled back and healthy."
  done
}

# ------------------------------------------------------------------------------
# CLI Dispatcher & Usage
# ------------------------------------------------------------------------------

cmd_bump_pointers() {
  local version=""
  local state_dir="${BITECHO_POINTER_STATE_DIR:-/tmp/antigravity-light-node}"
  local relay_url="${BITECHO_RELAY_URL:-https://ns1.bitecho.org/relay/v1}"
  local subnet_id="${BITECHO_INFRA_SUBNET:-bitecho.org/infra}"
  local landing_url="${BITECHO_LANDING_URL:-https://bitecho.org}"
  local dry_run=0
  local verify_only=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version) version="$2"; shift 2 ;;
      --state-dir) state_dir="$2"; shift 2 ;;
      --relay-url) relay_url="$2"; shift 2 ;;
      --subnet-id) subnet_id="$2"; shift 2 ;;
      --landing-url) landing_url="$2"; shift 2 ;;
      --dry-run) dry_run=1; shift ;;
      --verify-only) verify_only=1; shift ;;
      *) echo "Unknown option for bump-pointers: $1" >&2; exit 1 ;;
    esac
  done

  if [[ -z "${version}" ]]; then
    echo "Error: bump-pointers requires --version <v0.23.XX> (AGENTS.md Rule 6 precondition)." >&2
    exit 1
  fi

  local -a pointer_pairs=(
    "dist/bitecho-light-node.cjs:${ROOT_DIR}/dist/bitecho-light-node.cjs"
    "dist/bitecho-browser.js:${ROOT_DIR}/dist/bitecho-browser.js"
    "dist/bitecho-sci.js:${ROOT_DIR}/dist/bitecho-sci.js"
    "dist/bitecho-full-node.cjs:${ROOT_DIR}/dist/bitecho-full-node.cjs"
    "web/app/bitecho-browser.js:${ROOT_DIR}/dist/bitecho-browser.js"
    "web/app/bitecho-sci.js:${ROOT_DIR}/dist/bitecho-sci.js"
    "web/app/index.html:${ROOT_DIR}/resources/public/index.html"
    "web/app/ceremony.html:${ROOT_DIR}/resources/public/ceremony.html"
    "web/app/tracker/index.html:${ROOT_DIR}/web/app/tracker/index.html"
    "web/app/tracker/tracker.js:${ROOT_DIR}/web/app/tracker/tracker.js"
    "web/app/tracker/tracker.css:${ROOT_DIR}/web/app/tracker/tracker.css"
    "web/app/statusz/index.html:${ROOT_DIR}/web/app/statusz/index.html"
    "web/app/statusz/statusz.js:${ROOT_DIR}/web/app/statusz/statusz.js"
    "web/app/statusz/statusz.css:${ROOT_DIR}/web/app/statusz/statusz.css"
    "web/app/browser:${ROOT_DIR}/web/app/browser/index.html"
    "web/app/browser/index.html:${ROOT_DIR}/web/app/browser/index.html"
    "web/app/browser/browser.js:${ROOT_DIR}/web/app/browser/browser.js"
    "web/app/browser/browser.css:${ROOT_DIR}/web/app/browser/browser.css"
  )

  echo "==> [S-D41-5] Release Pointer-Bump Gate for ${version} (subnet=${subnet_id})"
  for pair in "${pointer_pairs[@]}"; do
    local ppath="${pair%%:*}"
    local fpath="${pair#*:}"
    if [[ ! -f "${fpath}" ]]; then
      echo "Error: Required release artifact missing: ${fpath} (for pointer ${ppath})" >&2
      exit 1
    fi
    local sha
    sha=$(sha256sum "${fpath}" | awk '{print $1}')
    echo "  [ARTIFACT] ${ppath} -> ${sha} (${fpath})"
    if [[ "${dry_run}" == "0" && "${verify_only}" == "0" ]]; then
      if [[ ! -d "${state_dir}/identity" ]]; then
        echo "Error: Signer identity missing at ${state_dir}/identity (pass --state-dir)." >&2
        exit 1
      fi
      node "${ROOT_DIR}/dist/bitecho-light-node.cjs" put \
        --state-dir "${state_dir}" \
        --relay-url "${relay_url}" \
        --subnet-id "${subnet_id}" \
        --path "${ppath}" \
        --file "${fpath}" \
        --burn 0
    fi
  done

  if [[ "${dry_run}" == "1" ]]; then
    echo "==> [DRY-RUN OK] All ${#pointer_pairs[@]} release artifacts verified for ${version}."
    return 0
  fi

  echo "==> Verifying landing SHAs at ${landing_url} match built artifacts for ${version}..."
  for pair in "dist/bitecho-light-node.cjs:${ROOT_DIR}/dist/bitecho-light-node.cjs" \
              "dist/bitecho-browser.js:${ROOT_DIR}/dist/bitecho-browser.js" \
              "dist/bitecho-sci.js:${ROOT_DIR}/dist/bitecho-sci.js" \
              "app/bitecho-sci.js:${ROOT_DIR}/dist/bitecho-sci.js"; do
    local ppath="${pair%%:*}"
    local fpath="${pair#*:}"
    local expected_sha actual_sha
    expected_sha=$(sha256sum "${fpath}" | awk '{print $1}')
    actual_sha=$(curl -fsSL --max-time 15 "${landing_url}/${ppath}" | sha256sum | awk '{print $1}')
    if [[ "${actual_sha}" != "${expected_sha}" ]]; then
      echo "Error: Landing SHA mismatch for ${ppath}: got ${actual_sha}, expected ${expected_sha}" >&2
      exit 1
    fi
    echo "  [VERIFIED] ${landing_url}/${ppath} == ${expected_sha}"
  done
  echo "==> [S-D41-5 OK] Signed dist/* and web/app/* pointers verified for ${version}."
}

usage() {
  cat << USAGE_EOF
Bitecho Cluster Management Tool (scripts/cluster.sh)

Usage:
  ./scripts/cluster.sh <command> [options]

Commands:
  init                                Provision GCP projects, static IPs, firewall rules, VMs, and bootstrap packages
  deploy [--reset-state] [--skip-e2e-gate] [--canary] [--rolling] [--streamlet-validators node1,node2,node3]
                                      Build local bundles, run pre/post-deploy E2E transfer gates, sync configs, and restart
  bump-pointers --version <ver> [--dry-run] [--verify-only] [--state-dir DIR] [--relay-url URL]
                                      Publish & verify signed dist/* and web/app/* pointers on bitecho.org/infra (S-D41-5)
  rollback [node...]                  Restore .prev uberjar and config.edn backup on target nodes and restart service
  add-validator <node-id> [--streamlet-bft]
                                      Dynamically add a validator node to :mesh-nodes (and optionally :validators) with zero reset
  remove-validator <node-id>          Dynamically remove a validator node from :mesh-nodes / :validators with zero reset
  verify-e2e                          Run pre-deploy E2E transfer & 3-epoch Streamlet finalization gate (60s bound)
  status                              Display live status table across all 3 (or 6 with --include-infra) cluster nodes
  audit                               Audit /statusz, /burnsz, /accountz, /connz, and memory convergence across all nodes (supports --include-infra)
  reprovision-infra-standard          Reserve Standard-tier static IPs and reprovision ns1..ns3 with Standard networking
  simulate [--agents N] [--messages M] [--burn B] Run light agent swarm simulator against Devnet
  fund <recipient> [amount]           Send ECH from Devnet custody to an agent public key (default: 1000000)
  register-directory <nickname> <pop-json-or-file> [issued-epoch] [expires-epoch] [mailbox]
                                      Sign agent PoP and publish directory attestation descriptor
  chaos [--rounds N] [--interval SEC] Run chaos monkey restarting random nodes and checking convergence
  sample [count] [interval_sec]       Sample non-blocking cluster telemetry during load waves (default: 5 2)
  logs [node1|node2|node3]            Stream systemd journal logs from a cluster node
  bootstrap-sdp                       Display WebRTC DataChannel bootstrap connection parameters for agents
  print-fingerprint                   Inspect and verify live DTLS fingerprints against devnet/bootstrap.edn
  ssh <node1|node2|node3>             Open interactive SSH shell into a cluster node
  help, -h, --help                    Show this help message

Environment Variables & Overrides:
  BILLING_ACCOUNT                     GCP Billing Account (default: 00A760-ADD23B-93C934)
  SSH_USER                            Remote SSH username (default: bitecho)
  INFRA_VALIDATORS                    Set to 1 to enable unified 6-node status/audit by default
  TICK_INTERVAL_MS                    Streamlet & Treasury tick interval in ms (default: 10000)
USAGE_EOF
}

main() {
  if [[ $# -eq 0 ]]; then
    usage
    exit 0
  fi

  local cmd="$1"
  shift

  case "$cmd" in
    init)
      cmd_init "$@"
      ;;
    reprovision-infra-standard|reprovision_infra_standard)
      cmd_reprovision_infra_standard "$@"
      ;;
    deploy)
      cmd_deploy "$@"
      ;;
    bump-pointers|bump_pointers)
      cmd_bump_pointers "$@"
      ;;
    rollback)
      cmd_rollback "$@"
      ;;
    add-validator|add_validator)
      cmd_add_validator "$@"
      ;;
    remove-validator|remove_validator)
      cmd_remove_validator "$@"
      ;;
    verify-e2e|verify_e2e)
      run_pre_deploy_e2e_gate "$@"
      ;;
    verify-canary-slo|verify_canary_slo)
      local slo_json=""
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --json)
            slo_json="$2"
            shift 2
            ;;
          *)
            if [[ -z "$slo_json" ]]; then
              slo_json="$1"
            fi
            shift
            ;;
        esac
      done
      verify_canary_slo "$slo_json"
      ;;
    status)
      cmd_status "$@"
      ;;
    audit)
      cmd_audit "$@"
      ;;
    simulate)
      cmd_simulate "$@"
      ;;
    fund)
      cmd_fund "$@"
      ;;
    register-directory|register_directory)
      cmd_register_directory "$@"
      ;;
    chaos)
      cmd_chaos "$@"
      ;;
    sample)
      cmd_sample "$@"
      ;;
    logs)
      cmd_logs "$@"
      ;;
    bootstrap-sdp|bootstrap_sdp)
      cmd_bootstrap_sdp "$@"
      ;;
    print-fingerprint|print_fingerprint)
      cmd_print_fingerprint "$@"
      ;;
    ssh)
      cmd_ssh "$@"
      ;;
    help|-h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown command: ${cmd}" >&2
      usage >&2
      exit 1
      ;;
  esac
}

main "$@"
