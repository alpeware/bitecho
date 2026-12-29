#!/usr/bin/env bash
# scripts/ops/option-b-genesis-reset.sh
# GATE-C2A / BIP-065 Wave 2B: Offline Option B Storage-Preserving Genesis Reset & <60s Rollback Tool.
# Note (BIP-065 Wave 2B): `:active-cutover` single-authority `:cells` is now the unconditional
# default across all consensus and ledger paths; legacy 5-ledger write branches are retired.
#
# Preconditions enforced loudly (AGENTS.md Rule 6, Lumen 842/847, Vector 2070 H2):
#   - `umask 077` enforced globally so every temp, backup, and output state file is private (`0600`/`0700`).
#   - Validates state directory, Gen-1 snapshot, reset pointer, preserved accounts, Node >= 22 + bundle.
#   - Computes read-only pre/post SHA-256 manifest of `subnet-pointers.fressian` and `blobs/` and
#     asserts exact pre == post byte-identity (100% storage-preserving).
#   - Auto-selects the highest-epoch `snapshot-<nid>-epoch-<012d>.fressian` (matching `snapshot/core/select-latest-snapshot`)
#     or honors explicit `--snapshot-file` / `--node-id`.
#   - Moves (`mv -f`) ALL Gen-1 `snapshot-*` AND SC-4 `voted-floor-*` out of `state/` into
#     `state-gen1-backup-<ts>/` (`0700`/`0600`), writes the Gen-2 epoch-0 snapshot strictly to
#     `state/snapshot-<nid>-epoch-000000000000.fressian` (`0600`) so `select-latest-snapshot` can never
#     poison Gen-2 boots with stale Gen-1 filenames, and restores ALL archived Gen-1 files if transform fails.
#   - Supports `--rollback <backup-dir>` for deterministic <60s rollback: moves all Gen-2 `snapshot-*` /
#     `voted-floor-*` into `state-gen2-rolled-back-<ts>/` (`0700`/`0600`) before restoring Gen-1 files.

set -euo pipefail
umask 077

STATE_DIR=""
SNAPSHOT_FILE=""
NODE_ID=""
RESET_POINTER=""
PRESERVED_ACCOUNTS=""
CELL_SHADOW_MODE="active-cutover"
NODE_BUNDLE="${BITECHO_NODE_BUNDLE:-/opt/bitecho/bitecho-full-node.cjs}"
NODE_BIN="${BITECHO_NODE_BIN:-$(command -v node 2>/dev/null || true)}"
ROLLBACK_DIR=""

usage() {
  cat >&2 <<'EOF'
Usage:
  option-b-genesis-reset.sh \
    --state-dir <dir> \
    --reset-pointer <fressian-or-edn-path> \
    --preserved-accounts <fressian-or-edn-path> \
    [--snapshot-file <path>] [--node-id <nid>] \
    [--cell-shadow-mode active-cutover|genesis-reserved] \
    [--node-bundle <path>] [--node-bin <path>]

  option-b-genesis-reset.sh --state-dir <dir> --rollback <backup-dir>
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --state-dir) STATE_DIR="${2:-}"; shift 2 ;;
    --state-dir=*) STATE_DIR="${1#*=}"; shift ;;
    --snapshot-file) SNAPSHOT_FILE="${2:-}"; shift 2 ;;
    --snapshot-file=*) SNAPSHOT_FILE="${1#*=}"; shift ;;
    --node-id) NODE_ID="${2:-}"; shift 2 ;;
    --node-id=*) NODE_ID="${1#*=}"; shift ;;
    --reset-pointer) RESET_POINTER="${2:-}"; shift 2 ;;
    --reset-pointer=*) RESET_POINTER="${1#*=}"; shift ;;
    --preserved-accounts) PRESERVED_ACCOUNTS="${2:-}"; shift 2 ;;
    --preserved-accounts=*) PRESERVED_ACCOUNTS="${1#*=}"; shift ;;
    --cell-shadow-mode) CELL_SHADOW_MODE="${2:-}"; shift 2 ;;
    --cell-shadow-mode=*) CELL_SHADOW_MODE="${1#*=}"; shift ;;
    --node-bundle) NODE_BUNDLE="${2:-}"; shift 2 ;;
    --node-bundle=*) NODE_BUNDLE="${1#*=}"; shift ;;
    --node-bin) NODE_BIN="${2:-}"; shift 2 ;;
    --node-bin=*) NODE_BIN="${1#*=}"; shift ;;
    --rollback) ROLLBACK_DIR="${2:-}"; shift 2 ;;
    --rollback=*) ROLLBACK_DIR="${1#*=}"; shift ;;
    -h|--help) usage ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage ;;
  esac
done

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

compute_storage_manifest() {
  local dir="$1"
  local out_file="$2"
  : > "${out_file}"
  if [[ -f "${dir}/subnet-pointers.fressian" ]]; then
    (cd "${dir}" && sha256sum "subnet-pointers.fressian") >> "${out_file}"
  fi
  if [[ -d "${dir}/blobs" ]]; then
    (cd "${dir}" && find blobs -type f -printf '%P %s %i\n' | LC_ALL=C sort | sha256sum | sed 's/  -$/  blobs-inventory/') >> "${out_file}"
  fi
}

verify_storage_manifest_unchanged() {
  local pre_file="$1"
  local post_file="$2"
  if ! diff -u "${pre_file}" "${post_file}" >&2; then
    fail "Storage integrity violation: blobs/ or subnet-pointers.fressian changed during operation!"
  fi
}

extract_node_id_from_snapshot() {
  local base="$1"
  if [[ "${base}" =~ ^snapshot-([A-Za-z0-9._-]+)-epoch-[0-9]+\.(fressian|edn)$ ]]; then
    echo "${BASH_REMATCH[1]}"
  elif [[ "${base}" =~ ^snapshot-([A-Za-z0-9._-]+)\.(fressian|edn)$ ]]; then
    echo "${BASH_REMATCH[1]}"
  else
    echo ""
  fi
}

select_latest_gen1_snapshot() {
  local sdir="$1"
  local best_file=""
  local best_epoch=-1
  local f base ep
  shopt -s nullglob
  for f in "${sdir}"/snapshot-*-epoch-*.fressian "${sdir}"/snapshot-*-epoch-*.edn; do
    base="$(basename "${f}")"
    if [[ "${base}" =~ ^snapshot-[A-Za-z0-9._-]+-epoch-0*([0-9]+)\.(fressian|edn)$ ]]; then
      ep="${BASH_REMATCH[1]}"
      if (( 10#${ep} > best_epoch )) || { (( 10#${ep} == best_epoch )) && [[ "${f}" == *.fressian ]]; }; then
        best_epoch=$((10#${ep}))
        best_file="${f}"
      fi
    fi
  done
  if [[ -n "${best_file}" ]]; then
    shopt -u nullglob
    echo "${best_file}"
    return 0
  fi
  local fallback=("${sdir}"/snapshot-*.fressian "${sdir}"/snapshot-*.edn)
  shopt -u nullglob
  if [[ ${#fallback[@]} -eq 1 ]]; then
    echo "${fallback[0]}"
    return 0
  fi
  return 1
}

[[ -n "${STATE_DIR}" ]] || fail "--state-dir is required"
[[ -d "${STATE_DIR}" ]] || fail "State directory does not exist: ${STATE_DIR}"
STATE_SUBDIR="${STATE_DIR}/state"
[[ -d "${STATE_SUBDIR}" ]] || fail "State subdir does not exist: ${STATE_SUBDIR}"

TMP_PRE="$(mktemp)"
TMP_POST="$(mktemp)"
trap 'rm -f "${TMP_PRE}" "${TMP_POST}"' EXIT

TS="$(date -u +%Y%m%dT%H%M%SZ)"

# -----------------------------------------------------------------------------
# Mode 1: Deterministic <60s Rollback (`--rollback <backup-dir>`)
# -----------------------------------------------------------------------------
if [[ -n "${ROLLBACK_DIR}" ]]; then
  [[ -d "${ROLLBACK_DIR}" ]] || fail "Rollback backup directory does not exist: ${ROLLBACK_DIR}"
  shopt -s nullglob
  bk_snaps=("${ROLLBACK_DIR}"/snapshot-*)
  bk_floors=("${ROLLBACK_DIR}"/voted-floor-*)
  cur_gen2=("${STATE_SUBDIR}"/snapshot-* "${STATE_SUBDIR}"/voted-floor-*)
  shopt -u nullglob
  [[ ${#bk_snaps[@]} -gt 0 ]] || fail "No snapshot-* files found in rollback backup dir: ${ROLLBACK_DIR}"

  compute_storage_manifest "${STATE_DIR}" "${TMP_PRE}"

  GEN2_ARCHIVE_DIR=""
  if [[ ${#cur_gen2[@]} -gt 0 ]]; then
    GEN2_ARCHIVE_DIR="${STATE_DIR}/state-gen2-rolled-back-${TS}"
    mkdir -p "${GEN2_ARCHIVE_DIR}"
    chmod 0700 "${GEN2_ARCHIVE_DIR}"
    for f in "${cur_gen2[@]}"; do
      base="$(basename "${f}")"
      mv -f "${f}" "${GEN2_ARCHIVE_DIR}/${base}"
      chmod 0600 "${GEN2_ARCHIVE_DIR}/${base}"
    done
  fi

  for f in "${bk_snaps[@]}" "${bk_floors[@]}"; do
    base="$(basename "${f}")"
    tmp_dst="${STATE_SUBDIR}/.${base}.rollback.tmp.$$"
    cp -p "${f}" "${tmp_dst}"
    chmod 0600 "${tmp_dst}"
    mv -f "${tmp_dst}" "${STATE_SUBDIR}/${base}"
    chmod 0600 "${STATE_SUBDIR}/${base}"
  done

  compute_storage_manifest "${STATE_DIR}" "${TMP_POST}"
  verify_storage_manifest_unchanged "${TMP_PRE}" "${TMP_POST}"
  MANIFEST_SHA="$(sha256sum "${TMP_POST}" | awk '{print $1}')"

  printf '{"ok":true,"action":"rollback","restored_from":"%s","archived_gen2_dir":"%s","archived_gen2_files":%d,"restored_snapshots":%d,"restored_vote_floors":%d,"storage_manifest_sha256":"%s","hint":"Restart validator with --cell-shadow-mode=shadow-read-only"}\n' \
    "${ROLLBACK_DIR}" "${GEN2_ARCHIVE_DIR}" "${#cur_gen2[@]}" "${#bk_snaps[@]}" "${#bk_floors[@]}" "${MANIFEST_SHA}"
  exit 0
fi

# -----------------------------------------------------------------------------
# Mode 2: Forward Option B Storage-Preserving Genesis Reset
# -----------------------------------------------------------------------------
[[ -n "${RESET_POINTER}" && -s "${RESET_POINTER}" ]] || fail "--reset-pointer must point to a non-empty file"
[[ -n "${PRESERVED_ACCOUNTS}" && -s "${PRESERVED_ACCOUNTS}" ]] || fail "--preserved-accounts must point to a non-empty file"
[[ "${CELL_SHADOW_MODE}" == "active-cutover" || "${CELL_SHADOW_MODE}" == "genesis-reserved" ]] || \
  fail "--cell-shadow-mode must be active-cutover or genesis-reserved (got: ${CELL_SHADOW_MODE})"
[[ -n "${NODE_BIN}" && -x "${NODE_BIN}" ]] || fail "Executable node binary not found (set --node-bin or BITECHO_NODE_BIN)"
NODE_VER="$("${NODE_BIN}" --version 2>/dev/null || true)"
NODE_MAJOR="$(echo "${NODE_VER}" | sed -n -E 's/^v([0-9]+)\..*/\1/p')"
[[ -n "${NODE_MAJOR}" && "${NODE_MAJOR}" -ge 22 ]] || fail "Node.js >= 22 required (got: ${NODE_VER:-unknown})"
[[ -s "${NODE_BUNDLE}" ]] || fail "Full-node bundle missing or empty: ${NODE_BUNDLE}"

if [[ -z "${SNAPSHOT_FILE}" ]]; then
  SNAPSHOT_FILE="$(select_latest_gen1_snapshot "${STATE_SUBDIR}" || true)"
  [[ -n "${SNAPSHOT_FILE}" ]] || fail "Could not auto-select latest Gen-1 snapshot in ${STATE_SUBDIR}; pass --snapshot-file explicitly"
fi
[[ -s "${SNAPSHOT_FILE}" ]] || fail "Gen-1 snapshot file missing or empty: ${SNAPSHOT_FILE}"

if [[ -z "${NODE_ID}" ]]; then
  NODE_ID="$(extract_node_id_from_snapshot "$(basename "${SNAPSHOT_FILE}")")"
fi
[[ -n "${NODE_ID}" ]] || fail "Could not determine validator node-id from $(basename "${SNAPSHOT_FILE}"); pass --node-id explicitly"
OUT_SNAPSHOT="${STATE_SUBDIR}/snapshot-${NODE_ID}-epoch-000000000000.fressian"

# Pre-reset read-only storage integrity manifest (`blobs/` + `subnet-pointers.fressian`)
compute_storage_manifest "${STATE_DIR}" "${TMP_PRE}"

BACKUP_DIR="${STATE_DIR}/state-gen1-backup-${TS}"
mkdir -p "${BACKUP_DIR}"
chmod 0700 "${BACKUP_DIR}"

shopt -s nullglob
gen1_snaps=("${STATE_SUBDIR}"/snapshot-*)
gen1_floors=("${STATE_SUBDIR}"/voted-floor-*)
shopt -u nullglob
[[ ${#gen1_snaps[@]} -gt 0 ]] || fail "No snapshot-* files found in ${STATE_SUBDIR} to archive"

# Move (`mv -f`) ALL Gen-1 snapshot-* AND SC-4 voted-floor-* out of live `state/` (chmod 0600)
for f in "${gen1_snaps[@]}" "${gen1_floors[@]}"; do
  base="$(basename "${f}")"
  mv -f "${f}" "${BACKUP_DIR}/${base}"
  chmod 0600 "${BACKUP_DIR}/${base}"
done

ARCHIVED_SNAPSHOT="${BACKUP_DIR}/$(basename "${SNAPSHOT_FILE}")"
if [[ ! -s "${ARCHIVED_SNAPSHOT}" ]]; then
  # Explicit --snapshot-file outside STATE_SUBDIR
  cp -p "${SNAPSHOT_FILE}" "${ARCHIVED_SNAPSHOT}"
  chmod 0600 "${ARCHIVED_SNAPSHOT}"
fi
[[ -s "${ARCHIVED_SNAPSHOT}" ]] || fail "Archived Gen-1 snapshot missing: ${ARCHIVED_SNAPSHOT}"

# Run pure Option B snapshot transform -> strictly `snapshot-<nid>-epoch-000000000000.fressian`
set +e
RESET_JSON="$("${NODE_BIN}" "${NODE_BUNDLE}" genesis-reset \
  --in-snapshot "${ARCHIVED_SNAPSHOT}" \
  --reset-pointer "${RESET_POINTER}" \
  --preserved-accounts "${PRESERVED_ACCOUNTS}" \
  --out-snapshot "${OUT_SNAPSHOT}" \
  --cell-shadow-mode="${CELL_SHADOW_MODE}" 2>&1)"
RESET_RC=$?
set -e
if [[ "${RESET_RC}" -ne 0 ]]; then
  rm -f "${OUT_SNAPSHOT}"
  for f in "${gen1_snaps[@]}" "${gen1_floors[@]}"; do
    base="$(basename "${f}")"
    if [[ -f "${BACKUP_DIR}/${base}" ]]; then
      cp -p "${BACKUP_DIR}/${base}" "${STATE_SUBDIR}/${base}"
      chmod 0600 "${STATE_SUBDIR}/${base}"
    fi
  done
  fail "genesis-reset transform failed (exit=${RESET_RC}, all Gen-1 snapshots & voted-floors restored, backup=${BACKUP_DIR}): ${RESET_JSON}"
fi

chmod 0600 "${OUT_SNAPSHOT}"

# Assert live `state/` enters Gen-2 containing ONLY `snapshot-<nid>-epoch-000000000000.fressian`
shopt -s nullglob
live_snaps=("${STATE_SUBDIR}"/snapshot-*)
live_floors=("${STATE_SUBDIR}"/voted-floor-*)
shopt -u nullglob
[[ ${#live_snaps[@]} -eq 1 && "${live_snaps[0]}" == "${OUT_SNAPSHOT}" && ${#live_floors[@]} -eq 0 ]] || \
  fail "Post-reset state dir hygiene violation: expected only ${OUT_SNAPSHOT}, found snaps=${#live_snaps[@]} floors=${#live_floors[@]}"

# Post-reset storage integrity assertion (`blobs/` + `subnet-pointers.fressian` byte-identical)
compute_storage_manifest "${STATE_DIR}" "${TMP_POST}"
verify_storage_manifest_unchanged "${TMP_PRE}" "${TMP_POST}"
MANIFEST_SHA="$(sha256sum "${TMP_POST}" | awk '{print $1}')"

echo "backup_dir=${BACKUP_DIR}" >&2
echo "out_snapshot=${OUT_SNAPSHOT}" >&2
echo "storage_manifest_sha256=${MANIFEST_SHA}" >&2
echo "${RESET_JSON}"
