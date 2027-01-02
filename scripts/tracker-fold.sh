#!/usr/bin/env bash
set -euo pipefail

# Canonical BitEcho network tracker steward fold & Datalog query runner.
# Retires ad-hoc fold-tracker.py onto pure .cljc bitecho.plugin.tracker,
# strictly pinned to plans/tracker.edn and plans/tracker.md (Axiom seq 1754).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! command -v clojure >/dev/null 2>&1; then
  echo "ERROR: clojure CLI not found on PATH" >&2
  exit 1
fi

if [[ ! -f "${ROOT_DIR}/deps.edn" ]]; then
  echo "ERROR: deps.edn not found in ${ROOT_DIR}" >&2
  exit 1
fi

for arg in "$@"; do
  if [[ "$arg" == "--publish" ]]; then
    if ! command -v node >/dev/null 2>&1; then
      echo "ERROR: --publish requires node on PATH" >&2
      exit 1
    fi
  fi
done

cd "${ROOT_DIR}"
exec clojure -M -m bitecho.plugin.tracker-fold "$@"
