#!/usr/bin/env bash
set -euo pipefail

# Canonical deterministic classpath builder for reproducible ClojureScript builds.
# 1. Resolves classpath via `clojure -Spath "$@"`.
# 2. Sorts entries using a host- and coordinate-independent canonical key
#    (project-local dirs -> library dirs -> .m2/repository JARs).
# 3. Packs external directory entries (e.g. ~/.gitlibs/... or ../<lib>/src) into
#    deterministic sorted JARs under `target/cp-jars/` (entries sorted by path,
#    fixed timestamp 1980-01-01) so filesystem readdir() order, mtimes, $HOME,
#    and :git/url vs :local/root can NEVER alter ClojureScript analysis or
#    macroexpansion gensym order across machines.

RAW_CP="$(clojure -Spath "$@")"
if [[ -z "${RAW_CP}" ]]; then
  echo "FATAL: clojure -Spath returned empty classpath" >&2
  exit 1
fi

python3 - "${RAW_CP}" << 'PYEOF'
import os, re, sys, zipfile

raw = sys.argv[1]
entries = [e for e in raw.split(":") if e]

def canonical_key(entry: str) -> str:
    if not os.path.isabs(entry) and not entry.startswith(".."):
        return f"00:{entry}"
    m_m2 = re.search(r"/\.m2/repository/(.+)$", entry)
    if m_m2:
        return f"02:{m_m2.group(1)}"
    m_git = re.search(r"/\.gitlibs/libs/[^/]+/([^/]+)/[^/]+/(.+)$", entry)
    if m_git:
        return f"01:{m_git.group(1)}/{m_git.group(2)}"
    m_rel = re.match(r"^(?:\.\./)+([^/]+)/(.+)$", entry)
    if m_rel:
        return f"01:{m_rel.group(1)}/{m_rel.group(2)}"
    m_abs_src = re.search(r"/([^/]+)/(src|resources)$", entry)
    if m_abs_src:
        return f"01:{m_abs_src.group(1)}/{m_abs_src.group(2)}"
    return f"03:{entry}"

seen = set()
unique = []
for e in entries:
    if e not in seen:
        seen.add(e)
        unique.append(e)

unique.sort(key=lambda e: (canonical_key(e), e))

jar_dir = "target/cp-jars"
os.makedirs(jar_dir, exist_ok=True)

def pack_dir_to_deterministic_jar(src_dir: str, key: str) -> str:
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", key) + ".jar"
    jar_path = os.path.join(jar_dir, safe_name)
    files = []
    for root, dirs, fnames in os.walk(src_dir):
        dirs.sort()
        fnames.sort()
        for fn in fnames:
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, src_dir).replace(os.sep, "/")
            files.append((rel, full))
    files.sort(key=lambda x: x[0])
    with zipfile.ZipFile(jar_path, "w", compression=zipfile.ZIP_STORED) as zf:
        for rel, full in files:
            zi = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
            zi.external_attr = 0o644 << 16
            with open(full, "rb") as f:
                zf.writestr(zi, f.read())
    return jar_path

out_entries = []
for e in unique:
    k = canonical_key(e)
    if k.startswith("01:") and os.path.isdir(e):
        out_entries.append(pack_dir_to_deterministic_jar(e, k))
    else:
        out_entries.append(e)

sys.stdout.write(":".join(out_entries))
PYEOF
