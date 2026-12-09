# BIP-043 Wave 1: Zero-GitHub `repo-manifest`, `repo-fetch`, `GLEP 74` & `Option A` Monorepo

This runbook documents the Wave 1 primitives (`bitecho.core.bip043`, `bitecho.shell.repo-fetch`, `scripts/repo-fetch.sh`, `scripts/repo-publish.sh`) that replace HTTP Dumb Git `rsync` and central feature branches with Bitecho CAS snapshots and `main` + signed `.mbox` patches.

---

## 1. Strict `main` + `.mbox` Patch Loop (`§4.1`)

- Central `bitecho.org` and GitHub mirrors host **only** `refs/heads/main` and `refs/tags/verified` (no long-lived central feature branches).
- Local work uses ephemeral detached worktrees/branches off `origin/main` with **2-commit Strict TDD (`RED -> GREEN`)**:
  ```bash
  git format-patch --base=auto -2 -o /tmp/patches
  ```
- Revisions (`v2`, `v3`) include `git range-diff v1..v2` summaries. Consented `.mbox` series land cleanly via `git am` with recorded `Reviewed-by:` / `Tested-by:` / `Consent-by:` trailers before advancing `repo/<name>/verified`.

---

## 2. Canonical `repo-manifest` & Dual Artifacts (`§3.2`, `§7`)

Every verified snapshot publishes both a `:git-bundle-v2` packfile chain and a deterministic `.tar.gz` + sorted `GLEP 74` manifest (`DATA <path> <size-bytes> SHA256 <64-hex>`), signed by quorum Ed25519 keys (`2-of-3`).

- Schema validator (`bitecho.core.bip043/validate-repo-manifest`) supports `:git-bundle-v2` and `:bitecho-git-v1`, rejecting malformed/missing fields fail-closed while preserving forward-compatible keys (`:deps-manifest-cid`, `:root-tree-cid`).
- Synthetic `:bitecho-git-v1` manifests route identically through schema/quorum discovery and fail explicitly at bundle extraction with `:unsupported-storage-format-backend` until native `clj-git` lands.

---

## 3. Full-Chain `repo-fetch` & Snapshot Publishing (`§3.3`)

Publish snapshot artifacts (incremental or full `git bundle` + `.tar.gz` + `GLEP 74` manifest + quorum-signed `repo-manifest.edn`) into local/relay CAS via repeated signer pairs or `--signers-edn`:
```bash
./scripts/repo-publish.sh --repo-dir . --repo-name bitecho --cas-dir ~/.cache/bitecho/cas \
  --owner-pubkey <pk1-hex> --privkey-hex <sk1-hex> \
  --owner-pubkey <pk2-hex> --privkey-hex <sk2-hex>
# Or via an EDN signers file ([{:pubkey "..." :privkey-hex "..."} ...]):
./scripts/repo-publish.sh --repo-dir . --repo-name bitecho --cas-dir ~/.cache/bitecho/cas \
  --signers-edn /path/to/signers.edn
```

Fetch & verify a repository snapshot (verifying quorum `:sigs`, walking the full `:base-bundle-cid` chain `root -> ... -> tip`, verifying every intermediate SHA-256 CID, hydrating bare mirror `~/.cache/bitecho/git/<name>.git`, and verifying `GLEP 74` working-tree parity):
```bash
./scripts/repo-fetch.sh --manifest-cid <64-hex-cid> --cas-dir ~/.cache/bitecho/cas \
  --cache-dir ~/.cache/bitecho/git --trusted-owners <pk1,pk2,pk3> --quorum 2
```

---

## 4. `Option A` Monorepo Cutover & Rollback Checklist (`§3.1`)

1. Preserve full history into `projects/{bitecho,mealy,hive}` via `git filter-repo` / subtree import while keeping foundational libraries (`clj-fressian`, `clj-datachannel`, `clj-datalog`, `clj-einsum`) independent (`repo/<lib>/verified`).
2. Run per-subproject CI gates (`cljfmt`, `clj-kondo`, JVM/CLJS test runners).
3. Maintain dual-mirror read-only SHA tags until downstream `deps.edn` pins migrate to `:deps/root`.
4. **Rollback:** Keep pre-cutover `.lkg` `repo/<name>/verified` CIDs pinned; `bitecho.core.bip043/plan-option-a-rollback` produces monotonic `seq N -> N+1` revert pointers without rewriting history.
