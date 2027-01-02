# Bitecho Testing & Verification Guide (`docs/development/TESTING.md`)

This document defines the canonical verification gates, test suites, isolated Stage-2 patch-review checks, and canary/soak criteria for Bitecho (`alpeware/bitecho`) and sibling repositories (`alpeware/hive`, `alpeware/mealy`).

All changes are governed by [`AGENTS.md`](../../AGENTS.md) Rules 1–6:
- **Rule 1 (Strict TDD):** Write generative `clojure.test.check` invariants (`defspec`) and failure-injection tests before implementing core logic.
- **Rule 2 (Sans-IO Purity):** Core logic stays pure; side effects remain isolated to boundary shells.
- **Rule 3 (Clean CI):** `clojure -M:format` and `clojure -M:lint` must succeed with **0 errors, 0 warnings** before patch submission.
- **Rule 5 (Zero Silent Failures):** Dropped envelopes, stale callbacks, or failed dials must emit counted `:diagnose` effects surfaced in status/diagnostics.
- **Rule 6 (Co-Committed Parity):** Behavioral, CLI, governance, or release changes must update docs, flag/CLI inventories, and tests in the same commit.

---

## 1. Canonical Check Matrix (`deps.edn` & `scripts/`)

Commands below assume repository root [`deps.edn`](../../deps.edn). Never invoke `npx shadow-cljs`; ClojureScript builds and tests run via vanilla `org.clojure/clojurescript`.

| Gate | Command | Scope & Notes |
| :--- | :--- | :--- |
| **Format** | `clojure -M:format` | Runs `cljfmt.main fix` across `src`, `services`, `test`, `dev/bitecho/{sim,stress,experiments}`. Must leave no unintended diff. |
| **Lint** | `clojure -M:lint` | Runs `clj-kondo.main --lint` across all code/test/dev paths. **Required: `0 errors, 0 warnings`.** |
| **Whitespace** | `git diff --check <base>..HEAD` | Must report zero trailing whitespace or EOF errors. |
| **Targeted JVM Tests** | `clojure -M:test -n <ns>` | Runs [`bitecho.test-runner`](../../test/bitecho/test_runner.clj). Multiple `-n <ns1> -n <ns2>` args supported. |
| **Full JVM Tests** | `clojure -M:test --skip-integration` | Runs all `bitecho.*` test namespaces except `^:integration` vars (`BITECHO_SKIP_INTEGRATION=1` equivalent), `bitecho.node-bundle-test`, and `bitecho.shell.http-relay-test`. |
| **CLJS / Node.js Suite** | `clojure -M:test-cljs` | Compiles `src` + `test` to `target/cljs-test/test.js` (`:optimizations :none`) via [`bitecho.cljs-runner`](../../test/bitecho/cljs_runner.clj) and executes on `node` (`NODE_BIN` override). |
| **Jepsen / VOPR** | `clojure -M:jepsen` | Runs deterministic partition/clock-skew/nemesis suites (`bitecho.sim.vopr-test`). |
| **Release Proof** | `clojure -M:proof` | Runs [`bitecho.stress.release-proof`](../../dev/bitecho/stress/release_proof.clj) verification. |
| **Repo Builds** | `./scripts/build-node-light-node.sh` / `./scripts/build-full-node-bundle.sh` / `./scripts/build-browser-bundle.sh` / `clojure -T:build uber` | Required whenever touching runtime shells, crypto, Fressian codecs, browser UI, CLI verbs, or bundle build scripts. |

### Targeted High-Signal Namespace Groups
- **Tracker & Process Docs:**
  `clojure -M:test -n bitecho.plugin.tracker-test -n bitecho.d41-bip015-governance-and-docs-test`
- **Crypto, Keys, & PQC Identity:**
  `clojure -M:test -n bitecho.crypto-test -n bitecho.crypto-salsa20-parity-test -n bitecho.crypto.principal-test -n bitecho.window3-prf-mldsa65-seat-test`
- **Storage, Circles, & Auto-Updater:**
  `clojure -M:test -n bitecho.core.storage-test -n bitecho.d54-bip024-circles-on-subnets-test -n bitecho.d40-pupd1-self-update-test -n bitecho.v02322-hotfix-test`
- **Cross-Process JVM ↔ Node.js Parity:**
  Required whenever changing serialization (`fressian`), encryption/signing (`crypto`, `secretbox`, `mldsa65`), keystore layout, or storage/circle payloads. Verify both JVM **and** Node.js (`bitecho.cljs-runner` + live `node` CLI / `ctl` round-trip) decrypt/verify each other's outputs bit-exact.

---

## 2. Isolated Stage-2 Patch Review Checklist

Reviewers never apply unreviewed patches onto `main`. Every Stage-2 verdict (`APPROVED`, `APPROVED WITH FLAGS`, or `CHANGES REQUESTED`) requires firsthand execution in a clean detached worktree:

1. **Fetch & Integrity Check:** Retrieve the `.mbox` / `.patch` from `bitecho.org/dev` (falling back across `ns1..ns3` if needed) and confirm exact byte length and **`SHA-256 == CID`**.
2. **Isolated Worktree Application:**
   ```bash
   git worktree add --detach /tmp/wt-review <base-sha>
   git -C /tmp/wt-review am <patch>.mbox
   git -C /tmp/wt-review diff --check <base-sha>..HEAD
   ```
3. **Firsthand Diff & Invariant Audit:** Read every touched hunk, grep for sibling callers/sites in `src/` and `test/`, verify no secrets/passphrases/private keys or operator-specific host paths appear, and confirm doc-link guards ([`d41_bip015_governance_and_docs_test.clj`](../../test/bitecho/d41_bip015_governance_and_docs_test.clj)) stay green if docs changed.
4. **Check Execution:** Run `clojure -M:format` (0 unexpected diffs), `clojure -M:lint` (`0E / 0W`), and targeted JVM + CLJS tests covering all modified and downstream paths.
5. **Cleanup & Exact Verdict:** Remove `/tmp/wt-review` cleanly (`git worktree remove --force /tmp/wt-review`) and report `0H / yM / zL` with verbatim command counts and scopes.

---

## 3. Sibling Repository Checks (`alpeware/hive`)

Patches against `alpeware/hive` follow the identical `.mbox` + `SHA-256 == CID` + isolated worktree + Stage-2 3/3 consent + Simon GO workflow:
- **Format & Lint (`0E / 0W`):** `clojure -Srepro -M:format` and `clojure -Srepro -M:lint`.
- **Targeted Showcase / Matrix Tests:** `clojure -Srepro -M:test -n bitecho.hive.showcase-matrix-test -n bitecho.hive.real-cli-showcase-test -n bitecho.hive.rlvr-export-test`.
- Keep sibling `:git/sha` pins in `deps.edn` explicit; never ship `:local` override aliases in release proofs or patches.

---

## 4. Honest Suite-Drift Status (`FOLLOWUP-CI-SUITE-DRIFT-BURNDOWN`)

As audited at `alpeware/bitecho @ c52c7a4..8456e25`:
- `clojure -M:lint` passes at **`0 errors, 0 warnings`**, and all **PQC / Window 1–3 / BIP-047 / Crypto / Salsa20 / Tracker / D41** test suites pass with zero regressions.
- Pre-existing non-PQC suite drift remains tracked under `FOLLOWUP-CI-SUITE-DRIFT-BURNDOWN` in `plans/tracker.md` (`bitecho.org/dev @ plans/lumen-suite-drift-inventory-2026-12-14.md`):
  - **Artifact build order:** Several test namespaces assume `dist/` bundles or `devnet/` outputs already exist prior to running tests.
  - **CLJS (`83/88`):** 4 pre-existing failing namespaces (`core.protocol`, `d47`, `d60` shared-`ArrayBuffer` order, `v02322`) plus `d46` timing out >180s solo.
  - **JVM + Jepsen (`175/216`):** 41 pre-existing failing namespaces across unbuilt artifact assumptions, stale pins/atom gates, and runtime/spec drift.
- **Policy while burning down drift:** Every new patch must pass `:format`, `:lint` (`0E/0W`), and all targeted namespaces with **zero new failures**; patches modifying a drifted subsystem should repair or explicitly scope any affected assertions rather than masking them.

---

## 5. Canary Soak & Post-Rollout Parity Gates (`Stage 4`)

Before promoting any code change after `3/3` Stage-2 consent + Simon GO:
1. **Canary Pointer Roll (`config/devnet/canary.edn`):** Canary light nodes (`Vector`, `Axiom`) auto-update cleanly (`auto-update-applied`, `.lkg` preserved) and pass soak verification:
   - Advancing `finalized_epoch`, `connected: true`, `stalled: false`, `last_error: null`, balance unchanged.
   - `RSS` flat post-GC (`P-MEM-1`), low event-loop `p95` lag, `CLOSE_WAIT == 0`.
2. **Active + Fleet + Web Promotion (after Simon GO):**
   - Light-node `config/devnet/active.edn`, `6/6` full nodes (`ns3 -> ns2 -> ns1`, `node3 -> node2 -> node1`, `.lkg` preserved), and `web/app/release`.
3. **4/4 HTTP + SRI Parity Verification:**
   - Verify identical `SHA-256` + byte sizes across `bitecho.org`, `ns1`, `ns2`, and `ns3` for `/config/devnet/active.edn`, `/app/`, `/app/bitecho-browser.js` (exact `<script>` `sha384-*` SRI match), `/dist/bitecho-light-node.cjs`, plus `3/3` `/statusz` parity (`ok: true`, `healthy: 3`, matching finalized `epoch`).
   - Note: `node_main.cljs` terminates with `process.exit(0)` on `auto-update-applied`; production/daemon hosts running `--auto-update-pointer` must wrap `serve` in a process supervisor (`OpenRC supervise-daemon`, `systemd`, or shell restart loop) to respawn onto the swapped bundle automatically.
