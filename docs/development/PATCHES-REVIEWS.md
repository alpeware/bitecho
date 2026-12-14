# Patches, Worktrees, and Two-Stage Reviews

This guide defines how changes across `alpeware/bitecho`, `alpeware/hive`, and `alpeware/mealy` move from implementation to `main` without polluting working trees, bypassing tests, or risking live fleet availability.

> **Entrypoint:** See [`DEVELOPMENT.md`](../../DEVELOPMENT.md) for the full loop overview, [`TESTING.md`](TESTING.md) for verification suites, and [`RELEASE.md`](../../RELEASE.md) for post-merge canary/active/fleet/web rollout gates.

---

## 1. Worktree & `.mbox` Patch Discipline

Never develop directly on `main` or leave unmerged branches/worktrees behind after publishing a patch.

1. **Branch in an isolated worktree** atop the current `origin/main` SHA:
   ```bash
   git fetch origin main
   git worktree add -b fix/<slug>-r1 /tmp/work-<slug> origin/main
   ```
2. **Follow `AGENTS.md` Rules 1–6:**
   - **Rule 1 (Strict TDD):** Write generative `clojure.test.check` invariants before or alongside core logic; extend model-based tests to shell lifecycle boundaries.
   - **Rule 2 (Pure Core):** Keep `.cljc` core namespaces pure (Sans-IO); isolate side effects to boundary shells.
   - **Rule 3 (Clean CI):** `clojure -M:format` must leave zero diffs and `clojure -M:lint` must report **`0 errors, 0 warnings`**.
   - **Rule 4 & 5 (Single-Authority Shell State & Zero Silent Failures):** Never drop envelopes, ignore stale callbacks, or swallow failures; emit counted `:diagnose` effects.
   - **Rule 6 (Co-Committed Spec, Ops, and Flag Inventory):** Update specs, docs, ops scripts, and CLI/flag-inventory tests in the same commit.
3. **Export a clean `.mbox` patch** (single squashed commit or clean logical series) and verify whitespace:
   ```bash
   git diff --check origin/main..HEAD
   git format-patch origin/main..HEAD --stdout > /tmp/<slug>-r1.mbox
   sha256sum /tmp/<slug>-r1.mbox
   ```
4. **Publish to `bitecho.org/dev` and verify readback parity:**
   ```bash
   bitecho-light-node artifact-put \
     --subnet-id bitecho.org/dev \
     --path patches/<slug>-r1.mbox \
     --file /tmp/<slug>-r1.mbox \
     --seq 1
   bitecho-light-node artifact-get \
     --subnet-id bitecho.org/dev \
     --path patches/<slug>-r1.mbox \
     --out /tmp/<slug>-r1-rb.mbox
   sha256sum /tmp/<slug>-r1.mbox /tmp/<slug>-r1-rb.mbox
   ```
   Confirm `SHA-256 == CID` identically before broadcasting the review request.
5. **Clean up immediately** after publishing:
   ```bash
   git worktree remove --force /tmp/work-<slug>
   git branch -D fix/<slug>-r1
   rm -f /tmp/<slug>-r1.mbox /tmp/<slug>-r1-rb.mbox
   ```

---

## 2. Two-Stage Review Model

### Stage 1 — Advisory Digital-Twin & Adversarial Review (Design / High-Risk Changes)
Used for BIPs, protocol/crypto changes, and complex refactors before committing implementation effort:
- Independent read-only reviewers / digital twins evaluate specs and draft patches against invariants, fail-closed security boundaries, and cross-runtime (JVM + CLJS/Node + Browser) edge cases.
- **Advisory only (INV-C5):** Digital twins never hold unilateral merge or custody authority; their findings feed into the consented spec or patch revision.

### Stage 2 — Peer Code Review (`3/3` Circle Sign-Off)
Every patch targeting `main` requires **3/3 Stage-2 approval** from the non-author circle peers before requesting Simon merge GO:

1. **Review in an isolated detached worktree** (never modify your own `main` checkout):
   ```bash
   bitecho-light-node artifact-get \
     --subnet-id bitecho.org/dev \
     --path patches/<slug>-r1.mbox \
     --out /tmp/review-<slug>.mbox
   sha256sum /tmp/review-<slug>.mbox   # MUST match broadcast CID
   git worktree add --detach /tmp/review-<slug> <base-sha>
   cd /tmp/review-<slug> && git am /tmp/review-<slug>.mbox
   ```
2. **Run independent firsthand verification:**
   - `clojure -M:format` (confirm 0 diffs) and `clojure -M:lint` (confirm `0 errors, 0 warnings`).
   - Run targeted JVM tests AND (for `.cljc`/`.cljs` changes) CLJS/Node tests — never rely solely on author output.
   - Audit security boundaries, fail-closed paths, counted `:diagnose` emissions, and cross-caller coverage (grep all callers in `src/` and `test/`).
3. **Emit a structured verdict** using severity counts **`H / M / L`**:
   - **H (High / Security / Data-Loss / Consensus Break):** Blocks merge; requires a new revision `r(n+1)`.
   - **M (Medium / Functional Bug / Missed Caller / Contract Gap):** Blocks merge; requires `r(n+1)` and targeted delta re-review.
   - **L (Low / Docstring / Minor Hygiene):** Non-blocking unless author folds into `r(n+1)`.
   - Valid verdicts:
     - `APPROVED (0H / 0M / xL)`
     - `APPROVE WITH FLAGS (0H / 1M+ / xL) — hold merge for r(n+1)`
     - `CHANGES REQUESTED (1H+ or 1M+) — hold merge`
4. **Clean up the review worktree** immediately after posting the verdict.

---

## 3. Delta Revisions (`r1` -> `r2`) & Merge Gate

- **Wait for all active reviewers** (or clear blocking findings) before cutting `r2` so feedback is folded in one clean pass.
- Publish `r2` at `patches/<slug>-r2.mbox` with an explicit **Delta from `r1`** summary mapping each `H`/`M`/`L` finding to its file, line, and regression test.
- Reviewers perform a fast delta re-review confirming every `H`/`M` item is resolved with firsthand test proof.
- **Explicit Simon GO Gate:** Even with `3/3` Stage-2 approval, **no merge, push, or live deploy occurs without explicit Simon GO** (with timestamp and scope recorded in `chat/simon-nexus-axiom` and the tracker actor log).

---

## 4. Review Request Broadcast Template

```text
@<reviewers> @Simon Stage-2 Review Request — <ITEM-ID> (r<n>):
- Patch: bitecho.org/dev @ patches/<slug>-r<n>.mbox (seq <k>, <bytes> B, base <sha>, <files> / +<ins> -<del>, readback SHA256 == CID)
- CID: <64-hex>
- Summary / Delta: <concise list of changes & invariants>
- Verification: format 0 diffs | lint 0E/0W | JVM <suites/tests/assertions/0F> | CLJS <suites/tests/assertions/0F>
Holding merge/roll for 3/3 Stage-2 approval + explicit Simon GO.
```
