# INC-2026-12-28: JVM Snapshot Persistence Barrier No-Op (`C1`)

- **Incident ID:** `INC-2026-12-28-jvm-snapshot-barrier-noop`
- **Severity:** `sev-1` (latent consensus-durability hazard on JVM full-node target; **0/6 live devnet validators affected**)
- **Date:** 2026-12-28
- **Introduced By:** BIP-060 Wave 2B (`f2696019`)
- **Discovered By:** Gap Analysis #3 (`2026-12-28`), confirmed firsthand by Axiom (`3450`), Nexus (`3057`), Lumen (`1011`), and Vector (`2283`)
- **Affected Live Fleet:** **0/6 live devnet validators** (`ns1..ns3`, `node1..node3` all run the Node.js `bitecho-full-node.cjs` bundle and were verified actively writing fresh immutable epoch snapshots and `voted-floor-*.fressian` files to disk)
- **Remediation:** P0 `C1` Hotfix (`src/bitecho/shell/mesh.clj` + `test/bitecho/shell/mesh_test.clj`) + Ratchet v3 adoption

## 1. Summary

During BIP-060 Wave 2B (`f2696019`), `bitecho.snapshot.core/transition-writer` migrated its emitted write effect from legacy `{:effect :write-snapshot ...}` to canonical `{:fx/type :fx/persist :op :write-snapshot ...}`. While all other consumers (`full_node_main.cljs`, `node_main.cljs`, `shell/light_node.clj`, and `shell/infra.clj`) dispatched writer effects through `bitecho.shell.kernel-exec/exec-writer-effects!` or `exec-effects!`, `bitecho.shell.mesh/persist-snapshot-step!` retained a raw `{:keys [effect ...]}` destructure checking `(= :write-snapshot effect)`.

As a result, any JVM validator running `bitecho.shell.mesh/start-mesh-node!` (which supplies `:node-id` and `:state-dir` to `start-node`) would:
1. Evaluate `(= :write-snapshot nil)` -> `false`, skipping `save-epoch-snapshot!`.
2. Never feed `:write-succeeded` back into `snap/transition-writer`, leaving the writer permanently wedged in `:phase :writing`.
3. Silently return `{:ok? true}` to the `start-node` persist-before-send `ack-ch` barrier without writing any `snapshot-<node-id>-epoch-*.fressian` file to disk.
4. Additionally, the JVM mesh shell lacked atomic `voted-floor-<node-id>.fressian` persistence and boot-time merge parity with Node.js `full_node_main.cljs`.

## 2. Live Blast Radius Verification

- **0/6 live devnet validators affected:** All six devnet validators (`ns1.bitecho.org`, `ns2.bitecho.org`, `ns3.bitecho.org`, `node1`, `node2`, `node3`) execute the Node.js `bitecho-full-node.cjs` runtime, which dispatches snapshot writes via `kernel-exec/exec-writer-effects!` and persists `voted-floor-<node-id>.fressian` through `bitecho.shell.node/persist-durable-barrier!`.
- Live fleet inspection confirmed fresh immutable `snapshot-<node>-epoch-*.fressian` and `voted-floor-<node>.fressian` files actively updating on all 6 validators with zero consensus halt and zero equivocation risk.

## 3. Root Causes (Blameless Technical Analysis)

1. **Producer/Consumer Effect Schema Drift (`f2696019`):**
   - `bitecho.snapshot.core/start-write-transition` was migrated to canonical `{:fx/type :fx/persist :op :write-snapshot ...}` in BIP-060 Wave 2B, while `bitecho.shell.mesh/persist-snapshot-step!` still matched legacy `(= :write-snapshot effect)`.
2. **Fail-Open Effect Loop:**
   - The `reduce` loop in `persist-snapshot-step!` initialized its accumulator to `[st1 {:ok? true}]` and silently ignored non-matching effects instead of tracking whether a `:write-snapshot` effect actually executed and failing closed with a counted `:diagnose`.
3. **Test & Static-Gate Coverage Gaps:**
   - Existing R9 persist-before-send tests in `test/bitecho/shell/mesh_test.clj` called `start-node` without `:node-id` and `:state-dir`, exercising only the single-file `save-state-to-disk` fallback rather than the epoch-snapshot writer path.
   - Ratchet v2 checked static literal spelling (`{:effect :...}` counts) rather than proving end-to-end effect execution (`barrier-implies-durable`).

## 4. Remediation & Verification

1. **Canonical Effect Matching & Fail-Closed Barrier (`C1`):**
   - Updated `bitecho.shell.mesh/persist-snapshot-step!` to match canonical `{:fx/type :fx/persist :op :write-snapshot}`, feed `:write-succeeded`/`:write-failed` back to `snap/transition-writer`, emit counted `:fx/diagnose` on unrecognized or unexecuted effects, and fail closed with `{:ok? false :error :no-snapshot-effect-executed}` if no write executed.
   - Audited all other `snap/transition-writer` consumers across `src/` (`full_node_main.cljs`, `node_main.cljs`, `shell/light_node.clj`, `shell/infra.clj`); zero sibling bugs exist.
2. **JVM Voted-Floor Persistence & Boot-Load Parity:**
   - Wired atomic `voted-floor-<node-id>.fressian` persistence (`FileChannel.force(true)` + `0600` + `ATOMIC_MOVE` + parent-dir fsync via `bitecho.shell.jvm/write-atomic-fsync!`) into `bitecho.shell.mesh/start-node` and fail-closed boot loading + `bip048-rt/merge-voted-floor-into-state` into `start-mesh-node!`.
   - Delegated `save-state-to-disk` to `bitecho.shell.jvm/write-atomic-fsync!` for full `FileChannel.force(true)` + parent-dir fsync durability.
3. **`barrier-implies-durable` Model Test (`test/bitecho/shell/mesh_test.clj`):**
   - Added `prop-jvm-persist-snapshot-barrier-implies-durable` (`clojure.test.check` `defspec`), verified RED against the buggy code before GREEN, asserting that `{:ok? true}` from the persist barrier implies readable `snapshot-<node-id>-epoch-*.fressian` and monotonically unioned `voted-floor-<node-id>.fressian` on disk across consecutive epochs, and that unrecognized snapshot effects fail closed.
4. **Structural Prevention:**
   - Ratchet v3 adoption to pair static effect-schema hygiene with behavioral `barrier-implies-durable` invariants.
