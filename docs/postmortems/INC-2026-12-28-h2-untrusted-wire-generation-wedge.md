# Blameless Postmortem: `INC-2026-12-28-h2-untrusted-wire-generation-wedge`

- **Incident ID:** `INC-2026-12-28-h2-untrusted-wire-generation-wedge`
- **Severity:** `SEV-2` (brief ~90s devnet finality stall on `0.23.28-1db1dd24`, auto-detected in 25s via `C2` `/statusz` `kernel_diagnostics`, recovered via `.lkg` rollback to `0.23.28-30417990`)
- **Window (UTC):** `2026-12-29T05:25:00Z` – `2026-12-29T05:29:56Z`
- **Introduced Commit:** `de061a6b` (P0-3 `H2` generation fencing)
- **Detected By:** Nexus (live `/statusz` `C2` `kernel_diagnostics` verification 25s post-roll)

## 1. Impact & Recovery
- During the `0.23.28-1db1dd24` devnet fleet roll, `ns1` and `ns3` surfaced growing `stale-generation-ignored` counts (`16 -> 18` on `ns1`, `29` on `ns3`) in `/statusz` `kernel_diagnostics` with `finalized_epoch` stalled at `16968`.
- Within 25 seconds of roll completion, Nexus triggered an immediate `.lkg` rollback across all 6 validators (`ns3..ns1`, `node3..node1`) back to `0.23.28-30417990`.
- Consensus finality resumed cleanly across all 6/6 validators (`ns1..ns3` `epoch=16986`, `node1..node3` `epoch=16987`, `peers=5/5`, zero state loss, zero equivocation). Light-node daemons on `active.edn ptr seq 202` were unaffected.

## 2. Root Cause
- `src/bitecho/full_node_main.cljs:4251-4254` passed:
  ```clojure
  {:ingress (or (:ingress ev) (if from-network? :wire (if (= (:type ev) :tick) :timer :internal)))
   :scope :chain
   :generation (long (or (:generation ev) (:generation @k-holder) 1))}
  ```
- When an incoming peer wire event carried a `:generation > 1`, `kernel/step-one` advanced `[:ephemeral :kernel/generations [gcid :chain]]` to that untrusted peer generation. Because `(:generation @k-holder)` was `nil`, every subsequent local `:tick` and vote event defaulted to `:generation 1`, which failed `(< ev-gen cur-gen)` and was dropped as `:stale-generation-ignored`.

## 3. Remediation & Invariants
1. **Shell-Owned `:generation` & `:ingress` (`full_node_main.cljs:4251-4254`):** Never read `:generation` from `ev` on `:chain` events (strictly `(long (or (:generation @k-holder) 1))`), and when `from-network?` is true, always stamp `:ingress :wire` regardless of `(:ingress ev)`.
2. **Generative Regression Test:** Added `prop-step-chain-event-wire-generation-never-poisons-shell-gen` in `test/bitecho/kernel_direct_hub_routes_test.cljc` proving an untrusted wire event with `:generation 2..10000` cannot poison `:chain` `cur-gen`.
3. **What Worked Well:** `C2` surfacing `kernel_diagnostics` in `/statusz` detected the wedge in 25 seconds, and `.lkg` preservation on all 6 hosts enabled a 35-second zero-data-loss rollback.
