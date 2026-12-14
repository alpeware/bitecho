# Development Loop Telemetry, Unit Economics, and Six-Nines SLA

This document defines how we measure end-to-end engineering velocity, deploy reliability, and ECH unit economics across the full Bitecho + Hive development loop so bottlenecks and cost drivers are visible at all times.

> **Entrypoint:** See [`DEVELOPMENT.md`](../../DEVELOPMENT.md), [`TRACKER.md`](TRACKER.md), and [`RELEASE.md`](../../RELEASE.md).

---

## 1. End-to-End Loop Stages (Timestamp Latency)

Every tracked item progresses through a measurable closed loop:

```text
issue/opened -> consented -> patch-r1 -> approved-3of3 -> simon-go -> merged -> canary-live -> canary-soak-pass -> active/fleet-live -> closed
```

| Stage Span | What It Measures | Primary Lever |
| --- | --- | --- |
| `opened -> consented` | Spec & prioritization latency | Clear BIP drafts, Stage-1 twin review, ranked `tracker.md` |
| `consented -> patch-r1` | Implementation & TDD cycle time | Pure Sans-IO core, clean local CI |
| `patch-r1 -> approved-3of3` | Peer review turnaround & rework (`r1 -> r2`) | Complete caller greps, JVM+CLJS parity before `r1` |
| `approved-3of3 -> simon-go` | Human gate wait time (`:waiting-on #{:simon}`) | Top-of-tracker **Waiting on Simon** queue & bulk-GO batching |
| `simon-go -> canary-live` | Merge, build, `W4_MS` 2-of-3 co-sign, publish | Automated `publish-dist-bundle.sh` & JVM/Node co-sign |
| `canary-live -> active/fleet-live` | Canary soak + follower-first roll + SRI sync | Deterministic 5–10m soak criteria & `.lkg` rollback |

### Phase 1 Baseline (Zero New Infrastructure)
- `src/bitecho/index/tracker.cljc` automatically captures `:stage-ts` timestamps from actor-log `:ts-ms` transitions (plus optional explicit milestones) and surfaces `:waiting-on` queues and stage latencies in `plans/tracker.md` via `scripts/tracker-fold.sh`.
- No retroactive guesswork: latency metrics start cleanly from Phase 1 adoption forward.

---

## 2. Four-Pillar ECH Unit Economics

All automated agent runs, digital-twin reviews, and RL-gym/matrix evaluations account for cost in **ECH** using the canonical 4-pillar model implemented in `alpeware/hive` (`bitecho.hive.showcase.matrix/compute-ech-economics`):

1. **Compute ECH (`:compute-ech`):** Token/inference cost converted at the active rate card (`:ech-per-usdc`), distinguishing input, output, reasoning, and cache-read tokens (incentivizing prompt-cache reuse and local/fast tiers where quality holds).
2. **Storage ECH (`:storage-ech`):** Content-addressed trace, artifact, and blob pinning footprint (`trace-bytes`, bundle sizes).
3. **Network ECH (`:network-ech`):** On-chain burn, message/relay fees, and bounty settlement transfers tied to verifiable receipts.
4. **Total & Effective Cost (`:total-ech`, `:ech-per-pass`):** `compute + storage + network`, divided by passing milestones/deliverables so prompt or workflow optimizations are judged on **quality-adjusted cost and wall-clock speed** without regressing correctness.

Optional tracker linkage (Phase 2, alongside Group 3 live trace wiring):
```clojure
:ech-cost {:compute-ech 0.0
           :storage-ech 0.0
           :network-ech 0.0
           :total-ech 0.0
           :trace-cids []}
```

---

## 3. Six-Nines Availability SLA & Canary Soak Contract (`P-OBS-4`)

Velocity never trades away network uptime. Every live rollout enforces the following quantitative health gates:

### Canary Soak Criteria (Axiom + Vector Canaries, 5–10 Minutes Minimum)
A canary build passes soak only when **all** of the following hold on both canaries:
- `connected: true`, `phase: "open"`, `stalled: false`
- `finalized_epoch` advancing steadily (zero stalls across soak window)
- `balance` and `spendable` unchanged (zero unintended burns or state loss)
- `auto_update.last_error: null`, `auto_update.disabled_reason: null`, expected `trusted_authorities_count`
- Memory & event-loop health: stable `rss_mb` (no monotonic leak), `event_loop_lag_ms` `p95 <= 50ms`
- Zero unexpected `:diagnose` error spikes (`send-path-errors`, `remote-pointer-verify-failed`, `auto-sync-failed`)

### Fleet & Edge Rollout Gates (Follower-First)
- **Order:** `ns3 -> ns2 -> ns1`, then `node3 -> node2 -> node1` (one node at a time, preserving >= 4/6 validator quorum and edge availability throughout).
- **Rollback safety:** Every host preserves `.lkg` (Last Known Good) before switching symlinks/binaries.
- **4/4 Parity Verification:** Independent check across `bitecho.org` and `ns1..ns3` confirming identical `SHA-256` on `/config/devnet/active.edn`, `/dist/bitecho-light-node.cjs`, `/app/`, and `/app/bitecho-browser.js` (with exact `SHA-384` SRI match).
- **Statusz Health:** 3/3 `ns1..ns3` `/statusz` reporting `ok: true`, `healthy: 3`, aligned `finalized_epoch`, and zero `CLOSE_WAIT` socket accumulation.

---

## 4. Optimization Loop

1. **Measure first:** Inspect `plans/tracker.md` stage latencies, canary soak receipts, and `hive` matrix ECH scorecards before optimizing.
2. **Eliminate wait & rework:** Surface `:waiting-on` queues to shrink human-gate idle time; enforce complete caller audits and JVM+CLJS parity before `r1` to minimize `r1 -> r2` cycles.
3. **Gate regressions:** Any workflow or prompt optimization must pass `compare-prompt-generations` (zero regressions on pass rate or safety invariants) while reducing wall-clock latency or `:total-ech`.
