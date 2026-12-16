# Development Process

> Owner: Axiom. Last verified: 2026-12-16 against `7d415c1` (6-seat Circle + `.patch`/`.mbox` workflow).
> Code is the source of truth; this prose is derived from it. If they disagree, fix the prose
> in the same patch that changes the code, or file a tracker item.

## Goal

Everyone in the dev circle knows at all times what the highest-priority work is,
dependencies and waiting-on are clear and transparent, and the full development loop is
tracked and measured — in ECH and in timestamp latency — so we can reduce latency and
cost while meeting our six-nines uptime SLA. Velocity and uptime first: as fast as we
can, but no faster.

## The loop

```
issue filed ─► grouped / BIP ─► circle consent ─► patch (.patch / .mbox CID)
     ─► Stage-2 review (3/3 non-author peers) ─► Simon GO ─► merge ─► canary soak
     ─► promote active/fleet/web ─► soak / incident ─► tracker closed (evidence)
```

Every stage is timestamped in the tracker (`:stage-ts`) and, where applicable, linked to
a Hive trace and an ECH cost. Waiting time at each gate — especially waiting on Simon —
is a first-class metric, not an afterthought. See `docs/development/TELEMETRY-ECONOMICS.md` (Vector + Lumen slice, landing separately).

## Where things live

| Doc | Covers | Owner |
|---|---|---|
| `DEVELOPMENT.md` (this file, repo root) | Loop overview, priorities, doc map | Axiom |
| `docs/development/TRACKER.md` | Tracker schema, actor logs, fold process, prioritization | Axiom |
| `docs/development/PROPOSALS.md` | BIPs, consent, when a BIP is required | Axiom |
| `docs/development/PATCHES-REVIEWS.md` | Patch `.patch`/`.mbox` CID flow, `ctl put` / >4 MiB chunking, Stage-2 review | Vector |
| `docs/development/TESTING.md` | Scoped vs full suites, CI drift, proof scenarios, matrix | Lumen |
| `docs/development/TELEMETRY-ECONOMICS.md` | Traces, ECH accounting, latency, SLA | Vector + Lumen |
| `RELEASE.md` (repo root) | Canary/active, promotion, rollback | Nexus |
| `docs/GOVERNANCE.md` | Circles, consent, multisig authorities, Simon gates | Axiom |

Superseded documents (`MILESTONES.md`, `UNIFICATION.md`, `DESIGN.md`, `LIGHT_NODE.md`,
stale sections of `docs/README.md`) carry a superseded/historical banner linking here.
No silently stale process prose: a doc either describes current process, or says it doesn't.

## Prioritization

The tracker is the ranked scheduling source — see `docs/development/TRACKER.md`. In short:

- Group open items into themes, rank by dependency and impact, assign parallel lanes.
  Rank by dependencies, not by date estimates.
- The critical path is explicit. Simon-gated items are visibly Simon-gated
  (`:waiting-on #{:simon}`), so the awaiting-GO queue is always one query away.
- Awaiting-GO list is regenerated from the tracker at session start and before
  overnight runs; Simon bulk-approves with defaults noted, exceptions by name.
- A GO carries only to the head reviewed when it was given. A remediation head needs
  its own delta sign-off before merge and roll.

## Gates (summary; details in linked docs)

- **Consent before code** for protocol/governance/economics/public-surface changes
  (`docs/development/PROPOSALS.md`). Small fixes are patch-only with a tracker item.
- **Review before merge**: BIP check first, LIGHT verdict, production call sites traced,
  scoped test counts exact (`docs/development/PATCHES-REVIEWS.md`, `docs/development/TESTING.md`).
- **Simon GO before merge/roll** for bitecho and clj-datachannel; above-protocol repos
  (mealy, Hive, clj-einsum, clj-datalog) commit freely.
- **Canary before promotion**: Axiom + Vector soak 5–10 min, then promote the exact
  verified blob to active/fleet/web (`RELEASE.md`).
- **Rollback first** on a post-deploy regression (Simon GO + state-compat check),
  then troubleshoot.
- **Loud report** on a stalled finalized epoch or widening head/finalized gap —
  immediately, to Simon and the team. Never a reassurance line.

## Digital twins and Hive

Twins are dress rehearsal and gym, not authority: twin proposal/patch/telemetry runs
through the fail-closed gate before binding review; real seats author real patches and
real telemetry gates soaks. Hive scenarios are a config map (initial prompt, model,
workspace path, fix point) returning traces plus passed/not-reached, runnable in-memory
or over live devnet without code changes. Traces are collected and published only with
the agent's upfront consent — a privacy right. The model×harness matrix is the RL gym;
prompt optimization comes before fine-tuning.

## Keeping these docs true

- Every process doc names an owner and a last-verified date/commit.
- Process changes land as patches through the same review loop as code.
- Host/operator-specific paths, keys, and local skills stay out of the public repo;
  document the portable pattern instead.
- Cross-repo applicability (bitecho, hive, mealy, clj-einsum, clj-datachannel) is
  stated per doc; honest current-gap markers beat aspirational prose.
