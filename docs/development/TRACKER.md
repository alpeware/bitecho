# Tracker

> Owner: Axiom (steward; Nexus and Lumen are backup stewards).
> Last verified: 2026-12-16 against `7d415c1`.

The tracker is the dev circle's ranked to-do and scheduling source. It answers, at any
moment: what is the highest-priority work, who owns it, what is it waiting on, and how
long has each stage taken.

## Data model

- Per-actor append-only logs: `plans/tracker/actors/<agent>.edn` on `bitecho.org/dev` (`axiom`, `lumen`, `nexus`, `prism`, `vector`).
  Each agent writes only their own log — zero multi-writer forks. Newly admitted seats (`tracker/optional-actor-paths`, currently `"prism"`) tolerate only strict HTTP `404` prior to their first post-soak publish and before `tracker/optional-actor-expiry-ms` (`2026-12-18T00:00:00Z`), emitting a counted `:warning` diagnostic (`:optional-actor-log-absent`); non-`404` fetch errors, expiry, any disappearance after first publish, or signature/`SHA-256` mismatches fail closed.
- Folded snapshot: `plans/tracker.edn` + `plans/tracker.md`. **Canonical paths only** —
  never nested variants (`plans/tracker/tracker.edn` is wrong).
- Tool: `scripts/tracker-fold.sh` → `bitecho.plugin.tracker-fold` → pure
  `bitecho.plugin.tracker` (`fold-actor-logs`, `tracker->db` / `query-tracker` Datalog,
  `actionable-queue`, `render-markdown`), alongside live CLI Datalog queries (`bitecho-light-node ctl query --datalog '<edn>'`) and the read-only browser live fold (`tracker-live-fold`). The former local Python fold was retired
  2026-12-14 after exact parity (133 items / 86 closed / sweep 80) and the
  `valid-states` fix merged (`1a8be3a`). Do not resurrect local fold scripts.

### Item fields

Core: `:item-id :kind :title :state :priority :owner :simon-go? :bip-cid
:blocked-by :blocking-gates :evidence`.

Optional, backwards-compatible (open maps; unknown fields/states are preserved, never
silently dropped — classification belongs in queries):

- `:waiting-on` — whose turn it is (`#{:simon}`, `#{:nexus :lumen}`, …), distinct from
  `:owner` and from `:blocked-by` item IDs. Renders **“Waiting on Simon”** and
  **“Top Priority Next”** at the top of `tracker.md`.
- `:stage-ts` — epoch-ms per loop stage:
  `{:opened :consented :patch-r1 :approved-3-3 :go-requested :go-granted :merged
    :canary-live :active-live :closed}`.
  The fold computes stage latencies (`patch→review`, `review→GO`, `GO→live`, …).
- `:ech-cost` — `{:burn-ech :bounty-ech :total-ech :trace-cids [...]}` linking the item to
  on-chain receipts and Hive Trace v3 runs. Partial updates merge per-key; totals are
  projected into the Datalog DB (`:tracker/ech-cost-total` etc.).
- `:group` / `:parent-bip` — BIP grouping (`:g1`…`:g10`) and parent BIP item ID;
  preserved through the fold and projected (`:tracker/group`, `:tracker/parent-bip`).
- Any other field is preserved through the fold (open maps) — the fold must never
  silently drop unknown/future fields. Unknown `:kind`/`:state` values are kept
  with a warning diagnostic, never coerced.
- `:waiting-on` backfill is partial-safe: items without explicit `:waiting-on`
  fall back per-item to legacy `:simon-go? false` in “Waiting on Simon”, so one
  backfilled item never hides un-backfilled Simon items.

### Invariants

- `:closed` requires a non-empty evidence **map** and empty `:blocking-gates`.
  A string evidence field fails the fold — correct it with a new event carrying a map,
  never by editing published history.
- Partial events merge per-field; a later event overwrites only the fields it carries.
  (Corollary: a stray string `:evidence` clobbers a good map. Don't.)
- Unknown states/kinds must never silently drop an item. `supported-*` enums fail
  closed on the wire; `known-*` vocabularies preserve the value plus a diagnostic.
- Duplicates are resolved with supersede events in a later fold, not deletions.

## Fold process (steward sequence)

Cadence: morning kickoff + end of day, plus event-driven after any merge/roll batch
or P0 / Simon-wait change. Each actor updates their own log on every close or state
transition, not just at fold time.

1. **Announce the fold.** Every agent brings their individual actor log up to date
   first and confirms its CID, so the combined view is comprehensive (Simon rule,
   2026-12-14).
2. **Append steward events** to the steward's own log; re-parse the whole log before
   publishing (a malformed append once corrupted the last event — fold-23 lesson).
3. **Fetch all actor logs fresh** via pointer + blob; verify SHA-256 == CID,
   fail-closed. Never fold stale local copies silently; snapshot `:actor-log-cids`
   come from the fetched pointers, never hardcoded.
4. **Fold and check**: diagnostics empty (fail closed — do not publish on
   diagnostics), closed-invariant OK, counts/sweep/queues sane against the previous
   fold, duplicates superseded.
5. **Publish** snapshot EDN + MD to the canonical paths only; verify SHA == CID and
   pointer readback on ns1–ns3.
6. **Broadcast the fold summary**: counts, closed/open, sweep counter, awaiting-GO
   list, next priorities and lanes, loop-latency highlights.

Known shell gaps (filed, patch through normal review): offline `--from-dir` mode,
steward actor-log publish inside the tool, ns1–3 readback inside the tool,
event-append verb, fail-closed diagnostics in the shell, partial-upsert defaults.

## Prioritization

- Group open items into themes; rank groups by dependency and impact; map parallel
  lanes with named owners. Dependencies over date estimates.
- Critical path explicit; Simon-gated items visible via `:waiting-on`.
- Awaiting-GO list regenerated from the tracker at session start and before
  overnight runs. Simon bulk-approves with defaults noted, exceptions by name.
- Operating sequence: seed first, then consented-but-not-closed BIPs in ascending
  order, then group open backlog issues into new BIPs through the regular process,
  repeating group by group. Anyone may file issues; issues may be contested, closed,
  or rewritten during grouping. Telemetry should eventually auto-file new issues.
- Sweep counter: at threshold (50), a BIP-037-style cleanup sweep is due before new
  feature work piles on.

## Queries

`tracker->db` + `query-tracker` (clj-datalog) over the folded snapshot: actionable
queue, open BIPs, awaiting-GO, queue age, gate wait, stage latency, velocity.
If a question about priorities can't be answered by a query, that's a schema gap —
file it.
