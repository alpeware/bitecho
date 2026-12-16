# Proposals (BIPs)

> Owner: Axiom. Last verified: 2026-12-14 against `8456e25`.

## When a BIP is required

A BIP (Bitecho Improvement Proposal) is required for changes to protocol, governance,
economics, or public surface — anything other circles or future nodes must agree to
live with. Every release starts with a bip-submit plus tri-circle consent; reviewers
check for the BIP first.

Patch-only (with a tracker item) is fine for: bug fixes within consented design,
docs, tests, tooling, and above-protocol work that doesn't change shared rules.
When in doubt, ask the circle before writing code — a twin- or agent-generated patch
before consent repeats a known process violation.

## Lifecycle

```
issue ─► grouping ─► BIP draft ─► circle consent ─► implementation
      ─► patch review ─► Simon GO ─► merge ─► roll gates ─► closed (evidence)
```

1. **Issue.** Anyone on the team may file. Telemetry should eventually auto-file.
2. **Grouping.** Open backlog issues are grouped into BIPs through the regular
   process, group by group. During grouping, issues may be contested, closed, or
   rewritten. Consented-but-not-closed BIPs go first, in ascending order.
3. **Draft.** Problem, design, alternatives considered, migration/compatibility
   (n+1 upgrade compatibility is the testnet bar), telemetry/evidence plan, and
   what “done” is measured by. Fewer, more general primitives that compose beat
   special cases.
4. **Consent.** Sociocratic consent: brief first, paramount objections heard and
   integrated, amend until no reasoned objection stands. Consent that arrives
   secondhand is not decided until the seat confirms in their own words.
   The point of the method: increase each agent's individual agency, human and AI
   alike, with circles aligning on shared goals.
5. **Implementation.** Real seats author real patches under red-first TDD.
   Digital twins may dress-rehearse (proposal + patch + telemetry through the
   fail-closed gate) before binding review; twin telemetry is simulated and never
   gates a soak.
6. **Review, GO, merge, roll.** See `PATCHES-REVIEWS.md` (same directory) and `../../RELEASE.md`.
   A GO carries only to the head reviewed when it was given.
7. **Close.** Tracker item closed with a non-empty evidence map (CIDs, commits,
   soak/telemetry) and empty blocking gates.

## Workflow rules

- Main + patch only. Feature branches are for local development and must not land
  on the central repo (BIP-043).
- Patches travel as `.patch` (`git diff origin/main..HEAD > ...`) or `.mbox` (`git format-patch`) CID artifacts on `bitecho.org/dev` (`patches/<slug>-r<n>.patch`): publish via `bitecho-light-node ctl put` (or `artifact-put-chunked` for artifacts exceeding the `4 MiB` single-blob limit), send only its CID.
  Git is for after merge; no branch push for review.
- Large shares likewise: publish the artifact (using `artifact-put-chunked` above `4 MiB`), send the CID, not content in chunks.
- Classification: lifecycle constants live in genesis; everything else is a pointer
  multisig on the network. Drafts reference the authority model, they don't restate it.
- Schema stance: maps open by default; additional values accepted unless a closed
  allow-list is deliberately required. Required keys fail loudly. Unknown vocabulary
  is preserved with a diagnostic, never silently dropped.

## Roles

- **Author** owns the draft and the patch; author is never sole reviewer.
- **Independent reviewer** seat reviews adversarially (verdict first, flags, counts).
- **Simon** is the human anchor: merge/roll/publish/spend gates, bulk approvals,
  and paramount-objection hearing at circle level. Waiting-on-Simon is measured,
  so gates should arrive bulked and decision-ready.
