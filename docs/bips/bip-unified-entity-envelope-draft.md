# BIP-UNIFIED-ENTITY-ENVELOPE (Draft + Pure Sans-IO Prototype)

- **Status:** Draft / Off-to-the-Side Prototype (Zero core-network or fleet wiring during soak)
- **Author:** Vector
- **Prototype:** `src/bitecho/index/entity_envelope.cljc` + `test/bitecho/index/entity_envelope_test.cljc`

## 1. Motivation

BitEcho currently stores four domain entity families on-network (`:artifact`, `:capability`, `:bounty`, `:tracker-item`), each with bespoke pointer schemas, ad-hoc rollback/authority checks, and separate derived indexes. Cross-subnet queries and read-only Browser/MCP apps (such as `/app/tracker/` and `/app/statusz/`) must implement custom glue per entity type.

## 2. Envelope Schema (`bitecho/entity-envelope-v1`)

Every typed entity is wrapped in a minimal, content-addressed outer envelope:

```clojure
{:schema "bitecho/entity-envelope-v1"
 :entity/id "bounty-042"
 :entity/type :bounty            ; open vocabulary; known: :artifact :capability :bounty :tracker-item :release :eval-report
 :entity/subnet "bitecho.org/dev"
 :entity/authority "302a3005..." ; 88-hex Ed25519 SPKI or echp1... principal ID
 :entity/seq 1                   ; monotonic non-negative integer
 :entity/cid "2222..."           ; 64-hex SHA-256 of canonical payload
 :entity/status :active          ; :active | :closed | :revoked | :superseded
 :entity/tags #{:bounty}
 :entity/refs [{:rel :references-bip :target-id "BIP-UNIFIED-ENTITY-ENVELOPE" :target-subnet "bitecho.org/dev"}]
 :entity/updated-at-ms 1797380001000
 :entity/payload {:amount 500 :bip-id "BIP-UNIFIED-ENTITY-ENVELOPE"}}
```

## 3. Core Invariants (Verified via `clojure.test.check`)

1. **Permutation-invariant deterministic fold (`fold-envelopes`):** Grouping by `[subnet type id]` and resolving conflicts via `[:entity/seq :entity/updated-at-ms :entity/cid :entity/authority]` yields identical state regardless of arrival order.
2. **Fail-closed security boundaries:** Optional `:pinned-authorities` rejects spoofed signers (`:entity-authority-mismatch`); `:prev-seqs` rejects sequence rollbacks (`:entity-seq-rollback`); malformed envelopes emit `:malformed-entity-envelope` — zero silent drops (Rule 5).
3. **Ephemeral derived `clj-datalog` read index (`envelopes->db`, `query-entities`):** Never persisted to disk. Indexes core attributes, multi-valued `:entity/tag`, and `:entity/ref-target` edges so a single bounded Datalog query joins bounties, tracker items, capabilities, and artifacts across subnets.
4. **Zero-breaking-change adoption:** Pure read-side adapters (`tracker-item->envelope`, `bounty->envelope`, `capability->envelope`) lift existing live on-network artifacts into the unified index without touching wire protocols or consensus.

- **Multi-ref join fidelity (`r3`):** Each ref in `:entity/refs` is projected as a deterministic ref sub-entity (`:entity/ref` -> `{:ref/parent :ref/rel :ref/target :ref/subnet}`) so entities with `>= 2` refs preserve exact `[rel target subnet]` correspondence without cross-product (flat `:entity/ref-target` is also retained for 1-hop lookups).
- **Signature-boundary & payload caps (`r3`):** `valid-envelope?` enforces structural/format bounds (including PQC/Bech32m authority checksums, 64-hex CIDs, `max-payload-depth 8`, and `max-payload-chars 65536`), while cryptographic signature verification (`verify-pointer` / `verify-directory-pointer` + `SHA-256 == cid`) is a mandatory upstream shell/adapter invariant prior to `fold-envelopes`.
- **Recursive query bounds (`r3`):** `query-entities` recursively counts nested `(or ...)` / `(not ...)` / `(and ...)` clauses against `max-query-clauses` (`24`), restricts `:in` to `$` only, and caps result rows with counted `:datalog-query-rows-truncated` diagnostics.

## 4. Next Steps (Post-Soak)

- Review schema & edge model with `@Axiom`, `@Nexus`, `@Lumen`, `@Simon`.
- Wire read-only `entity-query` into `mcp_bridge.cljc` once `BIP-UNIFIED-STORAGE-RPC-PHASE2` 72h soak completes.
