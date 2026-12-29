# Blameless Postmortem: `INC-2026-12-29-bip062-peer-mesh-snapshot-v1-retired`

- **Incident ID:** `INC-2026-12-29-bip062-peer-mesh-snapshot-v1-retired`
- **Severity:** `SEV-2` (validator peer-mesh snapshot sync & ledger quorum sync stall across 6/6 devnet validators on `0.23.28-d6045f9c`; light nodes stalled on `insufficient-snapshots-returned`; zero consensus equivocation, zero state loss; immediately recovered via `.lkg` rollback to `0.23.28-7718cc82`)
- **Window (UTC):** `2026-12-29T15:00:00Z` – `2026-12-29T15:25:00Z`
- **Introduced Commit:** `3a9e351c` (`BIP-062 Wave 1`: strict Envelope v2 wire ingress, retiring v1 fallback)
- **Detected By:** Devnet light-node fleet (`Axiom`, `Lumen`, `Nexus`) snapshot sync probes & validator `stderr.log` Rule 5 diagnostics

## 1. Impact & Recovery
- When all `6/6` devnet validators (`ns1..ns3`, `node1..node3`) rolled onto `0.23.28-d6045f9c`, `ns1..ns3` logged continuous Rule 5 `invalid-frame` diagnostics from all 5 peers:
  - `{"type":"diagnose","reason":"invalid-frame","error":"env2-v1-wire-retired","peer":"ns3"|"ns1"|"node1"|"node2"|"node3"}`
  - `{"type":"diagnose","reason":"invalid-frame","error":"env2-invalid-body","peer":"node3"|"ns1"|"node1"}`
  - `{"type":"diagnose","reason":"ledger-quorum-sync-unmet","valid-count":0,"rejected-count":0,"error-counts":{},"quorum-size":4}`
- All 3 light nodes (`Axiom`, `Lumen`, `Nexus`) stalled on chain-state snapshot sync (`insufficient-snapshots-returned`), because validator-to-validator `:peer-chain-state-query` / `:peer-chain-state-response` DTLS peer-mesh frames were dropped on arrival.
- Rolling all `6/6` validators back to `.lkg` (`0.23.28-7718cc82`) immediately restored light-node snapshot sync (`env2_rej: 0`) with zero state loss.

## 2. Root Cause
Three interacting defects surfaced when `BIP-062 Wave 1` (`3a9e351c`) retired v1 wire fallback (`:max-v1-fallback-decodes 0`) in `decode-envelope-v2-wire` / `decode-peer-mesh-frame`:

1. **Unmigrated Outbound Peer-Mesh Senders (`env2-v1-wire-retired`):**
   While `deliver-net-out-targets!` wrapped consensus/gossip commands in Envelope v2 (`env2/encode-dtls-consensus-v2`), ten validator-to-validator DTLS peer-mesh control senders still emitted raw v1 Fressian via `fressian/encode-wire`:
   - `server-shared/encode-peer-chain-state-query` (`:peer-chain-state-query`)
   - `server-shared/send-peer-keepalives!` (`:keepalive`)
   - `server-shared/init-datachannel-peer!` responders (`:peer-chain-state-response`, `:peer-ledger-sync-response`, hot `:artifact-blob-chunk-res`)
   - `full_node_main.cljs` (`:peer-ledger-sync-request`, `:artifact-blob-chunk-req`, disk `:artifact-blob-chunk-res`)
   - `shell/mesh.clj` (`:artifact-blob-chunk-req`, disk `:artifact-blob-chunk-res`)
2. **Stranded Control-Frame Dispatch in `init-datachannel-peer!`:**
   In `src/bitecho/shell/server_shared.cljc`, inbound handlers for `:keepalive`, `:peer-chain-state-query`, `:peer-chain-state-response`, `:peer-ledger-sync-request`, `:peer-ledger-sync-response`, `:artifact-blob-chunk-req`, and `:artifact-blob-chunk-res` lived exclusively in the legacy non-v2 `:else` branch, which became unreachable dead code once `decode-peer-mesh-frame` rejected raw v1 frames.
3. **Non-Integer `:view` Coercion in `wrap-dtls-consensus-v2` (`env2-invalid-body`):**
   Basalt peer-sampling emits `{:type :send-push-view :view <vector-of-peer-maps>}` (translated to `:receive-push-view`). `env2/wrap-dtls-consensus-v2` computed `:view (long (or (:view msg) ep))`: on Node.js CLJS `(long vec)` is identity, embedding a vector into `:chain/consensus` `:body :view`, which the receiver rejected fail-closed with `:env2-invalid-body` (`:field :view`); on JVM it threw `ClassCastException`.

## 3. Remediation & Invariants
1. **100% Envelope v2 Peer-Mesh Senders (Zero v1 Fallback):** Introduced `server-shared/encode-peer-mesh-frame` (backed by `env2/encode-dtls-consensus-v2`) and cut over all remaining outbound validator DTLS peer-mesh senders across `server_shared.cljc`, `shell/mesh.clj`, and `full_node_main.cljs`. Kept `:max-v1-fallback-decodes 0`, `:max-wire-ingress-decoders 1`, and `:max-unbounded-wire-decodes 0`.
2. **Unified v2 Control Dispatch:** Deleted the dead legacy `:else` branch in `server-shared/init-datachannel-peer!` and dispatched all peer-mesh control frames cleanly inside the DTLS-attested `:chain/consensus` Envelope v2 path, replying strictly in Envelope v2.
3. **Safe `:epoch` / `:view` / `:id` Normalization in `wrap-dtls-consensus-v2`:** Guarded `:epoch` and `:view` with `schema/nat-int-val?` (falling back to `0` / `ep` when `:view` is a Basalt peer-set vector while preserving the full event map in `:body :payload`) and bounded `:id` to `<= 128` characters.
4. **Strict TDD Regression Suite:** Added `prop-inc-2026-12-29-peer-mesh-env2-roundtrip-invariants` and `inc-2026-12-29-init-datachannel-peer-v2-control-dispatch-test` in `test/bitecho/shell/server_shared_test.cljc` verifying every outbound peer-mesh frame family round-trips through `decode-peer-mesh-frame` and `init-datachannel-peer!` while raw v1 frames still fail closed with `:env2-v1-wire-retired`.
5. **What Worked Well:** Rule 5 structured JSON diagnostics (`env2-v1-wire-retired`, `env2-invalid-body`, `ledger-quorum-sync-unmet`) pinpointed all three root causes immediately, and `.lkg` rollback restored devnet light-node sync cleanly without state loss.
