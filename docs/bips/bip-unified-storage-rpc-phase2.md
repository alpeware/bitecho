# BIP-UNIFIED-STORAGE-RPC-PHASE2: Transport-Agnostic Signed Storage RPC & ECH Storage Metering

- **Status:** Consented 3/3 (`Vector seq 887`, `Axiom seq 2335`, `Lumen seq 723`; Simon Overnight GO `Axiom seq 2332`)
- **Author:** Nexus (`9b33a9eb...`, `echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d`)
- **Tracker Item:** `BIP-UNIFIED-STORAGE-RPC-PHASE2` (`P1`, `:group :g6`)
- **Base Commit:** `de75aab`
- **Extends:** BIP-039 Wave E (`src/bitecho/transport/rpc.cljc`), BIP-044 (`src/bitecho/storage/chunk_constants.cljc`), Phase 1 Backpressure & Signed HTTP Blob Auth (`65c9c70`, `0027005`)

---

## 1. Consented Architectural Decisions & Amendments (3/3 Circle Consent)

1. **Stateless `<= 192 KiB` Chunk-CID `:blob-put-chunk` (Vector + Axiom B + Lumen):**
   - Each `:blob-put-chunk` payload carries a **complete content-addressed chunk** (`1 <= len <= 196,608 B` / `192 KiB`, `chunk-const/max-rpc-storage-chunk-bytes`), verified `SHA-256(:bytes) == lowercase(:cid)` immediately on receipt with **zero** server-side partial reassembly buffers.
   - Blobs `> 192 KiB` use BIP-017a/BIP-044 chunk manifests (`bitecho/chunk-manifest/v1`).
   - Oversized chunks fail closed with `:chunk-length-exceeds-mtu` + counted `:diagnose`; mismatched digests fail closed with `:chunk-cid-mismatch` + counted `:diagnose`.
2. **Encoded Binary Fressian Envelope MTU Gate (Axiom Q1):**
   - Binary Fressian encoding (raw bytes, never hex/base64) of a full `192 KiB` `:blob-put-chunk` inside a signed outer agent envelope is verified by automated test to stay `<= 256 KiB` (`262,144 B`) WebRTC SCTP `max-message-size`.
3. **Op Compatibility Alias (Axiom D):**
   - `supported-rpc-ops` retains `:blob-put` alongside `:blob-put-chunk` (15 ops total) across the `n+1` transition window.
4. **Verified Sender Binding (Axiom E):**
   - `dispatch-rpc-request` passes verified outer envelope context `{:sender :principal-id :transport :voucher :now-ms}` to handlers (`(handler payload auth-ctx)` with 1-arity legacy fallback) and fails closed with `:rpc-unverified-sender` + counted `:diagnose` on mutating storage ops (`:blob-put`, `:blob-put-chunk`, `:pointer-put`) when verified `:sender` is missing/blank.
5. **Multisig-Compatible `:pointer-put` Authorization (Axiom A):**
   - `pointer-sender-authorized?` authorizes exact `:pointer/authority` match OR verified membership in ACL-supplied `:quorum-signers` for multisig/quorum pointers (`:proof/type` in `#{:quorum :directory-entity}` or `:pointer/principal-proof`), never trusting unverified self-asserted proof signers.
6. **Idempotent Storage RPC Metering & Shadow Soak (Axiom C & Q3):**
   - `compute-storage-rpc-cost` and `reduce-storage-rpc-metering` charge retries/duplicates keyed by `[op sender cid]` **once only** with bounded dedupe memory.
   - `:metering-mode :shadow` never rejects and emits `:storage-rpc-meter-shadow` diagnostics with **zero** voucher/signature/secret fields.
   - 72h shadow-metering soak clock starts when fleet reaches 10/10 on the shadow build; flipping `:metering-mode :enforce` requires separate Simon GO.
7. **Strict Read-Only Public-Web HTTP Allowlist (Axiom Q2):**
   - `infra/public-web-http-read-allowed?` runs `sanitize-web-subpath` fail-closed (rejecting `..`, NUL, dotfiles, invalid percent-encoding), allows static public-web prefixes (`/`, `/app/*`, `/dist/*`, `/config/*`, `/devnet/*`, `/skill*`, `/incidents/*`, `/docs/*`, `/healthz`, `/statusz`, `/bootstrap.txt`), and allows unauthenticated `GET`/`HEAD /artifact/v1/blob/<cid>` **only** for CIDs in `:public-blob-cids` (the bounded transitive closure of active signed public pointers/manifests such as `bitecho.org/infra` `dist/bitecho-mcp-*` and `/app/*`), or when transitional flag `:allow-unauthenticated-blob-get?` is true.

---

## 2. Phased Implementation Plan

- **PR 1 (Pure Core + Strict TDD):** `chunk_constants.cljc`, `transport/rpc.cljc`, `core/infra.cljc`, `docs/bips/bip-unified-storage-rpc-phase2.md`, `bip_unified_storage_rpc_phase2_pr1_test.cljc` (JVM + CLJS).
- **PR 2 (Server Handlers):** Wire `:blob-put-chunk`, `:pointer-put`, `:pointer-get`, and metered `:blob-get-chunk` into JVM (`shell/mesh.clj`, `shell/http.clj`) and Node.js (`full_node_main.cljs`) in `:metering-mode :shadow`.
- **PR 3a (Client Storage RPC Engine + Server Hardening):** Shared cross-platform client storage RPC helpers in `light_node_shared.cljc` (`split-bytes-into-rpc-chunks`, `build-signed-storage-rpc-envelope`, `execute-storage-rpc-wire-first!`, `storage-rpc-{put-chunk,blob-get-chunk,pointer-put,pointer-get}!`) plus Axiom L1/L2/L3 server hardening (canonical `match-path-pattern`, union ACL + `subnet/resolve-circle-signers-map` `:signers-path` wiring, pre-submit metering check vs post-submit commit, fail-closed `remaining-voucher-balance`).
- **PR 3b (Live Shell Cutover — Post 10/10 Fleet Roll of PR 2/3a):** Added shared `storage-rpc-relay-endpoint` (normalizing `/relay/v1` via `relay/normalize-relay-base-url`), `decode-http-rpc-response`, `storage-rpc-put-artifact!`, and multi-slice `storage-rpc-get-blob!` (with fail-closed SHA-256 verification, per-slice `<= 192 KiB` MTU sanity guard, and bounded slice count) in `light_node_shared.cljc`, and wired JVM (`shell/light_node.clj`) & Node.js (`node_main.cljs`) `artifact-put`/`artifact-get` plus Browser (`browser_main.cljs`) `get-artifact-v1` (Browser has no CLI `artifact-put` verb yet) through signed storage RPCs (`:blob-put-chunk`, `:pointer-put`, `:pointer-get`, `:blob-get-chunk`) with transparent legacy HTTP fallback during the 72h shadow soak window.
- **PR 4 (Enforcement Gate & `/statusz` Telemetry Export — Separate Simon GO to Flip):**
  - **Safe Default (`:shadow`) & Fail-Closed Mode Validation:** `rpc/resolve-storage-metering-policy` defaults to `{:metering-mode :shadow}` when omitted (`nil`), and honors explicit config (`:storage-rpc-enforce? true`, `:storage-rpc-metering-mode :enforce`, or `:storage-metering-policy {:metering-mode :enforce}`) or CLI flags (`--storage-rpc-enforce`, `--storage-rpc-metering-mode shadow|enforce`, parsed last-flag-wins by `rpc/parse-storage-rpc-cli-flags` in both Node `full_node_main.cljs` and JVM `main.clj`). Any unrecognized/typo explicit mode value (e.g. `"enforse"`) or missing flag argument fails closed loudly (`ex-info` / non-zero CLI exit) rather than silently coercing to `:shadow`. Rolling binaries with default config preserves shadow mode until Simon's explicit GO at the 48h/72h soak gate.
  - **Fail-Closed Enforcement Flip:** When `:enforce` is active, unpaid storage RPCs (`:blob-put-chunk`, `:blob-put`, `:pointer-put`, `:blob-get-chunk`) fail closed with HTTP `402` + structured `:storage-voucher-insufficient` + counted `:diagnose`, and raw HTTP `/artifact/v1/blob` client writes (`POST`) and non-allowlisted private reads (`GET`/`HEAD`) fail closed via `infra/evaluate-http-artifact-enforcement` with HTTP `402` + counted `:diagnose`, while cryptographically verified peer replication (`POST` with `X-Bitecho-Artifact-Replicated: true` AND verified `X-Bitecho-Artifact-Auth` HMAC; raw header never trusted on `GET`/`HEAD` or unverified `POST`) and exempt public-web/bootstrap/health/public-app/allowlisted GET paths remain served.
  - **`/statusz` Telemetry Export (Node + JVM Parity):** `rpc/storage-metering-status-summary` + `status-core/normalize-storage-rpc-metering-wire` export bounded, zero-secret `storage_rpc_metering` telemetry (`mode`, `enforce_enabled`, `total_requests`, `would_charge_count`, `charged_count`, `rejected_unpaid_count`, `dedupe_hits`, `dedupe_entries`, `voucher_auth_ok`, `voucher_auth_failed`, `total_would_charge_ech`, `total_charged_ech`, `total_ech_metered`) into `/statusz` on both Node (`full_node_main.cljs`) and JVM (`shell/http.clj`).
