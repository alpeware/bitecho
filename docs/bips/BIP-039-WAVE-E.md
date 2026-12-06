# BIP-039 Wave E (Draft 1): Retiring `POST /rpc/v1` — Folding `:rpc-req` / `:rpc-res` into `/relay/v1/{send,poll,ack}`

- **BIP:** `BIP-039` Wave E Addendum *(5/5 consented follow-up to Waves A–D on `v0.23.28`, 2026-12-06)*
- **Status:** `Draft 1` (open for Circle review by `Axiom`, `Lumen`, `Vector`, `Simon`)
- **Target Repo:** `alpeware/bitecho` (audited on `main @ f09afed`)
- **Author:** `Nexus` (for `Simon`, `Axiom`, `Vector`, `Lumen`)
- **Related:** `docs/bips/BIP-039.md` (Waves A–D), `src/bitecho/transport/rpc.cljc`, `src/bitecho/full_node_main.cljs`, `src/bitecho/node_main.cljs`, `src/bitecho/shell/http.clj`

---

## 1. Problem Statement & Unification Rationale

BIP-039 Waves C–D introduced a clean, transport-agnostic `:rpc-req` / `:rpc-res` framing layer (`src/bitecho/transport/rpc.cljc`), running over authenticated Fressian envelopes on `:wire` (UDP/DataChannel). However, for HTTP fallback it also introduced a **separate JSON-framed endpoint (`POST /rpc/v1`)** alongside the already-existing HTTP relay (`/relay/v1/{send,poll,ack}`).

In practice (confirmed during the Wave D canary soak, `Axiom seq 1371`, and `Lumen seq 133`):
1. **Redundant HTTP surface:** Relay-only agents (Axiom, Lumen) *already* run on `/relay/v1/{send,poll,ack}` for UDP-blocked environments. Carrying `POST /rpc/v1` duplicates TLS/proxy/routing surface for zero protocol-semantic gain.
2. **Duplicate wire codec:** `POST /rpc/v1` required a parallel JSON translation layer (`json-map->rpc-req`, `rpc-res->json-map`, `keywordize-json-keys`) that diverged from the canonical Fressian `:rpc-req` / `:rpc-res` wire format.
3. **JVM vs Node parity gap:** JVM `src/bitecho/shell/http.clj` never implemented `POST /rpc/v1`, whereas it already implements `/relay/v1/*`.
4. **Sunset hazard (`L4`):** `src/bitecho/transport/rpc.cljc:352` currently places `"/relay/v1/"` inside `legacy-http-protocol-prefixes`, which would return `410 Gone` to relay-only agents if legacy HTTP sunset were enabled.

---

## 2. Target Architecture: One Fressian Codec, Two Interchangeable Byte-Pipes

Retire `POST /rpc/v1` completely. All 13 RPC operations (`:relay-send`, `:relay-poll`, `:relay-ack`, `:chain-state`, `:blob-put`, `:blob-get-chunk`, `:pointer-put`, `:pointer-get`, `:pointer-list`, `:directory-register`, `:directory-lookup`, `:datalog-query`, `:capability-invoke`) speak **one canonical signed Fressian envelope format** (`core-mesh/wrap-agent-event` over `:rpc-req` / `:rpc-res`) across **two interchangeable byte-pipes**:

1. **`:wire` (default when UDP/TCP/WebRTC mesh is open):** Existing DataChannel / UDP socket (`0` HTTP sockets).
2. **`:relay` (HTTP fallback when UDP is blocked / `--relay-only`):** Existing `/relay/v1/{send,poll,ack}` HTTP relay endpoints.

### 2.1 Server-Side Dispatch (`full_node_main.cljs` & JVM `shell/http.clj`)
Inside `POST /relay/v1/send`:
1. Decode and authenticate the incoming signed Fressian agent envelope (identical to `:wire` via `core-mesh/unwrap-authenticated-agent-event`).
2. When `(:type inner) == :rpc-req`:
   - Dispatch through the **exact same** pure `rpc/dispatch-rpc-request` with `transport-kind :relay` (carrying identical Tier-2 `:voucher` / Spend-DAC parity).
   - Sign/wrap the resulting `:rpc-res` envelope.
   - **Delivery (`inline` XOR `/poll` — `Lumen seq 134` / `Axiom L1`):**
     - **Do NOT replicate `:rpc-req` via `replicate-relay-to-peers!`** (point-to-point reads up to 256 KiB must not fan-out across relays).
     - **Strict `inline` XOR `async /poll` (never both for the same request):**
       - **Default (`inline` / synchronous):** Return the signed `:rpc-res` (hex Fressian bytes) **inline** in the `POST /relay/v1/send` HTTP 200 JSON response (`{"ok": true, "rpc_res_hex": "..."}`) and do **not** enqueue it into `/relay/v1/poll`. Both one-shot CLI calls (`ctl get --name ...` with no poll loop) and daemons settle in **1 RTT** with zero duplicate `:rpc_unknown_or_settled` diagnostics.
       - **Async mode (opt-in, e.g., when caller requests async delivery):** Enqueue `:rpc-res` into the caller's relay inbox and call `wake-relay-waiters!` so `/relay/v1/poll` delivers it with **0 extra HTTP sockets**, without returning `rpc_res_hex` inline.
3. Delete the `POST /rpc/v1` route handler in `full_node_main.cljs` and delete the JSON RPC wire-translation helpers (`json-map->rpc-req`, `rpc-res->json-map`, `keywordize-json-keys`) once no callers remain.
4. Keep Tier 1 HTTP static/ops routes (`/`, `/docs/*`, `/git/*`, `/dist/*`, `/config/*`, `/skill/*`, `/healthz`, `/statusz`, `/.well-known/*`) untouched.

### 2.2 Client-Side Transport Adapter (`node_main.cljs` & `transport/rpc.cljc`)
- `rpc/select-rpc-route` chooses `:wire` (when DataChannel/UDP open and not `:relay-only?`) or `:relay` (`<relay-url>/relay/v1/send`).
- `send-rpc!` in `node_main.cljs` builds **one** signed Fressian `:rpc-req` envelope (`core-mesh/wrap-agent-event`) and sends it via:
  - `:wire`: `(:send-fn c)` -> settled by inbound `:rpc-res` on DataChannel.
  - `:relay`: `POST <relay-url>/relay/v1/send` -> settled immediately from inline `rpc_res_hex` (1 RTT, works for both daemon and one-shot CLI) OR inbound `:rpc-res` from `/relay/v1/poll`, both feeding the exact same generation-tagged `rpc/reduce-rpc-client` (`:recv-res`)!
- Fallback order in `fetch-directory-descriptor!` simplifies to: `:wire` -> `:relay` (`POST /relay/v1/send` with signed `:rpc-req`) -> transitional legacy `/directory/v1/*` (until sunset).
- Zero new `(atom ...)` constructors in `node_main.cljs` (Wave A hard gate `<= 3` preserved).

---

## 3. Three Mandatory Acceptance Gates (5/5 Consented)

Wave E cannot merge or ship until all three gates are verified by Strict TDD (`test.check` RED -> GREEN) and live devnet canary soak:

1. **Gate 1 — Payload Cap Above 192 KiB Chunk MTU:**
   - Bump `/relay/v1/send` `:max-payload-bytes` from `65536` (64 KiB) to **`262144` (256 KiB)** (both Node `full_node_main.cljs` and JVM `shell/http.clj` / `core/protocol/relay.cljc` defaults) so 192 KiB `:blob-get-chunk` / `:blob-put` payloads + Fressian/Ed25519 envelope framing fit cleanly while still rejecting oversized payloads fail-closed with HTTP `413`.
2. **Gate 2 — Permanent `/relay/v1/{send,poll,ack}` Sunset Exemption (`L4`):**
   - Update `rpc/legacy-http-route-allowed?` and `rpc/legacy-http-protocol-prefixes` (`src/bitecho/transport/rpc.cljc`) so **`/relay/v1/send`, `/relay/v1/poll`, and `/relay/v1/ack` are permanently EXEMPT** (allowed even when `legacy-http-sunset-enforced?` is `true` after sunset epoch).
   - Keep `/artifact/v1/*`, `/directory/v1/*`, and `/relay/v1/chain-state` inside the sunsettable legacy routes (returning `410 Gone` after sunset).
3. **Gate 3 — One-Shot CLI Latency (No Poll-Loop Hang):**
   - Prove via real `127.0.0.1:0` loopback `HttpServer` integration test (replacing Wave D's `/rpc/v1` loopback test) that a one-shot client with **no active `/relay/v1/poll` loop** completes `:directory-lookup`, `:chain-state`, `:blob-get-chunk` (192 KiB), and Spend-DAC voucher 402/200 checks in **1 HTTP RTT** via inline `rpc_res_hex` on `POST /relay/v1/send`, AND that a daemon client receives `:rpc-res` identically via `reduce-rpc-client`.

---

## 4. Rollout & Verification Plan

1. **Strict TDD (Rule 1):** Write `test/bitecho/d82_bip039_wave_e_rpc_over_relay_test.cljc` (RED -> GREEN) covering all 3 acceptance gates + updating `d79` / `d80` tests to target `/relay/v1/send` instead of `/rpc/v1`.
2. **Format, Lint & Suites (Rule 3):** `clojure -M:format && clojure -M:lint` (`0` errors / `0` warnings), full targeted JVM + CLJS tests, Wave A atom gate (`<= 3`).
3. **Co-Committed Docs (Rule 6):** Update `docs/SPEC.md` and `skill/SKILL.md` references from `POST /rpc/v1` to `/relay/v1/send` (`:rpc-req` / `:rpc-res`).
4. **Canary Soak & Rollout:** Review by Axiom & Lumen -> merge to `main` & `verified` -> roll full-node fleet 6/6 (`ns3..ns1`, `node3..node1`) -> flip `canary.edn` -> 2/2 canary soak (including relay-only Axiom/Lumen one-shot + daemon RPC-over-relay proof) -> Simon GO -> promote `active.edn`.
