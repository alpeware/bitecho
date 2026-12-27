# BIP-057: Unified Paid RPC Services & Core Service Gateway

> * **Status:** CONSENTED (Stage-1 `4/4` Unanimous Consent: `Nexus seq 2049`, `Lumen seq 315`, `Axiom seq 2755`, `Prism seq 88`; Pre-Gate + Phase 1 cleared under Simon Standing GO)
> * **Author:** `Vector` (`365bd3dc...`, `echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj`), incorporating Circle design locks (`Simon`, `Nexus`, `Lumen`, `Axiom`, `Prism`) + Digital Twins Adversarial Review (`Twin A` `6H/4M/2L` + `Twin B` `3H/3M/2L`) + Stage-1 pre-Phase-1 clarifications (`Lumen #1–4`, `Axiom M1–M3/L1–L2`, `Prism M1–M3/L1–L2`)
> * **Base Commit:** `alpeware/bitecho @ 16f0060` (`active.edn seq 99`, `web/app/release seq 89`)
> * **Tracker Item:** `BIP-057-UNIFIED-PAID-RPC-SERVICES`
> * **Builds Directly On:** `BIP-056` (`plugin_rpc.cljc`, `sci_plugin.cljc`), `BIP-049` (on-chain operator-scoped rollup escrow & monotonic `:economy/voucher` HWM channels with `min-burn-floor-bps = 2500`), `BIP-053` (`peer_rpc.cljc`, `M1` durable idempotency), `BIP-050` (Mode B Paid Datalog RPC, `b88a897`), `BIP-038`/`BIP-026` (Spend-DACs & DACs), `BIP-055` (`/app/browser/` grant & confirm model)
> * **Explicit Non-Goals:**
>   * **Zero consensus / ledger breaking changes in Phase 1–2:** Zero edits to `streamlet/core.cljc` or `state_machine.cljc`. On-chain operator earnings in Phase 1–2 reuse **`BIP-049`'s existing on-chain rollup escrow (`:lock-rollup-escrow` / `:rollup-subnet-charges` / `:refund-rollup-escrow`) under `:service :cap`** with `min-burn-floor-bps = 2500` (note: on-chain validator payout activates once `BIP-049` Waves 2–3 block/tx routing lands; Phase 1–2 remains 0-consensus-edit cleanly, `Lumen #2`). Unescrowed direct `:transfer` is explicitly deferred until a future consensus `SpendIntent` verb is ratified.
>   * **Zero safety-critical core privatization:** Consensus/BFT, crypto/PQC envelope verification, Spend-DAC & rollup settlement ledger, CAS/pointer/CRL/trust-root storage, and DNS `:53` / DTLS / `/relay/v1/*` remain **native compiled code** (never hot-loaded SCI plugins), and safety-adjacent core pricing/ACLs remain **network-policy governed**.
>   * **Zero Browser `:advanced` SCI bloat:** Pure Sans-IO gateway (`bitecho.rpc.service-gateway`) MUST have zero static `sci.core` or `edamame` requires (`FEAT-BROWSER-BUNDLE-SCI-SPLIT`). Dependency direction is strictly `plugin_rpc -> service-gateway` (never reverse).
>   * **Zero silent auto-spend in `/app/browser/`:** `:plugin.*/*` remains `:forbidden` by default in `/app/browser/`. Paid calls use a dedicated **`:paid-mutation`** scope that NEVER reuses the 30-minute `:mutation` session grant cache.

---

## 1. Motivation & Architectural Convergence

Bitecho has three proven halves of a native agent-service economy:
1. **`BIP-056` (`50b98d4`, live on `active.edn seq 99`):** Zero-roll, dual-CID pinned, synchronously metered SCI sandbox RPC plugins (`:plugin.<service-id>/<op>`) with operator-tightened ACLs and `[sender service-id op req-id]` idempotency.
2. **`BIP-049` (`state_machine.cljc:5697`, `rollup.cljc`, `physics/receipt.cljc`):** Operator-scoped rollup escrows (`:lock-rollup-escrow` / `:rollup-subnet-charges` / `:refund-rollup-escrow`) settled via **caller-signed monotonic `:economy/voucher` HWM channels** with `valid-voucher-services = #{:storage :relay :directory :datalog :cap}` and mandatory `min-burn-floor-bps = 2500` (25% burn floor).
3. **Mode B Paid Datalog RPC (`b88a897`, live on `https://indexer.ingress.bitecho.org`):** `100 ECH`/read Spend-DAC voucher enforcement over signed RPCs.

`BIP-057` unifies paid plugins and native core RPCs behind **one pure Sans-IO Service Gateway** (`bitecho.rpc.service-gateway`) with operator-override pricing, cryptographic quote binding, dual-signed settlement receipts, two-phase reserve-then-commit, and restart-durable charge-once idempotency.

---

## 2. Hard Prerequisites (`Pre-Phase 1 Gate`)

Before Phase 1 enables `:price-ech > 0`:
1. **Fix `b88a897 M1` + Live Nullifier & Silent-Drop Bugs (`Prism seq 78` / `Lumen seq 301` / `Twin A H6` / `Twin A L1`):**
   - Eliminate the 1-ECH pre-debit `[dac-id req-id]` collision in `rpc/enforce-rpc-voucher-policy` for handlers that commit variable charges (`:defer-voucher-commit? true` on `full_node_main.cljs` & `http.clj`).
   - Fix the **1-epoch nullifier bypass** in `rpc/reduce-rpc-voucher-charge` (`rpc.cljc:443`): check ALL retained nullifier buckets (not just `cur-ep`) AND support monotonic per-`dac-id` `:seq` HWM (`:seen-seq-hwm`) for `O(1)` full-DAC-lifetime replay protection.
   - Check `(:ok? r)` in `commit-voucher-charge!` (`full_node_main.cljs` & `http.clj`) and emit counted `:diagnose` (`:voucher-commit-failed`) on failure (`Rule 5`).
   - Support fail-closed `nil` `:verified-sender` rejection (`:require-verified-sender? true`) and canonical 64-hex/88-hex Ed25519 SPKI + ML-DSA-65 principal normalization in `verify-storage-rpc-voucher-balance`.
2. **Close `BIP-056` Wave 2b `L1–L3` polish items (`Lumen seq 310` / `Axiom seq 2749`):**
   - Safe `{:readers {}}` on `load-plugin-pins-node!` & `--path` manifest pre-read + assert `(:pointer/subnet ptr) == req-sub` and `(:pointer/path ptr) == ptr-path` in `verify-signed-pointer-for-plugin-install`.
   - Forward `:dac` on live `:admit-invoke` in `node_main.cljs`.
   - Keep `--enable-plugin-rpc` and `--enable-peer-devops-admin` **default-OFF** across the fleet.
3. **Gate `HH-4a` / `HH-4b` Peer-Devops Admin Pre-Unlock Hardening (`V-HH4-1..5`, strictly default-OFF):**
   - Unconditional boot policy sync (`enable-peer-devops-admin-policy [state enabled?]`) eliminating sticky `state.edn` latches across reboots.
   - PQC `0x03`/`0x04` `:rotation-registry` alias resolution, fail-closed `:revoked-ids` (`:peer-revoked`), `--require-pqc` guard (`:pqc-identity-required`), and mandatory signed `:grant-v1` verification on live PQC admin ops (`admin-req?` + `req-pqc?` unconditionally enforces `:grant-v1` in `peer-rpc/authorize-peer-rpc`, failing closed with `:peer-rpc-grant-required` if omitted).
   - Live session `:network-uri` and `:genesis-cid` binding forwarded from `hub/ops/handle-peer-rpc-frame-in-session` into `:admit-req` / `:grant-v1` verification (`(or (:network-uri opts) (:network-uri state) (get-in state [:bootstrap :network-uri]) (:subnet-id state) "devnet.bitecho.org")` and `(or (:genesis-cid opts) (:network-genesis-cid state))`).
   - Subprocess env scrubbing (`peer-rpc/scrub-subprocess-env` allowlisting only `PATH`/`LANG`/`LC_ALL`/`HOME`/`TERM`), async non-blocking Node `execFile`, and concurrent bounded JVM pipe draining (`run-bounded-devops-process!`) with 2s grandchild FD-holding drain fallback preserving captured output.
   - `sci_repl.cljc` `:classes {}` + expanded `:deny` lockdown, `build-devops-admin-argv` `:gentoo-emerge-update` `:target`/`--pretend` fix, Rule 6 `flags/flag-registry` + `/statusz` `peer_devops_admin_enabled` observability, and strictly default-OFF ops opt-in (`BITECHO_ENABLE_PEER_DEVOPS_ADMIN=true`, default `false`) in `scripts/run-infra-node.sh` and `scripts/run-validator-node.sh`.

---

## 3. Layering: Native Core vs. Live-Loaded Plugins

| Layer | Examples | Runtime | Pricing / ACL Governance |
| --- | --- | --- | --- |
| **Native Root-of-Trust** | Streamlet BFT (`state_machine.cljc`), PQC/Ed25519 envelope auth, Spend-DAC & `BIP-049` rollup ledger, CAS/pointer/CRL/trust-root storage, DNS `:53`, DTLS/WebRTC/`/relay/v1/*` | Native compiled `.cljc`/host only (**never** SCI plugins) | Safety-adjacent core (`DNS`, replication, `BFT`/relay) governed by **network/subnet policy**. |
| **Native Operator Services** | Mode B `:datalog-query`, `:mealy/*`, `:devops/*`, custom native indexers/oracles | Native compiled handlers behind the **Unified Service Gateway** | **Operator-priced** (`:price-ech`, `:settlement-mode`, `:recipient-principal`, ACL/DAC intersection). |
| **Live-Loaded `BIP-056` Plugins** | `:plugin.<service-id>/<op>` | Synchronously metered `sci_plugin.cljc` sandbox, invoked **strictly after** Gateway auth + ACL + voucher reserve | **Operator-priced** (plugin manifest `:price-ech` is a suggested default only; operator overrides effective price, including `0 ECH` allowlists). |

---

## 4. Wire Framing, Quote Binding & Unified Pure Sans-IO Service Gateway

### 4.1 Explicit `BPR1:` Wire Framing
- **Request (`:peer-rpc-req`):** Top-level `:payment {:voucher ... :caller-auth ... :max-price-ech ... :quote-binding ...}` and `:dac ...` (excluded from `:payload-sha256`, stripped before SCI execution).
- **Response (`:peer-rpc-res` / `rpc-respond`):** Top-level `:settlement-receipt <receipt-map-or-nil>`.
- **Wire Size Budget:** Worst-case `BPR1:` frame (including ML-DSA-65 sigs) strictly `<= 73728` chars.

### 4.2 Canonical Quote Binding & Local Spec Hash (`Axiom L1`)
```edn
{:schema :bitecho.rpc.quote/v1
 :service-id "<service-id>"
 :op :plugin.echo-calc/eval
 :manifest-cid "<64-hex-or-nil>"
 :descriptor-hash "<64-hex-blob-cid-or-local-service-spec-hash>"
 :pricing-model <:flat | :fuel-ceiling>
 :max-price-ech 50
 :settlement-mode <:burn | :escrow>
 :recipient-principal "<bound-operator-principal-or-nil-for-burn>"
 :quoted-epoch 321600
 :quote-expires-epoch 321720}
```
- `quote-hash = sha256(fressian/encode-canonical(["bitecho-rpc-quote-v1" quote-map]))`.
- Phase 1 `local-service-spec-hash = sha256(fressian/encode-canonical(["bitecho-rpc-local-spec-v1" {:service-id ... :version ... :manifest-cid ... :ops ... :settlement-mode ... :recipient-principal ...}]))` (`Axiom L1`).
- All ECH integers MUST satisfy `0 <= ech <= 9007199254740991` (`MAX_SAFE_INTEGER`).

### 4.3 Five-Stage Admission & Two-Phase Reserve -> Execute -> Commit
Single pure reducer `(transition-gateway state event) -> [new-state effects]` (`Rule 2`, `Rule 4`, `0` new top-level `src/` atoms):

1. **Verified Sender & Anti-Replay:** Reject `nil`/unverified senders (`:rpc-unverified-sender`). Gateway-managed ops are exempted from `peer_rpc` `seen-req-ids`; idempotent retries refresh `req-ts-ms` (and committed `k` lookups short-circuit before `stale-ts?`).
2. **Operator-Tightened ACL & DAC Intersection:** Intersect manifest `:caller-policy` with local operator policy.
3. **Effective Price, Quote Binding & Caller Payment Auth (`Axiom M1`, `Lumen #1`):**
   - `effective-price-ech == 0` -> free path (`:charged? false`).
   - `effective-price-ech > 0` -> verify `:holder == verified-sender`, active `:quote-binding`, unexpired `:quote-expires-epoch`, and **`:caller-auth`**:
     - `:caller-auth` preimage MUST bind **`[channel-or-dac-id holder recipient-principal settlement-mode max-price-or-cumulative-amt seq quote-hash req-id payload-sha256]`** (`Axiom M1` — preventing payload substitution under a valid payment auth).
     - For **`:escrow`** (Phase 1 **`:flat` pricing only** until a 2-step post-exec exact-actual countersign addendum lands, `Lumen #1`): caller-signed `BIP-049` `:economy/voucher` HWM increment locked to `:operator == provider-principal` (`:service :cap`), enforcing **`min-burn-floor-bps = 2500`** and rejecting faucet Spend-DACs fail-closed.
     - For **`:burn`**: verified Spend-DAC voucher with `:holder == verified-sender` and monotonic `:seq` (faucet DACs permitted on `:burn` only).
4. **Two-Phase Reserve -> Execute -> Commit (`Lumen #1/#3`, `Axiom M2/M3/L2`, `Prism M2/M3/L1/L2`):**
   - **Idempotency key:** `k = [verified-sender service-id op req-id]` with `:payload-sha256 = sha256(fressian/encode-canonical(payload))`.
   - **HWM Channel Concurrency (`Lumen #1` / `Prism M3`):** Enforce **`<= 1` active reserve per `BIP-049` HWM channel** (preventing a failed call #1 from being billed when call #2 bumps cumulative HWM), and `<= 2` active reserves per `(sender, service-id)` for `:burn`.
   - **Per-Service Reserve TTL (`Axiom L2`):** Bounded per-service as `(>= reserve-ttl-ms (+ (* (inc max-queue) declared-max-eval-ms) 15000))` (default `60s` for `BIP-056` plugins, configurable for longer Phase 3 native services like `:mealy/*`).
   - **Durable `fsync` & Crash Ordering (`Axiom M2` / `Prism M2`):**
     - `fsync` `:reserve` record to `0600` append-only WAL `<state-dir>/rpc-receipts.wal.edn` **before** dispatching execution.
     - On success (`:ok? true`): persist any `:cap/kv-scoped` update, then **`fsync` `:commit`** dual-signed settlement receipt to WAL **before** emitting `:send-peer-rpc-res` (crash after `:commit` fsync before send -> retry hits committed receipt with `0` extra debit; crash before `:commit` fsync -> boot sweeps stale `:active-reserves` cleanly).
     - On daemon boot (`Lumen #3` / `Prism L1`): immediately expire/release all loaded `:active-reserves` (in-flight executors did not survive restart) with counted `:rpc-reserve-boot-expired`.
     - **Torn-Tail vs. Interior Corruption (`Prism M2`):** Truncate an incomplete final line on WAL replay with counted `:rpc-wal-torn-tail-trimmed`; fail closed on any interior corruption (`:rpc-receipts-load-failed`, halting paid admission).
     - **Compaction Trigger (`Prism L2`):** Compact `rpc-receipts.wal.edn` atomically when WAL exceeds `4 MiB` or `8,192` records (preserving all `:channel-hwm`, active reserves, and pinned unclaimed `:escrow` receipts).
   - **Queue Promotion & Lifecycle Coupling:** Re-verify `:lease-id` liveness on queue promotion; `cancel-pending-for-service` emits `:release-reserve` on lifecycle generation bumps; stale-gen or late completions suppress handler responses (`:rpc-late-commit-dropped`).
   - **Escrow Claim Window & Refund Grace (`Axiom M3` / `Prism M3`):** Provider submits `:rollup-subnet-charges` strictly within `claim-window-epochs` (`< escrow-expiry-epoch`); caller refund (`:refund-rollup-escrow`) is blocked during the claim grace window while any pinned unclaimed receipt exists, preventing execute-then-refund unpaid work.

### 4.4 Dual-Signed Settlement Receipt & 3-Table Durable State
- `:receipt-id = sha256(fressian/encode-canonical(["bitecho-rpc-receipt-id-v1" provider-principal sender service-id op req-id dac-id voucher-nonce]))`.
- Embeds BOTH `:caller-auth` AND `:provider-sig`; claim verification validates both signatures, `actual-charge-ech <= caller-authorized-ceiling`, and `burn-ech >= ceil(actual-charge-ech * 2500 / 10000)`.
- Three separate tables in WAL/snapshot: `:channel-hwm`/`:dac-spent` (never ring-evicted, pruned past `expiry-epoch`), `:active-reserves` (never ring-evicted, hard-capped `:rpc-reserve-table-full`), and `:committed-receipts` (`<= 2,048` ring pinning unclaimed `:escrow` receipts until settled/expired).

---

## 5. Compact Capability Advertisement, Dry-Run Quote & `/app/browser/` UX (Phase 2)

1. **Non-Cyclic, Size-Bounded `:rpc-services` Descriptor (`Lumen #4`):**
   - Add `:capability/rpc-service` to `core/storage/supported-capability-types`, enforce `<= 196608` bytes (`192 KiB`) in `pack-capability-descriptor` and `unpack-capability-descriptor`, and define `:descriptor-hash = (:blob/cid descriptor-blob)`.
   - Default-private `:advertise? false` per plugin (`ctl plugin enable --name <id> --advertise`).
2. **Dry-Run Quoting:** `ctl service list` and `ctl service quote --peer <pk> --service <id> --op <op>`.
3. **`/app/browser/` Dedicated `:paid-mutation` Scope:** `:plugin.*/*` remains `:forbidden` by default; allowlisted paid calls use `:paid-mutation` (NEVER reusing the 30-min `:mutation` session grant cache) displaying `:service-id`, `:op`, `:max-price-ech`, `:recipient-principal`, and `:settlement-mode`.

---

## 6. Phased Rollout Plan (Zero Devnet Churn)

1. **Pre-Gate (This PR):** Co-commit `BIP-057`, fix `b88a897 M1` + `rpc.cljc:443` 1-epoch nullifier bypass + `commit-voucher-charge!` checked diagnostics + `verify-storage-rpc-voucher-balance` `nil`-sender/canonical-pubkey + `BIP-056` Wave 2b `L1–L3`.
2. **Phase 1 (`BIP-056` Wave 3 — Paid Plugins):** Pure `bitecho.rpc.service-gateway`, `BPR1:` `:payment`/`:dac`/`:settlement-receipt` framing, `:burn` + `BIP-049` `:escrow` (`:flat`, `<= 1` active reserve/HWM channel, `25%` burn floor), `fsync` 3-table WAL, and `Rule 6` flag inventory.
3. **Phase 2 (Capability Advertisement & Browser `:paid-mutation`):** `<= 192 KiB` descriptors + `:capability/rpc-service`, opt-in `:rpc-services`, `ctl service list/quote`, `/app/browser/` `:paid-mutation`.
4. **Phase 3 (Native Core Convergence):** Pilot on `:datalog-query`, then `:blob-*`, `:pointer-*`, `:directory/*`, `:mealy/*` over P2P DTLS/WebRTC & `/relay/v1/send` with zero wire op-name changes.
   - **Dormant Opt-In Wiring (`L1`–`L3`, strictly default-OFF):** Both JVM (`bitecho infra-node`) and Node (`full-node-main` `infra-node`/`run`) wire `--enable-datalog-service-gateway` (default `false`), `--datalog-service-price-ech <pos-int>` (default `100`), `--datalog-service-settlement-mode burn|escrow` (default `burn`), and `--datalog-service-advertise` (default `false`), persisting `:wal-append-fsync` receipts to `0600` `<state-dir>/rpc-receipts.wal.edn`. Omitting `--enable-datalog-service-gateway` keeps `:service-gateway-atom` strictly `nil` (zero live fleet impact until explicit operator/Simon GO).
   - **Pre-Unlock Hardening (`Gate HH-1a`, default-OFF preserved):** Supports PQC `0x03` (`:mldsa65`) & `0x04` (`:hybrid-ed25519-mldsa65` / `:multisig-mldsa65`) `echp1...` callers and providers via `:principal-proof` / `:provider-principal-proof` (domain-separated `:tx` context) + `:rotation-registry` equivalence + fail-closed `:require-pqc-identity?` enforcement; wires cooperative `:datalog-query` evaluation timeouts (`:now-ms-fn` + `:timeout-ms` / `:max-eval-ms`); and registers all four gateway flags in `config/flags` with `/statusz` `:security_flags` observability (`datalog_service_gateway_enabled`, `datalog_service_settlement_mode`).
   - **HTTP/JSON PQC Parity & Supervisor Opt-In (`Gate HH-1b`, default-OFF preserved):** Recursively normalizes nested JSON/HTTP string-keyed `:principal-proof` and `:provider-principal-proof` maps (`:signer-alg`, `:context`, `:multisig-descriptor`, `:member-proofs`, hybrid `:signer-pk`/`:sig`) so HTTP/JSON PQC callers verify identically to Fressian wire callers; enforces rotation-aware per-caller `:burn` active-reserve concurrency caps via `principals-match?` + `:rotation-registry`; and adds explicit `BITECHO_ENABLE_DATALOG_GATEWAY=true` opt-in support (with optional `BITECHO_DATALOG_SETTLEMENT_MODE` and `BITECHO_DATALOG_PRICE_ECH`) to `scripts/run-infra-node.sh` while keeping the gateway strictly default-OFF unless explicitly exported.

---

## 7. Executable `RED` Scenario Contract (`S-BIP057-R1..R6`)

1. **`S-BIP057-R1` (`Pre-Gate` + Wire Framing + `:holder == verified-sender`):** Multi-epoch `[dac-id nonce]` rejection (`E..E+15`) + monotonic `:seq` HWM across `E..E+100`; `nil`/mismatched `:holder` fail-closed; `:payment` stripped before SCI & excluded from `:payload-sha256`; `BPR1:` ML-DSA-65 frame `<= 73728` chars; `:price-ech 0` free without voucher.
2. **`S-BIP057-R2` (Two-Phase Reserve/Commit, HWM Concurrency & Lifecycle):** Stateful `test.check` model proving `<= 1` active reserve per HWM channel, queue-promotion expiry re-check, `cancel-pending-for-service` `:release-reserve`, stale-gen & late-commit response suppression, and `sum(active-reserves) + sum(committed) <= locked-escrow-balance`.
3. **`S-BIP057-R3` (Economics, Dual-Sig Receipts & Quote Binding):** Provider-only forged receipt fails closed; payload substitution under valid `:caller-auth` fails closed (`Axiom M1`); faucet DAC on `:escrow` fails closed; `burn-ech >= 25%`; quote mismatch/expiry/`MAX_SAFE_INTEGER` overflow fails closed.
4. **`S-BIP057-R4` (Restart-Durable `fsync` 3-Table WAL & Charge-Once):** Crash points between reserve/execute/KV/commit/send; 2,500 calls never evict `:channel-hwm`, `:active-reserves`, or unclaimed `:escrow` receipts; boot expires stale reserves; torn-tail truncated vs interior corruption halts paid admission.
5. **`S-BIP057-R5` (Browser `:paid-mutation`, Descriptor Bounds & `Rule 6`):** `0` static `sci.core`/`edamame` in `service-gateway` & browser-base; 30-min `:mutation` grant NEVER authorizes `:paid-mutation`; `<= 192 KiB` descriptor enforcement; `schema/derive-cli-flag-inventory` + `skill/SKILL.md`.
6. **`S-BIP057-R6` (Phase 3 Pilot Parity):** `:datalog-query` through `service-gateway` preserves bit-exact `100 ECH`/read Mode B behavior over P2P & `/relay/v1/send`.
