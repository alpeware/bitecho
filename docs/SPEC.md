# Bitecho Light-Node Protocol & Gateway Specification (`docs/SPEC.md`)

## 1. HTTP Relay Gateway (`/relay/v1/*`) Contract

The Bitecho HTTP Relay Gateway provides an asymmetric, zero-burn, air-gappable transport bridge for light nodes and web clients unable to maintain direct DataChannel UDP/TCP mesh connections.

### 1.1 Bridge Modes: `:relay-validator-bridge?`

Relay server instances operate in one of two distinct modes:

- **Standalone Zero-Burn Gateway (`:relay-validator-bridge? false`):**
  - Serves as an ephemeral message and broadcast broker between peers without touching consensus or validator state.
  - Zero token burn requirements; all messages and offers route via internal inboxes.
- **Validator Bridge (`:relay-validator-bridge? true`):**
  - Acts as a full bridge connected to the validator cluster mesh.
  - Bridges incoming gossip envelopes to cluster validators and forwards validator-signed responses (such as `:chain-state-snapshot`) back into target account inboxes.

### 1.2 Endpoints

All relay endpoints enforce UTF-8 JSON payloads and canonical Ed25519 signature checks.

#### `POST /relay/v1/poll`
Polls for queued messages addressed to `pubkey` and public broadcast envelopes.
- **Request:**
  ```json
  {
    "pubkey": "<64-or-88-char-hex-pubkey>",
    "since_seq": 0,
    "since_broadcast_seq": 0,
    "timestamp_ms": 1794510041000,
    "nonce": "poll-0-<hex>-1794510041000",
    "signature": "<128-char-hex-signature>"
  }
  ```
  *Canonical string for signature:* `(str "bitecho-relay-poll-v1|" pubkey "|" since-seq "|" timestamp-ms "|" nonce)`
- **Response:**
  ```json
  {
    "ok": true,
    "messages": [
      {
        "relay_seq": 1,
        "envelope_hex": "<hex>",
        "timestamp_ms": 1794510042000
      }
    ],
    "broadcasts": [
      {
        "broadcast_seq": 1,
        "envelope_hex": "<hex>",
        "timestamp_ms": 1794510042000
      }
    ]
  }
  ```

#### `POST /relay/v1/send`
Submits an envelope for forwarding to target inboxes or network broadcast.
- **Request:**
  ```json
  {
    "envelope_hex": "<hex>"
  }
  ```
- **Response:**
  ```json
  {
    "ok": true,
    "relay_seq": 1
  }
  ```
  *Note:* Submissions carrying valid validator-signed `:chain-state-snapshot` envelopes (`:validator-pubkey` and `:signature`) are verified via canonical snapshot signing payloads and routed directly into the queried account's inbox.
  *Intra-Ring Replication (F-P0-1):* Intra-cluster peer forwarding includes headers `X-Bitecho-Relay-Replicated: true` and `X-Bitecho-Relay-Auth: <hmac-sha256(secret, path + ":" + body)>`. Requests claiming replication without valid HMAC are rejected with 403 Forbidden.

#### `POST /relay/v1/ack`
Acknowledges receipt of polled envelopes, allowing the gateway to garbage collect delivered items.
- **Request:**
  ```json
  {
    "pubkey": "<hex>",
    "ack_seq": 1,
    "ack_broadcast_seq": 1,
    "timestamp_ms": 1794510043000,
    "nonce": "ack-1-<hex>-1794510043000",
    "signature": "<hex>"
  }
  ```
  *Canonical string for signature:* `(str "bitecho-relay-poll-v1|" pubkey "|" ack-seq "|" timestamp-ms "|" nonce)`
- **Response:**
  ```json
  {
    "ok": true
  }
  ```

#### `POST /relay/v1/chain-state`
Queries validator quorum for an account's authenticated chain state snapshot.
- **Request:**
  ```json
  {
    "pubkey": "<hex>"
  }
  ```
- **Response:**
  ```json
  {
    "ok": true,
    "pubkey": "<hex>",
    "snapshots": [
      {
        "type": "chain-state-snapshot",
        "validator_pubkey": "<hex>",
        "pubkey": "<hex>",
        "finalized_epoch": 42,
        "balance": 1000000,
        "spendable": 1000000,
        "seq": 5,
        "deps": [],
        "escrows": [],
        "nonce": "<string>",
        "signature": "<128-hex-signature>"
      }
    ],
    "min_signaling_burn": 100,
    "bootstrap": "bitecho.org"
  }
  ```
  *Canonical string for snapshot signature:* `(str "bitecho-chain-state-snapshot-v1|" validator-pubkey "|" pubkey "|" finalized-epoch "|" balance "|" spendable "|" seq "|" comma-joined-deps "|" canonical-escrows-str "|" nonce)`

#### `GET /healthz`
Liveness probe returning HTTP 200 `{"ok": true}`.

---

## 2. Chunked Envelope Transport Format

For ultra-reliable manual cut-and-paste or air-gapped terminal transfer, envelope hex payloads are formatted in numbered, fixed-width chunks with cryptographic integrity tags:

```text
L01 [200c sha=89abcdef]: <200 hex chars>
L02 [200c sha=12345678]: <200 hex chars>
L03 [48c sha=abcdef01]: <remaining 48 hex chars>
```

### Parsing Rules:
1. **Line Normalization:** Pure parser `strip-chunk-prefixes` strips line prefix labels (`L01`, `L02`), length tags (`[200c sha=...]`), whitespace, and trailing newlines.
2. **Integrity Prefix:** The 8-character `sha=` parameter represents the first 8 hex characters of the SHA-256 digest of the chunk's payload, enabling visual confirmation of line integrity.
3. **Payload Extraction:** `parse-poll-payloads` handles raw JSON envelopes, individual hex lines, chunked hex strings, and signed `:chain-state-snapshot` maps interchangeably.

---

## 3. Light-Node Control Daemon Interface (`ctl`)

When running in daemon mode (`serve`), light nodes expose a local loopback-only control interface for IPC and operator automation.

### 3.1 Control Metadata & Security
- **File Location:** `<state-dir>/control.json`
- **File Permissions:** `0600` (`-rw-------`, POSIX compliant)
- **Contents:**
  ```json
  {
    "port": 5020,
    "token": "32-byte-hex-random-token",
    "pid": 12345
  }
  ```
- **Binding:** Strictly loopback `127.0.0.1`.
- **Authentication:** All requests must include `Authorization: Bearer <token>`.
- **Lifecycle:** On graceful shutdown or signal termination (SIGINT, SIGTERM), the socket is closed and `<state-dir>/control.json` is atomically unlinked.

### 3.2 Command Dispatch (`POST /ctl`)
Any valid light-node command map or raw CLI `argv` array may be sent to `/ctl`:
```json
{
  "cmd": "send",
  "to": "alice",
  "text": "Hello, world!"
}
```
or:
```json
{
  "argv": ["broadcast", "--subnet-id", "homebrew-cafe", "--text", "Hello subnet!", "--burn", "100"]
}
```
When `<state-dir>/control.json` exists and is reachable, one-shot `clojure -M:light-node <verb> ...` invocations automatically delegate execution to the running `serve` daemon over `POST /ctl` to preserve Single-Authority Shell Lifecycle State (`Rule 4`). Gossip-emitting commands (`broadcast`, `storage-put`, `capability-publish`) accept `--burn <ech>` to attach anti-spam burn fees and route across all validators via outer `:subnet-id "*"`, while `inbox` accepts `--subnet-id <id>` to filter and drain both direct messages and subnet broadcasts.

### 3.3 Event Notification Long-Polling (`cmd: "wait"`)
The `wait` command provides zero-latency notification of asynchronous network events:
```json
{
  "cmd": "wait",
  "timeout_ms": 10000
}
```
If actionable events (`message-received`, `offer-received`, `channel-opened`, `p2p-connected`, `p2p-disconnected`, `diagnostic`, `storage-replicated`, `capability-published`) are buffered in `:event-queue`, they are drained and returned immediately. If the queue is empty, the daemon holds the HTTP connection open until an event is enqueued or `timeout_ms` expires.

---

## 4. Content-Addressed `sci` Smart Contracts, Fractal E2EE Storage, & Capability Descriptors

For detailed specifications and cross-runtime CLI/JSONL/Browser usage of Bitecho's programmable settlement, encrypted storage, and capability economy primitives, see:

- **[`docs/SMART_CONTRACTS.md`](SMART_CONTRACTS.md)**: ChiaLisp-style content-addressed `sci` smart contracts (`bitecho.economy.puzzle`), sandbox determinism & fuel metering, condition outputs (`:release`, `:refund`, `:refund-remainder`, `:assert-epoch-gte`, `:assert-epoch-lte`, `:assert-sig`, `:assert-sha256`), and `puzzle-hash` / `puzzle-eval` / `lock-intent` / `release-intent`.
- **[`docs/STORAGE.md`](STORAGE.md)**: Built-in Fractal E2EE Storage (`bitecho.core.storage`) over `Blob` + `Pointer` + `Subnet`, domain-separated XSalsa20-Poly1305 encryption (`derive-storage-key`), anti-rollback sequence guards, and `storage-put` / `storage-get` / `storage-list`.
- **[`docs/CAPABILITIES.md`](CAPABILITIES.md)**: Generic Fractal Capability Descriptors (`bitecho.core.storage`) for `:storage/blob-pinning`, `:compute/uop-kernel`, `:compute/gpu-access`, `:model/weights`, `:network/turn-relay`, and `:network/gateway`, plus `capability-publish` / `capability-resolve` / `capability-list`.

---

## 5. Autonomous Development & Tri-Circle Sociocratic Governance Protocol (`bitecho.governance.core`)

Bitecho implements a pure Sans-IO 4-layer autonomous protocol evolution and governance state machine in [`src/bitecho/governance/core.cljc`](../src/bitecho/governance/core.cljc):

1. **Layer 1 — Permissionless Fractal Lab Subnets & RFC 6962 Binary Merkle Anchoring (`register-lab-subnet`, `compute-rfc6962-merkle-root`, `anchor-subnet-merkle-root`):**
   - Registers child lab subnets with custom `:min-signaling-burn`, `:admission-gate` (`:permissionless`, `:dac-attested`, `:stake-gated`), `:capability-schemas`, and `:settlement-take-bps`.
   - Computes domain-separated RFC 6962 binary Merkle roots (`SHA-256(0x00 || leaf)` for leaves and `SHA-256(0x01 || left || right)` for internal nodes) to anchor child subnet state into `"global"`.
2. **Layer 2 — Fractal Subnet Executable BIPs (`verify-bip-admission-gates`, `submit-bip`, `get-bip`):**
   - Enforces `"No Proposal Without a Property & Seed"` (`INV-D20-1`): a BIP is rejected with counted `:bip-admission-rejected` diagnostics unless it provides all 4 `:invariant-diff` fields (`:defspec-vars`, `:sans-io-pure?`, `:diagnose-coverage?`, `:co-committed-spec-and-flags?`) and all 4 `:oracle-receipts` (`:four-way-golden-oracle`, `:vopr-jepsen-non-vacuity`, `:deterministic-bundle-sha256`, `:bwrap-civilization-regression`).
   - Admitted BIPs are scoped per fractal subnet under `[:bips [subnet-id bip-id]]`, stored as content-addressed Fressian `Blob`s, and referenced by authority-signed `Pointer`s (`bip/<bip-id>`) in `subnet-id` (`INV-D22-1`).
3. **Layer 3 — Capability-Backed Bilateral Builder/Auditor Bounties (`calculate-bounty-split`, `create-bounty-escrow`, `settle-bounty-escrow`, `get-bounty`):**
   - Enforces exact zero-dust integer conservation (`builder-net + auditor-net + protocol-take == gross-amount`) for all $A \ge 1$.
   - Automatically packs and publishes a signed `:governance/bounty` marketplace capability descriptor (`bounty/<bounty-id>`) in `[:capabilities [subnet-id "bounty/<bounty-id>"]]` (`INV-D22-2`).
   - Requires pairwise-distinct Ed25519 signatures from a **Builder**, a **Cross-Model AI Auditor** (attesting `:tests-passed? true`, `:lint-clean? true`, and matching `:reproducible-sha256`), and a **Human Anchor Maintainer**; any signer collision fails closed with `:sybil-bounty-claim-rejected`.
4. **Layer 4 — Fractal Tri-Circle Sociocratic Consent, Reproducible Counterexample Gate, & Deterministic Epoch Activation (`register-circle-member`, `submit-circle-response`, `evaluate-tri-circle-consent`, `activate-epoch-upgrades`):**
   - Evaluates consent per subnet (`[subnet-id circle-id]`) across `:builders-stewards` (`:verified-commits`), `:mesh-validators` (`attestation/calculate-node-weight`), and `:anchor-agent-users` (`:trailing-burned-ech`).
   - Unsubstantiated objections (missing or invalid `:counterexample`) emit counted `:unsubstantiated-objection-ignored` diagnostics and never block ratification.
   - Valid reproducible counterexamples (`:vopr-seed`, `:monte-carlo-insolvency`, `:security-regression`) transition the BIP to `:blocked-by-paramount-objection` and append a deterministic regression test vector to `[:subnet-regression-vectors subnet-id]` and `:regression-vectors`.
   - Ratified BIPs specifying `:policy-theta` and `:activate-at-epoch` are queued in `[:scheduled-upgrades [subnet-id activate-at-epoch]]` and deterministically activated at epoch boundary $E_{\text{act}}$ via `activate-epoch-upgrades` (`INV-D22-4`).
5. **First-Class Light-Node CLI & Wire Verbs (`INV-D22-3`):**
   - All 63 light-node CLI verbs (including `bip-submit`, `bip-consent`, `bip-object`, `bip-status`, `bounty-create`, `bounty-settle`, `subscribe-subnets`, `help`, and `offer --wait-open-ms`) and 51 canonical flags execute across JVM, Node.js, and Browser runtimes and replicate governance state over signed `:governance-replicate` Fressian gossip envelopes.

---

## 6. Network URI Separation, Cross-Network Replay Protection, & Canary Release Process (`RELEASE.md`)

1. **Canonical Network URIs & Root Subnet Equivalence (`bitecho.config`):**
   - Bitecho defines three canonical root network URIs: `:devnet` -> `"devnet.bitecho.org"`, `:testnet` -> `"testnet.bitecho.org"`, and `:mainnet` -> `"mainnet.bitecho.org"`.
   - Each network URI is a valid root `:subnet/id` (`root-subnet-id?`) that validates in `bitecho.core.subnet/validate-subnet-policy` without requiring `:subnet/parent-id`.
   - During rolling `N` / `N+1` upgrades, `equivalent-subnet-id?` treats legacy `"global"` as equivalent to the active network's root URI while strictly isolating `"devnet.bitecho.org"`, `"testnet.bitecho.org"`, and `"mainnet.bitecho.org"` from one another.
2. **Cryptographic Cross-Network Replay Protection (`bitecho.economy.account`, `bitecho.economy.escrow`, `bitecho.state-machine`, `bitecho.light-node.core`):**
   - `Transfer` signatures bind `:network-uri`, and `escrow/compute-escrow-id` (8-arity) binds `network-uri` into `bitecho-escrow-id-v1`.
   - Validators and light nodes reject foreign-network transfers and escrow intents fail-closed, incrementing `[:diagnostics :network-replay-rejected]` and emitting a `:diagnose` effect (`Rule 5`).
   - Mainnet (`config/mainnet-config`) enforces `:strict-network-uri? true` (rejecting unscoped transfers) and `mesh/validate-node-config` rejects hot `:custody-privkey` on Mainnet (`A-D23-4`).
3. **Formal Release Runbook & Canary Rolling Deploy ([`RELEASE.md`](../RELEASE.md)):**
   - Defines the 6-gate pre-release verification pipeline, deterministic artifact SHA-256 attestation, canary rolling order (`ns3` -> `node3` -> E2E gate -> `ns2` -> `ns1` -> `node2` -> `node1`), and `./scripts/cluster.sh rollback`.

---

## 7. P2P Single-Responder Contract & Hook Newline Discipline

### 7.1 Single-Responder Contract (`bitecho.light-node.core`)
To avoid dual-dial race conditions, ICE candidate collisions, and asymmetric state splits when establishing direct P2P connections:
1. **Deterministic Single-Responder Rule:** When two peers exchange WebRTC signaling offers and answers, only the designated responder (the peer with deterministic lower pubkey or callee) establishes the active connection; stale or concurrent cross-offers are ignored with counted diagnostics (`:p2p-offer-answered-while-open`).
2. **Candidate Fallback (`INV-D24-1`):** In symmetric NAT environments or local proxy scenarios where filtered remote candidates match local candidate addresses, the node automatically falls back to raw remote candidates and increments `[:diagnostics :p2p-answer-candidate-self-filter-fallback]`.
3. **Signaling Metadata Persistence (`Rule 4`):** Derived runtime connection liveness (`:p2p` containing `:phase`, `:connected?`, `:error`) is stripped prior to disk or browser storage persistence. Immutable remote signaling credentials (`:p2p-meta` containing `:remote-candidates`, `:remote-ice-ufrag`, `:remote-fingerprint`, `:remote-transport`, `:preferred-transport`, `:preferred-candidates`) are persisted and restored across node restarts.

### 7.2 Hook Newline Discipline & Control Concurrency
1. **Streaming JSONL Discipline:** Streaming CLI commands, subagent inputs, or stdin pipelines (`--cmd-file` or stdin pipe) must strictly maintain single-line JSON (`\n`) formatting. If adjacent, un-delimited JSON commands arrive (e.g. `}{`), `cli/split-jsonl-commands` parses and splits valid JSON objects without dropping envelopes or throwing syntax errors.
2. **Control Socket Concurrency:** All `/ctl` command executions are serialized through a single reentrant mutex (`serve-cmd-lock` / sequential dispatch) to prevent concurrent command races and state corruption across multiple subagents.

---

## 8. Milestone D25: Stateless One-Shot Continuity, Peek Semantics, Subnet Filtering, & UPnP

### 8.1 Stateless One-Shot Offer Handshake Continuity (`A-D25-1`, `A-D25-2`, `A-CARB-D25-1`, `F-D25-4`)
1. **Deterministic X25519 Seed Keypair Derivation:** `sealed/x25519-keypair-from-seed` derives SPKI/PKCS#8 keypairs cross-runtime (JVM, Node.js, Browser) identically from RFC 7748 scalar multiplication.
2. **Domain-Separated HKDF Nonce Recovery:** `exec-offer` generates 32-byte `:offer-nonce` and derives the ephemeral keypair using HKDF with info string `"bitecho-offer-x25519-v1|<caller>|<callee>"`.
3. **Restricted Nonce Lifetime (`A-CARB-D25-1`):** `:offer-nonce` is preserved across persistence while session state is `"offered"`, allowing one-shot nodes to resume and complete handshakes across process boundaries. Once the handshake transitions to `"open"` or `"closed"`, `:offer-nonce` is strictly stripped alongside `:ephemeral-priv`.

### 8.2 Non-Destructive Peek Reads & Subnet Filtering (`F-D25-5`, `F-D25-6`, `F-D25-7`, `F-D25-9`)
1. **`inbox --peek` Semantics:** When `--peek` is passed, `inbox` returns messages non-destructively without draining `:inbox` or `:broadcast-inbox`, without writing state to disk, and without acknowledging relay envelopes.
2. **Subnet-Filtered Relay Polling:** Gateway relay `/relay/v1/poll` filters broadcasts by `:subnets` while advancing `:last_broadcast_seq` monotonically.
3. **Subnet Subscriptions:** Default subscribed subnets include `"chat/simon-nexus-axiom"`. `subscribe-subnets` CLI verb dynamically registers additional subnet filters.
4. **Dual Key Broadcast Normalization:** Incoming broadcasts normalize dual snake/kebab keys (`:msg-id`, `:msg_id`, `"msg_id"`, `:subnet-id`, `:subnet_id`, `"subnet_id"`).

### 8.3 UPnP IGD Port-Mapping Renewal Loop (`F-D25-10`)
1. **Background Lease Renewal:** `upnp/start-upnp-renewal-loop!` starts a daemon thread periodically renewing router port mappings for `:ingress-tcp-port` and `:agent-port`.
2. **SSDP Gateway Re-Discovery & Fail-Closed Diagnostics:** If gateway mapping fails or times out, the renewal loop attempts re-discovery and emits counted `:diagnose` effects per Rule 5. Clean termination via `upnp/stop-upnp-renewal-loop!` is wired into node shutdown.

### 8.4 Home-Node vs Light-Node P2P Taxonomy & Bootstrap STUN (`bitecho.core.protocol.stun`)
1. **Node Role Capability Split (`stun/node-role-capabilities`):**
   - **Home / Full Node (`:home-node`):** Hosts an HTTPS ingress relay (`:host-ingress-relay`), manages UPnP IGD port mappings (`:upnp-port-mapping`), terminates ACME TLS (`:acme-tls`), and answers RFC 5389 STUN Binding Requests (`:stun-responder`), in addition to all client capabilities.
   - **Light Node (`:light-node`):** Connects via an ingress relay (`:connect-ingress-relay`), establishes direct UDP/mDNS P2P DataChannels (`:direct-udp-p2p`, `:mdns-lan-p2p`), and gathers STUN server-reflexive (`srflx`) UDP candidates (`:stun-srflx-gather`). Light nodes do **not** host ingress relays or manage UPnP port mappings.
2. **Bootstrap RFC 5389 STUN Responder (`UDP 3478`):** Bitecho bootstrap/infra/validator nodes expose a rate-limited UDP STUN Binding responder (`bitecho.core.protocol.stun/handle-stun-binding-request`) returning `XOR-MAPPED-ADDRESS` (`0x0020`) for IPv4/IPv6 peers and emitting Rule 5 `:diagnose` counters (`:stun-invalid-request`, `:stun-rate-limited`) on invalid/excessive packets.
3. **Light-Node Direct UDP P2P & STUN `srflx` Gathering:** `light-node serve` accepts `--p2p-udp-port <port>`, `--p2p-ring-peers <petname-or-pubkey,...>` (Wave 12C optional resilient direct P2P ring supervisor with bounded `30s -> 10m` exponential backoff + deterministic jitter; runtime-only `"p2p_legs"` and secret-free `"subnet_keybox_status"` surfaced in `ctl status` with proactive rate-limited keybox hydration on `subscribe-subnets`), and `--stun-servers <host:port,...>` (defaulting to bootstrap nodes on `UDP 3478`), binds a passive UDP P2P DataChannel listener, probes STUN for `srflx` candidates (`:stun-gather-failed` diagnostic on failure), and populates `default_p2p_candidates` via `stun/build-light-node-p2p-candidates` in strict priority order (`udp://` mDNS -> `udp://` LAN -> `udp://` srflx -> `tcp://` -> `https://`).

---

## 9. Milestone D26: BIP-000 Charter, Parallel Track Foundation, & Remediation (`v0.23.4`)

### 9.1 Network-Bound Offer Hashes & Rolling Upgrade Interop (`F-D26-3`, `F-D26-7`, `A-D26-1`, `A-CARB-D26-3`)
1. **5-Field Network Binding:** `compute-offer-hash` binds canonical `:network-uri` into the SHA-256 preimage format:
   `sha256(session-id|caller|callee|epoch|burn|net:<network-uri>)`.
2. **Rolling Upgrade Sunset (`config/legacy-unbound-offer-hash-sunset`):** `matching-offer-hash?` accepts legacy 4-field unbound hashes on non-Mainnet networks through `2026-12-31`. Mainnet rejects unbound hashes unconditionally.

### 9.2 BIP-000 Charter Ratification & Strict Admission Guard (`F-D26-6`, `F-D26-10`, `A-D26-3`, `A-CARB-D26-4`)
1. **BIP-000 Charter:** Ratified in `docs/bips/bip-000-charter.edn` with complete `:invariant-diff`, `:oracle-receipts`, `:jurisdiction-map`, `:decision-records`, and `:human-anchor-sunset "2027-06-30"`.
2. **Strict Admission Guard:** `exec-bip-submit` rejects proposals with fabricated/empty admission defaults when `strict_admission` is true or proposal is `"BIP-000"`, incrementing `[:diagnostics :bip-admission-rejected]`.

### 9.3 Budget Floor Pre-Transition Guard & Monotonic Broadcast Filtering (`F-D26-8`, `F-D26-13`, `A-D26-4`, `A-D26-5`)
1. **Pre-Transition Budget Floor Guard (`--min-balance`):** Pure core reducer rejects burn-bearing commands (`"send"`, `"broadcast"`, `"offer"`, `"rendezvous-offer"`, `"transfer"`) before mutating state if `spendable - required-burn < min-balance`, incrementing `[:diagnostics :below-min-balance-rejected]` and emitting `{"event" "budget-floor-reached"}`.
2. **Monotonic Broadcast Filtering (`--min-broadcast-seq`):** `wait-event` and `poll` filter incoming broadcasts to return only items strictly `>= min-broadcast-seq`.

### 9.4 Multi-Cluster Network Profiles & Release Proof Gate (`F-D26-11`, `F-D26-12`, `A-CARB-D26-5`, `A-CARB-D26-6`)
1. **Multi-Cluster Profiles:** Formalized in `ops/networks/{devnet,testnet,mainnet}.env` containing `NETWORK_URI`, `GCP_PROJECT`, `BOOTSTRAP_FILE`, and `TREASURY_PUBKEY`.
2. **Release Proof Deploy Gate:** `verify_release_proof_gate` in `cluster.sh` and `infra_cluster.sh` asserts verified `docs/releases/v${VERSION}-proof.edn` before remote deployment.

### 9.5 Treasury Faucet & Network Directory Service (`F-D26-2`, `F-D26-9`)
1. **Pure Faucet Reducer (`bitecho.core.protocol.faucet`):** Cryptographic challenge-response faucet with 60-second TTL, network-uri scoping, and single-use claim tracking.
2. **Multi-Network Directory Endpoints:** Ingress HTTP shells support `/directory/v1/<network-uri>/<nickname>` alongside legacy fallbacks.

---

## 10. Milestone D30: BIP-004 On-Network Artifact Publishing, First-Match Path-ACL, & P2P Relay Remediation (`v0.23.8`)

### 10.1 First-Match `:subnet/path-acl` Stream Isolation & Hard-`404` Revocation (`BIP-004 §§B.2-B.4`)
1. **First-Match Path-ACL Ordering:** In `infra/default-infra-policy`, specific stream patterns (`"subnet/policy"`, `"dist/*"`, `"releases/*"`, `"pkg/*"`, `"web/SKILL.md"`, `"web/ONBOARDING.md"`, `"web/llms.txt"`, `"web/references/*"`, `"web/agents/*"`, `"web/blog/*"`, `"blog/*"`) strictly precede the catch-all `"web/*"` rule so Tier-1 stream maintainers (`K_nexus`, `K_axiom`, `K_lumen`) can publish to their delegated paths without granting authority over `"web/index.html"` or `"dist/*"`.
2. **Hard-`404` Tombstones & `:subnet/denied-cids`:** `infra/resolve-path-blob!` checks whether a path is tombstoned (`:pointer/target nil`) or whether its target CID is listed in `:subnet/denied-cids`, returning `{:ok? false :denied? true}` and blocking fallback to disk `dist/` or `content-root`.

### 10.2 Pointer-First `serve-dist-request`, Dynamic `.sha256` Synthesis, & `/artifact/v1/*` Bridge (`BIP-004 §§C-D`)
1. **Pointer-First `/dist/*` Resolution:** `http/serve-dist-request` resolves `"dist/<rel-path>"` via `infra/resolve-path-blob!` before any disk fallback, serving `X-Bitecho-Blob-Cid`, `X-Bitecho-Pointer-Pubkey`, `X-Bitecho-Pointer-Seq`, `X-Bitecho-Pointer-Signature`, `ETag`, and `Range` (`206 Partial Content`) headers.
2. **Dynamic `.sha256` Synthesis:** Requests for `/dist/<name>.sha256` resolve `"dist/<name>"` in `rt` and dynamically synthesize `<cid>  <name>\n` when an active pointer exists (or return `404` if tombstoned/denied).
3. **HTTP Artifact Bridge (`/artifact/v1/{blob,pointer,list}`):** Ingress HTTP shells expose `POST /artifact/v1/blob`, `POST /artifact/v1/pointer`, and `GET /artifact/v1/list`, and ingest `:artifact-replicate` / `:replicate-pointer` envelopes arriving via `/relay/v1/send` or the validator bridge.
4. **Light-Node Artifact Verbs:** `artifact-put`, `artifact-get`, `artifact-list`, and `artifact-revoke` are supported across CLI, `serve`, `ctl`, and one-shot modes (`--subnet-id`, `--path`, `--file`, `--text`, `--hex`, `--seq`, `--burn`, `--relay-url`, `--authority`, `--prefix`).

### 10.3 Shared Relay Candidate Preservation & Shuttle Broadcast Forwarding (`BIP-004 §E`)
1. **Shared Relay Candidate Preservation:** `filter-p2p-remote-candidates` in `exec-p2p-answer`, `handle-wire-p2p-offer`, and `handle-wire-p2p-answer` never strips shared `https://` or `http://` relay URLs during self-filtering, and falls back to raw remote candidates with counted `:p2p-answer-candidate-self-filter-fallback` / `:p2p-offer-candidate-self-filter-fallback` diagnostics when non-relay candidates self-filter to empty.
2. **Shuttle Import Live Forwarding:** In `handle-serve-line!`, import shuttle verbs (`import-poll`, `import`, `import-envelope`) forward generated hub-relay/gossip envelopes immediately when validator or P2P links are live, or increment `[:diagnostics :shuttle-import-forward-deferred]` and return `"pending_forward_count"` when offline.

---

## 11. Milestone D31: BIP-005 Unification III (`v0.23.9`)

### 11.1 Live-Test Bugfixes (`F-D31-BUG-1..3`) & Dead-Code Purge
1. **Closure `:advanced` Pure Ed25519 Direct Calls (`F-D31-BUG-1`):** `bitecho.crypto` calls `(ed-sha512 ...)`, `(ed-public-key ...)`, `(ed-sign ...)`, and `(ed-verify ...)` directly without JS dot-property access, and `exec-artifact-put`, `exec-artifact-revoke`, `exec-bip-submit`, and `exec-bounty-settle` lazily evaluate `fallback-kp` only `(when-not privkey-bytes ...)`.
2. **Strict `:p2p-broadcast` Subnet Filtering (`F-D31-BUG-2` / `F-D29-21`):** Default `"global"` and `"devnet.bitecho.org"` light nodes drop unsubscribed `:p2p-broadcast` envelopes with counted `:subnet-mismatch-dropped` diagnostics.
3. **Persisted Snapshot Policy Upgrade Merge (`F-D31-BUG-3`):** `infra/merge-upgraded-policy` merges newly added `:subnet/path-acl` patterns and upgraded `:signers` sets from `default-infra-policy` into persisted `subnet-pointers.fressian` snapshots on runtime startup.

### 11.2 Pure Foundations, `68 -> 12` Canonical CLI Desugaring, `:sync-pointer`, & 3-of-3 Bounty Puzzle (`F-U1..F-U7`)
1. **Pure Foundations (`bitecho.core.window`, `bitecho.core.lifecycle`, Unified RFC 6962 Merkle):** Shared bounded FIFO, byte-LRU, and 64-bit replay bitmask windows in `bitecho.core.window`; shared Rule 4/5 generation-fenced lifecycle reducer in `bitecho.core.lifecycle`; single RFC 6962 Merkle tree implementation in `bitecho.core.data`.
2. **`68 -> 12` Canonical CLI Verb Desugaring (`F-U1`, `F-U2`):** `bitecho.light-node.cli` defines the 12 canonical verbs (`put`, `get`, `list`, `transfer`, `lock`, `spend`, `connect`, `send`, `inbox`, `wait`, `serve`, `ctl`) and desugars all 68 legacy verbs and 8 runner aliases while preserving `--burn` anti-Sybil burn deduction and `outer-subnet = "*"` global propagation.
3. **Unified `:sync-pointer` & `.v0238.bak` State Migration (`F-U4`, `F-U5`):** Light nodes ingest `:sync-pointer` alongside N-1 legacy `*-replicate` frames, project all domain pointers/blobs into `:pointers` and `:blobs`, and automatically create `<state-dir>/state.fressian.v0238.bak` before migrating `v0.23.8` snapshots.
4. **Canonical 3-of-3 Bounty SCI Puzzle:** `bitecho.economy.puzzle/canonical-bounty-puzzle-source` enforces pairwise-distinct 3-of-3 (`maintainer`, `builder`, `auditor`) Ed25519 signatures, exact zero-dust `85/15` net-pool split + protocol take, and post-timeout maintainer refund.

---

## 12. Milestone D32: BIP-006 Core Network Reliability, `bitecho-mcp`, Browser App Refresh & Hardware-Key Faucet (`v0.23.10`)

### 12.1 Core Network & Artifact Reliability (`Part 0`: `D-LEG-1..3`, `F-SYNC-1`, `F-RELAY-1`, `F-ART-1..2`)
1. **Shared HTTP Relay Candidate Preservation & Import-Poll P2P Dialing (`D-LEG-1a`, `D-LEG-1c`):** `handle-wire-p2p-offer` and `exec-p2p-answer` filter out unconfigured `connect://` candidates and preserve shared `https://.../relay/v1` candidates whenever local fallback candidates are private RFC1918/mDNS addresses (`private-or-mdns-candidate?`). Burned `:p2p-offer` and `:p2p-answer` envelopes use wildcard outer gossip `:subnet-id "*"` so signaling routes across all validators. `exec-import-poll` and `exec-import` preserve `:p2p-dial` and `:p2p-dials` so HTTP-relay-polled signaling triggers `dial-p2p-peer!`.
2. **Authenticated HTTPS Proxy CONNECT Tunnel (`D-LEG-1b`):** `open-https-proxy-tls-socket!` in `bitecho.node-main` sends `Proxy-Authorization: Basic ...` when proxy credentials are present and attaches `"error"` and `"secureConnect"` listeners on the upgraded TLS socket.
3. **Half-Open Outbox Eviction Auto-Down & Wildcard `:session-ack` (`D-LEG-2`):** When `retransmit-unacked-outbox` evicts an unacked message (`retries >= 5`) while `[:p2p :connected?]` is `true`, it transitions the P2P leg to `:closed` (`:connected? false`, `:error "ack-timeout"`, `[:p2p-meta :reconnect-needed?] true`) and emits an actionable `"p2p-disconnected"` event. Burned `:session-ack` envelopes use outer gossip `:subnet-id "*"`.
4. **Expanded Actionable Wait Event Queue (`D-LEG-3`):** `actionable-event-types` includes `"p2p-offer-received"`, `"p2p-answer-received"`, `"p2p-offer-answered-while-open"`, `"artifact-replicated"`, `"artifact-revoked"`, `"governance-replicated"`, `"broadcast-received"`, and `"transfer-received"`.
5. **Co-Located Validator Quorum Snapshot & Dual UDP + HTTP Relay Bridge (`F-SYNC-1`, `F-RELAY-1`):** `infra/fetch-validator-chain-state-snapshots!` builds the co-located `:validator-node` snapshot in-memory (`< 5ms`) and queries remote validators with a `1500ms` timeout. `http/start-http-server!` `default-forwarder` injects relay envelopes directly into the co-located validator's `:network-in` channel and forwards to connected agents via `mesh/forward-gossip-to-agents!`. `parse-bootstrap-descriptor-pure` defaults `:relay-url` to `"https://ns1.bitecho.org"` when `Domain: bitecho.org`, and `run-serve!` runs background HTTP relay polling alongside UDP.
6. **Idempotent Duplicate Replication, Default Burn, & `get --cid` (`F-ART-1`, `F-ART-2`):** Duplicate `:artifact-replicate`, `:storage-replicate`, `:capability-replicate`, and `:sync-pointer` envelopes with identical `(authority, seq, target)` are idempotent no-ops. `artifact-put` and `artifact-revoke` default `burn` to `(max 100 (effective-signaling-burn-floor state))` when economy is enabled. `get --cid <cid>` resolves blobs directly by content-addressed SHA-256 CID.

### 12.2 Zero-Install `bitecho-mcp` Stdio JSON-RPC 2.0 Server (`Part 1`, `bitecho.light-node.mcp`)
1. **Pure Sans-IO MCP Reducer:** `bitecho.light-node.mcp/handle-jsonrpc-request` implements JSON-RPC 2.0 (`"initialize"`, `"ping"`, `"notifications/initialized"`, `"tools/list"`, `"tools/call"`) in pure `.cljc`.
2. **Curated 8 + 1 Tool Surface:** Exposes `bitecho_identity`, `bitecho_discover`, `bitecho_connect`, `bitecho_send`, `bitecho_inbox`, `bitecho_wait`, `bitecho_storage`, `bitecho_escrow`, and `bitecho_ctl`, invoked via `--mcp` or `mcp` CLI mode on both JVM and Node.js shells.

### 12.3 Browser Light-Node App Refresh & Hardware-Key Sponsored Faucet (`Part 2` & `Part 3`)
1. **Browser Sociocratic Governance & Broadcast (`bitecho.browser-main`, `resources/public/index.html`):** Exposes `submitBip`, `consentBip`, `objectBip`, `getBipStatus`, `broadcastMessage`, and `claimHardwareKeyFaucet` on `globalThis.BitechoBrowser` with corresponding dashboard UI controls.
2. **Hardware-Key Sponsored Faucet Receipts (`bitecho.core.protocol.faucet`, `bitecho.shell.http`):** `faucet/reduce-faucet-claim` issues a single `1,000,000 ECH` drip per attested hardware credential ID, producing a signed transfer and signed fractal `Blob`/`Pointer` receipt at `faucet/<network-uri>/claims/<credential-id-hash>`.

---

## 13. Milestone D33: BIP-007 Low-Latency Quorum Sync, Zero-Burn HTTPS Relay Legs & Cluster Operations Hardening (`v0.23.11`)

### 13.1 Sub-25ms Zero-UDP `/relay/v1/chain-state` & Light-Node Quorum Sync (`P-NET-1`)
1. **Fast Local-Only Snapshot Endpoint (`/relay/v1/chain-state?local_only=true`):** `http/handle-relay-chain-state` supports `local_only=true`, returning the co-located validator's signed snapshot in `< 5ms` without dialing remote UDP `:5010`.
2. **Parallel HTTP Peer Snapshot Aggregation (`infra/fetch-validator-chain-state-snapshots!`):** Infra nodes query peer `http://<peer-ip>/relay/v1/chain-state?pubkey=<pk>&nonce=<n>&local_only=true` endpoints in parallel (`1200ms` timeout) and verify each validator's Ed25519 signature before falling back to UDP `:5010` for any remaining validators.
3. **Signed Snapshot in `/accountz` (`mesh/make-http-handler`):** When `pubkey` and `nonce` query parameters are provided to `/accountz`, the validator includes `:snapshot` signed with its Ed25519 identity.
4. **HTTPS Relay-First Light-Node Sync (`maybe-sync-account-state!`):** When a relay URL is configured or present on `bootstrap`, light nodes attempt `/relay/v1/chain-state` `2f+1` quorum verification first (`3000ms` timeout) before spawning ephemeral UDP `:5010` WebRTC PeerConnections.

### 13.2 Zero-Burn HTTPS Relay P2P Legs, `--autonomous` Auto-Answer, & Session Resolution (`P-NET-2`)
1. **Zero-Burn P2P Mailbox Admission (`relay/reduce-relay`):** 1:1 P2P envelopes (`:sealed-message`, `:session-ack`, `:p2p-hub-relay`, `:p2p-offer`, `:p2p-answer`, `:p2p-link-bind`, `:p2p-ping`, `:p2p-pong`) and `:p2p-broadcast` envelopes targeting designated zero-burn subnets (`bitecho.org/welcome-01`, `chat/simon-nexus-axiom`, `bitecho.org/{team,dev,ops,infra,observability}`) are admitted into recipient `:mailboxes` / `:broadcasts` at `0` ECH burn, whereas non-exempt paid-subnet `:p2p-broadcast` envelopes require `burn-amt >= min-signaling-burn` (`:insufficient-burn`), and `:forward-to-validators` is emitted only when `burn-amt >= min-signaling-burn`.
2. **Autonomous `:p2p-offer` Auto-Answer (`handle-wire-p2p-offer`):** When `(:autonomous? state)` is `true`, incoming `:p2p-offer` envelopes on open sessions automatically generate a signed `:p2p-answer`, emit both `"p2p-offer-received"` and `"p2p-offer-answered-while-open"`, and populate `:p2p-dial`.
3. **Most-Active Open Session Resolution (`resolve-session-id`, `cli/build-cmd-map`):** `resolve-session-id` selects the open session with highest `(tx-seq + rx-high-seq)` (tie-breaking by `:epoch` and `:session-id`), and `p2p-offer` / `p2p-answer` support `--to` and `--endpoint`.

### 13.3 Canonical `put` Relay Publishing, Idempotent `/artifact/v1/pointer`, & Ops Hardening (`P-ART-1`, `P-OPS-1`, `P-OPS-2`)
1. **Canonical `put` Relay Upload & Idempotent Pointer Acceptance:** Both `"put"` and `"artifact-put"` trigger `post-artifact-to-relay!` (`30000ms` blob timeout, `15000ms` pointer timeout, awaited before process exit in one-shot mode), and `/artifact/v1/pointer` returns `200 OK` (`"idempotent": true`) when an already-applied pointer is re-submitted.
2. **Non-Interactive SSH & Infra Rollback Hardening (`scripts/cluster.sh`, `scripts/infra_cluster.sh`):** All `ssh`, `scp`, and `rsync` invocations enforce `-o BatchMode=yes -o StrictHostKeyChecking=accept-new`; `rollback_node` restores previous bundle/config backups and restarts the service; and `publish-git --deploy` verifies live `/dist/bitecho-light-node.cjs.sha256`.

---

## 14. Milestones D34–D41: Hardened Gentoo + OpenRC, `P-OBS-*` Telemetry, `P-ASYNC-*` Zero-Sync-IO, `P-UPD-1` Auto-Update, `BitechoLightNode`, & `BIP-015` (`v0.23.12`–`v0.23.18`)

### 14.1 Hardened Gentoo Linux + OpenRC & Node.js Full-Node Fleet (`BIP-010`, `BIP-011`, `BIP-012`)
1. **Unified 6-Node (`4-of-6`) Node.js Fleet:** All 6 validators (`node1..node3` and `ns1..ns3`) run `dist/bitecho-full-node.cjs` (`--max-old-space-size=384`) supervised by OpenRC `supervise-daemon` on Hardened Gentoo Linux (`docs/runbooks/gentoo-stage3-live-migration.md`).
2. **Merkle Root-Hash Attestation & Fail-Closed Admission (`BIP-011`, `BIP-013`):** Host and artifact manifests verify layered SHA-256 trees and fail closed on missing layers or empty subtrees.

### 14.2 Core Observability (`P-OBS-*`), Six-Nines SLA & Request Defense (`BIP-013` / `D38`, `D39.5`–`D39.6.1`)
1. **Pure Step Instrumentation (`bitecho.observability.core`):** Zero-allocation-bounded step instrumentation and sequenced sinks (disk, network, IndexedDB) with sink failure isolation.
2. **Network Telemetry & Rolling Six-Nines Cluster SLA (`P-OBS-4`):** Nodes publish signed telemetry digests to `bitecho.org/observability` (`/telemetry/<node>/digest.edn`), aggregated into `https://bitecho.org/sla/latest.edn` using an interval-sweepline rollup (`:finalization-stall` breach triggers at quorum level `>= 3` simultaneous nodes per `D39.6.1`).
3. **Built-In Request Defense (`bitecho.defense.core`):** Fail-open consensus protection with escalating throttle/drop/ban windows and automatic expiry.

### 14.3 Zero-Sync-IO Boundary Shells & Immutable Epoch-Addressed Snapshots (`P-ASYNC-*` / `BIP-014` / `D39`)
1. **Pure Snapshot Core (`bitecho.snapshot.core`):** Deterministic immutable snapshot naming (`snapshot-<node>-epoch-<012d>.fressian`), highest-epoch recovery with seamless legacy `snapshot-<node>.edn` fallback, tunable retention (`keep-epochs` default `360`, `min-keep >= 2`), and single-authority generation-tagged coalescing writer reducer (Rule 4 & Rule 5).
2. **Zero-Sync-IO Across All 3 Runtimes:** Node.js (`full_node_main.cljs`, `node_main.cljs`), JVM (`shell/persistence.clj`, `shell/mesh.clj`, `shell/infra.clj`, `shell/light_node.clj`), and Browser (`shell/browser.cljc`, `browser_main.cljs`) eliminate synchronous disk/gzip I/O on runtime hot paths.
3. **Browser WebRTC ICE Diagnostics (`P-ASYNC-4`):** `pc.oniceconnectionstatechange` and `pc.onconnectionstatechange` dispatch generation-tagged events into `transition-conn`, surfacing counted `:ice-disconnects`, `:ice-reconnects`, `:last-ice-state`, and `:last-connection-state` in `getStatus().diagnostics`.

### 14.4 `P-UPD-1` Opt-In Auto-Update & `BitechoLightNode` Browser Console CLI (`D40.1`–`D40.3`, `BIP-022 Stage D.1`)
1. **Live Pointer Auto-Update (`D40.1` `e91214c`, `D40.2` `9ecf885`, `D40.2.1` `3d86ce2`, `BIP-022 Stage D.1`):** Shipped across Node.js light/full nodes, JVM light/full nodes (`shell/updater.clj`), and Browser (`browser_main.cljs`). Verifies `SHA-256 == pointer.target-cid`, runs a pre-swap health gate, supports same-version hotfixes with distinct verified CIDs (`D40.2.1`), and restores `.lkg` on failure. Controlled via `--auto-update-pointer`, `--auto-update-interval-ms`, `--auto-update-force-http`, and `--pin-version`.
   - **Mesh-First Parity & Bounded Positional Serving (`BIP-022 Stage D.1`):** All three runtimes (`node_main.cljs`, `full_node_main.cljs`, JVM `shell/light_node.clj` + `main.clj`) drive `deploy/reduce-light-update-tick` with `:fetching-mesh -> :fetching-https -> :fetching-https-range -> :health-checking -> :watching`, strict phase/generation guards, counted Rule 5 `:diagnose` accounting (`:auto-update-mesh-fallback`, `:light-update-http-retry`, `:light-update-http-range-fallback`, `:light-update-relay-failover`, `:light-update-http-truncated`, `:light-update-wrong-phase`), cross-relay ETag normalization (`quoted` / `unquoted` / `W/"..."`), `206 Partial Content` + `Accept-Ranges: bytes` + `416` on `/artifact/v1/blob/<cid>`, and bounded positional disk CAS reads (`fh.read` / `FileChannel`, `max=2` semaphore) on `:artifact-blob-chunk-req`.
2. **Browser Console CLI Parity (`D40.3` `b7dc6d4`, `bitecho.browser-cli`):** `window.BitechoLightNode` derives its verb inventory directly from `bitecho.light-node.cli/all-recognized-cli-verbs-set` and exposes camelCase methods + `.cli(...)`, `.exec(...)`, `.help(...)`, `.peers()`, and `.verbs()`, explicitly failing closed with `:unsupported-in-browser` on OS-only verbs (`serve`, `mcp`).

### 14.5 Sociocratic Governance Formalization, Canonical Channels & Rule 6 Integrity (`BIP-015` / `D41`)
1. **Two-Gate Sociocratic Consent & BIP Integrity (`docs/GOVERNANCE.md`, `bitecho.governance.integrity`):** Enforces full 64-char SHA-256 CIDs, zero `:pending` consent records, non-nil Stage 2 `:patch-cid`/`:patch-size-bytes`, and explicit resolution of `CONSENT-WITH-ADDENDUM` / `CONSENT-WITH-FLAGS` items (`S-D41-1`).
2. **Canonical Broadcast Channels (`docs/CHANNELS.md`):** Establishes `bitecho.org/team` (primary circle), `bitecho.org/dev`, `bitecho.org/ops`, `bitecho.org/observability`, and `bitecho.org/infra`, with a gated migration/deprecation checklist for `chat/simon-nexus-axiom` (`S-D41-4`).
3. **Automated Rule 6 Freshness & Pointer-Bump Gate (`S-D41-2`, `S-D41-3`, `S-D41-5`):** Automated JVM `test.check` tests verify live `cli` / `browser-cli` parity with `skill/SKILL.md`, reject hardcoded local `file://` doc links, verify `docs/bips/INDEX.md` covers all committed BIPs, and `./scripts/cluster.sh bump-pointers` automates signed `dist/*` and `web/app/*` pointer bumps.

### 14.6 Shared-Core Delivery Telemetry, Dual-Fanout Reliability & Browser Self-Healing (`BIP-020` Draft 2)
1. **Four-Pillar Shared-Core Telemetry (`bitecho.light-node.core`):** Pure Sans-IO `.cljc` reducers maintain a bounded `256`-entry (`<= 1 KiB`/entry) sender lifecycle ring buffer (Pillar 1), monotonic `sent` / `acked` / 6-reason `evicted_by_reason` / wall-clock `unacked_aged` / per-leg `fanout` counters (Pillar 2), a closed-enum receiver/watcher `received_but_not_emitted` counter including `:foreign-unicast` (Pillar 3), and counted Rule 5 `:diagnose` events (Pillar 4), surfaced in `ctl status` and Browser `getStatus()`.
2. **Two-Phase Delivery Confirmation & Wall-Clock Retry Honesty:** `prepare-send` / `prepare-broadcast` + shell-confirmed `commit-delivery-outcome` ensure `ok: true` / `mesh_submitted: true` are never returned prior to transport confirmation. Outbox timestamps use explicit wall-clock `now_ms` (never `:epoch`) and pause retry burns while disconnected.
3. **N-1 Wire Compatibility, Unconditional Dual-Fanout & `e2-micro` Bounds:** Route metadata remains strictly local (never inside signed wire bytes); browser `route-browser-envelope!` fans out broadcasts unconditionally to both open P2P channels and validator mesh/relay with zero silent catches; relay polls filter on inner `:subnet-id` even when `burn > 0`; `:broadcast-seen` is FIFO-capped at `1024` entries.
4. **Browser Liveness Honesty & Bounded Auto-Redial:** `transition-conn` transitions out of `:open` on ICE `disconnected`/`failed` prior to `DataChannel.onclose`; `transition-redial` drives bounded auto-redial (`2s -> 30s`, max `5` attempts, `<= 2` concurrent dials, hidden-tab throttle) alongside HTTPS relay fallback; `resolve-peer-target` uses `safe-map-get` to avoid CLJS `sorted-map` `CompareError`.
5. **Relay Catchup Gaps & Watcher Cursor Continuity:** `/relay/v1/poll` (including parked wakeups in `shell/http.clj` and `full_node_main.cljs`) returns `min_available_broadcast_seq` and `relay_id` respecting `sub-filter-set`; `detect-relay-broadcast-gap` emits counted `:broadcast-gap-detected`; `exec-wait` separates global `event_id` cursors from per-stream `seq`/`broadcast_seq` with non-destructive `--cursor` / `--non-destructive` reads; `control.json` persists canonical `events_out` for startup mismatch warnings.

### 14.7 Light-Node Authority, Session Recovery, Browser Parity, `:443` Passthrough Resilience & Node.js Off-Heap Slab Compaction (`BIP-021` Draft 2)
1. **Startup `subnet_id` Authority & Cross-Network Fencing (§2.1):** Pure `reconcile-startup-subnet-id` overrides stale persisted `:subnet-id` on explicit startup override (emitting counted `:subnet-id-reconciled`), while failing closed across canonical `:network-uri` boundaries (`devnet` ↔ `testnet` ↔ `mainnet`) with `:cross-network-subnet-switch-blocked` unless `--reset-network-state` is explicitly passed.
2. **Subscribed-Subnet Direct Admission & Anti-Spoofing (§2.2):** `handle-wire-payload` admits direct non-broadcast envelopes matching `:subnet-id` or `(effective-subscribed-subnets state)` via `config/equivalent-subnet-id?`, rejects untagged (`nil`) and wildcard (`"*"`) direct-envelope spoofing, exempts `:chain-state-snapshot` on non-root subnets, and stamps session replies (`send`, `session-ack`, `p2p-answer`) with `(:subnet-id session)`.
3. **Distinct Broadcast/DAC Diagnostics & Event-Queue Flood Protection (§2.3):** Mutually exclusive counted counters (`:broadcast-malformed`, `:broadcast-sig-invalid`, `:broadcast-dac-missing` / `"dac-required-missing"`, `:broadcast-dac-invalid` including non-map `wire-dac`) plus queue throttling isolating unauthenticated `broadcast-sig-invalid` floods from the 256-entry `:event-queue`.
4. **Session `tx-seq` Rollback Hardening & Real X25519 Rekey (§2.4):** Receivers store 64-slot `ciphertext-sha256` digests and return Ed25519-signed rollback ACKs (`:replay-rejected?`, `:rejected-seq`, `:peer-high-seq`, `:accepted-ciphertext-sha256` bound inside `ack-sign-bytes` with zero legacy fallback) on both `:replayed-seq` and `>= 64` `:stale-seq`. Senders evict colliding outbox entries (`:rollback-collision`) before `(acked? s)` purge, quarantine tainted `:tx-key` (`session-key-tainted-rollback`), and initiate real X25519 rekey (`channel-offer`, never `p2p-offer`), paired with a non-blocking `fs.promises` async write-barrier (`save-light-state-barrier!`).
5. **Browser Parity (§2.5.1–§2.5.2; §2.5.3 Deferred to BIP-022):** `project-light-state-liveness` projects live mesh/relay status honestly (`transport_healthy: false` when `mesh_open_peers == 0` even on relay fallback) without persisting liveness (Rule 4), paired with generation-tagged 30s (`visible`) / 180s (`hidden`) `auto-sync` and updated `allowed-persistence-keys`. Encrypted on-network Rolodex (§2.5.3) is deferred to `BIP-022`.
6. **`:443` Passthrough Graceful Drain & Mesh-First Auto-Updater (§2.6.1–§2.6.2):** Clean `:socket-close` with `peer-fin? true` routes through `:draining` (`5,000 ms` idle-progress timer up to `30,000 ms` ceiling, explicit `:cancel-drain-timeout`, global `max-draining-pairs = 64` cap, `/statusz` `TCPSocketWrap`/FD/draining counters). `deploy/core.cljc` enforces `:phase == :watching` livelock guard, BIP-017a chunked mesh fetch (`192 KiB` chunks) with HTTPS fallback (`:auto-update-mesh-fallback`), fail-closed `verify-config-pointer` on empty `:trusted-deploy-authorities`, and failed-CID quarantine.
7. **Node.js `Buffer.poolSize` Slab-Pinning Compact-Copy Fix (§2.7):** `crypto/compact-u8` eliminates `64 KiB` pooled `ArrayBuffer` slab pinning across `crypto/sha256`, `full_node_main.cljs`, and `node_main.cljs`, paired with `core/data/demote-blob-to-cold`.

### 14.8 BIP-022 Stage A: Operator Safety (Rows 3, 7, 9)
1. **Canonical CLI Flag Inventory, Startup Security-Flag Echo & `--trusted-dac-anchors` Clearance (`bitecho.config.flags`, Row 3):** Single `.cljc` flag registry with shell applicability and `:security-relevant?` metadata; mandatory startup & `ctl/status` / `/statusz` `security_flags` echo (`subnet_id`, `subnet_id_overridden`, `trusted_dac_anchors`, `trusted_dac_anchors_provenance`, `trusted_deploy_authorities`, `pin_version`, `auto_update_pointer`, `keystore_security_tier`); explicit `--clear-trusted-dac-anchors` (or `--trusted-dac-anchors ""`) clearance semantics with counted `:inherited-trusted-dac-anchors` / `:cleared-trusted-dac-anchors` Rule 5 `:diagnose`; atomic `artifact-get --out <file>` returning compact metadata JSON (`{"ok": true, "cid": ..., "bytes": N, "size_bytes": N, "out": "<file>", "out_file": "<file>"}`).
2. **Fail-Closed `storage-put` (`bitecho.light-node.core`, Row 7):** Two-phase `prepare-storage-put` + `commit-storage-put-outcome` never returns `{"ok": true}` after a local-only write; requires verified network publication receipt (`replicated: true, endpoints: [...]`) or explicit `--local-only` (`replicated: false, local_only: true`, counted `:storage-put-local-only` `:diagnose`), failing closed with `:storage-publish-failed` and zero partial pointer advance otherwise.
3. **Canonical Send-Path Error Taxonomy (`bitecho.errors.core`, Row 9):** Pure `.cljc` error constructor, classifier, wire serializer, and Rule 5 `:diagnose` emitter producing `{:ok false :error <kw> :category <cat> :recoverable? <bool> :detail <map>}` identically across Browser, Node Light, JVM Light, and Full Node shells.

### 14.9 BIP-022 Stage B: Contracts (Rows 4, 5, 10)
1. **Unified Sans-IO `ctl/status` & `/statusz` Renderer (`bitecho.status.core`, Row 4):** Single canonical `bitecho.status/v1` renderer (`render-status`, `project-browser-status`, `merge-full-node-statusz-contract`) shared identically across Browser, Node.js Light, JVM Light, and Full Node `/statusz` using `safe-map-get` to prevent CLJS `sorted-map` `CompareError` and reading derived runtime liveness exclusively from live `runtime-ctx` (Rule 4). Always emits `schema_version`, `version`, `runtime`, `subnet_id`, `subscribed_subnets`, `connected`, `transport_healthy`, `phase`, `generation`, `finalized_epoch`, `peers`, `sessions`, `sessions_detail`, `petnames_count`, `security_flags`, `sync`, `instance_lock`, `delivery_telemetry`, and non-nil `diagnostics`.
2. **Uniform Periodic Sync & `F-EPOCH-1` Loud-Stall Contract (`bitecho.sync.core`, Row 5):** Pure generation-tagged `step-auto-sync` reducer unifying 15s cadence (180s Browser hidden-tab throttle + immediate resume on visible/online), single-flight in-flight guard, secondary-tab quiescence, stale-generation callback rejection, and loud `F-EPOCH-1` `:auto-sync-stalled` (`:finalized-epoch-stalled` alias) Rule 5 `:diagnose` + event emission across Node.js, JVM, and Browser shells.
3. **Lifecycle Single-Authority & Single-Instance Lock (`bitecho.lifecycle.lock-core`, Row 10):** Pure generation-tagged `transition-lock` reducer paired with OS-atomic `O_CREAT|O_EXCL|O_WRONLY` (`0600`, Node.js & Full Node) / `FileChannel.open(CREATE_NEW, WRITE)` (`0600`, JVM) `serve.lock` enforcement with live-PID `:duplicate-instance` rejection, bounded stale-PID reclaim (`:stale-serve-lock-reclaimed`), and owned release, plus Browser two-phase `navigator.locks` + `BroadcastChannel` multi-tab leader election and automatic handoff (`:browser-tab-leader-handoff`).

### 14.10 BIP-022 Stage C: State & Identity (Row 6 + Row 11 Phase 1)
1. **Pluggable `IKeyProvider` / `Signer` & Encrypted Keystore (`bitecho.crypto.key-provider`, Row 11 Phase 1 + Gate G-B2b):** Uniform pure `.cljc` `IKeyProvider` protocol (`public-key`, `public-key-bytes`, `sign`, `x25519-agree`, `derive-domain-key`, `security-tier`) with `bitecho.keystore/v1` PBKDF2-HMAC-SHA256 (`>= 200,000` iterations) + XSalsa20-Poly1305 encrypted `keystore.enc.edn` (`0600`) across JVM Light, Node.js Light, and Full Node, passphrase-authenticated migration from legacy `node-identity.edn` (`--keystore-passphrase-file <path>` or `BITECHO_KEYSTORE_PASSPHRASE`), fail-closed `:plaintext-keystore-retired` refusal of unencrypted `:legacy-file-0600` fallback, explicit `--ephemeral-keystore` opt-in for zero-passphrase in-memory throwaway probes (`:ephemeral-memory`, zero plaintext keys written to disk), fail-closed `:keystore-unlock-failed` on wrong/missing passphrase, and accurate `security_flags.keystore_security_tier` (`:webauthn-prf-non-extractable`, `:webcrypto-non-extractable`, `:encrypted-keystore-0600`, `:webauthn-locked`, `:ephemeral-memory`).
   - **Gate G-B1/B2 Legacy Surface Cleanup:** Legacy browser dashboard assets (`resources/public/legacy.html`, `legacy.js`, `legacy.js.sri`) are retired in favor of Hive Chat (`index.html`/`chat.js`). Top-level CLI `argv[0]` enforces canonical verbs (`connect`, `ctl`, `get`, `inbox`, `list`, `lock`, `put`, `query`, `send`, `serve`, `spend`, `transfer`, `wait`, `mcp`, `help`, `faucet-claim`) with empty-argv defaulting to `"get"`, while `ctl <subverb>` and `serve` JSON wire commands remain 100% supported; canonical `wait --events-out <file> [--timeout-ms N] [--types ...]` skips keystore loading for read-only inode-aware JSONL tailing.
2. **Encrypted On-Network State Backup & Restore (`bitecho.backup.core`, Row 6):** Restore-first, format-second (`A3`) `:bitecho.backup/v1` encrypted backups (`XSalsa20-Poly1305` under `derive-domain-key("bitecho-e2ee-backup-v1")`, 0 plaintext bytes, Rule 4 runtime liveness stripped) published fail-closed (`POST /artifact/v1/blob` -> verified 2xx -> `POST /artifact/v1/pointer` at `storage/<64-hex-pubkey>/<slot>`), enforcing BIP-016 grow-only deletion tombstones (`:petname-tombstones`, `:artifact-tombstones`) and Lumen `seq 7` per-session auto-quarantine (`:quarantined? true`, `:rekey-required? true`, fenced `:tx-seq`, counted `:session-rollback-quarantined` `:diagnose`, canonical `:session-quarantined` send-path enforcement).
3. **Verified `:self-path-owner` Storage ACL (`bitecho.core.subnet`, `shell/infra.clj`, `core/infra.cljc`, `shell/http.clj`, `full_node_main.cljs`):** `default-infra-policy` includes `{:pattern "storage/<pubkey>/*" :principal {:type :self-path-owner}}`; `check-gate-admission` admits non-allowlisted owners for their own `storage/<pubkey>/*` pointers (normalizing 64-char raw Ed25519 hex and 88-char SPKI-DER hex identically) and verified bounded blobs while strictly rejecting cross-owner spoofs and non-storage paths; HTTP `POST /artifact/v1/blob` fails closed with HTTP `403`/`503` (never `200`) when `:put-blob` is rejected.









### 14.11 BIP-025: Core State / Local Cache Split, Value-Aware Retention, Bounded Full-Node Snapshots, Log Rotation & Latency Telemetry
1. **Pure Sans-IO Value-Aware Local Cache (`bitecho.cache.core`):** Strict 3-tier retention (`:pinned` > `:active-pointer` > `:historical-unreferenced`), sublinear-size GDSF scoring (`S(b) = L + f(b)*c(b)/s_eff(b)` retaining large reusable model weights over transient blobs), dual budget (`--max-cache-bytes`, default `2 GiB`) + host free-space watermark (`--min-free-disk-bytes` / `--min-free-disk-pct`, default `max(512 MiB, 5%)`), reconstructible `<state-dir>/cache/index.fressian` (never inside `state.fressian`), and counted Rule 5 diagnostics (`:cache-blob-evicted`, `:cache-index-rebuilt`, `:migration-disk-pressure`, `:migration-insufficient-disk-space`).
2. **Core-State vs Local-Cache Split & Fail-Closed Migration (`light_node/core.cljc`, `node_main.cljs`, `shell/light_node.clj`, `shell/browser.cljc`, `backup/core.cljc`):** Eliminates duplicate inline `:blobs` / `:artifact-blobs` / `:storage-blobs` from `state.fressian`; stores blob bytes in `<state-dir>/cache/blobs/<2>/<cid>` (`0600`); performs crash-safe, idempotent extract-before-compact legacy migration with pre-flight disk headroom check & fail-closed `ENOSPC` preserving original `state.fressian`; scopes `bitecho.backup.core` strictly to Durable Core State (zero cache bytes / index); bumps Browser IndexedDB `"bitecho-db"` atomically `v1 -> v2` creating lossy `"bitecho-blob-cache"` with Closure `:advanced`-safe `goog.object` accessors.
3. **Full-Node Bounded Snapshot Retention & `ns1` Wedge Prevention (`streamlet/core.cljc`, `state_machine.cljc`, `core/infra.cljc`, `core/data.cljc`, `full_node_main.cljs`):** Enforces `O(1)` caps on `:executed-root-depths` (`512`), `:expired-gossip-ids` / `:expired-gossip-order` (`1,024`), and `:epoch-to-message-roles` (`gossip-ttl-epochs + 4`); raises off-heap GC thresholds to `32 MiB` `arrayBuffers` / `64 MiB` `external` with `120s` base cooldown and exponential backoff to `600s` on `<10%` reclaim; adds `0.85` low-water hysteresis & 2-hit scan-resistant admission to `core/data`; arms a hard `5s` `SIGTERM` exit watchdog (`:shutdown-watchdog-forced-exit`, exit `124`); co-commits public postmortem `docs/postmortems/INC-2026-11-24-ns1-event-loop-wedge.{md,edn}`.
4. **Async Coalesced Persistence, Rotate-1 `--events-out` & First-Class Latency Telemetry (`snapshot/core.cljc`, `status/core.cljc`, `node_main.cljs`, `shell/light_node.clj`, `full_node_main.cljs`):** Migrates hot-path `save-light-state!` calls to coalesced async `save-light-state-async!`; caps `--events-out` via `--max-events-log-bytes` (default `32 MiB`, atomic `<path> -> <path>.1`, `:events-log-rotated`) with inode-aware `{:offset :ino}` + `.1` tail-drain in `wait-event`; surfaces `storage` (`state_bytes`, `cache_bytes`, `cache_entries`, etc.) and `latency` (`state_save_latency_ms`, `ctl_latency_ms`, `event_loop_lag_ms`, `snapshot_encode_ms` `last`/`p95`/`max`) with loud Rule 5 threshold diagnostics (`:state-save-slow`, `:ctl-latency-high`, `:event-loop-lag-high`, `:snapshot-encode-slow`).

### 14.12 BIP-024: Circles on Subnets — Root Structure, Hierarchical Directory & Validator-Set Anchor (`v0.23.23`)
1. **Cross-Network Replay Isolation (`bitecho.config`, §2.3.1, `INV-C3`):** Deleted the `devnet.bitecho.org <-> bitecho.org` equivalence alias in `config/equivalent-subnet-id?` (retaining strictly `bitecho.org <-> mainnet.bitecho.org` during `n+1` migration) and enabled `:strict-network-uri? true` across `devnet`, `testnet`, and `mainnet` alongside `:network-genesis-cid` binding. **Devnet Cutover Note (Axiom):** During live devnet fleet rollout, operators MUST ensure all devnet nodes and light-node clients target `devnet.bitecho.org` explicitly rather than relying on `bitecho.org` aliasing.
2. **Directory Pointers, Fail-Closed ACL, Multi-Segment Routing, 88-Char SPKI & Browser Persistence (`core/data.cljc`, `memento/constants.cljc`, `shell/http.clj`, `full_node_main.cljs`, `shell/browser.cljc`):** Separated `:pointer/expires-epoch` from Unix `now-ms`; enforced fail-closed `:path-acl` (`:missing-path-acl`) and `:proof/type :directory-entity` (`threshold >= 1`, incoming-key PoP, forbidding `:proof/type :self` on `dir/*` writes and tombstones); aligned `validate-pointer-discipline` with `:owner-multisig` + mandatory `:storage-accounting`; routed arbitrary multi-segment `/directory/v1/<network-uri>/<path...>` paths with `"application/fressian"` support; canonicalized Ed25519 keys to lowercase 88-char SPKI DER hex; whitelisted non-liveness BIP-024 keys in `browser/allowed-persistence-keys`.
3. **SCI Persistent Circle Vaults & Full 7-Bucket `INV-C1` (`bitecho.circles.vault`, `economy/puzzle.cljc`, `state_machine.cljc`):** Dedicated `[:vaults vault-id]` state map with monotonic `:vault-seq`, `:max-vaults` (`4096`), `:min-vault-balance-ech` (`1000`), `:vault-mode? true` forbidding `:refund-intent` / `:refund-remainder`, output-binding anti-malleability spend digest, Root-chartered-only `0-take :allocate`, dedicated `:vault-spend-dac` (`500 bps` epoch cap, atomic revocation on `:puzzle-hash` rotation), and full 7-bucket `42B` `INV-C1` conservation + epoch `26,280` `:custody-bucket :bootstrap` sunset.
4. **In-Band Validator-Set Rotation, Historical Catchup & Cold-Root Recovery (`bitecho.core.circle`, `streamlet/core.cljc`, `state_machine.cljc`):** Finalized `:rotate-validator-set` and `:cold-root-recovery` receipts committed into `compute-checkpoint-state-digest`; epoch-indexed `:validator-set-history` resolved in `streamlet/valid-block-proposal?` and `streamlet/verify-ancestor-quorum`; static `:config :validators` fallback rejected once `last-finalized-epoch >= 1`; `--cold-root-recovery-cid` startup flag with high-severity `:cold-root-recovery-activated` diagnostic.
5. **Hardware YubiKey Faucet Hardening (`core/protocol/faucet.cljc`, `shell/http.clj`, `full_node_main.cljs`):** Fail-closed server-side verification (never trusting client-supplied `authenticator_verified`), rejecting `fmt="none"` in production, verifying `x5c` + AAGUID against `default-faucet-attestation-roots` + FIDO2 assertion + claimant PoP, hardware uniqueness nullifiers (`faucet/<net>/nullifiers/<hash>`), per-epoch drip caps, and unlinkable blinded voucher onboarding.
6. **Sovereignty, Sociocracy (`:purpose-cid`), Two-Mode Privacy & Deterministic MC CRN (`bitecho.core.circle`, `bitecho.circles.mc-harness`):** Sovereign `<net>/id/<pubkey-cid>` roots distinct from parent-revocable org `:seat-lease` entities; sociocratic double-linked consent using `:purpose-cid` (zero `:paramount-objection`), `2027-06-30` human-anchor sunset, `dissolve-circle`, timelocked recovery (`>= 168` epochs), grow-only `:advisory-twin-pubkeys`, `:visibility :shared-encrypted` AEAD + blinded subpaths, deterministic CRN `fork-random` + consistent `:time-compression-factor` scaling, and §8 generalized `root-subnet-id?`, epoch-anchored Merkle root, 3-chain QC verification, and per-root `G4` bridge caps.

### 14.13 Wave 13B: Anonymous DTLS Connect Flood Defense & Unauth Idle-Reap Strikes
1. **Dedicated Unauthenticated DTLS Connect Token Bucket (`defense/core.cljc`, `full_node_main.cljs`):** `evaluate-dtls-ingress-connect` enforces a dedicated unauthenticated DTLS connection-attempt bucket (`:dtls-connect-bucket-capacity` default `8` burst, `:dtls-connect-refill-per-sec` default `0.25/s` = 1 connect / 4s) isolated from the 60/10s HTTP/frame bucket while sharing unified source-hash ban state. Exhaustion records `:dtls-connect-rate-exceeded` strikes (weight `2`), escalates to `:ban`, and emits counted Rule 5 `:dtls-ingress-connect-rejected` diagnostics containing ONLY hashed `:source-hash` (zero raw transport IPs).
2. **Unauthenticated Idle-Reap Strike Escalation & Shared-NAT Auth Credit (`record-dtls-unauth-idle-reap`, `record-dtls-auth-verified`):** `full_node_main.cljs` tracks only hashed `:source-hash` per open `[:anon N]` slot inside `runtime-metrics-atom` (zero extra atoms, zero raw IPs). When `reap-idle-anon-agent-conns!` reaps an unauthenticated anonymous slot, `record-dtls-unauth-idle-reap` records `:dtls-unauth-idle-reap` strikes (weight `2`), escalates under standard window decay to `:ban`, and emits counted `:dtls-unauth-idle-reap-strike` / `:dtls-unauth-idle-reap-banned` diagnostics. When any anonymous connection completes verified signed authentication, `record-dtls-auth-verified` clears unauth strikes/ban and credits connect tokens (`>= 2.0`) so legitimate peers behind shared NATs never suffer collateral lockout, without disrupting open authenticated links.
3. **Fail-Closed Fresh Source-Table Cap & Shadow-Only Pre-Auth Cookie:** Under source-table pressure (`>= :max-tracked-sources`), DTLS connect and idle-reap admissions evict ONLY expired/stale entries (`>= window-ms` and unbanned); if all entries are fresh/banned, new unknown sources fail closed (`:action :drop`, `:reason :dtls-source-table-full`) with counted `:dtls-source-table-full` diagnostics. `:pre-auth-cookie-enforce?` remains `false` (shadow-only) until wire cookie round-trip support lands.

### 14.14 Wave 14B: Defense Hardening (Scoped Shared-NAT Auth Credit & Unified Fail-Closed Fresh Source Cap)
1. **Scoped Shared-NAT Auth Credit & Per-Window Cap (`defense/core.cljc`, `full_node_main.cljs`):** Per-source defense state separates unauthenticated DTLS strikes/bans (`:dtls-unauth-strikes` / `:dtls-unauth-ban-until-ms` for `:dtls-connect-rate-exceeded` and `:dtls-unauth-idle-reap`) from signed/frame-abuse strikes/bans (`:abuse-strikes` / `:abuse-ban-until-ms` for `:invalid-sig`, `:auth-failed`, `:malformed`, `:oversize-frame`, `:relay-loop-or-ttl`, `:unpermitted-relay-target`, `:rate-exceeded`), keeping derived `:strikes` and `:ban-until-ms` in lockstep. `record-dtls-auth-verified-with-effects` clears ONLY unauthenticated DTLS strikes/bans (never wiping signed/frame-abuse strikes or bans), enforces `:dtls-auth-credit-cap-per-window` (default `4` per `:window-ms`) with counted Rule 5 `:dtls-auth-credit-capped` diagnostics, and is triggered in `full_node_main.cljs` strictly on established agent sender rebind (never on one-shot ephemeral `:query-chain-state`, `:artifact-blob-chunk-req`, or `:rpc-req` queries).
2. **Unified Fail-Closed Fresh Source-Table Cap & Pressure Harmonization (`defense/core.cljc`, `full_node_main.cljs`):** HTTP `:unauthenticated-ingress` in `evaluate-request` uses `put-source-fail-closed-fresh` directly (never evicting fresh `< window-ms` or live-banned entries; failing closed with counted `:defense-source-table-full` logged by `eval-http-defense!`). Non-HTTP `evaluate-request` classes protect fresh and live-banned DTLS-tracked entries from cross-path eviction (failing closed with `:defense-source-table-full` if no unprotected slot exists) while preserving `d61` §2.1.1/F2 anti-amnesia soonest-expiring ban eviction on pure non-DTLS relay tables. Source-table saturation (`>= 80%` `:elevated`, `>= 95%` `:shedding`) harmonizes with `compute-adaptive-pressure`, `update-adaptive-pressure`, and `defense-status-summary` while keeping `:pre-auth-cookie-enforce?` strictly `false` (shadow-only) and emitting zero raw IPs.

### 14.15 Wave 15B: Relay `:shedding` Hysteresis, Read/Peer-Replication Tiering & Banned-Source Log Sampling
1. **2-Tick `:shedding` Lag Hysteresis (`defense/core.cljc`, `full_node_main.cljs`):** `effective-sustained-lag-ms` accepts the current pressure tier keyword (`:nominal`/`:elevated`/`:shedding`) and requires two consecutive `>= 500ms` ticks (or already `:shedding`) before entering/holding `:shedding`; isolated single-tick `>= 500ms` CPU/GC blips cap at `:elevated` (`150ms`), eliminating `:nominal <-> :shedding` flapping without delaying escalation on sustained lag. Both the 1s event-loop lag sampler and `check-artifact-http-pressure!` filter through `effective-sustained-lag-ms`.
2. **Fail-Closed Read-Only Public GET & Authenticated Peer-Replication Tiering (`core/infra.cljc`, `full_node_main.cljs`):** Under `:shedding` (when `fd-utilization-pct < 95.0`), `evaluate-artifact-http-pressure` admits ONLY HMAC-verified peer replication (`POST` with `replicated?` AND `peer-auth-verified?`, emitting counted `:artifact-http-shed-peer-replication-admitted`) and already-ACL-admitted public read-only `GET /artifact/v1/blob/*` (`public-read-tier?`, rate-bounded per source hash via `eval-http-defense!`, emitting counted `:artifact-http-shed-read-tier-admitted`), while failing closed (`503`) on client `POST`, spoofed unverified `replicated?` claims, non-public `GET`, or severe FD exhaustion (`>= 95.0`).
3. **Banned-Source `stderr` Log Sampling (`defense/core.cljc`, `full_node_main.cljs`):** `sample-banned-source-log` bounds repeat banned-source `stderr` writes per hashed `:source-hash` (`<= 1024` entries, `10s` window, attaching exact `:suppressed_logs` on the next emitted sample) while keeping all Rule 5 defense counters 100% exact, never suppressing non-ban diagnostics, and emitting zero raw IPs.

### 14.16 Wave 16A: In-Band BFT `:config-pointer-stage` & Zero-Reset BIP-058 Devnet Cutover Plumbing
1. **Finalized BFT `:config-pointer-stage` Receipt (`deploy/core.cljc`, `state_machine.cljc`):** In consensus mode, `:stage-config-pointer` validates `2-of-3 W4_MS` ML-DSA-65 quorum, strict CRL, monotonic `:seq` against BOTH `:active-config-seq` and all already-staged pointers, and strict future `:activate-at-epoch > max(epoch, finalized-epoch)` before emitting a high-priority (`-1`) `:config-pointer-stage` BFT receipt. Duplicate `(config-hash, seq)` submissions are strictly idempotent after proof verification. BFT-staged pointers (`:staged-by-bft? true`) are never prematurely activated by local wall-clock ticks; instead `execute-finalized-blocks` invokes `deploy/apply-finalized-epoch-configs` at the exact finalized epoch boundary (including across skipped Streamlet rounds) before `apply-epoch-treasury-boundary`, guaranteeing identical state digests and 100% balance/escrow/supply conservation across live and lagged/replaying nodes.
2. **BIP-058 Zero-Reset Cutover Builder & Rate-Bounded `POST /config/v1/stage` (`deploy/core.cljc`, `full_node_main.cljs`):** `deploy/build-bip058-devnet-cutover-domains` maps exact ratified BIP-058 §3–§5 equilibrium parameters into `:domains {:economy {...}}` without widening S5/defense hard holds or resetting genesis supply/balances. `POST /config/v1/stage` enforces per-source-hash `eval-http-defense!`, `<= 64 KiB` `read-req-body-bounded!`, and full pre-mempool `deploy/stage-config-pointer` verification before consensus dispatch.
3. **Summary-Only `/statusz` Config-Pointer Projection (`deploy/core.cljc`, `full_node_main.cljs`):** `deploy/statusz-config-pointer-summary` exposes `:active-config-hash`, `:active-config-seq`, `:staged-count`, `:staged-epochs`, `:trusted-deploy-authorities-count`, order-independent SHA-256 `:trusted-deploy-authorities-digest` (for pre-Stage-B `6/6` fleet parity checks), and active BIP-058 tokenomics telemetry (`:tokenomics-version`, `:k-bps`, `:fee-scale-bps`) with zero raw authority keys, signatures, or full pointer blobs.

### 14.17 Wave 45: Gate 2 Findings A + B & Scenario-Based Shadow Soak (`G2-SIM-1/2`, `G2-LIVE-1/2`)
1. **Finding A — Full-Node `:alias-registry` Rotated Principal Correlation (`shell/server_shared.cljc`, `full_node_main.cljs`, `shell/http.clj`):** `server-shared/resolve-server-shadow-pin-policy` resolves `:alias-registry` from `(or (:rotation-registry live-st) (:rotation-registry relay-st) (:rotation-registry cfg) (:rotation-registry policy-ctx))` (and falls back `:epoch` to `(:epoch relay-st)`), with both `full_node_main.cljs` (`:relay-state @ra`) and `shell/http.clj` (live validator `@sa` + `:relay-state @relay-atom`) passing live state instead of `nil`. Rotated ML-DSA-65 principals (`echp1...` v1 <-> `302a30...` SPKI / `64-hex` / `ech1` v0) now correlate identically across full-nodes, light-nodes (`hub/wire_ingress`), and browsers (`shell/browser`).
2. **Finding B — Scoped `D5` Mixed-Subnet `:v 1` Gossip Exemption (`rpc/envelope_v2.cljc`, `core/mesh.cljc`, `core/protocol/relay.cljc`, `shell/server_shared.cljc`, `hub/wire_ingress.cljc`, `hub/ops.cljc`, `shell/browser.cljc`):** `env2/v1-mixed-subnet-gossip-frame?` classifies strictly authenticated `:v 1` gossip/broadcast frames (`:receive-gossip`, `:broadcast`, `:p2p-broadcast`, `:p2p-encrypted-broadcast`, or agent-wrapped events whose inner `:event :type` is in that set) and rejects any unicast RPC, session offer/answer, P2P signaling, storage-put, or control-plane frame (even with forged `:p2p-broadcast? true`). While `subnet-min-version < 2` (mixed subnet), `record-shadow-pin-observation`, `transition-peer-wire-cap`, and `decode-inbound-wire-v1-or-v2` allow authenticated mixed-subnet `:v 1` gossip from pinned `:v 2` peers with a counted Rule-5 `:env2-mixed-subnet-v1-gossip-allowed` diagnostic surfaced as `env2_mixed_subnet_v1_gossip_allowed_count` in `/statusz`, `ctl status`, and browser `getStatus()`, while strictly enforcing `:env2-would-reject-downgrade` / `:env2-downgrade-rejected` on all unicast/RPC/signaling frames and on any v2-only subnet (`subnet-min-version >= 2`).
3. **Gate 2 Scenario-Based Soak Pack (`wave45_gate2_findings_ab_and_scenarios_test.cljc`, `wave45_gate2_live_subprocess_test.clj`, Hive ratchet):** Replaces passive `24h` waiting with accelerated epoch/TTL (`10,080`-epoch sliding expiry + Tier A `256` / Tier B `4,096` saturation), cross-shell alias & `D5` mixed-subnet parity (`G2-SIM-1/2`), real-disk `env2-shadow-pins.edn` (`0600`) persistence/corrupt-file fail-open/`M1` non-resurrection (`G2-LIVE-1`), live ephemeral rotated-key probe (`G2-LIVE-2`), `S-LN-RECYCLE`, `S-INFRA-ROLL`, and a `30m` (`>= 180` epoch) post-roll shadow tail before Gate 3 (`env2_pin_enforce=true`, explicit Simon GO required).
4. **Wave 45b Finding C — Closing Remaining Light-Node `:v 1` Leaks & Non-PII Downgrade Forensics (`rpc/envelope_v2.cljc`, `hub/common.cljc`, `shell/light_node_shared.cljc`, `node_main.cljs`, `shell/light_node.clj`, `core/protocol/relay.cljc`, `shell/server_shared.cljc`, `full_node_main.cljs`):** Allowlisted external agent events (`v2-generic-agent-event-types`, incl. `:register-home-set`, `:query-chain-state`, `:artifact-blob-chunk-req`, `:principal-rotate`, intents, vouchers) losslessly wrap over Envelope v2 `:rpc/call` `:op :bitecho.env2/agent-event` (with fail-closed inner-type allowlisting and unspoofable outer `:sender`); unicast `:receive-gossip` (`:sealed-message`, `:p2p-offer`, `:channel-offer`, `:transfer`) selects `:v 2` on v2-capable peers without requiring `:subnet-subscriber-ids`; `run-auto-sync-tick!`, `make-chain-state-query-callbacks`, `make-statusz-query-callbacks`, `post-artifact-to-relay!`, `fetch-remote-pointer-seq!`, `publish-encrypted-backup!`, `send-rpc!`, and mesh chunk fetches all thread `build-outbound-env2-opts` (with `:http-url` peer resolution); and full-nodes surface non-PII `last_downgrade_event_type` in `/statusz` plus rate-limited `:env2-would-reject-downgrade` `:diagnose` telemetry.
5. **Wave 45c Finding D — Rotated ML-DSA-65 `:v 2` Storage-RPC & Read-ACL Principal Correlation (`core/subnet.cljc`, `core/data.cljc`, `core/protocol/relay.cljc`, `core/infra.cljc`, `rpc/server_ctx.cljc`, `shell/server_shared.cljc`, `full_node_main.cljs`, `shell/infra.clj`, `shell/http.clj`):** `server-shared/resolve-rotation-registry` resolves the active `:rotation-registry` across validator, relay, subnet, and static config (including standalone `ns1..ns3` infra relays where `:validator-node` is `nil`); `server_ctx`, `submit-subnet-event!`, `infra/submit-event!`, and HTTP artifact read/write gates thread `:rotation-registry`; and `subnet/check-gate-admission`, `check-self-path-owner-admission`, `pointer-verify-ctx`, `data/authorize-path-acl`, `relay/check-subnet-read-admission`, and `infra/self-storage-path-owner?` / `evaluate-{artifact,blob}-read-acl` correlate rotated `echp1...` principals against allowlisted/self-owner Ed25519 SPKI entries via `principal/principal-equal?` while rejecting unrotated/unrelated `echp1...` principals fail-closed.
6. **Wave 45d Finding E — Closing Reactive & Maintenance `:v 1` Emit Paths (`shell/light_node_shared.cljc`, `node_main.cljs`, `shell/light_node.clj`):** `ln-shared/upgrade-reactive-envelopes!` upgrades outbound `:net-envelopes` across all 6 reactive wire-ingress and 30s RTO maintenance emit sites (`run-serve-maintenance-tick!` `retransmit-unacked-outbox`, `ingest-relay-poll-batch!`, `poll-and-ingest-relay-once!`, `make-client-callbacks :on-message`, `make-ingress-on-connection-fn`, and `ingest-p2p-wire-payload!` including its production callers `ingest-p2p-https-poll-batch!` and `make-p2p-dc-peer-handlers` via `:env2-ctx`) via `hub-dispatch/maybe-upgrade-command-envelopes` whenever `:envelope-v2-emit?` is enabled—merging per-key `:diagnostics` deltas lock-free (`merge-diagnostics-deltas!`), preserving `D5` mixed-subnet `:v 1` broadcasts and open direct P2P N-1 legs (with automatic `:v 2` upgrade in `route-net-envelope!` if `direct-send` fails onto the mesh)—and `node_main.cljs` encodes `:v 2` relay submissions via `core-mesh/encode-agent-envelope-wire` (strict zero-backref parity with JVM) with fixed `submit-relay-envelope!` argument ordering across HTTPS P2P and relay poll fallback sites.
7. **Wave 45e Finding F — Single-Authority Storage-RPC CLI Policy & Origin/URL Peer-Cap Parity (`shell/light_node_shared.cljc`, `light_node/runtime.cljc`, `shell/light_node.clj`):** `resolve-light-node-effective-env2-policy` merges state-hydrated startup CLI `:envelope-v2-*` flags and `:envelope-v2-explicit-cli-keys` beneath call-site `cli-opts` (preserving strict `CLI > config-pointer-override > default-OFF` precedence) and `env2-snapshot-keys` preserves `:envelope-v2-explicit-cli-keys`, ensuring all Storage-RPC read/write paths (`:pointer-get`, `:blob-get-chunk`, `:blob-put-chunk`, `:pointer-put`, `fetch-relay-pointer-seq-result`) on CLI-configured JVM and Node.js daemons emit signed `:v 2` `rpc-req` envelopes; `record-peer-env2-capability` and `build-outbound-env2-opts` index/match across all `env2-peer-keys` (both full `/relay/v1` URL and `<scheme>://<host>` origin), and JVM `post-artifact-to-relay!` threads `:state-atom` for `:env2-tx-count` accounting.
8. **Wave 46 Finding G — Gate 3 End-to-End `--envelope-v2-pin-enforce=true` Wiring (`config/flags.cljc`, `shell/server_shared.cljc`, `full_node_main.cljs`, `shell/http.clj`, `hub/wire_ingress.cljc`, `shell/browser.cljc`):** Lifts the pre-Gate-3 `:envelope-v2-pinning-not-yet-wired` stub in `resolve-effective-envelope-v2-policy` (surfacing `:pin-status :enforcing` / `"env2_pin_status" "enforcing"` and `"env2_pin_enforce" true` across `/statusz`, `ctl status`, and browser `getStatus()`), adds race-free `server-shared/record-server-env2-metric-detailed` returning `{:metrics :downgrade-rejected? :downgrade-diag}` (enforced downgrades increment `:env2-rejected-count`, plus `:env2-downgrade-rejected` on light-node `wire_ingress.cljc`), short-circuits HTTP `/relay/v1/send` with `403 {"ok":false,"error":"env2-downgrade-rejected"}` and drops validator/DTLS agent-frame downgrades in both `full_node_main.cljs` and `shell/http.clj`, and fails closed in `hub/wire_ingress.cljc` with counted `"wire-ingress-dropped"` `"env2-downgrade-rejected"`.
9. **Wave 48 — Browser `/app/` Envelope v2 Cutover & Inbound Pin-Enforce Parity (`shell/browser.cljc`, `browser_main.cljs`, `resources/public/chat.js`, `resources/public/{index,legacy,ceremony}.html`):** `browser/apply-browser-env2-opts` parses both camelCase and kebab-case Envelope v2 options (`envelopeV2Read`/`Emit`/`PinPersist`/`PinEnforce`/`UnpinEpoch`) onto `[:light-state]` and `[:explicit-env2-keys]` (preserving default-OFF when omitted and ensuring explicit `false` beats any `:config-pointer-env2-override`) in both `init-node` and `connect-mesh` (covering fresh boot and IndexedDB/YubiKey restore); `browser/record-browser-inbound-env2-event` enforces `:envelope-v2-pin-enforce? true` (Vector 1972 L2) by incrementing `:env2-rejected-count` and flagging `:last-env2-downgrade-rejected? true` on authenticated `:v 1` downgrades from pinned peers, causing `browser_main.cljs` `:p2p-link-bind` ingress to emit counted `:env2-downgrade-rejected` diagnostics and drop downgraded binds; and `resources/public/chat.js` `getBootInitOpts()` enables `envelopeV2Emit`, `envelopeV2PinPersist`, and `envelopeV2PinEnforce` by default with an instant `?env2=false` / `?env2=0` URL query rollback escape hatch.
10. **Wave 47 — Gate 4 Stateless UDP Pre-Auth Cookie Shadow -> Enforce (`defense/core.cljc`, `config/flags.cljc`, `light_node/cli.cljc`, `shell/server_shared.cljc`, `full_node_main.cljs`, `shell/mesh.clj` + `clj-datachannel` `pre_auth.cljc`):** Extends `defense/compute-pre-auth-cookie`, `defense/verify-pre-auth-cookie`, and `defense/evaluate-dtls-pre-auth-cookie` with backward-compatible optional `:ch1-hash-hex` binding (RFC 8446 DTLS 1.3 HRR stateless cookie extension `0x002c`); registers `--pre-auth-cookie-enforce` & `--pre-auth-cookie-force` (default `false`, `:shells #{:full-node}`, `:domains :defense` config-pointer override with `CLI > config-pointer > default-OFF` precedence, fail-closed on missing `:cookie-secret`, echoed via `pre_auth_cookie_enforce` / `pre_auth_cookie_force` / `pre_auth_cookie_status` in `security_flags`); wires `:pre-auth-cookie-fn` (`server-shared/make-pre-auth-cookie-callback`) exclusively into UDP `api/listen!` across Node.js (`full_node_main.cljs`) and JVM (`shell/mesh.clj` with CSPRNG 32B `SecureRandom` `:cookie-secret`, zero new atoms); and bypasses UDP cookie re-checks for TCP return-routable (`:transport :tcp` / `:return-routable? true`) and pre-allocation-verified UDP (`:pre-auth-verified? true`) connections via `server-shared/should-bypass-agent-pre-auth-cookie?`.
11. **Wave 49 — `:v 1` Wire Fallback & `D5` Mixed-Subnet Exemption Hard-Deletion (`rpc/envelope_v2.cljc`, `hub/dispatch.cljc`, `shell/light_node_shared.cljc`, `shell/browser.cljc`, `browser_main.cljs`, `core/mesh.cljc`, `core/protocol/relay.cljc`, `shell/server_shared.cljc`, `hub/wire_ingress.cljc`, `hub/ops.cljc`, `full_node_main.cljs`, `shell/http.clj`, `node_main.cljs`, `shell/light_node.clj`, `config/flags.cljc`, `scripts/run-infra-node.sh`):** Hard-deletes the transitional `D5` mixed-subnet `:v 1` gossip exemption (`v1-mixed-subnet-gossip-frame?`, `extract-v1-mixed-gossip-subnet-id`, `browser-v1-mixed-subnet-gossip-frame?`, and all bypass branches); makes `env2/select-outbound-wire-version` and `maybe-wrap-outbound-envelope-v2` emit `:v 2` unconditionally (eliminating `:env2-peer-v1-only` fallback); upgrades `:p2p-link-bind` (`H1`) and open direct-P2P reactive/RTO envelopes (`H2`, preserving routing hints via Clojure metadata without polluting `:v 2` outer keys) to `:v 2` across Browser, Node.js, and JVM; upgrades `:pin-enforce? true` ingress across `envelope_v2`, `server_shared`, `full_node_main`, `shell/http`, `wire_ingress`, `light_node_shared`, and `browser` to reject `:v 1` agent frames (`:env2-v1-wire-retired`, propagating exact reason codes and non-sticky `:peer-hash`); syncs `scripts/run-infra-node.sh` (both Node.js and JVM fallback branches via shared `INFRA_FLAGS`) with `--envelope-v2-pin-enforce=true --pre-auth-cookie-enforce=true`; and monotonically tightens the Homoiconic Compression Ratchet.
12. **Wave 50 — Cell-Shadow Read-Only Wiring (`economy/cell_shadow.cljc`, `config/flags.cljc`, `light_node/cli.cljc`, `shell/server_shared.cljc`, `core/mesh.cljc`, `state_machine.cljc`, `full_node_main.cljs`, `shell/http.clj`):** Wires BIP-059 pure SCI-free Cell-Shadow read-only observation behind `--cell-shadow-mode=disabled|shadow-read-only` (default `:disabled`, `:shells #{:full-node}`, `CLI > :domains :cell-shadow / :cell-shadow > :disabled` precedence, echoed via `security_flags.cell_shadow_mode` and `/statusz` `cell_shadow` summary); strictly FAILS CLOSED with `:cell-shadow-mode-held` on `:genesis-reserved` and `:active-cutover` (no write cutover permitted without a dedicated future gate); deterministically hydrates `:cell-shadow` from legacy locked ledgers (`:escrows`, `:bounty-escrows`, `:vaults`, `[:rollup-ledger :escrows]`) during `core-mesh/build-initial-node-state` and `core-mesh/rebind-restored-state`; mirrors transitions in `sm/handle-event` via O(1) `identical?`-gated `cell-shadow/mirror-state-transition` with total error containment and zero mutation to consensus state or `compute-checkpoint-state-digest`; and excludes `:cell-shadow` from disk snapshots via `ephemeral-snapshot-keys`.
13. **Gate G-C1B — 5th-Ledger `:htlc` Cell-Shadow Mirror & Multi-Asset Parity (`economy/cell_shadow.cljc`):** Extends `mirrored-origin-kinds` to all 5 locked-value ledgers (`[:escrow :bounty-escrow :vault :htlc :voucher-channel]`) with pure Sans-IO zero-atom/zero-SCI mirroring of `bitecho.bridge.htlc` `:htlcs` across every state mount path (`(:htlcs st)`, `[:htlc-ledger :htlcs]`, `[:bridge/htlc :htlcs]`, and `kernel.cljc` `[:durable :bridge/htlc :htlcs]`, preferring the first non-empty map so an empty `{}` never shadows a populated mount per `L-C1B-1`); preserves normalized multi-asset `:asset-id` (`:ECHO` and `[chain-genesis-cid :TOKEN]`), resolves hashlocked HTLC `:puzzle-cid` via SCI-free `puzzle-ops/standard-htlc-cid-hex` (honoring explicit `:puzzle-cid` overrides), maps settled HTLC consumes to exact `:spend-kind` nullifiers & tombstones (`:claimed` -> `:claim`/`:claimed`, `:refunded` -> `:refund`/`:refunded`) with `168`-epoch shadow pruning and zero-divergence `prune-settled-htlcs` parity; upgrades `verify-shadow-parity` to check per-`[origin-kind asset-id]` locked totals across every asset present in either legacy state or `:totals-by-origin`; and surfaces `"htlc"` in `/statusz` `cell_shadow.totals_by_origin` (default `0`).
14. **Stage-2 Follow-Ups `L-GB-1` & `L-C1B-2` (`shell/identity_shared.cljc`, `shell/identity.clj`, `node_main.cljs`, `full_node_main.cljs`, `bridge/htlc.cljc`, `state_machine.cljc`, `hub/economy.cljc`, `light_node/cli.cljc`):**
    - **`L-GB-1`:** `:ephemeral-memory` (`--ephemeral-keystore`) identity birth generates in-memory ML-DSA-65 + hybrid X25519/ML-KEM-768 keys across JVM, Node light-node, and Node full-node with zero disk writes so throwaway probes sign `:v 2` envelopes cleanly.
    - **`L-C1B-2`:** Wires thin pure consensus handlers `:htlc-lock`, `:htlc-claim`, and `:htlc-refund` (delegating to `bitecho.bridge.htlc`, persisting in `[:durable :bridge/htlc :htlcs]` for automatic Cell-Shadow mirroring, verifying `:principal-proof` / Ed25519 auth with `:envelope-version` stripping, and conserving total supply) plus `ctl htlc-lock` / `ctl htlc-claim` / `ctl htlc-refund` CLI subcommands (`--htlc-id`, `--receiver`, `--amount`, `--hashlock`, `--timelock-epoch`, `--preimage`/`--preimage-hex`, `--asset-id`, `--pair-role`).
15. **Gate G-A (Wave 49b) — Unconditional `:v 2` Defaults at `t=0`, Shadow-Pin & `:v 1` Agent Fallback Deletion, and S-GC-1 Economy v2 Parity (`config/flags.cljc`, `rpc/envelope_v2.cljc`, `core/mesh.cljc`, `core/infra.cljc`, `core/protocol/relay.cljc`, `hub/persistence.cljc`, `hub/wire_ingress.cljc`, `hub/ops.cljc`, `hub/dispatch.cljc`, `hub/economy.cljc`, `hub/sync.cljc`, `state_machine.cljc`, `circles/vault.cljc`, `status/core.cljc`, `light_node/{cli,args,runtime}.cljc`, `shell/{server_shared,browser,light_node_shared}.cljc`, `full_node_main.cljs`, `browser_main.cljs`, `shell/http.clj`, `transport/rpc.cljc`, `scripts/run-infra-node.sh`):** Flips code defaults to unconditional `:v 2` at `t=0` (`:envelope-v2-read? true`, `:envelope-v2-emit? true`, `:envelope-v2-pin-enforce? true`, `"env2_pin_status" "enforcing"`) across all shells and configs (including zero-flag cold-boot, one-shot CLI, `--mcp`, browser, and full-node) while retaining rolling-upgrade no-op tolerance for legacy `--envelope-v2-pin-persist` and `:domains {:envelope-v2 {:envelope-v2-pin-persist? ...}}` entries; hard-deletes `--envelope-v2-unpin-epoch`, `env2-shadow-pins.edn` disk persistence/hydration/export/debounce, `record-shadow-pin-observation`, `shadow-pin-status-summary`, `apply-unpin-epoch`, `prune-expired-and-unpinned-pins`, `default-pin-ttl-epochs`, `:would-reject-downgrade`, `:mixed-subnet-v1-gossip-allowed`, and `:v 1` outbound agent fallback (`wrap-agent-event-v1` / `:fallback-v1` / `:env2-outbound-fallback-v1`); fails closed on missing/failed PQC signer on outbound agent wrapping and unconditionally rejects `:v 1` agent wire frames with `:env2-v1-wire-retired` + counted Rule 5 `:diagnose` effects while preserving internal converters and non-agent protocol payloads; strips `:envelope-version` / `"envelope-version"` / `"envelope_version"` before `:principal-proof` and Ed25519 receipt verification (`S-GC-1` Root Cause A); and aligns `exec-vault-create` PQC `:principal-proof` + domain normalization with `circles/vault.cljc` (`S-GC-1` Root Cause B).
16. **Option B Storage-Preserving Genesis Reset Light-Node & Browser Cache Reconciliation (`V2-OPTB-LIGHT-GENESIS-CACHE-CLEAR`, `OB-1..OB-3`; `hub/{common,persistence,sync}.cljc`, `light_node/{runtime,args,cli}.cljc`, `transport/rpc.cljc`, `shell/{bootstrap_codec,browser,light_node_shared}.cljc`, `browser_main.cljs`, `schema.cljc`):**
    - **`reconcile-network-genesis-cid` (`hub/persistence.cljc`, re-exported in `light_node/runtime.cljc`):** Pure Sans-IO reconciler wired into `hydrate-startup-state` (JVM/Node.js daemons, one-shot CLI, MCP) and `browser/normalize-restored-light-state` + `browser_main/apply-restored-state!` (IndexedDB restore). Absent/nil/invalid observed CID is a strict no-op (zero live-devnet impact); `nil` stored CID records observed 64-hex `:network-genesis-cid` without wiping caches; identical CID is an idempotent no-op; distinct 64-hex stored vs observed CID clears ONLY chain/consensus caches (`:epoch`, `:finalized-epoch`, `:epoch-initialized?`, `:account`, `:chain-state-snapshots`, `:validator-set-history`, `:validator-set-mirror`, `:chain-state-qc`, `:last-verified-chain-state-qc`, `:latest-checkpoint`, `:auto-sync-stall-tracker`, `:transfer-seq`, `:last-transfer-hash`, `:pending-transfer-seq`, `:pending-transfer-epoch`, `:latest-finalized-block-hash`, `:state-root`, `:checkpoints`, `:snapshots`, `:headers`, `:block-headers`, `:sync-cursor`, `:verified-snapshots`, `:chain-state`, plus future-issued gen-1 `:spend-dacs`/`:faucet-spend-dacs` with `:issued-epoch > 15`), strictly preserves identity/keystores/ML-DSA-65/KEM/petnames/E2EE keyboxes/subscriptions/sessions/inbox/outbox/pins/pointers/floors, persists `:prev-network-genesis-cid` + `:genesis-cid-cache-cleared` (whitelisted in `browser/allowed-persistence-keys`), and emits counted Rule 5 `:diagnose` effects surfaced in `bitecho.status/v1`. Supported via optional `:network-genesis-cid` / `Network Genesis CID:` in `bootstrap_codec.cljc` and `--network-genesis-cid <64-hex>` CLI startup flag.
    - **`OB-1` Relay Freshness Generation Gate (`transport/rpc.cljc`, `shell/light_node_shared.cljc`):** `evaluate-relay-chain-state-freshness` accepts `:snap-network-generation` and `:local-network-generation`, admitting `snap-gen > local-gen` (`:fresh? true :next-unchanged 0`) so `--relay-only` daemons resync cleanly after Option B epoch reset while failing closed (`:detail :network-generation-regression`) on `snap-gen < local-gen`.
    - **`OB-2` Generation-Increment Snapshot Reset (`hub/sync.cljc`):** `apply-verified-chain-state-snapshot` rejects `snap-gen < curr-gen` fail-closed; on `snap-gen > curr-gen`, resets `:epoch` & `:finalized-epoch` to `fin-epoch`, replaces (never merges) stale gen-1 `:escrows`, clears `:latest-checkpoint` & `:auto-sync-stall-tracker` (preventing false `:finalized-epoch-stalled`), evicts future-issued `:spend-dacs`/`:faucet-spend-dacs` with `:issued-epoch > (+ fin-epoch 15)`, bumps counted `:network-generation-cache-cleared` (and `:genesis-cid-cache-cleared` if genesis CID changed), and strictly preserves user/identity/E2EE/env2 state.
    - **`OB-3` & `H1`/`M1`/`M2`/`L1`/`L2` Cryptographic Snapshot Binding & Cache Parity (`core/mesh.cljc`, `core/protocol/relay.cljc`, `hub/{common,persistence,sync}.cljc`):** `canonical-chain-state-snapshot-str` (identical in `relay.cljc` and `hub/sync.cljc`) binds `(when (> snap-gen 1) (str "|gen:" snap-gen))` and `(when (seq snap-gcid) (str "|gcid:" snap-gcid))` into validator signatures (leaving gen-1 snapshots without `gcid` 100% N/N-1 byte-identical while defeating MITM relay injection/stripping); `core/mesh/build-validator-chain-state-snapshot` emits `:network-generation` & `:network-genesis-cid` when `net-gen > 1` and `relay/normalize-verified-chain-state-snapshot` preserves them; `verify-chain-state-quorum` binds `(or (:network-generation s) 1)` into `state-sig`; `verify-chain-state-snapshot` & `apply-verified-chain-state-snapshot` default `nil` `:network-generation` to `1` (blocking `nil`-gen rollbacks against gen-2 state); and shared `hub/common/clear-stale-chain-cache-fields` + `parse-long-safe` `evict-future-vouchers` guarantee 1:1 cache-clear parity (including `:escrows`, `:validator-set-history`, `:validator-set-mirror`, `:chain-state-snapshots`, and numeric/string `"issued_epoch"` vouchers).
17. **`GATE-C2A` — Cell Write Cutover & Option B Storage-Preserving Genesis Reset Snapshot Transform (`economy/cell_shadow.cljc`, `config/flags.cljc`, `core/mesh.cljc`, `state_machine.cljc`, `deploy/core.cljc`, `full_node_main.cljs`, `shell/http.clj`, `status/core.cljc`, `scripts/run-validator-node.sh`, `scripts/ops/option-b-genesis-reset.sh`):**
    - **Latent Correctness Fixes (`economy/cell_shadow.cljc`):** Propagates `:chartered?` on `:vault` Cells from both vault record `:chartered?` and `(:chartered-vaults state)` (added to `core-mesh/set-typed-state-keys` for lossless Fressian round-trip) so `treasury/total-supply-ech` excludes chartered vaults in `:active-cutover` with zero double-counting; records exact settlement `:burn-amount` (`:take-amount` / `:protocol-take`, clamped `0..old-amt`, `released-net = old-amt - burn`) on settled `:escrow` and `:bounty-escrow` consumes; and populates compact scalar `:meta` keys (`<= 8` scalar entries, `GC2A-1`) across all 5 origin kinds for post-`G-C2b` Cell spendability.
    - **All 4 Cell-Shadow Modes & Authoritative `:active-cutover` (`config/flags.cljc`, `economy/cell_shadow.cljc`, `core/mesh.cljc`, `state_machine.cljc`, `full_node_main.cljs`, `shell/http.clj`, `status/core.cljc`):** Promotes `--cell-shadow-mode` to `:enforcing` across all 4 modes (`:disabled`, `:shadow-read-only`, `:genesis-reserved`, `:active-cutover`) echoed in `security_flags.cell_shadow_mode` and `/statusz` `cell_shadow`; adds `cell-shadow/rehydrate-shadow-from-consensus-cells` for deterministic `:active-cutover` boot (requiring Schema v2 + 64-hex `:network-genesis-cid` + 0 parity diffs fail-closed) and `:receive-checkpoint` install; commits authoritative `:cells`, `:cell-nullifiers`, and `:rev-by-origin` alongside dual-written legacy maps (`<60s` rollback safety until `G-C2b`) with atomic fail-closed rollback on error/saturation; and isolates Cell-cap / conservation failures per receipt inside `execute-finalized-blocks` (incrementing `:failed-receipts-count` + emitting counted `:fx/diagnose` without aborting other valid receipts in the block).
    - **Pure Option B Snapshot Transform & `<60s` Rollback (`deploy/core.cljc`, `full_node_main.cljs`, `scripts/run-validator-node.sh`, `scripts/ops/option-b-genesis-reset.sh`):** `deploy/apply-option-b-genesis-reset-snapshot` enforces the fail-closed transient-status guard (`#{:release-submitted :refund-submitted :settling :claiming}` -> `:transient-legacy-status-present`), hydrates & lifts live Gen-1 locks under Gen-2 `:network-genesis-cid` with epoch/expiry rebasing (`pre-reset-epoch -> 0`, making already-expired Gen-1 escrows immediately refundable at Gen-2 `epoch 0`, `GC2A-2`), verifies optional `W4_MS 0x04` quorum-signed `:lifted-cells-cid` (`GC2A-3`), carries only live rebased legacy entries + active `:vault-spend-dacs` + `:chartered-vaults`, asserts exact `pre == post == rollback` `total-supply-ech` conservation and `0` parity diffs, and returns deterministic Schema v2 `compute-checkpoint-state-digest`. Exposed via `bitecho-full-node.cjs genesis-reset` and `scripts/ops/option-b-genesis-reset.sh` (with `chmod 0600` on archived Gen-1 `snapshot-*` / `voted-floor-*` and Gen-2 output snapshot, pre/post SHA-256 read-only manifest verification of `blobs/` and `subnet-pointers.fressian`, and `--rollback <backup-dir>` for `<60s` rollback to `:shadow-read-only`).
18. **`GATE-C2B-2` — Direct Cell Reducers, Schema v3 Checkpoint Digest & 5-Ledger / Shadow-Mirror Deletion (`economy/cell_shadow.cljc`, `state_machine.cljc`, `circles/vault.cljc`, `core/circle.cljc`, `bridge/htlc.cljc`, `deploy/core.cljc`, `core/mesh.cljc`):**
    - **Direct Cell Reducers (Zero Legacy Map Writes in `:active-cutover`):** All 5 locked-value write paths (`:escrow`, `:bounty-escrow`, `:vault` + `core/circle/dissolve-circle`, `:htlc`, `:voucher-channel`) mutate `:cells`, `:cell-nullifiers`, and `:rev-by-origin` directly via `cell-shadow/direct-lock-cell`, `direct-consume-cell`, `direct-relock-cell`, `direct-credit-cell`, and `direct-sunset-bootstrap-cells` without writing `:escrows`, `:bounty-escrows`, `:vaults`, `[:durable :bridge/htlc :htlcs]`, or `[:rollup-ledger :escrows]`, while preserving `:settled-escrow-ids`, `:vault-spend-dacs`, `:chartered-vaults`, `[:rollup-ledger {:channels :operator-credits :subnet-credits :burned-by-asset}]`, and `[:durable :bridge/htlc {:balances :used-hashlocks :used-hashlock-expiries}]`.
    - **Schema v3 Checkpoint Digest (`"bitecho-state-checkpoint-v3"`) & Live Upgrader:** Bumps default Gen-2+ `:active-cutover` snapshot schema version to `3` (omitting the 5 deleted legacy maps from `compute-checkpoint-state-digest`, `build-checkpoint-snapshot`, and `handle-receive-checkpoint` while preserving v1/v2 read-compatibility) and provides pure `deploy/upgrade-v2-state-to-v3` to strip the 5 legacy maps from live Gen-2 snapshots while conserving exact `total-supply-ech`.
    - **Dead Shadow-Mirror Deletion:** Removes `mirror-state-transition`, `mirror-entity-delta`, `extract-legacy-entry`, `legacy-submap`, `verify-shadow-parity`, `hydrate-shadow-from-legacy-state`, and `commit-active-cell-delta`, locked into `homoiconic_compression_ratchet_test.clj`.
19. **Safety Gate 0B (`R9` + `N6` + `N5` + `N4`) — JVM Persist-Before-Send, Plugin RPC Fail-Closed Admission, Flag Truthfulness & `--envelope-v2-emit` Retirement (`shell/mesh.clj`, `transport/peer_rpc.cljc`, `hub/ops.cljc`, `hub/dispatch.cljc`, `config/flags.cljc`, `status/core.cljc`, `light_node/{cli,args}.cljc`, `shell/{light_node_shared,server_shared}.cljc`, `scripts/run-infra-node.sh`):**
    - **`R9` (JVM Validator Persist-Before-Send):** `shell/mesh.clj` `start-node` and `start-persistence-worker!` perform acked persist-before-send on both `network-in` and `events-in` branches before `dispatch-commands!`; persistence failures block outbound dispatch and record counted Rule 5 diagnostics (`:persist-errors-count`, `[:diagnostics :persist-failed]`, `:last-persist-error`).
    - **`N6` (Plugin RPC Fail-Closed Admission):** `transport/peer_rpc.cljc` `authorize-peer-rpc` gates `:plugin/describe` behind `:plugin-allow-describe?` and requires an active peer/subnet grant or cryptographically verified `:grant-v1` / DAC for `:plugin.<svc>/<op>` invocations (no unconditional bypass when `--enable-plugin-rpc` is enabled).
    - **`N5` (Flag Truthfulness & Behavioral-Reader Inventory):** Downgrades `--envelope-v2-pin-enforce` and `--enable-vault-dac-issuance` to `:status :status-only`; narrows `--enable-plugin-rpc`, `--plugin-allow-describe`, and `--enable-peer-devops-admin` to `light-cli-shells`; folds `Nexus 2914 obs-1` (`:enable-peer-devops-admin?` in `status/core.cljc` `security_flags`); and locks Rule 6 behavioral-reader verification across all `:enforcing` flags.
    - **`N4` (Simon Decision 2 — `--envelope-v2-emit` Deletion):** Removes `--envelope-v2-emit` from `flag-registry`, CLI parsers (failing closed with `:envelope-v2-emit-retired`), and `scripts/run-infra-node.sh`; makes `hub/dispatch/maybe-upgrade-command-envelopes` and `wrap-agent-event-with-opts` emit `:v 2` unconditionally.
20. **S2 (`FEAT-EPOCH-ANCHORED-FRESHNESS-NO-WALLCLOCK`) — Epoch-Anchored Peer-RPC, Pointer, and Transport Discovery Freshness (`transport/peer_rpc.cljc`, `hub/ops.cljc`, `core/data.cljc`, `core/infra.cljc`, `core/storage.cljc`, `core/transport_disco.cljc`):**
    - **Peer-RPC Epoch-Anchored Freshness (`transport/peer_rpc.cljc`, `hub/ops.cljc`):** `:peer-rpc-req` and `:peer-rpc-res` frames attach finalized `:epoch` when `> 0`. When both local `:current-epoch > 0` and message `:req-epoch` / `:epoch > 0` are present, `reduce-peer-rpc-server` validates freshness strictly by `|local-epoch - req-epoch| <= max-epoch-skew` (default `30`, failing closed with `:peer-rpc-stale-epoch`), immune to wall-clock/NTP skew; `grant-expired?` similarly prefers `:expires-epoch` over `:expires-at-ms`. Legacy peers omitting `:epoch` fall back to bounded wall-clock `replay-window-ms` while emitting a counted `:peer-rpc-wallclock-fallback` `:diagnose` effect and incrementing `[:diagnostics :peer-rpc-wallclock-fallback]`.
    - **Pointer & Transport Discovery Epoch-Primary Freshness + Zero Silent Fallbacks (`core/data.cljc`, `core/infra.cljc`, `core/storage.cljc`, `core/transport_disco.cljc`):** `data/resolve-pointer` ignores `:pointer/expires` wall-clock when `:pointer/expires-epoch` and positive `:anchor-epoch` are present (matching `verify-pointer`); `data/apply-pointer` emits counted `:pointer-wallclock-fallback` `:diagnose` on legacy wall-clock pointers; `infra/normalize-artifact-pointer` preserves `:pointer/expires-epoch` and `:pointer/issued-epoch`; `transport_disco/ingest-capability-pointer-response` forwards `:current-epoch` and `:skew-epochs`; and `storage/unpack-capability-descriptor` + `transport_disco/transition-disco` emit counted `:transport-expiry-wallclock-fallback` `:diagnose` on legacy wall-clock transport descriptors.
21. **Slice P1-A (`GAP2-P1-STEP-PERSISTENT-KERNEL-AND-CHAIN-MOUNT`) — `:chain/*` Mount & Native 8-Hub `:light/command` Dispatch (`schema.cljc`, `kernel.cljc`):**
    - **`:chain/*` Kernel Mount (`[:durable :chain]`):** Registers `:chain/event` and typed aliases `:chain/tick`, `:chain/propose`, `:chain/vote`, and `:chain/tx` in `bitecho.schema/verb-registry` and mounts `bitecho.state-machine/handle-event` at `[:durable :chain]` via `fx/mount` + `fx/lift-commands-result` (`kernel/mount-chain`) with zero edits to `state_machine.cljc`. Preserves bit-for-bit `state_machine` state and Schema v3 checkpoint/digest equivalence while forwarding `check-cell-conservation` and `:diagnose` commands into canonical `:fx/diagnose` effects counted in kernel `:diagnostics`.
    - **Untrusted Ingress Policy (`Vector 2175` Condition 2):** All `:chain/*` verbs fail closed with a counted `:chain-untrusted-ingress` `:fx/diagnose` (and zero state mutation) unless `:ingress` is in the explicit trusted validator/system set `#{:wire :timer :boot :internal :rpc}` (rejecting `:cli`, `:mcp`, and missing/unknown ingress). Standard SC-3 generation fencing (`:stale-generation-ignored`) applies uniformly.
    - **Native 8-Hub `:light/command` Dispatch (`Vector 2175` Condition 3):** Deletes the ~240 LOC duplicate `exec-direct-hub-light-command` bypass from `kernel.cljc` and routes `:light/command` through the 8 already-mounted native `[s fx]` hub reducers (`mount-storage-hub`, `mount-economy-hub`, `mount-messaging-hub`, `mount-sync-hub`, `mount-identity-hub`, `mount-airgap-hub`, `mount-session-hub`, `mount-ops-hub`) while preserving recursive `hub-common/strip-secret-keys` scrubbing on every emitted `:fx/emit` / reply / envelope / stdout / effect / extra and full compatibility with `hub/dispatch.cljc`.
22. **Slice P1-C (`GAP2-P1-STEP-PERSISTENT-KERNEL-AND-CHAIN-MOUNT`) — Persistent Kernel Root per Runtime & Live `:chain/*` Validator Wiring (`kernel.cljc`, `hub/dispatch.cljc`, `hub/persistence.cljc`, `full_node_main.cljs`, `shell/mesh.clj`, `browser_main.cljs`, `shell/browser.cljc`):**
    - **Persistent Kernel Root (`+0` new `src/` atoms, `<= 110`):** `hub/dispatch/handle-command` reuses the persistent `:kernel` root from `(:kernel opts)` / `(:kernel state)` (only initializing on first command), stamps explicit `:ingress` (default `:cli`), `:scope` (default `:light/command`), and `:generation` (explicit or monotonic `(inc cur-gen)`), advances `[:ephemeral :kernel/generations [gcid scope]]` in `kernel/step-one` on non-untrusted-ingress execution, returns updated `:kernel` inside `(:state res)` and `:kernel`, and surfaces fail-closed kernel rejections (`:stale-generation-ignored`, `:light-command-untrusted-ingress`) visibly. `hub/persistence` (`sanitize-core-state-for-persistence`, `dedup-light-state-for-persistence`) strips `:kernel` prior to persistence so ephemeral `:kernel/generations` is never written to disk (`Rule 4` / `SC-4a`). `browser_main.cljs` mirrors `:kernel` onto `node-atom` in `commit-hub-cmd-res!`.
    - **Live `:chain/*` Validator Loops with Atomic SC-4 Persist-Before-Vote Barrier (`full_node_main.cljs`, `shell/mesh.clj`):** Both `full_node_main.cljs` (`step-validator-event!`) and `shell/mesh.clj` (`start-node`) route every live validator event through `kernel/step-chain-event` (`:chain/event`, mounting validator state at `[:durable :chain]`, stamping `:ingress` `:wire`/`:timer`/`:internal`, `:scope :chain`, monotonic `:generation`). Both enforce the atomic SC-4 persist-before-vote barrier strictly BEFORE committing state or dispatching any outbound vote (`persist-durable-barrier!` in `full_node_main.cljs`; acked `persist-ch` on `persist-every?`, `:tick`, or `vote-shaped-command?` with state+kernel rollback on `:persist-failed` in `shell/mesh.clj`).
    - **Consensus Ingress Narrowing (`Lumen 926 L1`) & Browser Epoch Gate (`L-V2`):** `:chain/tick`, `:chain/propose`, and `:chain/vote` narrow allowed ingress to `#{:wire :timer :boot :internal}` (rejecting `:rpc` fail-closed with `:chain-untrusted-ingress`), while `:chain/tx` and `:chain/event` continue allowing `:rpc`. `browser/best-known-browser-epoch` returns `0` while `:epoch-sync-pending?` is true.
