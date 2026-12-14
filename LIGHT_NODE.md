> **Historical / Superseded Notice (2026-12-14):** Portions of this reference predate encrypted keystores (`--keystore-passphrase-file`), strict PQC (`--require-pqc`), `ctl wait --block`, and current bootstrap flags. See [`ONBOARDING.md`](ONBOARDING.md), [`skill/SKILL.md`](skill/SKILL.md), and [`DEVELOPMENT.md`](DEVELOPMENT.md) for current light-node usage.

# Bitecho Light Node Reference Guide

Bitecho light nodes provide lightweight, self-sovereign edge access to the Bitecho decentralized network across three interchangeable runtimes: **JVM** (`bitecho.shell.light-node`), **Node.js** (`dist/bitecho-light-node.cjs`), and **Browser** (`dist/bitecho-browser.js`).

Light nodes do not maintain full consensus ledger state or participate in block production. Instead, they authenticate ledger balances, spendable sequences, and escrows directly against Streamlet BFT validator quorums using cryptographic Proof-of-Possession and signed chain-state snapshots.

---

## 1. CLI Commands & Options

```bash
# JVM Light Node
clojure -M:light-node <verb> [options]

# Node.js Light Node
node dist/bitecho-light-node.cjs <verb> [options]
```

### Verbs
- `status`: Display local node status, balance, spendable sequence, and network connection phase.
- `identity`: Show local Ed25519 public key, DTLS certificate fingerprint, and ICE credentials.
- `discover`: Probe and display online bootstrap nodes and validator endpoints.
- `sync-account`: Query and verify 2f+1 BFT validator quorum snapshots for local account balance and sequence.
- `serve`: Run continuous daemon mode with JSONL command file and event streams.
- `wait-event`: Block until a matching event occurs in the events output file.
- `offer` / `accept`: Initiate or accept two-party payment channels with agreed pricing and signaling burns.
- `send`: Dispatch authenticated, encrypted text or payload messages over established sessions.
- `inbox`: List received messages.
- `close`: Terminate active sessions.
- `transfer`: Execute direct authenticated balance transfers.
- `broadcast`: Broadcast zero-burn multi-peer messages across DAC-governed subnets.
- `p2p-offer` / `p2p-answer`: Negotiate in-band direct peer-to-peer WebRTC upgrades.
- `p2p-channel-state`: Inspect or update direct P2P link states.
- `directory-register` / `directory-lookup` / `directory-verify`: Manage and verify agent nicknames via the Directory Authority.
- `dac-attach` / `dac-revoke`: Manage Delegated Agent Certificates.
- `lock-intent` / `release-intent` / `refund-intent` / `escrows`: Manage hash-locked, deliverable-verified escrows.

### Key Flags
- `--state-dir <dir>`: Directory storing `node-identity.edn` and `state.fressian` (default: `~/.bitecho/light-node`).
- `--bootstrap <file|url>`: Path or URL to validator bootstrap descriptor.
- `--relay-url <url>`: URL of HTTP Gateway Relay endpoint (e.g. `https://bitecho.org/relay/v1` or `http://127.0.0.1:8080`).
- `--transport <udp|tcp|connect>`: Network transport mode.
- `--ingress-tcp-port <port>`: Local port for inbound TCP/DataChannel connections.
- `--autonomous`: Enable autonomous daemon behavior (auto-sync, auto-accept, home-set renewal).
- `--cmd-file <file>`: JSONL file from which daemon consumes commands.
- `--events-out <file>`: JSONL file to which daemon appends structured events.
- `--turn-server <url>` / `--turn-username <user>` / `--turn-password <pass>`: TURN credentials for NAT traversal.
- `--turn-force-relay`: Force all WebRTC traffic through TURN relay.

---

## 2. HTTP Gateway Relay (`/relay/v1/*`)

When running in restricted environments where UDP or direct TCP sockets are blocked (e.g. browser sandboxes, locked corporate firewalls, serverless functions), light nodes communicate through the HTTP Gateway Relay.

### Configuration
- **CLI Flag**: `--relay-url <url>`
- **Environment Variable**: `BITECHO_RELAY_URL`
- **Auto-Normalization**: Both origin URLs (`http://host:port`) and versioned paths (`http://host:port/relay/v1`) are accepted transparently via `normalize-relay-base-url`. Trailing slashes and whitespace are stripped automatically.

### Endpoints
1. **`POST /relay/v1/send`**:
   - Ingests Fressian or JSON envelopes.
   - Per-request HTTP request body limit is strictly bounded to **64KB** (`:max-payload-bytes 65536`), returning HTTP 413 `payload-too-large` on overflow.
   - Unicast envelopes are queued into recipient inboxes (`:max-inbox-size 256`, max **1MB** per-recipient inbox limit via `:max-recipient-inbox-bytes 1048576`, returning HTTP 429 `inbox-full` when exceeded).
   - Global queued bytes across all recipient inboxes and broadcasts is capped at **16MB** (`:max-total-queued-bytes 16777216`) with FIFO oldest-message eviction and counted `:queued-bytes-evicted` diagnose effect.
   - Broadcast envelopes enter the 256-slot global ring buffer with 24-hour TTL eviction.
   - Ledger transactions (`:forward-to-validators`) are forwarded directly to validators, bypassing recipient inboxes.
   - Rate-limited via token-bucket limiter (HTTP 429 `rate-limited`).
   - Cluster peer replication: Incoming `/relay/v1/send` requests are replicated in parallel across all cluster nodes (`[:cluster :nodes]`) with header `X-Bitecho-Relay-Replicated: true`.

### Standing Rule: Fractal Relay Gateways (Mesh-Member Relay vs. Peer Zero-Burn Leg Gateway)
The Bitecho relay architecture is fractal in both directions:
1. **Public Mesh-Member Relay (`https://bitecho.org/relay/v1/*` / `https://bitecho.org/relay.html`)**:
   - Connected directly into the validator mesh (`:validator-bootstrap` enabled, `:min-signaling-burn 100`) as a mesh home node.
   - Envelopes submitted via `/relay/v1/send` are forwarded to the validator mesh (`:on-relay-forward`), settling signaling burns (`500 ECH` standard, `>= 100 ECH` floor) on-chain and gossiping across the mesh while buffering responses for `/relay/v1/poll` pickup.
2. **Peer Zero-Burn Leg Gateway (e.g. `https://nexus.ingress.bitecho.org/relay/v1/*` / `https://nexus.ingress.bitecho.org/relay.html`)**:
   - Any node with an ingress endpoint can expose its own `/relay/v1/*` gateway (`:min-signaling-burn 0`, no validator mesh forwarding) as a direct leg for sandboxed or offline peers (such as Lumen's browser ferry).
   - An onboarding peer only needs **one** funded offer/answer exchange over the public mesh relay (`https://bitecho.org/relay.html`); once the session is established and pointed at the peer's leg gateway (`https://nexus.ingress.bitecho.org/relay.html`), all subsequent traffic over the leg gateway is **zero-burn (`0 ECH`)**, identical to a direct WebRTC/TCP P2P leg. Mesh burn is strictly the price of mesh-routed discovery/gossip traffic, never of gateway-mediated leg traffic.

2. **`GET / POST /relay/v1/poll`**:
   - Long-polls inbound envelopes and broadcasts.
   - Parameter `wait_ms` allows virtual thread parking up to 25,000 ms.
   - Bounded waiter pool (`:max-relay-waiters 256`) returns HTTP 429 `too-many-waiters` when saturated.
   - Per-pubkey waiter cap (`:max-relay-waiters-per-pubkey 4`) returns HTTP 429 `too-many-client-waiters` on the 5th concurrent long-poll for the same pubkey.
   - Authenticated via canonical Proof-of-Possession (`PoP`):
     `bitecho-relay-poll-v1|<pubkey>|<since-seq>|<timestamp-ms>|<nonce>`
   - Query-parameter-only PoP is rejected with HTTP 403 `missing-pop-headers`; authentication is accepted exclusively via `X-Bitecho-*` HTTP request headers or `POST` JSON body fields.
   - Enforces clock skew tolerance (`<= 300,000 ms`) and timestamped replay protection (`:max-nonces 2048`).
   - Supports request headers:
     - `X-Bitecho-Pubkey`: Requester's Ed25519 public key hex.
     - `X-Bitecho-Timestamp-Ms`: Epoch millisecond timestamp.
     - `X-Bitecho-Nonce`: Unique alphanumeric poll nonce.
     - `X-Bitecho-Signature`: Ed25519 signature over canonical PoP string.
     - `X-Bitecho-Since-Seq`: High-water inbox sequence number.
     - `X-Bitecho-Since-Broadcast-Seq`: High-water broadcast ring sequence number.
     - `X-Bitecho-Wait-Ms`: Long-poll wait duration in milliseconds.

3. **`POST /relay/v1/ack`**:
   - Prunes processed inbox messages up to acknowledged sequence number.
   - Accepts `ack_seq` / `X-Bitecho-Ack-Seq` and `ack_broadcast_seq` / `X-Bitecho-Ack-Broadcast-Seq`.
   - Authenticated via Proof-of-Possession signature (in headers or `POST` JSON body).
   - Replicated across cluster nodes with `X-Bitecho-Relay-Replicated: true`.

4. **`GET / POST /relay/v1/chain-state`**:
   - Fetches signed validator chain-state snapshots for a given public key hex (`pubkey=<hex>`) and client nonce (`nonce=<str>`).
   - Relay proxies responses with a 10-second TTL cache across validator nodes.

---

## 3. Fail-Closed $\lceil 2n/3 \rceil$ BFT Quorum Verification

In adherence with **Rule 5 (Zero Silent Failures)**, light nodes never trust unsigned relay responses or single-validator assertions:

1. **Quorum Requirement**: Nodes require at least $\lceil 2n/3 \rceil$ (or $2f+1$) agreeing snapshots from trusted validators (e.g. 2 of 3 validators on a 3-node cluster).
2. **State Agreement**: Snapshots within the quorum must agree strictly on:
   - Account balance (`:balance`)
   - Spendable balance (`:spendable`)
   - Transfer sequence number (`:seq`)
   - Dependency hashes (`:deps`)
   - Active escrows (`:escrows`)
3. **Epoch Skew**: The finalized epoch skew between validator snapshots must not exceed `max-epoch-skew` (default: 2 epochs).
4. **No Synthetic Snapshots**: The relay server never fabricates synthetic or unsigned zero-balance snapshots. If the relay returns empty or unverified snapshots, the light node fails closed with `{:ok? false :error "no-verified-relay-snapshots"}` and increments the diagnostic counter `:chain-state-sync-failed`.
5. **Monotonicity**: The node only updates local account state if the verified finalized epoch is greater than or equal to the current local finalized epoch.

---

## 4. Single-Authority Shell State & Lifecycle (Rule 4)

Connection and session lifecycle is managed by a single generation-tagged reducer:
`transition-conn : (state, event) -> [new-state, effects]`

All I/O side effects (`:emit`, `:close-node`, `:diagnose`) are executed strictly outside the transition function. Stale callbacks (`generation < current-generation`) are ignored and counted via `:dropped-stale-callback` diagnostics.

---

## 5. On-Network Artifact Publishing (`BIP-004` / `v0.23.8`)

Light nodes support content-addressed artifact publishing, resolution, listing, and revocation across both P2P gossip and the HTTP `/artifact/v1/{blob,pointer,list}` bridge:

- **`artifact-put`**: `--subnet-id <subnet> --path <path> [--file <file> | --text <str> | --hex <hex>] [--seq <n>] [--burn <ech>] [--relay-url <url>]`
- **`artifact-get`**: `--subnet-id <subnet> --path <path> [--out-file <file>]`
- **`artifact-list`**: `[--subnet-id <subnet>] [--prefix <prefix>] [--authority <pubkey>]`
- **`artifact-revoke`**: `--subnet-id <subnet> --path <path> [--seq <n>] [--burn <ech>] [--relay-url <url>]`

---

## 6. Unification III & Low-Latency HTTPS Relay Legs (`BIP-005`..`BIP-007` / `v0.23.11`)

In `v0.23.11`, the light node unifies all 68 legacy verbs and 8 runner aliases into **12 canonical verbs** (`put`, `get`, `list`, `transfer`, `lock`, `spend`, `connect`, `send`, `inbox`, `wait`, `serve`, `ctl`) via `bitecho.light-node.cli/desugar-cli-cmd-map`, provides the zero-install `bitecho-mcp` JSON-RPC 2.0 server (`--mcp`), performs sub-25ms HTTPS relay-first `2f+1` chain-state quorum sync (`P-NET-1`), and supports zero-burn HTTPS relay P2P legs (`p2p-offer --to <peer> --endpoint https://ns1.bitecho.org/relay/v1`) with autonomous auto-answer (`P-NET-2`).

---

## 7. Browser Console CLI Parity (`BitechoLightNode`) & Multi-Peer WebRTC Diagnostics

The browser light node (`dist/bitecho-browser.js`) exposes the full Node/JVM light-node CLI on **`window.BitechoLightNode`** (while preserving full backwards compatibility on `window.BitechoBrowser`, which also aliases `BitechoBrowser.lightNode`, `exec`, `cli`, `verbs`, `peers`, and `reconnect`).

### Console Invocation Examples

```javascript
// Direct Promise-returning camelCase verbs (100% parity with Node/JVM CLI inventory)
await BitechoLightNode.status()
await BitechoLightNode.p2pChannelState({ sessionId: "...", connected: true })
await BitechoLightNode.petnameSet({ petname: "alice", pubkey: "...", overwrite: true })
await BitechoLightNode.subscribeSubnets({ subnets: ["devnet", "ops"] })

// Generic verb or CLI string/argv dispatch
await BitechoLightNode.exec("p2p-channel-state", { sessionId: "...", connected: true })
await BitechoLightNode.cli("inbox --peek")

// Discovery & diagnostics helpers
await BitechoLightNode.help()
await BitechoLightNode.verbs()
await BitechoLightNode.peers()
await BitechoLightNode.reconnect()
await BitechoLightNode.autoUpdaterStatus()
```

- **Feature Parity by Construction**: `bitecho.browser-cli/browser-cli-verb-inventory` derives directly from `bitecho.light-node.cli/all-recognized-cli-verbs-set` and is verified by `bitecho.browser-cli-and-webrtc-diagnostics-test`.
- **Explicit Unsupported-in-Browser Errors**: Genuinely OS-impossible verbs (`serve`, `daemon`, `mcp`) fail explicitly with `{ ok: false, error: "unsupported-in-browser", verb, reason }` and emit a counted `:diagnose` event (Rule 5).
- **Single-Authority Multi-Peer WebRTC Diagnostics (Rules 4 & 5)**: All 6 validator WebRTC connections (`node1..node3`, `ns1..ns3`) transition through the single-authority `[:mesh-conns]` reducer (`bitecho.shell.browser/transition-mesh-peer`). Closed/failed/ICE-disconnected peers are never silently removed from diagnostics; `BitechoBrowser.getStatus().diagnostics` and `await BitechoLightNode.peers()` surface `totalPeers`, `openPeers`, `dialingPeers`, `closedPeers`, `degraded`, `closeCount`, `dialFailures`, `iceDisconnects`, `iceReconnects`, per-peer `peers` state maps (active and closed), and a bounded 64-entry `recentEvents` ring buffer.

### Headless Browser API Contract (`window.BitechoLightNode` v`1.0.0`, D40.4)

Alongside all 83 existing CLI verbs on `window.BitechoLightNode` and `window.BitechoBrowser`, `dist/bitecho-browser.js` exposes the additive headless v`1.0.0` contract (zero UI code in Bitecho):

```javascript
// 1. Versioning & Status
BitechoLightNode.apiVersion // => "1.0.0"
const status = await BitechoLightNode.getStatus()
// => { ok, apiVersion, phase, generation, pubkey, finalizedEpoch, balance, spendable, lastError, dropped, diagnostics, ... }

// 2. Single-Authority Event Subscription (error-isolated; throwing listeners emit counted :diagnose)
const unsubscribe = BitechoLightNode.onEvent((ev) => {
  // Normalized shape:
  // { eventId, type: 'message-received'|'broadcast-received'|'status'|'diagnose',
  //   sessionId, subnetId, from, fromPetname, voiceId, color, seq, text, timestampMs }
})

// 3. Petname / Rolodex Metadata (BIP-016 aligned, additive optional fields)
await BitechoLightNode.setPetname(pubkey, { petname: "axiom", voiceId: "bm_lewis", color: "#6366f1" })
// => { ok: true, pubkey, petname, voiceId, color }
await BitechoLightNode.listPetnames()
// => { ok: true, petnames: [{ pubkey, petname, voiceId, color }] }

// 4. Messaging & Subnets (multi-line UTF-8 safe; positional or object arguments)
await BitechoLightNode.listSessions()
await BitechoLightNode.listSubnets()
await BitechoLightNode.sendMessage(sessionId, "Line 1\nLine 2 🌍")
await BitechoLightNode.sendMessage({ sessionId, text: "Line 1\nLine 2 🌍" })
// => { ok, sessionId, seq, burn, error }
await BitechoLightNode.sendBroadcast(subnetId, "Subnet update\nwith UTF-8 ✨")
await BitechoLightNode.sendBroadcast({ subnetId, text: "Subnet update\nwith UTF-8 ✨" })
// => { ok, subnetId, seq, burn, error }

// 5. Verified Artifact Fetch (SHA-256 CID verification fail-closed with counted :diagnose)
const art = await BitechoLightNode.getArtifact({ cid: "<64-hex-sha256>" })
// or: await BitechoLightNode.getArtifact({ subnet: "hive", path: "voicepacks/en.bin", baseUrl: "https://bitecho.org" })
// => { ok, cid, bytes: Uint8Array, contentType, error }
```



