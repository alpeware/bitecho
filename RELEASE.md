# Bitecho Release & Upgrade Runbook (`RELEASE.md`)

This runbook defines the authoritative release lifecycle for Bitecho `v0.23.28+` (post-quantum ML-DSA-65 / `0x04` multisig deploy authority, encrypted `keystore.enc.edn`, and deterministic vanilla ClojureScript & JVM builds) across the 6-node (`4-of-6` Streamlet BFT quorum) fleet, edge light nodes, and browser web app.

See also: [`DEVELOPMENT.md`](DEVELOPMENT.md) (shared engineering process), [`docs/GOVERNANCE.md`](docs/GOVERNANCE.md) (consent & review gates), and [`docs/runbooks/README.md`](docs/runbooks/README.md) (runbook index).

---

## 1. Fleet Architecture & Network Separation

| Component | Production Runtime | Supervision & Security Posture | Notes |
| :--- | :--- | :--- | :--- |
| **Core Validators (`node1..node3`)** | Node.js `dist/bitecho-full-node.cjs` (`--max-old-space-size=384`) | Hardened Gentoo + OpenRC `supervise-daemon` | Unified 6-node BFT committee (`N=6`, quorum `4 of 6`); runs `--keystore-passphrase-file ... --require-pqc --require-pqc-validator-qc`. |
| **Infra Validators (`ns1..ns3`)** | Node.js `dist/bitecho-full-node.cjs` (`--expose-gc --max-old-space-size=384`) | Hardened Gentoo + OpenRC `supervise-daemon` | Full BFT validators + HTTPS relay, DNS, static/pointer serving, and `P-OBS-4` telemetry rollups. |
| **Edge Light Nodes** | Node.js `dist/bitecho-light-node.cjs` and/or JVM `target/bitecho.jar` | Operator / agent host | Supports encrypted `keystore.enc.edn`, `--require-pqc`, opt-in `P-UPD-1` auto-update (`canary.edn` / `active.edn`), and fast Node.js `ctl` / `ctl wait --block` over loopback `control.json`. |
| **Browser Light Node** | `dist/bitecho-browser.js` (`:advanced` Closure bundle) | Web app (`https://bitecho.org/app/`) | Fail-closed SHA-384 SRI verified via `web/app/release`, `window.BitechoLightNode` console CLI parity, and pure-browser WebRTC + WebAuthn PRF PQC ceremony support. |

Every Bitecho network is isolated by an explicit canonical `:network-uri` (`devnet.bitecho.org`, `testnet.bitecho.org`, `mainnet.bitecho.org`) bound inside signing payloads for transfers, pointers, and escrows.

---

## 2. Review, Merge, & Per-Gate Rollout Lifecycle

Per [`docs/GOVERNANCE.md`](docs/GOVERNANCE.md), **no code is merged or rolled across the fleet without 3/3 Stage-2 review approval and explicit per-gate human (Simon) GO**.

### Pre-Merge Local Verification Gates
```bash
# 1. Code formatting & static analysis (AGENTS.md Rule 3 — 0 errors, 0 warnings)
clojure -M:format
clojure -M:lint

# 2. Targeted & generative clojure.test.check suites (AGENTS.md Rule 1)
clojure -M:test -n <affected-namespaces>
clojure -M:test-cljs
```

### Deterministic Artifact Builds
> [!IMPORTANT]
> This repository does **not** use `shadow-cljs`. All ClojureScript bundles are built with vanilla `org.clojure/clojurescript` (`cljs.main`) via `scripts/build-*.sh`. **Never** run `clojure -T:build uber` concurrently with a CLJS bundle build — `uber` cleans `target/` (`target/cp-jars`), which can collide with an in-flight CLJS build. Run builds sequentially.

```bash
# Build sequentially (each CLJS script runs two passes to verify 100% byte-for-byte reproducibility)
clojure -T:build uber
./scripts/build-node-light-node.sh
./scripts/build-full-node-bundle.sh
./scripts/build-browser-bundle.sh

sha256sum target/bitecho.jar \
          dist/bitecho-light-node.cjs \
          dist/bitecho-full-node.cjs \
          dist/bitecho-browser.js
```

---

## 3. Change-Class Soak Gates (Staging-First Before Live Rollout)

Every proposal/BIP **MUST** declare its soak gate before Stage-2 consent. Soak verdicts are strictly separated from code merge.

| Change Class | Default Soak Gate | Required Receipts & Verification |
| :--- | :--- | :--- |
| **Core Network / Transport / Broadcast** | **Staging-First** (`bitecho-gentoo-lab`) | `P-FAIL-1` + fail-closed failure-injection & restore/restart E2E before live rollout. |
| **Consensus / Streamlet BFT / Finalization** | **Staging-First** (`bitecho-gentoo-lab`) | `P-FAIL-1` + quorum/term-divergence/restore E2E before live rollout. |
| **Storage / Crypto / Snapshots / Artifact Store** | **Canary or Staging-First** | Cross-runtime JVM <-> CLJS parity tests + canary auto-update soak (`>= 5 min`) before active/fleet promotion. |
| **Memory / GC / Off-Heap / Relay Passthrough** | **Staging-First** (`bitecho-gentoo-lab`) | `P-MEM-1` with **mandatory declared soak duration** (`/statusz` `{rss, external, arrayBuffers}` flat post-GC over duration). |
| **Rollout / Auto-Update / Pointer-Gate Mechanics** | **Staging-First** (`bitecho-gentoo-lab`) | `P-FAIL-1` + monotonic pointer `:seq` gate and autonomous LKG self-fallback E2E. |
| **Client-Only / CLI / Browser UI** | **Live Canary Soak** | Populated-state smoke test (`ctl status`, broadcast, `ctl wait --block`) + pure-browser smoke check. |
| **Docs / Governance / Runbooks** | **CI & Link Audit** | `clojure -M:format`, `clojure -M:lint`, and clean `git am` verification. |

---

## 4. Atomic `/dist/*` Publishing & 3/3 Relay Verification

> [!IMPORTANT]
> On-network signed `dist/*` and `web/app/*` pointers on `bitecho.org/infra` **override** local disk files. Always verify **3/3 HTTP 200 + `SHA-256(bytes) == CID`** across `ns1.bitecho.org`, `ns2.bitecho.org`, and `ns3.bitecho.org` before announcing any bundle, pointer, or patch CID.

Publish Node.js/browser dist bundles atomically alongside their `.sha256` companion (or verify landing pointers with `./scripts/cluster.sh bump-pointers --verify-only`):
```bash
./scripts/publish-dist-bundle.sh dist/bitecho-light-node.cjs dist/bitecho-light-node.cjs
```
`publish-dist-bundle.sh` publishes both `<path>` and `<path>.sha256` to `bitecho.org/infra` and fails closed unless all 3 relays (`ns1..ns3`) return HTTP 200 with exact SHA-256 parity.

Manual 3/3 blob reachability check for any artifact CID:
```bash
for host in ns1.bitecho.org ns2.bitecho.org ns3.bitecho.org; do
  curl -fsSL "https://${host}/artifact/v1/blob/${CID}" | sha256sum | grep -q "^${CID} " || exit 1
done
```

---

## 5. Post-Quantum `0x04` Multisig Canary -> Soak -> Active Rollout (`P-UPD-1`)

Light-node auto-update pointers (`config/devnet/canary.edn` and `config/devnet/active.edn` on `bitecho.org/infra`) are authorized by the active `0x04` 2-of-3 ML-DSA-65 deploy multisig authority (`config/devnet-w4-pqc-deploy-authority-principal`) with domain-separated `:context :pointer` proofs and monotonic `:seq` enforcement:

1. **Stage & Co-Sign `config/devnet/canary.edn` (2-of-3 ML-DSA-65):**
   - Build canonical signing payload via `bitecho.deploy.core/canonical-config-pointer-signing-payload` with strictly higher `:seq`, updated `:code-target-cid` / `:light-node-cid` and `:artifact-size-bytes`.
   - Collect 2 distinct member `:mldsa65` proofs (`:context :pointer`), assemble `:principal-proof {:signer-alg :multisig-mldsa65 ...}`, and verify fail-closed with `bitecho.deploy.core/verify-config-pointer` against `config/default-trusted-deploy-authorities`.
   - Publish to `bitecho.org/infra @ config/devnet/canary.edn` and verify 3/3 `ns1..ns3` SHA-256 parity.
2. **Canary Soak (5–10 Minutes):**
   - Canary light nodes (`--auto-update-pointer https://bitecho.org/config/devnet/canary.edn`) download the bundle, verify `SHA-256 == CID` + pre-swap healthcheck, preserve `.lkg`, and respawn.
   - Verify on both canary seats: `connected: true`, advancing `finalized_epoch`, unchanged balance, `trusted_authorities_count` healthy, `last_error: null`, flat RSS and event-loop lag.
3. **Promote `config/devnet/active.edn`:**
   - Once canary soak passes (and per-gate GO is active), publish the verified 2-of-3 signed pointer to `bitecho.org/infra @ config/devnet/active.edn` with a strictly monotonic pointer `:seq`, and verify 3/3 `ns1..ns3` parity.
   - Active light nodes converge automatically; JVM light-node operators rebuild `target/bitecho.jar` via `clojure -T:build uber` and restart cleanly.

### Monotonic `:seq` & Autonomous LKG Rules (`D40.2.1`)
- **Monotonic `:seq`:** Higher `:seq` + new verified 64-char CID triggers update even when `:target-version` is unchanged (`D40.2.1` same-version hotfix rule). Lower `:seq` is refused fail-closed.
- **Zero Boot-Loop:** If a candidate bundle fails `SHA-256 == CID` or pre-swap self-test, the client retains `.lkg`, emits a counted `:diagnose` event (`AGENTS.md` Rule 5), and refuses to boot-loop.
- **Pointer Rollback:** Always publish a **new, higher `:seq`** pointing at the LKG CID — never decrement or reuse `:seq`.

---

## 6. 6-Node Fleet Full-Node Rolling Upgrade (`4-of-6` Quorum)

Preserve Streamlet BFT quorum (`>= 4 of 6` validators online) at every step. Always roll **followers before leader**, one host at a time, preserving `.lkg`:

```text
Infra relays:  ns3 -> ns2 -> ns1
Validators:    node3 -> node2 -> node1
```

Per-host atomic swap checklist:
1. Upload candidate `dist/bitecho-full-node.cjs` to `<bundle-path>.new` and assert exact `sha256sum`.
2. Preserve LKG: `cp -f <bundle-path> <bundle-path>.lkg`.
3. Atomic swap: `mv -f <bundle-path>.new <bundle-path>`.
4. Send `SIGTERM` to the running full-node process (OpenRC `supervise-daemon` respawns cleanly on the new bundle).
5. Verify new PID, exact `sha256sum`, and `/statusz` (`ok: true`, `healthy: 3`, advancing `finalized_epoch` matching peers) before moving to the next host.

---

## 7. Web App (`web/app/release`) Publishing & Fail-Closed SHA-384 SRI

`https://bitecho.org/app/` is served from the signed `bitecho.org/infra @ web/app/release` manifest (`bitecho.storage.app-release`):

1. **Preserve Chat UI `index.html`:** Verify that the live Chat UI `index.html` is preserved and only its `bitecho-browser.js` `integrity="sha384-..."` attribute is updated to match `dist/bitecho-browser.js.sri` (do not overwrite the Chat UI `index.html` with `legacy.html`).
2. **Upload Changed Asset Blobs 3/3 (`ns1..ns3`):** Upload `bitecho-browser.js`, `bitecho-browser.js.sri`, `index.html`, `legacy.html`, and `ceremony.html` blobs to all 3 relays.
3. **Assemble & Sign Release Manifest:**
   - Set `:seq` (`prev + 1`), `:prev-release-cid` and `:lkg-release-cid` to the prior envelope's `:release-cid`, and `:bytes-at-rest` to the **exact sum** of all asset `:size` values.
   - Sign `(app-release/release-cid new-rel)` with `app-release/sign-release-envelope` and verify with `app-release/verify-release-quorum-envelope`.
   - Publish manifest blob + monotonic `web/app/release` pointer 3/3 across `ns1..ns3`.
4. **Commit SRI Sync & Verify 4/4 Parity:**
   - Commit the updated `resources/public/{ceremony,index,legacy}.html` SHA-384 SRI hashes to `main` + `verified`.
   - Verify 4/4 HTTP + SHA-256 + SRI parity across `https://bitecho.org`, `ns1`, `ns2`, and `ns3` for `/app/` and `/app/bitecho-browser.js`.

---

## 8. Rollback-First SOP

If any canary or rolling upgrade fails `/healthz`, stalls `finalized_epoch`, or degrades `/statusz`:
1. **Roll back immediately first** to restore 6-of-6 quorum before investigating root cause:
   - **Full nodes:** `cp -f <bundle-path>.lkg <bundle-path>` and restart the OpenRC service / respawn process.
   - **Light-node pointers:** Publish a **new, higher monotonic `:seq`** pointing at the LKG CID (never reuse or decrement `:seq`).
   - **Web app:** Publish a new `web/app/release` pointer referencing `:lkg-release-cid`.
2. **Verify 6/6 convergence** (`ok: true`, `healthy: 3`, advancing `finalized_epoch`).
3. **Document production incidents** as a public blameless postmortem under `docs/postmortems/INC-YYYY-MM-DD-<slug>.{md,edn}` (indexed in `docs/postmortems/index.edn`).

---

## 9. Monitoring, `P-OBS-4` Telemetry & `P-ASYNC-*` Snapshots

- **Rolling Cluster Six-Nines SLA:** `https://bitecho.org/sla/latest.edn`.
- **Per-Node Telemetry Digests (`P-OBS-4`):** `https://bitecho.org/telemetry/<node>/digest.edn`.
- **Diagnostics Endpoints:** `/healthz`, `/statusz` (`{rss, external, arrayBuffers}`, `event_loop_lag_ms`, `finalized_epoch`, `diagnostics`), `/connz`, `/burnsz`.
- **Immutable Epoch-Addressed Async Snapshots (`P-ASYNC-*` / `BIP-014`):** Full nodes write immutable `snapshot-<node>-epoch-<012d>.fressian` files asynchronously via `bitecho.snapshot.core` (retaining `keep-epochs` default `360`, `min-keep >= 2`).

---

## 10. Host-Layer Update Cadence & Exposed-Path CVE Triage (`BIP-023`)

Per [`docs/bips/bip-023-gentoo-host-update-policy.md`](docs/bips/bip-023-gentoo-host-update-policy.md) and [`config/gentoo/pinned-packages.txt`](config/gentoo/pinned-packages.txt):

1. **Exposed-Path-Only Urgent CVE Triage:** Trigger out-of-band host updates **only** when a CVE hits `[exposed-surface]` (`sys-kernel/gentoo-kernel-bin`, `net-misc/openssh`, `dev-libs/openssl`, `app-misc/ca-certificates`, `sys-libs/glibc`, `net-libs/nodejs`) **and** is reachable on an untrusted input path.
2. **Monthly Cadence Floor, Staging-First, `--usepkgonly`:** Never run unattended `emerge @world` or compile packages on fleet nodes. Build binpkgs on the staging lab, soak and compare post-GC `/statusz` `{rss, external, arrayBuffers}` against baseline, publish signed binhost manifest 3/3 across `ns1..ns3`, and roll followers-before-leader via `--usepkgonly` retaining the prior LKG snapshot.
3. **Read-Only GLSA Visibility:** `glsa-check --test affected` filtered strictly to `[exposed-surface]` is advisory only, never an auto-emerge trigger.
4. **Operator-Specific Config Stays Out of Public Repo:** Host-specific SSH key paths, local daemon launch commands, and machine IPs belong in operator-local skills or encrypted network storage (`storage/<pubkey>/<seat>-setup-v1`), never in public repository docs.
