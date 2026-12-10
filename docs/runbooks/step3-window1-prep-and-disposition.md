# Step 3 Key-Rotation Ceremony — Window 1 Prep Runbook & Disposition Record

> **Status:** Authoritative in-repo disposition & operational note for Step 3 Ceremony Window 1 (`Phase 1 + Phase 4 + Phase 5`) and Window 2 (`Phase 2 + Phase 3`).
> **Cross-references:**
> - Ceremony Plan REV 2: `bitecho.org/dev @ reviews/node-key-rotation-step3-ceremony-2026-12-10.md` (`ptr seq 2`, CID `d5924a77...`)
> - Wave 1 Principal-ID Decoupling Spec Rev 3 (§8): `bitecho.org/dev @ reviews/wave1-principal-id-decoupling-2026-12-10.md` (`ptr seq 3`, CID `055dd29d...`)
> - Window 1 Prep Stage 2 Review (Axiom `M1`/`M2`/`L1`/`L3`): `bitecho.org/dev @ reviews/step3-window1-prep-stage2-axiom.md` (`ptr seq 1`, CID `9527367f...`)

---

## 1. Remaining `:principal-proof` Disposition Record (Axiom `M2` / Wave 1D `L1`)

Window 1 (`alpeware/bitecho @ de4e1ca0` + this micro-patch) covers all **Window 1 Phase 1 + Phase 4** identity, transfer (`economy/account.cljc`), consensus vote/QC (`streamlet/core.cljc`, `state_machine.cljc`), deploy authority (`deploy/core.cljc`), and sealed DM (`crypto/sealed.cljc`, `light_node/core.cljc`) paths.

The remaining four domain modules that still accept classical signatures only are **explicitly scoped to Window 2 (Phase 2 custody & Window 2 prep)** and MUST NOT be used for ML-DSA-65 `:principal-proof` writes until Window 2 lands:

| Module Path | Functions / Surfaces | Target Window | Owner | Disposition |
| --- | --- | --- | --- | --- |
| `src/bitecho/circles/core.cljc` | Circle membership / governance write verification | Window 2 (Phase 2 prep) | Vector + Lumen | Deferred to Window 2; Window 1 freeze prohibits new DACs/circles. |
| `src/bitecho/circles/vault.cljc` | `0x04` `:multisig-mldsa65` vault custody spends & cold-root recovery | Window 2 (Phase 2) | Vector + Nexus | Deferred to Window 2 Phase 2 custody cutover (`0x04` live `k-of-n` spend out-and-back -> offline seal -> witnessed deletion). |
| `src/bitecho/core/protocol/faucet.cljc` | Faucet claim authorization & voucher signing | Window 2 (Phase 2 prep) | Vector | Deferred to Window 2; devnet faucet stays on classical/hybrid during Window 1. |
| `src/bitecho/core/data.cljc` | Data/pointer publication `:principal-proof` signature verification | Window 2 (Phase 2/3 prep) | Vector + Lumen | Deferred to Window 2; `echp1...` identifier acceptance already landed in Wave 1C. |

**Gate:** Window 1 Phase 1 execution is cleared by this disposition record; Window 2 Phase 2 MUST wire `:principal-proof` + `:allow-v0?` across all four rows before any Window 2 custody cutover.

---

## 2. Epoch `:validator-keys` Producer Ownership (Axiom `L3`)

In `src/bitecho/state_machine.cljc`:
- `merge-validator-keys` updates both `[:validator-keys]` and `[:config :validator-keys]` (`{echp1... -> {:alg :mldsa65 :pk-bytes <bytes>}}`).
- `:reconfigure-membership` receipt execution invokes `(merge-validator-keys (:validator-keys r))`.
- `verify-checkpoint-qc` and `streamlet/state-pqc-opts` consume `(:validator-keys state)` for ML-DSA-65 vote and checkpoint QC verification.

**Authoritative Producer (Ops / Epoch Registry):**
- **Owner:** **Nexus** (Fleet Ops) during Phase 5 validator rotation.
- **Mechanism:** Before switching any validator committee from classical/hybrid Ed25519 to pure ML-DSA-65 checkpoint QCs, the Phase 5 ops runbook / epoch registry MUST:
  1. Collect each validator's canonical ML-DSA-65 public key (`1,952 B` raw FIPS 204 or `1,974 B` SPKI, verified against its `echp1...` principal ID via `principal/derive-principal-id`).
  2. Populate `:validator-keys` in both the signed `:reconfigure-membership` receipt AND the node startup `:config` (`genesis` / `epoch` validator registry) so newly joining or restarting nodes have the exact same `{echp1... -> kdesc}` map prior to the effective epoch.
  3. Verify `verify-checkpoint-qc` passes with ML-DSA-65 `:principal-proof` attestations before flipping `--require-pqc-identity` on validators.

---

## 3. Phase 4 Browser & Rendezvous CNDL Tracking (Axiom `L1` / Lumen `L2`)

1. **Rendezvous Exemption (Documented Q5 §4 Compromise):**
   - `src/bitecho/light_node/core.cljc` (`rendezvous-classical-suites` & `rendezvous-reveal` initial DM at `L11644`) intentionally remains on classical X25519 suites because 2-phase rendezvous does not yet carry ML-KEM-768 encapsulation. All direct sealed DMs (`offer`, `accept`, `send`, inbound `open`) enforce `:require-pqc?` fail-closed.
2. **Browser Cleanup Tracker (Phase 4 Browser Pass):**
   - `src/bitecho/browser_main.cljs:2920` currently hardcodes `"suite-v1-aes256gcm"` on a legacy browser path. Tracked for Phase 4 browser cleanup (Owner: **Vector + Lumen**) before marking browser CNDL purge complete in Phase 7.
