# Bitecho Operational Runbooks (`docs/runbooks/`)

This index tracks the operational runbooks maintained in the public repository. For the end-to-end release lifecycle (deterministic builds, `0x04` multisig canary -> active rollouts, 6/6 fleet upgrades, and `web/app/release` SRI publishing), see [`RELEASE.md`](../../RELEASE.md). For shared engineering practices, see [`DEVELOPMENT.md`](../../DEVELOPMENT.md).

> [!NOTE]
> **Public Repo Hygiene:** Host-specific SSH keys, local daemon scripts, and operator machine preferences belong in machine-local skills or encrypted Bitecho network storage (`storage/<pubkey>/<seat>-setup-v1`), not in public repository runbooks.

## Runbook Inventory

| Runbook | Status | Scope |
| :--- | :--- | :--- |
| [`bip-043-wave1-repo-fetch.md`](./bip-043-wave1-repo-fetch.md) | **Active** | Zero-GitHub `repo-manifest`, `repo-fetch`, and `GLEP 74` CAS snapshot & signed `.mbox` patch publishing (`scripts/repo-fetch.sh`, `scripts/repo-publish.sh`). |
| [`dave-macos-mcp-onboarding.md`](./dave-macos-mcp-onboarding.md) | **Active** | Standalone macOS (`darwin-arm64` / `darwin-x64`) zero-Node Bun MCP executable onboarding for Claude Desktop / Claude Code. |
| [`faucet-invite-and-config.md`](./faucet-invite-and-config.md) | **Active** | Standalone Spend-DAC faucet configuration defaults and single-use invite minting (`BIP-038 §3.5`, canonical Fressian invite hashing). |
| [`gentoo-new-box-provisioning.md`](./gentoo-new-box-provisioning.md) | **Active** | Fresh-box Hardened Gentoo Linux 2.18 + OpenRC provisioning, precompiled dist kernel, binary-only Node.js (`--usepkgonly`), and Bitecho full-node deployment. |
| [`gentoo-stage3-live-migration.md`](./gentoo-stage3-live-migration.md) | **Active** | Provider-agnostic in-place Debian/Ubuntu (`systemd`) -> Hardened Gentoo (`OpenRC`) Stage3 live migration without changing IPs or touching `@bitecho-state` (`BIP-011 / P-HOST-3`). |
| [`human-anchor-onboarding-wizard.md`](./human-anchor-onboarding-wizard.md) | **Active** | Human Anchor Onboarding Wizard (`https://bitecho.org/app/`): WebAuthn hardware attestation, DAC pairing, parameterized BYOA prompt, `ctl spend` / `--after-ts` wait loops, and cloud-sandbox hardening. |
| [`step3-window1-prep-and-disposition.md`](./step3-window1-prep-and-disposition.md) | **Historical (Completed 2026-12-13)** | Step 3 post-quantum key-rotation ceremony Window 1–4 prep and disposition record (Windows 1–4, `W4_MS` `0x04` 2-of-3 cutover, CRL `seq 3`, and 6/6 fleet plaintext scrub are complete). |
