# Faucet Config Defaults & Single-Use Invite Minting Runbook

**Scope:** Standalone Spend-DAC Faucet (`BIP-038 §3.5`, post-`02ee159` epoch sync & canonical Fressian invite hashing).
**Production Host:** `faucet.ingress.bitecho.org` (`35.208.1.23`, Gentoo OpenRC)
**Service & Config:** `/etc/init.d/bitecho-faucet`, `/etc/bitecho-faucet/config.edn`

---

## 1. Safe-by-Default `:faucet` Configuration (`faucet/default-standalone-faucet-config`)

Standalone faucet deployments run without an embedded validator (`:validator-node nil`) and poll upstream validators at startup, every `15s`, and before every `POST /faucet/v1/spend-dac` (`02ee159`).

| Key | Default | Purpose |
|---|---|---|
| `:enabled?` | `true` | Enables the standalone faucet HTTP endpoints & epoch sync loop |
| `:spend-dac-endpoint-enabled?` | `true` | Enables `POST /faucet/v1/spend-dac` (disabled by default in `init-faucet-state` unless explicitly enabled) |
| `:validator-urls` | `["https://node1.bitecho.org" "https://node2.bitecho.org" "https://node3.bitecho.org"]` | Upstream validator HTTPS endpoints for finalized epoch sync & signed Spend-DAC forwarding |
| `:epoch-sync-interval-ms` | `15000` | Background epoch sync poll cadence (ms) |
| `:faucet-vault-id` | *(operator-supplied)* | Treasury vault ID backing issued Spend-DACs |
| `:spend-dac-max-cap-ech` | `1000000` | Default per-DAC cap (uECH) |
| `:spend-dac-max-per-epoch-bps` | `500` | Default per-epoch burn rate limit (5% = 500 bps) |
| `:spend-dac-max-ttl-epochs` | `720` | Maximum Spend-DAC TTL in epochs |
| `:epoch-spend-dac-cap-ech` | `100000000` | Aggregate faucet issuance cap per epoch (uECH) |
| `:invites` | `{}` | Map of `canonical-sha256-hex -> {:invite-hash <hex> :revoked? false :claimed? false ...}` |

> **Security Invariant:** Plaintext invite codes are **NEVER** stored in `/etc/bitecho-faucet/config.edn` or faucet state. Only the canonical domain-separated hash from `bitecho.core.protocol.faucet/hash-faucet-invite` is persisted:
>
> `SHA-256(Fressian(["bitecho-faucet-invite-v1" (str/trim invite-code)]))`
>
> Do **not** use raw `sha256sum` on the plaintext string — it will not match `hash-faucet-invite` and claims will fail with `invalid-invite-code`.

---

## 2. Minting & Registering a Single-Use Invite

### Step 1: Generate the invite code & canonical EDN entry locally

```bash
./scripts/faucet-mint-invite.sh
# Optional overrides:
# ./scripts/faucet-mint-invite.sh --prefix bitecho-alpha --expires-epoch 250000 --max-cap-ech 1000000 --max-per-epoch-bps 500
```

This prints:
- `PLAINTEXT_CODE`: deliver out-of-band (encrypted DM / signal) to the invitee.
- `INVITE_HASH`: canonical 64-hex SHA-256 digest.
- `CONFIG_EDN_ENTRY`: exact EDN key/value pair to paste inside `[:faucet :invites]` in `/etc/bitecho-faucet/config.edn`.

### Step 2: Register the hash on `faucet.ingress.bitecho.org` & restart

1. Back up `/etc/bitecho-faucet/config.edn` on the faucet host.
2. Add the printed `CONFIG_EDN_ENTRY` inside `[:faucet :invites]`.
3. Restart the service:
   ```bash
   ssh root@35.208.1.23 '/etc/init.d/bitecho-faucet restart'
   ```
4. Verify health & epoch sync:
   ```bash
   curl -fsS https://faucet.ingress.bitecho.org/healthz
   ```
   Confirm `"ok":true` and non-zero finalized epoch.

### Step 3: Invitee Claim Command (BIP-038 CLI)

The invitee claims their holder-bound Spend-DAC with a single native CLI verb:

```bash
node dist/bitecho-light-node.cjs light-node ctl \
  --state-dir <state-dir> \
  faucet-claim \
  --invite-code <PLAINTEXT_CODE>
```

---

## 3. Pre-Claim Revocation & Audit

- **Revoke before claim:** Set `:revoked? true` on the entry under `[:faucet :invites <INVITE_HASH>]` in `/etc/bitecho-faucet/config.edn` and restart `/etc/init.d/bitecho-faucet`. Any subsequent claim attempt fails closed with `:invite-revoked`.
- **Audit unclaimed invites:** Inspect `/etc/bitecho-faucet/config.edn` for entries with `:claimed? false :revoked? false`, and cross-check faucet service logs for `POST /faucet/v1/spend-dac` 200 responses.
