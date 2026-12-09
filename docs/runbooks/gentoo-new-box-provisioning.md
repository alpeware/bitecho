# Runbook: Fresh-Box Hardened Gentoo Provisioning, Kernel Replacement & Faucet Deploy

This runbook documents the end-to-end procedure for provisioning a **brand-new GCP VM** from scratch onto **Hardened Gentoo Linux 2.18 (`default/linux/amd64/23.0/no-multilib/hardened`) + OpenRC**, replacing the Debian cloud kernel with the precompiled **Gentoo dist kernel (`sys-kernel/gentoo-kernel-bin`)**, installing **Node.js** strictly via binary packages (zero on-node compilation), and deploying a Bitecho full-node service (e.g., the INC-001 zero-burn Spend-DAC faucet on `faucet.ingress.bitecho.org`).

For **in-place** migration of an existing node without replacing the VM, see [`gentoo-stage3-live-migration.md`](./gentoo-stage3-live-migration.md).

> **Proven end-to-end on:** `bitecho-inc-faucet` (`35.208.1.23`, `e2-micro`, `1 GiB` RAM + `1 GiB` `zram0`, `30 GB` `pd-standard`, `Linux 6.18.65-gentoo-dist-bin`, `node v26.13.1`, `https://faucet.ingress.bitecho.org`).

---

## 1. GCP Project, Static IP, Firewall & VM Creation

```bash
export PROJECT_ID="bitecho-inc-faucet"
export BILLING_ACCOUNT="00A760-ADD23B-93C934"
export REGION="us-central1"
export ZONE="us-central1-a"
export INSTANCE="bitecho-inc-faucet"
export TAG="bitecho-faucet"

# 1. Create project, link billing, enable Compute Engine API
gcloud projects create "$PROJECT_ID" --name="Bitecho Inc Faucet"
gcloud billing projects link "$PROJECT_ID" --billing-account="$BILLING_ACCOUNT"
gcloud services enable compute.googleapis.com --project="$PROJECT_ID"

# 2. Reserve STANDARD-tier regional static IP
gcloud compute addresses create "${INSTANCE}-ip" \
  --project="$PROJECT_ID" --region="$REGION" --network-tier=STANDARD
export STATIC_IP=$(gcloud compute addresses describe "${INSTANCE}-ip" \
  --project="$PROJECT_ID" --region="$REGION" --format="value(address)")

# 3. Firewall rules (HTTP/HTTPS, P2P, authoritative DNS)
gcloud compute firewall-rules create "${TAG}-allow-https" \
  --project="$PROJECT_ID" --allow=tcp:80,tcp:443 --target-tags="$TAG"
gcloud compute firewall-rules create "${TAG}-allow-p2p" \
  --project="$PROJECT_ID" --allow=udp:5000-5011,tcp:5000-5011 --target-tags="$TAG"
gcloud compute firewall-rules create "${TAG}-allow-dns" \
  --project="$PROJECT_ID" --allow=udp:53,tcp:53 --target-tags="$TAG"

# 4. Provision e2-micro Debian 12 seed VM (30 GB pd-standard)
gcloud compute instances create "$INSTANCE" \
  --project="$PROJECT_ID" --zone="$ZONE" \
  --machine-type=e2-micro \
  --boot-disk-size=30GB --boot-disk-type=pd-standard \
  --image-family=debian-12 --image-project=debian-cloud \
  --address="$STATIC_IP" --network-tier=STANDARD \
  --tags="$TAG"

# 5. Mandatory pre-pivot disk snapshot (P-HOST-4)
gcloud compute disks snapshot "$INSTANCE" \
  --project="$PROJECT_ID" --zone="$ZONE" \
  --snapshot-names="${INSTANCE}-pre-pivot"
```

---

## 2. Fresh-Box SSH Seeding & Atomic Hardened Gentoo Stage3 Pivot

> **Fresh-Box Pitfall (SSH Lockout Prevention):** Unlike migrated hosts, a fresh Debian GCP VM puts SSH keys only in `/home/<user>/.ssh/authorized_keys` (not `/root/.ssh/authorized_keys`) and does not set `PermitRootLogin prohibit-password`. Seed `/root/.ssh/authorized_keys` and configure SSHD **before** pivoting, or you will be locked out after the Gentoo reboot.

1. Fetch the latest pinned Hardened OpenRC Stage3 URL & SHA-512 from Gentoo autobuilds:
   ```bash
   # Note: latest-stage3-amd64-hardened-openrc.txt lives directly under autobuilds/
   curl -fsSL https://distfiles.gentoo.org/releases/amd64/autobuilds/latest-stage3-amd64-hardened-openrc.txt
   ```
2. On the fresh Debian VM (via `gcloud compute ssh`), seed root SSH access and stage the pivot script:
   ```bash
   sudo mkdir -p /root/.ssh && sudo chmod 0700 /root/.ssh
   sudo cp "$HOME/.ssh/authorized_keys" /root/.ssh/authorized_keys
   sudo chmod 0600 /root/.ssh/authorized_keys
   ```
3. Run the one-time Stage3 live migration script (retired from `scripts/` by `BIP-046` after all fleet nodes migrated to Hardened Gentoo OpenRC; recover from git history if ever provisioning from a Debian image) with `--arch amd64 --stage3-url <url> --stage3-sha512 <sha512> --confirm-snapshot`.
   - Ensure `/gentoo/etc/ssh/sshd_config` contains:
     ```text
     PermitRootLogin prohibit-password
     PubkeyAuthentication yes
     ```
   - If you also want a non-root operator user (e.g. `simonpure`), create it inside `/gentoo` chroot and unlock its PAM account for pubkey-only login (`usermod -p "*" simonpure`; without `*`, Gentoo PAM rejects locked `!` accounts even for SSH pubkeys).
4. After the atomic `renameat2(..., RENAME_EXCHANGE)` reboot (~20s), verify SSH into Hardened Gentoo:
   ```bash
   ssh -i ~/.ssh/google_compute_engine -o IdentitiesOnly=yes root@"$STATIC_IP" 'cat /etc/gentoo-release && rc-status'
   ```

---

## 3. Portage Sync, Binrepos & Gentoo Kernel Replacement (Zero Compilation)

On first boot after the pivot, the VM is still running the original Debian cloud kernel (`6.1.0-*-cloud-amd64`). Replace it with the precompiled **Gentoo dist kernel** and install **GRUB + Node.js** strictly via binary packages (**never** compile on an `e2-micro` node!).

### 3.1 First-Boot DNS, Portage Sync & Binpkg Trust

```bash
# Ensure DNS works before dhcpcd finishes configuring /etc/resolv.conf
printf 'nameserver 169.254.169.254\nnameserver 8.8.8.8\nnameserver 1.1.1.1\n' > /etc/resolv.conf

# Configure dual Gentoo 23.0 binrepos (hardened + standard x86-64 fallback for nodejs/deps)
cat >/etc/portage/binrepos.conf/gentoobinhost.conf <<'EOF'
[gentoo-x86-64]
priority = 2
sync-uri = https://distfiles.gentoo.org/releases/amd64/binpackages/23.0/x86-64
location = /var/cache/binhost/gentoo-x86-64
verify-signature = true

[gentoo]
priority = 1
sync-uri = https://distfiles.gentoo.org/releases/amd64/binpackages/23.0/x86-64_hardened
location = /var/cache/binhost/gentoo
verify-signature = true
EOF

emerge-webrsync
getuto
```

### 3.2 Install GRUB, `gentoo-kernel-bin`, and Node.js

> **Critical Portage Flags:**
> - Use `emerge --getbinpkg` (NOT `--getbinpkgonly`), because `sys-kernel/gentoo-kernel-bin` is a precompiled `-bin` ebuild unpacked directly from distfiles rather than a `.gpkg` binhost package; all 25 of its dependencies + `sys-boot/grub` + `net-libs/nodejs` are still fetched as signed `.gpkg` binaries with **zero compilation**.
> - **NEVER** pass `--binpkg-respect-use=n` on an OpenRC system: it will pull in `systemd`-enabled `virtual/libudev` binpkgs and cause hard package blocks against `sys-apps/systemd-utils` / `sysvinit`.

```bash
# Configure GRUB with GCP serial console support
mkdir -p /etc/default
cat >/etc/default/grub <<'EOF'
GRUB_DEFAULT=0
GRUB_TIMEOUT=1
GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200 earlyprintk=ttyS0,115200"
EOF

# Dry-run first: verify 0 compilation (only [binary N g] + installkernel + gentoo-kernel-bin + virtual/dist-kernel)
emerge -pv --getbinpkg sys-boot/grub sys-kernel/gentoo-kernel-bin net-libs/nodejs

# Install packages
emerge --getbinpkg --quiet-build=y sys-boot/grub sys-kernel/gentoo-kernel-bin net-libs/nodejs

# Install UEFI GRUB bootloader (--removable ensures GCP UEFI boots Gentoo GRUB) & regenerate grub.cfg
grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=gentoo --removable
grub-mkconfig -o /boot/grub/grub.cfg

# Verify default GRUB entry points to vmlinuz-*-gentoo-dist-bin
grep -A 15 "gnulinux-simple" /boot/grub/grub.cfg
```

### 3.3 Persistent `zram0` Swap & Boot-Time DNS Fallback

```bash
mkdir -p /etc/local.d
cat >/etc/local.d/10-zram.start <<'EOF'
#!/bin/sh
if [ ! -e /dev/zram0 ]; then
  modprobe zram num_devices=1 2>/dev/null || true
fi
if [ -e /dev/zram0 ] && ! swapon --show | grep -q zram0; then
  echo zstd > /sys/block/zram0/comp_algorithm 2>/dev/null || true
  echo 1073741824 > /sys/block/zram0/disksize
  mkswap /dev/zram0 >/dev/null
  swapon -p 100 /dev/zram0
fi
if ! grep -q "nameserver" /etc/resolv.conf 2>/dev/null; then
  printf "nameserver 169.254.169.254\nnameserver 8.8.8.8\nnameserver 1.1.1.1\n" > /etc/resolv.conf
fi
EOF
chmod +x /etc/local.d/10-zram.start
rc-update add local default
```

### 3.4 Reboot & Verify Gentoo Kernel

```bash
sync && reboot
```

After ~20s, reconnect and verify:
```bash
uname -a                 # Expect: Linux ... 6.18.65-gentoo-dist-bin #1 SMP PREEMPT_DYNAMIC ...
cat /etc/gentoo-release  # Expect: Gentoo Base System release 2.18
node -v                  # Expect: v26.13.1 (or current binhost LTS/current)
swapon --show            # Expect: /dev/zram0 partition 1024M ...
```

---

## 4. Bitecho Full-Node OpenRC Service (Zero-Burn Spend-DAC Faucet Profile)

### 4.1 Unprivileged User, Verified Bundle & Privileged Port Binding

```bash
# Allow unprivileged bitecho user to bind ports 53/80/443 (upgrade-safe vs setcap)
echo "net.ipv4.ip_unprivileged_port_start = 53" > /etc/sysctl.d/99-bitecho-ports.conf
sysctl -w net.ipv4.ip_unprivileged_port_start=53

id -u bitecho >/dev/null 2>&1 || useradd -r -m -d /var/lib/bitecho-faucet -s /sbin/nologin bitecho
mkdir -p /opt/bitecho-faucet /etc/bitecho-faucet /var/lib/bitecho-faucet /var/log/bitecho-faucet
chown -R bitecho:bitecho /opt/bitecho-faucet /var/lib/bitecho-faucet /var/log/bitecho-faucet
chmod 0700 /var/lib/bitecho-faucet

# Download & fail-closed SHA-256 verify the active full-node bundle
EXPECTED_SHA="<full-node-cid-from-active.edn>"
curl -fsSL https://ns1.bitecho.org/dist/bitecho-full-node.cjs -o /opt/bitecho-faucet/bitecho-full-node.cjs.new
test "$(sha256sum /opt/bitecho-faucet/bitecho-full-node.cjs.new | awk '{print $1}')" = "$EXPECTED_SHA"
mv /opt/bitecho-faucet/bitecho-full-node.cjs.new /opt/bitecho-faucet/bitecho-full-node.cjs
chown bitecho:bitecho /opt/bitecho-faucet/bitecho-full-node.cjs
```

Copy `devnet/bootstrap.txt` to `/etc/bitecho-faucet/bootstrap.txt` (`root:bitecho`, `0640`).

### 4.2 Config (`/etc/bitecho-faucet/config.edn`) — INC-001 & Relay-Blocked Posture

> **INC-001 / BIP-030 Guardrail:** Until BIP-030 core relay DoS defense lands, **do NOT expose a public HTTP relay** on the faucet box. Setting `:http {:relay {:max-payload-bytes 0 :max-inbox-size 0 :max-broadcast-size 0 :max-total-queued-bytes 0}}` causes `POST /relay/v1/send` to fail closed with `HTTP 413 payload-too-large`, and `:legacy-http-sunset-enforced? true :legacy-http-sunset-epoch 0` returns `HTTP 410 legacy-http-sunset` for `/relay/v1/chain-state`, `/artifact/v1/*`, and `/directory/v1/*`.

```edn
{:node/id :ns1
 :domain "faucet.ingress.bitecho.org"
 :network-uri "devnet.bitecho.org"
 :state-dir "/var/lib/bitecho-faucet"
 :validator-bootstrap "/etc/bitecho-faucet/bootstrap.txt"
 :legacy-http-sunset-enforced? true
 :legacy-http-sunset-epoch 0
 :cluster {:enabled? false
           :nodes {:ns1 {:ip4 "35.208.1.23"}}}
 :acme {:enabled? true
        :directory-url "https://acme-v02.api.letsencrypt.org/directory"
        :contact-email "mailto:admin@bitecho.org"
        :renew-before-days 30
        :domains ["faucet.ingress.bitecho.org"]}
 :stun {:enabled? false}
 :dns {:enabled? true
       :bind-ip "0.0.0.0"
       :port 53
       :ttl-seconds 60
       :ns-ttl-seconds 3600
       :hostmaster "hostmaster.bitecho.org"
       :subdomains #{"@" "ns1"}}
 :smtp {:enabled? false}
 :http {:enabled? true
        :bind-ip "0.0.0.0"
        :http-port 80
        :https-port 443
        :relay {:max-payload-bytes 0
                :max-inbox-size 0
                :max-broadcast-size 0
                :max-total-queued-bytes 0}}
 :faucet {:network-uri "devnet.bitecho.org"
          :spend-dac-endpoint-enabled? true
          :spend-dac-max-cap-ech 1000000
          :spend-dac-max-per-epoch-bps 500
          :spend-dac-max-ttl-epochs 720
          :epoch-spend-dac-cap-ech 100000000}}
```

### 4.3 OpenRC `supervise-daemon` Init Script (`/etc/init.d/bitecho-faucet`)

```bash
cat >/etc/init.d/bitecho-faucet <<'EOF'
#!/sbin/openrc-run
export MALLOC_ARENA_MAX=2
name="bitecho-faucet"
description="Bitecho Zero-Burn Spend-DAC Faucet (INC-001)"
supervisor="supervise-daemon"
command="/usr/bin/node"
command_args="--expose-gc --max-old-space-size=384 /opt/bitecho-faucet/bitecho-full-node.cjs infra-node /etc/bitecho-faucet/config.edn"
command_user="bitecho:bitecho"
directory="/var/lib/bitecho-faucet"
pidfile="/run/${RC_SVCNAME}.pid"
respawn_delay=2
respawn_max=0
output_log="/var/log/bitecho-faucet/stdout.log"
error_log="/var/log/bitecho-faucet/stderr.log"
rc_ulimit="-n 65535"

depend() {
    need net localmount
    after dhcpcd local
}
EOF
chmod 0755 /etc/init.d/bitecho-faucet
rc-update add bitecho-faucet default
rc-service bitecho-faucet start
```

---

## 5. Authoritative DNS Delegation & Let's Encrypt EC-384 TLS

### 5.1 Parent DNS Delegation (`ns3 -> ns2 -> ns1`)

Until dynamic circle-multisig `dns/NS/*` pointers land (DNS Cleanup BIP), add the delegation entry to `[:dns :delegated-ingress]` in `/etc/bitecho-infra/config.edn` on `ns3`, `ns2`, `ns1` sequentially (restarting each via exact PID `kill -TERM` and verifying `/statusz`):

```edn
"faucet.ingress" {:ns "ns1.faucet.ingress.bitecho.org" :ip4 "35.208.1.23" :ttl 60}
```

Verify live DNS resolution via DoH:
```bash
curl -fsSL "https://dns.google/resolve?name=ns1.faucet.ingress.bitecho.org&type=A"
curl -fsSL "https://dns.google/resolve?name=faucet.ingress.bitecho.org&type=NS"
curl -fsSL "https://dns.google/resolve?name=faucet.ingress.bitecho.org&type=A"
```

### 5.2 Let's Encrypt HTTP-01 TLS Provisioning

`bitecho-full-node.cjs` serves `/.well-known/acme-challenge/<token>` from `<state-dir>/acme/<token>` and loads TLS from `<state-dir>/certs/{fullchain,privkey}.pem`:

```bash
mkdir -p /var/lib/bitecho-faucet/acme /var/lib/bitecho-faucet/certs /var/lib/bitecho-faucet/webroot/.well-known
ln -sfn /var/lib/bitecho-faucet/acme /var/lib/bitecho-faucet/webroot/.well-known/acme-challenge
chown -R bitecho:bitecho /var/lib/bitecho-faucet/acme /var/lib/bitecho-faucet/certs /var/lib/bitecho-faucet/webroot

curl -fsSL https://get.acme.sh | sh -s email=admin@bitecho.org --force
/root/.acme.sh/acme.sh --set-default-ca --server letsencrypt
/root/.acme.sh/acme.sh --issue -d faucet.ingress.bitecho.org -w /var/lib/bitecho-faucet/webroot --keylength ec-384
/root/.acme.sh/acme.sh --install-cert -d faucet.ingress.bitecho.org --ecc \
  --fullchain-file /var/lib/bitecho-faucet/certs/fullchain.pem \
  --key-file /var/lib/bitecho-faucet/certs/privkey.pem \
  --reloadcmd "chown bitecho:bitecho /var/lib/bitecho-faucet/certs/fullchain.pem /var/lib/bitecho-faucet/certs/privkey.pem && chmod 0600 /var/lib/bitecho-faucet/certs/privkey.pem && rc-service bitecho-faucet restart"
```

*(Install `sys-process/cronie` via `emerge --getbinpkg sys-process/cronie && rc-update add cronie default && rc-service cronie start` for automated 60-day `acme.sh --cron` renewal.)*

---

## 6. Post-Deploy Verification Checklist

```bash
# 1. Public HTTPS health & faucet challenge
curl -fsSL "https://faucet.ingress.bitecho.org/healthz"
curl -fsSL -X POST "https://faucet.ingress.bitecho.org/faucet/v1/challenge"

# 2. Spend-DAC endpoint enabled & fail-closed (HTTP 400 until vault/key/invites wired; NEVER 403 disabled)
curl -sSL -w "\nHTTP=%{http_code}\n" -X POST "https://faucet.ingress.bitecho.org/faucet/v1/spend-dac" \
  -H "content-type: application/json" -d '{}'

# 3. Relay & legacy HTTP routes blocked until BIP-030 (expect HTTP 413 and HTTP 410)
curl -sSL -w "\nHTTP=%{http_code}\n" -X POST "https://faucet.ingress.bitecho.org/relay/v1/send" \
  -H "content-type: application/json" -d '{"test":1}'
curl -sSL -w "\nHTTP=%{http_code}\n" "https://faucet.ingress.bitecho.org/relay/v1/chain-state"
```
