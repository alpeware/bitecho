const $ = (id) => document.getElementById(id);
const PALETTE = ["#f59e0b", "#38bdf8", "#a78bfa", "#34d399", "#fb7185", "#f97316", "#22d3ee", "#e879f9"];
const DEFAULT_VOICES = { simon: "am_michael", axiom: "bm_george", nexus: "am_adam", vector: "bm_lewis", lumen: "af_heart" };

// BIP-018 Track 3: Multi-Relay Pool + Stale-Epoch Guard + Live Chunk Progress
const DEFAULT_RELAY_URLS = [
  "https://ns1.bitecho.org",
  "https://ns2.bitecho.org",
  "https://ns3.bitecho.org"
];
const STALE_EPOCH_LAG_THRESHOLD = 6;
const RELAY_COOLDOWN_SCHEDULE_MS = [5000, 15000, 60000];

function relayShortName(relay) {
  const s = String(relay || "").trim();
  if (!s) return "relay";
  const host = s.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
  return host.includes(".") ? host.split(".")[0] : host;
}

function formatChunkProgress({ label, completed, total, relay, failovers }) {
  const lbl = String(label || "").trim() || "Artifact";
  const tot = Math.max(0, Math.floor(Number(total) || 0));
  const done = Math.min(tot, Math.max(0, Math.floor(Number(completed) || 0)));
  const rname = relayShortName(relay);
  const fo = Math.max(0, Math.floor(Number(failovers) || 0));
  const base = `${lbl} ${done}/${tot} via ${rname}`;
  if (fo > 0) {
    return `${base} · ${fo} ${fo === 1 ? "failover" : "failovers"}`;
  }
  return base;
}

function createRelayEntry(url) {
  const cleanUrl = String(url).replace(/\/+$/, "");
  return {
    id: relayShortName(cleanUrl),
    url: cleanUrl,
    healthy: true,
    inCooldown: false,
    cooldownUntil: 0,
    consecutiveFailures: 0,
    ewmaRttMs: null,
    finalizedEpoch: null,
    stale: false,
    lastError: null,
    lastCheckedAt: 0,
    lastTransport: null,
    lastFallbackCause: null
  };
}

const relayPoolState = {
  generation: 1,
  networkGeneration: null,
  networkGenesisCid: null,
  source: "browser-relay-pool",
  relays: DEFAULT_RELAY_URLS.map(createRelayEntry),
  activeTransfer: null,
  diagnostics: {
    "relay-failover": 0,
    "relay-stale-epoch": 0,
    "relay-recovered": 0,
    "ignored-stale-relay-callback": 0,
    lastError: null
  }
};

function findRelayEntry(urlOrId) {
  const clean = String(urlOrId || "").replace(/\/+$/, "");
  const shortId = relayShortName(clean);
  return relayPoolState.relays.find((r) => r.url === clean || r.id === shortId) || null;
}

function applyRelayTransportMeta(entry, transportMeta) {
  if (!entry || !transportMeta || typeof transportMeta !== "object") return;
  if (typeof transportMeta.transport === "string" && transportMeta.transport) {
    entry.lastTransport = transportMeta.transport;
  }
  const fc = transportMeta.fallbackCause ?? transportMeta.fallback_cause ?? null;
  entry.lastFallbackCause = (fc !== null && fc !== undefined && String(fc)) ? String(fc) : null;
}

function recordRelaySuccess(urlOrId, rttMs, finalizedEpoch, gen, transportMeta) {
  if (typeof gen === "number" && gen < relayPoolState.generation) {
    relayPoolState.diagnostics["ignored-stale-relay-callback"] += 1;
    return;
  }
  const entry = findRelayEntry(urlOrId);
  if (!entry) return;
  applyRelayTransportMeta(entry, transportMeta);
  const wasDown = !entry.healthy || entry.inCooldown || entry.stale;
  entry.lastCheckedAt = Date.now();
  if (typeof rttMs === "number" && Number.isFinite(rttMs) && rttMs >= 0) {
    entry.ewmaRttMs = entry.ewmaRttMs === null
      ? Math.round(rttMs)
      : Math.round(entry.ewmaRttMs * 0.7 + rttMs * 0.3);
  }
  if (typeof finalizedEpoch === "number" && Number.isFinite(finalizedEpoch)) {
    entry.finalizedEpoch = finalizedEpoch;
  }
  // BIP-018 Edge Case #2: check stale-epoch lag > 6 behind healthy peers
  const peerEpochs = relayPoolState.relays
    .filter((r) => r.healthy && !r.inCooldown && typeof r.finalizedEpoch === "number")
    .map((r) => r.finalizedEpoch);
  const peerMax = peerEpochs.length ? Math.max(...peerEpochs) : null;
  if (peerMax !== null && typeof entry.finalizedEpoch === "number" && (peerMax - entry.finalizedEpoch) > STALE_EPOCH_LAG_THRESHOLD) {
    entry.stale = true;
    entry.healthy = false;
    entry.consecutiveFailures += 1;
    const cd = RELAY_COOLDOWN_SCHEDULE_MS[Math.min(entry.consecutiveFailures - 1, RELAY_COOLDOWN_SCHEDULE_MS.length - 1)];
    entry.inCooldown = true;
    entry.cooldownUntil = Date.now() + cd;
    entry.lastError = `stale-epoch (lag ${peerMax - entry.finalizedEpoch} > ${STALE_EPOCH_LAG_THRESHOLD})`;
    relayPoolState.diagnostics["relay-stale-epoch"] += 1;
    relayPoolState.diagnostics.lastError = entry.lastError;
    return;
  }
  entry.stale = false;
  entry.healthy = true;
  entry.inCooldown = false;
  entry.cooldownUntil = 0;
  entry.consecutiveFailures = 0;
  entry.lastError = null;
  if (wasDown) {
    relayPoolState.diagnostics["relay-recovered"] += 1;
  }
}

function recordRelayFailure(urlOrId, errMsg, gen, transportMeta) {
  if (typeof gen === "number" && gen < relayPoolState.generation) {
    relayPoolState.diagnostics["ignored-stale-relay-callback"] += 1;
    return;
  }
  const entry = findRelayEntry(urlOrId);
  if (!entry) return;
  applyRelayTransportMeta(entry, transportMeta);
  entry.lastCheckedAt = Date.now();
  entry.healthy = false;
  entry.consecutiveFailures += 1;
  const cd = RELAY_COOLDOWN_SCHEDULE_MS[Math.min(entry.consecutiveFailures - 1, RELAY_COOLDOWN_SCHEDULE_MS.length - 1)];
  entry.inCooldown = true;
  entry.cooldownUntil = Date.now() + cd;
  entry.lastError = String(errMsg || "relay-error");
  relayPoolState.diagnostics.lastError = `${entry.id}: ${entry.lastError}`;
}

function recordRelayFailover(fromUrl, toUrl, chunkIdx, reason) {
  relayPoolState.diagnostics["relay-failover"] += 1;
  relayPoolState.diagnostics.lastError = `failover ${relayShortName(fromUrl)}->${relayShortName(toUrl)} chunk=${chunkIdx} (${reason})`;
}

function orderedRelayCandidates(extraMirrors) {
  const now = Date.now();
  for (const r of relayPoolState.relays) {
    if (r.inCooldown && r.cooldownUntil && now >= r.cooldownUntil) {
      r.inCooldown = false;
    }
  }
  const healthy = relayPoolState.relays
    .filter((r) => r.healthy && !r.inCooldown && !r.stale)
    .sort((a, b) => (a.ewmaRttMs ?? 150) - (b.ewmaRttMs ?? 150))
    .map((r) => r.url);
  const cooling = relayPoolState.relays
    .filter((r) => !healthy.includes(r.url))
    .sort((a, b) => (a.cooldownUntil || 0) - (b.cooldownUntil || 0))
    .map((r) => r.url);
  const merged = [...healthy, ...cooling];
  if (Array.isArray(extraMirrors)) {
    for (const m of extraMirrors) {
      const clean = String(m || "").replace(/\/+$/, "");
      if (clean && !merged.includes(clean)) merged.push(clean);
    }
  }
  return merged;
}

function recordObservedNetworkIdentity(obj) {
  if (!obj || typeof obj !== "object") return;
  const ng = obj.network_generation ?? obj.networkGeneration;
  if (typeof ng === "number" && Number.isFinite(ng) && ng >= 1) {
    relayPoolState.networkGeneration = Math.max(relayPoolState.networkGeneration || 0, Math.floor(ng));
  }
  const gcid = obj.network_genesis_cid ?? obj.networkGenesisCid;
  if (typeof gcid === "string" && gcid.trim()) {
    relayPoolState.networkGenesisCid = gcid.trim().toLowerCase();
  }
}

function mergeExternalRelayPool(statusObj) {
  recordObservedNetworkIdentity(statusObj);
  const rp = statusObj && (statusObj.relay_pool || statusObj.relayPool || statusObj["relay-pool"]);
  if (!rp) return false;
  const list = Array.isArray(rp.relays) ? rp.relays : (Array.isArray(rp) ? rp : null);
  if (!list || !list.length) return false;
  relayPoolState.source = "BitechoLightNode.relay_pool";
  if (typeof rp.generation === "number") {
    relayPoolState.generation = Math.max(relayPoolState.generation, rp.generation);
  }
  for (const item of list) {
    const url = String(item.url || item.relay || "").replace(/\/+$/, "");
    let entry = findRelayEntry(url || item.id);
    if (!entry && url) {
      entry = createRelayEntry(url);
      relayPoolState.relays.push(entry);
    }
    if (!entry) continue;
    if (typeof item.healthy === "boolean") entry.healthy = item.healthy;
    else if (typeof item["healthy?"] === "boolean") entry.healthy = item["healthy?"];
    if (typeof item.inCooldown === "boolean") entry.inCooldown = item.inCooldown;
    else if (typeof item.in_cooldown === "boolean") entry.inCooldown = item.in_cooldown;
    else if (typeof item["in-cooldown?"] === "boolean") entry.inCooldown = item["in-cooldown?"];
    const rtt = item.ewmaRttMs ?? item.ewma_rtt_ms ?? item.rttMs ?? item.rtt_ms;
    if (typeof rtt === "number" && Number.isFinite(rtt)) entry.ewmaRttMs = Math.round(rtt);
    const ep = item.finalizedEpoch ?? item.finalized_epoch ?? item["finalized-epoch"];
    if (typeof ep === "number" && Number.isFinite(ep)) entry.finalizedEpoch = ep;
    if (typeof item.stale === "boolean") entry.stale = item.stale;
    else if (typeof item["stale?"] === "boolean") entry.stale = item["stale?"];
    if (item.lastError || item.last_error) entry.lastError = String(item.lastError || item.last_error);
  }
  const diag = rp.diagnostics || rp.diagnose || {};
  const fo = diag["relay-failover"] ?? diag.relayFailover ?? rp.failovers;
  if (typeof fo === "number") {
    relayPoolState.diagnostics["relay-failover"] = Math.max(relayPoolState.diagnostics["relay-failover"], fo);
  }
  const se = diag["relay-stale-epoch"] ?? diag.relayStaleEpoch;
  if (typeof se === "number") {
    relayPoolState.diagnostics["relay-stale-epoch"] = Math.max(relayPoolState.diagnostics["relay-stale-epoch"], se);
  }
  const rec = diag["relay-recovered"] ?? diag.relayRecovered;
  if (typeof rec === "number") {
    relayPoolState.diagnostics["relay-recovered"] = Math.max(relayPoolState.diagnostics["relay-recovered"], rec);
  }
  return true;
}

function classifyRelayHealth(relays) {
  const list = Array.isArray(relays) ? relays : relayPoolState.relays;
  const totalCount = list.length;
  const now = Date.now();
  const peerEpochs = list
    .filter((r) => r.healthy && !(r.inCooldown && (!r.cooldownUntil || now < r.cooldownUntil)) && typeof r.finalizedEpoch === "number")
    .map((r) => r.finalizedEpoch);
  const peerMax = peerEpochs.length ? Math.max(...peerEpochs) : null;
  let healthyCount = 0;
  let staleCount = 0;
  const evaluated = list.map((r) => {
    const inCd = Boolean(r.inCooldown && (!r.cooldownUntil || now < r.cooldownUntil));
    const isStale = Boolean(r.stale || (peerMax !== null && typeof r.finalizedEpoch === "number" && (peerMax - r.finalizedEpoch) > STALE_EPOCH_LAG_THRESHOLD));
    if (isStale) staleCount += 1;
    const effHealthy = Boolean(r.healthy && !inCd && !isStale);
    if (effHealthy) healthyCount += 1;
    return Object.assign({}, r, { inCooldown: inCd, stale: isStale, effectiveHealthy: effHealthy });
  });
  const status = (totalCount > 0 && healthyCount === totalCount)
    ? "healthy"
    : (healthyCount > 0 ? "degraded" : "down");
  const pillClass = status === "healthy"
    ? "relay-pill ok"
    : (status === "degraded" ? "relay-pill warn" : "relay-pill live");
  const blastRadius = status === "healthy"
    ? "ok"
    : (status === "degraded" ? "relay-degraded" : "chain-stalled");
  return {
    status,
    pillClass,
    label: `Relays: ${healthyCount}/${totalCount}`,
    healthyCount,
    totalCount,
    staleCount,
    peerMaxFinalizedEpoch: peerMax,
    blastRadius,
    relays: evaluated
  };
}

function escapeRelayAttr(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function updateRelayHealthPill(statusObj) {
  if (statusObj) {
    mergeExternalRelayPool(statusObj);
  } else {
    const api = window.BitechoLightNode;
    if (api && typeof api.getStatus === "function") {
      try {
        const st = api.getStatus();
        if (st && typeof st.then !== "function") mergeExternalRelayPool(st);
      } catch (_) {}
    }
  }
  const summary = classifyRelayHealth(relayPoolState.relays);
  const pill = $("relay-health-pill");
  if (pill) {
    pill.textContent = summary.label;
    pill.className = summary.pillClass;
    const netGenLabel = relayPoolState.networkGeneration !== null
      ? ` · net-gen ${relayPoolState.networkGeneration}`
      : "";
    const lines = [
      `Relay Pool (${summary.blastRadius}${netGenLabel}) · failovers: ${relayPoolState.diagnostics["relay-failover"]} · stale: ${relayPoolState.diagnostics["relay-stale-epoch"]}`,
      ...summary.relays.map((r) => {
        const st = r.effectiveHealthy ? "ok" : (r.stale ? "stale-epoch" : (r.inCooldown ? "cooldown" : "down"));
        const rtt = r.ewmaRttMs !== null ? `${r.ewmaRttMs}ms` : "--";
        const ep = r.finalizedEpoch !== null ? `ep=${r.finalizedEpoch}` : "ep=--";
        const tr = r.lastTransport
          ? (r.lastTransport === "http" && r.lastFallbackCause ? `, http (${r.lastFallbackCause})` : `, ${r.lastTransport}`)
          : "";
        return `• ${r.id}: ${st} (${rtt}, ${ep}${tr})`;
      })
    ];
    if (relayPoolState.activeTransfer) {
      lines.push(`Transfer: ${relayPoolState.activeTransfer}`);
    }
    pill.title = lines.join("\n");
  }
  const pop = $("relay-health-popover");
  if (pop && pop.classList.contains("open")) {
    const rowsHtml = summary.relays.map((r) => {
      const badgeCls = r.effectiveHealthy ? "ok" : (r.stale || r.inCooldown ? "warn" : "live");
      const badgeTxt = r.effectiveHealthy ? "healthy" : (r.stale ? "stale-epoch" : (r.inCooldown ? "cooldown" : "down"));
      const rttTxt = r.ewmaRttMs !== null ? `${r.ewmaRttMs} ms` : "--";
      const epTxt = r.finalizedEpoch !== null ? `ep ${r.finalizedEpoch}` : "ep --";
      let trBadgeHtml = "";
      if (r.lastTransport === "wire") {
        trBadgeHtml = `<span class="pill ok" title="statusz via WebRTC wire RPC" style="font-size:0.62rem;padding:1px 5px;">wire</span>`;
      } else if (r.lastTransport === "http") {
        const cause = r.lastFallbackCause ? escapeRelayAttr(r.lastFallbackCause) : "";
        const label = cause ? `http (${cause})` : "http";
        const tip = cause ? `statusz HTTP fallback: ${cause}` : "statusz via HTTP";
        trBadgeHtml = `<span class="pill warn" title="${tip}" style="font-size:0.62rem;padding:1px 5px;">${label}</span>`;
      }
      return `<div class="relay-popover-row">
        <span><strong>${r.id}</strong> <span style="color:var(--muted);">${epTxt} · ${rttTxt}</span></span>
        <span style="display:inline-flex;gap:4px;align-items:center;">${trBadgeHtml}<span class="pill ${badgeCls}" style="font-size:0.66rem;padding:1px 6px;">${badgeTxt}</span></span>
      </div>`;
    }).join("");
    const brCls = summary.blastRadius === "ok" ? "ok" : (summary.blastRadius === "relay-degraded" ? "warn" : "live");
    const transferLine = relayPoolState.activeTransfer
      ? `<div>Active BIP-017a: <strong>${relayPoolState.activeTransfer}</strong></div>`
      : "";
    const errLine = relayPoolState.diagnostics.lastError
      ? `<div>Last error: <code>${relayPoolState.diagnostics.lastError}</code></div>`
      : "";
    const netGenMeta = relayPoolState.networkGeneration !== null
      ? `net-gen ${relayPoolState.networkGeneration}`
      : `gen ${relayPoolState.generation}`;
    const gcidMeta = relayPoolState.networkGenesisCid
      ? ` · gcid <code>${escapeRelayAttr(relayPoolState.networkGenesisCid.slice(0, 8))}</code>`
      : "";
    pop.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
        <strong>Relay Pool Health</strong>
        <span class="pill ${brCls}" style="font-size:0.66rem;padding:1px 6px;">:${summary.blastRadius}</span>
      </div>
      ${rowsHtml}
      <div class="relay-popover-meta">
        <div>Source: ${relayPoolState.source} · ${netGenMeta}${gcidMeta}</div>
        <div>Failovers: <strong>${relayPoolState.diagnostics["relay-failover"]}</strong> · Stale: <strong>${relayPoolState.diagnostics["relay-stale-epoch"]}</strong> · Recovered: <strong>${relayPoolState.diagnostics["relay-recovered"]}</strong></div>
        ${transferLine}
        ${errLine}
      </div>
    `;
  }
  return summary;
}

async function probeRelayPoolHealth() {
  const gen = relayPoolState.generation;
  const api = window.BitechoLightNode;
  if (api && typeof api.getStatus === "function") {
    try {
      const st = await api.getStatus();
      if (st && mergeExternalRelayPool(st)) {
        updateRelayHealthPill();
        return;
      }
    } catch (_) {}
  }
  await Promise.all(relayPoolState.relays.map(async (r) => {
    const t0 = performance.now();
    try {
      if (api && typeof api.queryStatusz === "function") {
        const stz = await api.queryStatusz(r.url, { timeoutMs: 4500 });
        const rtt = performance.now() - t0;
        const transportMeta = {
          transport: (stz && stz.transport) || "http",
          fallbackCause: (stz && (stz.fallback_cause ?? stz.fallbackCause)) || null
        };
        if (stz && stz.ok !== false) {
          recordObservedNetworkIdentity(stz);
          const rawEp = stz.finalized_epoch ?? stz.finalizedEpoch ?? stz.epoch;
          const ep = (typeof rawEp === "number" && Number.isFinite(rawEp)) ? rawEp : null;
          recordRelaySuccess(r.url, rtt, ep, gen, transportMeta);
        } else {
          recordRelayFailure(r.url, (stz && stz.error) || "statusz-failed", gen, transportMeta);
        }
        return;
      }
      const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
      const timer = ctrl ? setTimeout(() => ctrl.abort(), 4500) : null;
      const res = await fetch(`${r.url}/statusz`, {
        method: "GET",
        cache: "no-store",
        signal: ctrl ? ctrl.signal : undefined
      });
      if (timer) clearTimeout(timer);
      const rtt = performance.now() - t0;
      const directMeta = { transport: "http", fallbackCause: "direct-fetch" };
      if (res.ok) {
        let ep = null;
        try {
          const ct = res.headers.get("content-type") || "";
          if (ct.includes("json")) {
            const j = await res.json();
            recordObservedNetworkIdentity(j);
            const rawEp = j.finalized_epoch ?? j.finalizedEpoch ?? j.epoch;
            if (typeof rawEp === "number" && Number.isFinite(rawEp)) ep = rawEp;
          }
        } catch (_) {}
        recordRelaySuccess(r.url, rtt, ep, gen, directMeta);
      } else {
        recordRelayFailure(r.url, `http-${res.status}`, gen, directMeta);
      }
    } catch (e) {
      recordRelayFailure(r.url, (e && e.message) || "probe-failed", gen, { transport: "http", fallbackCause: "probe-error" });
    }
  }));
  updateRelayHealthPill();
}

// BIP-017b: Zero-CDN self-hosted inference paths & BIP-017a weight manifests
const INFERENCE_CONFIG = Object.assign({
  kokoroModuleUrl: "/app/vendor/kokoro-js.mjs",
  transformersModuleUrl: "/app/vendor/transformers.mjs",
  vadModuleUrl: "/app/vendor/vad-web.mjs",
  ortWasmPaths: "/app/ort/",
  artifactMirrors: [
    "https://ns1.bitecho.org",
    "https://ns2.bitecho.org",
    "https://ns3.bitecho.org"
  ],
  weightManifests: {
    af_heart: {
      manifestCid: "f5122cb51e7b16927fd37033c133e01100e6209e13b3e9405688d5be43c0136d",
      manifestBlobCid: "d92400a1dbffe0af40cc48471156085f4852c61399bfb0ab6e86f7d87ae58db6",
      totalSha256: "2c1c733b0e6576c810e268d3e440c21dea4e0f0131a3ba4cfc98d7fe6136d094"
    }
  }
}, window.__HIVE_INFERENCE_CONFIG__ || {});

let node = null;
let unsub = null;
let unsubState = null;
let activeTarget = { kind: "subnet", id: "bitecho.org/welcome-01" };
let messageLog = [];
const seenMessageKeys = new Set();
let petnamesByPk = {};

// BIP-020 Stage 3 / BIP-021: Honest Mesh Badge, Pillar 1-4 Delivery Telemetry, Rollback Rekey & Integrity Counters
const MAX_DIAGNOSE_RING_ENTRIES = 64;
const deliveryDiagnosticsState = {
  lastStatus: null,
  diagnose: []
};
const rekeyRequiredSessions = new Map();

// Wave 12B: Zero-silent-drop subnet mismatch UX, unified 1-phase/2-phase offers, truthful P2P leg UX
const MAX_SUBNET_MISMATCH_ALERTS = 16;
const MAX_PENDING_RENDEZVOUS = 32;
const MAX_PENDING_P2P_UPGRADES = 32;
const subnetMismatchAlerts = new Map();
const pendingRendezvousHeaders = new Map();
const pendingP2pUpgrades = new Map();
let subnetMismatchDroppedCount = 0;
let activeNodeSubnet = "";
let selectedOfferSubnet = "bitecho.org/welcome-01";
let userSelectedSubnet = false;
let lastKnownSubnets = [];
let lastNodeSubscribedSubnets = new Set();

function escapeHtml(raw) {
  return String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatPublicIdPrefix(raw) {
  const clean = String(raw ?? "").trim();
  if (!clean) return "";
  if (/^[0-9a-fA-F]{40,}$/.test(clean)) {
    return `${clean.slice(0, 12)}…`;
  }
  return sanitizeDiagnosticText(clean);
}

function sanitizeDiagnosticText(raw) {
  let s = String(raw ?? "");
  // Redact IPv4 addresses
  s = s.replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g, "[redacted-ip]");
  // Redact bracketed or plain IPv6 addresses
  s = s.replace(/\[[0-9a-fA-F:]{2,}\](?::\d{1,5})?/g, "[redacted-ip]");
  s = s.replace(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g, "[redacted-ip]");
  // Redact obvious secret query/KV assignments first
  s = s.replace(/\b(privkey|private_key|secret|passphrase|token|mnemonic)\s*[:=]\s*\S+/gi, "$1=[redacted]");
  // Preserve short 12-char prefix for allowlisted non-secret IDs (session/cid/msg_id/offer_hash/pubkey)
  s = s.replace(/\b(session_id|session|cid|msg_id|offer_hash|pubkey)\s*([:=])\s*([0-9a-fA-F]{40,})\b/gi,
    (_m, key, sep, hex) => `${key}${sep}${hex.slice(0, 12)}…`);
  // Redact any remaining unlabeled long hex secrets / private-key-like tokens (>= 40 hex chars)
  s = s.replace(/\b[0-9a-fA-F]{40,}\b/g, "[redacted-hex]");
  return s;
}

function subnetNetworkPrefix(sub) {
  const clean = String(sub || "").trim().toLowerCase();
  if (!clean) return "";
  const slashIdx = clean.indexOf("/");
  return slashIdx > 0 ? clean.slice(0, slashIdx) : clean;
}

function isCrossNetworkSubnet(targetSub, currentSub) {
  const tNet = subnetNetworkPrefix(targetSub);
  const cNet = subnetNetworkPrefix(currentSub);
  return Boolean(tNet && cNet && tNet !== cNet);
}

function getEffectiveActiveSubnet() {
  if (activeTarget.kind === "subnet" && activeTarget.id) return activeTarget.id;
  return selectedOfferSubnet || activeNodeSubnet || DEFAULT_SUBNETS[0];
}

function normalizeSubnetMismatchEvent(ev, fallbackNodeSubnet) {
  if (!ev || typeof ev !== "object") return null;
  const eventSubnet = String(
    ev.event_subnet || ev.eventSubnet || ev.outer_subnet || ev.outerSubnet ||
    ev.inner_subnet || ev.innerSubnet || ev.subnet || ev.subnet_id || ev.subnetId ||
    ev.intended_subnet || ev.intendedSubnet || "unknown"
  ).trim() || "unknown";
  const nodeSubnet = String(
    ev.node_subnet || ev.nodeSubnet || ev.expected_subnet || ev.expectedSubnet ||
    fallbackNodeSubnet || activeNodeSubnet || "unknown"
  ).trim() || "unknown";
  const error = sanitizeDiagnosticText(ev.error || ev.reason || "subnet-mismatch");
  const kind = String(ev.kind || ev.type || ev.event || "wire").trim() || "wire";
  return {
    eventSubnet: sanitizeDiagnosticText(eventSubnet),
    nodeSubnet: sanitizeDiagnosticText(nodeSubnet),
    error,
    kind
  };
}

function validateP2pUpgradePayload(ev) {
  if (!ev || typeof ev !== "object") {
    return { ok: false, error: "malformed-p2p-payload" };
  }
  const sidRaw = ev.session_id ?? ev.sessionId ?? ev["session-id"];
  const sessionId = typeof sidRaw === "string" ? sidRaw.trim() : "";
  if (!sessionId || sessionId.length > 160 || /\s/.test(sessionId)) {
    return { ok: false, error: "invalid-session-id" };
  }
  const trRaw = ev.transport;
  let transport = "webrtc";
  if (trRaw !== undefined && trRaw !== null && trRaw !== "") {
    if (typeof trRaw !== "string" || trRaw.length > 48 || !/^[a-zA-Z0-9._-]+$/.test(trRaw)) {
      return { ok: false, error: "invalid-transport" };
    }
    transport = trRaw;
  }
  let candidateCount = 0;
  if (ev.candidates !== undefined && ev.candidates !== null) {
    if (!Array.isArray(ev.candidates)) {
      return { ok: false, error: "invalid-candidates" };
    }
    for (const c of ev.candidates) {
      if (c === null || (typeof c !== "object" && typeof c !== "string")) {
        return { ok: false, error: "invalid-candidate-entry" };
      }
    }
    candidateCount = ev.candidates.length;
  }
  const from = typeof ev.from === "string" ? formatPublicIdPrefix(ev.from) : "";
  const fromPetname = typeof (ev.from_petname ?? ev.fromPetname) === "string"
    ? sanitizeDiagnosticText(ev.from_petname ?? ev.fromPetname)
    : "";
  return { ok: true, sessionId, transport, candidateCount, from, fromPetname };
}

function classifySessionP2pLeg(s) {
  if (!s || typeof s !== "object") {
    return { mode: "mesh", connected: false, zeroBurn: false, label: "mesh (relay)", burnLabel: "relay", cssClass: "" };
  }
  const p2p = (s.p2p && typeof s.p2p === "object") ? s.p2p : {};
  const phase = String(p2p.phase || s.p2p_phase || s.p2pPhase || "").trim().toLowerCase();
  const explicitlyDisconnected = Boolean(
    p2p.connected === false || p2p["connected?"] === false ||
    s.p2p_connected === false || s.p2pConnected === false || s["p2p-connected?"] === false
  );
  const stale = Boolean(
    p2p.stale === true || p2p["stale?"] === true ||
    s.p2p_stale === true || s.p2pStale === true ||
    phase === "stale"
  );
  const connecting = (
    phase === "offered" || phase === "answering" || phase === "connecting" || phase === "dialing"
  );
  const terminalPhase = (
    phase === "closed" || phase === "failed" || phase === "disconnected" || phase === "error"
  );
  const hasConnectedSignal = Boolean(
    p2p.connected === true || p2p["connected?"] === true ||
    s.p2p_connected === true || s.p2pConnected === true || s["p2p-connected?"] === true ||
    s.p2p_direct === true || s.p2pDirect === true || s["p2p-direct?"] === true ||
    phase === "open" || phase === "connected"
  );
  const connected = !explicitlyDisconnected && !stale && !connecting && !terminalPhase && hasConnectedSignal;
  if (connected) {
    return { mode: "direct", connected: true, zeroBurn: true, label: "direct P2P", burnLabel: "0 burn", cssClass: "ok" };
  }
  if (connecting && !stale && !explicitlyDisconnected) {
    return { mode: "connecting", connected: false, zeroBurn: false, label: `P2P ${phase}`, burnLabel: "relay until open", cssClass: "warn" };
  }
  return { mode: "mesh", connected: false, zeroBurn: false, label: "mesh (relay)", burnLabel: "metered", cssClass: "" };
}

function classifyMeshBadge({ meshConnected, degraded, relayFallbackActive, meshOpenPeers, transportHealthy }) {
  const hasOpenPeers = typeof meshOpenPeers === "number" && Number.isFinite(meshOpenPeers);
  const connected = hasOpenPeers
    ? (meshOpenPeers > 0 && (meshConnected === undefined ? true : Boolean(meshConnected)))
    : Boolean(meshConnected);
  const deg = Boolean(degraded) || (connected && transportHealthy === false);
  const relayFb = Boolean(relayFallbackActive);
  if (connected && !deg) {
    return { state: "live", label: "LIVE", cssClass: "pill ok" };
  }
  if (connected && deg && !relayFb && hasOpenPeers && meshOpenPeers > 0) {
    return { state: "degraded", label: `DEGRADED (${meshOpenPeers} WebRTC)`, cssClass: "pill warn" };
  }
  if (deg || (!connected && relayFb)) {
    return { state: "degraded", label: "DEGRADED (relay)", cssClass: "pill warn" };
  }
  return { state: "disconnected", label: "DISCONNECTED", cssClass: "pill live" };
}

function classifyOutboundDeliveryStatus(res) {
  if (res && Boolean(res.evicted)) return "evicted";
  const errStr = res && res.error != null ? String(res.error).trim() : "";
  if (!res || res.ok !== true || errStr.length > 0) return "rejected";
  if (Boolean(res.queued)) return "queued";
  return "sent";
}

function toNonNegInt(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

function normalizeCounterMap(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const out = {};
  for (const [k, v] of Object.entries(raw)) {
    out[k] = toNonNegInt(v);
  }
  return out;
}

function summarizeDeliveryTelemetry(rawStatus, ringEvents) {
  const st = (rawStatus && typeof rawStatus === "object") ? rawStatus : {};
  const tel = (st.deliveryTelemetry || st.delivery_telemetry || st.telemetry || st.delivery || {});
  const diag = (st.diagnostics || st.diagnose || {});
  const pick = (...vals) => vals.find((v) => v !== undefined && v !== null);

  const sent = toNonNegInt(pick(tel.sent, st.sent, diag.sent));
  const acked = toNonNegInt(pick(tel.acked, st.acked, diag.acked));
  const evictedRaw = pick(
    tel.evicted_by_reason, tel.evictedByReason, tel["evicted-by-reason"],
    st.evicted_by_reason, st.evictedByReason, st["evicted-by-reason"],
    diag.evicted_by_reason, diag.evictedByReason
  );
  const evicted_by_reason = normalizeCounterMap(evictedRaw);
  const unacked_aged = toNonNegInt(pick(
    tel.unacked_aged, tel.unackedAged, tel["unacked-aged"],
    st.unacked_aged, st.unackedAged, diag.unacked_aged
  ));
  const mesh_submitted = toNonNegInt(pick(
    tel.mesh_submitted, tel.meshSubmitted, tel["mesh-submitted"],
    st.mesh_submitted, st.meshSubmitted, diag.mesh_submitted
  ));
  const p2p_direct = toNonNegInt(pick(
    tel.p2p_direct, tel.p2pDirect, tel["p2p-direct"],
    st.p2p_direct, st.p2pDirect, diag.p2p_direct
  ));
  const rneRaw = pick(
    tel.received_but_not_emitted, tel.receivedButNotEmitted, tel["received-but-not-emitted"],
    st.received_but_not_emitted, st.receivedButNotEmitted, diag.received_but_not_emitted
  );
  const received_but_not_emitted = (rneRaw && typeof rneRaw === "object" && !Array.isArray(rneRaw))
    ? normalizeCounterMap(rneRaw)
    : toNonNegInt(rneRaw);

  const rawOpenPeers = pick(st.meshOpenPeers, st.mesh_open_peers, st["mesh-open-peers"]);
  const mesh_open_peers = rawOpenPeers !== undefined ? toNonNegInt(rawOpenPeers)
    : (Array.isArray(st.connectedNodes) ? st.connectedNodes.length : 0);
  const meshConnected = Boolean(pick(st.meshConnected, st.mesh_connected, st["mesh-connected?"], mesh_open_peers > 0));
  const connectedRaw = pick(st.connected, st["connected?"]);
  const connected = connectedRaw !== undefined ? Boolean(connectedRaw) : (meshConnected || mesh_open_peers > 0);
  const transportHealthyRaw = pick(st.transportHealthy, st.transport_healthy, st["transport-healthy?"]);
  const transport_healthy = transportHealthyRaw !== undefined ? Boolean(transportHealthyRaw) : connected;
  const relayFallbackActive = Boolean(pick(st.relayFallbackActive, st.relay_fallback_active, st["relay-fallback-active?"]));
  const degraded = Boolean(pick(st.degraded, st["degraded?"]));

  const subnet_id_reconciled = toNonNegInt(pick(
    diag.subnet_id_reconciled, diag["subnet-id-reconciled"], diag.subnetIdReconciled,
    st.subnet_id_reconciled, st["subnet-id-reconciled"]
  ));
  const cross_network_subnet_switch_blocked = toNonNegInt(pick(
    diag.cross_network_subnet_switch_blocked, diag["cross-network-subnet-switch-blocked"],
    st.cross_network_subnet_switch_blocked
  ));
  const subnet_mismatch_dropped = Math.max(
    toNonNegInt(pick(
      diag.subnet_mismatch_dropped, diag["subnet-mismatch-dropped"], diag.subnetMismatchDropped,
      st.subnet_mismatch_dropped, st["subnet-mismatch-dropped"], st.subnetMismatchDropped
    )),
    subnetMismatchDroppedCount
  );
  const broadcast_dac_missing = toNonNegInt(pick(
    diag.broadcast_dac_missing, diag["broadcast-dac-missing"], diag.broadcastDacMissing,
    st.broadcast_dac_missing, st["broadcast-dac-missing"]
  ));
  const broadcast_dac_invalid = toNonNegInt(pick(
    diag.broadcast_dac_invalid, diag["broadcast-dac-invalid"], diag.broadcastDacInvalid,
    st.broadcast_dac_invalid, st["broadcast-dac-invalid"]
  ));
  const broadcast_sig_invalid = toNonNegInt(pick(
    diag.broadcast_sig_invalid, diag["broadcast-sig-invalid"], diag.broadcastSigInvalid,
    st.broadcast_sig_invalid, st["broadcast-sig-invalid"]
  ));
  const broadcast_malformed = toNonNegInt(pick(
    diag.broadcast_malformed, diag["broadcast-malformed"], diag.broadcastMalformed,
    st.broadcast_malformed
  ));
  const session_tx_seq_rollback_detected = toNonNegInt(pick(
    diag.session_tx_seq_rollback_detected, diag["session-tx-seq-rollback-detected"], diag.sessionTxSeqRollbackDetected,
    st.session_tx_seq_rollback_detected, st["session-tx-seq-rollback-detected"]
  ));
  const session_tx_seq_rollback_evicted = toNonNegInt(pick(
    diag.session_tx_seq_rollback_evicted, diag["session-tx-seq-rollback-evicted"],
    st.session_tx_seq_rollback_evicted
  ));
  const session_replay_detected = toNonNegInt(pick(
    diag.session_replay_detected, diag["session-replay-detected"], diag.sessionReplayDetected,
    st.session_replay_detected, st["session-replay-detected"]
  ));
  const session_stale_seq_detected = toNonNegInt(pick(
    diag.session_stale_seq_detected, diag["session-stale-seq-detected"],
    st.session_stale_seq_detected
  ));
  const session_rx_gap_detected = toNonNegInt(pick(
    diag.session_rx_gap_detected, diag["session-rx-gap-detected"],
    st.session_rx_gap_detected
  ));
  const session_ack_invalid = toNonNegInt(pick(
    diag.session_ack_invalid, diag["session-ack-invalid"],
    st.session_ack_invalid
  ));

  const statusDiag = pick(st.diagnoseEvents, st.diagnose_events, st["diagnose-events"], diag.events);
  const combinedDiag = [];
  if (Array.isArray(statusDiag)) combinedDiag.push(...statusDiag);
  if (Array.isArray(ringEvents)) combinedDiag.push(...ringEvents);
  const boundedDiag = combinedDiag.slice(-MAX_DIAGNOSE_RING_ENTRIES);

  return {
    sent,
    acked,
    evicted_by_reason,
    unacked_aged,
    mesh_submitted,
    p2p_direct,
    received_but_not_emitted,
    connected,
    transport_healthy,
    mesh_open_peers,
    meshConnected,
    relayFallbackActive,
    relay_fallback_active: relayFallbackActive,
    degraded,
    subnet_id_reconciled,
    cross_network_subnet_switch_blocked,
    subnet_mismatch_dropped,
    broadcast_dac_missing,
    broadcast_dac_invalid,
    broadcast_sig_invalid,
    broadcast_malformed,
    session_tx_seq_rollback_detected,
    session_tx_seq_rollback_evicted,
    session_replay_detected,
    session_stale_seq_detected,
    session_rx_gap_detected,
    session_ack_invalid,
    diagnose: boundedDiag
  };
}

function recordDiagnoseEvent(ev) {
  if (!ev) return;
  const rawObj = typeof ev === "object" ? ev : { message: String(ev) };
  const sanitized = {};
  for (const [k, v] of Object.entries(rawObj)) {
    sanitized[k] = typeof v === "string" ? sanitizeDiagnosticText(v) : v;
  }
  const entry = Object.assign({ ts: Date.now() }, sanitized);
  deliveryDiagnosticsState.diagnose.push(entry);
  if (deliveryDiagnosticsState.diagnose.length > MAX_DIAGNOSE_RING_ENTRIES) {
    deliveryDiagnosticsState.diagnose = deliveryDiagnosticsState.diagnose.slice(-MAX_DIAGNOSE_RING_ENTRIES);
  }
}

function recordSubnetMismatch(ev, fallbackNodeSubnet) {
  const norm = normalizeSubnetMismatchEvent(ev, fallbackNodeSubnet);
  if (!norm) return null;
  subnetMismatchDroppedCount += 1;
  const existing = subnetMismatchAlerts.get(norm.eventSubnet);
  const count = existing ? existing.count + 1 : 1;
  const entry = {
    eventSubnet: norm.eventSubnet,
    nodeSubnet: norm.nodeSubnet,
    error: norm.error,
    kind: norm.kind,
    count,
    lastTs: Date.now()
  };
  subnetMismatchAlerts.set(norm.eventSubnet, entry);
  if (subnetMismatchAlerts.size > MAX_SUBNET_MISMATCH_ALERTS) {
    const oldestKey = subnetMismatchAlerts.keys().next().value;
    subnetMismatchAlerts.delete(oldestKey);
  }
  recordDiagnoseEvent({
    reason: "subnet-mismatch-dropped",
    kind: norm.kind,
    event_subnet: norm.eventSubnet,
    node_subnet: norm.nodeSubnet,
    error: `${norm.error} (event=${norm.eventSubnet} node=${norm.nodeSubnet})`
  });
  renderSubnetMismatchBanner();
  renderDeliveryDiagnosticsDrawer();
  return entry;
}

function renderSubnetMismatchBanner() {
  const banner = $("subnet-mismatch-banner");
  if (!banner) return;
  const items = Array.from(subnetMismatchAlerts.values());
  if (!items.length) {
    banner.classList.remove("open");
    banner.innerHTML = "";
    return;
  }
  banner.classList.add("open");
  banner.innerHTML = items.map((item) => {
    const evSub = escapeHtml(item.eventSubnet);
    const ndSub = escapeHtml(item.nodeSubnet);
    const errTxt = escapeHtml(item.error);
    const canSub = item.eventSubnet && item.eventSubnet !== "unknown" && !item.eventSubnet.includes("[redacted");
    const subBtn = canSub
      ? `<button class="btn-mismatch-sub primary" data-subnet="${evSub}" data-node-subnet="${ndSub}" style="padding:3px 9px;font-size:0.74rem;">Subscribe &amp; Switch</button>`
      : "";
    return `<div class="subnet-mismatch-row">
      <span><strong>⚠ Subnet mismatch (${escapeHtml(item.kind)})</strong> — received/target <code>#${evSub}</code> vs node <code>#${ndSub}</code> (${item.count}×) · ${errTxt}</span>
      <span style="display:flex;align-items:center;gap:6px;">
        ${subBtn}
        <button class="btn-mismatch-dismiss" data-subnet="${evSub}" style="padding:3px 8px;font-size:0.72rem;">Dismiss</button>
      </span>
    </div>`;
  }).join("");
  banner.querySelectorAll(".btn-mismatch-sub").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetSub = btn.dataset.subnet;
      const curSub = btn.dataset.nodeSubnet || activeNodeSubnet || getEffectiveActiveSubnet();
      if (!targetSub) return;
      const crossNet = isCrossNetworkSubnet(targetSub, curSub);
      if (crossNet && typeof window.confirm === "function") {
        const ok = window.confirm(
          `Switching from #${curSub} to #${targetSub} crosses networks and may change identity/keybox context. Continue?`
        );
        if (!ok) return;
      }
      subnetMismatchAlerts.delete(targetSub);
      await subscribeSubnet(targetSub, { explicitSwitch: crossNet, resetNetworkState: crossNet, confirmed: true });
      renderSubnetMismatchBanner();
    });
  });
  banner.querySelectorAll(".btn-mismatch-dismiss").forEach((btn) => {
    btn.addEventListener("click", () => {
      subnetMismatchAlerts.delete(btn.dataset.subnet);
      renderSubnetMismatchBanner();
    });
  });
}

function renderSubnetSwitcher(subnets) {
  const sel = $("active-subnet-select");
  if (!sel) return;
  const effective = mergedSubnetsList(subnets || lastKnownSubnets);
  const currentActive = getEffectiveActiveSubnet();
  if (currentActive && !effective.includes(currentActive)) {
    effective.unshift(currentActive);
  }
  sel.innerHTML = effective.map((s) => {
    const isSub = lastNodeSubscribedSubnets.size === 0 || lastNodeSubscribedSubnets.has(s);
    const suffix = isSub ? "" : " (not subbed)";
    const selected = s === currentActive ? " selected" : "";
    return `<option value="${escapeHtml(s)}"${selected}>#${escapeHtml(s)}${suffix}</option>`;
  }).join("");
  sel.value = currentActive;
}

function updateChannelHeader() {
  const hdr = $("channel-header");
  if (!hdr) return;
  const activeSub = getEffectiveActiveSubnet();
  if (activeTarget.kind === "subnet") {
    hdr.textContent = `Subnet Broadcast: #${activeTarget.id}`;
  } else {
    hdr.textContent = `DM Session: ${String(activeTarget.id || "").slice(0, 16)}… (subnet: #${activeSub})`;
  }
}

function recordSessionRekeyRequired(info) {
  if (!info || typeof info !== "object") return;
  const sid = String(info.session_id || info.sessionId || info["session-id"] || "").trim();
  if (!sid) return;
  const existing = rekeyRequiredSessions.get(sid) || {};
  rekeyRequiredSessions.set(sid, {
    sessionId: sid,
    peer: String(info.peer || existing.peer || ""),
    localTxSeq: info.local_tx_seq ?? info.localTxSeq ?? existing.localTxSeq ?? null,
    peerHighSeq: info.peer_high_seq ?? info.peerHighSeq ?? existing.peerHighSeq ?? null,
    affectedSeqs: Array.isArray(info.affected_seqs || info.affectedSeqs)
      ? (info.affected_seqs || info.affectedSeqs)
      : (existing.affectedSeqs || []),
    rekey_required: true,
    reoffer_recommended: true,
    detectedAt: existing.detectedAt || Date.now()
  });
}

function syncRekeySessionsFromList(sessions) {
  if (!Array.isArray(sessions)) return;
  for (const s of sessions) {
    if (!s || typeof s !== "object") continue;
    const sid = s.session_id || s.sessionId || s["session-id"];
    if (!sid) continue;
    const tainted = Boolean(s.rekey_required ?? s.rekeyRequired ?? s["rekey-required?"] ?? s.tx_tainted ?? s.txTainted ?? s["tx-tainted?"]);
    if (tainted) {
      recordSessionRekeyRequired({
        session_id: sid,
        peer: s.peer || s.peerPetname || s.peer_petname || ""
      });
    }
  }
}

async function initiateX25519Reoffer(peerRaw, oldSessionId) {
  const peer = String(peerRaw || "").trim();
  if (!peer) {
    $("dm-action-status").textContent = "Cannot re-offer: peer pubkey/petname unknown";
    return { ok: false, error: "missing-peer" };
  }
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  try {
    $("dm-action-status").textContent = `Initiating fresh X25519 key-rotating offer to ${peer}...`;
    let res;
    if (api && typeof api.createOffer === "function") {
      res = await api.createOffer(peer);
    } else if (api && typeof api.openChannel === "function") {
      res = await api.openChannel(peer);
    } else if (api && typeof api.exec === "function") {
      res = await api.exec("offer", { callee: peer });
    } else if (browser && typeof browser.openChannel === "function") {
      res = browser.openChannel(peer);
    } else {
      $("dm-action-status").textContent = "X25519 offer API unavailable";
      return { ok: false, error: "offer-api-unavailable" };
    }
    if (res && res.ok === false) {
      $("dm-action-status").textContent = `X25519 re-offer failed: ${res.error || "unknown"}`;
      recordDiagnoseEvent({ reason: "rekey-reoffer-failed", peer, error: res.error || "unknown" });
      renderDeliveryDiagnosticsDrawer();
      return res;
    }
    const newSid = (res && (res.sessionId || res.session_id || res["session-id"])) || "";
    if (oldSessionId) {
      rekeyRequiredSessions.delete(oldSessionId);
    }
    $("dm-action-status").textContent = newSid
      ? `X25519 re-offer sent to ${peer} (new session ${newSid.slice(0, 10)}…)`
      : `X25519 re-offer sent to ${peer}`;
    if (newSid) {
      activeTarget = { kind: "dm", id: newSid };
      $("channel-header").textContent = `DM Session: ${peer} (${newSid.slice(0, 12)}…)`;
    }
    renderRekeyBanner();
    await refreshSidebar();
    renderMessages();
    return res || { ok: true, sessionId: newSid };
  } catch (e) {
    const err = (e && e.message) || String(e);
    $("dm-action-status").textContent = `X25519 re-offer error: ${err}`;
    recordDiagnoseEvent({ reason: "rekey-reoffer-error", peer, error: err });
    renderDeliveryDiagnosticsDrawer();
    return { ok: false, error: err };
  }
}

function renderRekeyBanner() {
  const banner = $("rekey-banner");
  if (!banner) return;
  const entries = Array.from(rekeyRequiredSessions.values());
  if (!entries.length) {
    banner.classList.remove("open");
    banner.innerHTML = "";
    return;
  }
  banner.classList.add("open");
  banner.innerHTML = entries.map((entry) => {
    const pn = petnamesByPk[entry.peer] || {};
    const peerLabel = pn.petname || (entry.peer ? `${entry.peer.slice(0, 12)}…` : "peer");
    const seqDetail = (entry.localTxSeq !== null || entry.peerHighSeq !== null)
      ? ` (local_tx_seq=${entry.localTxSeq ?? "?"}, peer_high_seq=${entry.peerHighSeq ?? "?"})`
      : "";
    return `<div class="rekey-banner-row">
      <span>
        <span class="pill live" style="margin-right:6px;">REKEY REQUIRED</span>
        <strong>Session ${escapeHtml(entry.sessionId.slice(0, 12))}…</strong> with <strong>${escapeHtml(peerLabel)}</strong> is tainted after TX seq rollback${escapeHtml(seqDetail)}. Sending is halted until a fresh X25519 handshake completes.
      </span>
      <button type="button" class="btn-reoffer-x25519 primary" data-peer="${escapeHtml(entry.peer)}" data-session-id="${escapeHtml(entry.sessionId)}" style="padding:4px 10px;font-size:0.76rem;">🔄 Initiate X25519 Re-Offer</button>
    </div>`;
  }).join("");
  banner.querySelectorAll(".btn-reoffer-x25519").forEach((btn) => {
    btn.addEventListener("click", () => {
      initiateX25519Reoffer(btn.dataset.peer, btn.dataset.sessionId);
    });
  });
}

function renderDeliveryDiagnosticsDrawer(stArg) {
  if (stArg && typeof stArg === "object") {
    deliveryDiagnosticsState.lastStatus = stArg;
  }
  const summary = summarizeDeliveryTelemetry(
    deliveryDiagnosticsState.lastStatus,
    deliveryDiagnosticsState.diagnose
  );
  const badge = classifyMeshBadge({
    meshConnected: summary.meshConnected,
    degraded: summary.degraded,
    relayFallbackActive: summary.relayFallbackActive,
    meshOpenPeers: summary.mesh_open_peers,
    transportHealthy: summary.transport_healthy
  });
  const btn = $("delivery-diag-btn");
  if (btn) {
    const diagCount = summary.diagnose.length;
    btn.textContent = diagCount > 0 ? `Diagnostics (${diagCount})` : "Diagnostics";
    btn.className = badge.state === "live"
      ? "relay-pill ok"
      : (badge.state === "degraded" ? "relay-pill warn" : "relay-pill live");
  }
  const drawer = $("delivery-diag-drawer");
  if (!drawer || !drawer.classList.contains("open")) return;

  const evictedEntries = Object.entries(summary.evicted_by_reason);
  const evictedStr = evictedEntries.length
    ? evictedEntries.map(([k, v]) => `${k}:${v}`).join(", ")
    : "0";
  const rneStr = (typeof summary.received_but_not_emitted === "object")
    ? (Object.entries(summary.received_but_not_emitted).map(([k, v]) => `${k}:${v}`).join(", ") || "0")
    : String(summary.received_but_not_emitted);

  const ringLines = summary.diagnose.length
    ? summary.diagnose.slice().reverse().map((ev) => {
      const ts = ev.ts ? new Date(ev.ts).toISOString().slice(11, 19) : "--:--:--";
      const reason = ev.reason || ev.type || ev.event || ev.kind || "diagnose";
      const detail = ev.error || ev.message || ev.detail || (ev.session_id ? `session=${ev.session_id}` : "");
      return `<div>[${escapeHtml(ts)}] <strong>${escapeHtml(reason)}</strong>${detail ? ` — ${escapeHtml(detail)}` : ""}</div>`;
    }).join("")
    : `<div>No :diagnose events recorded yet (ring buffer cap: ${MAX_DIAGNOSE_RING_ENTRIES})</div>`;

  drawer.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
      <strong>BIP-020 / BIP-021 Delivery &amp; Integrity Diagnostics</strong>
      <span style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <span class="${badge.cssClass}">${escapeHtml(badge.label)}</span>
        <span style="color:var(--muted);">connected: <strong>${summary.connected}</strong> · transport_healthy: <strong>${summary.transport_healthy}</strong> · mesh_open_peers: <strong>${summary.mesh_open_peers}</strong> · relay_fallback_active: <strong>${summary.relay_fallback_active}</strong></span>
      </span>
    </div>
    <div class="diag-grid">
      <div class="diag-card"><div class="diag-card-label">sent</div><div class="diag-card-val">${summary.sent}</div></div>
      <div class="diag-card"><div class="diag-card-label">acked</div><div class="diag-card-val">${summary.acked}</div></div>
      <div class="diag-card"><div class="diag-card-label">evicted_by_reason</div><div class="diag-card-val" style="font-size:0.78rem;">${escapeHtml(evictedStr)}</div></div>
      <div class="diag-card"><div class="diag-card-label">unacked_aged</div><div class="diag-card-val">${summary.unacked_aged}</div></div>
      <div class="diag-card"><div class="diag-card-label">mesh_submitted</div><div class="diag-card-val">${summary.mesh_submitted}</div></div>
      <div class="diag-card"><div class="diag-card-label">p2p_direct</div><div class="diag-card-val">${summary.p2p_direct}</div></div>
      <div class="diag-card"><div class="diag-card-label">received_but_not_emitted</div><div class="diag-card-val" style="font-size:0.78rem;">${escapeHtml(rneStr)}</div></div>
      <div class="diag-card"><div class="diag-card-label">subnet_id_reconciled</div><div class="diag-card-val">${summary.subnet_id_reconciled}</div></div>
      <div class="diag-card"><div class="diag-card-label">subnet_mismatch_dropped</div><div class="diag-card-val">${summary.subnet_mismatch_dropped}</div></div>
      <div class="diag-card"><div class="diag-card-label">broadcast_dac_missing</div><div class="diag-card-val">${summary.broadcast_dac_missing}</div></div>
      <div class="diag-card"><div class="diag-card-label">broadcast_dac_invalid</div><div class="diag-card-val">${summary.broadcast_dac_invalid}</div></div>
      <div class="diag-card"><div class="diag-card-label">broadcast_sig_invalid</div><div class="diag-card-val">${summary.broadcast_sig_invalid}</div></div>
      <div class="diag-card"><div class="diag-card-label">session_tx_seq_rollback_detected</div><div class="diag-card-val">${summary.session_tx_seq_rollback_detected}</div></div>
      <div class="diag-card"><div class="diag-card-label">session_replay_detected</div><div class="diag-card-val">${summary.session_replay_detected}</div></div>
    </div>
    <div class="diag-ring">${ringLines}</div>
  `;
}

window.__HIVE_DELIVERY_DIAGNOSTICS__ = {
  classifyMeshBadge,
  classifyOutboundDeliveryStatus,
  summarizeDeliveryTelemetry,
  initiateX25519Reoffer,
  getRekeyRequiredSessions: () => Array.from(rekeyRequiredSessions.values()),
  getSummary: () => summarizeDeliveryTelemetry(deliveryDiagnosticsState.lastStatus, deliveryDiagnosticsState.diagnose)
};

window.__HIVE_SUBNET_UX__ = {
  sanitizeDiagnosticText,
  formatPublicIdPrefix,
  subnetNetworkPrefix,
  isCrossNetworkSubnet,
  normalizeSubnetMismatchEvent,
  validateP2pUpgradePayload,
  classifySessionP2pLeg,
  getSubnetMismatchAlerts: () => Array.from(subnetMismatchAlerts.values()),
  getPendingRendezvousHeaders: () => Array.from(pendingRendezvousHeaders.values()),
  getPendingP2pUpgrades: () => Array.from(pendingP2pUpgrades.values()),
  getSubnetMismatchDroppedCount: () => subnetMismatchDroppedCount
};

function messageDedupeKey(ev) {
  if (ev.msgId || ev.msg_id) return `id:${ev.msgId || ev.msg_id}`;
  const scope = ev.subnetId || ev.sessionId || "";
  return `seq:${ev.type || ""}|${scope}|${ev.from || ""}|${ev.seq ?? ""}|${ev.text || ""}`;
}
let kokoroModel = null;
let einsumWebGpuRunner = null;
let audioCtx = null;
let activeTtsSource = null;

// Local Browser STT + Silero VAD state
let sttPipelines = {};
let pttRecording = false;
let vadActive = false;
let micStream = null;
let micAudioCtx = null;
let micProcessor = null;
let sileroVadInstance = null;
let pttChunks = [];
let vadSpeechChunks = [];
let vadInSpeech = false;
let vadSilenceMs = 0;
let ttsPausedForBargeIn = false;

// ---------------------------------------------------------------------------
// BIP-017a + BIP-017b: Verified Chunked Weight Fetch + Zero-Copy OPFS Blob URL
// ---------------------------------------------------------------------------

async function sha256Hex(uint8) {
  const digest = await crypto.subtle.digest("SHA-256", uint8);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function writeOpfsFile(filename, bytes) {
  const root = await navigator.storage.getDirectory();
  const dir = await root.getDirectoryHandle("bitecho-weights", { create: true });
  const fh = await dir.getFileHandle(filename, { create: true });
  const writable = await fh.createWritable();
  await writable.write(bytes);
  await writable.close();
  const file = await fh.getFile();
  return { file, objectUrl: URL.createObjectURL(file) };
}

async function fetchManifestJson(manifestBlobCid, mirrors) {
  const candidates = orderedRelayCandidates(mirrors);
  const gen = relayPoolState.generation;
  let lastErr = "manifest-fetch-failed";
  for (let i = 0; i < candidates.length; i++) {
    const m = candidates[i];
    const t0 = performance.now();
    try {
      const url = `${String(m).replace(/\/+$/, "")}/artifact/v1/blob/${manifestBlobCid}`;
      const res = await fetch(url);
      const rtt = performance.now() - t0;
      if (res.ok) {
        const json = await res.json();
        recordRelaySuccess(m, rtt, null, gen);
        updateRelayHealthPill();
        return json;
      }
      lastErr = `http-${res.status}`;
      recordRelayFailure(m, lastErr, gen);
    } catch (e) {
      lastErr = (e && e.message) || String(e);
      recordRelayFailure(m, lastErr, gen);
    }
    if (i + 1 < candidates.length) {
      recordRelayFailover(m, candidates[i + 1], -1, lastErr);
    }
    updateRelayHealthPill();
  }
  throw new Error(lastErr);
}

function extractManifestChunkCids(manifest) {
  if (!manifest || !Array.isArray(manifest.chunks) || !manifest.chunks.length) {
    return null;
  }
  const cids = manifest.chunks.map((c) => {
    if (typeof c === "string") return c;
    if (c && typeof c === "object") return c.cid || c.sha256 || c.hash || null;
    return null;
  });
  return cids.every((c) => typeof c === "string" && c.length === 64) ? cids : null;
}

async function fetchChunkedWithFailover(manifest, entry, label, mirrors, opts = {}) {
  const chunkCids = extractManifestChunkCids(manifest);
  const concurrency = Math.max(1, Math.min(4, Number(opts.concurrency) || 3));
  const onProgress = typeof opts.onProgress === "function" ? opts.onProgress : null;
  const gen = relayPoolState.generation;

  if (!chunkCids) {
    const api = window.BitechoLightNode;
    if (!api || typeof api.getChunkedArtifact !== "function") {
      throw new Error("BitechoLightNode.getChunkedArtifact v1.1.0 unavailable");
    }
    const candidates = orderedRelayCandidates(mirrors);
    const res = await api.getChunkedArtifact(entry.manifestCid, {
      manifest,
      mirrors: candidates,
      concurrency
    });
    if (!res || !res.ok || !res.bytes) {
      throw new Error((res && res.error) || `chunked-fetch-failed:${label}`);
    }
    return res.bytes instanceof Uint8Array ? res.bytes : new Uint8Array(res.bytes);
  }

  const total = chunkCids.length;
  const results = new Array(total);
  let completed = 0;
  let transferFailovers = 0;
  let nextIdx = 0;

  const reportProgress = (activeRelay) => {
    const text = formatChunkProgress({
      label,
      completed,
      total,
      relay: activeRelay,
      failovers: transferFailovers
    });
    relayPoolState.activeTransfer = completed < total ? text : null;
    if (onProgress) {
      onProgress({ label, completed, total, relay: activeRelay, failovers: transferFailovers, text });
    }
    updateRelayHealthPill();
  };

  async function fetchOneChunk(idx) {
    const cid = chunkCids[idx];
    const candidates = orderedRelayCandidates(mirrors);
    let lastErr = "chunk-fetch-failed";
    for (let attempt = 0; attempt < candidates.length; attempt++) {
      const relayUrl = candidates[attempt];
      const t0 = performance.now();
      try {
        const res = await fetch(`${relayUrl}/artifact/v1/blob/${cid}`);
        const rtt = performance.now() - t0;
        if (res.ok) {
          const u8 = new Uint8Array(await res.arrayBuffer());
          const actual = await sha256Hex(u8);
          if (actual === cid) {
            recordRelaySuccess(relayUrl, rtt, null, gen);
            results[idx] = u8;
            completed += 1;
            reportProgress(relayUrl);
            return;
          }
          lastErr = `sha256-mismatch:${actual.slice(0, 12)}`;
          recordRelayFailure(relayUrl, lastErr, gen);
        } else {
          lastErr = `http-${res.status}`;
          recordRelayFailure(relayUrl, lastErr, gen);
        }
      } catch (e) {
        lastErr = (e && e.message) || String(e);
        recordRelayFailure(relayUrl, lastErr, gen);
      }
      if (attempt + 1 < candidates.length) {
        transferFailovers += 1;
        recordRelayFailover(relayUrl, candidates[attempt + 1], idx, lastErr);
        reportProgress(candidates[attempt + 1]);
      }
    }
    throw new Error(`Chunk ${idx + 1}/${total} (${cid.slice(0, 12)}) failed across all relays: ${lastErr}`);
  }

  const workers = Array.from({ length: Math.min(concurrency, total) }, async () => {
    while (nextIdx < total) {
      const idx = nextIdx;
      nextIdx += 1;
      await fetchOneChunk(idx);
    }
  });
  await Promise.all(workers);

  let totalLen = 0;
  for (const part of results) totalLen += part.length;
  const combined = new Uint8Array(totalLen);
  let off = 0;
  for (const part of results) {
    combined.set(part, off);
    off += part.length;
  }
  const expectedTotalSha = (manifest && (manifest.total_sha256 || manifest.totalSha256)) || entry.totalSha256;
  if (expectedTotalSha) {
    const actualTotalSha = await sha256Hex(combined);
    if (actualTotalSha !== expectedTotalSha) {
      throw new Error(`Reassembled SHA-256 mismatch for ${label}: ${actualTotalSha.slice(0, 12)} != ${expectedTotalSha.slice(0, 12)}`);
    }
  }
  relayPoolState.activeTransfer = null;
  updateRelayHealthPill();
  return combined;
}

async function loadWeightViaOpfs(manifestCid, opts = {}) {
  const mirrors = orderedRelayCandidates(opts.mirrors || INFERENCE_CONFIG.artifactMirrors);
  const concurrency = opts.concurrency || 3;
  const label = opts.label || opts.filename || manifestCid.slice(0, 10);
  let manifest = opts.manifest || null;
  if (!manifest && opts.manifestBlobCid) {
    manifest = await fetchManifestJson(opts.manifestBlobCid, mirrors);
  }
  let bytes;
  if (manifest && extractManifestChunkCids(manifest)) {
    bytes = await fetchChunkedWithFailover(manifest, { manifestCid, totalSha256: opts.totalSha256 }, label, mirrors, {
      concurrency,
      onProgress: opts.onProgress
    });
  } else {
    const api = window.BitechoLightNode;
    if (!api || typeof api.getChunkedArtifact !== "function") {
      throw new Error("BitechoLightNode.getChunkedArtifact v1.1.0 unavailable");
    }
    const res = await api.getChunkedArtifact(manifestCid, { manifest, mirrors, concurrency });
    if (!res || !res.ok || !res.bytes) {
      throw new Error((res && res.error) || "chunked-artifact-fetch-failed");
    }
    bytes = res.bytes instanceof Uint8Array ? res.bytes : new Uint8Array(res.bytes);
  }
  const filename = opts.filename || `${manifestCid}.bin`;
  const { file, objectUrl } = await writeOpfsFile(filename, bytes);
  return {
    ok: true,
    manifestCid,
    totalSha256: opts.totalSha256 || (manifest && (manifest.total_sha256 || manifest.totalSha256)) || null,
    totalBytes: bytes.length || file.size,
    opfsSize: file.size,
    objectUrl,
    revoke: () => URL.revokeObjectURL(objectUrl)
  };
}

window.__HIVE_OPFS_LOADER__ = {
  config: INFERENCE_CONFIG,
  sha256Hex,
  writeOpfsFile,
  loadWeightViaOpfs,
  fetchChunkedWithFailover
};

window.__HIVE_RELAY_POOL__ = {
  defaultRelays: DEFAULT_RELAY_URLS,
  formatChunkProgress,
  classifyRelayHealth,
  getSnapshot: () => classifyRelayHealth(relayPoolState.relays),
  getDiagnostics: () => Object.assign({}, relayPoolState.diagnostics),
  probe: probeRelayPoolHealth
};

function colorForKey(key) {
  let h = 0;
  const s = String(key || "anon");
  for (let i = 0; i < s.length; i++) h = ((h << 5) - h + s.charCodeAt(i)) | 0;
  return PALETTE[Math.abs(h) % PALETTE.length];
}

function unlockAudioSync() {
  if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
  if (audioCtx.state === "suspended") audioCtx.resume().catch(() => {});
}

function pauseTtsForBargeIn() {
  if (audioCtx && audioCtx.state === "running" && activeTtsSource) {
    audioCtx.suspend().catch(() => {});
    ttsPausedForBargeIn = true;
  }
}

function resumeTtsIfBargeInEmpty() {
  if (ttsPausedForBargeIn && audioCtx && audioCtx.state === "suspended") {
    audioCtx.resume().catch(() => {});
    ttsPausedForBargeIn = false;
  }
}

async function speakText(text, voiceId) {
  const engine = $("tts-engine").value;
  if (engine === "off" || !text) return;
  const voice = voiceId || "af_heart";
  if (engine === "webspeech") {
    const u = new SpeechSynthesisUtterance(text);
    window.speechSynthesis.cancel();
    window.speechSynthesis.speak(u);
    return;
  }
  if (engine === "einsum-webgpu") {
    try {
      $("tts-status").textContent = `clj-einsum :uop-webgpu (${voice})...`;
      const { KokoroWebGPURunner } = await import("./kokoro-webgpu-runner.js");
      if (!einsumWebGpuRunner) {
        einsumWebGpuRunner = new KokoroWebGPURunner("");
      }
      const ph = KokoroWebGPURunner.textToInputIds(text);
      const out = await einsumWebGpuRunner.synthesize(ph.inputIds, voice, { speed: 1.0 });
      unlockAudioSync();
      const buf = audioCtx.createBuffer(1, out.pcm.length, out.sampleRate || 24000);
      buf.getChannelData(0).set(out.pcm);
      const src = audioCtx.createBufferSource();
      src.buffer = buf;
      src.connect(audioCtx.destination);
      activeTtsSource = src;
      src.onended = () => { if (activeTtsSource === src) activeTtsSource = null; };
      src.start(0);
      $("tts-status").textContent = `Played via clj-einsum :uop-webgpu (${Math.round(out.latencyMs)} ms, RTF ${out.rtf.toFixed(2)})`;
    } catch (e) {
      $("tts-status").textContent = `uop-webgpu error: ${e.message}`;
    }
    return;
  }
  if (engine === "einsum-cpu") {
    $("tts-status").textContent = `clj-einsum :uop-cpu (${voice})...`;
    const res = await fetch("/api/tts/uop-cpu", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, voice })
    });
    const arr = await res.arrayBuffer();
    unlockAudioSync();
    const buf = await audioCtx.decodeAudioData(arr);
    const src = audioCtx.createBufferSource();
    src.buffer = buf;
    src.connect(audioCtx.destination);
    activeTtsSource = src;
    src.onended = () => { if (activeTtsSource === src) activeTtsSource = null; };
    src.start(0);
    $("tts-status").textContent = `Played via clj-einsum :uop-cpu (${res.headers.get("X-Einsum-Latency-Ms")} ms)`;
    return;
  }
  try {
    if (!kokoroModel) {
      $("tts-status").textContent = "Loading self-hosted Kokoro-82M...";
      const { KokoroTTS } = await import(INFERENCE_CONFIG.kokoroModuleUrl);
      const useGpu = !!navigator.gpu;
      const modelOpts = {
        dtype: useGpu ? "fp32" : "q8",
        device: useGpu ? "webgpu" : "wasm"
      };
      if (INFERENCE_CONFIG.weightManifests && INFERENCE_CONFIG.weightManifests.kokoro82m) {
        const w = INFERENCE_CONFIG.weightManifests.kokoro82m;
        const opfs = await loadWeightViaOpfs(w.manifestCid, {
          manifestBlobCid: w.manifestBlobCid,
          filename: "kokoro-82m.onnx"
        });
        modelOpts.externalDataUrl = opfs.objectUrl;
      }
      kokoroModel = await KokoroTTS.from_pretrained("onnx-community/Kokoro-82M-v1.0-ONNX", modelOpts);
    }
    $("tts-status").textContent = `Speaking (${voice})...`;
    const out = await kokoroModel.generate(text, { voice });
    unlockAudioSync();
    const buf = audioCtx.createBuffer(1, out.audio.length, out.sampling_rate || 24000);
    buf.getChannelData(0).set(out.audio);
    const src = audioCtx.createBufferSource();
    src.buffer = buf;
    src.connect(audioCtx.destination);
    activeTtsSource = src;
    src.onended = () => { if (activeTtsSource === src) activeTtsSource = null; };
    src.start(0);
    $("tts-status").textContent = `Kokoro ready (${voice})`;
  } catch (e) {
    $("tts-status").textContent = `TTS error: ${e.message}`;
  }
}

// ---------------------------------------------------------------------------
// Local Browser STT (Moonshine Tiny / Whisper Tiny) + Silero VAD + Hysteresis
// 100% Self-Hosted via BIP-017a Chunked Manifests + transformers.js customCache
// ---------------------------------------------------------------------------

const STT_CACHE_NAME = "bitecho-stt-v1";

const SELF_HOSTED_STT_ASSETS = {
  ortWasmManifest: {
    manifestCid: "db0e879f2ad741c34f8089d4c934fcb4ef92172bcd8963c25858d5d74690ab27",
    manifestBlobCid: "f63d896b4bace5de81ec2105bd07c1d14a3cc634e584142a8ee8c9aec43fd3d9",
    totalSha256: "c46655e8a94afc45338d4cb2b840475f88e5012d524509916e505079c00bfa39",
    totalBytes: 21596019,
    contentType: "application/wasm"
  },
  "onnx-community/moonshine-tiny-ONNX": {
    "config.json": {
      cid: "558e1e02069137c796ace1e50c48d8fe451f04a295929138e6bea885517f0edb",
      contentType: "application/json"
    },
    "generation_config.json": {
      cid: "f9b3f711b57be7def2e50a8942f64f36ee0a55fad5b84ff93a687b6c5bcc1d44",
      contentType: "application/json"
    },
    "preprocessor_config.json": {
      cid: "fa43a7017ef85cd1d0fba0d9aae77c8adb16990ae6f11115631f41ec5d8aa679",
      contentType: "application/json"
    },
    "special_tokens_map.json": {
      cid: "ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356",
      contentType: "application/json"
    },
    "tokenizer_config.json": {
      cid: "edaee394565d428ea98a663ae7209cdcfeefc5585c42d7a570ff7c986df2cd15",
      contentType: "application/json"
    },
    "tokenizer.json": {
      manifestCid: "2c41c012ce9b189a99536585666ab95ff0cf4c6ade1e46a9befd35aa45488db5",
      manifestBlobCid: "8e173ddac450578b654efca9800925ef4437f9117c8cd1005f3c8fce701cf61b",
      totalSha256: "7b913404bdd039af4756783218af4440bc07fb7d6d8258d677e34f95b3ec416f",
      totalBytes: 3761754,
      contentType: "application/json"
    },
    "onnx/encoder_model_quantized.onnx": {
      manifestCid: "c2d87cfc654a88468e441f65266a19a332aa400ede3a7ea87c4e8fb98b98669d",
      manifestBlobCid: "236dcceadfb1db189d6523583503ab85b9fc86a86d6c0abfa16080a2f766d983",
      totalSha256: "c6fc4b7bc5af75c0591fd157a1f3829b533d18e9769a888fd95a62e470dd4f4a",
      totalBytes: 7937661,
      contentType: "application/octet-stream"
    },
    "onnx/decoder_model_merged_quantized.onnx": {
      manifestCid: "61728114e3a414037701cbb3585e45d3b3036c1e4b6f2c936df492e4de03752e",
      manifestBlobCid: "3d707dd9481337cf2f3d191c8deb620d4d78f4ffd3e11668844368888b34f45b",
      totalSha256: "eed87831c3a6103534aae7d47a5d485025c659a1323901513961c39fe8a1a367",
      totalBytes: 20243286,
      contentType: "application/octet-stream"
    }
  }
};

let ortWasmBinaryPromise = null;

function sttArtifactMirrors() {
  const extra = [];
  if (window.location && /^https?:$/i.test(window.location.protocol)) {
    const orig = window.location.origin.replace(/\/+$/, "");
    if (!DEFAULT_RELAY_URLS.includes(orig)) extra.push(orig);
  }
  return orderedRelayCandidates(extra);
}

function sttCacheKeyUrl(key) {
  const origin = (window.location && /^https?:$/i.test(window.location.protocol))
    ? window.location.origin
    : "https://bitecho.org";
  return `${origin}/__bitecho_stt_cache__/${encodeURIComponent(key)}`;
}

async function openSttCacheSafe() {
  if (typeof caches === "undefined") return null;
  try {
    return await caches.open(STT_CACHE_NAME);
  } catch (_) {
    return null;
  }
}

async function fetchSingleBlobVerified(cid, mirrors) {
  const candidates = orderedRelayCandidates(mirrors);
  const gen = relayPoolState.generation;
  let lastErr = "single-blob-fetch-failed";
  for (let i = 0; i < candidates.length; i++) {
    const m = candidates[i];
    const t0 = performance.now();
    try {
      const url = `${m}/artifact/v1/blob/${cid}`;
      const res = await fetch(url);
      const rtt = performance.now() - t0;
      if (res.ok) {
        const u8 = new Uint8Array(await res.arrayBuffer());
        const actual = await sha256Hex(u8);
        if (actual === cid) {
          recordRelaySuccess(m, rtt, null, gen);
          updateRelayHealthPill();
          return u8;
        }
        lastErr = `cid-mismatch:${actual.slice(0, 12)}`;
        recordRelayFailure(m, lastErr, gen);
      } else {
        lastErr = `http-${res.status}`;
        recordRelayFailure(m, lastErr, gen);
      }
    } catch (e) {
      lastErr = (e && e.message) || String(e);
      recordRelayFailure(m, lastErr, gen);
    }
    if (i + 1 < candidates.length) {
      recordRelayFailover(m, candidates[i + 1], 0, lastErr);
    }
    updateRelayHealthPill();
  }
  const api = window.BitechoLightNode;
  if (api && typeof api.getArtifact === "function") {
    const res = await api.getArtifact({ cid });
    if (res && res.ok && res.bytes) {
      const u8 = res.bytes instanceof Uint8Array ? res.bytes : new Uint8Array(res.bytes);
      if ((await sha256Hex(u8)) === cid) return u8;
    }
  }
  throw new Error(`Failed to fetch verified blob ${cid.slice(0, 12)}: ${lastErr}`);
}

function friendlySttChunkLabel(modelId, relpath) {
  if (modelId && modelId.toLowerCase().includes("moonshine")) {
    if (relpath && relpath.includes("encoder")) return "Moonshine encoder";
    if (relpath && relpath.includes("decoder")) return "Moonshine";
    if (relpath && relpath.includes("tokenizer")) return "Moonshine tokenizer";
    return "Moonshine";
  }
  return relpath || "Artifact";
}

async function fetchChunkedAssetBytes(entry, label, mirrors) {
  const cache = await openSttCacheSafe();
  const cacheUrl = sttCacheKeyUrl(`chunked:${entry.manifestCid}`);
  if (cache) {
    try {
      const hit = await cache.match(cacheUrl);
      if (hit && hit.ok) {
        return new Uint8Array(await hit.arrayBuffer());
      }
    } catch (_) {}
  }
  const mb = entry.totalBytes ? ` (${(entry.totalBytes / 1048576).toFixed(1)} MiB)` : "";
  if ($("stt-status")) {
    $("stt-status").textContent = `Fetching ${label}${mb} via BIP-017a...`;
    $("stt-status").className = "pill warn";
  }
  const manifest = await fetchManifestJson(entry.manifestBlobCid, mirrors);
  const bytes = await fetchChunkedWithFailover(manifest, entry, label, mirrors, {
    concurrency: 3,
    onProgress: (prog) => {
      if ($("stt-status")) {
        $("stt-status").textContent = prog.text;
        $("stt-status").className = prog.failovers > 0 ? "pill warn" : "pill";
      }
    }
  });
  if (cache) {
    try {
      await cache.put(cacheUrl, new Response(bytes, {
        status: 200,
        headers: { "Content-Type": entry.contentType || "application/octet-stream" }
      }));
    } catch (_) {}
  }
  return bytes;
}

function lookupSelfHostedSttEntry(reqUrl) {
  const urlStr = typeof reqUrl === "string" ? reqUrl : (reqUrl && reqUrl.url ? reqUrl.url : "");
  if (!urlStr) return null;
  for (const modelId of Object.keys(SELF_HOSTED_STT_ASSETS)) {
    if (modelId === "ortWasmManifest") continue;
    const files = SELF_HOSTED_STT_ASSETS[modelId];
    const localPrefix = `/models/${modelId}/`;
    const localIdx = urlStr.indexOf(localPrefix);
    let relpath = null;
    if (localIdx !== -1) {
      relpath = urlStr.slice(localIdx + localPrefix.length).split("?")[0];
    } else {
      const resolveMarker = `/${modelId}/resolve/main/`;
      const rIdx = urlStr.indexOf(resolveMarker);
      if (rIdx !== -1) {
        relpath = urlStr.slice(rIdx + resolveMarker.length).split("?")[0];
      }
    }
    if (relpath && Object.prototype.hasOwnProperty.call(files, relpath)) {
      return { modelId, relpath, entry: files[relpath] };
    }
  }
  return null;
}

async function resolveSelfHostedSttAsset(reqUrl) {
  const hit = lookupSelfHostedSttEntry(reqUrl);
  if (!hit) return undefined;
  const { modelId, relpath, entry } = hit;
  const contentType = entry.contentType || "application/octet-stream";
  const cache = await openSttCacheSafe();
  const cacheId = entry.manifestCid ? `chunked:${entry.manifestCid}` : `blob:${entry.cid}`;
  const cacheUrl = sttCacheKeyUrl(cacheId);
  if (cache) {
    try {
      const cachedResp = await cache.match(cacheUrl);
      if (cachedResp && cachedResp.ok) {
        return cachedResp;
      }
    } catch (_) {}
  }
  const mirrors = sttArtifactMirrors();
  let bytes;
  if (entry.manifestCid) {
    bytes = await fetchChunkedAssetBytes(entry, friendlySttChunkLabel(modelId, relpath), mirrors);
  } else {
    if ($("stt-status")) {
      $("stt-status").textContent = `Fetching ${relpath}...`;
    }
    bytes = await fetchSingleBlobVerified(entry.cid, mirrors);
    if (cache) {
      try {
        await cache.put(cacheUrl, new Response(bytes, {
          status: 200,
          headers: { "Content-Type": contentType }
        }));
      } catch (_) {}
    }
  }
  return new Response(bytes, {
    status: 200,
    headers: { "Content-Type": contentType }
  });
}

async function ensureOrtWasmBinary() {
  if (!ortWasmBinaryPromise) {
    ortWasmBinaryPromise = fetchChunkedAssetBytes(
      SELF_HOSTED_STT_ASSETS.ortWasmManifest,
      "ORT WASM",
      sttArtifactMirrors()
    ).catch((err) => {
      ortWasmBinaryPromise = null;
      throw err;
    });
  }
  return ortWasmBinaryPromise;
}

function downsampleTo16k(float32Buf, inputRate) {
  if (inputRate === 16000) return float32Buf;
  const ratio = inputRate / 16000;
  const outLen = Math.max(1, Math.round(float32Buf.length / ratio));
  const out = new Float32Array(outLen);
  for (let i = 0; i < outLen; i++) {
    const start = Math.floor(i * ratio);
    const end = Math.min(float32Buf.length, Math.floor((i + 1) * ratio));
    let sum = 0;
    let cnt = 0;
    for (let j = start; j < end; j++) { sum += float32Buf[j]; cnt++; }
    out[i] = cnt > 0 ? sum / cnt : 0;
  }
  return out;
}

function concatFloat32(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Float32Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

async function getSttPipeline(engineKey) {
  if (sttPipelines[engineKey]) return sttPipelines[engineKey];
  const modelId = engineKey === "moonshine-tiny"
    ? "onnx-community/moonshine-tiny-ONNX"
    : "Xenova/whisper-tiny.en";
  $("stt-status").textContent = `Loading ${engineKey} locally (self-hosted BIP-017a)...`;
  const { pipeline, env } = await import(INFERENCE_CONFIG.transformersModuleUrl);
  env.allowLocalModels = true;
  env.allowRemoteModels = false;
  env.useBrowserCache = false;
  env.useCustomCache = true;
  env.customCache = {
    async match(reqUrl) {
      return resolveSelfHostedSttAsset(reqUrl);
    },
    async put(_reqUrl, _resp) {
      return undefined;
    }
  };
  const wasmBytes = await ensureOrtWasmBinary();
  if (env.backends && env.backends.onnx && env.backends.onnx.wasm) {
    env.backends.onnx.wasm.wasmPaths = INFERENCE_CONFIG.ortWasmPaths;
    env.backends.onnx.wasm.wasmBinary = wasmBytes;
  }
  if (env.wasm) {
    env.wasm.wasmPaths = INFERENCE_CONFIG.ortWasmPaths;
    env.wasm.wasmBinary = wasmBytes;
  }
  $("stt-status").textContent = `Initializing ${engineKey} ONNX sessions...`;
  const pipe = await pipeline("automatic-speech-recognition", modelId, {
    dtype: "q8",
    device: "wasm"
  });
  sttPipelines[engineKey] = pipe;
  $("stt-status").textContent = `${engineKey} ready (100% self-hosted)`;
  return pipe;
}

async function transcribeUtterance(audio16k) {
  const engineKey = $("stt-engine").value;
  if (engineKey === "off") return;
  if (!audio16k || audio16k.length < 2400) {
    resumeTtsIfBargeInEmpty();
    return;
  }
  const t0 = performance.now();
  try {
    const pipe = await getSttPipeline(engineKey);
    $("stt-status").textContent = `Transcribing locally (${(audio16k.length / 16000).toFixed(1)}s)...`;
    const res = await pipe(audio16k);
    const text = String((res && res.text) || "").trim();
    const ms = Math.round(performance.now() - t0);
    if (!text || text === "[BLANK_AUDIO]") {
      $("stt-status").textContent = `No speech (${ms} ms)`;
      resumeTtsIfBargeInEmpty();
      return;
    }
    ttsPausedForBargeIn = false;
    const prev = $("msg-input").value;
    $("msg-input").value = prev ? `${prev} ${text}` : text;
    $("stt-status").textContent = `Transcribed (${engineKey}, ${ms} ms)`;
    $("stt-status").className = "pill ok";
    if ($("chk-auto-send").checked && node) {
      await sendCurrentMessage();
    }
  } catch (e) {
    $("stt-status").textContent = `STT error: ${e.message}`;
    $("stt-status").className = "pill warn";
    resumeTtsIfBargeInEmpty();
  }
}

async function startMicCapture(onChunk16k) {
  micStream = await navigator.mediaDevices.getUserMedia({
    audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 }
  });
  micAudioCtx = new (window.AudioContext || window.webkitAudioContext)();
  const source = micAudioCtx.createMediaStreamSource(micStream);
  micProcessor = micAudioCtx.createScriptProcessor(2048, 1, 1);
  micProcessor.onaudioprocess = (ev) => {
    const raw = ev.inputBuffer.getChannelData(0);
    const pcm16k = downsampleTo16k(raw, micAudioCtx.sampleRate);
    let sumSq = 0;
    for (let i = 0; i < pcm16k.length; i++) sumSq += pcm16k[i] * pcm16k[i];
    const rms = Math.sqrt(sumSq / pcm16k.length);
    $("vad-meter").style.width = `${Math.min(100, Math.round(rms * 650))}%`;
    onChunk16k(pcm16k, rms);
  };
  source.connect(micProcessor);
  micProcessor.connect(micAudioCtx.destination);
}

function stopMicCapture() {
  if (micProcessor) { try { micProcessor.disconnect(); } catch (_) {} micProcessor = null; }
  if (micAudioCtx) { try { micAudioCtx.close(); } catch (_) {} micAudioCtx = null; }
  if (micStream) { micStream.getTracks().forEach(t => t.stop()); micStream = null; }
  $("vad-meter").style.width = "0%";
}

async function togglePushToTalk() {
  if (vadActive) await toggleHandsFreeVad();
  if (!pttRecording) {
    try {
      pttChunks = [];
      pauseTtsForBargeIn();
      await startMicCapture((pcm16k) => { pttChunks.push(pcm16k); });
      pttRecording = true;
      $("btn-ptt").classList.add("active-rec");
      $("btn-ptt").textContent = "⏹ Stop & Transcribe";
      $("stt-status").textContent = "Recording (PTT)...";
      $("stt-status").className = "pill live";
    } catch (e) {
      $("stt-status").textContent = `Mic error: ${e.message}`;
      $("stt-status").className = "pill warn";
    }
  } else {
    pttRecording = false;
    stopMicCapture();
    $("btn-ptt").classList.remove("active-rec");
    $("btn-ptt").textContent = "🎤 Push-to-Talk";
    const audio16k = concatFloat32(pttChunks);
    pttChunks = [];
    await transcribeUtterance(audio16k);
  }
}

async function toggleHandsFreeVad() {
  if (pttRecording) await togglePushToTalk();
  if (!vadActive) {
    $("stt-status").textContent = "Starting self-hosted Silero VAD...";
    $("stt-status").className = "pill warn";
    try {
      const vadMod = await import(INFERENCE_CONFIG.vadModuleUrl);
      if (vadMod && vadMod.MicVAD) {
        sileroVadInstance = await vadMod.MicVAD.new({
          onnxWASMBasePath: INFERENCE_CONFIG.ortWasmPaths,
          positiveSpeechThreshold: 0.5,
          negativeSpeechThreshold: 0.35,
          redemptionFrames: 22,
          onSpeechStart: () => {
            pauseTtsForBargeIn();
            $("vad-meter").style.width = "85%";
            $("stt-status").textContent = "Silero VAD: speech detected...";
            $("stt-status").className = "pill live";
          },
          onSpeechEnd: async (audio16k) => {
            $("vad-meter").style.width = "0%";
            await transcribeUtterance(audio16k);
            if (vadActive) {
              $("stt-status").textContent = "Silero VAD listening (700ms endpoint)";
              $("stt-status").className = "pill ok";
            }
          }
        });
        sileroVadInstance.start();
        vadActive = true;
        $("btn-vad").classList.add("active-rec");
        $("btn-vad").textContent = "⏹ Stop VAD";
        $("stt-status").textContent = "Silero VAD listening (700ms endpoint)";
        $("stt-status").className = "pill ok";
        return;
      }
    } catch (_) {
      // Fall through cleanly to deterministic RMS hysteresis VAD (0.5/0.35 normalized, 700ms silence)
    }
    try {
      vadSpeechChunks = [];
      vadInSpeech = false;
      vadSilenceMs = 0;
      await startMicCapture((pcm16k, rms) => {
        const frameMs = (pcm16k.length / 16000) * 1000;
        const score = Math.min(1.0, rms * 16.0);
        if (!vadInSpeech && score >= 0.5) {
          vadInSpeech = true;
          vadSilenceMs = 0;
          vadSpeechChunks = [pcm16k];
          pauseTtsForBargeIn();
          $("stt-status").textContent = "VAD: speech detected...";
          $("stt-status").className = "pill live";
        } else if (vadInSpeech) {
          vadSpeechChunks.push(pcm16k);
          if (score < 0.35) {
            vadSilenceMs += frameMs;
            if (vadSilenceMs >= 700) {
              const seg = concatFloat32(vadSpeechChunks);
              vadSpeechChunks = [];
              vadInSpeech = false;
              vadSilenceMs = 0;
              transcribeUtterance(seg).then(() => {
                if (vadActive) {
                  $("stt-status").textContent = "VAD listening (hysteresis 700ms)";
                  $("stt-status").className = "pill ok";
                }
              });
            }
          } else {
            vadSilenceMs = 0;
          }
        }
      });
      vadActive = true;
      $("btn-vad").classList.add("active-rec");
      $("btn-vad").textContent = "⏹ Stop VAD";
      $("stt-status").textContent = "VAD listening (hysteresis 700ms)";
      $("stt-status").className = "pill ok";
    } catch (e) {
      $("stt-status").textContent = `VAD mic error: ${e.message}`;
      $("stt-status").className = "pill warn";
    }
  } else {
    vadActive = false;
    if (sileroVadInstance) {
      try { sileroVadInstance.pause(); sileroVadInstance.destroy(); } catch (_) {}
      sileroVadInstance = null;
    }
    stopMicCapture();
    $("btn-vad").classList.remove("active-rec");
    $("btn-vad").textContent = "🎙 Hands-Free VAD";
    $("stt-status").textContent = "STT local ready (on-device)";
    $("stt-status").className = "pill";
  }
}

// ---------------------------------------------------------------------------
// BitechoLightNode v1.1.0 UI Wiring + BIP-016 Rolodex & Memento Sync
// ---------------------------------------------------------------------------

const DEFAULT_SUBNETS = [
  "bitecho.org/welcome-01"
];

function loadSavedSubnets() {
  try {
    const raw = localStorage.getItem("hive_subscribed_subnets");
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter(s => typeof s === "string" && s.trim()) : [];
  } catch (_) {
    return [];
  }
}

function saveCustomSubnet(sub) {
  const s = String(sub || "").trim();
  if (!s) return loadSavedSubnets();
  const cur = loadSavedSubnets();
  if (!cur.includes(s)) {
    cur.push(s);
    try { localStorage.setItem("hive_subscribed_subnets", JSON.stringify(cur)); } catch (_) {}
  }
  return cur;
}

function mergedSubnetsList(nodeSubnets) {
  const seen = new Set();
  const out = [];
  for (const s of [...DEFAULT_SUBNETS, ...loadSavedSubnets(), ...(nodeSubnets || [])]) {
    const clean = String(s || "").trim();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

function renderLists(subnets, sessions, petnames) {
  lastKnownSubnets = Array.isArray(subnets) ? subnets.slice() : [];
  lastNodeSubscribedSubnets = new Set(lastKnownSubnets.map(s => String(s || "").trim()).filter(Boolean));
  const effectiveSubnets = mergedSubnetsList(subnets);
  $("subnet-list").innerHTML = effectiveSubnets
    .map(s => `<div class="list-item ${activeTarget.kind === "subnet" && activeTarget.id === s ? "active" : ""}" data-kind="subnet" data-id="${escapeHtml(s)}"><span># ${escapeHtml(s)}</span></div>`).join("");
  renderSubnetSwitcher(subnets);
  syncRekeySessionsFromList(sessions);
  renderRekeyBanner();
  renderSubnetMismatchBanner();
  $("session-list").innerHTML = sessions.map(s => {
    const label = escapeHtml(s.peerPetname || s.peer_petname || (s.sessionId || s.session_id || "").slice(0, 12));
    const sid = s.sessionId || s.session_id || "";
    const sidEsc = escapeHtml(sid);
    const col = s.color || colorForKey(label);
    const stateStr = String(s.state || s.status || "open").toLowerCase();
    const needsRekey = Boolean(s.rekey_required ?? s.rekeyRequired ?? s.tx_tainted ?? s.txTainted ?? rekeyRequiredSessions.has(sid));
    const pillCls = needsRekey ? "live" : (stateStr === "open" ? "ok" : (stateStr === "offered" ? "warn" : ""));
    const pillTxt = needsRekey ? "rekey required" : stateStr;
    const leg = classifySessionP2pLeg(s);
    const pendingP2p = pendingP2pUpgrades.get(sid);
    let p2pBtn = "";
    if (pendingP2p && stateStr === "open") {
      p2pBtn = `<button class="btn-p2p-accept primary" data-sid="${sidEsc}" style="padding:1px 6px;font-size:0.66rem;">Accept P2P</button>`;
    } else if (!leg.connected && stateStr === "open") {
      p2pBtn = `<button class="btn-p2p-upgrade" data-sid="${sidEsc}" style="padding:1px 6px;font-size:0.66rem;">Upgrade P2P</button>`;
    }
    return `<div class="list-item dm-session-item ${activeTarget.kind === "dm" && activeTarget.id === sid ? "active" : ""}" data-kind="dm" data-id="${sidEsc}">
      <div class="dm-session-row">
        <span><span class="dot" style="background:${escapeHtml(col)}"></span>${label}</span>
        <span class="pill ${pillCls}" style="font-size:0.65rem;padding:1px 6px;">${escapeHtml(pillTxt)}</span>
      </div>
      <div class="p2p-leg-bar">
        <span><span class="pill ${leg.cssClass}" style="font-size:0.62rem;padding:0 5px;">${escapeHtml(leg.label)}</span> · ${escapeHtml(leg.burnLabel)}</span>
        ${p2pBtn}
      </div>
    </div>`;
  }).join("") || `<div style="font-size:0.78rem;color:var(--muted);">No active DM sessions yet</div>`;

  document.querySelectorAll(".btn-p2p-accept").forEach(btn => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      acceptP2pUpgrade(btn.dataset.sid);
    });
  });
  document.querySelectorAll(".btn-p2p-upgrade").forEach(btn => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      initiateP2pUpgrade(btn.dataset.sid);
    });
  });

  $("petname-list").innerHTML = petnames.map(p => {
    const col = p.color || colorForKey(p.petname || p.pubkey);
    const v = p.voiceId || DEFAULT_VOICES[(p.petname || "").toLowerCase()] || "af_heart";
    return `<div class="list-item" style="cursor:default;gap:4px;">
      <span><span class="dot" style="background:${escapeHtml(col)}"></span><strong>${escapeHtml(p.petname)}</strong></span>
      <span style="display:flex;align-items:center;gap:4px;">
        <span style="font-size:0.7rem;color:var(--muted);">${escapeHtml(v)}</span>
        <button class="btn-pn-dm" data-target="${escapeHtml(p.petname || p.pubkey)}" style="padding:2px 6px;font-size:0.7rem;">DM</button>
      </span>
    </div>`;
  }).join("") || `<div style="font-size:0.78rem;color:var(--muted);">No petnames saved yet</div>`;

  document.querySelectorAll(".btn-pn-dm").forEach(btn => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      openDmSession(btn.dataset.target);
    });
  });

  renderPendingOffers();

  document.querySelectorAll(".list-item[data-kind]").forEach(el => {
    el.addEventListener("click", () => {
      if (el.dataset.kind === "subnet") {
        selectedOfferSubnet = el.dataset.id;
        userSelectedSubnet = true;
      }
      activeTarget = { kind: el.dataset.kind, id: el.dataset.id };
      updateChannelHeader();
      renderSubnetSwitcher(lastKnownSubnets);
      renderMessages();
      refreshSidebar();
    });
  });
}

function renderMessages() {
  const box = $("messages");
  const filtered = messageLog.filter(m => {
    if (activeTarget.kind === "subnet") return m.subnetId === activeTarget.id;
    return m.sessionId === activeTarget.id;
  });
  box.innerHTML = "";
  for (const m of filtered) {
    const pn = petnamesByPk[m.from] || {};
    const name = m.fromPetname || pn.petname || (m.from || "unknown").slice(0, 12);
    const col = m.color || pn.color || colorForKey(name);
    const voice = m.voiceId || pn.voiceId || DEFAULT_VOICES[name.toLowerCase()] || "af_heart";
    const div = document.createElement("div");
    div.className = "msg";
    div.style.borderLeftColor = col;
    let deliveryHtml = "";
    if (m.deliveryStatus) {
      const ds = String(m.deliveryStatus).toLowerCase();
      const pillTone = ds === "sent" ? "ok" : (ds === "queued" ? "warn" : "live");
      const errTitle = m.deliveryError ? ` title="${escapeHtml(m.deliveryError)}"` : "";
      const errSuffix = (ds === "rejected" || ds === "evicted") && m.deliveryError
        ? ` (${escapeHtml(m.deliveryError)})`
        : "";
      deliveryHtml = `<span class="pill ${pillTone} delivery-pill" data-delivery-status="${escapeHtml(ds)}"${errTitle}>${escapeHtml(ds)}${errSuffix}</span>`;
    }
    const isEncrypted = m.encrypted === true || m["encrypted?"] === true || Boolean(m.sessionId);
    const keyEp = m.keyEpoch ?? m.key_epoch ?? m["key-epoch"] ?? null;
    const e2eeLabel = isEncrypted ? (keyEp != null ? `🔒 E2EE ep${keyEp}` : "🔒 E2EE") : "cleartext";
    const e2eeTone = isEncrypted ? "ok" : "warn";
    const e2eeHtml = ` <span class="pill ${e2eeTone}" data-e2ee-mode="${isEncrypted ? "encrypted" : "cleartext"}" style="font-size:0.70rem;padding:1px 6px;">${escapeHtml(e2eeLabel)}</span>`;
    const msgEpoch = m.epoch ?? m["epoch"] ?? null;
    const epochHtml = msgEpoch != null ? ` · epoch ${escapeHtml(String(msgEpoch))}` : "";
    const rawTs = m.timestampMs ?? m.timestamp_ms ?? m["timestamp-ms"] ?? m.timestamp ?? null;
    const tsDate = rawTs != null ? new Date(rawTs) : null;
    const tsHtml = (tsDate && !Number.isNaN(tsDate.getTime()))
      ? ` · <span title="${escapeHtml(tsDate.toLocaleString())}">${escapeHtml(tsDate.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }))}</span>`
      : "";
    div.innerHTML = `
      <div class="msg-head">
        <span><strong style="color:${col}">${escapeHtml(name)}</strong> · <code>${escapeHtml(voice)}</code> · seq ${m.seq ?? "-"}${e2eeHtml}${epochHtml}${tsHtml}${deliveryHtml}</span>
        <button class="btn-speak-one" style="padding:2px 8px;font-size:0.74rem;">🔊 Speak</button>
      </div>
      <div class="msg-body"></div>
    `;
    div.querySelector(".msg-body").textContent = m.text || "";
    div.querySelector(".btn-speak-one").addEventListener("click", () => {
      unlockAudioSync();
      speakText(m.text, voice);
    });
    box.appendChild(div);
  }
  box.scrollTop = box.scrollHeight;
}

async function refreshSidebar() {
  if (!node) return;
  const [subRes, sesRes, pnRes] = await Promise.all([
    Promise.resolve(node.listSubnets ? node.listSubnets() : { subnets: [] }),
    Promise.resolve(node.listSessions ? node.listSessions() : { sessions: [] }),
    Promise.resolve(node.listPetnames ? node.listPetnames() : { petnames: [] })
  ]);
  const subnets = Array.isArray(subRes) ? subRes : (subRes && subRes.subnets) || [];
  const sessions = Array.isArray(sesRes) ? sesRes : (sesRes && sesRes.sessions) || [];
  const petnames = Array.isArray(pnRes) ? pnRes : (pnRes && pnRes.petnames) || [];
  petnamesByPk = Object.fromEntries(petnames.map(p => [p.pubkey, p]));
  renderLists(subnets, sessions, petnames);
}

async function refreshRolodexStatus() {
  if (!node) return;
  try {
    const [pnRes, subRes, sesRes] = await Promise.all([
      Promise.resolve(node.listPetnames ? node.listPetnames() : { petnames: [] }),
      Promise.resolve(node.listSubnets ? node.listSubnets() : { subnets: [] }),
      Promise.resolve(node.listSessions ? node.listSessions() : { sessions: [] })
    ]);
    const pCount = (pnRes && pnRes.petnames ? pnRes.petnames.length : 0);
    const sCount = (subRes && subRes.subnets ? subRes.subnets.length : 0);
    const dCount = (sesRes && sesRes.sessions ? sesRes.sessions.length : 0);
    $("rolodex-status-text").innerHTML = `Local Rolodex (IndexedDB): <strong>${pCount}</strong> petnames · <strong>${sCount}</strong> subnets · <strong>${dCount}</strong> sessions`;
  } catch (e) {
    $("rolodex-status-text").textContent = `Rolodex status: ${e.message}`;
  }
}

async function refreshNodeBadge(stArg) {
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  let st = stArg;
  if (!st && api && api.getStatus) {
    try { st = await api.getStatus(); } catch (_) {}
  }
  if (!st && browser && browser.getStatus) {
    try { st = browser.getStatus(); } catch (_) {}
  }
  if (!st) {
    const badge = classifyMeshBadge({ meshConnected: false, degraded: false, relayFallbackActive: false });
    $("api-badge").textContent = `BitechoLightNode v${(api && api.apiVersion) || "1.1.0"} ${badge.label}`;
    $("api-badge").className = badge.cssClass;
    renderDeliveryDiagnosticsDrawer(null);
    return;
  }
  const pk = st.pubkey || st.peerId || "";
  const bal = st.balance ?? 0;
  const statusSub = String(st.subnetId || st.subnet_id || st["subnet-id"] || "").trim();
  if (statusSub) {
    activeNodeSubnet = statusSub;
    if (!userSelectedSubnet) {
      selectedOfferSubnet = statusSub;
      if (activeTarget.kind === "subnet" && activeTarget.id === DEFAULT_SUBNETS[0]) {
        activeTarget = { kind: "subnet", id: statusSub };
        updateChannelHeader();
      }
    }
    renderSubnetSwitcher(lastKnownSubnets);
  }
  if (pk) {
    $("node-id-badge").style.display = "inline-block";
    $("node-id-badge").textContent = `pubkey: ${pk.slice(0, 12)}… · bal: ${Number(bal).toLocaleString()} ECH`;
  }
  const rawOpenPeers = st.meshOpenPeers ?? st.mesh_open_peers ?? st["mesh-open-peers"];
  const meshOpenPeers = (typeof rawOpenPeers === "number" && Number.isFinite(rawOpenPeers))
    ? rawOpenPeers
    : (Array.isArray(st.connectedNodes) ? st.connectedNodes.length : undefined);
  const meshConnected = Boolean(st.meshConnected ?? st.mesh_connected ?? st["mesh-connected?"] ?? (typeof meshOpenPeers === "number" ? meshOpenPeers > 0 : false));
  const transportHealthy = st.transportHealthy ?? st.transport_healthy ?? st["transport-healthy?"];
  const degraded = Boolean(st.degraded ?? st["degraded?"]);
  const relayFallbackActive = Boolean(st.relayFallbackActive ?? st.relay_fallback_active ?? st["relay-fallback-active?"]);
  const badge = classifyMeshBadge({ meshConnected, degraded, relayFallbackActive, meshOpenPeers, transportHealthy });
  const ver = (api && api.version) || "0.23.21";
  const apiVer = (api && api.apiVersion) || "1.1.0";
  $("api-badge").textContent = `BitechoLightNode v${apiVer} ${badge.label} (${ver})`;
  $("api-badge").className = badge.cssClass;
  const isNodeActive = Boolean(meshConnected || relayFallbackActive || st.phase === "open" || st.phase === "dialing");
  updateConnectButton(isNodeActive);
  if (Array.isArray(st.sessions)) {
    syncRekeySessionsFromList(st.sessions);
    renderRekeyBanner();
  }
  updateRelayHealthPill(st);
  renderDeliveryDiagnosticsDrawer(st);
}

function applyDeliveryOutcomeEvent(ev) {
  if (!ev) return;
  const targetMsgId = ev.msgId || ev.msg_id || null;
  const targetSeq = ev.seq ?? null;
  const nextStatus = classifyOutboundDeliveryStatus(ev);
  const nextErr = ev.error || ev.reason || null;
  let updated = false;
  for (let i = messageLog.length - 1; i >= 0; i--) {
    const m = messageLog[i];
    const idMatch = targetMsgId && m.msgId && m.msgId === targetMsgId;
    const seqMatch = !targetMsgId && targetSeq !== null && m.from === "me" && m.seq === targetSeq;
    if (idMatch || seqMatch) {
      m.deliveryStatus = nextStatus;
      if (nextErr) m.deliveryError = String(nextErr);
      if (ev.fanout) m.fanout = ev.fanout;
      updated = true;
      break;
    }
  }
  if (updated) {
    renderMessages();
  }
  if (nextStatus === "rejected" || nextStatus === "evicted") {
    $("tts-status").textContent = `Delivery ${nextStatus}: ${nextErr || "mesh-delivery-failed"}`;
  }
  renderDeliveryDiagnosticsDrawer();
}

function getBootInitOpts() {
  const urlParams = (typeof URLSearchParams !== "undefined" && window.location)
    ? new URLSearchParams(window.location.search)
    : null;
  const explicitUrlSubnet = urlParams && (urlParams.get("explicitSubnetId") || urlParams.get("subnet") || "").trim();
  const env2Param = urlParams ? (urlParams.get("env2") || "").trim().toLowerCase() : "";
  const env2Enabled = env2Param !== "false" && env2Param !== "0";
  const opts = {
    defaultSubnetId: "bitecho.org/welcome-01",
    envelopeV2Emit: env2Enabled,
    envelopeV2PinPersist: env2Enabled,
    envelopeV2PinEnforce: env2Enabled,
    relayUrls: [
      "https://ns1.bitecho.org",
      "https://ns2.bitecho.org",
      "https://ns3.bitecho.org"
    ]
  };
  if (explicitUrlSubnet) {
    opts.explicitSubnetId = explicitUrlSubnet;
  }
  return opts;
}

async function syncDefaultSubnets(apiLike) {
  const target = apiLike || node || window.BitechoLightNode;
  if (!target) return null;
  const allSubs = mergedSubnetsList([]);
  let res = null;
  try {
    if (typeof target.exec === "function") {
      res = await target.exec("subscribe-subnets", { subnets: allSubs.join(",") });
    }
    if (typeof target.subscribeSubnets === "function") {
      const subRes = await target.subscribeSubnets(allSubs);
      if (!res || (subRes && Array.isArray(subRes.subnets) && subRes.subnets.length)) {
        res = subRes;
      }
    }
  } catch (_) {}
  return res;
}

let nodeConnected = false;

function updateConnectButton(isConnected) {
  nodeConnected = Boolean(isConnected);
  const btn = $("btn-connect");
  if (!btn) return;
  btn.textContent = nodeConnected ? "Disconnect Node" : "Connect Node";
  btn.className = nodeConnected ? "secondary" : "primary";
}

async function disconnectNode() {
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  try {
    if (api && typeof api.disconnect === "function") {
      await api.disconnect();
    } else if (browser && typeof browser.disconnectMesh === "function") {
      browser.disconnectMesh();
    }
  } catch (_) {}
  updateConnectButton(false);
  await refreshNodeBadge();
}

async function toggleConnectNode() {
  if (nodeConnected) {
    await disconnectNode();
  } else {
    await connectNode();
  }
}

async function connectNode() {
  unlockAudioSync();
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  if (!api) {
    $("api-badge").textContent = "BitechoLightNode script not loaded";
    $("api-badge").className = "pill warn";
    return;
  }
  $("api-badge").textContent = `BitechoLightNode v${api.apiVersion || "1.1.0"} connecting...`;
  $("api-badge").className = "pill warn";
  try {
    node = api;
    const initOpts = getBootInitOpts();
    // IMPORTANT: Never call initNode() if already booted / restored from IndexedDB or YubiKey,
    // because initNode() generates a fresh ephemeral keypair and clobbers the Anchor Identity!
    const existing = api.getStatus ? await api.getStatus() : ((browser && browser.getStatus) ? browser.getStatus() : null);
    if (!existing || !existing.pubkey) {
      if (typeof api.init === "function") await api.init(initOpts);
      else if (api.initNode) await api.initNode(initOpts);
      else if (browser && browser.initNode) browser.initNode(initOpts);
    }
    if (api.reconnect) {
      await api.reconnect(initOpts);
    } else if (browser && browser.connectMesh) {
      browser.connectMesh(initOpts);
    }
    await syncDefaultSubnets(api);
    if (api.exec) {
      try { await api.exec("sync-account", {}); } catch (_) {}
    }
    await refreshNodeBadge();
    probeRelayPoolHealth().catch(() => {});
    if (unsubState) {
      try { unsubState(); } catch (_) {}
      unsubState = null;
    }
    if (typeof node.onStateChange === "function") {
      const maybeUnsub = node.onStateChange((st) => {
        refreshNodeBadge(st);
      });
      if (typeof maybeUnsub === "function") unsubState = maybeUnsub;
    }
    if (unsub) unsub();
    if (node.onEvent) {
      unsub = node.onEvent((ev) => {
        if (!ev) return;
        const evType = ev.type || ev.event || "";
        if (evType === "subnet-mismatch-dropped") {
          recordSubnetMismatch(Object.assign({ kind: "wire" }, ev), activeNodeSubnet);
          return;
        }
        if (evType === "diagnose") {
          if (ev.reason === "subnet-mismatch-dropped" || ev.error === "subnet-mismatch") {
            recordSubnetMismatch(Object.assign({ kind: "diagnose" }, ev), activeNodeSubnet);
            return;
          }
          recordDiagnoseEvent(ev);
          renderDeliveryDiagnosticsDrawer();
          return;
        }
        if (evType === "session-seq-mismatch" || ev.rekey_required === true || ev.rekeyRequired === true) {
          recordSessionRekeyRequired(ev);
          recordDiagnoseEvent(Object.assign({ reason: "session-seq-mismatch" }, ev));
          renderRekeyBanner();
          renderDeliveryDiagnosticsDrawer();
          refreshSidebar();
          return;
        }
        if (evType === "session-replay-detected" || evType === "broadcast-rejected" || evType === "subnet-id-reconciled") {
          recordDiagnoseEvent(Object.assign({ reason: ev.reason || evType }, ev));
          renderDeliveryDiagnosticsDrawer();
          return;
        }
        if (evType === "status" || evType === "mesh-state") {
          refreshNodeBadge(ev.status || ev);
          return;
        }
        if (evType === "delivery-outcome") {
          applyDeliveryOutcomeEvent(ev);
          return;
        }
        if (evType === "rendezvous-header-received") {
          const offerHash = String(ev.offer_hash ?? ev.offerHash ?? ev["offer-hash"] ?? "").trim();
          if (!offerHash) {
            recordDiagnoseEvent({ reason: "malformed-rendezvous-header", error: "missing-offer-hash" });
            renderDeliveryDiagnosticsDrawer();
            return;
          }
          pendingRendezvousHeaders.set(offerHash, {
            offer_hash: offerHash,
            from: formatPublicIdPrefix(ev.from || ""),
            from_petname: sanitizeDiagnosticText(ev.from_petname ?? ev.fromPetname ?? ""),
            burn: ev.burn ?? null,
            topic: sanitizeDiagnosticText(ev.topic || ""),
            status: "pending",
            lastError: ""
          });
          if (pendingRendezvousHeaders.size > MAX_PENDING_RENDEZVOUS) {
            pendingRendezvousHeaders.delete(pendingRendezvousHeaders.keys().next().value);
          }
          refreshSidebar();
          renderPendingOffers();
          return;
        }
        if (evType === "rendezvous-reveal-received") {
          const offerHash = String(ev.offer_hash ?? ev.offerHash ?? ev["offer-hash"] ?? "").trim();
          if (offerHash) pendingRendezvousHeaders.delete(offerHash);
          refreshSidebar();
          renderPendingOffers();
          return;
        }
        if (evType === "p2p-offer-received") {
          const check = validateP2pUpgradePayload(ev);
          if (!check.ok) {
            recordDiagnoseEvent({
              reason: "malformed-p2p-offer-ignored",
              error: check.error
            });
            $("dm-action-status").textContent = `Ignored malformed P2P upgrade: ${check.error}`;
            renderDeliveryDiagnosticsDrawer();
            return;
          }
          pendingP2pUpgrades.set(check.sessionId, {
            session_id: check.sessionId,
            from: check.from,
            from_petname: check.fromPetname,
            transport: check.transport,
            candidateCount: check.candidateCount,
            state: "pending",
            lastError: ""
          });
          if (pendingP2pUpgrades.size > MAX_PENDING_P2P_UPGRADES) {
            pendingP2pUpgrades.delete(pendingP2pUpgrades.keys().next().value);
          }
          refreshSidebar();
          renderPendingOffers();
          return;
        }
        if (evType === "p2p-connected") {
          const sid = String(ev.session_id ?? ev.sessionId ?? ev["session-id"] ?? "").trim();
          if (sid) pendingP2pUpgrades.delete(sid);
          refreshSidebar();
          renderPendingOffers();
          return;
        }
        if (evType === "p2p-disconnected") {
          const sid = String(ev.session_id ?? ev.sessionId ?? ev["session-id"] ?? "").trim();
          const reason = sanitizeDiagnosticText(ev.reason || "disconnected");
          const relayFallback = Boolean(ev.relay_fallback ?? ev.relayFallback ?? false);
          if (sid) pendingP2pUpgrades.delete(sid);
          recordDiagnoseEvent({
            reason: "p2p-disconnected",
            session_id: sid ? formatPublicIdPrefix(sid) : undefined,
            peer: ev.peer ? formatPublicIdPrefix(ev.peer) : undefined,
            error: reason,
            relay_fallback: relayFallback
          });
          if ($("dm-action-status")) {
            $("dm-action-status").textContent = `P2P disconnected (${reason})${relayFallback ? " — falling back to relay/mesh" : ""}`;
          }
          refreshSidebar();
          renderPendingOffers();
          renderDeliveryDiagnosticsDrawer();
          return;
        }
        if (evType === "offer-received" || evType === "session-updated") {
          refreshSidebar();
          renderPendingOffers();
          return;
        }
        if (evType === "message-received" || evType === "broadcast-received") {
          const dk = messageDedupeKey(ev);
          if (seenMessageKeys.has(dk)) return;
          seenMessageKeys.add(dk);
          messageLog.push(ev);
          renderMessages();
          if ($("chk-auto-tts").checked && ev.text) {
            const pn = petnamesByPk[ev.from] || {};
            const name = ev.fromPetname || pn.petname || "";
            const voice = ev.voiceId || pn.voiceId || DEFAULT_VOICES[name.toLowerCase()] || "af_heart";
            speakText(ev.text, voice);
          }
        }
      });
    }
    await refreshSidebar();
    await refreshRolodexStatus();
    refreshAnchorUI();
    updateChannelHeader();
    renderSubnetSwitcher(lastKnownSubnets);
  } catch (e) {
    recordDiagnoseEvent({ reason: "connect-error", error: e.message || String(e) });
    $("api-badge").textContent = `Connect error: ${e.message}`;
    $("api-badge").className = "pill live";
    renderDeliveryDiagnosticsDrawer();
  }
}

async function sendCurrentMessage() {
  const txt = $("msg-input").value;
  if (!txt.trim()) return;
  if (!node) {
    $("tts-status").textContent = "Connect Node first before sending";
    return;
  }
  $("msg-input").value = "";
  let res;
  try {
    res = activeTarget.kind === "subnet"
      ? await node.sendBroadcast(activeTarget.id, txt)
      : await node.sendMessage(activeTarget.id, txt);
  } catch (e) {
    res = { ok: false, error: (e && e.message) || String(e) };
  }
  const deliveryStatus = classifyOutboundDeliveryStatus(res);
  const deliveryError = (res && res.error) ? String(res.error) : (deliveryStatus === "rejected" ? "send-failed" : null);
  const ownEv = {
    type: activeTarget.kind === "subnet" ? "broadcast-received" : "message-received",
    subnetId: activeTarget.kind === "subnet" ? activeTarget.id : null,
    sessionId: activeTarget.kind === "dm" ? activeTarget.id : null,
    from: "me",
    fromPetname: "You",
    color: deliveryStatus === "sent" ? "#34d399" : (deliveryStatus === "queued" ? "#f59e0b" : "#fb7185"),
    seq: res && res.seq,
    epoch: res && (res.epoch ?? null),
    encrypted: activeTarget.kind === "dm" ? true : Boolean(res && res.encrypted === true),
    keyEpoch: res && (res.keyEpoch ?? res.key_epoch ?? null),
    timestampMs: Date.now(),
    msgId: (res && (res.msgId || res.msg_id)) || `local-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
    text: txt,
    deliveryStatus,
    deliveryError,
    fanout: res && res.fanout ? res.fanout : null
  };
  const dk = messageDedupeKey(ownEv);
  if (!seenMessageKeys.has(dk)) {
    seenMessageKeys.add(dk);
    messageLog.push(ownEv);
    renderMessages();
  }
  if (res && (res.error === "session-key-tainted-rollback" || res.rekey_required === true || res.rekeyRequired === true)) {
    recordSessionRekeyRequired({
      session_id: res.session_id || res.sessionId || activeTarget.id,
      peer: res.peer || ""
    });
    renderRekeyBanner();
  }
  if (!res || res.ok === false || deliveryStatus === "rejected" || deliveryStatus === "evicted") {
    const err = sanitizeDiagnosticText(deliveryError || "send-failed");
    if (err.includes("subnet-mismatch")) {
      recordSubnetMismatch({
        kind: activeTarget.kind === "subnet" ? "broadcast" : "dm",
        event_subnet: activeTarget.kind === "subnet" ? activeTarget.id : getEffectiveActiveSubnet(),
        node_subnet: (res && (res.node_subnet || res.nodeSubnet)) || activeNodeSubnet || "unknown",
        error: err
      }, activeNodeSubnet);
    } else {
      recordDiagnoseEvent({ reason: `send-${deliveryStatus}`, error: err });
    }
    $("tts-status").textContent = `Send ${deliveryStatus}: ${err}`;
  } else if (deliveryStatus === "queued") {
    $("tts-status").textContent = "Message queued (awaiting mesh/peer ack)";
  }
  await refreshNodeBadge();
}

// ---------------------------------------------------------------------------
// Hardware YubiKey Auth Flow (BitechoLightNode v1.1.0 facade + fallback)
// ---------------------------------------------------------------------------

function refreshAnchorUI(dashArg) {
  const browser = globalThis.BitechoBrowser;
  let dash = dashArg;
  if (!dash && browser && browser.getAnchorDashboard) {
    try { dash = browser.getAnchorDashboard(); } catch (_) {}
  }
  if (!dash) return;
  const id = dash.identity || {};
  const addr = id.address || "ech1...";
  const pk = id["anchor-pubkey"] || id.pubkey || "...";
  const locked = Boolean(
    dash["hardware-locked?"]
    ?? dash["hardware-locked"]
    ?? dash.hardwareLocked
    ?? id["hardware-locked?"]
    ?? id["hardware-locked"]
    ?? (id["key-mode"] === "yubikey-discoverable" && !id["unlocked?"])
  );
  $("anchor-address").textContent = addr;
  $("anchor-pubkey").textContent = pk.length > 24 ? `${pk.slice(0, 16)}…${pk.slice(-8)}` : pk;
  $("hw-locked-badge").textContent = locked ? "LOCKED — Tap Recover" : "UNLOCKED — Ready to Sign";
  $("hw-locked-badge").className = locked ? "pill warn" : "pill ok";
  if (id["key-mode"] && $("key-mode-select")) {
    $("key-mode-select").value = id["key-mode"];
  }
  const fido = dash["fido-authenticator"] || {};
  if (fido["verification-status"]) {
    $("fido-badge").textContent = `FIDO MDS: ${fido["verification-status"]}`;
    $("fido-badge").title = "FIDO MDS x5c attestation chain status (separate from YubiKey unlock)";
  }
  refreshPqcIdentityUI();
}

async function refreshPqcIdentityUI(statusArg) {
  const badge = $("pqc-sig-alg-badge");
  const row = $("pqc-principal-row");
  const pidEl = $("anchor-principal-id");
  const upgradeBtn = $("btn-yk-upgrade-mldsa65");
  if (!badge && !pidEl) return;
  let st = statusArg;
  if (!st) {
    const api = window.BitechoLightNode;
    if (api && typeof api.getStatus === "function") {
      try { st = await api.getStatus(); } catch (_) {}
    }
  }
  const sec = (st && st.security_flags) || {};
  const pid = (st && st.principal_id) || sec.principal_id || null;
  const sigAlg = (st && st.sig_alg) || sec.sig_alg || (pid ? "mldsa65" : "ed25519");
  const hybridPqc = Boolean(st && st.hybrid_broadcast_pqc === true);
  if (badge) {
    badge.textContent = sigAlg === "mldsa65"
      ? "sig_alg: mldsa65"
      : (hybridPqc ? "sig_alg: ed25519 (E2EE: hybrid ML-DSA-65)" : `sig_alg: ${sigAlg}`);
    badge.className = (sigAlg === "mldsa65" || hybridPqc) ? "pill ok" : "pill";
  }
  if (pid && row && pidEl) {
    row.style.display = "block";
    pidEl.textContent = pid.length > 28 ? `${pid.slice(0, 16)}…${pid.slice(-8)}` : pid;
    pidEl.title = pid;
  } else if (row) {
    row.style.display = "none";
  }
  if (upgradeBtn && sigAlg === "mldsa65") {
    upgradeBtn.textContent = "🛡️ Re-submit ML-DSA-65 (YubiKey)";
  }
}

async function handleUpgradeMldsa65() {
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  const rotateFn = (api && typeof api.rotatePrincipal === "function")
    ? api.rotatePrincipal
    : (browser && typeof browser.rotatePrincipal === "function" ? browser.rotatePrincipal : null);
  const statusEl = $("yubikey-status");
  const btn = $("btn-yk-upgrade-mldsa65");
  if (!rotateFn) {
    if (statusEl) statusEl.textContent = "BitechoLightNode.rotatePrincipal not loaded";
    return;
  }
  if (btn) btn.disabled = true;
  if (statusEl) statusEl.textContent = "Tap your YubiKey to derive ML-DSA-65 identity (WebAuthn PRF)...";
  try {
    const res = await rotateFn();
    if (!res || res.ok !== true) {
      const msg = (res && (res.message || res.error)) || "mldsa65-upgrade-failed";
      if (statusEl) statusEl.textContent = `ML-DSA-65 upgrade blocked: ${msg}`;
      return;
    }
    const pid = String(res.principal_id || "");
    const submitted = Boolean(res.mesh_submitted);
    const epoch = res.epoch != null ? res.epoch : "?";
    await refreshPqcIdentityUI({ principal_id: pid, sig_alg: res.sig_alg || "mldsa65" });
    refreshAnchorUI();
    await refreshNodeBadge();
    if (statusEl) {
      const shortPid = pid.length > 28 ? `${pid.slice(0, 16)}…${pid.slice(-8)}` : pid;
      statusEl.textContent = `ML-DSA-65 active: ${shortPid} (epoch ${epoch}, mesh_submitted=${submitted})`;
    }
  } catch (err) {
    if (statusEl) statusEl.textContent = `ML-DSA-65 upgrade error: ${(err && err.message) || String(err)}`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function handleRegisterYubiKey() {
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  if ((!api || typeof api.registerYubiKey !== "function") && (!browser || !browser.createDiscoverableCredential)) {
    $("yubikey-status").textContent = "BitechoLightNode WebAuthn API not loaded";
    return;
  }
  $("yubikey-status").textContent = "Prompting hardware authenticator (WebAuthn create)...";
  try {
    let rec = null;
    if (browser && browser.createDiscoverableCredential && api && typeof api.recoverYubiKey === "function") {
      const cred = await browser.createDiscoverableCredential();
      rec = await api.recoverYubiKey(cred);
    } else if (api && typeof api.registerYubiKey === "function") {
      rec = await api.registerYubiKey();
    } else {
      const cred = await browser.createDiscoverableCredential();
      rec = browser.recoverFromYubiKey(cred);
    }
    if (rec && rec.ok === false) {
      $("yubikey-status").textContent = `Registration failed: ${(rec && (rec["failure-reason"] || rec.error)) || "recovery-failed"}`;
      return;
    }
    const dash = browser && browser.getAnchorDashboard ? browser.getAnchorDashboard() : null;
    if (api && typeof api.saveIdentity === "function") {
      try { await api.saveIdentity(); } catch (_) {}
    } else if (browser && browser.saveStateToIndexedDB) {
      try { await Promise.resolve(browser.saveStateToIndexedDB()); } catch (_) {}
    }
    if (api && api.exec) {
      try { await api.exec("sync-account", {}); } catch (_) {}
    }
    refreshAnchorUI(dash);
    await refreshNodeBadge();
    await refreshSidebar();
    await refreshRolodexStatus();
    $("yubikey-status").textContent = "Hardware YubiKey registered, saved to IndexedDB & synced!";
  } catch (err) {
    $("yubikey-status").textContent = `YubiKey register error: ${err.message || err}`;
  }
}

async function handleRecoverYubiKey() {
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  if ((!api || typeof api.recoverYubiKey !== "function") && (!browser || !browser.getDiscoverableCredential)) {
    $("yubikey-status").textContent = "BitechoLightNode WebAuthn API not loaded";
    return;
  }
  $("yubikey-status").textContent = "Prompting hardware authenticator (WebAuthn get)...";
  try {
    const cred = (browser && browser.getDiscoverableCredential)
      ? await browser.getDiscoverableCredential()
      : null;
    const rec = (api && typeof api.recoverYubiKey === "function")
      ? await api.recoverYubiKey(cred)
      : browser.recoverFromYubiKey(cred);
    if (!rec || rec.ok === false) {
      const failReason = (rec && (rec["failure-reason"] || rec.error)) || "recovery-failed";
      const failStage = (rec && rec["failure-stage"]) || "unknown";
      $("yubikey-status").textContent = `Recover failed [${failStage}]: ${failReason}`;
      return;
    }
    const dash = browser && browser.getAnchorDashboard ? browser.getAnchorDashboard() : null;
    if (api && typeof api.saveIdentity === "function") {
      try { await api.saveIdentity(); } catch (_) {}
    } else if (browser && browser.saveStateToIndexedDB) {
      try { await Promise.resolve(browser.saveStateToIndexedDB()); } catch (_) {}
    }
    if (api && api.exec) {
      try { await api.exec("sync-account", {}); } catch (_) {}
    }
    await syncDefaultSubnets(api);
    refreshAnchorUI(dash);
    await refreshNodeBadge();
    await refreshSidebar();
    await refreshRolodexStatus();
    const stAfter = (api && api.getStatus) ? await api.getStatus() : {};
    const anchorPk = dash && dash.identity && dash.identity["anchor-pubkey"];
    const synced = anchorPk && stAfter && stAfter.pubkey === anchorPk;
    $("yubikey-status").textContent = synced
      ? `Anchor recovered & active on node (${anchorPk.slice(0, 12)}…)`
      : `Anchor recovered (card=${String(anchorPk || "").slice(0, 10)}… / node=${String(stAfter.pubkey || "").slice(0, 10)}…)`;
  } catch (err) {
    $("yubikey-status").textContent = `YubiKey recover error: ${err.message || err}`;
  }
}

async function handleSaveIdentity() {
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  try {
    if (api && typeof api.saveIdentity === "function") {
      await api.saveIdentity();
    } else if (browser && browser.saveStateToIndexedDB) {
      await Promise.resolve(browser.saveStateToIndexedDB());
    } else {
      $("yubikey-status").textContent = "saveIdentity unavailable";
      return;
    }
    refreshAnchorUI();
    $("yubikey-status").textContent = "Saved public identity & address to IndexedDB";
  } catch (err) {
    $("yubikey-status").textContent = `Save identity error: ${err.message || err}`;
  }
}

$("btn-yk-register").addEventListener("click", handleRegisterYubiKey);
$("btn-yk-recover").addEventListener("click", handleRecoverYubiKey);
if ($("btn-yk-upgrade-mldsa65")) {
  $("btn-yk-upgrade-mldsa65").addEventListener("click", handleUpgradeMldsa65);
}
$("btn-yk-save").addEventListener("click", handleSaveIdentity);
$("key-mode-select").addEventListener("change", async (e) => {
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  const mode = e.target.value;
  if (mode === "yubikey-discoverable") {
    if (api && typeof api.registerYubiKey === "function") {
      try { await api.registerYubiKey(); } catch (_) {}
    } else if (browser && browser.registerYubiKey) {
      browser.registerYubiKey();
    }
  }
  refreshAnchorUI();
  $("yubikey-status").textContent = `Key mode set: ${mode}`;
});

async function initiateP2pUpgrade(sessionIdRaw) {
  const sid = String(sessionIdRaw || "").trim();
  const check = validateP2pUpgradePayload({ session_id: sid });
  if (!check.ok) {
    $("dm-action-status").textContent = `P2P upgrade aborted: ${check.error}`;
    recordDiagnoseEvent({ reason: "malformed-p2p-offer-aborted", error: check.error });
    renderDeliveryDiagnosticsDrawer();
    return;
  }
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  try {
    $("dm-action-status").textContent = `Requesting direct P2P upgrade (${sid.slice(0, 10)}…)`;
    let res;
    if (api && typeof api.p2pOffer === "function") {
      res = await api.p2pOffer({ session_id: sid, transport: "webrtc" });
    } else if (browser && typeof browser.p2pOffer === "function") {
      res = browser.p2pOffer(sid);
    } else {
      $("dm-action-status").textContent = "p2pOffer API unavailable";
      return;
    }
    if (res && res.ok === false) {
      const err = sanitizeDiagnosticText(res.error || "p2p-offer-rejected");
      $("dm-action-status").textContent = `P2P upgrade failed: ${err}`;
      recordDiagnoseEvent({ reason: "p2p-offer-failed", error: err, session_id: sid });
      renderDeliveryDiagnosticsDrawer();
    } else {
      $("dm-action-status").textContent = `P2P offer sent (${sid.slice(0, 10)}…) — awaiting peer answer`;
    }
    await refreshSidebar();
  } catch (e) {
    const err = sanitizeDiagnosticText((e && e.message) || String(e));
    $("dm-action-status").textContent = `P2P upgrade error: ${err}`;
    recordDiagnoseEvent({ reason: "p2p-offer-error", error: err, session_id: sid });
    renderDeliveryDiagnosticsDrawer();
  }
}

async function acceptP2pUpgrade(sessionIdRaw) {
  const sid = String(sessionIdRaw || "").trim();
  const cached = pendingP2pUpgrades.get(sid);
  const check = validateP2pUpgradePayload(cached || { session_id: sid });
  if (!check.ok) {
    $("dm-action-status").textContent = `Cannot accept P2P upgrade: ${check.error}`;
    recordDiagnoseEvent({ reason: "malformed-p2p-answer-aborted", error: check.error });
    renderDeliveryDiagnosticsDrawer();
    return;
  }
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  try {
    $("dm-action-status").textContent = `Accepting direct P2P upgrade (${sid.slice(0, 10)}…)`;
    let res;
    if (api && typeof api.p2pAnswer === "function") {
      res = await api.p2pAnswer({ session_id: check.sessionId, transport: check.transport || "webrtc" });
    } else if (browser && typeof browser.p2pAnswer === "function") {
      res = browser.p2pAnswer(check.sessionId);
    } else {
      if (cached) {
        cached.state = "error";
        cached.lastError = "p2pAnswer API unavailable";
      }
      $("dm-action-status").textContent = "p2pAnswer API unavailable";
      renderPendingOffers();
      return;
    }
    if (res && res.ok === false) {
      const err = sanitizeDiagnosticText(res.error || "p2p-answer-rejected");
      if (cached) {
        cached.state = "error";
        cached.lastError = err;
      }
      $("dm-action-status").textContent = `P2P accept failed: ${err}`;
      recordDiagnoseEvent({ reason: "p2p-answer-failed", error: err, session_id: check.sessionId });
      renderDeliveryDiagnosticsDrawer();
    } else {
      pendingP2pUpgrades.delete(check.sessionId);
      $("dm-action-status").textContent = `P2P upgrade accepted (${check.sessionId.slice(0, 10)}…)`;
    }
    await refreshSidebar();
    renderPendingOffers();
  } catch (e) {
    const err = sanitizeDiagnosticText((e && e.message) || String(e));
    if (cached) {
      cached.state = "error";
      cached.lastError = err;
    }
    $("dm-action-status").textContent = `P2P accept error: ${err}`;
    recordDiagnoseEvent({ reason: "p2p-answer-error", error: err, session_id: check.sessionId });
    renderDeliveryDiagnosticsDrawer();
    renderPendingOffers();
  }
}

async function openDmSession(targetRaw, opts = {}) {
  const target = String(targetRaw || "").trim();
  if (!target) return;
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  const useTwoPhase = Boolean(
    opts.twoPhase !== undefined
      ? opts.twoPhase
      : ($("chk-dm-two-phase") && $("chk-dm-two-phase").checked)
  );
  const offerSubnet = getEffectiveActiveSubnet();
  try {
    if (useTwoPhase) {
      $("dm-action-status").textContent = `Sending 2-phase rendezvous offer to ${target} on #${offerSubnet}...`;
      if (!node || typeof node.exec !== "function") {
        $("dm-action-status").textContent = "2-phase rendezvous unavailable (node.exec missing) — uncheck to use 1-phase offer";
        recordDiagnoseEvent({ reason: "rendezvous-offer-unavailable", error: "exec-missing" });
        renderDeliveryDiagnosticsDrawer();
        return;
      }
      const res = await node.exec("rendezvous-offer", { callee: target, burn: 500, subnet_id: offerSubnet });
      if (!res || res.ok === false) {
        const err = sanitizeDiagnosticText((res && res.error) || "rendezvous-offer-failed");
        if (err.includes("subnet-mismatch")) {
          recordSubnetMismatch({
            kind: "offer",
            event_subnet: offerSubnet,
            node_subnet: (res && (res.node_subnet || res.nodeSubnet)) || activeNodeSubnet || "unknown",
            error: err
          }, activeNodeSubnet);
        } else {
          recordDiagnoseEvent({ reason: "rendezvous-offer-failed", error: err });
          renderDeliveryDiagnosticsDrawer();
        }
        $("dm-action-status").innerHTML = `2-phase offer failed on #${escapeHtml(offerSubnet)}: ${escapeHtml(err)} <button id="btn-retry-offer" style="padding:1px 6px;font-size:0.7rem;">Retry</button>`;
        if ($("btn-retry-offer")) {
          $("btn-retry-offer").addEventListener("click", () => openDmSession(target, { twoPhase: true }));
        }
      } else {
        const oh = String(res.offer_hash || res.offerHash || "").slice(0, 10);
        $("dm-action-status").textContent = `2-phase offer sent on #${offerSubnet}${oh ? ` (${oh}…)` : ""} — awaiting callee accept`;
      }
      await refreshSidebar();
      return;
    }

    $("dm-action-status").textContent = `Sending signed offer to ${target} on #${offerSubnet}...`;
    let res;
    if (api && typeof api.openChannel === "function") {
      res = await api.openChannel(target, { subnetId: offerSubnet });
    } else if (api && typeof api.openSession === "function") {
      res = await api.openSession(target, { subnetId: offerSubnet });
    } else if (browser && typeof browser.openChannel === "function") {
      res = browser.openChannel(target);
    } else {
      $("dm-action-status").textContent = "openChannel / openSession API unavailable";
      return;
    }
    const sid = (res && (res.sessionId || res.session_id || res["session-id"])) || "";
    if (res && res.ok === false) {
      const err = sanitizeDiagnosticText(res.error || "unknown");
      if (err.includes("subnet-mismatch")) {
        recordSubnetMismatch({
          kind: "offer",
          event_subnet: offerSubnet,
          node_subnet: res.node_subnet || res.nodeSubnet || activeNodeSubnet || "unknown",
          error: err
        }, activeNodeSubnet);
      } else {
        recordDiagnoseEvent({ reason: "offer-failed", error: err });
        renderDeliveryDiagnosticsDrawer();
      }
      $("dm-action-status").textContent = `Offer failed on #${offerSubnet}: ${err}`;
    } else {
      $("dm-action-status").textContent = sid
        ? `Offer sent on #${offerSubnet} to ${target} (${sid.slice(0, 10)}…)`
        : `Offer sent on #${offerSubnet} to ${target}`;
      if (sid) {
        activeTarget = { kind: "dm", id: sid };
        updateChannelHeader();
      }
      await refreshSidebar();
      renderMessages();
    }
  } catch (e) {
    const err = sanitizeDiagnosticText((e && e.message) || String(e));
    $("dm-action-status").textContent = `Offer error: ${err}`;
    recordDiagnoseEvent({ reason: "offer-error", error: err });
    renderDeliveryDiagnosticsDrawer();
  }
}

async function renderPendingOffers() {
  const box = $("pending-offers-list");
  if (!box) return;
  const api = window.BitechoLightNode;
  const browser = globalThis.BitechoBrowser;
  let all = [];
  if (api && typeof api.listPendingOffers === "function") {
    try {
      const res = await api.listPendingOffers();
      if (res && Array.isArray(res.pendingOffers)) all = res.pendingOffers.filter(Boolean);
    } catch (_) {}
  }
  if (!all.length && browser) {
    const st = browser.getStatus ? browser.getStatus() : {};
    const dash = browser.getAnchorDashboard ? browser.getAnchorDashboard() : {};
    const rawChan = st.pendingOffers || st["pending-offers"] || {};
    const rawAnchor = dash.pendingOffers || dash["pending-offers"] || {};
    const chanList = Array.isArray(rawChan) ? rawChan : Object.values(rawChan);
    const anchorList = Array.isArray(rawAnchor) ? rawAnchor : Object.values(rawAnchor);
    all = [...chanList, ...anchorList].filter(Boolean);
  }
  const rzvList = Array.from(pendingRendezvousHeaders.values());
  const p2pList = Array.from(pendingP2pUpgrades.values());
  if (!all.length && !rzvList.length && !p2pList.length) {
    box.innerHTML = "";
    return;
  }
  let finalizedEpoch = null;
  try {
    const st = (api && typeof api.getStatus === "function")
      ? await api.getStatus()
      : (browser && typeof browser.getStatus === "function" ? browser.getStatus() : null);
    if (st) {
      const fe = st.finalizedEpoch ?? st.finalized_epoch ?? st.epoch;
      if (typeof fe === "number" && Number.isFinite(fe)) finalizedEpoch = fe;
    }
  } catch (_) {}
  const chanHtml = all.map((off, idx) => {
    const caller = sanitizeDiagnosticText(off.callerPetname || off.caller || off["caller-pubkey"] || "peer");
    const label = escapeHtml(String(caller).length > 16 ? `${String(caller).slice(0, 12)}…` : caller);
    const offerEpoch = Number(off.epoch ?? off.offerEpoch ?? off["offer-epoch"]);
    const isStale = finalizedEpoch !== null && Number.isFinite(offerEpoch) && (finalizedEpoch - offerEpoch > 15);
    const staleBadge = isStale
      ? ` <span class="pill warn" style="font-size:0.65rem;padding:1px 5px;">⚠ stale</span>`
      : "";
    const subTag = off.subnet_id || off.subnetId
      ? ` <span style="font-size:0.64rem;color:var(--muted);">#${escapeHtml(sanitizeDiagnosticText(off.subnet_id || off.subnetId))}</span>`
      : "";
    return `<div class="list-item" style="background:rgba(245,158,11,0.12);border-color:rgba(245,158,11,0.4);cursor:default;">
      <span style="font-size:0.76rem;">Offer from <strong>${label}</strong>${subTag}${staleBadge}</span>
      <button class="btn-accept-offer primary" data-idx="${idx}" style="padding:2px 7px;font-size:0.72rem;">✅ Accept</button>
    </div>`;
  }).join("");

  const rzvHtml = rzvList.map((rzv) => {
    const caller = rzv.from_petname || (rzv.from ? `${rzv.from.slice(0, 12)}…` : "peer");
    const errHtml = rzv.lastError
      ? `<div style="font-size:0.68rem;color:#fb7185;">${escapeHtml(rzv.lastError)}</div>`
      : "";
    const btnLabel = rzv.lastError ? "Retry" : "Accept";
    return `<div class="list-item" style="background:rgba(56,189,248,0.12);border-color:rgba(56,189,248,0.4);cursor:default;flex-direction:column;align-items:stretch;gap:3px;">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
        <span style="font-size:0.75rem;"><span class="pill" style="font-size:0.62rem;padding:0 5px;">🔒 2-phase</span> <strong>${escapeHtml(caller)}</strong></span>
        <button class="btn-accept-rzv primary" data-oh="${escapeHtml(rzv.offer_hash)}" style="padding:2px 7px;font-size:0.72rem;">${btnLabel}</button>
      </div>
      ${errHtml}
    </div>`;
  }).join("");

  const p2pHtml = p2pList.map((upg) => {
    const caller = upg.from_petname || (upg.from ? `${upg.from.slice(0, 12)}…` : upg.session_id.slice(0, 10));
    const errHtml = upg.lastError
      ? `<div style="font-size:0.68rem;color:#fb7185;">${escapeHtml(upg.lastError)}</div>`
      : "";
    const btnLabel = upg.lastError ? "Retry P2P" : "⚡ Accept P2P";
    return `<div class="list-item" style="background:rgba(52,211,153,0.12);border-color:rgba(52,211,153,0.4);cursor:default;flex-direction:column;align-items:stretch;gap:3px;">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
        <span style="font-size:0.74rem;">P2P from <strong>${escapeHtml(caller)}</strong> · ${escapeHtml(upg.transport)} (${upg.candidateCount} cands)</span>
        <button class="btn-accept-p2p-offer primary" data-sid="${escapeHtml(upg.session_id)}" style="padding:2px 7px;font-size:0.72rem;">${btnLabel}</button>
      </div>
      ${errHtml}
    </div>`;
  }).join("");

  box.innerHTML = chanHtml + rzvHtml + p2pHtml;

  box.querySelectorAll(".btn-accept-offer").forEach(btn => {
    btn.addEventListener("click", async () => {
      const off = all[Number(btn.dataset.idx)];
      if (!off) return;
      try {
        let res;
        if (off.offerHash || off["offer-hash"] || off.signature) {
          if (api && typeof api.acceptOffer === "function") res = await api.acceptOffer(off);
          else if (browser && typeof browser.acceptOffer === "function") res = browser.acceptOffer(off);
        } else {
          const oid = off.offerId || off.id || off["offer-id"] || off.offerHash;
          if (api && typeof api.approveOffer === "function") res = await api.approveOffer(oid);
          else if (browser && typeof browser.approveOffer === "function") res = browser.approveOffer(oid);
        }
        $("dm-action-status").textContent = (res && res.ok === false)
          ? `Accept failed: ${sanitizeDiagnosticText(res.error || "rejected")}`
          : "Offer accepted!";
        await refreshSidebar();
      } catch (e) {
        $("dm-action-status").textContent = `Accept error: ${sanitizeDiagnosticText(e.message || e)}`;
      }
    });
  });

  box.querySelectorAll(".btn-accept-rzv").forEach(btn => {
    btn.addEventListener("click", async () => {
      const oh = btn.dataset.oh;
      const entry = pendingRendezvousHeaders.get(oh);
      if (!entry) return;
      try {
        if (!node || typeof node.exec !== "function") {
          entry.lastError = "rendezvous-accept unavailable (node.exec missing)";
          renderPendingOffers();
          return;
        }
        const res = await node.exec("rendezvous-accept", { offer_hash: oh });
        if (!res || res.ok === false) {
          const err = sanitizeDiagnosticText((res && res.error) || "rendezvous-accept-rejected");
          entry.lastError = err;
          $("dm-action-status").textContent = `2-phase accept failed: ${err}`;
          recordDiagnoseEvent({ reason: "rendezvous-accept-failed", error: err });
          renderDeliveryDiagnosticsDrawer();
          renderPendingOffers();
        } else {
          pendingRendezvousHeaders.delete(oh);
          $("dm-action-status").textContent = "2-phase rendezvous accepted — awaiting reveal";
          await refreshSidebar();
          renderPendingOffers();
        }
      } catch (e) {
        const err = sanitizeDiagnosticText((e && e.message) || String(e));
        entry.lastError = err;
        $("dm-action-status").textContent = `2-phase accept error: ${err}`;
        recordDiagnoseEvent({ reason: "rendezvous-accept-error", error: err });
        renderDeliveryDiagnosticsDrawer();
        renderPendingOffers();
      }
    });
  });

  box.querySelectorAll(".btn-accept-p2p-offer").forEach(btn => {
    btn.addEventListener("click", () => acceptP2pUpgrade(btn.dataset.sid));
  });
}

$("btn-open-dm").addEventListener("click", () => {
  openDmSession($("dm-target-input").value);
});

$("btn-connect").addEventListener("click", toggleConnectNode);
$("btn-send").addEventListener("click", sendCurrentMessage);
$("btn-ptt").addEventListener("click", togglePushToTalk);
$("btn-vad").addEventListener("click", toggleHandsFreeVad);
$("msg-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    sendCurrentMessage();
  }
});
$("btn-save-pn").addEventListener("click", async () => {
  if (!node || !node.setPetname) return;
  const pk = $("pn-pubkey").value.trim();
  const petname = $("pn-name").value.trim();
  if (!pk || !petname) return;
  await node.setPetname(pk, { petname, voiceId: $("pn-voice").value, color: $("pn-color").value });
  await refreshSidebar();
  renderMessages();
});
$("btn-rolodex-sync").addEventListener("click", refreshRolodexStatus);
$("btn-rolodex-put").addEventListener("click", async () => {
  if (!node || !node.exec) return;
  const res = await node.exec("rolodex-put", { nodeRole: "light" });
  $("rolodex-verify-out").textContent = res && res.ok
    ? `Rolodex snapshot ok (seq=${res.seq ?? "?"})`
    : `Rolodex put: ${(res && res.error) || "unavailable"}`;
  await refreshRolodexStatus();
});
async function subscribeSubnet(subRaw, opts = {}) {
  const sub = String(subRaw || "").trim();
  const curSub = activeNodeSubnet || getEffectiveActiveSubnet();
  if (!sub) {
    recordDiagnoseEvent({ reason: "subscribe-subnets-invalid", error: "blank-subnet" });
    if ($("subnet-action-status")) $("subnet-action-status").textContent = "Subscribe rejected: enter a valid subnet name";
    renderDeliveryDiagnosticsDrawer();
    return false;
  }
  const crossNet = isCrossNetworkSubnet(sub, curSub);
  if (crossNet && opts.explicitSwitch && !opts.confirmed && typeof window.confirm === "function") {
    const ok = window.confirm(
      `Switching from #${curSub} to #${sub} crosses networks and may change identity/keybox context. Continue?`
    );
    if (!ok) {
      renderSubnetSwitcher(lastKnownSubnets);
      return false;
    }
  }
  const allSubs = mergedSubnetsList([...lastKnownSubnets, sub]);
  let partialRejected = [];
  if (node && typeof node.exec === "function") {
    try {
      const res = await node.exec("subscribe-subnets", { subnets: allSubs.join(",") });
      const rejected = (res && Array.isArray(res.rejected_subnets))
        ? res.rejected_subnets.map((r) => String(r || "").trim()).filter(Boolean)
        : [];
      const subRejected = rejected.some((r) => r.toLowerCase() === sub.toLowerCase());
      if ((res && res.ok === false) || subRejected) {
        const err = sanitizeDiagnosticText((res && res.error) || (subRejected ? "subnet-rejected" : "subscribe-rejected"));
        recordSubnetMismatch({
          kind: "subscribe",
          event_subnet: sub,
          node_subnet: curSub,
          error: err
        }, curSub);
        if ($("subnet-action-status")) {
          $("subnet-action-status").textContent = `Subscribe rejected (#${sub}): ${err}`;
        }
        renderSubnetMismatchBanner();
        renderSubnetSwitcher(lastKnownSubnets);
        renderDeliveryDiagnosticsDrawer();
        return false;
      }
      if (rejected.length > 0) {
        partialRejected = rejected;
        recordDiagnoseEvent({
          reason: "subscribe-subnets-partial-rejection",
          error: sanitizeDiagnosticText(rejected.join(", "))
        });
        renderDeliveryDiagnosticsDrawer();
      }
    } catch (e) {
      const err = sanitizeDiagnosticText((e && e.message) || String(e));
      recordSubnetMismatch({
        kind: "subscribe",
        event_subnet: sub,
        node_subnet: curSub,
        error: err
      }, curSub);
      if ($("subnet-action-status")) $("subnet-action-status").textContent = `Subscribe error (#${sub}): ${err}`;
      renderSubnetMismatchBanner();
      renderSubnetSwitcher(lastKnownSubnets);
      renderDeliveryDiagnosticsDrawer();
      return false;
    }
  }
  saveCustomSubnet(sub);
  if (opts.explicitSwitch && node && typeof node.reconnect === "function") {
    try {
      await node.reconnect({
        explicitSubnetId: sub,
        relayUrls: DEFAULT_RELAY_URLS,
        ...(opts.resetNetworkState ? { resetNetworkState: true } : {})
      });
    } catch (e) {
      const err = sanitizeDiagnosticText((e && e.message) || String(e));
      recordDiagnoseEvent({ reason: "subnet-switch-reconnect-error", error: err });
      renderDeliveryDiagnosticsDrawer();
    }
  }
  selectedOfferSubnet = sub;
  userSelectedSubnet = true;
  activeTarget = { kind: "subnet", id: sub };
  updateChannelHeader();
  renderSubnetSwitcher(allSubs);
  if ($("subnet-subscribe-input")) $("subnet-subscribe-input").value = "";
  if ($("subnet-action-status")) {
    $("subnet-action-status").textContent = partialRejected.length > 0
      ? `Subscribed & active: #${sub} (rejected: ${partialRejected.map((r) => sanitizeDiagnosticText(r)).join(", ")})`
      : `Subscribed & active: #${sub}`;
  }
  await refreshSidebar();
  renderMessages();
  return true;
}

if ($("active-subnet-select")) {
  $("active-subnet-select").addEventListener("change", async (e) => {
    const nextSub = String(e.target.value || "").trim();
    if (!nextSub) return;
    const curSub = activeNodeSubnet || getEffectiveActiveSubnet();
    const isSub = lastNodeSubscribedSubnets.size === 0 || lastNodeSubscribedSubnets.has(nextSub);
    const crossNet = isCrossNetworkSubnet(nextSub, curSub);
    if (!isSub || crossNet) {
      if (crossNet && typeof window.confirm === "function") {
        const ok = window.confirm(
          `Switching from #${curSub} to #${nextSub} crosses networks and may change identity/keybox context. Continue?`
        );
        if (!ok) {
          renderSubnetSwitcher(lastKnownSubnets);
          return;
        }
      }
      await subscribeSubnet(nextSub, { explicitSwitch: crossNet, resetNetworkState: crossNet, confirmed: true });
      return;
    }
    selectedOfferSubnet = nextSub;
    userSelectedSubnet = true;
    if (activeTarget.kind === "subnet") {
      activeTarget = { kind: "subnet", id: nextSub };
    }
    updateChannelHeader();
    renderMessages();
    await refreshSidebar();
  });
}

if ($("btn-subscribe-subnet")) {
  $("btn-subscribe-subnet").addEventListener("click", () => {
    subscribeSubnet($("subnet-subscribe-input") ? $("subnet-subscribe-input").value : "");
  });
}
if ($("subnet-subscribe-input")) {
  $("subnet-subscribe-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      subscribeSubnet($("subnet-subscribe-input").value);
    }
  });
}

$("btn-rolodex-verify").addEventListener("click", async () => {
  const cid = ($("rolodex-cid-input").value.trim() || "be7ec379170f0f849be325a29a3486b0ae6add6338db6a8c5f6743e5315d7bf4");
  if (!cid || !node || !node.getArtifact) return;
  $("rolodex-verify-out").textContent = "Verifying CID...";
  const res = await node.getArtifact({ cid });
  $("rolodex-verify-out").textContent = res && res.ok
    ? `SHA-256 Verified CID ${res.cid.slice(0, 12)}… (${res.bytes ? res.bytes.length : 0} B)`
    : `Verify failed: ${(res && res.error) || "not-found"}`;
});

if (window.BitechoLightNode) {
  node = window.BitechoLightNode;
  $("api-badge").textContent = `BitechoLightNode v${window.BitechoLightNode.apiVersion || "1.1.0"} DISCONNECTED (${window.BitechoLightNode.version || "0.23.19"})`;
  $("api-badge").className = "pill live";
}
if (globalThis.BitechoBrowser) {
  const b = globalThis.BitechoBrowser;
  if (b.initNode) {
    b.initNode(Object.assign({}, getBootInitOpts(), { deferConnect: true }));
  }
  const initialDash = b.initAnchor ? b.initAnchor() : null;
  refreshAnchorUI(initialDash);
  refreshNodeBadge();
  if (typeof b.loadStateFromIndexedDB === "function") {
    Promise.resolve(b.loadStateFromIndexedDB()).then(async (restored) => {
      const restoredPub = restored && (restored.pubkey || (restored["light-state"] && restored["light-state"].pubkey));
      if (restoredPub) {
        $("yubikey-status").textContent = "Restored saved identity from IndexedDB (tap Recover YubiKey to unlock signing)";
      }
      await syncDefaultSubnets(window.BitechoLightNode);
      refreshAnchorUI(b.getAnchorDashboard ? b.getAnchorDashboard() : null);
      await refreshNodeBadge();
      await refreshSidebar();
      await refreshRolodexStatus();
    }).catch(() => {});
  }
  if (typeof b.onStateChange === "function") {
    b.onStateChange((st) => {
      refreshNodeBadge(st);
      refreshAnchorUI(b.getAnchorDashboard ? b.getAnchorDashboard() : null);
      renderPendingOffers();
    });
  }
}
if ($("delivery-diag-btn") && $("delivery-diag-drawer")) {
  $("delivery-diag-btn").addEventListener("click", () => {
    const drawer = $("delivery-diag-drawer");
    const isOpen = drawer.classList.toggle("open");
    $("delivery-diag-btn").setAttribute("aria-expanded", isOpen ? "true" : "false");
    renderDeliveryDiagnosticsDrawer();
    if (isOpen) {
      refreshNodeBadge().catch(() => {});
    }
  });
}
if ($("relay-health-pill") && $("relay-health-popover")) {
  $("relay-health-pill").addEventListener("click", (e) => {
    e.stopPropagation();
    const pop = $("relay-health-popover");
    const isOpen = pop.classList.toggle("open");
    $("relay-health-pill").setAttribute("aria-expanded", isOpen ? "true" : "false");
    updateRelayHealthPill();
    if (isOpen) {
      probeRelayPoolHealth().catch(() => {});
    }
  });
  document.addEventListener("click", (e) => {
    const pop = $("relay-health-popover");
    const pill = $("relay-health-pill");
    if (pop && pop.classList.contains("open") && !pop.contains(e.target) && e.target !== pill) {
      pop.classList.remove("open");
      if (pill) pill.setAttribute("aria-expanded", "false");
    }
  });
}

renderLists(["bitecho.org/welcome-01"], [], []);
updateRelayHealthPill();
setInterval(() => {
  if (node && nodeConnected) {
    refreshSidebar();
    renderPendingOffers();
  }
  updateRelayHealthPill();
}, 5000);
setInterval(() => {
  if (nodeConnected) {
    probeRelayPoolHealth().catch(() => {});
  }
}, 15000);
