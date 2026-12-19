(function () {
  "use strict";

  const TEAM_SUBNET = "chat/simon-nexus-axiom";
  const DEFAULT_SUBNETS = [
    TEAM_SUBNET,
    "bitecho.org/welcome-01",
    "bitecho.org/dev",
    "bitecho.org/team",
    "bitecho.org/infra",
    "devnet.bitecho.org"
  ];
  const DEFAULT_RELAY_URLS = [
    "https://ns1.bitecho.org",
    "https://ns2.bitecho.org",
    "https://ns3.bitecho.org"
  ];
  const READ_ONLY_VERBS = new Set([
    "status", "peers", "balance", "sync-account",
    "channels", "sessions", "p2p-channel-state", "storage-get",
    "bip-status", "help", "verbs", "rolodex-get", "artifact-get"
  ]);

  function isIdentityLocked() {
    const st = uiState.status;
    if (st && typeof st.hardwareLocked === "boolean") return st.hardwareLocked;
    const b = getBrowser();
    const dash = (b && b.getAnchorDashboard) ? b.getAnchorDashboard() : null;
    if (dash && dash.identity && typeof dash.identity["hardware-locked"] === "boolean") {
      return dash.identity["hardware-locked"];
    }
    return false;
  }

  const $ = (id) => document.getElementById(id);

  const uiState = {
    status: null,
    peers: null,
    subnets: [],
    sessions: [],
    pendingOffers: [],
    petnames: new Map(),
    broadcasts: [],
    dms: [],
    lastResult: null,
    selectedSessionId: "",
    activeSubnet: TEAM_SUBNET,
    customSubnets: [],
    previewEdited: false
  };

  function effectiveSubnetsList() {
    const out = [];
    const seen = new Set();
    for (const s of [...DEFAULT_SUBNETS, ...uiState.customSubnets, ...(uiState.subnets || [])]) {
      const clean = String(s || "").trim();
      if (clean && !seen.has(clean)) {
        seen.add(clean);
        out.push(clean);
      }
    }
    return out;
  }

  function escHtml(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function shortKey(k) {
    const s = String(k || "");
    if (s.length <= 20) return s || "--";
    return s.slice(0, 12) + "..." + s.slice(-6);
  }

  function formatTs(ms) {
    const n = Number(ms);
    if (!Number.isFinite(n) || n <= 0) return "";
    try {
      return new Date(n).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch (_) {
      return String(n);
    }
  }

  function senderLabel(pk) {
    const s = String(pk || "").trim();
    if (!s) return "unknown";
    const found = uiState.petnames.get(s);
    if (found) return `${found} (${s.slice(0, 8)}...)`;
    if (uiState.status && s === uiState.status.pubkey) return `me (${s.slice(0, 8)}...)`;
    return shortKey(s);
  }

  function getApi() {
    return window.BitechoLightNode || null;
  }

  function getBrowser() {
    return globalThis.BitechoBrowser || null;
  }

  function getBootOpts() {
    const urlParams = (typeof URLSearchParams !== "undefined" && window.location)
      ? new URLSearchParams(window.location.search)
      : null;
    const explicitSub = urlParams && (urlParams.get("explicitSubnetId") || urlParams.get("subnet") || "").trim();
    const opts = {
      defaultSubnetId: "bitecho.org/welcome-01",
      relayUrls: DEFAULT_RELAY_URLS
    };
    if (explicitSub) opts.explicitSubnetId = explicitSub;
    return opts;
  }

  async function syncTeamSubnets(api) {
    const target = api || getApi();
    if (!target) return null;
    const subs = effectiveSubnetsList();
    let res = null;
    try {
      if (typeof target.exec === "function") {
        res = await target.exec("subscribe-subnets", { subnets: subs.join(",") });
      }
      if (typeof target.subscribeSubnets === "function") {
        const subRes = await target.subscribeSubnets(subs);
        if (!res || (subRes && Array.isArray(subRes.subnets) && subRes.subnets.length)) {
          res = subRes;
        }
      }
    } catch (_) {}
    return res;
  }

  function normalizeChatEntry(raw) {
    if (!raw || typeof raw !== "object") return null;
    const kind = raw.type || raw.kind || "";
    const subnetId = raw.subnetId || raw.subnet_id || raw["subnet-id"] || raw.subnet || (kind === "p2p-broadcast" ? "bitecho.org/welcome-01" : "");
    const sessionId = raw.sessionId || raw.session_id || raw["session-id"] || "";
    const sender = raw.sender || raw.from || raw.peer || raw.author || "";
    const text = raw.text || raw.message || raw.body || "";
    const ts = Number(raw.timestampMs || raw.timestamp_ms || raw["timestamp-ms"] || raw.ts || 0);
    const id = raw.envelopeId || raw.envelope_id || raw.messageId || raw.message_id || `${ts}:${sender}:${subnetId}:${sessionId}:${text}`;
    return { id, kind, subnetId, sessionId, sender, text, ts, raw };
  }

  function mergeHistoryEntries(items) {
    const bmap = new Map();
    const dmap = new Map();
    for (const prev of uiState.broadcasts) bmap.set(prev.id, prev);
    for (const prev of uiState.dms) dmap.set(prev.id, prev);
    for (const item of (items || [])) {
      const n = normalizeChatEntry(item);
      if (!n || !n.text) continue;
      if (!n.sessionId && (n.subnetId || n.kind === "broadcast" || n.kind === "p2p-broadcast")) {
        bmap.set(n.id, n);
      } else if (n.sessionId || n.kind === "dm" || n.kind === "sealed-message") {
        dmap.set(n.id, n);
      }
    }
    uiState.broadcasts = Array.from(bmap.values()).sort((a, b) => a.ts - b.ts).slice(-160);
    uiState.dms = Array.from(dmap.values()).sort((a, b) => a.ts - b.ts).slice(-80);
  }

  function ingestInboundEvent(ev) {
    if (!ev || typeof ev !== "object") return;
    const t = String(ev.type || "");
    if (t === "broadcast" || t === "p2p-broadcast" || ev.subnetId || ev.subnet_id || ev["subnet-id"]) {
      mergeHistoryEntries([ev]);
      renderBroadcasts();
    } else if (t === "dm" || t === "sealed-message" || t === "message" || ev.sessionId || ev.session_id) {
      mergeHistoryEntries([ev]);
      renderDms();
    } else if (t === "channel-offer" || t === "pending-offer" || t === "channel-accept") {
      refreshAll().catch(() => {});
    }
  }

  function openPeersCount(peersObj, st) {
    if (peersObj && Array.isArray(peersObj.openPeers)) return peersObj.openPeers.length;
    if (peersObj && peersObj.openPeers != null) return Number(peersObj.openPeers) || 0;
    if (st && Array.isArray(st.openPeers)) return st.openPeers.length;
    return Number(st && st.openPeers != null ? st.openPeers : 0) || 0;
  }

  function renderTopState() {
    const api = getApi();
    const b = getBrowser();
    const st = uiState.status || {};
    const peersObj = uiState.peers || {};
    const dash = (b && b.getAnchorDashboard) ? b.getAnchorDashboard() : null;
    const anchorPk = dash && dash.identity && dash.identity["anchor-pubkey"];
    const addr = (dash && dash.identity && dash.identity.address) || st.address || "--";
    const pub = st.pubkey || anchorPk || "--";
    const openPeers = openPeersCount(peersObj, st);
    const totalPeers = Number(peersObj.totalPeers != null ? peersObj.totalPeers : 6) || 6;
    const epoch = st.finalizedEpoch != null ? st.finalizedEpoch : (st.epoch != null ? st.epoch : "--");
    const bal = st.spendable != null ? `${st.spendable} (tot ${st.balance != null ? st.balance : st.spendable})` : (st.balance != null ? String(st.balance) : "--");
    const subs = uiState.subnets || [];
    const locked = Boolean(st.hardwareLocked || (dash && dash.identity && dash.identity["hardware-locked"]));

    const pillApi = $("pill-api");
    if (pillApi) {
      pillApi.textContent = api ? `v${api.version || "0.23.x"} (${st.phase || "init"})` : "Bundle missing";
      pillApi.className = "pill " + (openPeers > 0 ? "ok" : "warn");
    }
    const pillPeers = $("pill-peers");
    if (pillPeers) {
      pillPeers.textContent = `Peers: ${openPeers}/${totalPeers}`;
      pillPeers.className = "pill " + (openPeers > 0 ? "ok" : "warn");
    }
    if ($("pill-epoch")) $("pill-epoch").textContent = `Epoch: ${epoch}`;
    if ($("pill-balance")) $("pill-balance").textContent = `Balance: ${bal}`;
    if ($("pill-subnets")) {
      $("pill-subnets").textContent = `Subnets: ${subs.length}`;
      $("pill-subnets").className = "pill " + (subs.includes(TEAM_SUBNET) ? "ok" : "warn");
    }
    if ($("pill-hw")) {
      $("pill-hw").textContent = locked ? "Key: Locked" : "Key: Unlocked";
      $("pill-hw").className = "pill " + (locked ? "warn" : "ok");
    }
    if ($("kv-pubkey")) $("kv-pubkey").textContent = pub;
    if ($("kv-address")) $("kv-address").textContent = addr;
    if ($("kv-subnets")) $("kv-subnets").textContent = subs.length ? subs.join(", ") : "(none)";
  }

  function renderSubnetOptions() {
    const sel = $("bcast-subnet-select");
    if (!sel) return;
    const subs = effectiveSubnetsList();
    sel.innerHTML = subs.map((s) => `<option value="${escHtml(s)}">#${escHtml(s)}</option>`).join("");
    if (subs.includes(uiState.activeSubnet)) {
      sel.value = uiState.activeSubnet;
    } else if (subs.length) {
      uiState.activeSubnet = subs[0];
      sel.value = subs[0];
    }
    const lbl = $("bcast-feed-label");
    if (lbl) lbl.textContent = `Live broadcasts on #${uiState.activeSubnet} across WebRTC + HTTP relay:`;
  }

  function renderContactsChips() {
    const box = $("contacts-chips");
    if (!box) return;
    if (!uiState.petnames.size) {
      box.innerHTML = `<span class="muted">Contacts load after connect/petnames sync.</span>`;
      return;
    }
    const items = [];
    for (const [pk, name] of uiState.petnames.entries()) {
      items.push(`<button type="button" class="chip contact-chip" data-pk="${escHtml(pk)}" data-name="${escHtml(name)}">${escHtml(name)}</button>`);
    }
    box.innerHTML = items.join("");
  }

  function renderBroadcasts() {
    renderSubnetOptions();
    renderContactsChips();
    const feed = $("broadcast-feed");
    if (!feed) return;
    const active = uiState.activeSubnet || TEAM_SUBNET;
    const visible = uiState.broadcasts.filter((m) => (m.subnetId || TEAM_SUBNET) === active);
    if (!visible.length) {
      feed.innerHTML = `<div class="muted">No messages yet on #${escHtml(active)}.</div>`;
      return;
    }
    feed.innerHTML = visible.map((m) => `
      <div class="msg-item">
        <div class="msg-meta">
          <span class="msg-sender">${escHtml(senderLabel(m.sender))}</span>
          <span>${escHtml(formatTs(m.ts))}</span>
        </div>
        <div class="msg-body">${escHtml(m.text)}</div>
      </div>
    `).join("");
    feed.scrollTop = feed.scrollHeight;
  }

  function renderOffers() {
    const listEl = $("offers-list");
    const cntEl = $("offers-count");
    const offers = uiState.pendingOffers || [];
    if (cntEl) cntEl.textContent = String(offers.length);
    if (!listEl) return;
    if (!offers.length) {
      listEl.innerHTML = `<div class="muted">No pending DM offers.</div>`;
      return;
    }
    listEl.innerHTML = offers.map((off) => {
      const oid = off.offerId || off.sessionId || off.session_id || "";
      const caller = off.caller || off.from || off.peer || "";
      return `
        <div class="offer-card" data-offer-id="${escHtml(oid)}">
          <div class="msg-meta">
            <span class="msg-sender">Offer from ${escHtml(senderLabel(caller))}</span>
            <span class="mono">${escHtml(shortKey(oid))}</span>
          </div>
          <div class="btn-row">
            <button type="button" class="success chip btn-accept-offer" data-action="accept" data-oid="${escHtml(oid)}">Accept / Approve</button>
            <button type="button" class="danger-btn chip btn-deny-offer" data-action="deny" data-oid="${escHtml(oid)}">Deny</button>
          </div>
        </div>
      `;
    }).join("");
  }

  function renderDms() {
    const sel = $("dm-session-select");
    const feed = $("dm-feed");
    const sessions = uiState.sessions || [];
    if (sel) {
      const prev = uiState.selectedSessionId || sel.value;
      const optsHtml = sessions.map((s) => {
        const sid = s.sessionId || s.session_id || "";
        const label = s.peerPetname || senderLabel(s.peer);
        const state = s.state || "open";
        return `<option value="${escHtml(sid)}">${escHtml(label)} [${escHtml(state)}] (${escHtml(sid.slice(0, 10))}...)</option>`;
      }).join("");
      sel.innerHTML = optsHtml || `<option value="">(no open DM sessions)</option>`;
      if (prev && sessions.some((s) => (s.sessionId || s.session_id) === prev)) {
        sel.value = prev;
      } else if (sessions.length) {
        sel.value = sessions[0].sessionId || sessions[0].session_id || "";
      }
      uiState.selectedSessionId = sel.value;
    }
    if (!feed) return;
    const activeSid = uiState.selectedSessionId;
    const filtered = activeSid
      ? uiState.dms.filter((m) => !m.sessionId || m.sessionId === activeSid)
      : uiState.dms;
    if (!filtered.length) {
      feed.innerHTML = `<div class="muted">No DM messages in ${activeSid ? escHtml(shortKey(activeSid)) : "inbox"} yet.</div>`;
      return;
    }
    feed.innerHTML = filtered.map((m) => `
      <div class="msg-item">
        <div class="msg-meta">
          <span class="msg-sender">${escHtml(senderLabel(m.sender))}</span>
          <span>${escHtml(shortKey(m.sessionId))} ${escHtml(formatTs(m.ts))}</span>
        </div>
        <div class="msg-body">${escHtml(m.text)}</div>
      </div>
    `).join("");
    feed.scrollTop = feed.scrollHeight;
  }

  function buildCeremonySummary() {
    const st = uiState.status || {};
    const peersObj = uiState.peers || {};
    const openPeers = openPeersCount(peersObj, st);
    const totalPeers = Number(peersObj.totalPeers != null ? peersObj.totalPeers : 6) || 6;
    const epoch = st.finalizedEpoch != null ? st.finalizedEpoch : (st.epoch != null ? st.epoch : "?");
    const bal = st.spendable != null ? st.spendable : (st.balance != null ? st.balance : "?");
    const subs = uiState.subnets || [];
    const lines = [
      `Ceremony mobile check (${new Date().toISOString()}):`,
      `- pubkey: ${shortKey(st.pubkey)} | peers: ${openPeers}/${totalPeers} | epoch: ${epoch} | spendable: ${bal}`,
      `- subscribed: ${subs.join(",") || "none"} (#chat=${subs.includes(TEAM_SUBNET)}) | bcasts_seen=${uiState.broadcasts.length} | dms=${uiState.sessions.length}`
    ];
    if (uiState.lastResult) {
      lines.push(`- last_action(${uiState.lastResult.action}): ok=${Boolean(uiState.lastResult.ok)} ${JSON.stringify(uiState.lastResult.summary || {})}`);
    }
    return lines.join("\n");
  }

  function updateReportPreview(force) {
    const el = $("report-preview");
    if (!el) return;
    if (force || !uiState.previewEdited || !el.value.trim()) {
      el.value = buildCeremonySummary();
      if (force) uiState.previewEdited = false;
    }
  }

  async function refreshAll() {
    const api = getApi();
    const b = getBrowser();
    if (!api) return;
    const [stRes, peersRes, subRes, sessRes, offerRes, pnRes] = await Promise.all([
      api.getStatus ? api.getStatus().catch(() => null) : Promise.resolve(null),
      api.peers ? api.peers().catch(() => null) : Promise.resolve(null),
      api.listSubnets ? api.listSubnets().catch(() => null) : Promise.resolve(null),
      api.listSessions ? api.listSessions().catch(() => null) : Promise.resolve(null),
      api.listPendingOffers ? api.listPendingOffers().catch(() => null) : Promise.resolve(null),
      api.listPetnames ? api.listPetnames().catch(() => null) : Promise.resolve(null)
    ]);
    if (stRes) uiState.status = stRes;
    if (peersRes) uiState.peers = peersRes;
    if (subRes && Array.isArray(subRes.subnets)) uiState.subnets = subRes.subnets;
    if (sessRes && Array.isArray(sessRes.sessions)) uiState.sessions = sessRes.sessions;
    if (offerRes && Array.isArray(offerRes.pendingOffers)) uiState.pendingOffers = offerRes.pendingOffers;
    if (pnRes && Array.isArray(pnRes.petnames)) {
      uiState.petnames.clear();
      for (const p of pnRes.petnames) {
        if (p && p.pubkey && p.petname) uiState.petnames.set(p.pubkey, p.petname);
      }
    }
    if (b && typeof b.getChatHistory === "function") {
      try {
        mergeHistoryEntries(b.getChatHistory());
      } catch (_) {}
    }
    renderTopState();
    renderBroadcasts();
    renderOffers();
    renderDms();
    updateReportPreview(false);
  }

  async function connectMeshFlow() {
    const api = getApi();
    const b = getBrowser();
    if (!api) return;
    $("yubikey-msg").textContent = "Connecting mesh...";
    const bootOpts = getBootOpts();
    const st = api.getStatus ? await api.getStatus().catch(() => null) : null;
    if (!st || !st.pubkey) {
      if (api.initNode) await api.initNode(bootOpts);
      else if (b && b.initNode) b.initNode(bootOpts);
    }
    if (api.reconnect) {
      await api.reconnect(bootOpts);
    } else if (b && b.connectMesh) {
      b.connectMesh();
    }
    await syncTeamSubnets(api);
    if (api.exec) {
      try { await api.exec("sync-account", {}); } catch (_) {}
    }
    $("yubikey-msg").textContent = "Mesh connect initiated";
    await refreshAll();
  }

  async function recoverYubiKeyFlow() {
    const api = getApi();
    const b = getBrowser();
    if (!api && (!b || !b.getDiscoverableCredential)) {
      $("yubikey-msg").textContent = "WebAuthn API unavailable";
      return;
    }
    $("yubikey-msg").textContent = "Touch YubiKey to unlock...";
    try {
      const cred = (b && b.getDiscoverableCredential) ? await b.getDiscoverableCredential() : null;
      const rec = (api && typeof api.recoverYubiKey === "function")
        ? await api.recoverYubiKey(cred)
        : await b.recoverFromYubiKey(cred);
      if (!rec || rec.ok === false) {
        $("yubikey-msg").textContent = `Unlock failed: ${(rec && (rec["failure-reason"] || rec.error)) || "unknown"}`;
        return;
      }
      if (api && typeof api.saveIdentity === "function") {
        try { await api.saveIdentity(); } catch (_) {}
      }
      await syncTeamSubnets(api);
      if (api && api.exec) {
        try { await api.exec("sync-account", {}); } catch (_) {}
      }
      uiState.lastResult = { action: "unlock-yubikey", ok: true, summary: { pubkey: shortKey(rec.pubkey || (uiState.status && uiState.status.pubkey)) } };
      $("yubikey-msg").textContent = "YubiKey unlocked & subnets synced";
      await refreshAll();
      updateReportPreview(true);
    } catch (err) {
      $("yubikey-msg").textContent = `Unlock error: ${err.message || err}`;
    }
  }

  async function resolveRecipientPubkey(raw) {
    const clean = String(raw || "").trim();
    if (!clean) return "";
    const b = getBrowser();
    if (b && typeof b.resolvePeer === "function") {
      try {
        const res = await b.resolvePeer(clean);
        if (res && res.pubkey) return String(res.pubkey);
      } catch (_) {}
    }
    return clean;
  }

  async function sendTeamBroadcast(text, targetSubnet) {
    const api = getApi();
    const msg = String(text || "").trim();
    const sub = String(targetSubnet || TEAM_SUBNET).trim() || TEAM_SUBNET;
    if (!api || !msg) return null;
    await syncTeamSubnets(api);
    const res = await api.sendBroadcast({ subnetId: sub, text: msg });
    if (res && res.ok) {
      mergeHistoryEntries([{
        type: "broadcast",
        subnetId: sub,
        sender: uiState.status && uiState.status.pubkey,
        text: msg,
        timestampMs: Date.now()
      }]);
      renderBroadcasts();
    }
    return res;
  }

  async function runStructuredCtl() {
    const api = getApi();
    if (!api || typeof api.exec !== "function") return;
    const verb = String($("ctl-verb").value || "").trim();
    if (!verb) {
      $("ctl-status").textContent = "Verb required";
      return;
    }
    let parsedArgs = {};
    const rawArgs = String($("ctl-args").value || "{}").trim();
    if (rawArgs) {
      try {
        parsedArgs = JSON.parse(rawArgs);
      } catch (err) {
        $("ctl-status").textContent = `Invalid JSON args: ${err.message}`;
        return;
      }
    }
    if (!READ_ONLY_VERBS.has(verb) && isIdentityLocked()) {
      $("ctl-status").textContent = "Unlock YubiKey first";
      return;
    }
    if (!READ_ONLY_VERBS.has(verb) && !$("chk-arm-mutating").checked) {
      $("ctl-status").textContent = `Arm state-mutating checkbox before running "${verb}"`;
      return;
    }
    $("ctl-status").textContent = `Running ${verb}...`;
    try {
      const res = await api.exec(verb, parsedArgs);
      $("ctl-out").textContent = JSON.stringify(res, null, 2);
      $("ctl-status").textContent = res && res.ok ? `${verb}: ok` : `${verb}: ${(res && res.error) || "done"}`;
      uiState.lastResult = {
        action: `ctl:${verb}`,
        ok: Boolean(res && res.ok !== false),
        summary: { verb, error: (res && res.error) || null }
      };
      await refreshAll();
      updateReportPreview(true);
    } catch (err) {
      $("ctl-out").textContent = JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2);
      $("ctl-status").textContent = `Error: ${err.message || err}`;
    }
  }

  function wireDomHandlers() {
    $("btn-refresh-all").addEventListener("click", () => { refreshAll().catch(() => {}); });
    $("btn-connect").addEventListener("click", () => { connectMeshFlow().catch(() => {}); });
    $("btn-recover-yk").addEventListener("click", () => { recoverYubiKeyFlow().catch(() => {}); });
    $("btn-sync-subnets").addEventListener("click", async () => {
      await syncTeamSubnets(getApi());
      await refreshAll();
    });
    $("btn-sync-acct").addEventListener("click", async () => {
      const api = getApi();
      if (api && api.exec) await api.exec("sync-account", {}).catch(() => {});
      await refreshAll();
    });
    $("btn-poll-catchup").addEventListener("click", async () => {
      const b = getBrowser();
      const api = getApi();
      await syncTeamSubnets(api);
      if (b && typeof b.reconnect === "function") {
        await b.reconnect(getBootOpts());
      } else if (api && api.exec) {
        await api.exec("sync-account", {}).catch(() => {});
      }
      await refreshAll();
    });
    $("bcast-subnet-select").addEventListener("change", (ev) => {
      uiState.activeSubnet = ev.target.value || TEAM_SUBNET;
      renderBroadcasts();
    });
    $("btn-add-subnet").addEventListener("click", async () => {
      const inp = $("custom-subnet-input");
      const sub = String(inp.value || "").trim();
      if (!sub) return;
      if (!uiState.customSubnets.includes(sub)) uiState.customSubnets.push(sub);
      uiState.activeSubnet = sub;
      inp.value = "";
      await syncTeamSubnets(getApi());
      await refreshAll();
    });
    $("contacts-chips").addEventListener("click", (ev) => {
      const btn = ev.target && ev.target.closest ? ev.target.closest("button[data-pk]") : null;
      if (!btn) return;
      const pk = btn.getAttribute("data-pk") || "";
      const name = btn.getAttribute("data-name") || pk;
      if ($("dm-peer-input")) $("dm-peer-input").value = pk;
      if ($("tx-to")) $("tx-to").value = pk;
      $("dm-status").textContent = `Selected contact: ${name}`;
    });
    $("btn-send-bcast").addEventListener("click", async () => {
      const inp = $("bcast-input");
      const text = inp.value.trim();
      if (!text) return;
      const sub = uiState.activeSubnet || TEAM_SUBNET;
      const res = await sendTeamBroadcast(text, sub);
      if (res && res.ok) inp.value = "";
      uiState.lastResult = { action: "broadcast", ok: Boolean(res && res.ok), summary: Object.assign({ subnetId: sub }, res || {}) };
      await refreshAll();
    });
    $("offers-list").addEventListener("click", async (ev) => {
      const btn = ev.target && ev.target.closest ? ev.target.closest("button[data-oid]") : null;
      if (!btn) return;
      const api = getApi();
      const oid = btn.getAttribute("data-oid");
      const act = btn.getAttribute("data-action");
      if (!api || !oid) return;
      let res = null;
      if (act === "accept") {
        res = api.approveOffer ? await api.approveOffer(oid) : (api.acceptOffer ? await api.acceptOffer(oid) : null);
      } else if (act === "deny" && api.denyOffer) {
        res = await api.denyOffer(oid, "ceremony-ui-deny");
      }
      uiState.lastResult = { action: `offer-${act}`, ok: Boolean(res && res.ok), summary: { offerId: oid } };
      await refreshAll();
      updateReportPreview(true);
    });
    $("dm-session-select").addEventListener("change", (ev) => {
      uiState.selectedSessionId = ev.target.value;
      renderDms();
    });
    $("btn-open-channel").addEventListener("click", async () => {
      const api = getApi();
      const rawPeer = $("dm-peer-input").value.trim();
      if (!api || !rawPeer) return;
      $("dm-status").textContent = `Opening DM channel to ${rawPeer}...`;
      const peer = await resolveRecipientPubkey(rawPeer);
      const res = await api.openChannel(peer, { price: 10, deposit: 500 });
      $("dm-status").textContent = res && res.ok ? `Channel opened (${shortKey(res.sessionId || res.session_id || "")})` : `Open DM: ${(res && res.error) || "failed"}`;
      uiState.lastResult = { action: "open-channel", ok: Boolean(res && res.ok), summary: { peer: rawPeer, sessionId: res && (res.sessionId || res.session_id) } };
      await refreshAll();
      updateReportPreview(true);
    });
    $("btn-send-dm").addEventListener("click", async () => {
      const api = getApi();
      const sid = uiState.selectedSessionId || $("dm-session-select").value;
      const txt = $("dm-input").value.trim();
      if (!api || !sid || !txt) return;
      const res = await api.sendMessage({ sessionId: sid, text: txt });
      if (res && res.ok) {
        $("dm-input").value = "";
        mergeHistoryEntries([{
          type: "dm",
          sessionId: sid,
          sender: uiState.status && uiState.status.pubkey,
          text: txt,
          timestampMs: Date.now()
        }]);
        renderDms();
      }
      $("dm-status").textContent = res && res.ok ? `Sent DM seq=${res.seq ?? "?"}` : `DM error: ${(res && res.error) || "failed"}`;
      uiState.lastResult = { action: "send-dm", ok: Boolean(res && res.ok), summary: { sessionId: shortKey(sid), seq: res && res.seq } };
      await refreshAll();
      updateReportPreview(true);
    });
    $("btn-send-tx").addEventListener("click", async () => {
      const api = getApi();
      if (!api || typeof api.exec !== "function") return;
      if (isIdentityLocked()) {
        $("transfer-status").textContent = "Unlock YubiKey first";
        return;
      }
      if (!$("chk-arm-mutating").checked) {
        $("transfer-status").textContent = "Arm state-mutating checkbox first";
        return;
      }
      const rawTo = $("tx-to").value.trim();
      const amt = Number($("tx-amount").value);
      const memo = $("tx-memo").value.trim();
      if (!rawTo || !Number.isFinite(amt) || amt <= 0) {
        $("transfer-status").textContent = "Valid recipient and positive amount required";
        return;
      }
      $("transfer-status").textContent = "Submitting transfer...";
      const to = await resolveRecipientPubkey(rawTo);
      const res = await api.exec("transfer", { receiver: to, amount: amt, memo });
      $("tx-out").textContent = JSON.stringify(res, null, 2);
      $("transfer-status").textContent = res && res.ok ? "Transfer submitted" : `Transfer: ${(res && res.error) || "failed"}`;
      uiState.lastResult = { action: "transfer", ok: Boolean(res && res.ok), summary: { to: shortKey(to), amount: amt, txHash: res && (res.txHash || res.tx_hash || null) } };
      await refreshAll();
      updateReportPreview(true);
    });
    document.querySelectorAll("button.ctl-preset").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("ctl-verb").value = btn.getAttribute("data-verb") || "status";
        $("ctl-args").value = btn.getAttribute("data-args") || "{}";
      });
    });
    $("btn-run-ctl").addEventListener("click", () => { runStructuredCtl().catch(() => {}); });
    $("report-preview").addEventListener("input", () => { uiState.previewEdited = true; });
    $("btn-refresh-preview").addEventListener("click", () => { updateReportPreview(true); });
    $("btn-broadcast-result").addEventListener("click", async () => {
      const text = $("report-preview").value.trim();
      if (!text) return;
      $("report-status").textContent = "Broadcasting result...";
      const res = await sendTeamBroadcast(text);
      $("report-status").textContent = res && res.ok
        ? `Broadcasted to #${TEAM_SUBNET} (seq=${res.seq ?? "?"})`
        : `Broadcast failed: ${(res && res.error) || "error"}`;
    });

    // Window 3: Hardware-Key PRF ML-DSA-65 Seat Derivation & Proof Signing
    let lastW3Principal = "";
    const W3_GATE1_PROBE_HEX = "77696e646f77332d676174652d77332d312d7072662d6368616c6c656e67652d7631";
    const btnW3Derive = $("btn-w3-derive-prf");
    if (btnW3Derive) {
      btnW3Derive.addEventListener("click", async () => {
        const b = getBrowser();
        if (!b || typeof b.derivePrfMldsa65Seat !== "function") {
          $("w3-status").textContent = "derivePrfMldsa65Seat unavailable in bundle";
          return;
        }
        $("w3-status").textContent = "Touch YubiKey (WebAuthn PRF)...";
        try {
          const res = await b.derivePrfMldsa65Seat({});
          if (!res || !res.ok) {
            $("w3-status").textContent = `PRF derivation failed: ${(res && res.error) || "unknown"}`;
            return;
          }
          const pid = String(res.principalId || "");
          $("w3-principal-id").textContent = pid || "--";
          $("w3-pk-sha256").textContent = String(res.pkSha256 || "--");
          if (lastW3Principal) {
            $("w3-repeat-check").textContent = (lastW3Principal === pid)
              ? "MATCH (100% deterministic)"
              : "MISMATCH!";
          } else {
            $("w3-repeat-check").textContent = "Touch #1 recorded (reload & touch again to verify)";
          }
          lastW3Principal = pid;
          $("w3-status").textContent = "Derived 0x03 ML-DSA-65 seat via WebAuthn PRF (private key zeroized)";
        } catch (err) {
          $("w3-status").textContent = `PRF error: ${err.message || err}`;
        }
      });
    }
    const btnW3LoadProbe = $("btn-w3-load-probe");
    if (btnW3LoadProbe) {
      btnW3LoadProbe.addEventListener("click", () => {
        $("w3-context").value = "pointer";
        $("w3-payload-hex").value = W3_GATE1_PROBE_HEX;
        $("w3-status").textContent = "Loaded Gate W3-1 challenge probe (context=:pointer)";
      });
    }
    const btnW3Sign = $("btn-w3-sign-proof");
    if (btnW3Sign) {
      btnW3Sign.addEventListener("click", async () => {
        const b = getBrowser();
        if (!b || typeof b.signPrfMldsa65Proof !== "function") {
          $("w3-status").textContent = "signPrfMldsa65Proof unavailable in bundle";
          return;
        }
        const payloadHex = String($("w3-payload-hex").value || "").trim();
        const context = String($("w3-context").value || "pointer").trim();
        if (!payloadHex) {
          $("w3-status").textContent = "Payload hex required";
          return;
        }
        $("w3-status").textContent = "Touch YubiKey to sign 0x03 ML-DSA-65 proof...";
        try {
          const res = await b.signPrfMldsa65Proof({ payloadHex, context });
          if (!res || !res.ok) {
            $("w3-status").textContent = `Sign failed: ${(res && res.error) || "unknown"}`;
            return;
          }
          $("w3-principal-id").textContent = String(res.principalId || "--");
          $("w3-proof-out").value = String(res.proofEdn || "");
          $("w3-status").textContent = `Signed & locally verified (${res.context}) — private key zeroized`;
        } catch (err) {
          $("w3-status").textContent = `Sign error: ${err.message || err}`;
        }
      });
    }
    const btnW3Copy = $("btn-w3-copy-proof");
    if (btnW3Copy) {
      btnW3Copy.addEventListener("click", async () => {
        const txt = String($("w3-proof-out").value || "").trim();
        if (!txt) return;
        try {
          await navigator.clipboard.writeText(txt);
          $("w3-status").textContent = "Copied 0x03 ML-DSA-65 proof EDN to clipboard";
        } catch (_) {
          $("w3-status").textContent = "Select & copy the Proof EDN box manually";
        }
      });
    }
  }

  async function boot() {
    wireDomHandlers();
    const api = getApi();
    const b = getBrowser();
    if (b && typeof b.initNode === "function") {
      try { b.initNode(getBootOpts()); } catch (_) {}
    }
    if (b && typeof b.initAnchor === "function") {
      try { b.initAnchor(); } catch (_) {}
    }
    if (b && typeof b.loadStateFromIndexedDB === "function") {
      try {
        await Promise.resolve(b.loadStateFromIndexedDB());
      } catch (_) {}
    }
    await syncTeamSubnets(api);
    if (api && typeof api.onEvent === "function") {
      api.onEvent((ev) => ingestInboundEvent(ev));
    }
    if (api && typeof api.onStateChange === "function") {
      api.onStateChange(() => { refreshAll().catch(() => {}); });
    }
    await refreshAll();
    updateReportPreview(true);
    setInterval(() => { refreshAll().catch(() => {}); }, 5000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => { boot().catch(() => {}); });
  } else {
    boot().catch(() => {});
  }
})();
