/* BitEcho Statusz Telemetry Dashboard — Zero-CDN, Strict-CSP Network-Hosted App
 * Transport: Read-only MCP bridge (iframe postMessage -> BroadcastChannel("bitecho-mcp-v1") -> direct HTTPS /statusz fallback).
 * Security: Zero private keys, zero eval/innerHTML, safe DOM textContent construction only.
 */
(function () {
  "use strict";

  const MCP_CHANNEL_NAME = "bitecho-mcp-v1";
  const FLEET_NODES = [
    { id: "ns1", url: "https://ns1.bitecho.org/statusz" },
    { id: "ns2", url: "https://ns2.bitecho.org/statusz" },
    { id: "ns3", url: "https://ns3.bitecho.org/statusz" }
  ];
  const LAG_WARN_MS = 500;
  const CLOSE_WAIT_WARN = 50;
  const EPOCH_SPREAD_WARN = 3;

  const state = {
    nodes: [],
    localNode: null,
    localTransport: null,
    expandedNodes: new Set(),
    pollTimer: null
  };

  function randomHexId(prefix) {
    const bytes = new Uint8Array(8);
    if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
      crypto.getRandomValues(bytes);
    } else {
      throw new Error("crypto.getRandomValues unavailable");
    }
    let hex = "";
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return prefix + "-" + hex;
  }

  function resolveTargetOrigin() {
    if (typeof document !== "undefined" && document.referrer) {
      try {
        const u = new URL(document.referrer);
        if (u.protocol === "https:" || u.protocol === "http:") {
          return u.origin;
        }
      } catch (_) {}
    }
    if (typeof window !== "undefined" && window.location && window.location.origin && window.location.origin !== "null") {
      return window.location.origin;
    }
    return "https://bitecho.org";
  }

  function allowedParentOrigin(origin) {
    if (!origin || origin === "null") return false;
    if (typeof window !== "undefined" && window.location && origin === window.location.origin) {
      return true;
    }
    if (origin === "https://bitecho.org" || /^https:\/\/ns[1-3]\.bitecho\.org$/.test(origin)) {
      return true;
    }
    if (/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?$/.test(origin)) {
      return true;
    }
    return false;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtMiB(bytes) {
    if (typeof bytes !== "number" || !Number.isFinite(bytes)) return "--";
    return (bytes / (1024 * 1024)).toFixed(1) + " MiB";
  }

  function fmtPct(pct) {
    if (typeof pct !== "number" || !Number.isFinite(pct)) return "--";
    return pct.toFixed(1) + "%";
  }

  function shortId(s) {
    if (typeof s !== "string" || !s) return "--";
    if (s.length <= 20) return s;
    return s.slice(0, 10) + "..." + s.slice(-8);
  }

  function makeCtlStatusRpc(reqId) {
    return {
      jsonrpc: "2.0",
      id: reqId,
      method: "tools/call",
      params: {
        name: "bitecho_ctl",
        arguments: {
          cmd: "status"
        }
      }
    };
  }

  function makeCtlStatuszRpc(peer) {
    return function (reqId) {
      return {
        jsonrpc: "2.0",
        id: reqId,
        method: "tools/call",
        params: {
          name: "bitecho_ctl",
          arguments: {
            cmd: "statusz",
            peer: peer
          }
        }
      };
    };
  }

  function extractJsonFromMcpResponse(resp) {
    if (!resp || resp.error) return null;
    const res = resp.result || resp;
    if (res.isError) return null;
    if (res.structuredContent && typeof res.structuredContent === "object") {
      return res.structuredContent;
    }
    if (typeof res.ok === "boolean") {
      return res;
    }
    if (Array.isArray(res.content)) {
      for (const part of res.content) {
        if (part && typeof part.text === "string") {
          try {
            const parsed = JSON.parse(part.text);
            if (parsed && typeof parsed === "object") return parsed;
          } catch (_) {}
        }
      }
    }
    return null;
  }

  function requestViaIframeBridge(timeoutMs, rpcBuilder, transportLabel) {
    return new Promise(function (resolve) {
      if (typeof window === "undefined" || !window.parent || window.parent === window) {
        resolve(null);
        return;
      }
      const reqId = randomHexId("statusz-iframe");
      const targetOrigin = resolveTargetOrigin();
      let done = false;
      const timer = setTimeout(function () {
        if (!done) {
          done = true;
          window.removeEventListener("message", onMsg);
          resolve(null);
        }
      }, timeoutMs);

      function onMsg(ev) {
        if (!ev || ev.source !== window.parent || !allowedParentOrigin(ev.origin)) return;
        const raw = ev.data;
        const msg = raw && raw.channel === MCP_CHANNEL_NAME && raw.payload ? raw.payload : raw;
        if (!msg || msg.id !== reqId) return;
        done = true;
        clearTimeout(timer);
        window.removeEventListener("message", onMsg);
        const data = extractJsonFromMcpResponse(msg);
        resolve(data ? { transport: transportLabel || "MCP iframe", data: data } : null);
      }

      window.addEventListener("message", onMsg);
      try {
        window.parent.postMessage({ channel: MCP_CHANNEL_NAME, payload: rpcBuilder(reqId) }, targetOrigin);
      } catch (_) {
        clearTimeout(timer);
        window.removeEventListener("message", onMsg);
        resolve(null);
      }
    });
  }

  function requestViaBroadcastChannel(timeoutMs, rpcBuilder, transportLabel) {
    return new Promise(function (resolve) {
      if (typeof BroadcastChannel === "undefined") {
        resolve(null);
        return;
      }
      const reqId = randomHexId("statusz-bc");
      const replyChannel = MCP_CHANNEL_NAME + "/reply/" + reqId;
      let bc;
      let replyBc = null;
      try {
        bc = new BroadcastChannel(MCP_CHANNEL_NAME);
      } catch (_) {
        resolve(null);
        return;
      }
      try {
        replyBc = new BroadcastChannel(replyChannel);
      } catch (_) {
        replyBc = null;
      }
      let done = false;
      function closeAll() {
        try { bc.close(); } catch (_) {}
        if (replyBc) { try { replyBc.close(); } catch (_) {} }
      }
      const timer = setTimeout(function () {
        if (!done) {
          done = true;
          closeAll();
          resolve(null);
        }
      }, timeoutMs);

      function onReplyMsg(ev) {
        if (done) return;
        const raw = ev && ev.data;
        const msg = raw && raw.channel === MCP_CHANNEL_NAME && raw.payload ? raw.payload : raw;
        if (!msg || msg.id !== reqId) return;
        done = true;
        clearTimeout(timer);
        closeAll();
        const data = extractJsonFromMcpResponse(msg);
        resolve(data ? { transport: transportLabel || "MCP BroadcastChannel", data: data } : null);
      }

      bc.onmessage = onReplyMsg;
      if (replyBc) replyBc.onmessage = onReplyMsg;

      bc.postMessage({
        channel: MCP_CHANNEL_NAME,
        reply_channel: replyChannel,
        payload: rpcBuilder(reqId)
      });
    });
  }

  async function requestMcpTool(rpcBuilder, timeoutMs) {
    const iframeRes = await requestViaIframeBridge(timeoutMs, rpcBuilder, "MCP iframe");
    if (iframeRes && iframeRes.data) return iframeRes;
    const bcRes = await requestViaBroadcastChannel(timeoutMs, rpcBuilder, "MCP BroadcastChannel");
    if (bcRes && bcRes.data) return bcRes;
    return null;
  }

  async function fetchDirectStatusz(node) {
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(function () { ctrl.abort(); }, 6000) : null;
    try {
      const resp = await fetch(node.url, {
        cache: "no-store",
        signal: ctrl ? ctrl.signal : undefined
      });
      if (!resp.ok) {
        return { ok: false, nodeId: node.id, transport: "direct-https", error: "HTTP " + resp.status };
      }
      const json = await resp.json();
      return { ok: true, nodeId: node.id, transport: "direct-https", fallback: false, statusz: json };
    } catch (err) {
      return { ok: false, nodeId: node.id, transport: "direct-https", error: err && err.message ? err.message : "fetch failed" };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  function normalizeNodeRecord(nodeId, raw) {
    if (!raw || typeof raw !== "object") {
      return { nodeId: nodeId, online: false, error: "empty telemetry", transport: "none" };
    }
    const payload = raw.statusz && typeof raw.statusz === "object" ? raw.statusz : raw;
    const ok = raw.ok !== false && payload.ok !== false && !raw.error && !payload.error &&
      (payload.epoch !== undefined || payload.finalized_epoch !== undefined || Boolean(payload.role));
    const mem = payload.memory || {};
    const offheap = payload.off_heap_attribution || {};
    const lat = payload.latency || {};
    const lag = lat.event_loop_lag_ms || {};
    const snap = lat.snapshot_encode_ms || {};
    const os = payload.os || {};
    const cpu = os.cpu || {};
    const sockets = os.sockets || {};
    const thresh = os.thresholds || {};
    const sec = payload.security_flags || {};
    const def = payload.defense || {};
    const p2 = def.phase2 || {};
    const pt = payload.passthrough || {};
    const st = payload.storage || {};
    const diagRt = (payload.diagnostics && payload.diagnostics.runtime && payload.diagnostics.runtime["diagnostics-counts"]) || {};
    const activeFlags = Object.keys(thresh).filter(function (k) { return thresh[k] === true; });

    const rawEpoch = payload.finalized_epoch !== undefined ? payload.finalized_epoch : payload.epoch;
    return {
      nodeId: String(payload.node_id || nodeId),
      online: Boolean(ok),
      role: payload.role ? String(payload.role) : "--",
      leader: payload.leader ? String(payload.leader) : "--",
      term: typeof payload.term === "number" ? payload.term : null,
      epoch: typeof rawEpoch === "number" ? rawEpoch : null,
      healthyPeers: typeof payload.healthy === "number" ? payload.healthy : null,
      version: payload.version ? String(payload.version) : "--",
      runtime: payload.runtime ? String(payload.runtime) : "--",
      transport: String(raw.transport || payload.transport || "http"),
      fallback: Boolean(raw.fallback || payload.fallback),
      fallbackCause: raw.fallback_cause || payload.fallback_cause || null,
      error: ok ? null : String(raw.error || payload.error || "offline"),
      rssBytes: Number(mem["rss-bytes"] || mem.rss_bytes || 0),
      heapUsedBytes: Number(mem["heap-used-bytes"] || mem.heap_used_bytes || 0),
      unattrAbPct: Number(offheap.unattributed_ab_pct || 0),
      lagLastMs: Number(lag.last || 0),
      lagP95Ms: Number(lag.p95 || 0),
      lagMaxMs: Number(lag.max || 0),
      snapP95Ms: Number(snap.p95 || 0),
      cpuUsagePct: Number(cpu.usage_pct || 0),
      cpuStealPct: Number(cpu.steal_pct || 0),
      closeWait: Number(sockets.close_wait || 0),
      established: Number(sockets.established || 0),
      openFds: Number(os.open_fds || 0),
      fdLimit: Number(os.fd_limit_soft || 0),
      agentConns: Number(offheap.agent_conns_count || 0),
      passthroughPairs: Number(pt.active_pairs !== undefined ? pt.active_pairs : (offheap.passthrough_active_pairs || 0)),
      egressBytes: Number(payload.egress_bytes || 0),
      pointerCount: Number(payload.pointer_count || 0),
      cacheEntries: Number(st.cache_entries || 0),
      sigAlg: sec.sig_alg ? String(sec.sig_alg) : "--",
      requirePqc: Boolean(sec.require_pqc),
      qcReady: Boolean(sec.validator_pqc_qc_ready),
      pressureState: def.pressure_state ? String(def.pressure_state) : "--",
      activeBans: Number(def.active_bans || 0),
      preAuthChallenged: Number(p2.pre_auth_challenged || 0),
      thresholdFlags: activeFlags,
      diagCounts: diagRt
    };
  }

  function renderDashboard() {
    const nodes = state.nodes;
    const onlineNodes = nodes.filter(function (n) { return n.online; });
    const epochs = onlineNodes.map(function (n) { return n.epoch; }).filter(function (e) { return typeof e === "number"; });
    const maxEpoch = epochs.length > 0 ? Math.max.apply(null, epochs) : null;
    const minEpoch = epochs.length > 0 ? Math.min.apply(null, epochs) : null;
    const spread = epochs.length >= 2 ? maxEpoch - minEpoch : null;
    const quorumOk = onlineNodes.length >= 2 && spread !== null && spread <= EPOCH_SPREAD_WARN;
    const leaderNode = onlineNodes.find(function (n) { return n.role === "leader"; }) || onlineNodes[0] || null;

    const peakLagP95 = onlineNodes.reduce(function (m, n) { return Math.max(m, n.lagP95Ms); }, 0);
    const peakLagMax = onlineNodes.reduce(function (m, n) { return Math.max(m, n.lagMaxMs); }, 0);
    const totalCloseWait = onlineNodes.reduce(function (s, n) { return s + n.closeWait; }, 0);
    const totalEstab = onlineNodes.reduce(function (s, n) { return s + n.established; }, 0);
    const totalFds = onlineNodes.reduce(function (s, n) { return s + n.openFds; }, 0);
    const totalConns = onlineNodes.reduce(function (s, n) { return s + n.agentConns; }, 0);
    const totalPt = onlineNodes.reduce(function (s, n) { return s + n.passthroughPairs; }, 0);
    const qcCount = onlineNodes.filter(function (n) { return n.qcReady; }).length;
    const pressureList = Array.from(new Set(onlineNodes.map(function (n) { return n.pressureState; })));

    document.getElementById("kpi-epoch").textContent = maxEpoch !== null ? String(maxEpoch) : "--";
    document.getElementById("kpi-epoch-sub").textContent =
      "spread " + (spread !== null ? spread : "--") + " · leader " + (leaderNode ? leaderNode.nodeId : "--");

    const onlineEl = document.getElementById("kpi-online");
    onlineEl.textContent = onlineNodes.length + " / " + nodes.length;
    onlineEl.className = "kpi-value " + (quorumOk ? "accent-green" : "accent-red");
    document.getElementById("kpi-online-sub").textContent =
      onlineNodes.length === nodes.length && nodes.length > 0
        ? "all relays responsive"
        : (Math.max(0, nodes.length - onlineNodes.length) + " unreachable");

    const lagEl = document.getElementById("kpi-lag");
    lagEl.textContent = onlineNodes.length > 0 ? (peakLagP95 + " ms") : "-- ms";
    lagEl.className = "kpi-value " + (onlineNodes.length === 0 ? "accent-red" : (peakLagP95 > LAG_WARN_MS ? "accent-amber" : "accent-green"));
    document.getElementById("kpi-lag-sub").textContent = "peak max " + (onlineNodes.length > 0 ? peakLagMax : "--") + " ms";

    const cwEl = document.getElementById("kpi-close-wait");
    cwEl.textContent = onlineNodes.length > 0 ? String(totalCloseWait) : "--";
    cwEl.className = "kpi-value " + (onlineNodes.length === 0 ? "accent-red" : (totalCloseWait > CLOSE_WAIT_WARN ? "accent-amber" : "accent-green"));
    document.getElementById("kpi-sockets-sub").textContent = "estab " + totalEstab + " · fds " + totalFds;

    document.getElementById("kpi-conns").textContent = onlineNodes.length > 0 ? String(totalConns) : "--";
    document.getElementById("kpi-conns-sub").textContent = "passthrough pairs: " + totalPt;

    document.getElementById("kpi-pqc").textContent = onlineNodes.length > 0 ? (qcCount + "/" + onlineNodes.length + " QC") : "--";
    document.getElementById("kpi-defense-sub").textContent = "pressure: " + (pressureList.join("/") || "--");

    const quorumBadge = document.getElementById("fleet-quorum-badge");
    if (quorumOk) {
      quorumBadge.className = "badge badge-green";
      quorumBadge.textContent = "Quorum Healthy (" + onlineNodes.length + "/" + nodes.length + ")";
    } else {
      quorumBadge.className = "badge badge-red";
      quorumBadge.textContent = "Quorum Degraded (" + onlineNodes.length + "/" + nodes.length + ")";
    }

    const alerts = [];
    const offline = nodes.filter(function (n) { return !n.online; });
    if (offline.length > 0) {
      alerts.push("Offline nodes: " + offline.map(function (n) { return n.nodeId; }).join(", "));
    }
    if (spread !== null && spread > EPOCH_SPREAD_WARN) {
      alerts.push("Epoch spread " + spread + " exceeds " + EPOCH_SPREAD_WARN);
    }
    if (peakLagP95 > LAG_WARN_MS) {
      alerts.push("Peak event-loop p95 lag " + peakLagP95 + " ms exceeds " + LAG_WARN_MS + " ms");
    }
    if (totalCloseWait > CLOSE_WAIT_WARN) {
      alerts.push("CLOSE_WAIT sockets " + totalCloseWait + " exceeds " + CLOSE_WAIT_WARN);
    }
    const alertBanner = document.getElementById("alert-banner");
    if (alerts.length > 0) {
      alertBanner.textContent = "Telemetry warnings: " + alerts.join(" | ");
      alertBanner.classList.remove("hidden");
    } else {
      alertBanner.classList.add("hidden");
    }

    renderFleetTable(nodes, maxEpoch);
    renderLocalNode();
  }

  function renderFleetTable(nodes, maxEpoch) {
    const tbody = document.getElementById("fleet-tbody");
    clearEl(tbody);

    for (const n of nodes) {
      const tr = el("tr", "node-row");
      tr.addEventListener("click", function () {
        if (state.expandedNodes.has(n.nodeId)) {
          state.expandedNodes.delete(n.nodeId);
        } else {
          state.expandedNodes.add(n.nodeId);
        }
        renderFleetTable(state.nodes, maxEpoch);
      });

      const tdNode = el("td");
      tdNode.appendChild(el("div", "node-name mono", n.nodeId));
      tdNode.appendChild(el("div", "node-sub", n.online ? ("v" + n.version + " · " + n.runtime) : ("ERR: " + n.error)));
      tr.appendChild(tdNode);

      const tdRole = el("td");
      const roleWrap = el("div", "stack-badges");
      roleWrap.appendChild(el("span", "badge " + (n.role === "leader" ? "badge-blue" : "badge-muted"), n.role));
      const trBadgeCls = n.transport === "wire" ? "badge-green" : "badge-muted";
      const trLabel = n.transport === "wire" ? "wire" : (n.fallback ? "http fallback" : n.transport);
      roleWrap.appendChild(el("span", "badge " + trBadgeCls, trLabel));
      tdRole.appendChild(roleWrap);
      tr.appendChild(tdRole);

      const tdEpoch = el("td", "mono");
      if (n.online && n.epoch !== null) {
        const delta = maxEpoch !== null ? maxEpoch - n.epoch : 0;
        tdEpoch.textContent = n.epoch + (delta > 0 ? " (-" + delta + ")" : " (head)");
      } else {
        tdEpoch.textContent = "--";
      }
      tr.appendChild(tdEpoch);

      const tdLag = el("td", "mono");
      tdLag.textContent = n.online ? (n.lagLastMs + " / " + n.lagP95Ms + " / " + n.lagMaxMs + " ms") : "--";
      tr.appendChild(tdLag);

      tr.appendChild(el("td", "mono", n.online ? (n.snapP95Ms + " ms") : "--"));
      tr.appendChild(el("td", "mono", n.online ? (fmtMiB(n.rssBytes) + " / " + fmtMiB(n.heapUsedBytes) + " / " + fmtPct(n.unattrAbPct)) : "--"));
      tr.appendChild(el("td", "mono", n.online ? (fmtPct(n.cpuUsagePct) + " / " + fmtPct(n.cpuStealPct)) : "--"));
      tr.appendChild(el("td", "mono", n.online ? (n.closeWait + " / " + n.established + " / " + n.openFds) : "--"));
      tr.appendChild(el("td", "mono", n.online ? (n.agentConns + " / " + n.passthroughPairs) : "--"));

      const tdSec = el("td");
      const secWrap = el("div", "stack-badges");
      secWrap.appendChild(el("span", "badge " + (n.qcReady ? "badge-green" : "badge-amber"), n.online ? (n.sigAlg + (n.qcReady ? " QC" : "")) : "offline"));
      if (n.online) {
        secWrap.appendChild(el("span", "badge badge-muted", n.pressureState));
      }
      tdSec.appendChild(secWrap);
      tr.appendChild(tdSec);

      tbody.appendChild(tr);

      if (state.expandedNodes.has(n.nodeId)) {
        const dtr = el("tr", "detail-row");
        const dtd = el("td");
        dtd.colSpan = 10;
        const grid = el("div", "detail-grid");

        const c1 = el("div");
        c1.appendChild(el("div", "detail-label", "Network & Storage"));
        c1.appendChild(el("pre", "detail-pre",
          "term: " + (n.term !== null ? n.term : "--") +
          "\nhealthy_peers: " + (n.healthyPeers !== null ? n.healthyPeers : "--") +
          "\negress_bytes: " + fmtMiB(n.egressBytes) +
          "\npointers: " + n.pointerCount +
          "\ncache_entries: " + n.cacheEntries +
          "\nactive_bans: " + n.activeBans +
          "\npre_auth_challenged: " + n.preAuthChallenged));
        grid.appendChild(c1);

        const c2 = el("div");
        c2.appendChild(el("div", "detail-label", "Threshold Flags"));
        c2.appendChild(el("pre", "detail-pre", n.thresholdFlags.length > 0 ? n.thresholdFlags.join("\n") : "None active (nominal)"));
        grid.appendChild(c2);

        const c3 = el("div");
        c3.appendChild(el("div", "detail-label", "Runtime Diagnostic Counters"));
        const diagLines = Object.keys(n.diagCounts).sort().map(function (k) {
          return k + ": " + n.diagCounts[k];
        });
        c3.appendChild(el("pre", "detail-pre", diagLines.length > 0 ? diagLines.join("\n") : "None"));
        grid.appendChild(c3);

        dtd.appendChild(grid);
        dtr.appendChild(dtd);
        tbody.appendChild(dtr);
      }
    }
  }

  function addKvRow(container, k, v) {
    const row = el("div", "kv-row");
    row.appendChild(el("span", "kv-key", k));
    row.appendChild(el("span", "kv-val", v));
    container.appendChild(row);
  }

  function renderLocalNode() {
    const emptyEl = document.getElementById("local-node-empty");
    const gridEl = document.getElementById("local-node-grid");
    const diagsWrap = document.getElementById("local-diags-wrap");
    const badge = document.getElementById("local-node-badge");

    const st = state.localNode;
    if (!st || typeof st !== "object") {
      badge.className = "badge badge-muted";
      badge.textContent = "No MCP Light Node";
      emptyEl.textContent =
        "No active browser light-node MCP host detected — showing live fleet /statusz via direct HTTPS. Open Hive Chat (/app/) in another tab or embed via launchApp for local light-node metrics + WebRTC wire /statusz.";
      emptyEl.classList.remove("hidden");
      gridEl.classList.add("hidden");
      diagsWrap.classList.add("hidden");
      return;
    }

    emptyEl.classList.add("hidden");
    gridEl.classList.remove("hidden");
    badge.className = st.connected ? "badge badge-green" : "badge badge-amber";
    badge.textContent = (st.connected ? "Connected" : "Disconnected") + " · " + (state.localTransport || "MCP");

    const idEl = document.getElementById("local-identity");
    clearEl(idEl);
    const sec = st.security_flags || {};
    addKvRow(idEl, "pubkey", shortId(st.pubkey));
    addKvRow(idEl, "principal", shortId(sec.principal_id));
    addKvRow(idEl, "version", (st.version || "--") + " (" + (st.runtime || "--") + ")");
    addKvRow(idEl, "sig_alg", (sec.sig_alg || "--") + (sec.require_pqc ? " (require_pqc)" : ""));
    addKvRow(idEl, "phase", String(st.phase || "--"));

    const chainEl = document.getElementById("local-chain");
    clearEl(chainEl);
    const acct = st.account || {};
    const peers = st.peers || {};
    const sync = st.sync || {};
    addKvRow(chainEl, "finalized_epoch", String(st.finalized_epoch !== undefined ? st.finalized_epoch : (sync.finalized_epoch || "--")));
    addKvRow(chainEl, "sync_stalled", String(Boolean(sync.stalled || st.stalled)));
    addKvRow(chainEl, "balance / seq", (acct.balance !== undefined ? acct.balance : "--") + " ECH (seq " + (acct.seq !== undefined ? acct.seq : "--") + ")");
    addKvRow(chainEl, "peers (open/p2p)", (peers.open_count || 0) + " / " + (peers.p2p_open_count || 0));
    addKvRow(chainEl, "sessions_open", String(peers.session_open_count || 0));

    const perfEl = document.getElementById("local-perf");
    clearEl(perfEl);
    const mem = st.memory || {};
    const lat = st.latency || {};
    const sto = st.storage || {};
    const offheap = st.off_heap_attribution || {};
    addKvRow(perfEl, "rss / heap", fmtMiB(mem.rss_bytes || mem["rss-bytes"]) + " / " + fmtMiB(mem.heap_used_bytes || mem["heap-used-bytes"]));
    addKvRow(perfEl, "unattr_ab_pct", fmtPct(Number(offheap.unattributed_ab_pct || 0)));
    addKvRow(perfEl, "lag p95 / ctl p95", ((lat.event_loop_lag_ms && lat.event_loop_lag_ms.p95) || 0) + " ms / " + ((lat.ctl_latency_ms && lat.ctl_latency_ms.p95) || 0) + " ms");
    addKvRow(perfEl, "cache entries", (sto.cache_entries || 0) + " (" + fmtMiB(sto.cache_bytes || 0) + ")");

    const subsEl = document.getElementById("local-subnets");
    clearEl(subsEl);
    const subs = Array.isArray(st.subscribed_subnets) ? st.subscribed_subnets : [];
    for (const s of subs) {
      subsEl.appendChild(el("span", "chip", s));
    }
    if (subs.length === 0) {
      subsEl.appendChild(el("span", "chip", "none"));
    }

    const diagsEl = document.getElementById("local-diags");
    clearEl(diagsEl);
    const rawDiags = st.diagnostics && typeof st.diagnostics === "object" ? st.diagnostics : {};
    const entries = Object.keys(rawDiags)
      .filter(function (k) { return typeof rawDiags[k] === "number" && rawDiags[k] > 0; })
      .sort(function (a, b) { return rawDiags[b] - rawDiags[a]; })
      .slice(0, 12);
    if (entries.length > 0) {
      for (const k of entries) {
        diagsEl.appendChild(el("span", "chip", k + ": " + rawDiags[k]));
      }
      diagsWrap.classList.remove("hidden");
    } else {
      diagsWrap.classList.add("hidden");
    }
  }

  async function loadTelemetry() {
    const errBanner = document.getElementById("error-banner");
    errBanner.classList.add("hidden");
    const tBadge = document.getElementById("transport-badge");
    tBadge.className = "badge badge-muted";
    tBadge.textContent = "Polling...";

    try {
      const inIframe = typeof window !== "undefined" && window.parent && window.parent !== window;
      const statusRes = await requestMcpTool(makeCtlStatusRpc, 900);
      const hasMcp = Boolean(statusRes && statusRes.data && statusRes.data.ok !== false);
      state.localNode = hasMcp ? statusRes.data : null;
      state.localTransport = hasMcp ? statusRes.transport : null;

      // Security gate (fail closed): never bypass an active MCP host (or embedded sandbox iframe)
      // with unauthenticated direct browser HTTP calls. Direct /statusz fetch runs only in standalone top-level tabs.
      const nodeResults = await Promise.all(
        FLEET_NODES.map(async function (node) {
          if (hasMcp || inIframe) {
            const mcpStz = await requestMcpTool(makeCtlStatuszRpc(node.id), 4500);
            if (mcpStz && mcpStz.data) {
              return normalizeNodeRecord(node.id, mcpStz.data);
            }
            return normalizeNodeRecord(node.id, {
              ok: false,
              transport: "mcp-bridge",
              error: hasMcp ? "mcp-statusz-timeout" : "mcp-bridge-unavailable"
            });
          }
          const direct = await fetchDirectStatusz(node);
          return normalizeNodeRecord(node.id, direct);
        })
      );

      state.nodes = nodeResults;
      const anyWire = nodeResults.some(function (n) { return n.online && n.transport === "wire"; });
      if (anyWire) {
        tBadge.className = "badge badge-green";
        tBadge.textContent = "MCP + Wire RPC";
      } else if (hasMcp) {
        tBadge.className = "badge badge-blue";
        tBadge.textContent = state.localTransport + " + Bridge";
      } else if (inIframe) {
        tBadge.className = "badge badge-red";
        tBadge.textContent = "MCP Bridge Offline";
      } else {
        tBadge.className = "badge badge-muted";
        tBadge.textContent = "Standalone HTTPS (unauth)";
      }

      document.getElementById("updated-meta").textContent = "Updated " + new Date().toLocaleTimeString();
      renderDashboard();
    } catch (err) {
      tBadge.className = "badge badge-red";
      tBadge.textContent = "Error";
      errBanner.textContent = "Telemetry poll failed: " + (err && err.message ? err.message : String(err));
      errBanner.classList.remove("hidden");
    }
  }

  function resetPollTimer() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    const sel = document.getElementById("poll-interval");
    const ms = sel ? Number(sel.value) : 0;
    if (ms > 0) {
      state.pollTimer = setInterval(loadTelemetry, ms);
    }
  }

  document.getElementById("refresh-btn").addEventListener("click", loadTelemetry);
  document.getElementById("poll-interval").addEventListener("change", resetPollTimer);

  loadTelemetry();
  resetPollTimer();
})();
