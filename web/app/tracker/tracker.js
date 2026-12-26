/* BitEcho Tracker Dashboard — Zero-CDN, Strict-CSP Network-Hosted App
 * Transport: Read-only MCP bridge (iframe postMessage -> BroadcastChannel("bitecho-mcp-v1") -> standalone pointer/blob fetch).
 * Security: Zero private keys, zero eval/innerHTML, safe DOM textContent construction only.
 */
(function () {
  "use strict";

  const MCP_CHANNEL_NAME = "bitecho-mcp-v1";
  const TRACKER_SUBNET = "bitecho.org/dev";
  const TRACKER_PATH = "plans/tracker.edn";
  const TERMINAL_STATES = new Set(["closed", "superseded", "tabled"]);
  const ACTIVE_STATES = new Set(["implementing", "verifying", "in-progress"]);
  const PRIORITY_RANK = { p0: 0, p1: 1, p2: 2, p3: 3 };
  const MS_PER_DAY = 86400000;
  const MAX_EDN_BYTES = 2 * 1024 * 1024;
  const MAX_EDN_DEPTH = 64;

  // --- Pure EDN Parser (bounded size & nesting depth; handles maps, vectors, lists, sets, keywords, strings, numbers, comments) ---
  function parseEdn(input) {
    const src = String(input || "");
    if (src.length > MAX_EDN_BYTES) {
      throw new Error("EDN input exceeds max size (" + MAX_EDN_BYTES + " bytes)");
    }
    const len = src.length;
    let i = 0;
    let depth = 0;

    function enterContainer() {
      depth++;
      if (depth > MAX_EDN_DEPTH) {
        throw new Error("EDN nesting depth exceeds max (" + MAX_EDN_DEPTH + ")");
      }
    }

    function leaveContainer() {
      depth--;
    }

    function skipWs() {
      while (i < len) {
        const ch = src[i];
        if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === ",") {
          i++;
        } else if (ch === ";") {
          while (i < len && src[i] !== "\n") i++;
        } else {
          break;
        }
      }
    }

    function readString() {
      i++; // skip opening "
      let out = "";
      while (i < len) {
        const ch = src[i++];
        if (ch === "\"") return out;
        if (ch === "\\") {
          const esc = src[i++];
          if (esc === "n") out += "\n";
          else if (esc === "r") out += "\r";
          else if (esc === "t") out += "\t";
          else if (esc === "\"") out += "\"";
          else if (esc === "\\") out += "\\";
          else if (esc === "u") {
            const hex = src.slice(i, i + 4);
            out += String.fromCharCode(parseInt(hex, 16));
            i += 4;
          } else {
            out += esc;
          }
        } else {
          out += ch;
        }
      }
      throw new Error("Unterminated EDN string");
    }

    function isDelim(ch) {
      return !ch || ch === " " || ch === "\t" || ch === "\n" || ch === "\r" ||
        ch === "," || ch === "]" || ch === "}" || ch === ")" ||
        ch === "[" || ch === "{" || ch === "(" || ch === "\"" || ch === ";";
    }

    function readToken() {
      const start = i;
      while (i < len && !isDelim(src[i])) i++;
      return src.slice(start, i);
    }

    function readCollection(closeChar) {
      enterContainer();
      const arr = [];
      i++; // skip opener
      while (true) {
        skipWs();
        if (i >= len) throw new Error("Unterminated collection expecting " + closeChar);
        if (src[i] === closeChar) {
          i++;
          leaveContainer();
          return arr;
        }
        const val = readForm();
        if (val !== DISCARD) arr.push(val);
      }
    }

    function readMap() {
      enterContainer();
      const obj = Object.create(null);
      i++; // skip {
      while (true) {
        skipWs();
        if (i >= len) throw new Error("Unterminated EDN map");
        if (src[i] === "}") {
          i++;
          leaveContainer();
          return obj;
        }
        const k = readForm();
        if (k === DISCARD) continue;
        skipWs();
        const v = readForm();
        const keyStr = typeof k === "string" ? k : String(k);
        obj[keyStr] = v === DISCARD ? null : v;
      }
    }

    const DISCARD = Symbol("discard");

    function readForm() {
      skipWs();
      if (i >= len) return undefined;
      const ch = src[i];
      if (ch === "\"") return readString();
      if (ch === "[") return readCollection("]");
      if (ch === "(") return readCollection(")");
      if (ch === "{") return readMap();
      if (ch === "#") {
        i++;
        if (src[i] === "{") {
          return readCollection("}");
        }
        if (src[i] === "_") {
          i++;
          readForm(); // discard next form
          return DISCARD;
        }
        // Tagged literal (e.g. #inst "...") -> return underlying value
        readToken();
        skipWs();
        return readForm();
      }
      if (ch === "\\") {
        i++;
        const tok = readToken();
        return tok || src[i++];
      }
      const tok = readToken();
      if (tok === "nil") return null;
      if (tok === "true") return true;
      if (tok === "false") return false;
      if (tok[0] === ":") return tok.slice(1);
      if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?[MN]?$/.test(tok)) {
        return Number(tok.replace(/[MN]$/, ""));
      }
      return tok;
    }

    const result = readForm();
    return result === DISCARD ? null : result;
  }

  // --- Pure Stats Computation (mirrors bitecho.index.tracker-dashboard) ---
  function itemClosedMs(item) {
    if (!item || item.state !== "closed") return null;
    const st = item["stage-ts"];
    if (st && typeof st.closed === "number") return st.closed;
    return typeof item["last-ts-ms"] === "number" ? item["last-ts-ms"] : null;
  }

  function isTerminal(item) {
    return Boolean(item && TERMINAL_STATES.has(item.state));
  }

  function isBlocked(item) {
    if (!item || isTerminal(item)) return false;
    const deps = Array.isArray(item["blocked-by"]) ? item["blocked-by"] : [];
    return deps.length > 0 || item.state === "blocked";
  }

  function waitingList(item) {
    return Array.isArray(item && item["waiting-on"]) ? item["waiting-on"] : [];
  }

  function sortItems(items) {
    return items.slice().sort(function (a, b) {
      const pa = Object.prototype.hasOwnProperty.call(PRIORITY_RANK, a.priority) ? PRIORITY_RANK[a.priority] : 9;
      const pb = Object.prototype.hasOwnProperty.call(PRIORITY_RANK, b.priority) ? PRIORITY_RANK[b.priority] : 9;
      if (pa !== pb) return pa - pb;
      return String(a["item-id"] || "").localeCompare(String(b["item-id"] || ""));
    });
  }

  function freqMap(arr) {
    const m = Object.create(null);
    for (const v of arr) {
      const k = v ? String(v) : "unassigned";
      m[k] = (m[k] || 0) + 1;
    }
    return m;
  }

  function computeStats(snapshot, nowMs) {
    if (!snapshot || snapshot.schema !== "bitecho/tracker-v1" || !Array.isArray(snapshot.items)) {
      return { ok: false, error: "Invalid tracker snapshot schema" };
    }
    const items = snapshot.items;
    const effNow = typeof nowMs === "number" ? nowMs : (snapshot["updated-at-ms"] || Date.now());
    const dayEnd = effNow + 1;
    const day24Start = dayEnd - MS_PER_DAY;
    const openItems = items.filter(function (it) { return !isTerminal(it); });
    const closedItems = items.filter(function (it) { return it.state === "closed"; });
    const activeItems = openItems.filter(function (it) { return ACTIVE_STATES.has(it.state); });
    const blockedItems = sortItems(openItems.filter(isBlocked));
    const waitingSimon = sortItems(openItems.filter(function (it) {
      return waitingList(it).indexOf("simon") !== -1;
    }));
    const simonGoCount = openItems.filter(function (it) { return it["simon-go?"] === true; }).length;

    let closed24h = 0;
    for (const it of closedItems) {
      const ts = itemClosedMs(it);
      if (ts !== null && ts >= day24Start && ts <= effNow) closed24h++;
    }

    const dailyClosed = [];
    let closed7d = 0;
    for (let d = 6; d >= 0; d--) {
      const bStart = dayEnd - (d + 1) * MS_PER_DAY;
      const bEnd = dayEnd - d * MS_PER_DAY;
      let cnt = 0;
      for (const it of closedItems) {
        const ts = itemClosedMs(it);
        if (ts !== null && ts >= bStart && ts < bEnd) cnt++;
      }
      closed7d += cnt;
      const dt = new Date(bEnd - 1);
      const label = (dt.getUTCMonth() + 1) + "/" + dt.getUTCDate();
      dailyClosed.push({ daysAgo: d, label: label, count: cnt });
    }

    return {
      ok: true,
      updatedAtMs: snapshot["updated-at-ms"] || 0,
      updatedBy: snapshot["updated-by"] || "unknown",
      eventCount: snapshot["event-count"] || 0,
      sweepCounter: snapshot["sweep-counter"] || null,
      totalItems: items.length,
      openCount: openItems.length,
      closedCount: closedItems.length,
      activeCount: activeItems.length,
      blockedCount: blockedItems.length,
      waitingOnSimonCount: waitingSimon.length,
      simonGoCount: simonGoCount,
      openByGroup: freqMap(openItems.map(function (it) { return it.group; })),
      openByOwner: freqMap(openItems.map(function (it) { return it.owner; })),
      openByPriority: freqMap(openItems.map(function (it) { return it.priority; })),
      waitingOnSimon: waitingSimon,
      closed24h: closed24h,
      closed7d: closed7d,
      closedPerDay: closed7d / 7.0,
      dailyClosed: dailyClosed,
      items: items
    };
  }

  // --- Read-Only MCP Bridge Transport (Zero Private Keys, Authenticated Origin/Source + SHA-256 CID Verification) ---
  function randomHexId(prefix) {
    if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
      const bytes = new Uint8Array(16);
      crypto.getRandomValues(bytes);
      let hex = "";
      for (let idx = 0; idx < bytes.length; idx++) {
        hex += bytes[idx].toString(16).padStart(2, "0");
      }
      return prefix + "-" + hex;
    }
    throw new Error("crypto.getRandomValues is required for authenticated bridge request IDs");
  }

  function allowedParentOrigin(origin) {
    if (typeof origin !== "string" || !origin) return false;
    if (typeof window !== "undefined" && window.location && /^https?:/.test(window.location.origin) && origin === window.location.origin) {
      return true;
    }
    if (origin === "https://bitecho.org") return true;
    return /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(origin);
  }

  function resolveTargetOrigin() {
    if (typeof window !== "undefined" && window.location && /^https?:/.test(window.location.origin)) {
      return window.location.origin;
    }
    return "https://bitecho.org";
  }

  function isSafeSnapshotUrl(url) {
    if (typeof url !== "string" || !url) return false;
    if (url.startsWith("//") || /[\\\r\n\0]/.test(url)) return false;
    if (url.startsWith("/") || url.startsWith("./")) return true;
    return url.startsWith("https://bitecho.org/");
  }

  async function verifyCidSha256(text, expectedCid) {
    if (!expectedCid || !/^[0-9a-f]{64}$/i.test(expectedCid)) return true;
    if (typeof crypto === "undefined" || !crypto.subtle || typeof crypto.subtle.digest !== "function") {
      throw new Error("crypto.subtle.digest unavailable to verify SHA-256 == CID");
    }
    const bytes = new TextEncoder().encode(text);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    let actual = "";
    for (let idx = 0; idx < digest.length; idx++) {
      actual += digest[idx].toString(16).padStart(2, "0");
    }
    if (actual !== expectedCid.toLowerCase()) {
      throw new Error("SHA-256 mismatch: expected CID " + expectedCid + " but got " + actual);
    }
    return true;
  }

  function makeTrackerLiveFoldRpc(reqId) {
    return {
      jsonrpc: "2.0",
      id: reqId,
      method: "tools/call",
      params: {
        name: "bitecho_ctl",
        arguments: {
          cmd: "tracker-live-fold",
          subnet_id: TRACKER_SUBNET
        }
      }
    };
  }

  function makeArtifactGetRpc(reqId) {
    return {
      jsonrpc: "2.0",
      id: reqId,
      method: "tools/call",
      params: {
        name: "bitecho_storage",
        arguments: {
          op: "artifact_get",
          subnet_id: TRACKER_SUBNET,
          path: TRACKER_PATH
        }
      }
    };
  }

  function extractMcpPayloadFields(obj, textKey) {
    return {
      text: obj[textKey],
      cid: obj.cid || null,
      actorFreshness: obj.actor_freshness || null,
      partial: Boolean(obj.partial),
      verifiedActors: typeof obj.verified_actors === "number" ? obj.verified_actors : null
    };
  }

  function extractTextFromMcpResponse(resp) {
    if (!resp || resp.error) return null;
    const res = resp.result || resp;
    if (res.isError) return null;
    if (typeof res.text === "string") {
      return extractMcpPayloadFields(res, "text");
    }
    if (typeof res.data === "string") {
      return extractMcpPayloadFields(res, "data");
    }
    if (res.structuredContent && typeof res.structuredContent === "object") {
      if (typeof res.structuredContent.text === "string") {
        return extractMcpPayloadFields(res.structuredContent, "text");
      }
      if (typeof res.structuredContent.data === "string") {
        return extractMcpPayloadFields(res.structuredContent, "data");
      }
    }
    if (Array.isArray(res.content)) {
      for (const part of res.content) {
        if (part && typeof part.text === "string") {
          try {
            const parsed = JSON.parse(part.text);
            if (parsed && typeof parsed.text === "string") {
              return extractMcpPayloadFields(parsed, "text");
            }
            if (parsed && typeof parsed.data === "string") {
              return extractMcpPayloadFields(parsed, "data");
            }
          } catch (_) {
            if (part.text.indexOf("bitecho/tracker-v1") !== -1) {
              return { text: part.text, cid: null, actorFreshness: null, partial: false, verifiedActors: null };
            }
          }
        }
      }
    }
    return null;
  }

  function isToleratedOptionalPending(f, meta) {
    return Boolean(
      meta && !meta.partial && f && !f.verified &&
      f.optional === true && f.missing === true && !f.error &&
      (f.seq === null || f.seq === undefined)
    );
  }

  function computePartialBannerText(meta) {
    if (!meta || typeof meta !== "object") return null;
    const freshness = meta.actorFreshness && typeof meta.actorFreshness === "object" ? meta.actorFreshness : null;
    const actorNames = freshness ? Object.keys(freshness).sort() : [];
    const failedActors = actorNames.filter(function (a) {
      const f = freshness[a];
      if (!f) return true;
      if (f.verified) return false;
      if (isToleratedOptionalPending(f, meta)) return false;
      return true;
    });
    const isPartial = Boolean(meta.partial) || failedActors.length > 0;
    if (!isPartial) return null;
    const total = actorNames.length;
    const verified = typeof meta.verifiedActors === "number"
      ? meta.verifiedActors
      : Math.max(0, total - failedActors.length);
    const countStr = total > 0 ? (verified + "/" + total + " actors verified") : (verified + " actors verified");
    const failedStr = failedActors.length > 0 ? ("; unverified/missing: " + failedActors.join(", ")) : "";
    return "Partial live fold (" + countStr + failedStr + "). Showing verified actors only.";
  }

  function requestViaIframeBridge(timeoutMs, rpcBuilder, transportLabel) {
    return new Promise(function (resolve) {
      if (typeof window === "undefined" || !window.parent || window.parent === window) {
        resolve(null);
        return;
      }
      const reqId = randomHexId("tracker-iframe");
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
        const extracted = extractTextFromMcpResponse(msg);
        resolve(extracted ? Object.assign({ transport: transportLabel || "MCP iframe" }, extracted) : null);
      }

      window.addEventListener("message", onMsg);
      const rpc = (rpcBuilder || makeArtifactGetRpc)(reqId);
      try {
        window.parent.postMessage({ channel: MCP_CHANNEL_NAME, payload: rpc }, targetOrigin);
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
      const reqId = randomHexId("tracker-bc");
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
        const extracted = extractTextFromMcpResponse(msg);
        resolve(extracted ? Object.assign({ transport: transportLabel || "MCP BroadcastChannel" }, extracted) : null);
      }

      bc.onmessage = onReplyMsg;
      if (replyBc) replyBc.onmessage = onReplyMsg;

      bc.postMessage({
        channel: MCP_CHANNEL_NAME,
        reply_channel: replyChannel,
        payload: (rpcBuilder || makeArtifactGetRpc)(reqId)
      });
    });
  }

  async function requestStandaloneReadOnly() {
    const params = typeof window !== "undefined" ? new URLSearchParams(window.location.search) : null;
    const customUrl = params && params.get("snapshot");
    let sawForbidden = false;
    if (isSafeSnapshotUrl(customUrl)) {
      const r = await fetch(customUrl);
      if (r.ok) {
        const text = await r.text();
        const cid = r.headers.get("X-Bitecho-Blob-Cid");
        await verifyCidSha256(text, cid);
        return { text: text, cid: cid, transport: "Standalone Snapshot" };
      }
      if (r.status === 403) sawForbidden = true;
    }

    const origins = [];
    if (typeof window !== "undefined" && window.location && /^https?:/.test(window.location.origin)) {
      origins.push(window.location.origin);
    }
    origins.push("https://bitecho.org", "https://ns1.bitecho.org", "https://ns2.bitecho.org", "https://ns3.bitecho.org");

    const seen = new Set();
    for (const origin of origins) {
      if (seen.has(origin)) continue;
      seen.add(origin);
      try {
        const ptrUrl = origin + "/artifact/v1/pointer?subnet=" + encodeURIComponent(TRACKER_SUBNET) + "&path=" + encodeURIComponent(TRACKER_PATH);
        const pr = await fetch(ptrUrl);
        if (!pr.ok) {
          if (pr.status === 403) sawForbidden = true;
          continue;
        }
        const ptrText = await pr.text();
        let ptr = null;
        try { ptr = JSON.parse(ptrText); } catch (_) { ptr = parseEdn(ptrText); }
        const cid = ptr && (ptr.cid || ptr.target || (ptr.pointer && (ptr.pointer["pointer/target"] || ptr.pointer.target)));
        if (!cid) continue;
        const br = await fetch(origin + "/artifact/v1/blob/" + cid);
        if (!br.ok) {
          if (br.status === 403) sawForbidden = true;
          continue;
        }
        const text = await br.text();
        await verifyCidSha256(text, cid);
        return { text: text, cid: cid, transport: "Standalone Read-Only" };
      } catch (_) {
        // try next origin
      }
    }
    if (sawForbidden) {
      throw new Error("Unlock and connect your member identity in /app/ (same browser) so the read-only MCP bridge can sign bitecho.org/dev tracker reads.");
    }
    throw new Error("Unable to load plans/tracker.edn via MCP bridge or standalone read-only endpoints.");
  }

  async function loadSnapshot() {
    const liveIframe = await requestViaIframeBridge(3500, makeTrackerLiveFoldRpc, "MCP Live Fold (iframe)");
    if (liveIframe) return liveIframe;
    const viaIframe = await requestViaIframeBridge(1800, makeArtifactGetRpc, "MCP iframe");
    if (viaIframe) {
      await verifyCidSha256(viaIframe.text, viaIframe.cid);
      return viaIframe;
    }
    const liveBc = await requestViaBroadcastChannel(3500, makeTrackerLiveFoldRpc, "MCP Live Fold (BroadcastChannel)");
    if (liveBc) return liveBc;
    const viaBc = await requestViaBroadcastChannel(1200, makeArtifactGetRpc, "MCP BroadcastChannel");
    if (viaBc) {
      await verifyCidSha256(viaBc.text, viaBc.cid);
      return viaBc;
    }
    return requestStandaloneReadOnly();
  }

  // --- Safe DOM Helpers (Zero innerHTML) ---
  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const k of Object.keys(attrs)) {
        if (k === "className") node.className = attrs[k];
        else node.setAttribute(k, attrs[k]);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function priorityBadgeClass(p) {
    if (p === "p0") return "badge badge-red";
    if (p === "p1") return "badge badge-amber";
    if (p === "p2") return "badge badge-blue";
    return "badge badge-muted";
  }

  function stateBadgeClass(s) {
    if (s === "closed") return "badge badge-green";
    if (ACTIVE_STATES.has(s)) return "badge badge-blue";
    if (s === "blocked") return "badge badge-red";
    if (s === "consented" || s === "queued") return "badge badge-purple";
    return "badge badge-muted";
  }

  function renderVelocityChart(container, dailyClosed) {
    clearNode(container);
    const svgNs = "http://www.w3.org/2000/svg";
    const w = 320;
    const h = 130;
    const maxVal = Math.max(1, ...dailyClosed.map(function (d) { return d.count; }));
    const svg = document.createElementNS(svgNs, "svg");
    svg.setAttribute("viewBox", "0 0 " + w + " " + h);
    svg.setAttribute("width", "100%");
    svg.setAttribute("height", "130");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "7-day closed items bar chart");

    const barW = 30;
    const gap = 14;
    const startX = 12;
    const chartH = 82;
    const baseY = 104;

    dailyClosed.forEach(function (d, idx) {
      const x = startX + idx * (barW + gap);
      const bh = Math.max(2, Math.round((d.count / maxVal) * chartH));
      const y = baseY - bh;

      const rect = document.createElementNS(svgNs, "rect");
      rect.setAttribute("x", String(x));
      rect.setAttribute("y", String(y));
      rect.setAttribute("width", String(barW));
      rect.setAttribute("height", String(bh));
      rect.setAttribute("rx", "4");
      rect.setAttribute("fill", d.count > 0 ? "#3fb950" : "#263147");
      svg.appendChild(rect);

      const cntTxt = document.createElementNS(svgNs, "text");
      cntTxt.setAttribute("x", String(x + barW / 2));
      cntTxt.setAttribute("y", String(y - 5));
      cntTxt.setAttribute("text-anchor", "middle");
      cntTxt.setAttribute("fill", "#e6edf7");
      cntTxt.setAttribute("font-size", "11");
      cntTxt.textContent = String(d.count);
      svg.appendChild(cntTxt);

      const lblTxt = document.createElementNS(svgNs, "text");
      lblTxt.setAttribute("x", String(x + barW / 2));
      lblTxt.setAttribute("y", String(baseY + 16));
      lblTxt.setAttribute("text-anchor", "middle");
      lblTxt.setAttribute("fill", "#8b9bb4");
      lblTxt.setAttribute("font-size", "10");
      lblTxt.textContent = d.label;
      svg.appendChild(lblTxt);
    });

    container.appendChild(svg);
  }

  function renderBars(container, freq, fillClass) {
    clearNode(container);
    const entries = Object.entries(freq).sort(function (a, b) {
      return b[1] - a[1] || a[0].localeCompare(b[0]);
    });
    if (entries.length === 0) {
      container.appendChild(el("div", { className: "meta-text" }, "None"));
      return;
    }
    const maxVal = Math.max(1, entries[0][1]);
    for (const [label, count] of entries) {
      const row = el("div", { className: "bar-row" });
      row.appendChild(el("span", { className: "mono" }, label));
      const track = el("div", { className: "bar-track" });
      const fill = el("div", { className: "bar-fill " + (fillClass || "") });
      fill.style.width = Math.round((count / maxVal) * 100) + "%";
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el("span", { className: "mono" }, String(count)));
      container.appendChild(row);
    }
  }

  function renderSimonCards(container, items) {
    clearNode(container);
    if (items.length === 0) {
      container.appendChild(el("div", { className: "meta-text" }, "No open items waiting on Simon."));
      return;
    }
    for (const it of items) {
      const card = el("article", { className: "simon-card" });
      const top = el("div", { className: "simon-card-top" });
      top.appendChild(el("span", { className: "mono item-id" }, it["item-id"]));
      top.appendChild(el("span", { className: priorityBadgeClass(it.priority) }, String(it.priority || "-").toUpperCase()));
      card.appendChild(top);
      card.appendChild(el("div", { className: "simon-card-title" }, it.title || ""));
      card.appendChild(el("div", { className: "simon-card-next" }, "Next: " + (it["next-action"] || "-")));
      container.appendChild(card);
    }
  }

  function populateSelect(selectEl, values, defaultLabel) {
    const prev = selectEl.value;
    clearNode(selectEl);
    selectEl.appendChild(el("option", { value: "" }, defaultLabel));
    for (const v of values) {
      selectEl.appendChild(el("option", { value: v }, v));
    }
    if (values.indexOf(prev) !== -1) selectEl.value = prev;
  }

  // --- App State & UI Wiring ---
  let currentStats = null;
  let currentSoakMap = {};
  let currentSoakMode = "all";
  let expandedId = null;

  const SOAK_BLOCKING_GATE_RE = /(?:soak|fleet[-_\s]?roll|canary|validator[-_\s]?roll|relay[-_\s]?roll|core[-_\s]?roll)/i;
  const VALID_SOAK_MODES = new Set(["all", "soak-safe", "soak-blocked"]);

  function extractSoakBlockingGates(item) {
    const gates = Array.isArray(item && item["blocking-gates"]) ? item["blocking-gates"] : [];
    return gates
      .map(function (g) { return String(g || "").trim(); })
      .filter(function (g) { return g && SOAK_BLOCKING_GATE_RE.test(g); });
  }

  function classifySoakSafetyMap(items) {
    const list = Array.isArray(items) ? items : [];
    const cls = {};
    const openItems = [];
    for (const item of list) {
      if (!item) continue;
      const id = item["item-id"];
      const gates = extractSoakBlockingGates(item);
      if (isTerminal(item)) {
        cls[id] = { soakStatus: "terminal", reason: "terminal", gates: [], blockedBySoak: [] };
      } else {
        openItems.push(item);
        if (item["soak-safe?"] === true) {
          cls[id] = { soakStatus: "soak-safe", reason: "explicit-soak-safe", gates: [], blockedBySoak: [] };
        } else if (item["soak-safe?"] === false) {
          cls[id] = { soakStatus: "soak-blocked", reason: "explicit-soak-blocked", gates: gates, blockedBySoak: [] };
        } else if (gates.length > 0) {
          cls[id] = { soakStatus: "soak-blocked", reason: "soak-gate", gates: gates, blockedBySoak: [] };
        } else {
          cls[id] = { soakStatus: "soak-safe", reason: "unblocked-during-soak", gates: [], blockedBySoak: [] };
        }
      }
    }
    const maxIters = openItems.length + 1;
    for (let iter = 0; iter < maxIters; iter++) {
      const blockedIds = new Set();
      for (const k of Object.keys(cls)) {
        if (cls[k].soakStatus === "soak-blocked") blockedIds.add(k);
      }
      let changed = false;
      for (const item of openItems) {
        const id = item["item-id"];
        if (cls[id].soakStatus === "soak-safe" && item["soak-safe?"] !== true) {
          const deps = Array.isArray(item["blocked-by"]) ? item["blocked-by"] : [];
          const hit = Array.from(new Set(deps.map(String).filter(function (d) { return blockedIds.has(d); }))).sort();
          if (hit.length > 0) {
            cls[id] = { soakStatus: "soak-blocked", reason: "transitive-soak-dep", gates: [], blockedBySoak: hit };
            changed = true;
          }
        }
      }
      if (!changed) break;
    }
    return cls;
  }

  function filterItemsBySoakMode(items, mode) {
    if (!VALID_SOAK_MODES.has(mode)) {
      return { ok: false, error: "invalid-soak-filter-mode", items: [] };
    }
    const list = Array.isArray(items) ? items : [];
    const cls = classifySoakSafetyMap(list);
    if (mode === "all") return { ok: true, mode: mode, items: list, classifications: cls };
    return {
      ok: true,
      mode: mode,
      items: list.filter(function (it) {
        const info = cls[it["item-id"]];
        return info && info.soakStatus === mode;
      }),
      classifications: cls
    };
  }

  function updateSoakFilterButtons() {
    if (typeof document === "undefined") return;
    let safeCount = 0;
    let blockedCount = 0;
    if (currentStats && Array.isArray(currentStats.items)) {
      for (const it of currentStats.items) {
        const info = currentSoakMap[it["item-id"]];
        if (info && info.soakStatus === "soak-safe") safeCount++;
        else if (info && info.soakStatus === "soak-blocked") blockedCount++;
      }
    }
    const btnAll = document.getElementById("filter-soak-all");
    const btnSafe = document.getElementById("filter-soak-safe");
    const btnBlocked = document.getElementById("filter-soak-blocked");
    if (btnAll) {
      btnAll.textContent = "All";
      btnAll.classList.toggle("pill-active", currentSoakMode === "all");
      btnAll.setAttribute("aria-pressed", String(currentSoakMode === "all"));
    }
    if (btnSafe) {
      btnSafe.textContent = "Soak-Safe (" + safeCount + ")";
      btnSafe.classList.toggle("pill-active", currentSoakMode === "soak-safe");
      btnSafe.setAttribute("aria-pressed", String(currentSoakMode === "soak-safe"));
    }
    if (btnBlocked) {
      btnBlocked.textContent = "Soak-Blocked (" + blockedCount + ")";
      btnBlocked.classList.toggle("pill-active", currentSoakMode === "soak-blocked");
      btnBlocked.setAttribute("aria-pressed", String(currentSoakMode === "soak-blocked"));
    }
  }

  function renderTable() {
    if (!currentStats) return;
    const search = (document.getElementById("filter-search").value || "").trim().toLowerCase();
    const pri = document.getElementById("filter-priority").value;
    const st = document.getElementById("filter-state").value;
    const grp = document.getElementById("filter-group").value;
    const own = document.getElementById("filter-owner").value;
    const openOnly = document.getElementById("filter-open-only").checked;

    const filtered = sortItems(currentStats.items.filter(function (it) {
      if (openOnly && isTerminal(it)) return false;
      if (currentSoakMode !== "all") {
        const sInfo = currentSoakMap[it["item-id"]];
        if (!sInfo || sInfo.soakStatus !== currentSoakMode) return false;
      }
      if (pri && it.priority !== pri) return false;
      if (st && it.state !== st) return false;
      if (grp && (it.group || "unassigned") !== grp) return false;
      if (own && (it.owner || "unassigned") !== own) return false;
      if (search) {
        const hay = [it["item-id"], it.title, it["next-action"], it.owner, it.group]
          .filter(Boolean).join(" ").toLowerCase();
        if (hay.indexOf(search) === -1) return false;
      }
      return true;
    }));

    document.getElementById("filtered-count").textContent = filtered.length + " shown";
    const tbody = document.getElementById("items-tbody");
    clearNode(tbody);

    for (const it of filtered) {
      const tr = el("tr", { className: "item-row" });
      const tdPri = el("td");
      tdPri.appendChild(el("span", { className: priorityBadgeClass(it.priority) }, String(it.priority || "-").toUpperCase()));
      tr.appendChild(tdPri);

      const tdItem = el("td");
      tdItem.appendChild(el("span", { className: "mono item-id" }, it["item-id"] || ""));
      tdItem.appendChild(el("span", { className: "item-title" }, it.title || ""));
      tr.appendChild(tdItem);

      const tdState = el("td");
      const stateWrap = el("div", { className: "state-badges" });
      stateWrap.appendChild(el("span", { className: stateBadgeClass(it.state) }, it.state || "-"));
      const soakInfo = currentSoakMap[it["item-id"]];
      if (soakInfo && soakInfo.soakStatus === "soak-safe") {
        stateWrap.appendChild(el("span", { className: "badge badge-green" }, "Soak-Safe"));
      } else if (soakInfo && soakInfo.soakStatus === "soak-blocked") {
        stateWrap.appendChild(el("span", { className: "badge badge-amber" }, "Soak-Blocked"));
      }
      tdState.appendChild(stateWrap);
      tr.appendChild(tdState);

      tr.appendChild(el("td", { className: "mono" }, it.group || "-"));
      tr.appendChild(el("td", { className: "mono" }, it.owner || "-"));
      tr.appendChild(el("td", { className: "mono" }, waitingList(it).join(", ") || "-"));
      tr.appendChild(el("td", null, it["next-action"] || "-"));

      tr.addEventListener("click", function () {
        expandedId = expandedId === it["item-id"] ? null : it["item-id"];
        renderTable();
      });
      tbody.appendChild(tr);

      if (expandedId === it["item-id"]) {
        const dtr = el("tr", { className: "detail-row" });
        const dtd = el("td", { colspan: "7" });
        const grid = el("div", { className: "detail-grid" });

        const metaBox = el("div");
        metaBox.appendChild(el("div", { className: "detail-label" }, "Gates & Dependencies"));
        const gates = Array.isArray(it["blocking-gates"]) ? it["blocking-gates"].join(", ") : "-";
        const deps = Array.isArray(it["blocked-by"]) ? it["blocked-by"].join(", ") : "-";
        const soakDetail = soakInfo
          ? (soakInfo.soakStatus + " (" + soakInfo.reason +
              (soakInfo.gates && soakInfo.gates.length ? (": " + soakInfo.gates.join(", ")) : "") +
              (soakInfo.blockedBySoak && soakInfo.blockedBySoak.length ? (": via " + soakInfo.blockedBySoak.join(", ")) : "") + ")")
          : "-";
        metaBox.appendChild(el("pre", { className: "detail-pre" },
          "Simon GO: " + String(Boolean(it["simon-go?"])) +
          "\nSoak lane: " + soakDetail +
          "\nBlocking gates: " + (gates || "-") +
          "\nBlocked by: " + (deps || "-") +
          "\nLast event: " + (it["last-event-id"] || "-") + " (" + (it["last-actor"] || "-") + ")"));
        grid.appendChild(metaBox);

        const evBox = el("div");
        evBox.appendChild(el("div", { className: "detail-label" }, "Evidence"));
        evBox.appendChild(el("pre", { className: "detail-pre" }, JSON.stringify(it.evidence || {}, null, 2)));
        grid.appendChild(evBox);

        dtd.appendChild(grid);
        dtr.appendChild(dtd);
        tbody.appendChild(dtr);
      }
    }
  }

  function parseSoakDurationMs(text) {
    if (typeof text !== "string" || !text) return null;
    const m = text.match(/(?:^|[^0-9a-z])(\d+)\s*(d|h|hr|hrs|hour|hours|m|min|mins|minute|minutes)(?:$|[^0-9a-z])/i);
    if (!m) return null;
    const n = parseInt(m[1], 10);
    if (!(n > 0)) return null;
    const u = m[2].toLowerCase();
    if (u === "d") return n * 86400000;
    if (u.startsWith("h")) return n * 3600000;
    if (u.startsWith("m")) return n * 60000;
    return null;
  }

  function formatDurationMs(ms) {
    if (typeof ms !== "number" || !isFinite(ms) || ms < 0) return "--";
    const totalMin = Math.floor(ms / 60000);
    const days = Math.floor(totalMin / 1440);
    const hrs = Math.floor((totalMin % 1440) / 60);
    const mins = totalMin % 60;
    if (days > 0) return days + "d " + hrs + "h";
    if (hrs > 0) return hrs + "h " + mins + "m";
    return mins + "m";
  }

  function isLeapYear(y) {
    return (y % 400 === 0) || (y % 4 === 0 && y % 100 !== 0);
  }

  function daysInMonth(y, m) {
    if (m === 2) return isLeapYear(y) ? 29 : 28;
    if (m === 4 || m === 6 || m === 9 || m === 11) return 30;
    if (m >= 1 && m <= 12) return 31;
    return 0;
  }

  function parseSoakDeadlineMs(s) {
    if (typeof s !== "string") return null;
    const m = s.match(/(\d{4})-(\d{2})-(\d{2})t(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?z/i);
    if (!m) return null;
    const y = parseInt(m[1], 10);
    const mo = parseInt(m[2], 10);
    const d = parseInt(m[3], 10);
    const h = parseInt(m[4], 10);
    const mi = parseInt(m[5], 10);
    const sec = m[6] ? parseInt(m[6], 10) : 0;
    const ms = m[7] ? parseInt((m[7] + "000").slice(0, 3), 10) : 0;
    if (y < 1970 || y > 9999) return null;
    if (mo < 1 || mo > 12) return null;
    if (d < 1 || d > daysInMonth(y, mo)) return null;
    if (h < 0 || h > 23 || mi < 0 || mi > 59 || sec < 0 || sec > 59 || ms < 0 || ms > 999) return null;
    return Date.UTC(y, mo - 1, d, h, mi, sec, ms);
  }

  function extractSoakGates(item) {
    const gates = Array.isArray(item && item["blocking-gates"]) ? item["blocking-gates"] : [];
    return gates
      .map(function (g) { return String(g || "").trim(); })
      .filter(function (g) { return g && /soak/i.test(g); });
  }

  function extractNonSoakGates(item) {
    const gates = Array.isArray(item && item["blocking-gates"]) ? item["blocking-gates"] : [];
    return gates
      .map(function (g) { return String(g || "").trim(); })
      .filter(function (g) { return g && !/soak/i.test(g); });
  }

  function formatRollSeqOrTs(seqVal) {
    if (typeof seqVal !== "number" || !isFinite(seqVal)) return "unknown";
    if (seqVal > 1e9) {
      return new Date(seqVal * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z";
    }
    return "#" + seqVal;
  }

  function partitionSoakSummary(items, nowMs) {
    const effNow = typeof nowMs === "number" ? nowMs : Date.now();
    const list = Array.isArray(items) ? items : [];
    const activeSoaks = [];
    const elapsedSoaks = [];
    for (const item of list) {
      if (!item || TERMINAL_STATES.has(item.state)) continue;
      const sg = extractSoakGates(item);
      if (sg.length === 0) continue;
      const nonSg = extractNonSoakGates(item);
      let explicitDeadlineMs = null;
      let explicitDeadlineSource = "none";
      if (typeof item["soak-end-ms"] === "number" && isFinite(item["soak-end-ms"])) {
        explicitDeadlineMs = item["soak-end-ms"];
        explicitDeadlineSource = "soak-end-ms";
      } else {
        for (const g of sg) {
          const parsedTs = parseSoakDeadlineMs(g);
          if (parsedTs !== null) {
            explicitDeadlineMs = parsedTs;
            explicitDeadlineSource = "gate-iso-deadline";
            break;
          }
        }
      }
      let rawTargetMs = typeof item["soak-target-ms"] === "number" ? item["soak-target-ms"] : null;
      if (rawTargetMs === null) {
        for (const g of sg) {
          rawTargetMs = parseSoakDurationMs(g);
          if (rawTargetMs !== null) break;
        }
      }
      if (rawTargetMs === null) rawTargetMs = parseSoakDurationMs(item["next-action"]) || parseSoakDurationMs(item.title);
      const stageTs = (item["stage-ts"] && typeof item["stage-ts"] === "object") ? item["stage-ts"] : {};
      let fallbackStartedMs = effNow;
      let fallbackStartSource = "estimated";
      if (typeof item["soak-start-ms"] === "number") {
        fallbackStartedMs = item["soak-start-ms"];
        fallbackStartSource = "soak-start";
      } else if (typeof stageTs.verifying === "number") {
        fallbackStartedMs = stageTs.verifying;
        fallbackStartSource = "verifying";
      } else if (typeof stageTs.implementing === "number") {
        fallbackStartedMs = stageTs.implementing;
        fallbackStartSource = "implementing";
      } else if (typeof stageTs.opened === "number") {
        fallbackStartedMs = stageTs.opened;
        fallbackStartSource = "opened";
      } else if (typeof item["last-ts-ms"] === "number") {
        fallbackStartedMs = item["last-ts-ms"];
        fallbackStartSource = "last-update";
      }
      let startedMs = fallbackStartedMs;
      let startSource = fallbackStartSource;
      if (explicitDeadlineMs !== null && typeof item["soak-start-ms"] !== "number" && rawTargetMs !== null && rawTargetMs > 0) {
        startedMs = Math.max(0, explicitDeadlineMs - rawTargetMs);
        startSource = "derived-from-deadline";
      }
      let targetMs = (rawTargetMs !== null && rawTargetMs > 0) ? rawTargetMs : null;
      if (targetMs === null && explicitDeadlineMs !== null && explicitDeadlineMs > startedMs) {
        targetMs = explicitDeadlineMs - startedMs;
      }
      let deadlineMs = null;
      let deadlineSource = "none";
      if (explicitDeadlineMs !== null) {
        deadlineMs = explicitDeadlineMs;
        deadlineSource = explicitDeadlineSource;
      } else if (targetMs !== null && targetMs > 0) {
        deadlineMs = startedMs + targetMs;
        deadlineSource = "derived-from-start-and-target";
      }
      const elapsedMs = Math.max(0, effNow - startedMs);
      const soakElapsed = deadlineMs !== null && deadlineMs <= effNow;
      const remainingMs = deadlineMs !== null ? Math.max(0, deadlineMs - effNow) : null;
      const overdueMs = soakElapsed ? Math.max(0, effNow - deadlineMs) : 0;
      const progressPct = soakElapsed
        ? 100
        : ((targetMs !== null && targetMs > 0)
            ? Math.min(99, Math.max(0, Math.floor((elapsedMs / targetMs) * 100)))
            : 0);
      const soakStatus = soakElapsed
        ? "awaiting-disposition"
        : ((remainingMs !== null && remainingMs > 0) ? "soaking" : "unbounded");
      const entry = {
        itemId: item["item-id"] || "",
        title: item.title || "",
        priority: item.priority || "p3",
        owner: item.owner || "unassigned",
        state: item.state || "open",
        soakGates: sg,
        nonSoakGates: nonSg,
        startedAtMs: startedMs,
        soakStartSource: startSource,
        deadlineMs: deadlineMs,
        deadlineSource: deadlineSource,
        targetMs: targetMs,
        elapsedMs: elapsedMs,
        remainingMs: remainingMs,
        overdueMs: overdueMs,
        progressPct: progressPct,
        soakStatus: soakStatus,
        dispositionRequired: soakElapsed,
        nextAction: item["next-action"] || ""
      };
      if (soakElapsed) {
        elapsedSoaks.push(entry);
      } else {
        activeSoaks.push(entry);
      }
    }
    activeSoaks.sort(function (a, b) {
      const pa = PRIORITY_RANK[a.priority] !== undefined ? PRIORITY_RANK[a.priority] : 9;
      const pb = PRIORITY_RANK[b.priority] !== undefined ? PRIORITY_RANK[b.priority] : 9;
      if (pa !== pb) return pa - pb;
      const ra = a.remainingMs !== null ? a.remainingMs : Number.MAX_SAFE_INTEGER;
      const rb = b.remainingMs !== null ? b.remainingMs : Number.MAX_SAFE_INTEGER;
      if (ra !== rb) return ra - rb;
      return String(a.itemId).localeCompare(String(b.itemId));
    });
    elapsedSoaks.sort(function (a, b) {
      const pa = PRIORITY_RANK[a.priority] !== undefined ? PRIORITY_RANK[a.priority] : 9;
      const pb = PRIORITY_RANK[b.priority] !== undefined ? PRIORITY_RANK[b.priority] : 9;
      if (pa !== pb) return pa - pb;
      if (a.overdueMs !== b.overdueMs) return b.overdueMs - a.overdueMs;
      return String(a.itemId).localeCompare(String(b.itemId));
    });
    return {
      activeSoaks: activeSoaks,
      elapsedSoaks: elapsedSoaks,
      allSoaks: activeSoaks.concat(elapsedSoaks)
    };
  }

  function computeSoakSummary(items, nowMs) {
    return partitionSoakSummary(items, nowMs).allSoaks;
  }

  function computeFleetRollSummary(activeRoll, canaryRoll, webRelease, provenance) {
    const normRoll = function (m) {
      if (!m || typeof m !== "object") return null;
      const cid = m["code-target-cid"] || m["light-node-cid"] || null;
      return {
        targetVersion: m["target-version"] || null,
        seq: typeof m.seq === "number" ? m.seq : null,
        activateAtEpoch: typeof m["activate-at-epoch"] === "number" ? m["activate-at-epoch"] : null,
        codeTargetCid: typeof cid === "string" ? cid.trim().toLowerCase() : null,
        fullNodeCid: typeof m["full-node-cid"] === "string" ? m["full-node-cid"].trim().toLowerCase() : null
      };
    };
    const act = normRoll(activeRoll);
    const can = normRoll(canaryRoll);
    let rollStatus = "unavailable";
    if (act && can) {
      const divergent = (act.codeTargetCid && can.codeTargetCid && act.codeTargetCid !== can.codeTargetCid) ||
        (typeof act.seq === "number" && typeof can.seq === "number" && can.seq > act.seq);
      rollStatus = divergent ? "canary-in-flight" : "synced";
    }
    const canaryInFlight = rollStatus === "canary-in-flight";
    const web = (webRelease && typeof webRelease === "object") ? {
      version: webRelease.version || null,
      seq: typeof webRelease.seq === "number" ? webRelease.seq : null,
      pointerSeq: typeof webRelease.pointerSeq === "number" ? webRelease.pointerSeq : null,
      publishedAtMs: typeof webRelease.publishedAtMs === "number" ? webRelease.publishedAtMs : null,
      cid: webRelease.cid || null
    } : null;
    const prov = provenance && typeof provenance === "object" ? provenance : {};
    return {
      active: act,
      canary: can,
      rollStatus: rollStatus,
      canaryInFlight: canaryInFlight,
      webRelease: web,
      fleetVerified: Boolean(prov.fleetVerified),
      fleetSource: prov.fleetSource || "Unavailable",
      webVerified: Boolean(prov.webVerified),
      webSource: prov.webSource || "Unavailable"
    };
  }

  function makeInfraArtifactGetRpc(path) {
    return function (reqId) {
      return {
        jsonrpc: "2.0",
        id: reqId,
        method: "tools/call",
        params: {
          name: "bitecho_storage",
          arguments: {
            op: "artifact_get",
            subnet_id: "bitecho.org/infra",
            path: path
          }
        }
      };
    };
  }

  async function requestInfraArtifactViaMcp(path) {
    const rpcBuilder = makeInfraArtifactGetRpc(path);
    const viaIframe = await requestViaIframeBridge(1500, rpcBuilder, "MCP iframe (verified)");
    if (viaIframe && typeof viaIframe.text === "string") return viaIframe;
    const viaBc = await requestViaBroadcastChannel(1500, rpcBuilder, "MCP BroadcastChannel (verified)");
    if (viaBc && typeof viaBc.text === "string") return viaBc;
    return null;
  }

  async function fetchSafeEdnOrNull(url) {
    if (typeof fetch !== "function" || !isSafeSnapshotUrl(url)) return null;
    try {
      const resp = await fetch(url, { cache: "no-store", credentials: "omit" });
      if (!resp.ok) return null;
      const txt = await resp.text();
      return parseEdn(txt);
    } catch (_) {
      return null;
    }
  }

  async function fetchConfigEdnMcpFirst(path, httpUrl) {
    const viaMcp = await requestInfraArtifactViaMcp(path);
    if (viaMcp) {
      try {
        if (viaMcp.cid) await verifyCidSha256(viaMcp.text, viaMcp.cid);
        return { data: parseEdn(viaMcp.text), verified: true, source: viaMcp.transport };
      } catch (_) {
        // Fall through fail-closed if parse/hash fails
      }
    }
    const viaHttp = await fetchSafeEdnOrNull(httpUrl);
    if (viaHttp) {
      return { data: viaHttp, verified: false, source: "Standalone HTTP (unverified pointer sig)" };
    }
    return { data: null, verified: false, source: "Unavailable" };
  }

  async function fetchWebReleaseMetaMcpFirst() {
    const viaMcp = await requestInfraArtifactViaMcp("web/app/release");
    if (viaMcp) {
      try {
        if (viaMcp.cid) await verifyCidSha256(viaMcp.text, viaMcp.cid);
        const parsed = parseEdn(viaMcp.text);
        const rel = (parsed && parsed.release && typeof parsed.release === "object") ? parsed.release : parsed;
        return {
          data: {
            version: rel && rel.version ? rel.version : null,
            seq: rel && typeof rel.seq === "number" ? rel.seq : null,
            pointerSeq: null,
            publishedAtMs: rel && typeof rel["published-at-ms"] === "number" ? rel["published-at-ms"] : null,
            cid: viaMcp.cid || null
          },
          verified: true,
          source: viaMcp.transport
        };
      } catch (_) {
        // Fall through
      }
    }
    if (typeof fetch !== "function") return { data: null, verified: false, source: "Unavailable" };
    try {
      const ptrUrl = "/artifact/v1/pointer?subnet=bitecho.org%2Finfra&path=web%2Fapp%2Frelease";
      if (!isSafeSnapshotUrl(ptrUrl)) return { data: null, verified: false, source: "Unavailable" };
      const ptrResp = await fetch(ptrUrl, { cache: "no-store", credentials: "omit" });
      if (!ptrResp.ok) return { data: null, verified: false, source: "Unavailable" };
      const ptrEdn = parseEdn(await ptrResp.text());
      const cid = ptrEdn && typeof ptrEdn.cid === "string" ? ptrEdn.cid : null;
      const pointerSeq = ptrEdn && typeof ptrEdn.seq === "number" ? ptrEdn.seq : null;
      if (!cid || !/^[0-9a-f]{64}$/i.test(cid)) return { data: null, verified: false, source: "Unavailable" };
      const blobUrl = "/artifact/v1/blob/" + encodeURIComponent(cid);
      if (!isSafeSnapshotUrl(blobUrl)) return { data: null, verified: false, source: "Unavailable" };
      const blobResp = await fetch(blobUrl, { cache: "no-store", credentials: "omit" });
      if (!blobResp.ok) return { data: null, verified: false, source: "Unavailable" };
      const blobText = await blobResp.text();
      await verifyCidSha256(blobText, cid);
      const parsed = parseEdn(blobText);
      const rel = (parsed && parsed.release && typeof parsed.release === "object") ? parsed.release : parsed;
      return {
        data: {
          version: rel && rel.version ? rel.version : null,
          seq: rel && typeof rel.seq === "number" ? rel.seq : null,
          pointerSeq: pointerSeq,
          publishedAtMs: rel && typeof rel["published-at-ms"] === "number" ? rel["published-at-ms"] : null,
          cid: cid
        },
        verified: false,
        source: "Standalone HTTP (SHA-256 ok, unverified pointer sig)"
      };
    } catch (_) {
      return { data: null, verified: false, source: "Unavailable" };
    }
  }

  async function loadFleetRollMetadata() {
    const results = await Promise.all([
      fetchConfigEdnMcpFirst("config/devnet/active.edn", "/config/devnet/active.edn"),
      fetchConfigEdnMcpFirst("config/devnet/canary.edn", "/config/devnet/canary.edn"),
      fetchWebReleaseMetaMcpFirst()
    ]);
    const actRes = results[0];
    const canRes = results[1];
    const webRes = results[2];
    return computeFleetRollSummary(actRes.data, canRes.data, webRes.data, {
      fleetVerified: Boolean(actRes.verified && canRes.verified),
      fleetSource: (actRes.data && canRes.data)
        ? (actRes.verified && canRes.verified ? actRes.source : "Standalone HTTP (unverified pointer sig)")
        : "Unavailable",
      webVerified: Boolean(webRes.verified),
      webSource: webRes.source
    });
  }

  function renderSoakCard(s) {
    const card = el("div", { className: "soak-card" + (s.dispositionRequired ? " soak-card-awaiting" : "") });
    const head = el("div", { className: "soak-card-head" });
    head.appendChild(el("span", { className: "soak-id mono" }, s.itemId));
    const statusLabel = s.soakStatus === "awaiting-disposition"
      ? ("AWAITING DISPOSITION" + (s.overdueMs > 0 ? (" +" + formatDurationMs(s.overdueMs)) : ""))
      : (s.soakStatus === "soaking" ? (formatDurationMs(s.remainingMs) + " left") : "SOAK ACTIVE");
    const statusClass = s.soakStatus === "awaiting-disposition" ? "badge badge-amber" : "badge badge-blue";
    head.appendChild(el("span", { className: statusClass }, statusLabel));
    card.appendChild(head);

    const deadlineStr = s.deadlineMs
      ? (" \u00b7 deadline: " + new Date(s.deadlineMs).toISOString().replace("T", " ").slice(0, 16) + "Z")
      : "";
    card.appendChild(el("div", { className: "soak-meta" },
      "Soak gates: " + s.soakGates.join(", ") + " \u00b7 owner: " + s.owner + " \u00b7 elapsed: " + formatDurationMs(s.elapsedMs) +
      " (since " + s.soakStartSource + ")" +
      (s.targetMs ? (" / " + formatDurationMs(s.targetMs)) : "") + deadlineStr));

    if (Array.isArray(s.nonSoakGates) && s.nonSoakGates.length > 0) {
      card.appendChild(el("div", { className: "soak-meta" },
        "Other blocking gates: " + s.nonSoakGates.join(", ")));
    }

    if (s.targetMs || s.dispositionRequired) {
      const track = el("div", { className: "soak-bar-track" });
      const fill = el("div", { className: "soak-bar-fill" + (s.dispositionRequired ? " soak-bar-awaiting" : "") });
      fill.style.width = s.progressPct + "%";
      track.appendChild(fill);
      card.appendChild(track);
    }

    if (s.dispositionRequired) {
      card.appendChild(el("div", { className: "soak-meta soak-disposition-note" },
        "Soak window elapsed \u2014 never auto-cleared. Requires explicit actor log update to clear or hold."));
    }

    if (s.nextAction) {
      card.appendChild(el("div", { className: "soak-meta" }, s.nextAction));
    }
    return card;
  }

  function renderSoakAndRollPanel(soakPartition, rollSummary) {
    const rollBox = document.getElementById("fleet-roll-box");
    const soaksBox = document.getElementById("active-soaks-box");
    const badge = document.getElementById("soak-roll-badge");
    if (!rollBox || !soaksBox || !badge) return;

    while (rollBox.firstChild) rollBox.removeChild(rollBox.firstChild);
    while (soaksBox.firstChild) soaksBox.removeChild(soaksBox.firstChild);

    const activeSoaks = Array.isArray(soakPartition)
      ? soakPartition.filter(function (s) { return !s.dispositionRequired; })
      : ((soakPartition && Array.isArray(soakPartition.activeSoaks)) ? soakPartition.activeSoaks : []);
    const elapsedSoaks = Array.isArray(soakPartition)
      ? soakPartition.filter(function (s) { return Boolean(s.dispositionRequired); })
      : ((soakPartition && Array.isArray(soakPartition.elapsedSoaks)) ? soakPartition.elapsedSoaks : []);

    const rollStatus = (rollSummary && rollSummary.rollStatus) ? rollSummary.rollStatus : "unavailable";
    const activeCount = activeSoaks.length;
    const elapsedCount = elapsedSoaks.length;
    const rollLabel = rollStatus === "canary-in-flight"
      ? "Canary in flight"
      : (rollStatus === "synced" ? "Fleet synced" : "Fleet status unavailable");
    let badgeText = rollLabel + " \u00b7 " + activeCount + " active soak" + (activeCount === 1 ? "" : "s");
    if (elapsedCount > 0) {
      badgeText += " \u00b7 " + elapsedCount + " awaiting disposition";
    }
    badge.textContent = badgeText;
    badge.className = (rollStatus === "canary-in-flight" || elapsedCount > 0)
      ? "badge badge-amber"
      : (rollStatus === "unavailable" ? "badge badge-muted" : (activeCount > 0 ? "badge badge-blue" : "badge badge-green"));

    const act = rollSummary && rollSummary.active;
    const can = rollSummary && rollSummary.canary;
    const web = rollSummary && rollSummary.webRelease;

    const fleetCard = el("div", { className: "roll-card" });
    const fleetHead = el("div", { className: "roll-card-head" });
    fleetHead.appendChild(el("span", { className: "roll-title" }, "Fleet Roll (devnet active / canary)"));
    const fleetPillText = rollStatus === "canary-in-flight"
      ? "Canary != Active"
      : (rollStatus === "synced" ? "Canary == Active" : "Unavailable");
    const fleetPillClass = rollStatus === "canary-in-flight"
      ? "badge badge-amber"
      : (rollStatus === "synced" ? "badge badge-green" : "badge badge-muted");
    fleetHead.appendChild(el("span", { className: fleetPillClass }, fleetPillText));
    fleetCard.appendChild(fleetHead);
    if (act) {
      fleetCard.appendChild(el("div", { className: "roll-meta mono" },
        "Active: v" + (act.targetVersion || "?") + " \u00b7 ep " + (act.activateAtEpoch || "?") +
        " \u00b7 cid " + (act.codeTargetCid ? act.codeTargetCid.slice(0, 10) : "?") + " \u00b7 " + formatRollSeqOrTs(act.seq)));
    } else {
      fleetCard.appendChild(el("div", { className: "roll-meta" }, "Active pointer unavailable"));
    }
    if (can) {
      fleetCard.appendChild(el("div", { className: "roll-meta mono" },
        "Canary: v" + (can.targetVersion || "?") + " \u00b7 ep " + (can.activateAtEpoch || "?") +
        " \u00b7 cid " + (can.codeTargetCid ? can.codeTargetCid.slice(0, 10) : "?") + " \u00b7 " + formatRollSeqOrTs(can.seq)));
    } else {
      fleetCard.appendChild(el("div", { className: "roll-meta" }, "Canary pointer unavailable"));
    }
    fleetCard.appendChild(el("div", { className: "roll-meta" },
      "Source: " + (rollSummary ? rollSummary.fleetSource : "Unavailable")));
    rollBox.appendChild(fleetCard);

    const webCard = el("div", { className: "roll-card" });
    const webHead = el("div", { className: "roll-card-head" });
    webHead.appendChild(el("span", { className: "roll-title" }, "Web App Release (web/app/release)"));
    webHead.appendChild(el("span", { className: web ? "badge badge-blue" : "badge badge-muted" },
      web && web.seq !== null ? ("seq " + web.seq + (web.pointerSeq ? (" / ptr " + web.pointerSeq) : "")) : "unavailable"));
    webCard.appendChild(webHead);
    if (web) {
      const pubTs = web.publishedAtMs ? new Date(web.publishedAtMs).toISOString().replace("T", " ").slice(0, 19) + "Z" : "unknown";
      webCard.appendChild(el("div", { className: "roll-meta mono" },
        (web.version || "?") + " \u00b7 published " + pubTs));
    } else {
      webCard.appendChild(el("div", { className: "roll-meta" }, "Web app release pointer unavailable"));
    }
    webCard.appendChild(el("div", { className: "roll-meta" },
      "Source: " + (rollSummary ? rollSummary.webSource : "Unavailable")));
    rollBox.appendChild(webCard);

    if (activeCount === 0 && elapsedCount === 0) {
      const emptyCard = el("div", { className: "soak-card" });
      emptyCard.appendChild(el("div", { className: "roll-meta" }, "No open soak-gated tracker items."));
      soaksBox.appendChild(emptyCard);
      return;
    }

    if (elapsedCount > 0) {
      soaksBox.appendChild(el("div", { className: "soak-subsection-title soak-subsection-awaiting" },
        "Soak Elapsed \u2014 Awaiting Disposition (" + elapsedCount + ")"));
      for (const s of elapsedSoaks) {
        soaksBox.appendChild(renderSoakCard(s));
      }
    }

    if (activeCount > 0) {
      soaksBox.appendChild(el("div", { className: "soak-subsection-title" },
        "Active Soaks (" + activeCount + ")"));
      for (const s of activeSoaks) {
        soaksBox.appendChild(renderSoakCard(s));
      }
    }
  }

  function formatFoldMetaText(stats, meta) {
    const updatedStr = stats && stats.updatedAtMs
      ? new Date(stats.updatedAtMs).toISOString().replace("T", " ").slice(0, 19) + "Z"
      : "unknown";
    const updatedBy = (stats && stats.updatedBy) ? stats.updatedBy : "unknown";
    if (meta && meta.actorFreshness && typeof meta.actorFreshness === "object") {
      const parts = Object.keys(meta.actorFreshness).sort().map(function (a) {
        const f = meta.actorFreshness[a];
        if (f && f.verified) {
          return a + "#" + (f.seq !== null && f.seq !== undefined ? f.seq : "?");
        }
        if (isToleratedOptionalPending(f, meta)) {
          return a + "(pending)";
        }
        return a + "#" + (f && f.seq !== null && f.seq !== undefined ? f.seq : "?") + "!";
      });
      if (parts.length > 0) return "Live fold (" + parts.join(" ") + ") @ " + updatedStr;
    }
    return "Fold by " + updatedBy + " @ " + updatedStr;
  }

  function renderDashboard(stats, meta, rollSummary) {
    currentStats = stats;
    currentSoakMap = classifySoakSafetyMap(stats.items);
    updateSoakFilterButtons();
    const errEl = document.getElementById("error-banner");
    const partialMsg = computePartialBannerText(meta);
    if (partialMsg) {
      errEl.textContent = partialMsg;
      errEl.className = "banner banner-warn";
    } else {
      errEl.textContent = "";
      errEl.className = "banner banner-error hidden";
    }

    const badge = document.getElementById("transport-badge");
    badge.textContent = meta.transport;
    badge.className = meta.transport.indexOf("MCP") === 0 ? "badge badge-green" : "badge badge-blue";

    document.getElementById("fold-meta").textContent = formatFoldMetaText(stats, meta);
    document.getElementById("cid-footer").textContent = meta.cid ? ("CID: " + meta.cid.slice(0, 16) + "...") : "";

    document.getElementById("kpi-open").textContent = String(stats.openCount);
    document.getElementById("kpi-total-sub").textContent = "of " + stats.totalItems + " total";
    document.getElementById("kpi-active").textContent = String(stats.activeCount);
    document.getElementById("kpi-simon").textContent = String(stats.waitingOnSimonCount);
    document.getElementById("kpi-go-sub").textContent = stats.simonGoCount + " open with GO";
    document.getElementById("kpi-blocked").textContent = String(stats.blockedCount);
    document.getElementById("kpi-closed").textContent = String(stats.closedCount);
    document.getElementById("kpi-events-sub").textContent = stats.eventCount + " actor events";
    document.getElementById("kpi-velocity").textContent = stats.closedPerDay.toFixed(1) + "/d";
    document.getElementById("kpi-velocity-sub").textContent = stats.closed24h + " closed / 24h";
    document.getElementById("velocity-total-badge").textContent = stats.closed7d + " closed (7d)";
    document.getElementById("simon-count-badge").textContent = String(stats.waitingOnSimonCount);

    if (stats.sweepCounter && typeof stats.sweepCounter["feature-commits"] === "number") {
      document.getElementById("sweep-badge").textContent =
        "Sweep: " + stats.sweepCounter["feature-commits"] + "/" + (stats.sweepCounter.threshold || 50);
    }

    const soakPartition = partitionSoakSummary(stats.items, Date.now());
    renderSoakAndRollPanel(soakPartition, rollSummary || null);

    renderVelocityChart(document.getElementById("velocity-chart"), stats.dailyClosed);
    renderBars(document.getElementById("group-bars"), stats.openByGroup, "");
    renderBars(document.getElementById("owner-bars"), stats.openByOwner, "bar-fill-green");
    renderSimonCards(document.getElementById("simon-list"), stats.waitingOnSimon);

    const states = Array.from(new Set(stats.items.map(function (it) { return it.state; }).filter(Boolean))).sort();
    const groups = Array.from(new Set(stats.items.map(function (it) { return it.group || "unassigned"; }))).sort();
    const owners = Array.from(new Set(stats.items.map(function (it) { return it.owner || "unassigned"; }))).sort();
    populateSelect(document.getElementById("filter-state"), states, "All states");
    populateSelect(document.getElementById("filter-group"), groups, "All groups");
    populateSelect(document.getElementById("filter-owner"), owners, "All owners");

    renderTable();
  }

  async function refresh() {
    const errEl = document.getElementById("error-banner");
    try {
      const results = await Promise.all([loadSnapshot(), loadFleetRollMetadata()]);
      const fetched = results[0];
      const rollSummary = results[1];
      const snapshot = parseEdn(fetched.text);
      const stats = computeStats(snapshot);
      if (!stats.ok) throw new Error(stats.error);
      renderDashboard(stats, fetched, rollSummary);
    } catch (e) {
      errEl.textContent = "Error loading tracker snapshot: " + (e && e.message ? e.message : String(e));
      errEl.className = "banner banner-error";
    }
  }

  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", function () {
      const ids = ["filter-search", "filter-priority", "filter-state", "filter-group", "filter-owner", "filter-open-only"];
      for (const id of ids) {
        const elNode = document.getElementById(id);
        if (elNode) elNode.addEventListener(id === "filter-search" ? "input" : "change", renderTable);
      }
      const soakBtns = ["filter-soak-all", "filter-soak-safe", "filter-soak-blocked"];
      for (const sid of soakBtns) {
        const sBtn = document.getElementById(sid);
        if (sBtn) {
          sBtn.addEventListener("click", function () {
            const nextMode = sBtn.getAttribute("data-soak-mode");
            if (VALID_SOAK_MODES.has(nextMode)) {
              currentSoakMode = nextMode;
              updateSoakFilterButtons();
              renderTable();
            }
          });
        }
      }
      const btn = document.getElementById("refresh-btn");
      if (btn) btn.addEventListener("click", refresh);
      refresh();
    });
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      parseEdn: parseEdn,
      computeStats: computeStats,
      extractTextFromMcpResponse: extractTextFromMcpResponse,
      computePartialBannerText: computePartialBannerText,
      formatFoldMetaText: formatFoldMetaText,
      parseSoakDurationMs: parseSoakDurationMs,
      parseSoakDeadlineMs: parseSoakDeadlineMs,
      partitionSoakSummary: partitionSoakSummary,
      computeSoakSummary: computeSoakSummary,
      classifySoakSafetyMap: classifySoakSafetyMap,
      filterItemsBySoakMode: filterItemsBySoakMode,
      computeFleetRollSummary: computeFleetRollSummary,
      isSafeSnapshotUrl: isSafeSnapshotUrl,
      allowedParentOrigin: allowedParentOrigin,
      verifyCidSha256: verifyCidSha256,
      requestStandaloneReadOnly: requestStandaloneReadOnly
    };
  }
})();
