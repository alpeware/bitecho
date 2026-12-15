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

  function computePartialBannerText(meta) {
    if (!meta || typeof meta !== "object") return null;
    const freshness = meta.actorFreshness && typeof meta.actorFreshness === "object" ? meta.actorFreshness : null;
    const actorNames = freshness ? Object.keys(freshness).sort() : [];
    const failedActors = actorNames.filter(function (a) {
      const f = freshness[a];
      return !f || !f.verified;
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
      let bc;
      try {
        bc = new BroadcastChannel(MCP_CHANNEL_NAME);
      } catch (_) {
        resolve(null);
        return;
      }
      let done = false;
      const timer = setTimeout(function () {
        if (!done) {
          done = true;
          bc.close();
          resolve(null);
        }
      }, timeoutMs);

      bc.onmessage = function (ev) {
        const raw = ev && ev.data;
        const msg = raw && raw.channel === MCP_CHANNEL_NAME && raw.payload ? raw.payload : raw;
        if (!msg || msg.id !== reqId) return;
        done = true;
        clearTimeout(timer);
        bc.close();
        const extracted = extractTextFromMcpResponse(msg);
        resolve(extracted ? Object.assign({ transport: transportLabel || "MCP BroadcastChannel" }, extracted) : null);
      };

      bc.postMessage({ channel: MCP_CHANNEL_NAME, payload: (rpcBuilder || makeArtifactGetRpc)(reqId) });
    });
  }

  async function requestStandaloneReadOnly() {
    const params = typeof window !== "undefined" ? new URLSearchParams(window.location.search) : null;
    const customUrl = params && params.get("snapshot");
    if (isSafeSnapshotUrl(customUrl)) {
      const r = await fetch(customUrl);
      if (r.ok) {
        const text = await r.text();
        const cid = r.headers.get("X-Bitecho-Blob-Cid");
        await verifyCidSha256(text, cid);
        return { text: text, cid: cid, transport: "Standalone Snapshot" };
      }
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
        if (!pr.ok) continue;
        const ptrText = await pr.text();
        let ptr = null;
        try { ptr = JSON.parse(ptrText); } catch (_) { ptr = parseEdn(ptrText); }
        const cid = ptr && (ptr.cid || ptr.target || (ptr.pointer && (ptr.pointer["pointer/target"] || ptr.pointer.target)));
        if (!cid) continue;
        const br = await fetch(origin + "/artifact/v1/blob/" + cid);
        if (!br.ok) continue;
        const text = await br.text();
        await verifyCidSha256(text, cid);
        return { text: text, cid: cid, transport: "Standalone Read-Only" };
      } catch (_) {
        // try next origin
      }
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
  let expandedId = null;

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
      tdState.appendChild(el("span", { className: stateBadgeClass(it.state) }, it.state || "-"));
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
        metaBox.appendChild(el("pre", { className: "detail-pre" },
          "Simon GO: " + String(Boolean(it["simon-go?"])) +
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

  function renderDashboard(stats, meta) {
    currentStats = stats;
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

    const updatedStr = stats.updatedAtMs ? new Date(stats.updatedAtMs).toISOString().replace("T", " ").slice(0, 19) + "Z" : "unknown";
    let foldMetaTxt = "Fold by " + stats.updatedBy + " @ " + updatedStr;
    if (meta.actorFreshness && typeof meta.actorFreshness === "object") {
      const parts = Object.keys(meta.actorFreshness).sort().map(function (a) {
        const f = meta.actorFreshness[a];
        return a + "#" + (f && f.seq !== null && f.seq !== undefined ? f.seq : "?") + (f && f.verified ? "" : "!");
      });
      if (parts.length > 0) foldMetaTxt = "Live fold (" + parts.join(" ") + ") @ " + updatedStr;
    }
    document.getElementById("fold-meta").textContent = foldMetaTxt;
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
      const fetched = await loadSnapshot();
      const snapshot = parseEdn(fetched.text);
      const stats = computeStats(snapshot);
      if (!stats.ok) throw new Error(stats.error);
      renderDashboard(stats, fetched);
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
      isSafeSnapshotUrl: isSafeSnapshotUrl,
      allowedParentOrigin: allowedParentOrigin,
      verifyCidSha256: verifyCidSha256,
      requestStandaloneReadOnly: requestStandaloneReadOnly
    };
  }
})();
