(function () {
  "use strict";

  const CHANNEL = "bitecho-mcp-v1";
  const SANDBOX_FRAME_URL = "/sandbox-frame";
  const SANDBOX_MOUNT_TIMEOUT_MS = 5000;
  const MAX_TEXT_BYTES = 524288;
  const MAX_BINARY_BYTES = 2097152;
  const MAX_BASE64_CHARS = Math.ceil((MAX_BINARY_BYTES * 4) / 3) + 16;
  const MAX_RPC_PARAMS_BYTES = 16384;
  const RELAY_RATE_LIMIT_MAX = 120;
  const RELAY_RATE_WINDOW_MS = 10000;
  const FETCH_TIMEOUT_MS = 15000;
  const RELAY_FETCH_TIMEOUT_MS = 60000;
  // Note: frame-ancestors is enforced via /sandbox-frame HTTP header (ignored in <meta> CSP).
  const STRICT_HTML_CSP =
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none';";
  const READONLY_CSP =
    "default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; form-action 'none'; base-uri 'none';";

  // PR 3: Verified pointers may forward read-only ops and allowlisted Mealy/Peer-RPC ops;
  // /app/ (the key-holder) independently verifies (app_origin, cid) and gates BOTH sensitive reads & mutations.
  const ALLOWED_READONLY_TOOL_OPS = Object.freeze({
    bitecho_node: new Set(["status", "peers", "subnets", "inbox_list"]),
    bitecho_storage: new Set(["artifact_get", "artifact_list"]),
    bitecho_chat: new Set(["list", "history"])
  });
  const ALLOWED_MEALY_RPC_OPS = new Set([
    "mealy/launch",
    "mealy/chat",
    "mealy/traces",
    "mealy/list",
    "mealy/stop"
  ]);
  const ALLOWED_SCI_RPC_OPS = new Set([
    "sci-eval",
    "status",
    "peers",
    "diagnostics",
    "epoch",
    "subnets",
    "datalog-query",
    ":datalog-query"
  ]);
  const FORBIDDEN_CALLER_KEYS = new Set([
    "app_origin",
    "app_cid",
    "appOrigin",
    "appCid",
    "_host_app_origin",
    "_host_app_cid"
  ]);
  const SUBNET_RE = /^[a-zA-Z0-9._/-]+$/;

  const $ = (id) => document.getElementById(id);
  const historyStack = [];
  let historyIndex = -1;
  let navGen = 0;
  let activeIframe = null;
  let activeMountNonce = null;
  let activeBlobUrl = null;
  let activeDownload = null;
  let activeArtifactMeta = null;
  let pendingSandboxMount = null;
  let pendingSandboxInit = null;
  let sandboxMountTimer = null;
  let nextRpcId = 1;
  let relayTimestamps = [];

  function randomHex(byteLen) {
    if (!window.crypto || typeof window.crypto.getRandomValues !== "function") {
      throw new Error("csprng-unavailable");
    }
    const buf = new Uint8Array(byteLen);
    window.crypto.getRandomValues(buf);
    return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function safeDecodeHash() {
    try {
      return decodeURIComponent(window.location.hash.replace(/^#/, "")).trim();
    } catch (_) {
      return "";
    }
  }

  function escapeHtml(s) {
    return String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function normalizeMime(mt) {
    if (!mt || typeof mt !== "string") return "application/octet-stream";
    return mt.split(";")[0].trim().toLowerCase() || "application/octet-stream";
  }

  function inferMimeFromPath(path) {
    if (!path || typeof path !== "string") return null;
    const lc = path.trim().toLowerCase();
    if (lc.endsWith(".html") || lc.endsWith(".htm")) return "text/html";
    if (lc.endsWith(".md")) return "text/markdown";
    if (lc.endsWith(".json")) return "application/json";
    if (lc.endsWith(".edn")) return "application/edn";
    if (lc.endsWith(".txt") || lc.endsWith(".diff") || lc.endsWith(".patch")) return "text/plain";
    if (lc.endsWith(".png")) return "image/png";
    if (lc.endsWith(".jpg") || lc.endsWith(".jpeg")) return "image/jpeg";
    if (lc.endsWith(".webp")) return "image/webp";
    if (lc.endsWith(".gif")) return "image/gif";
    return null;
  }

  function sanitizeFilename(path, cid) {
    const cid8 = (cid || "artifact").slice(0, 8);
    if (!path || typeof path !== "string") return "artifact-" + cid8 + ".bin";
    const segs = path.replace(/\\/g, "/").split("/").filter(Boolean);
    const base = (segs[segs.length - 1] || "")
      .replace(/[\u0000-\u001f"'<>:|?*]/g, "")
      .replace(/\.\.+/g, "")
      .replace(/^\.+/, "")
      .trim();
    return base && base.length <= 128 ? base : "artifact-" + cid8 + ".bin";
  }

  function hasTraversalSegment(path) {
    const segs = String(path || "").split("/");
    return segs.some((seg) => seg === "..");
  }

  function wrapSandboxedHtmlSrcdoc(html) {
    const stripped = String(html || "")
      .replace(/<meta\b[^>]*http-equiv\s*=\s*['"]?refresh['"]?[^>]*>/gis, "")
      .replace(/<base\b[^>]*>/gis, "");
    const cspTag = '<meta http-equiv="Content-Security-Policy" content="' + STRICT_HTML_CSP + '">';
    const headMatch = stripped.match(/^(.*?<head\b[^>]*>)(.*)$/is);
    if (headMatch && !/<(?:script|link)\b/i.test(headMatch[1])) {
      return headMatch[1] + cspTag + headMatch[2];
    }
    const docMatch = stripped.match(/^(\s*<!doctype\b[^>]*>)(.*)$/is);
    if (docMatch) {
      return docMatch[1] + "<head>" + cspTag + "</head>" + docMatch[2];
    }
    return "<!doctype html><head>" + cspTag + "</head>" + stripped;
  }

  function renderMarkdownSafeHtml(md) {
    const raw = String(md || "");
    const bounded = raw.length > MAX_TEXT_BYTES ? raw.slice(0, MAX_TEXT_BYTES) + "\n\n[TRUNCATED]" : raw;
    const lines = bounded.split(/\r?\n/);
    const out = [];
    let inCode = false;
    // Extract [label](url) into placeholders before */**/backtick so * inside URLs never injects <em> into title.
    const fmtInlineText = (s) =>
      s
        .replace(/`([^`]+)`/g, "<code>$1</code>")
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
        .replace(/\*([^*]+)\*/g, "<em>$1</em>");
    const inlineFmt = (s) => {
      const links = [];
      const withPlaceholders = escapeHtml(s).replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_m, label, url) => {
        const idx = links.length;
        links.push([label, url]);
        return "\u0000LINK" + idx + "\u0000";
      });
      let formatted = fmtInlineText(withPlaceholders);
      for (let i = 0; i < links.length; i++) {
        const [label, url] = links[i];
        formatted = formatted.replace(
          "\u0000LINK" + i + "\u0000",
          '<span class="ext-link" title="' + url + '">' + fmtInlineText(label) + "</span>"
        );
      }
      return formatted;
    };

    for (const line of lines) {
      const t = line.trim();
      if (t.startsWith("```")) {
        out.push(inCode ? "</code></pre>" : "<pre><code>");
        inCode = !inCode;
      } else if (inCode) {
        out.push(escapeHtml(line) + "\n");
      } else if (!t) {
        continue;
      } else if (/^#{1,6}\s+/.test(line)) {
        const m = line.match(/^(#{1,6})\s+(.*)$/);
        const lvl = m[1].length;
        out.push("<h" + lvl + ">" + inlineFmt(m[2]) + "</h" + lvl + ">");
      } else if (/^[-*]\s+/.test(t)) {
        out.push("<li>" + inlineFmt(t.slice(2)) + "</li>");
      } else if (t.startsWith("> ")) {
        out.push("<blockquote>" + inlineFmt(t.slice(2)) + "</blockquote>");
      } else {
        out.push("<p>" + inlineFmt(line) + "</p>");
      }
    }
    if (inCode) out.push("</code></pre>");
    return (
      '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="' +
      READONLY_CSP +
      '"><style>body{font-family:ui-sans-serif,system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:20px;line-height:1.6;max-width:860px;margin:0 auto}pre{background:#0b1220;padding:12px;border-radius:6px;overflow-x:auto}code{font-family:ui-monospace,monospace;background:#1e293b;padding:2px 4px;border-radius:4px}pre code{background:transparent;padding:0}blockquote{border-left:3px solid #38bdf8;margin:8px 0;padding-left:12px;color:#94a3b8}.ext-link{color:#38bdf8;text-decoration:underline dotted}</style></head><body>' +
      out.join("\n") +
      "</body></html>"
    );
  }

  function renderCodeSafeHtml(text, mime) {
    let display = String(text || "");
    if (display.length > MAX_TEXT_BYTES) display = display.slice(0, MAX_TEXT_BYTES) + "\n...[TRUNCATED]";
    if (mime === "application/json") {
      try {
        display = JSON.stringify(JSON.parse(display), null, 2);
      } catch (_) {}
    }
    return (
      '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="' +
      READONLY_CSP +
      '"><style>body{margin:0;padding:16px;background:#0b1220;color:#e2e8f0;font-family:ui-monospace,monospace;font-size:12px;white-space:pre-wrap;word-break:break-word}</style></head><body>' +
      escapeHtml(display) +
      "</body></html>"
    );
  }

  function parseTarget(raw, defaultSubnet) {
    const defSub = defaultSubnet || "bitecho.org/dev";
    const s = String(raw || "").trim().replace(/^#+/, "").trim();
    if (!s || /[\u0000-\u001f\\]/.test(s)) return { ok: false, error: "invalid-target" };
    const lc = s.toLowerCase();
    if (/^(https?:|javascript:|data:|file:|blob:|\/\/)/.test(lc)) {
      return { ok: false, error: "external-url-rejected" };
    }
    if (/^[a-f0-9]{64}$/i.test(s)) return { ok: true, kind: "cid", cid: lc, subnet: defSub };
    if (lc.startsWith("cid:")) {
      const c = s.slice(4).trim().toLowerCase();
      return /^[a-f0-9]{64}$/.test(c)
        ? { ok: true, kind: "cid", cid: c, subnet: defSub }
        : { ok: false, error: "invalid-cid" };
    }
    if (s.includes("@")) {
      const idx = s.indexOf("@");
      const sub = s.slice(0, idx).trim();
      const path = s.slice(idx + 1).trim().replace(/^\/+/, "");
      if (!sub || !SUBNET_RE.test(sub) || !path || hasTraversalSegment(path)) {
        return { ok: false, error: "invalid-pointer" };
      }
      return { ok: true, kind: "pointer", subnet: sub, path };
    }
    if (s.startsWith(defSub + "/")) {
      const path = s.slice(defSub.length + 1);
      if (!path || hasTraversalSegment(path)) return { ok: false, error: "invalid-pointer" };
      return { ok: true, kind: "pointer", subnet: defSub, path };
    }
    const segs = s.split("/");
    if (segs.length >= 3 && segs[0].includes(".")) {
      const sub = segs[0] + "/" + segs[1];
      const path = segs.slice(2).join("/");
      if (!SUBNET_RE.test(sub) || !path || hasTraversalSegment(path)) {
        return { ok: false, error: "invalid-pointer" };
      }
      return { ok: true, kind: "pointer", subnet: sub, path };
    }
    const clean = s.replace(/^\/+/, "");
    if (!clean || hasTraversalSegment(clean)) return { ok: false, error: "invalid-pointer" };
    return { ok: true, kind: "pointer", subnet: defSub, path: clean };
  }

  function callMcpBridge(method, params, appEnvelope) {
    return new Promise((resolve, reject) => {
      if (typeof BroadcastChannel === "undefined") {
        return reject(new Error("BroadcastChannel unavailable"));
      }
      const id = nextRpcId++;
      const replyChannel = CHANNEL + "/reply/" + randomHex(12);
      const rbc = new BroadcastChannel(replyChannel);
      const bc = new BroadcastChannel(CHANNEL);
      let settled = false;
      const timeoutMs = appEnvelope ? RELAY_FETCH_TIMEOUT_MS : FETCH_TIMEOUT_MS;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        rbc.close();
        bc.close();
        reject(new Error("MCP bridge timeout — ensure /app/ is open in another tab"));
      }, timeoutMs);

      rbc.onmessage = (ev) => {
        const msg = ev.data;
        if (!msg || msg.channel !== CHANNEL || !msg.payload || msg.payload.id !== id) return;
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        rbc.close();
        bc.close();
        if (msg.payload.error) {
          reject(new Error(msg.payload.error.message || "mcp-bridge-error"));
        } else {
          resolve(msg.payload.result);
        }
      };

      const env = {
        channel: CHANNEL,
        reply_channel: replyChannel,
        payload: { jsonrpc: "2.0", id, method, params }
      };
      if (appEnvelope && appEnvelope.appOrigin && appEnvelope.cid) {
        env.app_origin = appEnvelope.appOrigin;
        env.app_cid = appEnvelope.cid;
        if (appEnvelope.subnet) env.app_subnet = appEnvelope.subnet;
      }
      bc.postMessage(env);
    });
  }

  function validatePreDecodeBounds(sc) {
    if (typeof sc.bytes_length === "number" && sc.bytes_length > MAX_BINARY_BYTES) {
      throw new Error("artifact-too-large (>2 MiB)");
    }
    if (typeof sc.bytes_base64 === "string" && sc.bytes_base64.length > MAX_BASE64_CHARS) {
      throw new Error("artifact-too-large (>2 MiB)");
    }
    if (typeof sc.hex === "string" && sc.hex.length > MAX_BINARY_BYTES * 2) {
      throw new Error("artifact-too-large (>2 MiB)");
    }
    if (typeof sc.text === "string" && sc.text.length > MAX_BINARY_BYTES) {
      throw new Error("artifact-too-large (>2 MiB)");
    }
  }

  function decodeArtifactBytes(sc) {
    validatePreDecodeBounds(sc);
    if (typeof sc.bytes_base64 === "string" && sc.bytes_base64.length > 0) {
      const bin = atob(sc.bytes_base64);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }
    if (typeof sc.hex === "string" && /^[a-f0-9]+$/i.test(sc.hex) && sc.hex.length % 2 === 0) {
      const out = new Uint8Array(sc.hex.length / 2);
      for (let i = 0; i < out.length; i++) out[i] = parseInt(sc.hex.slice(i * 2, i * 2 + 2), 16);
      return out;
    }
    if (typeof sc.text === "string") {
      return new TextEncoder().encode(sc.text);
    }
    return new Uint8Array(0);
  }

  async function sha256Hex(u8) {
    const hashBuf = await window.crypto.subtle.digest("SHA-256", u8);
    return Array.from(new Uint8Array(hashBuf), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function clearViewport() {
    if (sandboxMountTimer) {
      clearTimeout(sandboxMountTimer);
      sandboxMountTimer = null;
    }
    if (activeBlobUrl) {
      URL.revokeObjectURL(activeBlobUrl);
      activeBlobUrl = null;
    }
    activeIframe = null;
    activeMountNonce = null;
    activeDownload = null;
    activeArtifactMeta = null;
    pendingSandboxMount = null;
    pendingSandboxInit = null;
    relayTimestamps = [];
    $("viewport").innerHTML = "";
    $("btn-download").classList.add("hidden");
  }

  function setStatus(text, cls) {
    const el = $("prov-badge");
    el.textContent = text;
    el.className = "badge " + (cls || "badge-muted");
  }

  // Deep recursive stripping of caller-supplied app_origin/app_cid/_host_* keys;
  // rejects nesting depth > 16 (Axiom/Prism L2).
  function stripCallerAppFields(val, depth) {
    const d = depth || 0;
    if (d > 16) throw new Error("relay-params-depth-exceeded");
    if (val === null || val === undefined || typeof val !== "object") return val;
    if (Array.isArray(val)) return val.map((item) => stripCallerAppFields(item, d + 1));
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (FORBIDDEN_CALLER_KEYS.has(k)) continue;
      out[k] = stripCallerAppFields(v, d + 1);
    }
    return out;
  }

  function checkRelayPolicy(p, meta) {
    if (!meta || meta.signatureVerified !== true || !meta.appOrigin) {
      return { ok: false, error: "relay-requires-verified-pointer" };
    }
    const now = Date.now();
    relayTimestamps = relayTimestamps.filter((t) => now - t < RELAY_RATE_WINDOW_MS);
    if (relayTimestamps.length >= RELAY_RATE_LIMIT_MAX) {
      return { ok: false, error: "relay-rate-limited" };
    }
    let serializedLen = 0;
    try {
      serializedLen = JSON.stringify(p.params || {}).length;
    } catch (_) {
      return { ok: false, error: "relay-invalid-params" };
    }
    if (serializedLen > MAX_RPC_PARAMS_BYTES) {
      return { ok: false, error: "relay-params-too-large" };
    }
    let baseClean = {};
    try {
      baseClean =
        p.params && typeof p.params === "object" && !Array.isArray(p.params)
          ? stripCallerAppFields(p.params, 0)
          : {};
    } catch (err) {
      return { ok: false, error: err.message || "relay-params-depth-exceeded" };
    }
    if (p.method === "ping" || p.method === "tools/list") {
      relayTimestamps.push(now);
      return { ok: true, params: baseClean };
    }
    if (p.method === "tools/call") {
      const toolName = typeof baseClean.name === "string" ? baseClean.name : "";
      const args = baseClean.arguments && typeof baseClean.arguments === "object" ? baseClean.arguments : {};
      const allowedOps = ALLOWED_READONLY_TOOL_OPS[toolName];
      const op = typeof args.op === "string" ? args.op : "";
      if (allowedOps && allowedOps.has(op)) {
        relayTimestamps.push(now);
        return { ok: true, params: baseClean };
      }
      if (toolName === "bitecho_ctl") {
        const cmd = typeof args.cmd === "string" ? args.cmd : "";
        const nestedOp = args.args && typeof args.args.op === "string" ? args.args.op : "";
        if (
          cmd === "rpc-responses" ||
          (cmd === "rpc" && (ALLOWED_MEALY_RPC_OPS.has(nestedOp) || ALLOWED_SCI_RPC_OPS.has(nestedOp)))
        ) {
          relayTimestamps.push(now);
          return { ok: true, params: baseClean };
        }
      }
      return { ok: false, error: "relay-tool-not-allowed" };
    }
    return { ok: false, error: "relay-method-not-allowed" };
  }

  const MEDIA_RENDERERS = {
    "text/html": async (u8, meta, myGen) => {
      if (u8.length > MAX_TEXT_BYTES) throw new Error("artifact-too-large (>512 KiB)");
      if (myGen !== navGen) return;
      const html = new TextDecoder("utf-8").decode(u8);
      const wrapped = wrapSandboxedHtmlSrcdoc(html);

      const iframe = document.createElement("iframe");
      iframe.setAttribute("sandbox", "allow-scripts");
      iframe.setAttribute("referrerpolicy", "no-referrer");

      // Only verified signed pointers receive a mount_nonce + postMessage init handshake.
      const allowRelay = meta.signatureVerified === true && Boolean(meta.appOrigin);
      const mountNonce = allowRelay ? randomHex(16) : null;

      $("viewport").innerHTML = "";
      activeIframe = iframe;
      activeMountNonce = mountNonce;
      activeArtifactMeta = meta;
      pendingSandboxInit = null;
      pendingSandboxMount = {
        gen: myGen,
        iframe,
        html: wrapped,
        allowRelay,
        mountNonce,
        meta
      };
      $("viewport").appendChild(iframe);
      sandboxMountTimer = setTimeout(() => {
        if (myGen === navGen && pendingSandboxMount && pendingSandboxMount.iframe === iframe) {
          clearViewport();
          setStatus("Error: sandbox-frame-timeout", "badge-err");
        }
      }, SANDBOX_MOUNT_TIMEOUT_MS);
      iframe.setAttribute("src", SANDBOX_FRAME_URL);
    },
    "text/markdown": async (u8, _meta, myGen) => {
      if (u8.length > MAX_TEXT_BYTES) throw new Error("artifact-too-large (>512 KiB)");
      if (myGen !== navGen) return;
      const md = new TextDecoder("utf-8").decode(u8);
      const iframe = document.createElement("iframe");
      iframe.setAttribute("sandbox", "");
      iframe.setAttribute("referrerpolicy", "no-referrer");
      iframe.setAttribute("srcdoc", renderMarkdownSafeHtml(md));
      $("viewport").innerHTML = "";
      $("viewport").appendChild(iframe);
    },
    "code-text": async (u8, meta, myGen) => {
      if (u8.length > MAX_TEXT_BYTES) throw new Error("artifact-too-large (>512 KiB)");
      if (myGen !== navGen) return;
      const txt = new TextDecoder("utf-8").decode(u8);
      const iframe = document.createElement("iframe");
      iframe.setAttribute("sandbox", "");
      iframe.setAttribute("referrerpolicy", "no-referrer");
      iframe.setAttribute("srcdoc", renderCodeSafeHtml(txt, meta.mime));
      $("viewport").innerHTML = "";
      $("viewport").appendChild(iframe);
    },
    image: async (u8, meta, myGen) => {
      if (u8.length > MAX_BINARY_BYTES) throw new Error("artifact-too-large (>2 MiB)");
      if (myGen !== navGen) return;
      const blob = new Blob([u8], { type: meta.mime });
      activeBlobUrl = URL.createObjectURL(blob);
      const stage = document.createElement("div");
      stage.className = "image-stage";
      const img = document.createElement("img");
      img.src = activeBlobUrl;
      img.alt = sanitizeFilename(meta.path, meta.cid);
      stage.appendChild(img);
      $("viewport").innerHTML = "";
      $("viewport").appendChild(stage);
    },
    binary: async (u8, meta, myGen) => {
      if (u8.length > MAX_BINARY_BYTES) throw new Error("artifact-too-large (>2 MiB)");
      if (myGen !== navGen) return;
      const stage = document.createElement("div");
      stage.className = "binary-stage";
      const previewLen = Math.min(u8.length, 512);
      const hex = Array.from(u8.subarray(0, previewLen), (b) => b.toString(16).padStart(2, "0")).join(" ");
      stage.textContent =
        "Binary / Unhandled Media Type: " + meta.mime + "\n" +
        "CID: " + meta.cid + "\n" +
        "Size: " + u8.length + " bytes\n\n" +
        "Hex Preview (first " + previewLen + " B):\n" + hex;
      $("viewport").innerHTML = "";
      $("viewport").appendChild(stage);
    }
  };

  function pickRenderer(mime) {
    if (mime === "text/html") return MEDIA_RENDERERS["text/html"];
    if (mime === "text/markdown") return MEDIA_RENDERERS["text/markdown"];
    if (["application/json", "application/edn", "text/plain", "text/x-diff"].includes(mime)) {
      return MEDIA_RENDERERS["code-text"];
    }
    if (["image/png", "image/jpeg", "image/webp", "image/gif"].includes(mime)) {
      return MEDIA_RENDERERS.image;
    }
    return MEDIA_RENDERERS.binary;
  }

  async function navigate(rawTarget, pushHistory) {
    const defSub = $("subnet-select").value;
    const parsed = parseTarget(rawTarget, defSub);
    if (!parsed.ok) {
      setStatus("Invalid target: " + parsed.error, "badge-err");
      return;
    }
    const myGen = ++navGen;
    $("url-input").value = rawTarget;
    if (pushHistory) {
      if (historyStack[historyIndex] !== rawTarget) {
        historyStack.splice(historyIndex + 1);
        historyStack.push(rawTarget);
        historyIndex = historyStack.length - 1;
      }
    }
    $("btn-back").disabled = historyIndex <= 0;
    $("btn-fwd").disabled = historyIndex >= historyStack.length - 1;

    clearViewport();
    setStatus("Fetching...", "badge-info");

    try {
      const args = parsed.kind === "cid"
        ? { op: "artifact_get", subnet_id: parsed.subnet, cid: parsed.cid }
        : { op: "artifact_get", subnet_id: parsed.subnet, path: parsed.path };
      const res = await callMcpBridge("tools/call", { name: "bitecho_storage", arguments: args });
      if (myGen !== navGen) return;

      const sc = (res && (res.structuredContent || res)) || {};
      if (sc.ok === false || !sc.cid) {
        throw new Error(sc.error || "artifact-not-found");
      }
      const u8 = decodeArtifactBytes(sc);
      const computedCid = await sha256Hex(u8);
      if (myGen !== navGen) return;

      if (computedCid !== String(sc.cid).toLowerCase()) {
        throw new Error("artifact-cid-mismatch");
      }

      const resolvedPath = sc.path || parsed.path || "";
      // Signed-path extension takes strict precedence over unsigned blob media_type (Axiom H1 / Lumen 277#2).
      const mime = inferMimeFromPath(resolvedPath) || normalizeMime(sc.media_type);
      const sigVerified = parsed.kind === "pointer" && sc.signature_verified === true && Boolean(sc.authority);
      const appOrigin = sigVerified ? "bitecho-app://" + sc.authority + "/" + resolvedPath : null;
      const meta = {
        kind: parsed.kind,
        cid: computedCid,
        subnet: sc.subnet_id || parsed.subnet,
        path: resolvedPath,
        authority: sc.authority || "",
        signatureVerified: sigVerified,
        appOrigin,
        mime
      };

      $("media-badge").textContent = mime;
      $("media-badge").classList.remove("hidden");
      $("cid-badge").textContent = "CID: " + computedCid.slice(0, 16) + "...";
      $("cid-badge").classList.remove("hidden");
      $("size-badge").textContent = u8.length + " B";
      $("size-badge").classList.remove("hidden");
      if (sigVerified) {
        setStatus("Verified Pointer (Confirm-Gated Relay)", "badge-ok");
        $("auth-badge").textContent = "Author: " + meta.authority.slice(0, 18) + "...";
        $("auth-badge").classList.remove("hidden");
      } else {
        setStatus(
          parsed.kind === "cid" ? "Unpointed CID · RPC Relay Disabled" : "Unverified · RPC Relay Disabled",
          "badge-warn"
        );
        $("auth-badge").classList.add("hidden");
      }

      activeDownload = { u8, filename: sanitizeFilename(meta.path, computedCid), mime };
      $("btn-download").classList.remove("hidden");

      const renderer = pickRenderer(mime);
      await renderer(u8, meta, myGen);
    } catch (e) {
      if (myGen !== navGen) return;
      setStatus("Error: " + e.message, "badge-err");
    }
  }

  function triggerNavigation(target) {
    const trimmed = String(target || "").trim();
    if (!trimmed) return;
    const encoded = encodeURIComponent(trimmed);
    const currentRaw = window.location.hash.replace(/^#/, "");
    if (currentRaw !== encoded) {
      window.location.hash = encoded;
    } else {
      navigate(trimmed, false);
    }
  }

  // Strictly scoped postMessage handler for /sandbox-frame handshake + verified read-only RPC relay
  // (ev.origin === "null" + ev.source === activeIframe.contentWindow + mount_nonce + generation pinning).
  window.addEventListener("message", async (ev) => {
    if (ev.origin !== "null") return;
    if (!activeIframe || ev.source !== activeIframe.contentWindow) return;
    const msg = ev.data;
    if (!msg || typeof msg !== "object") return;

    // Step 1: /sandbox-frame signals ready -> send one-shot HTML mount payload.
    if (msg.type === "bitecho-sandbox-ready") {
      if (pendingSandboxMount && pendingSandboxMount.gen === navGen && pendingSandboxMount.iframe === activeIframe) {
        if (sandboxMountTimer) {
          clearTimeout(sandboxMountTimer);
          sandboxMountTimer = null;
        }
        const m = pendingSandboxMount;
        pendingSandboxMount = null;
        pendingSandboxInit = m.allowRelay
          ? { gen: m.gen, iframe: m.iframe, mountNonce: m.mountNonce, meta: m.meta }
          : null;
        if (m.iframe.contentWindow) {
          m.iframe.contentWindow.postMessage({ type: "bitecho-sandbox-mount", html: m.html }, "*");
        }
      }
      return;
    }

    // Step 2: /sandbox-frame finished document.write/close -> send init handshake ONLY for verified pointers.
    if (msg.type === "bitecho-sandbox-mounted") {
      if (pendingSandboxInit && pendingSandboxInit.gen === navGen && pendingSandboxInit.iframe === activeIframe) {
        const init = pendingSandboxInit;
        pendingSandboxInit = null;
        if (init.iframe.contentWindow) {
          init.iframe.contentWindow.postMessage(
            {
              channel: CHANNEL,
              type: "init",
              mount_nonce: init.mountNonce,
              app_origin: init.meta.appOrigin,
              app_cid: init.meta.cid,
              relay_mode: "confirm-gated"
            },
            "*"
          );
        }
      }
      return;
    }

    // Step 3: Verified confirm-gated JSON-RPC relay (host /app/ verifies pointer & gates sensitive reads + mutations).
    if (!activeArtifactMeta || activeArtifactMeta.signatureVerified !== true || !activeMountNonce) return;
    if (msg.channel !== CHANNEL || msg.mount_nonce !== activeMountNonce) return;
    const p = msg.payload;
    if (!p || p.jsonrpc !== "2.0" || !p.method) return;

    const reqGen = navGen;
    const reqIframe = activeIframe;
    const reqNonce = activeMountNonce;
    const reqMeta = activeArtifactMeta;
    const policy = checkRelayPolicy(p, reqMeta);
    if (!policy.ok) {
      if (reqGen === navGen && reqIframe === activeIframe && reqNonce === activeMountNonce && reqIframe.contentWindow) {
        reqIframe.contentWindow.postMessage(
          {
            channel: CHANNEL,
            payload: { jsonrpc: "2.0", id: p.id, error: { code: -32003, message: policy.error } }
          },
          "*"
        );
      }
      return;
    }

    try {
      const result = await callMcpBridge(p.method, policy.params, reqMeta);
      if (reqGen === navGen && reqIframe === activeIframe && reqNonce === activeMountNonce && reqIframe.contentWindow) {
        reqIframe.contentWindow.postMessage(
          { channel: CHANNEL, payload: { jsonrpc: "2.0", id: p.id, result } },
          "*"
        );
      }
    } catch (err) {
      if (reqGen === navGen && reqIframe === activeIframe && reqNonce === activeMountNonce && reqIframe.contentWindow) {
        reqIframe.contentWindow.postMessage(
          {
            channel: CHANNEL,
            payload: { jsonrpc: "2.0", id: p.id, error: { code: -32001, message: err.message } }
          },
          "*"
        );
      }
    }
  });

  $("nav-form").addEventListener("submit", (e) => {
    e.preventDefault();
    triggerNavigation($("url-input").value);
  });

  $("btn-back").addEventListener("click", () => {
    if (historyIndex > 0) {
      historyIndex--;
      navigate(historyStack[historyIndex], false);
    }
  });

  $("btn-fwd").addEventListener("click", () => {
    if (historyIndex < historyStack.length - 1) {
      historyIndex++;
      navigate(historyStack[historyIndex], false);
    }
  });

  $("btn-reload").addEventListener("click", () => {
    const val = $("url-input").value.trim();
    if (val) navigate(val, false);
  });

  $("btn-download").addEventListener("click", () => {
    if (!activeDownload) return;
    const blob = new Blob([activeDownload.u8], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = activeDownload.filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  document.querySelectorAll(".pill-btn[data-target], .pill-btn[data-bookmark]").forEach((btn) => {
    btn.addEventListener("click", () => {
      triggerNavigation(btn.getAttribute("data-target") || btn.getAttribute("data-bookmark"));
    });
  });

  window.addEventListener("hashchange", () => {
    const h = safeDecodeHash();
    if (h) navigate(h, true);
  });

  (async function boot() {
    try {
      await callMcpBridge("ping", {});
      $("bridge-status").textContent = "MCP Bridge: Connected";
      $("bridge-status").className = "badge badge-ok";
    } catch (_) {
      $("bridge-status").textContent = "MCP Bridge: Open /app/ tab";
      $("bridge-status").className = "badge badge-warn";
    }
    const initial = safeDecodeHash();
    if (initial) navigate(initial, true);
  })();
})();
