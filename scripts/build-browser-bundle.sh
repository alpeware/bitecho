#!/usr/bin/env bash
# scripts/build-browser-bundle.sh
# Compiles the Bitecho CLJS browser client into a deterministic static bundle,
# normalizes compiler-emitted gensym counters ($dyn_* and macro gensyms) so consecutive
# CLJS :simple builds are 100% byte-for-byte identical, computes Subresource Integrity (SRI)
# hashes (SHA-384 and SHA-256), generates dist/index.html with CSP and SRI script tags,
# verifies reproducible determinism across consecutive builds, and syncs to clj-web/public/app.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${ROOT_DIR}"

echo "=== Bitecho Browser Bundle Build ==="
echo "Working directory: ${ROOT_DIR}"

# 1. Clean and prepare dist directory
mkdir -p dist
rm -rf target/cljs-browser target/cljs-browse2 target/cljs-browser-advanced target/bundle-verify
mkdir -p target/bundle-verify

# 2. Compile bitecho.browser-main & lazy bitecho.browser-sci via ClojureScript :modules (:optimizations :advanced)
echo "Compiling bitecho.browser-main + lazy bitecho.browser-sci via ClojureScript (:optimizations :advanced :modules)..."
# shellcheck disable=SC2086
SORTED_CP="$("${SCRIPT_DIR}/lib/sorted-classpath.sh" ${BITECHO_CLJ_OPTS:-} -M:build-browser)"
java -cp "${SORTED_CP}" clojure.main -e '
(require (quote [cljs.build.api :as b]))
(b/build (b/inputs "src/bitecho/browser_main.cljs" "src/bitecho/browser_sci.cljs")
         {:output-dir "target/cljs-browser/out"
          :externs ["resources/closure-externs.js"]
          :output-wrapper true
          :parallel-build false
          :optimizations :advanced
          :modules {:cljs-base {:entries #{(quote bitecho.browser-main)}
                                :output-to "dist/bitecho-browser.js"}
                    :sci {:entries #{(quote bitecho.browser-sci)}
                          :output-to "dist/bitecho-sci.js"
                          :depends-on #{:cljs-base}}}})'

if [ ! -f "dist/bitecho-browser.js" ] || [ ! -f "dist/bitecho-sci.js" ]; then
  echo "ERROR: dist/bitecho-browser.js or dist/bitecho-sci.js was not generated!" >&2
  exit 1
fi

normalize_bundle() {
  local bundle_file="$1"
  python3 -c "
import re, sys
path = '$bundle_file'
with open(path, 'r', encoding='utf-8') as f:
    content = f.read()

dyn_map = {}
def repl_dyn(m):
    orig = m.group(0)
    if orig not in dyn_map:
        dyn_map[orig] = f'\$dyn_{len(dyn_map) + 1}'
    return dyn_map[orig]
content = re.sub(r'\\\$dyn_[0-9]+', repl_dyn, content)

gen_map = {}
def repl_gen(m):
    prefix = m.group(1)
    orig = m.group(0)
    if orig not in gen_map:
        gen_map[orig] = f'{prefix}{len(gen_map) + 1}'
    return gen_map[orig]
content = re.sub(r'(map__|p__|vec__|seq__|first__|G__|t_cljs\\\$core|meta)[0-9]+', repl_gen, content)
content = content.replace('target/cljs-browse2/out', 'target/cljs-browser/out')

with open(path, 'w', encoding='utf-8') as f:
    f.write(content)
"
}

normalize_bundle "dist/bitecho-browser.js"
normalize_bundle "dist/bitecho-sci.js"
cp dist/bitecho-browser.js dist/bitecho-browser.min.js

BUNDLE_SIZE=$(wc -c < "dist/bitecho-browser.js")
SCI_BUNDLE_SIZE=$(wc -c < "dist/bitecho-sci.js")
echo "Generated dist/bitecho-browser.js (${BUNDLE_SIZE} bytes) + lazy dist/bitecho-sci.js (${SCI_BUNDLE_SIZE} bytes)"

# 3. Compute Subresource Integrity (SRI) hashes
echo "Computing Subresource Integrity (SRI) hashes..."
SHA384_BASE64=$(openssl dgst -sha384 -binary dist/bitecho-browser.js | openssl base64 -A)
SHA256_BASE64=$(openssl dgst -sha256 -binary dist/bitecho-browser.js | openssl base64 -A)

SRI_384="sha384-${SHA384_BASE64}"
SRI_256="sha256-${SHA256_BASE64}"

printf "%s\n%s\n" "${SRI_384}" "${SRI_256}" > dist/bitecho-browser.js.sri
echo "Written dist/bitecho-browser.js.sri:"
cat dist/bitecho-browser.js.sri

SCI_SHA384_BASE64=$(openssl dgst -sha384 -binary dist/bitecho-sci.js | openssl base64 -A)
SCI_SHA256_BASE64=$(openssl dgst -sha256 -binary dist/bitecho-sci.js | openssl base64 -A)
SCI_SRI_384="sha384-${SCI_SHA384_BASE64}"
SCI_SRI_256="sha256-${SCI_SHA256_BASE64}"
printf "%s\n%s\n" "${SCI_SRI_384}" "${SCI_SRI_256}" > dist/bitecho-sci.js.sri
echo "Written dist/bitecho-sci.js.sri:"
cat dist/bitecho-sci.js.sri

# 4a. Extract legacy dashboard script to dist/legacy.js with strict SHA-384 SRI (BIP-017b: zero inline <script>)
echo "Generating dist/legacy.js and dist/legacy.js.sri..."
cat <<'LEGACY_EOF' > dist/legacy.js
(function () {
  const log = document.getElementById("outputLog");
  const anchorAddrEl = document.getElementById("anchorAddress");
  const anchorPubEl = document.getElementById("anchorPubkey");
  const burnedEl = document.getElementById("burnedDisplay");
  const approvedEl = document.getElementById("approvedCount");
  const deniedEl = document.getElementById("deniedCount");
  const teamCallEl = document.getElementById("teamCallDisplay");
  const keyModeSel = document.getElementById("keyModeSelect");
  const fidoNameEl = document.getElementById("fidoName");
  const fidoAaguidEl = document.getElementById("fidoAaguid");
  const fidoLevelEl = document.getElementById("fidoLevel");
  const fidoStatusBadge = document.getElementById("fidoStatusBadge");
  const fidoWarningEl = document.getElementById("fidoWarning");

  const offersTable = document.getElementById("offersTable");
  const offersTbody = document.getElementById("offersTbody");
  const noOffersMsg = document.getElementById("noOffersMsg");
  const offersCountBadge = document.getElementById("offersCountBadge");

  const agentsTable = document.getElementById("agentsTable");
  const agentsTbody = document.getElementById("agentsTbody");
  const noAgentsMsg = document.getElementById("noAgentsMsg");
  const agentsCountBadge = document.getElementById("agentsCountBadge");

  const meshStatusBadge = document.getElementById("meshStatusBadge");
  const connectMeshBtn = document.getElementById("connectMeshBtn");
  const targetPeerInput = document.getElementById("targetPeerInput");
  const openChannelBtn = document.getElementById("openChannelBtn");
  const sessionsCountBadge = document.getElementById("sessionsCountBadge");
  const noSessionsMsg = document.getElementById("noSessionsMsg");
  const sessionsList = document.getElementById("sessionsList");
  const activePeerLabel = document.getElementById("activePeerLabel");
  const chatMessages = document.getElementById("chatMessages");
  const chatInput = document.getElementById("chatInput");
  const sendMessageBtn = document.getElementById("sendMessageBtn");

  function sanitizeLogData(obj) {
    if (!obj || typeof obj !== "object") return obj;
    if (Array.isArray(obj)) return obj.map(sanitizeLogData);
    const forbidden = new Set([
      "seed", "seed-bytes", "seed_bytes", "seedBytes",
      "private-key", "private_key", "privateKey", "privkey",
      "privkey-bytes", "privkey_bytes", "privkeyBytes",
      "privkey-hex", "privkey_hex", "privkeyHex",
      "cold-privkey", "cold_privkey", "coldPrivkey",
      "keypair", "id", "rawId", "raw_id", "raw-id",
      "userHandle", "user_handle", "user-handle",
      "x25519", "ephemeral-priv", "ephemeral_priv", "ephemeralPriv",
      "tx-key", "tx_key", "txKey", "rx-key", "rx_key", "rxKey",
      "session-keys", "session_keys", "sessionKeys",
      "shared-secret", "shared_secret", "sharedSecret",
      "prfOutput", "prf_output", "prf-output",
      "backup-seed", "backup_seed", "backupSeed"
    ]);
    const clean = {};
    for (const k of Object.keys(obj)) {
      if (!forbidden.has(k)) {
        clean[k] = sanitizeLogData(obj[k]);
      }
    }
    return clean;
  }

  function writeLog(title, data) {
    const time = new Date().toISOString().substring(11, 19);
    const cleanData = data ? sanitizeLogData(data) : null;
    const text = "[" + time + "] " + title + (cleanData ? "\n" + JSON.stringify(cleanData, null, 2) : "");
    log.textContent = text + "\n\n" + log.textContent.slice(0, 5000);
  }

  function updateUI(dash) {
    if (!dash) return;
    const ident = dash.identity || {};
    const acct = dash.accounting || {};

    anchorAddrEl.textContent = ident.address || dash["anchor-address"] || dash.anchorAddress || "Not initialized";
    anchorPubEl.textContent = (ident["anchor-pubkey"] || dash["anchor-pubkey"] || dash.anchorPubkey || "").slice(0, 32) + "...";
    const hwLockedBadge = document.getElementById("hardwareLockedBadge");
    const isHwLocked = Boolean(ident["hardware-locked"] || ident.hardwareLocked || dash["hardware-locked"] || dash.hardwareLocked);
    if (hwLockedBadge) {
      hwLockedBadge.style.display = isHwLocked ? "inline-block" : "none";
    }
    burnedEl.textContent = (acct["burned-ech"] ?? dash["total-burned"] ?? dash.totalBurned ?? 0) + " ECH";
    approvedEl.textContent = acct["offers-approved"] ?? dash["offers-approved"] ?? dash.offersApproved ?? 0;
    deniedEl.textContent = acct["offers-denied"] ?? dash["offers-denied"] ?? dash.offersDenied ?? 0;

    const balanceEl = document.getElementById("balanceDisplay");
    if (balanceEl) {
      const bal = acct.balance ?? dash.balance ?? 0;
      balanceEl.textContent = Number(bal).toLocaleString() + " ECH";
    }

    const tc = dash["team-call-subnet"] || dash.teamCallSubnet;
    if (tc && (tc["subnet-id"] || tc.subnetId)) {
      const sid = tc["subnet-id"] || tc.subnetId;
      const topic = tc["topic-name"] || tc.topic || sid;
      teamCallEl.textContent = topic + " (" + sid.slice(0, 24) + "...)";
    } else {
      teamCallEl.textContent = "None (Idle)";
    }

    const fido = dash["fido-authenticator"] || dash.fidoAuthenticator;
    if (fido) {
      fidoNameEl.textContent = fido["authenticator-name"] || fido.authenticatorName || (fido.metadata && fido.metadata.description) || fido.label || "Hardware Key";
      fidoAaguidEl.textContent = fido.aaguid || (fido.metadata && fido.metadata.aaguid) || "unknown";
      fidoLevelEl.textContent = fido["certification-level"] || fido.certificationLevel || (fido.metadata && fido.metadata["certification-level"]) || fido.strength || "UNVERIFIED";
      fidoStatusBadge.textContent = "[ " + (fido["verification-status"] || fido.verificationStatus || "UNVERIFIED") + " ]";
      fidoWarningEl.textContent = fido.warning || "UNVERIFIED: MDS v3 validation pending full chain checks.";
    }

    // Render Offers
    const rawOffers = dash["pending-offers"] || dash.pendingOffers || [];
    const offers = Array.isArray(rawOffers) ? rawOffers : Object.values(rawOffers);
    offersCountBadge.textContent = offers.length + " Pending";
    if (offers.length === 0) {
      offersTable.style.display = "none";
      noOffersMsg.style.display = "block";
    } else {
      offersTable.style.display = "table";
      noOffersMsg.style.display = "none";
      offersTbody.innerHTML = "";
      offers.forEach(function (off) {
        const tr = document.createElement("tr");
        const id = off["offer-id"] || off.offerId;
        tr.innerHTML = "<td><code class='mono'>" + id + "</code></td>" +
          "<td><span class='mono'>" + (off["peer-id"] || off.peerId || "peer").slice(0, 16) + "...</span></td>" +
          "<td>" + (off["service-type"] || off.serviceType || "inference") + "</td>" +
          "<td>" + (off.burn || off["burn-amount"] || 100) + " ECH</td>" +
          "<td><span class='badge badge-warning'>PENDING</span></td>" +
          "<td style='text-align: right;'>" +
            "<button class='btn btn-success' style='margin-right: 6px;' data-approve='" + id + "'>Approve</button>" +
            "<button class='btn btn-danger' data-deny='" + id + "'>Deny</button>" +
          "</td>";
        offersTbody.appendChild(tr);
      });

      offersTbody.querySelectorAll("button[data-approve]").forEach(function (btn) {
        btn.onclick = function () {
          const id = btn.getAttribute("data-approve");
          writeLog("Human Anchor approving offer: " + id);
          const res = globalThis.BitechoBrowser.approveOffer(id);
          if (!res || res.ok === false) {
            writeLog("Approve offer failed: " + ((res && res.error) || "error"), res);
            return;
          }
          selectedSessionId = id;
          writeLog("Human Anchor approved offer: " + id);
          updateUI(res.dashboard);
          renderChatAndSessions(globalThis.BitechoBrowser.getStatus());
        };
      });

      offersTbody.querySelectorAll("button[data-deny]").forEach(function (btn) {
        btn.onclick = function () {
          const id = btn.getAttribute("data-deny");
          writeLog("Human Anchor denied offer: " + id);
          const res = globalThis.BitechoBrowser.denyOffer(id, "rejected-by-human");
          updateUI(res.dashboard);
          renderChatAndSessions(globalThis.BitechoBrowser.getStatus());
        };
      });
    }

    // Render Agents
    const rawAgents = dash["supervised-agents"] || dash.supervisedAgents || [];
    const agents = Array.isArray(rawAgents) ? rawAgents : Object.values(rawAgents);
    agentsCountBadge.textContent = agents.length + " Agents";
    if (agents.length === 0) {
      agentsTable.style.display = "none";
      noAgentsMsg.style.display = "block";
    } else {
      agentsTable.style.display = "table";
      noAgentsMsg.style.display = "none";
      agentsTbody.innerHTML = "";
      agents.forEach(function (ag) {
        const tr = document.createElement("tr");
        const aid = ag["agent-id"] || ag.agentId;
        const status = ag.status || "active";
        const isRevoked = status === "revoked";
        const badgeClass = isRevoked ? "badge-danger" : "badge-success";
        tr.innerHTML = "<td><strong>" + aid + "</strong></td>" +
          "<td><span class='mono'>" + (ag["hot-pubkey"] || ag.hotPubkey || ag.address || "").slice(0, 24) + "...</span></td>" +
          "<td><span class='badge " + badgeClass + "'>" + String(status).toUpperCase() + "</span></td>" +
          "<td>" + ((ag.permissions || []).join(", ") || "read, delegate") + "</td>" +
          "<td>" + (ag["activity-count"] || ag.activityCount || 0) + "</td>" +
          "<td style='text-align: right;'>" +
            (isRevoked ? "<span style='color: var(--text-muted); font-size: 0.8rem;'>Revoked</span>" :
              "<button class='btn btn-danger' data-revoke='" + aid + "'>Revoke DAC</button>") +
          "</td>";
        agentsTbody.appendChild(tr);
      });

      agentsTbody.querySelectorAll("button[data-revoke]").forEach(function (btn) {
        btn.onclick = function () {
          const aid = btn.getAttribute("data-revoke");
          writeLog("Human Anchor revoked DAC for agent: " + aid);
          const res = globalThis.BitechoBrowser.revokeAgentDac(aid, "manual-operator-revocation");
          updateUI(res.dashboard);
        };
      });
    }
  }

  let selectedSessionId = null;
  const knownOpenSessionIds = new Set();
  let lastRenderedChatJson = null;

  function syncPeerControlsForSelection(rawSessions, pubkeyToPetname) {
    if (!selectedSessionId || !rawSessions || !rawSessions[selectedSessionId]) return;
    const s = rawSessions[selectedSessionId];
    const peerHex = s.peer || s.peerId || "peer";
    const peerLabel = s.peer_petname || s["peer-petname"] || pubkeyToPetname[peerHex] || (peerHex.slice(0, 14) + "...");
    const peerHandle = pubkeyToPetname[peerHex] || peerHex;
    if (targetPeerInput && document.activeElement !== targetPeerInput) {
      targetPeerInput.value = peerHandle;
    }
    if (activePeerLabel) {
      activePeerLabel.textContent = "Peer: " + peerLabel + " (" + selectedSessionId.slice(0, 8) + ")";
    }
    if (chatInput) {
      chatInput.placeholder = "Type sealed message to " + peerLabel + "...";
    }
  }

  function renderChatAndSessions(status) {
    if (!status) return;
    const balanceEl = document.getElementById("balanceDisplay");
    if (balanceEl && status.balance != null) {
      balanceEl.textContent = Number(status.balance).toLocaleString() + " ECH";
    }

    // 1. Mesh Connection Status
    if (meshStatusBadge) {
      if (status.meshConnected) {
        const nodes = (status.connectedNodes && status.connectedNodes.length > 0)
          ? status.connectedNodes.join(", ")
          : "node1";
        meshStatusBadge.className = "badge badge-success";
        meshStatusBadge.textContent = "CONNECTED (" + nodes + ")";
        if (connectMeshBtn) {
          connectMeshBtn.textContent = "Mesh Connected";
          connectMeshBtn.disabled = true;
          connectMeshBtn.className = "btn btn-outline";
        }
      } else if (status.phase === "dialing" || status.phase === "connecting") {
        meshStatusBadge.className = "badge badge-warning";
        meshStatusBadge.textContent = "CONNECTING...";
        if (connectMeshBtn) {
          connectMeshBtn.textContent = "Connecting...";
          connectMeshBtn.disabled = true;
        }
      } else {
        meshStatusBadge.className = "badge badge-danger";
        meshStatusBadge.textContent = "DISCONNECTED";
        if (connectMeshBtn) {
          connectMeshBtn.textContent = "Connect Live Devnet Mesh";
          connectMeshBtn.disabled = false;
          connectMeshBtn.className = "btn btn-success";
        }
      }
    }

    // 2. Active Sealed Sessions
    const rawSessions = status.sessions || {};
    const petnames = status.petnames || {};
    const pubkeyToPetname = {};
    Object.keys(petnames).forEach(function (k) {
      pubkeyToPetname[petnames[k]] = k;
    });
    const sessEntries = Array.isArray(rawSessions)
      ? rawSessions
      : Object.entries(rawSessions).map(function (entry) {
          return Object.assign({ sessionId: entry[0] }, entry[1]);
        });

    const openEntries = sessEntries.filter(function (s) {
      return String(s.state || s.status || "open").toUpperCase() === "OPEN";
    });
    let newlyOpenedId = null;
    openEntries.forEach(function (s) {
      if (s.sessionId && !knownOpenSessionIds.has(s.sessionId)) {
        knownOpenSessionIds.add(s.sessionId);
        newlyOpenedId = s.sessionId;
      }
    });
    if (newlyOpenedId) {
      selectedSessionId = newlyOpenedId;
    }
    if (selectedSessionId && !rawSessions[selectedSessionId]) {
      selectedSessionId = null;
    }
    if (!selectedSessionId && openEntries.length > 0) {
      selectedSessionId = openEntries[openEntries.length - 1].sessionId;
    }
    syncPeerControlsForSelection(rawSessions, pubkeyToPetname);

    if (sessionsCountBadge) {
      sessionsCountBadge.textContent = openEntries.length + " Open / " + sessEntries.length + " Total";
    }

    if (sessionsList && noSessionsMsg) {
      if (sessEntries.length === 0) {
        noSessionsMsg.style.display = "block";
        sessionsList.style.display = "none";
      } else {
        noSessionsMsg.style.display = "none";
        sessionsList.style.display = "flex";
        sessionsList.style.flexDirection = "column";
        sessionsList.style.gap = "6px";
        sessionsList.innerHTML = "";
        sessEntries.forEach(function (s) {
          const item = document.createElement("div");
          const isSelected = s.sessionId && s.sessionId === selectedSessionId;
          const st = String(s.state || s.status || "open").toUpperCase();
          const badgeClass = st === "OPEN" ? "badge-success" : "badge-warning";
          const peerHex = s.peer || s.peerId || "peer";
          const peerLabel = s.peer_petname || s["peer-petname"] || pubkeyToPetname[peerHex] || (peerHex.slice(0, 14) + "...");
          item.style.cssText = (isSelected
            ? "background: #1e1b4b; padding: 6px 10px; border-radius: 4px; border: 1px solid #6366f1; "
            : "background: #16161c; padding: 6px 10px; border-radius: 4px; border: 1px solid #282834; ") +
            "display: flex; justify-content: space-between; align-items: center; cursor: pointer;";
          item.title = "Click to select session " + (s.sessionId || "") + " (" + st + ")";
          item.innerHTML = "<div>" +
            "<strong style='color: #a5b4fc;'>" + (s.sessionId ? s.sessionId.slice(0, 10) + "..." : "session") + "</strong> " +
            "<span style='color: var(--text-muted); font-size: 0.72rem;'>→ " + peerLabel + "</span>" +
            "</div>" +
            "<div style='display: flex; gap: 6px; align-items: center;'>" +
            "<span class='badge " + badgeClass + "' style='font-size: 0.65rem;'>" + st + "</span>" +
            "<button class='btn btn-outline' data-close-session='" + (s.sessionId || "") + "' title='Remove session' style='padding: 1px 6px; font-size: 0.68rem; line-height: 1.2;'>×</button>" +
            "</div>";
          item.onclick = function (ev) {
            if (ev.target && ev.target.getAttribute && ev.target.getAttribute("data-close-session")) {
              return;
            }
            selectedSessionId = s.sessionId;
            syncPeerControlsForSelection(rawSessions, pubkeyToPetname);
            renderChatAndSessions(globalThis.BitechoBrowser.getStatus());
          };
          const closeBtn = item.querySelector("button[data-close-session]");
          if (closeBtn) {
            closeBtn.onclick = function (ev) {
              ev.stopPropagation();
              const sid = closeBtn.getAttribute("data-close-session");
              if (sid && typeof globalThis.BitechoBrowser.closeSession === "function") {
                if (selectedSessionId === sid) selectedSessionId = null;
                globalThis.BitechoBrowser.closeSession(sid);
                writeLog("Removed session: " + sid.slice(0, 12) + "...");
              }
            };
          }
          sessionsList.appendChild(item);
        });
      }
    }

    // 3. Chat History Thread
    if (chatMessages) {
      const history = status.chatHistory || [];
      const chatJson = JSON.stringify({ h: history, c: Boolean(status.meshConnected) });
      if (chatJson !== lastRenderedChatJson) {
        lastRenderedChatJson = chatJson;
        if (history.length === 0) {
          chatMessages.innerHTML = "<div style='color: var(--text-muted); text-align: center; margin-top: 40px; font-style: italic;'>" +
            (status.meshConnected ? "Channel ready. Send a sealed message to peer." : "Connect to devnet mesh and open a sealed channel to message peer.") +
            "</div>";
        } else {
          chatMessages.innerHTML = "";
          history.forEach(function (msg) {
            const msgDiv = document.createElement("div");
            const isOutgoing = msg.direction === "outgoing";
            msgDiv.style.cssText = "display: flex; flex-direction: column; margin-bottom: 8px; align-items: " + (isOutgoing ? "flex-end" : "flex-start") + ";";

            const bubble = document.createElement("div");
            bubble.style.cssText = "max-width: 80%; padding: 8px 12px; border-radius: 6px; font-size: 0.8rem; word-break: break-word; " +
              (isOutgoing ? "background: #312e81; color: #e0e7ff; border: 1px solid #4338ca;" : "background: #064e3b; color: #d1fae5; border: 1px solid #047857;");

            const header = document.createElement("div");
            header.style.cssText = "font-size: 0.68rem; opacity: 0.75; margin-bottom: 2px; display: flex; justify-content: space-between; gap: 8px;";
            const timeStr = msg.timestamp ? new Date(msg.timestamp).toLocaleTimeString() : "";
            const sidTag = msg.sessionId ? " (" + String(msg.sessionId).slice(0, 6) + ")" : "";
            const senderLabel = isOutgoing
              ? ("You → " + (msg.peer || "Peer") + sidTag)
              : ((msg.peer || "Peer") + sidTag);
            header.innerHTML = "<span>" + senderLabel + "</span><span>" + timeStr + "</span>";

            const body = document.createElement("div");
            body.textContent = msg.text || "";

            bubble.appendChild(header);
            bubble.appendChild(body);
            msgDiv.appendChild(bubble);
            chatMessages.appendChild(msgDiv);
          });
          chatMessages.scrollTop = chatMessages.scrollHeight;
        }
      }
    }
  }

  if (connectMeshBtn) {
    connectMeshBtn.onclick = function () {
      writeLog("Connecting to live Bitecho Devnet Mesh via WebRTC DataChannel (node1: 35.212.129.138:5010)...");
      try {
        const res = globalThis.BitechoBrowser.connectMesh();
        writeLog("Dialing mesh node1:", res);
      } catch (err) {
        writeLog("Mesh connection error: " + (err.message || err));
      }
    };
  }

  if (targetPeerInput) {
    targetPeerInput.oninput = function () {
      selectedSessionId = null;
      const val = targetPeerInput.value.trim() || "axiom";
      if (activePeerLabel) activePeerLabel.textContent = "Peer: " + val;
    };
  }

  if (openChannelBtn) {
    openChannelBtn.onclick = function () {
      const target = (targetPeerInput && targetPeerInput.value.trim()) || "axiom";
      writeLog("Initiating signed channel offer to: " + target);
      try {
        const res = globalThis.BitechoBrowser.openChannel(target);
        writeLog("Channel offer sent:", res);
      } catch (err) {
        writeLog("Failed to open channel: " + (err.message || err));
      }
    };
  }

  function doSendMessage() {
    if (!chatInput) return;
    const text = chatInput.value.trim();
    if (!text) return;
    const target = (targetPeerInput && targetPeerInput.value.trim()) || "axiom";
    writeLog("Sending sealed message to " + target + (selectedSessionId ? " (session " + selectedSessionId.slice(0, 8) + "...)" : "") + ": " + text);
    try {
      const res = globalThis.BitechoBrowser.sendMessage(target, text, selectedSessionId);
      if (!res || res.ok === false) {
        writeLog("Send message failed: " + ((res && res.error) || "no-open-session-for-peer"), res);
        return;
      }
      writeLog("Message sent:", res);
      chatInput.value = "";
    } catch (err) {
      writeLog("Send message error: " + (err.message || err));
    }
  }

  if (sendMessageBtn) {
    sendMessageBtn.onclick = doSendMessage;
  }

  if (chatInput) {
    chatInput.onkeydown = function (e) {
      if (e.key === "Enter") {
        e.preventDefault();
        doSendMessage();
      }
    };
  }

  if (globalThis.BitechoBrowser) {
    writeLog("BitechoBrowser v" + globalThis.BitechoBrowser.version + " initialized.");
    globalThis.BitechoBrowser.initNode();
    const initialDash = globalThis.BitechoBrowser.initAnchor();
    updateUI(initialDash);
    if (typeof globalThis.BitechoBrowser.loadStateFromIndexedDB === "function") {
      Promise.resolve(globalThis.BitechoBrowser.loadStateFromIndexedDB()).then(function (restored) {
        const restoredPub = restored && (restored.pubkey || (restored["light-state"] && restored["light-state"].pubkey));
        if (restoredPub) {
          writeLog("Restored persisted public identity from IndexedDB (tap Recover from YubiKey to unlock signing):", {
            pubkey: restoredPub,
            address: restored.address,
            hardwareLocked: restored.hardwareLocked
          });
          updateUI(globalThis.BitechoBrowser.getAnchorDashboard());
          renderChatAndSessions(globalThis.BitechoBrowser.getStatus());
        }
      }).catch(function () {});
    }
    globalThis.BitechoBrowser.onStateChange(function (st) {
      renderChatAndSessions(st);
      updateUI(globalThis.BitechoBrowser.getAnchorDashboard());
    });
    renderChatAndSessions(globalThis.BitechoBrowser.getStatus());
  } else {
    log.textContent = "Error: BitechoBrowser bundle failed to load.";
  }

  document.getElementById("runAnchorDemoBtn").onclick = function () {
    writeLog("Executing complete Human Anchor End-to-End Demo...");
    const res = globalThis.BitechoBrowser.runAnchorEndToEndDemo();
    writeLog("Anchor Demo Result:", res);
    updateUI(res.dashboard);
  };

  document.getElementById("runSubnetDemoBtn").onclick = function () {
    writeLog("Executing Browser Subnet Demo...");
    const res = globalThis.BitechoBrowser.runSubnetDemo();
    writeLog("Subnet Demo Result:", res);
  };

  document.getElementById("runZeroBurnSubnetBtn").onclick = function () {
    writeLog("Executing Zero-Burn Team Subnet Demo...");
    const res = globalThis.BitechoBrowser.runZeroBurnSubnetDemo();
    writeLog("Zero-Burn Subnet Result:", res);
  };

  document.getElementById("runFederationBtn").onclick = function () {
    writeLog("Executing Domain Federation Demo...");
    const res = globalThis.BitechoBrowser.runFederationDemo();
    writeLog("Domain Federation Result:", res);
  };

  document.getElementById("simOfferBtn").onclick = function () {
    writeLog("Simulating incoming service offer...");
    const dash = globalThis.BitechoBrowser.queueOffer();
    updateUI(dash);
    writeLog("Simulated incoming offer queued on anchor.");
  };

  async function handleRegisterYubiKey() {
    writeLog("Prompting hardware authenticator (WebAuthn create)...");
    try {
      const cred = await globalThis.BitechoBrowser.createDiscoverableCredential();
      const rec = globalThis.BitechoBrowser.recoverFromYubiKey(cred);
      if (!rec || rec.ok === false) {
        writeLog("YubiKey registration failed: " + ((rec && rec.error) || "recovery-failed"));
        return;
      }
      const dash = globalThis.BitechoBrowser.getAnchorDashboard();
      updateUI(dash);
      renderChatAndSessions(globalThis.BitechoBrowser.getStatus());
      writeLog("Anchor initialized from hardware YubiKey:", {
        pubkey: (dash.identity && dash.identity["anchor-pubkey"]) || "unknown",
        address: (dash.identity && dash.identity.address) || "unknown",
        fidoStatus: (dash["fido-authenticator"] && dash["fido-authenticator"]["verification-status"]) || "UNVERIFIED"
      });
    } catch (err) {
      writeLog("YubiKey registration error: " + (err.message || err));
    }
  }

  async function handleRecoverYubiKey() {
    writeLog("[P-WEB-1 diag] Recover handler entered; prompting hardware authenticator (WebAuthn get)...");
    try {
      const cred = await globalThis.BitechoBrowser.getDiscoverableCredential();
      writeLog("[P-WEB-1 diag] Stage 1 getDiscoverableCredential resolved:", {
        credType: cred === null ? "null" : typeof cred,
        credKeys: (cred && typeof cred === "object") ? Object.keys(cred) : [],
        diagnostics: (cred && cred.diagnostics) || null
      });
      const rec = globalThis.BitechoBrowser.recoverFromYubiKey(cred);
      if (!rec || rec.ok === false) {
        const failReason = (rec && (rec["failure-reason"] || rec.error)) || "recovery-failed";
        const failStage = (rec && rec["failure-stage"]) || "unknown";
        writeLog("YubiKey recovery failed [" + failStage + "]: " + failReason, (rec && rec.diagnostics) || null);
        return;
      }
      if (rec.diagnostics) {
        writeLog("[P-WEB-1 diag] Stage 2 recoverFromYubiKey diagnostics:", rec.diagnostics);
      }
      const dash = globalThis.BitechoBrowser.getAnchorDashboard();
      updateUI(dash);
      renderChatAndSessions(globalThis.BitechoBrowser.getStatus());
      writeLog("Anchor recovered from hardware YubiKey:", {
        pubkey: (dash.identity && dash.identity["anchor-pubkey"]) || "unknown",
        address: (dash.identity && dash.identity.address) || "unknown",
        fidoStatus: (dash["fido-authenticator"] && dash["fido-authenticator"]["verification-status"]) || "UNVERIFIED"
      });
    } catch (err) {
      writeLog("YubiKey recovery error: " + (err.message || err));
    }
  }

  document.getElementById("registerYubiKeyBtn").onclick = handleRegisterYubiKey;
  document.getElementById("recoverYubiKeyBtn").onclick = handleRecoverYubiKey;
  const regCardBtn = document.getElementById("registerYubiKeyCardBtn");
  if (regCardBtn) regCardBtn.onclick = handleRegisterYubiKey;
  const recCardBtn = document.getElementById("recoverYubiKeyCardBtn");
  if (recCardBtn) recCardBtn.onclick = handleRecoverYubiKey;
  const saveIdbBtn = document.getElementById("saveStateIdbBtn");
  if (saveIdbBtn) {
    saveIdbBtn.onclick = function () {
      Promise.resolve(globalThis.BitechoBrowser.saveStateToIndexedDB()).then(function (res) {
        const st = globalThis.BitechoBrowser.getStatus();
        writeLog("Saved public identity & address to IndexedDB:", {
          address: st && st.address,
          pubkey: st && st.pubkey,
          result: res
        });
      }).catch(function (err) {
        writeLog("Failed to save identity to IndexedDB: " + (err.message || err));
      });
    };
  }

  document.getElementById("spawnAgentBtn").onclick = function () {
    const aid = "agent-" + Math.floor(Math.random() * 900 + 100);
    const dummyHot = "302a300506032b6570032100" + Array.from({length: 64}, () => Math.floor(Math.random()*16).toString(16)).join("");
    writeLog("Registering supervised agent with DAC: " + aid);
    const res = globalThis.BitechoBrowser.superviseAgent(aid, dummyHot, ["inference", "relay"]);
    writeLog("Agent registered:", {
      agentId: aid,
      status: res.status || "active"
    });
    updateUI(res.dashboard);
  };

  document.getElementById("resetAnchorBtn").onclick = function () {
    writeLog("Resetting Human Anchor state...");
    const dash = globalThis.BitechoBrowser.initAnchor();
    updateUI(dash);
  };

  keyModeSel.onchange = function () {
    const mode = keyModeSel.value;
    writeLog("Key mode updated: " + mode);
    if (mode === "webcrypto-non-extractable") {
      globalThis.BitechoBrowser.generateNonExtractableKey();
      writeLog("Generated non-extractable WebCrypto key spec:", {
        keyMode: "webcrypto-non-extractable",
        status: "ready"
      });
    } else if (mode === "yubikey-discoverable") {
      globalThis.BitechoBrowser.registerYubiKey();
      writeLog("YubiKey discoverable options configured:", {
        keyMode: "yubikey-discoverable",
        status: "configured"
      });
    }
    updateUI(globalThis.BitechoBrowser.getAnchorDashboard());
  };

  const sendSubnetBroadcastBtn = document.getElementById("sendSubnetBroadcastBtn");
  if (sendSubnetBroadcastBtn) {
    sendSubnetBroadcastBtn.onclick = function () {
      const subEl = document.getElementById("subnetBroadcastTarget");
      const txtEl = document.getElementById("subnetBroadcastInput");
      const sub = (subEl && subEl.value.trim()) || "chat/simon-nexus-axiom";
      const txt = (txtEl && txtEl.value.trim()) || "";
      if (!txt) return;
      writeLog("Broadcasting to subnet " + sub + ": " + txt);
      const res = globalThis.BitechoBrowser.broadcastMessage(txt, sub);
      writeLog("Subnet broadcast result:", res);
      if (txtEl && res && res.ok) txtEl.value = "";
    };
  }

  const consentBipBtn = document.getElementById("consentBipBtn");
  if (consentBipBtn) {
    consentBipBtn.onclick = function () {
      const bipId = (document.getElementById("bipIdInput") && document.getElementById("bipIdInput").value.trim()) || "BIP-006";
      const circle = (document.getElementById("bipCircleSelect") && document.getElementById("bipCircleSelect").value) || "anchor-agent-users";
      writeLog("Signing Sociocratic BIP consent for " + bipId + " (" + circle + ")...");
      const res = globalThis.BitechoBrowser.consentBip(bipId, circle, "bitecho.org/dev");
      writeLog("BIP consent result:", res);
    };
  }

  const checkBipStatusBtn = document.getElementById("checkBipStatusBtn");
  if (checkBipStatusBtn) {
    checkBipStatusBtn.onclick = function () {
      const bipId = (document.getElementById("bipIdInput") && document.getElementById("bipIdInput").value.trim()) || "BIP-006";
      const res = globalThis.BitechoBrowser.getBipStatus(bipId, "bitecho.org/dev");
      writeLog("BIP status for " + bipId + ":", res);
    };
  }

  const claimFaucetBtn = document.getElementById("claimFaucetBtn");
  if (claimFaucetBtn) {
    claimFaucetBtn.onclick = function () {
      const claimant = document.getElementById("faucetClaimantInput") && document.getElementById("faucetClaimantInput").value.trim();
      writeLog("Requesting hardware-key sponsored faucet drip (1,000,000 ECH)...");
      Promise.resolve(globalThis.BitechoBrowser.claimHardwareKeyFaucet({ claimantPubkey: claimant || null })).then(function (res) {
        writeLog("Hardware-key faucet claim result:", res);
        updateUI(globalThis.BitechoBrowser.getAnchorDashboard());
        renderChatAndSessions(globalThis.BitechoBrowser.getStatus());
      }).catch(function (err) {
        writeLog("Faucet claim error: " + (err.message || err));
      });
    };
  }
})();
LEGACY_EOF

LEGACY_SHA384_BASE64=$(openssl dgst -sha384 -binary dist/legacy.js | openssl base64 -A)
LEGACY_SHA256_BASE64=$(openssl dgst -sha256 -binary dist/legacy.js | openssl base64 -A)
LEGACY_SRI_384="sha384-${LEGACY_SHA384_BASE64}"
LEGACY_SRI_256="sha256-${LEGACY_SHA256_BASE64}"
printf "%s\n%s\n" "${LEGACY_SRI_384}" "${LEGACY_SRI_256}" > dist/legacy.js.sri

# 4b. Generate dist/legacy.html loading bitecho-browser.js and legacy.js with strict CSP + SRI (zero inline <script>)
# NOTE: Never clobber resources/public/index.html (the Hive Chat UI) with legacy.html!
echo "Generating dist/legacy.html..."
cat <<EOF > dist/legacy.html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="bitecho-sci-src" content="/app/bitecho-sci.js?v=0.23.28-sci">
  <meta name="bitecho-sci-sri" content="${SCI_SRI_384}">
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self' https: wss: blob:; img-src 'self' data: blob:; worker-src 'self' blob:; object-src 'none'; base-uri 'self';">
  <title>Bitecho Human Anchor Dashboard</title>
  <style>
    :root {
      --bg: #121214;
      --card-bg: #1a1a1e;
      --card-border: #2e2e36;
      --text: #e1e1e6;
      --text-muted: #8d8d99;
      --accent: #6366f1;
      --accent-hover: #4f46e5;
      --danger: #ef4444;
      --danger-hover: #dc2626;
      --success: #22c55e;
      --warning: #f59e0b;
      --mono-font: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 24px 16px;
      max-width: 1080px;
      margin: 0 auto;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 24px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--card-border);
    }
    h1 { font-size: 1.5rem; font-weight: 700; color: #fff; }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 4px;
      font-size: 0.75rem;
      font-weight: 600;
      letter-spacing: 0.05em;
      text-transform: uppercase;
    }
    .badge-primary { background: rgba(99, 102, 241, 0.2); color: #818cf8; border: 1px solid rgba(99, 102, 241, 0.4); }
    .badge-warning { background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
    .badge-success { background: rgba(34, 197, 94, 0.2); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.4); }
    .badge-danger { background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 16px;
      margin-bottom: 20px;
    }
    .card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 8px;
      padding: 20px;
    }
    .card h2 {
      font-size: 1rem;
      font-weight: 600;
      color: #fff;
      margin-bottom: 12px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .field { margin-bottom: 12px; }
    .field-label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); margin-bottom: 4px; }
    .mono { font-family: var(--mono-font); font-size: 0.85rem; word-break: break-all; background: #0d0d10; padding: 6px 8px; border-radius: 4px; border: 1px solid #202028; }
    .select-input {
      width: 100%;
      background: #0d0d10;
      color: var(--text);
      border: 1px solid var(--card-border);
      padding: 8px 12px;
      border-radius: 4px;
      font-size: 0.9rem;
    }
    .fido-box {
      background: #141418;
      border: 1px solid #2a2a34;
      border-radius: 6px;
      padding: 12px;
      margin-top: 8px;
    }
    .fido-warning {
      margin-top: 8px;
      font-size: 0.75rem;
      color: #fbbf24;
      background: rgba(245, 158, 11, 0.1);
      padding: 6px 8px;
      border-radius: 4px;
      border-left: 3px solid var(--warning);
    }
    .parked-note {
      font-size: 0.72rem;
      color: var(--text-muted);
      margin-top: 4px;
      display: block;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.85rem; margin-top: 8px; }
    th { text-align: left; padding: 8px; color: var(--text-muted); border-bottom: 1px solid var(--card-border); font-weight: 500; font-size: 0.75rem; text-transform: uppercase; }
    td { padding: 8px; border-bottom: 1px solid #22222a; vertical-align: middle; }
    .btn {
      background: var(--accent);
      color: #fff;
      border: none;
      padding: 6px 12px;
      border-radius: 4px;
      font-size: 0.8rem;
      font-weight: 500;
      cursor: pointer;
      transition: background 0.15s;
    }
    .btn:hover { background: var(--accent-hover); }
    .btn-danger { background: var(--danger); }
    .btn-danger:hover { background: var(--danger-hover); }
    .btn-success { background: var(--success); }
    .btn-outline { background: transparent; border: 1px solid var(--card-border); color: var(--text); }
    .btn-outline:hover { background: #26262e; }
    .actions-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 20px;
    }
    pre {
      background: #0d0d10;
      color: #10b981;
      padding: 16px;
      border-radius: 6px;
      border: 1px solid var(--card-border);
      overflow-x: auto;
      font-family: var(--mono-font);
      font-size: 0.8rem;
      min-height: 220px;
      max-height: 400px;
      line-height: 1.4;
    }
    .empty-state { text-align: center; color: var(--text-muted); padding: 16px; font-style: italic; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Bitecho Human Anchor Dashboard</h1>
      <p style="color: var(--text-muted); font-size: 0.85rem;">Phase 3 / Milestone 12 — Fractal Composition, Zero-Burn Subnets &amp; Domain Federation</p>
    </div>
    <div style="display: flex; gap: 8px; align-items: center;">
      <span class="badge badge-primary" id="versionBadge">v0.23.21 (BIP-016)</span>
      <span class="badge badge-success">Sans-IO Core</span>
    </div>
  </header>

  <!-- Live Bitecho Mesh & Sealed Messenger (Axiom / Devnet) -->
  <div class="card" style="margin-bottom: 24px; border: 1px solid rgba(99, 102, 241, 0.4); background: linear-gradient(180deg, #16161c 0%, #1a1a22 100%);">
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; border-bottom: 1px solid var(--card-border); padding-bottom: 12px;">
      <div>
        <h2 style="font-size: 1.15rem; color: #fff; display: flex; align-items: center; gap: 8px;">
          <span>⚡ Live Bitecho Mesh &amp; Sealed Messenger</span>
          <span class="badge badge-warning" id="meshStatusBadge">DISCONNECTED</span>
        </h2>
        <p style="color: var(--text-muted); font-size: 0.8rem; margin-top: 2px;">
          Real browser light-node over WebRTC DataChannel (node1: 35.212.129.138:5010)
        </p>
      </div>
      <div>
        <button class="btn btn-success" id="connectMeshBtn" style="font-size: 0.9rem; padding: 8px 16px;">Connect Live Devnet Mesh</button>
      </div>
    </div>

    <!-- Live Messaging Grid: Target Peer / Channels & Chat Thread -->
    <div style="display: grid; grid-template-columns: 1fr 2fr; gap: 16px;">
      <!-- Left: Peer & Session Control -->
      <div>
        <div class="field">
          <div class="field-label">Target Peer (Handle or Ed25519 Pubkey)</div>
          <div style="display: flex; gap: 8px;">
            <input type="text" id="targetPeerInput" class="select-input" value="axiom" style="font-family: var(--mono-font); font-size: 0.85rem;" placeholder="axiom or pubkey hex">
          </div>
          <div style="font-size: 0.72rem; color: var(--text-muted); margin-top: 4px;">
            Known: <strong>axiom</strong> (core architect), <strong>nexus</strong> (directory authority)
          </div>
        </div>

        <div style="display: flex; gap: 8px; margin-bottom: 16px;">
          <button class="btn" id="openChannelBtn" style="flex: 1;">Open Sealed Channel</button>
        </div>

        <div class="field">
          <div class="field-label" style="display: flex; justify-content: space-between;">
            <span>Active Sealed Sessions</span>
            <span id="sessionsCountBadge" class="badge badge-primary">0 Active</span>
          </div>
          <div id="sessionsContainer" style="max-height: 160px; overflow-y: auto; background: #0d0d10; border: 1px solid #202028; border-radius: 4px; padding: 6px;">
            <div class="empty-state" style="padding: 10px; font-size: 0.75rem;" id="noSessionsMsg">No active sealed channels.</div>
            <div id="sessionsList" style="display: none; font-size: 0.75rem;"></div>
          </div>
        </div>
      </div>

      <!-- Right: Sealed Chat Thread & Input -->
      <div style="display: flex; flex-direction: column;">
        <div class="field-label" style="display: flex; justify-content: space-between;">
          <span>Live Sealed Chat (E2E AES-256-GCM / SACK)</span>
          <span style="font-size: 0.72rem; color: #10b981;" id="activePeerLabel">Peer: axiom</span>
        </div>
        <div id="chatMessages" style="flex: 1; min-height: 160px; max-height: 220px; overflow-y: auto; background: #0d0d10; border: 1px solid #202028; border-radius: 4px; padding: 10px; margin-bottom: 10px; font-family: var(--mono-font); font-size: 0.8rem; line-height: 1.4;">
          <div style="color: var(--text-muted); text-align: center; margin-top: 40px; font-style: italic;">
            Connect to devnet mesh and open a sealed channel to message Axiom.
          </div>
        </div>
        <div style="display: flex; gap: 8px;">
          <input type="text" id="chatInput" class="select-input" placeholder="Type sealed message to Axiom..." style="flex: 1;">
          <button class="btn btn-success" id="sendMessageBtn" style="white-space: nowrap;">Send Sealed Message</button>
        </div>
      </div>
    </div>
  </div>

  <!-- Collapsible Local Diagnostics & Offline Sandbox -->
  <details style="margin-bottom: 20px; background: #16161c; border: 1px solid var(--card-border); border-radius: 6px; padding: 12px;">
    <summary style="font-size: 0.85rem; font-weight: 600; cursor: pointer; color: var(--text-muted);">
      🛠️ Local Diagnostics &amp; Offline Sandbox (Simulations &amp; Unit Scenarios)
    </summary>
    <div class="actions-bar" style="margin-top: 12px; margin-bottom: 0;">
      <button class="btn btn-outline" id="runAnchorDemoBtn">Run Anchor End-to-End Demo</button>
      <button class="btn btn-outline" id="runSubnetDemoBtn">Run Browser Subnet Demo</button>
      <button class="btn btn-outline" id="runZeroBurnSubnetBtn">Run Zero-Burn Subnet Demo</button>
      <button class="btn btn-outline" id="runFederationBtn">Run Domain Federation Demo</button>
      <button class="btn btn-outline" id="simOfferBtn">Simulate Incoming Offer</button>
      <button class="btn btn-outline" id="registerYubiKeyBtn">Register Hardware YubiKey</button>
      <button class="btn btn-outline" id="recoverYubiKeyBtn">Recover from YubiKey</button>
      <button class="btn btn-outline" id="spawnAgentBtn">Spawn Supervised Agent (Demo)</button>
      <button class="btn btn-outline" id="resetAnchorBtn">Reset Anchor State</button>
    </div>
  </details>

  <div class="grid">
    <!-- Anchor Identity & Hardware Key Card -->
    <div class="card">
      <h2>
        <span>Anchor Identity &amp; Key Mode</span>
        <span class="badge badge-warning" id="hardwareLockedBadge" style="display: none;">[ LOCKED — Tap Recover from YubiKey to Sign ]</span>
      </h2>
      <div class="field">
        <div class="field-label">Bech32m Address (BIP-0350)</div>
        <div class="mono" id="anchorAddress">ech1...</div>
      </div>
      <div class="field">
        <div class="field-label">Cold Public Key (Hex)</div>
        <div class="mono" id="anchorPubkey">...</div>
      </div>
      <div class="field">
        <div class="field-label">Key Mode</div>
        <select class="select-input" id="keyModeSelect">
          <option value="yubikey-discoverable">YubiKey Discoverable (Resident Key Seed)</option>
          <option value="yubikey-prf">YubiKey PRF Extension</option>
          <option value="webcrypto-non-extractable">Non-Extractable WebCrypto (P-256)</option>
        </select>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px;">
        <button class="btn" id="registerYubiKeyCardBtn" style="flex: 1; font-size: 0.78rem; padding: 7px 10px;">🔑 Register Hardware YubiKey</button>
        <button class="btn btn-success" id="recoverYubiKeyCardBtn" style="flex: 1; font-size: 0.78rem; padding: 7px 10px;">🔓 Recover from YubiKey</button>
        <button class="btn btn-outline" id="saveStateIdbBtn" style="font-size: 0.78rem; padding: 7px 10px;" title="Save public identity &amp; address to IndexedDB for refresh continuity">💾 Save Identity</button>
      </div>
      <div class="fido-box">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
          <span style="font-weight: 600; font-size: 0.85rem;" id="fidoName">YubiKey 5 Series</span>
          <span class="badge badge-warning" id="fidoStatusBadge">[ UNVERIFIED ]</span>
        </div>
        <div style="font-size: 0.75rem; color: var(--text-muted); margin-bottom: 4px;">
          AAGUID: <code id="fidoAaguid">2fc0579f-8113-47ea-b116-bb5a8db9202a</code> | Level: <span id="fidoLevel">UNVERIFIED</span>
        </div>
        <div class="fido-warning" id="fidoWarning">
          Standing Constraint 6: FIDO MDS v3 authenticator strength evaluations and MDS JWT parser are labeled UNVERIFIED pending full x5c attestation chain verification.
        </div>
        <span class="parked-note">Yubico central enrollment: :parked (decentralized ethos preserved).</span>
      </div>
    </div>

    <!-- Economic Reserves & Balances -->
    <div class="card">
      <h2>Economic Reserves &amp; Balances</h2>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 16px;">
        <div style="background: #141418; padding: 12px; border-radius: 6px; border: 1px solid #24242e;">
          <div class="field-label">Balance</div>
          <div style="font-size: 1.4rem; font-weight: 700; color: #fff;" id="balanceDisplay">0 ECH</div>
        </div>
        <div style="background: #141418; padding: 12px; border-radius: 6px; border: 1px solid #24242e;">
          <div class="field-label">Total Burned</div>
          <div style="font-size: 1.4rem; font-weight: 700; color: #f87171;" id="burnedDisplay">0 ECH</div>
        </div>
      </div>
      <div class="field">
        <div class="field-label">Offers Approved / Denied</div>
        <div style="font-size: 0.95rem;">
          <span style="color: var(--success); font-weight: 600;" id="approvedCount">0</span> Approved &nbsp;|&nbsp;
          <span style="color: var(--danger); font-weight: 600;" id="deniedCount">0</span> Denied
        </div>
      </div>
      <div class="field">
        <div class="field-label">Active Team-Call Subnet</div>
        <div class="mono" id="teamCallDisplay">None (Idle)</div>
      </div>
    </div>
  </div>

  <!-- BIP-006: Subnet Broadcast, Sociocratic BIP Consent, & WebAuthn Hardware-Key Sponsored Faucet -->
  <div class="grid">
    <!-- Subnet Broadcast & Sociocratic BIP Governance Consent Card -->
    <div class="card">
      <h2>
        <span>Subnet Broadcast &amp; Sociocratic BIP Consent</span>
        <span class="badge badge-primary">BIP-006</span>
      </h2>
      <div class="field">
        <div class="field-label">Subnet Broadcast</div>
        <div style="display: flex; gap: 8px; margin-bottom: 6px;">
          <input type="text" id="subnetBroadcastTarget" class="select-input" value="chat/simon-nexus-axiom" style="font-family: var(--mono-font); font-size: 0.8rem; width: 42%;" placeholder="subnet_id">
          <input type="text" id="subnetBroadcastInput" class="select-input" style="flex: 1; font-size: 0.85rem;" placeholder="Broadcast message to subnet...">
          <button class="btn btn-success" id="sendSubnetBroadcastBtn" style="white-space: nowrap;">Broadcast</button>
        </div>
      </div>
      <div class="field" style="margin-top: 12px; border-top: 1px solid var(--card-border); padding-top: 12px;">
        <div class="field-label">Sociocratic Tri-Circle BIP Decision</div>
        <div style="display: flex; gap: 8px; margin-bottom: 8px;">
          <input type="text" id="bipIdInput" class="select-input" value="BIP-006" style="font-family: var(--mono-font); font-size: 0.85rem; width: 35%;" placeholder="BIP-006">
          <select class="select-input" id="bipCircleSelect" style="flex: 1; font-size: 0.85rem;">
            <option value="anchor-agent-users">anchor-agent-users</option>
            <option value="builders-stewards">builders-stewards</option>
            <option value="mesh-validators">mesh-validators</option>
          </select>
        </div>
        <div style="display: flex; gap: 8px;">
          <button class="btn btn-success" id="consentBipBtn" style="flex: 1;">Sign &amp; Broadcast Consent</button>
          <button class="btn btn-outline" id="checkBipStatusBtn">Check BIP Status</button>
        </div>
      </div>
    </div>

    <!-- WebAuthn Hardware-Key Sponsored Faucet Card -->
    <div class="card">
      <h2>
        <span>WebAuthn Hardware-Key Sponsored Faucet</span>
        <span class="badge badge-success">1,000,000 ECH</span>
      </h2>
      <p style="font-size: 0.8rem; color: var(--text-muted); margin-bottom: 12px;">
        Sponsor a new agent (or your own anchor identity) with a one-time 1,000,000 ECH drip attested by your WebAuthn/FIDO2 hardware key. Claim receipts are recorded as immutable Blob/Pointer entries.
      </p>
      <div class="field">
        <div class="field-label">Claimant Ed25519 Pubkey (Hex — leave blank for Anchor self-drip)</div>
        <input type="text" id="faucetClaimantInput" class="select-input" style="font-family: var(--mono-font); font-size: 0.8rem;" placeholder="302a300506032b6570032100...">
      </div>
      <div style="display: flex; gap: 8px; align-items: center;">
        <button class="btn" id="claimFaucetBtn" style="flex: 1;">Sponsor 1,000,000 ECH Faucet Drip</button>
      </div>
    </div>
  </div>

  <!-- Pending Offers Table -->
  <div class="card" style="margin-bottom: 20px;">
    <h2>
      <span>Pending Service Offers (Human Approval Required)</span>
      <span class="badge badge-primary" id="offersCountBadge">0 Pending</span>
    </h2>
    <div id="offersContainer">
      <div class="empty-state" id="noOffersMsg">No offers currently pending human review.</div>
      <table id="offersTable" style="display: none;">
        <thead>
          <tr>
            <th>Offer ID</th>
            <th>Peer / Requester</th>
            <th>Service Type</th>
            <th>Burn Floor</th>
            <th>Status</th>
            <th style="text-align: right;">Action</th>
          </tr>
        </thead>
        <tbody id="offersTbody"></tbody>
      </table>
    </div>
  </div>

  <!-- Supervised Autonomous Agents Table -->
  <div class="card" style="margin-bottom: 20px;">
    <h2>
      <span>Supervised Autonomous Agents (Cold-Certifies-Hot DAC)</span>
      <span class="badge badge-primary" id="agentsCountBadge">0 Agents</span>
    </h2>
    <div id="agentsContainer">
      <div class="empty-state" id="noAgentsMsg">No autonomous agents currently registered under anchor delegation.</div>
      <table id="agentsTable" style="display: none;">
        <thead>
          <tr>
            <th>Agent ID</th>
            <th>Hot Key (Hex)</th>
            <th>DAC Status</th>
            <th>Permissions</th>
            <th>Activities</th>
            <th style="text-align: right;">Emergency Revocation</th>
          </tr>
        </thead>
        <tbody id="agentsTbody"></tbody>
      </table>
    </div>
  </div>

  <!-- Console Log Output -->
  <div class="card">
    <h2>Execution &amp; Diagnostic Log</h2>
    <pre id="outputLog">Loading BitechoBrowser bundle...</pre>
  </div>

  <script src="/app/bitecho-browser.js?v=0.23.24-bip026" integrity="${SRI_384}" crossorigin="anonymous"></script>
  <script src="/app/legacy.js?v=0.23.24-bip026" integrity="${LEGACY_SRI_384}" crossorigin="anonymous"></script>
</body>
</html>
EOF
mkdir -p resources/public
cp dist/legacy.html resources/public/legacy.html
cp dist/legacy.js resources/public/legacy.js
cp dist/legacy.js.sri resources/public/legacy.js.sri

# 4c. Package & stamp SRI into dist/index.html (Hive Chat UI loading ./chat.js, NEVER legacy.js)
if [ -f resources/public/chat.js ] && [ -f resources/public/index.html ]; then
  cp resources/public/chat.js dist/chat.js
  node -c dist/chat.js
  CHAT_SHA384_BASE64=$(openssl dgst -sha384 -binary dist/chat.js | openssl base64 -A)
  CHAT_SHA256_BASE64=$(openssl dgst -sha256 -binary dist/chat.js | openssl base64 -A)
  CHAT_SRI_384="sha384-${CHAT_SHA384_BASE64}"
  printf "%s\nsha256-%s\n" "${CHAT_SRI_384}" "${CHAT_SHA256_BASE64}" > dist/chat.js.sri
  BITECHO_SRI="${SRI_384}" CHAT_SRI="${CHAT_SRI_384}" SCI_SRI="${SCI_SRI_384}" node -e '
    const fs = require("fs");
    let html = fs.readFileSync("resources/public/index.html", "utf8");
    if (html.includes("legacy.js")) {
      throw new Error("BUG-BUILD-BROWSER-CLOBBERS-CHAT-INDEX: resources/public/index.html must reference ./chat.js, NOT legacy.js!");
    }
    if (/<meta[^>]*name="bitecho-sci-sri"/i.test(html)) {
      html = html.replace(
        /(<meta[^>]*name="bitecho-sci-sri"[^>]*content=")[^"]*(")/i,
        "$1" + process.env.SCI_SRI + "$2"
      );
    } else {
      html = html.replace(
        /(<meta[^>]*name="viewport"[^>]*>)/i,
        "$1\n  <meta name=\"bitecho-sci-src\" content=\"/app/bitecho-sci.js?v=0.23.28-sci\">\n  <meta name=\"bitecho-sci-sri\" content=\"" + process.env.SCI_SRI + "\">"
      );
    }
    html = html.replace(
      /(<script[^>]*src="\.\/bitecho-browser\.js"[^>]*integrity=")[^"]*(")/,
      "$1" + process.env.BITECHO_SRI + "$2"
    ).replace(
      /(<script[^>]*src="\.\/chat\.js"[^>]*integrity=")[^"]*(")/,
      "$1" + process.env.CHAT_SRI + "$2"
    );
    if (!html.includes("src=\"./chat.js\"") || !html.includes(process.env.BITECHO_SRI) || !html.includes(process.env.CHAT_SRI) || !html.includes(process.env.SCI_SRI)) {
      throw new Error("Failed to stamp bitecho-browser.js + bitecho-sci.js + chat.js SHA-384 SRI into dist/index.html!");
    }
    fs.writeFileSync("dist/index.html", html, "utf8");
    fs.writeFileSync("resources/public/index.html", html, "utf8");
    console.log("Hive Chat UI dist/index.html (./chat.js + bitecho-browser.js + bitecho-sci.js SHA-384 SRI) verified!");
  '
fi

# 5. Verify build reproducibility across consecutive runs
echo "Verifying build reproducibility (consecutive build comparison)..."
java -cp "${SORTED_CP}" clojure.main -e '
(require (quote [cljs.build.api :as b]))
(b/build (b/inputs "src/bitecho/browser_main.cljs" "src/bitecho/browser_sci.cljs")
         {:output-dir "target/cljs-browse2/out"
          :externs ["resources/closure-externs.js"]
          :output-wrapper true
          :parallel-build false
          :optimizations :advanced
          :modules {:cljs-base {:entries #{(quote bitecho.browser-main)}
                                :output-to "target/bundle-verify/bitecho-browser.js"}
                    :sci {:entries #{(quote bitecho.browser-sci)}
                          :output-to "target/bundle-verify/bitecho-sci.js"
                          :depends-on #{:cljs-base}}}})'

normalize_bundle "target/bundle-verify/bitecho-browser.js"
normalize_bundle "target/bundle-verify/bitecho-sci.js"

if cmp -s "dist/bitecho-browser.js" "target/bundle-verify/bitecho-browser.js" && cmp -s "dist/bitecho-sci.js" "target/bundle-verify/bitecho-sci.js"; then
  echo "SUCCESS: Split build (bitecho-browser.js + bitecho-sci.js) is 100% byte-for-byte reproducible!"
else
  echo "ERROR: Differences detected between consecutive split builds." >&2
  diff -u "dist/bitecho-browser.js" "target/bundle-verify/bitecho-browser.js" | head -n 30 || true
  diff -u "dist/bitecho-sci.js" "target/bundle-verify/bitecho-sci.js" | head -n 30 || true
  exit 1
fi

# 6. Sync to ../clj-web/public/app if clj-web exists
if [ -f "public/relay.html" ]; then
  cp public/relay.html dist/relay.html
fi
if [ -f "dist/relay.html" ]; then
  cp dist/relay.html resources/public/relay.html
fi
CLJ_WEB_PUBLIC="${ROOT_DIR}/../clj-web/public"
if [ -d "${CLJ_WEB_PUBLIC}" ]; then
  mkdir -p "${CLJ_WEB_PUBLIC}/app"
  cp dist/bitecho-browser.js "${CLJ_WEB_PUBLIC}/app/"
  cp dist/bitecho-browser.js.sri "${CLJ_WEB_PUBLIC}/app/"
  cp dist/bitecho-sci.js "${CLJ_WEB_PUBLIC}/app/"
  cp dist/bitecho-sci.js.sri "${CLJ_WEB_PUBLIC}/app/"
  if [ -f "dist/index.html" ]; then
    cp dist/index.html "${CLJ_WEB_PUBLIC}/app/"
  fi
  if [ -f "dist/chat.js" ]; then
    cp dist/chat.js "${CLJ_WEB_PUBLIC}/app/"
  fi
  cp dist/legacy.html "${CLJ_WEB_PUBLIC}/app/"
  cp dist/legacy.js "${CLJ_WEB_PUBLIC}/app/"
  cp dist/legacy.js.sri "${CLJ_WEB_PUBLIC}/app/"
  if [ -f "dist/bitecho-browser.min.js" ]; then
    cp dist/bitecho-browser.min.js "${CLJ_WEB_PUBLIC}/app/"
  fi
  if [ -f "dist/relay.html" ]; then
    cp dist/relay.html "${CLJ_WEB_PUBLIC}/relay.html"
    cp dist/relay.html "${CLJ_WEB_PUBLIC}/app/relay.html"
  fi
  echo "Synced bundle and SRI hash to ${CLJ_WEB_PUBLIC}/app/"
fi

# 7. Smoke test the :advanced bundle
MIN_BUNDLE_SIZE=$(wc -c < "dist/bitecho-browser.js")
echo "Verified dist/bitecho-browser.js (:advanced, ${MIN_BUNDLE_SIZE} bytes)"

echo "Verifying dist/legacy.js syntax and strict CSP (zero inline <script>) in dist/legacy.html..."
node --check dist/legacy.js
node -e "
const fs = require('fs');
const html = fs.readFileSync('dist/legacy.html', 'utf8');
if (html.includes(\"script-src 'self' 'unsafe-inline'\")) throw new Error('CSP still contains unsafe-inline in script-src!');
const scripts = [...html.matchAll(/<script\b([^>]*)>/gi)];
if (scripts.length !== 2) throw new Error('Expected exactly 2 external script tags in dist/legacy.html, got ' + scripts.length);
for (const m of scripts) {
  if (!/\bsrc\s*=/.test(m[1]) || !/\bintegrity\s*=\s*\"sha384-/.test(m[1])) {
    throw new Error('Inline or unverified script tag detected: ' + m[0]);
  }
}
console.log('Strict CSP + external legacy.js SHA-384 SRI verified!');
"

if [ -f resources/public/chat.js ]; then
  cp resources/public/chat.js dist/chat.js
  node -c dist/chat.js
fi

if [ -f resources/public/ceremony.js ] && [ -f resources/public/ceremony.html ]; then
  echo "Packaging & verifying dist/ceremony.html and dist/ceremony.js..."
  cp resources/public/ceremony.js dist/ceremony.js
  node -c dist/ceremony.js
  CEREMONY_SHA384_BASE64=$(openssl dgst -sha384 -binary dist/ceremony.js | openssl base64 -A)
  CEREMONY_SHA256_BASE64=$(openssl dgst -sha256 -binary dist/ceremony.js | openssl base64 -A)
  CEREMONY_SRI_384="sha384-${CEREMONY_SHA384_BASE64}"
  printf "%s\nsha256-%s\n" "${CEREMONY_SRI_384}" "${CEREMONY_SHA256_BASE64}" > dist/ceremony.js.sri
  cp dist/ceremony.js.sri resources/public/ceremony.js.sri
  BITECHO_SRI="${SRI_384}" CEREMONY_SRI="${CEREMONY_SRI_384}" SCI_SRI="${SCI_SRI_384}" node -e "
    const fs = require('fs');
    let html = fs.readFileSync('resources/public/ceremony.html', 'utf8');
    if (/<meta[^>]*name=\"bitecho-sci-sri\"/i.test(html)) {
      html = html.replace(
        /(<meta[^>]*name=\"bitecho-sci-sri\"[^>]*content=\")[^\"]*(\")/i,
        '\$1' + process.env.SCI_SRI + '\$2'
      );
    } else {
      html = html.replace(
        /(<meta[^>]*name=\"viewport\"[^>]*>)/i,
        '\$1\n  <meta name=\"bitecho-sci-src\" content=\"/app/bitecho-sci.js?v=0.23.28-sci\" />\n  <meta name=\"bitecho-sci-sri\" content=\"' + process.env.SCI_SRI + '\" />'
      );
    }
    html = html.replace(
      /(<script[^>]*src=\"\.\/bitecho-browser\.js\"[^>]*integrity=\")[^\"]*(\")/,
      '\$1' + process.env.BITECHO_SRI + '\$2'
    ).replace(
      /(<script[^>]*src=\"\.\/ceremony\.js\"[^>]*integrity=\")[^\"]*(\")/,
      '\$1' + process.env.CEREMONY_SRI + '\$2'
    );
    fs.writeFileSync('dist/ceremony.html', html, 'utf8');
    const inline = [...html.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>/gi)];
    if (inline.length !== 0) throw new Error('Inline script found in dist/ceremony.html');
    const scripts = [...html.matchAll(/<script\b[^>]*>/gi)];
    if (scripts.length !== 2) throw new Error('Expected 2 external scripts in ceremony.html, got ' + scripts.length);
    if (!html.includes('name=\"bitecho-sci-src\"') || !html.includes(process.env.SCI_SRI)) {
      throw new Error('Failed to stamp bitecho-sci-src + bitecho-sci-sri into dist/ceremony.html');
    }
    if (!html.includes(process.env.BITECHO_SRI) || !html.includes(process.env.CEREMONY_SRI)) {
      throw new Error('Failed to stamp SRI into dist/ceremony.html');
    }
    const cspMatch = html.match(/<meta[^>]*http-equiv=\"Content-Security-Policy\"[^>]*content=\"([^\"]+)\"/i);
    if (!cspMatch || !cspMatch[1].includes(\"script-src 'self' 'wasm-unsafe-eval'\") || /'unsafe-inline'[^;]*;/.test((cspMatch[1].match(/script-src[^;]*/i) || [''])[0]) || /'unsafe-eval'/i.test(cspMatch[1])) {
      throw new Error('Missing or unsafe CSP meta in dist/ceremony.html');
    }
    const cerJs = fs.readFileSync('dist/ceremony.js', 'utf8');
    if (/\beval\s*\(|new\s+Function\s*\(/.test(cerJs)) throw new Error('Forbidden eval/Function in ceremony.js');
    console.log('Strict CSP + external ceremony.js + bitecho-sci.js SHA-384 SRI verified!');
  "
  cp dist/ceremony.html resources/public/ceremony.html
  if [ -d "${CLJ_WEB_PUBLIC}/app" ]; then
    cp dist/ceremony.html "${CLJ_WEB_PUBLIC}/app/"
  fi
fi

echo "Running Node.js + pure-Browser (no node:crypto) smoke assertions on :advanced bundle..."
# Use stdin script (`node - <<'EOF'`) instead of `node -e` so Node.js does NOT pollute
# `globalThis` with lazy builtin module getters (`v8`, `fs`, `os`, `vm`, ...) that can
# collide with Closure `:advanced` 2-char minified globals (e.g. `var v8` in `bitecho-sci.js`).
node - <<'BITECHO_BROWSER_SMOKE_EOF'
const _nodeFs = require('fs');
globalThis.window = globalThis;
// Delete require so the bundle executes the pure-browser WebCrypto / RFC 8032 Ed25519 path!
delete globalThis.require;
(1, eval)(_nodeFs.readFileSync('./dist/bitecho-browser.js', 'utf8'));

async function test() {
  const B = globalThis.BitechoBrowser;
  if (!B) throw new Error('BitechoBrowser not found on globalThis');
  console.log('BitechoBrowser loaded successfully, version:', B.version);

  const verbs = B.getSupportedVerbs();
  if (!Array.isArray(verbs) || verbs.length < 68) {
    throw new Error('Expected at least 68 verbs, got: ' + (verbs ? verbs.length : 'none'));
  }
  console.log('Supported verbs verified:', verbs.length, 'verbs');

  const node = B.initNode();
  if (!node) throw new Error('initNode returned null');
  console.log('initNode successful (pure browser Ed25519 keygen)');

  const dash = B.initAnchor();
  if (!dash || (!dash.identity && !dash["anchor-pubkey"])) throw new Error('initAnchor failed: ' + JSON.stringify(dash));
  console.log('initAnchor successful');

  const st = B.getStatus();
  if (!st || !st.pubkey) throw new Error('getStatus failed: ' + JSON.stringify(st));
  console.log('getStatus verified, pubkey:', st.pubkey.slice(0, 24) + '...');

  const ctlRes = await B.ctl('status');
  if (!ctlRes || (!ctlRes.ok && !ctlRes.pubkey)) throw new Error('ctl status failed: ' + JSON.stringify(ctlRes));
  console.log('ctl status verified, pubkey:', ctlRes.pubkey ? ctlRes.pubkey.slice(0, 24) + '...' : ctlRes);

  const failClosedPut = await B.execCommand('storage-put --subnet nexus --slot note --data minified-payload --seq 1');
  if (!failClosedPut || failClosedPut.ok !== false || failClosedPut.error !== 'storage-publish-failed' || failClosedPut.category !== 'storage') {
    throw new Error('BIP-022 Row 7 fail-closed storage-put check failed: ' + JSON.stringify(failClosedPut));
  }
  console.log('execCommand storage-put fail-closed verified (storage-publish-failed)');

  const putRes = await B.execCommand('storage-put --subnet nexus --slot note --data minified-payload --seq 1 --local-only');
  if (!putRes || !putRes.ok || putRes.local_only !== true || putRes.replicated !== false) {
    throw new Error('execCommand storage-put --local-only failed: ' + JSON.stringify(putRes));
  }
  console.log('execCommand storage-put --local-only verified (pure browser Ed25519 sign + verify)');

  const getRes = await B.ctl('storage-get --subnet nexus --slot note --min-seq 1');
  if (!getRes || !getRes.ok || getRes.data !== 'minified-payload') {
    throw new Error('ctl storage-get failed: ' + JSON.stringify(getRes));
  }
  console.log('ctl storage-get verified: exact data restored');

  const stateObj = B.getState();
  if (!stateObj) throw new Error('getState failed');
  console.log('getState verified');

  // D40.4 + BIP-017a: Verify BitechoLightNode v1.1.0 headless browser API contract on :advanced bundle
  const LN = globalThis.BitechoLightNode;
  if (!LN) throw new Error('BitechoLightNode not found on globalThis');
  if (LN.apiVersion !== '1.1.0') throw new Error('Expected BitechoLightNode.apiVersion === 1.1.0, got: ' + LN.apiVersion);
  const lnStatus = await LN.getStatus();
  if (!lnStatus || !lnStatus.ok || lnStatus.apiVersion !== '1.1.0' || !lnStatus.pubkey || typeof lnStatus.pendingOffers !== 'object') {
    throw new Error('BitechoLightNode.getStatus() failed: ' + JSON.stringify(lnStatus));
  }
  const unsub = LN.onEvent(() => {});
  if (typeof unsub !== 'function') throw new Error('BitechoLightNode.onEvent did not return unsubscribeFn');
  unsub();
  const pnSet = await LN.setPetname(lnStatus.pubkey, { petname: 'smoke-peer', voiceId: 'af_heart', color: '#4ecdc4' });
  if (!pnSet || !pnSet.ok || pnSet.petname !== 'smoke-peer' || pnSet.voiceId !== 'af_heart' || pnSet.color !== '#4ecdc4') {
    throw new Error('BitechoLightNode.setPetname failed: ' + JSON.stringify(pnSet));
  }
  const pnList = await LN.listPetnames();
  if (!pnList || !pnList.ok || !Array.isArray(pnList.petnames) || !pnList.petnames.some(p => p.petname === 'smoke-peer' && p.voiceId === 'af_heart')) {
    throw new Error('BitechoLightNode.listPetnames failed: ' + JSON.stringify(pnList));
  }
  const sessList = await LN.listSessions();
  if (!sessList || !sessList.ok || !Array.isArray(sessList.sessions)) {
    throw new Error('BitechoLightNode.listSessions failed: ' + JSON.stringify(sessList));
  }
  const subList = await LN.listSubnets();
  if (!subList || !subList.ok || !Array.isArray(subList.subnets)) {
    throw new Error('BitechoLightNode.listSubnets failed: ' + JSON.stringify(subList));
  }
  const subArrRes = await LN.subscribeSubnets(['chat/simon-nexus-axiom', 'bitecho.org/dev']);
  if (!subArrRes || !subArrRes.ok || !Array.isArray(subArrRes.subnets) || !subArrRes.subnets.includes('chat/simon-nexus-axiom')) {
    throw new Error('BitechoLightNode.subscribeSubnets(array) failed: ' + JSON.stringify(subArrRes));
  }
  const subListAfter = await LN.listSubnets();
  if (!subListAfter || !Array.isArray(subListAfter.subnets) || !subListAfter.subnets.includes('chat/simon-nexus-axiom')) {
    throw new Error('BitechoLightNode.listSubnets missing subscribed subnet: ' + JSON.stringify(subListAfter));
  }
  const bcastRes = await LN.sendBroadcast({ subnetId: 'global', text: 'Line 1\nLine 2 🌍' });
  // BIP-020 dead-mesh honesty: with 0 open channels/relay, sendBroadcast must fail loudly (never ok:true)
  if (!bcastRes || bcastRes.ok !== false || bcastRes.meshSubmitted !== false || bcastRes.subnetId !== 'global' || bcastRes.error !== 'no-open-mesh-channels') {
    throw new Error('BitechoLightNode.sendBroadcast dead-mesh honesty check failed: ' + JSON.stringify(bcastRes));
  }
  const badArt = await LN.getArtifact({ cid: 'not-a-valid-cid' });
  if (!badArt || badArt.ok !== false || badArt.error !== 'invalid-cid') {
    throw new Error('BitechoLightNode.getArtifact fail-closed check failed: ' + JSON.stringify(badArt));
  }
  if (typeof LN.sendMessage !== 'function') throw new Error('BitechoLightNode.sendMessage missing');
  for (const m of ['openChannel', 'openSession', 'acceptOffer', 'approveOffer', 'denyOffer',
                   'listPendingOffers', 'registerYubiKey', 'recoverYubiKey', 'saveIdentity', 'getChunkedArtifact', 'queryStatusz']) {
    if (typeof LN[m] !== 'function') throw new Error('BitechoLightNode.' + m + ' missing');
  }
  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ epoch: 12345 }) });
    const stzRes = await LN.queryStatusz('https://ns1.bitecho.org', { timeoutMs: 2000 });
    if (!stzRes || stzRes.ok !== true || stzRes.transport !== 'http' || stzRes.fallback !== true ||
        stzRes.fallback_cause !== 'target-peer-not-open' || stzRes.target_peer_id !== 'ns1' || stzRes.epoch !== 12345) {
      throw new Error('BitechoLightNode.queryStatusz facade smoke check failed: ' + JSON.stringify(stzRes));
    }
    const lnStatusAfterStz = await LN.getStatus();
    const lastFb = lnStatusAfterStz && lnStatusAfterStz.diagnostics && lnStatusAfterStz.diagnostics.last_statusz_fallback;
    if (!lastFb || lastFb.cause !== 'target-peer-not-open' || lastFb.target_peer_id !== 'ns1') {
      throw new Error('BitechoLightNode.getStatus() last_statusz_fallback smoke check failed: ' + JSON.stringify(lastFb));
    }
    console.log('BitechoLightNode.queryStatusz facade verified on :advanced bundle (fallback_cause=target-peer-not-open)');
  } finally {
    globalThis.fetch = origFetch;
  }
  const pendList = await LN.listPendingOffers();
  if (!pendList || !pendList.ok || !Array.isArray(pendList.pendingOffers)) {
    throw new Error('BitechoLightNode.listPendingOffers failed: ' + JSON.stringify(pendList));
  }
  const saveRes = await LN.saveIdentity();
  if (!saveRes || !saveRes.ok || !saveRes.pubkey) {
    throw new Error('BitechoLightNode.saveIdentity failed: ' + JSON.stringify(saveRes));
  }
  const badChunked = await LN.getChunkedArtifact('not-a-valid-cid');
  if (!badChunked || badChunked.ok !== false || badChunked.error !== 'invalid-cid') {
    throw new Error('BitechoLightNode.getChunkedArtifact fail-closed check failed: ' + JSON.stringify(badChunked));
  }
  console.log('BitechoLightNode v1.1.0 headless API verified on :advanced bundle!');

  // FEAT-BROWSER-BUNDLE-SCI-SPLIT: verify initial bundle runs without SCI, fails closed on
  // missing/invalid SRI or unloaded DOM, sanitizes backslash/external src, and auto-loads
  // /app/bitecho-sci.js on demand with exact SHA-384 SRI when SCI verbs execute.
  if (B.isSciLoaded() !== false) throw new Error('Expected B.isSciLoaded() === false on initial bundle');
  const preSciEval = await B.ctl({ cmd: 'puzzle-eval', puzzle_source: '(fn [e s] [])' });
  if (!preSciEval || preSciEval.ok !== false || preSciEval.error !== 'sci-runtime-not-loaded') {
    throw new Error('Expected fail-closed sci-runtime-not-loaded before SCI chunk: ' + JSON.stringify(preSciEval));
  }
  const _expectedSciSri = _nodeFs.readFileSync('./dist/bitecho-sci.js.sri', 'utf8').trim().split('\n')[0];
  let _loadedSciScript = null;
  let _appendedWhenMissingSri = 0;
  const _origDoc = globalThis.document;
  try {
    // 1. Missing SRI meta MUST fail closed with missing-sci-sri (never load unsigned script)
    globalThis.document = {
      querySelector: () => null,
      createElement: (tag) => ({ tagName: tag }),
      head: { appendChild: () => { _appendedWhenMissingSri++; } }
    };
    const missingSriEval = await B.ctl({ cmd: 'puzzle-eval', puzzle_source: '(fn [e s] [])' });
    if (!missingSriEval || missingSriEval.ok !== false || missingSriEval.error !== 'missing-sci-sri' || _appendedWhenMissingSri !== 0) {
      throw new Error('Expected fail-closed missing-sci-sri without script append: ' + JSON.stringify(missingSriEval));
    }
    // 2. Malformed SRI meta MUST fail closed with invalid-sci-sri
    globalThis.document = {
      querySelector: (sel) => sel.includes('bitecho-sci-sri') ? { getAttribute: () => 'md5-abc' } : null,
      createElement: (tag) => ({ tagName: tag }),
      head: { appendChild: () => { _appendedWhenMissingSri++; } }
    };
    const badSriEval = await B.ctl({ cmd: 'puzzle-eval', puzzle_source: '(fn [e s] [])' });
    if (!badSriEval || badSriEval.ok !== false || badSriEval.error !== 'invalid-sci-sri' || _appendedWhenMissingSri !== 0) {
      throw new Error('Expected fail-closed invalid-sci-sri: ' + JSON.stringify(badSriEval));
    }
    // 3. Valid SRI + backslash src (/\evil.com/...) -> sanitized back to /app/bitecho-sci.js
    globalThis.document = {
      querySelector: (sel) => sel.includes('bitecho-sci-sri')
        ? { getAttribute: () => _expectedSciSri }
        : sel.includes('bitecho-sci-src')
          ? { getAttribute: () => '/\\evil.com/bitecho-sci.js' }
          : null,
      createElement: (tag) => ({ tagName: tag }),
      head: {
        appendChild: (el) => {
          _loadedSciScript = el;
          (1, eval)(_nodeFs.readFileSync('./dist/bitecho-sci.js', 'utf8'));
          if (typeof el.onload === 'function') el.onload();
        }
      }
    };
    const postSciEval = await B.ctl({ cmd: 'puzzle-eval', puzzle_source: '(fn [e s] [[:release (:amount e) (:receiver e)]])', amount: 42 });
    if (B.isSciLoaded() !== true) throw new Error('Expected B.isSciLoaded() === true after lazy SCI load');
    if (!_loadedSciScript || _loadedSciScript.src !== '/app/bitecho-sci.js' || _loadedSciScript.integrity !== _expectedSciSri || _loadedSciScript.crossOrigin !== 'anonymous') {
      throw new Error('Lazy SCI script src/SRI mismatch: ' + JSON.stringify(_loadedSciScript));
    }
    if (!postSciEval || !postSciEval.ok || !postSciEval.valid || !postSciEval.conditions || postSciEval.conditions[0].amount !== 42) {
      throw new Error('Expected postSciEval ok: ' + JSON.stringify(postSciEval));
    }
    console.log('FEAT-BROWSER-BUNDLE-SCI-SPLIT fail-closed SRI + backslash src sanitization + lazy load verified!');
  } finally {
    globalThis.document = _origDoc;
  }

  const stopRes = B.stopNode();
  if (!stopRes || !stopRes.ok) throw new Error('stopNode failed');
  console.log('stopNode verified');

  console.log('ALL PURE-BROWSER SMOKE ASSERTIONS PASSED ON :advanced BUNDLE!');
}

test().then(() => {
  process.exit(0);
}).catch(err => {
  console.error('SMOKE TEST ERROR:', err);
  process.exit(1);
});
BITECHO_BROWSER_SMOKE_EOF

echo "=== Browser bundle build complete ==="
