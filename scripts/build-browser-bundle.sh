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

mkdir -p resources/public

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
# Pre-encode real Fressian wire frames (v2 :rpc/reply + legacy v1 :rpc-res) for headless WebRTC DataChannel smoke test
SMOKE_V2_REPLY_B64="$(java -cp "${SORTED_CP}" clojure.main -e '
(require (quote [bitecho.primitive.envelope :as env2]))
(let [bs (env2/encode-wire-rpc-reply {:type :rpc-res :req-id "stz-1700000000000-2" :ok? true :data {:epoch 98765 :node_id "ns1"}} {:op :statusz :to "client"})]
  (print (.encodeToString (java.util.Base64/getEncoder) bs)))')"
SMOKE_V1_REPLY_B64="$(java -cp "${SORTED_CP}" clojure.main -e '
(require (quote [bitecho.fressian :as fressian]))
(let [bs (fressian/encode-wire {:type :rpc-res :req-id "stz-1700000000000-2" :ok? true :data {:epoch 11111}})]
  (print (.encodeToString (java.util.Base64/getEncoder) bs)))')"
SMOKE_V2_SNAP_B64="$(java -cp "${SORTED_CP}" clojure.main -e '
(require (quote [bitecho.primitive.envelope :as env2]))
(let [snap {:bitecho/type :chain-state-snapshot :type :chain-state-snapshot :validator-pubkey "aa" :pubkey "bb" :finalized-epoch 98765 :balance 0 :spendable 0 :seq 0 :deps [] :escrows [] :nonce "snap-1" :signature "00"}
      bs (env2/encode-wire-rpc-reply {:req-id "snap-1" :ok? true :data snap} {:op :chain-state-snapshot :to "client"})]
  (print (.encodeToString (java.util.Base64/getEncoder) bs)))')"
SMOKE_V2_CHUNK_B64="$(java -cp "${SORTED_CP}" clojure.main -e '
(require (quote [bitecho.primitive.envelope :as env2]) (quote [bitecho.fressian :as fressian]))
(let [chk {:type :artifact-blob-chunk-res :ok? true :req-id "chk-1" :cid "cid-smoke" :offset 0 :eof? true :bytes (fressian/encode-wire "ok")}
      bs (env2/encode-wire-rpc-reply {:req-id "chk-1" :ok? true :data chk} {:op :artifact-blob-chunk-res :to "client"})]
  (print (.encodeToString (java.util.Base64/getEncoder) bs)))')"
# Use stdin script (`node - <<'EOF'`) instead of `node -e` so Node.js does NOT pollute
# `globalThis` with lazy builtin module getters (`v8`, `fs`, `os`, `vm`, ...) that can
# collide with Closure `:advanced` 2-char minified globals (e.g. `var v8` in `bitecho-sci.js`).
SMOKE_V2_REPLY_B64="${SMOKE_V2_REPLY_B64}" SMOKE_V1_REPLY_B64="${SMOKE_V1_REPLY_B64}" SMOKE_V2_SNAP_B64="${SMOKE_V2_SNAP_B64}" SMOKE_V2_CHUNK_B64="${SMOKE_V2_CHUNK_B64}" node - <<'BITECHO_BROWSER_SMOKE_EOF'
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
    const cliStz = await B.execCommand('statusz', {peer: 'ns1'});
    if (!cliStz || !cliStz.ok || cliStz.cmd !== 'statusz' || cliStz.peer !== 'ns1') {
      throw new Error('BitechoBrowser.execCommand(statusz, {peer: ns1}) smoke check failed: ' + JSON.stringify(cliStz));
    }
    console.log('BitechoLightNode.queryStatusz + execCommand(statusz) facade verified on :advanced bundle (fallback_cause=target-peer-not-open)');
  } finally {
    globalThis.fetch = origFetch;
  }

  // BIP-076-HOTFIX: Headless WebRTC DataChannel :v 2 :rpc/reply round-trip + raw v1 :rpc-res rejection
  const _origRtc = globalThis.RTCPeerConnection;
  const _origDateNow = Date.now;
  try {
    const v2ReplyBytes = Uint8Array.from(Buffer.from(process.env.SMOKE_V2_REPLY_B64, 'base64'));
    const v1ReplyBytes = Uint8Array.from(Buffer.from(process.env.SMOKE_V1_REPLY_B64, 'base64'));
    let ns1Dc = null;
    let onNs1Send = null;
    globalThis.RTCPeerConnection = class MockRTCPeerConnection {
      constructor() { this.iceConnectionState = 'connected'; this.connectionState = 'connected'; this._dc = null; }
      createDataChannel(label) {
        const dc = {
          label, readyState: 'connecting', binaryType: 'arraybuffer',
          send(data) { if (onNs1Send && dc === ns1Dc) onNs1Send(data); },
          close() { this.readyState = 'closed'; }
        };
        this._dc = dc;
        return dc;
      }
      async createOffer() { return { type: 'offer', sdp: 'v=0\r\n' }; }
      async setLocalDescription() {}
      async setRemoteDescription(desc) {
        if (desc && typeof desc.sdp === 'string' && desc.sdp.includes('78bed216') && this._dc) {
          ns1Dc = this._dc;
          ns1Dc.readyState = 'open';
          if (typeof ns1Dc.onopen === 'function') ns1Dc.onopen({});
        }
      }
      close() {}
    };
    globalThis.fetch = async () => { throw new Error('unexpected HTTP fallback during WebRTC wire RPC test'); };
    B.connectMesh();
    await new Promise(r => setTimeout(r, 25));
    if (!ns1Dc || typeof ns1Dc.onmessage !== 'function') {
      throw new Error('Mock WebRTC DataChannel for ns1 did not open');
    }
    // 1. Raw unwrapped v1 :rpc-res MUST be rejected fail-closed with counted diagnostics
    ns1Dc.onmessage({ data: v1ReplyBytes.buffer.slice(v1ReplyBytes.byteOffset, v1ReplyBytes.byteOffset + v1ReplyBytes.byteLength) });
    const stAfterV1 = B.getStatus();
    if (!stAfterV1 || stAfterV1.env2_rejected_count < 1 || stAfterV1.env2_v1_wire_retired_count < 1) {
      throw new Error('Expected raw v1 :rpc-res to bump env2_rejected_count & env2_v1_wire_retired_count: ' + JSON.stringify(stAfterV1));
    }
    // 2. Real :v 2 :rpc/reply MUST decode via decode-browser-wire-bounded and resolve queryStatusz over wire (zero HTTP!)
    Date.now = () => 1700000000000;
    let sentWireBytes = null;
    onNs1Send = (bytes) => {
      sentWireBytes = bytes;
      setTimeout(() => {
        ns1Dc.onmessage({ data: v2ReplyBytes.buffer.slice(v2ReplyBytes.byteOffset, v2ReplyBytes.byteOffset + v2ReplyBytes.byteLength) });
      }, 5);
    };
    const wireStz = await LN.queryStatusz('https://ns1.bitecho.org', { timeoutMs: 2000 });
    if (!sentWireBytes || !wireStz || wireStz.ok !== true || wireStz.transport !== 'wire' || wireStz.fallback !== false || wireStz.epoch !== 98765) {
      throw new Error('BIP-076-HOTFIX wire :v 2 :rpc/reply smoke check failed: ' + JSON.stringify(wireStz));
    }
    // 3. BIP-076: :v 2 :chain-state-snapshot & :artifact-blob-chunk-res DataChannel replies decode & unwrap cleanly (zero rejections!)
    const v2SnapBytes = Uint8Array.from(Buffer.from(process.env.SMOKE_V2_SNAP_B64, 'base64'));
    const v2ChunkBytes = Uint8Array.from(Buffer.from(process.env.SMOKE_V2_CHUNK_B64, 'base64'));
    const stBeforeTyped = B.getStatus();
    ns1Dc.onmessage({ data: v2SnapBytes.buffer.slice(v2SnapBytes.byteOffset, v2SnapBytes.byteOffset + v2SnapBytes.byteLength) });
    ns1Dc.onmessage({ data: v2ChunkBytes.buffer.slice(v2ChunkBytes.byteOffset, v2ChunkBytes.byteOffset + v2ChunkBytes.byteLength) });
    const stAfterTyped = B.getStatus();
    if (!stAfterTyped ||
        stAfterTyped.env2_rx_count < (stBeforeTyped.env2_rx_count + 2) ||
        stAfterTyped.env2_rejected_count !== stBeforeTyped.env2_rejected_count) {
      throw new Error('BIP-076 :v 2 :chain-state-snapshot/:artifact-blob-chunk-res smoke check failed: before=' +
        JSON.stringify(stBeforeTyped) + ' after=' + JSON.stringify(stAfterTyped));
    }
    console.log('BIP-076 headless WebRTC DataChannel :v 2 :rpc/reply + :chain-state-snapshot + :artifact-blob-chunk-res + v1 rejection verified on :advanced bundle!');
  } finally {
    Date.now = _origDateNow;
    globalThis.RTCPeerConnection = _origRtc;
    globalThis.fetch = origFetch;
    if (typeof B.disconnectMesh === 'function') B.disconnectMesh();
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
