(ns bitecho.wave16c-light-node-hub-migration-and-l1-test
  "Wave 16C tests:
   - Hub caller migration contract (`args.cljc`, `webauthn.cljc`, `main.clj` 100% decoupled from
     `bitecho.light-node.core`; all 63 hub-backed refs migrated across 7 callers).
   - Safe clamped numeric casts in `bitecho.shell.browser` redial helpers (closes Axiom 2972 / Prism 193 L1).
   - Real Node.js execution proof for `classifySessionP2pLeg` in `resources/public/chat.js`
     (closes Axiom 2972 / Prism 195 L1)."
  (:require #?(:clj [clojure.java.shell :as sh])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.shell.browser :as browser]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-hostile-num
  (gen/one-of
   [(gen/return nil)
    (gen/return "")
    (gen/return "not-a-number")
    (gen/return "999999999999999999999")
    (gen/return :bad)
    (gen/return {:x 1})
    (gen/return 0)
    (gen/return -1)
    (gen/return -999999999999)
    (gen/return ##NaN)
    (gen/return ##Inf)
    (gen/return ##-Inf)
    (gen/return 1e30)
    (gen/return 1e300)
    (gen/return 4500000000000001)
    (gen/choose -100000 1000000)]))

(defspec ^{:doc "Generative proof that Wave 15A redial helpers clamp hostile/non-numeric/NaN/Inf/huge values without throwing."}
  prop-redial-helpers-never-throw-on-hostile-numbers 80
  (prop/for-all [now-ms gen-hostile-num
                 base-bo gen-hostile-num
                 max-bo gen-hostile-num
                 prev-bo gen-hostile-num
                 attempt gen-hostile-num
                 jitter gen-hostile-num
                 max-conc gen-hostile-num
                 max-att gen-hostile-num
                 tgen gen-hostile-num
                 sustain gen-hostile-num
                 dial-to gen-hostile-num]
                (let [bo (browser/compute-redial-backoff-ms prev-bo base-bo max-bo "p1" attempt jitter)
                      st0 (browser/initial-redial-state {:peers ["p1"]
                                                         :base-backoff-ms base-bo
                                                         :max-backoff-ms max-bo
                                                         :max-concurrent max-conc
                                                         :max-attempts max-att
                                                         :timer-generation tgen
                                                         :sustained-open-ms sustain
                                                         :dial-timeout-ms dial-to})
                      [st1 _] (browser/transition-redial st0 {:type :peer-cooldown
                                                              :peer-id "p1"
                                                              :status 429
                                                              :cooldown-ms attempt
                                                              :now-ms now-ms})
                      [st2 _] (browser/transition-redial st1 {:type :peer-down
                                                              :peer-id "p1"
                                                              :generation tgen
                                                              :jitter-ms jitter
                                                              :now-ms now-ms})
                      [st3 _] (browser/transition-redial st2 {:type :peer-open
                                                              :peer-id "p1"
                                                              :generation tgen
                                                              :now-ms now-ms})
                      [st4 _] (browser/transition-redial st3 {:type :dial-failed
                                                              :peer-id "p1"
                                                              :generation tgen
                                                              :jitter-ms jitter
                                                              :now-ms now-ms})
                      [st5 _] (browser/transition-redial st4 {:type :tick
                                                              :timer-gen tgen
                                                              :now-ms now-ms})
                      cd (browser/extract-http-cooldown-event 503 "999999999" "p1" now-ms)]
                  (and (number? bo)
                       (>= bo 100)
                       (<= bo 4500000000000000)
                       (<= (:base-backoff-ms st0) (:max-backoff-ms st0))
                       (<= 1 (:max-concurrent st0) 64)
                       (<= 1 (:max-attempts st0) 1000)
                       (<= 1 (:timer-generation st0) 4500000000000000)
                       (<= 1000 (:sustained-open-ms st0) 4500000000000000)
                       (or (nil? (:dial-timeout-ms st0))
                           (<= 1000 (:dial-timeout-ms st0) 4500000000000000))
                       (map? st5)
                       (<= browser/default-redial-cooldown-min-ms
                           (:cooldown-ms cd)
                           browser/default-redial-cooldown-max-ms)))))

(deftest test-redial-hostile-numeric-values-safe
  (testing "Hostile NaN, Inf, huge, and non-numeric values never throw and stay bounded"
    (is (nil? (browser/extract-http-cooldown-event ##NaN "10" "p1" 1000)))
    (is (nil? (browser/extract-http-cooldown-event "429" "10" "p1" 1000)))
    (is (some? (browser/extract-http-cooldown-event 429 nil "p1" ##Inf)))
    (let [st (browser/initial-redial-state {:peers ["p1"]
                                            :base-backoff-ms ##NaN
                                            :max-backoff-ms ##Inf
                                            :max-concurrent -5
                                            :max-attempts "many"
                                            :timer-generation ##-Inf})]
      (is (= browser/default-redial-base-backoff-ms (:base-backoff-ms st)))
      (is (= browser/default-redial-max-backoff-ms (:max-backoff-ms st)))
      (is (= 1 (:max-concurrent st)))
      (is (= browser/default-redial-max-attempts (:max-attempts st)))
      (is (= 1 (:timer-generation st))))))

#?(:clj
   (deftest test-hub-caller-migration-decoupled
     (testing "args.cljc, webauthn.cljc, and main.clj have zero bitecho.light-node.core references"
       (doseq [path ["src/bitecho/light_node/args.cljc"
                     "src/bitecho/webauthn.cljc"
                     "src/bitecho/main.clj"]]
         (let [src (slurp path)]
           (is (not (str/includes? src "bitecho.light-node.core"))
               (str path " should be 100% decoupled from bitecho.light-node.core"))
           (is (not (re-find #"\blight-core/" src))
               (str path " should have zero light-core/ refs")))))
     (testing "All migrated hub symbols use bitecho.hub.* directly across the remaining 4 callers"
       (let [checks [["src/bitecho/light_node/runtime.cljc" "light-core"
                      ["init-light-state" "parse-p2p-candidate" "normalize-pubkey-hex"]]
                     ["src/bitecho/browser_cli.cljc" "light-core"
                      ["infer-artifact-media-type" "normalize-petname" "normalize-pubkey-hex"]]
                     ["src/bitecho/shell/browser.cljc" "light-node"
                      ["current-wire-format" "current-wire-version" "extract-legacy-inline-blobs"
                       "init-light-state" "inline-blob-state-keys" "normalize-directory-path"
                       "parse-directory-descriptor-text" "split-qualified-directory-name"
                       "valid-directory-path?"]]
                     ["src/bitecho/shell/light_node_shared.cljc" "light-core"
                      ["apply-verified-chain-state-snapshot" "build-chain-state-query-envelope"
                       "build-unacked-replay-envelopes" "commit-artifact-put-outcome"
                       "commit-storage-put-outcome" "commit-vcs-write-outcome"
                       "encode-light-state" "event-matches-wait-filter?"
                       "extract-legacy-inline-blobs" "merge-artifact-put-remote-seq"
                       "normalize-pubkey-hex" "plan-pointer-readthrough"
                       "sanitize-core-state-for-persistence" "sign-chain-state-snapshot"
                       "trusted-validators-for-epoch" "vcs-blob-bytes" "vcs-cmd-tokens"
                       "vcs-fail-response" "verify-chain-state-quorum"]]]]
         (doseq [[path alias syms] checks
                 sym syms]
           (let [src (slurp path)
                 pat (re-pattern (str "(?<![\\w.-])" alias "/" (java.util.regex.Pattern/quote sym) "(?![\\w?!*+.-])"))]
             (is (nil? (re-find pat src))
                 (str path " still references " alias "/" sym))))))))

#?(:clj
   (deftest test-chat-js-classify-session-p2p-leg-node-exec
     (testing "Executes classifySessionP2pLeg from resources/public/chat.js directly in Node.js (closes Axiom 2972 / Prism 195 L1)"
       (let [script (str "const assert = require('assert');"
                         "const fs = require('fs');"
                         "const src = fs.readFileSync('resources/public/chat.js', 'utf8');"
                         "const m = src.match(/function classifySessionP2pLeg\\s*\\([^)]*\\)\\s*\\{/);"
                         "if (!m) throw new Error('classifySessionP2pLeg not found');"
                         "const start = m.index;"
                         "let depth = 0, end = -1;"
                         "for (let i = src.indexOf('{', start); i < src.length; i++) {"
                         "  if (src[i] === '{') depth++;"
                         "  else if (src[i] === '}') { depth--; if (depth === 0) { end = i + 1; break; } }"
                         "}"
                         "const fn = new Function(src.slice(start, end) + '; return classifySessionP2pLeg;')();"
                         "const cases = ["
                         "  ['null', null, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['empty', {}, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['flat p2p_connected=true', { p2p_connected: true }, { mode: 'direct', connected: true, zeroBurn: true, burnLabel: '0 burn' }],"
                         "  ['flat p2pConnected=true', { p2pConnected: true }, { mode: 'direct', connected: true, zeroBurn: true }],"
                         "  ['flat p2p-connected?=true', { 'p2p-connected?': true }, { mode: 'direct', connected: true, zeroBurn: true }],"
                         "  ['flat p2p_direct=true', { p2p_direct: true }, { mode: 'direct', connected: true, zeroBurn: true }],"
                         "  ['nested p2p.connected=true', { p2p: { connected: true } }, { mode: 'direct', connected: true, zeroBurn: true }],"
                         "  ['phase=open', { p2p_phase: 'open' }, { mode: 'direct', connected: true, zeroBurn: true }],"
                         "  ['nested false overrides flat true', { p2p_connected: true, p2p: { connected: false } }, { mode: 'mesh', connected: false, zeroBurn: false, burnLabel: 'metered' }],"
                         "  ['flat false overrides nested true', { p2p_connected: false, p2p: { connected: true } }, { mode: 'mesh', connected: false, zeroBurn: false, burnLabel: 'metered' }],"
                         "  ['stale overrides connected', { p2p_connected: true, p2p: { connected: true, stale: true } }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['phase stale overrides connected', { p2p_connected: true, p2p_phase: 'stale' }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['offered overrides flat true', { p2p_connected: true, p2p_phase: 'offered' }, { mode: 'connecting', connected: false, zeroBurn: false, label: 'P2P offered' }],"
                         "  ['dialing', { p2p_phase: 'dialing' }, { mode: 'connecting', connected: false, zeroBurn: false, label: 'P2P dialing' }],"
                         "  ['answering+stale', { p2p_phase: 'answering', p2p_stale: true }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['closed overrides flat true', { p2p_connected: true, p2p_phase: 'closed' }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['failed overrides nested true', { p2p: { connected: true, phase: 'failed' } }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['disconnected', { p2p_connected: true, p2p_phase: 'disconnected' }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['error', { p2p_direct: true, p2p_phase: 'error' }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['flat false overrides nested phase=open', { p2p_connected: false, p2p: { phase: 'open' } }, { mode: 'mesh', connected: false, zeroBurn: false }]"
                         "];"
                         "for (const [name, inp, exp] of cases) {"
                         "  const got = fn(inp);"
                         "  for (const [k, v] of Object.entries(exp)) {"
                         "    assert.strictEqual(got[k], v, name + ': ' + k + ' expected ' + v + ' got ' + got[k]);"
                         "  }"
                         "}"
                         "console.log('OK:' + cases.length);")
             {:keys [exit out err]} (sh/sh "node" "-e" script)]
         (is (= 0 exit) (str "Node exec failed: " err " / " out))
         (is (= "OK:20" (str/trim out)))))))
