(ns bitecho.node18-webcrypto-and-daemon-execargv-test
  "Strict TDD tests for BUG-NODE18-WEBCRYPTO-AND-DAEMON-EXECARGV:
   1. Pure WebCrypto `subtle` selection safely handles missing `globalThis.crypto`
      (Node 18.20.4) and falls back to `node:crypto.webcrypto.subtle`.
   2. Pure `build-node-spawn-args` forwards `process.execArgv` flags before the script
      path for `--daemon` and auto-update child spawns.
   3. Shell wiring parity across `node_main.cljs` and `full_node_main.cljs`."
  (:require [bitecho.crypto :as crypto]
            [bitecho.light-node.runtime :as light-rt]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defspec ^{:doc "Pure select-webcrypto-subtle respects precedence (global > globalThis > node:crypto.webcrypto) and never throws on nil."}
  prop-select-webcrypto-subtle-precedence 60
  (prop/for-all
   [has-global? gen/boolean
    has-global-this? gen/boolean
    has-node-wc? gen/boolean]
   (let [g-sub (when has-global? :global-subtle)
         gt-sub (when has-global-this? :global-this-subtle)
         nw-sub (when has-node-wc? :node-webcrypto-subtle)
         res (crypto/select-webcrypto-subtle
              (when has-global? {:subtle g-sub})
              (when has-global-this? {:subtle gt-sub})
              (when has-node-wc? {:subtle nw-sub}))
         expected (or g-sub gt-sub nw-sub)]
     (= expected res))))

(defspec ^{:doc "Pure build-node-spawn-args prepends non-blank execArgv flags before script and preserves subcommand args."}
  prop-build-node-spawn-args-invariants 60
  (prop/for-all
   [exec-argv (gen/vector (gen/one-of [(gen/elements ["--experimental-global-webcrypto"
                                                      "--expose-gc"
                                                      "--max-old-space-size=512"])
                                       (gen/return nil)
                                       (gen/return "")
                                       (gen/return "   ")])
                          0 5)
    script (gen/elements ["dist/bitecho-light-node.cjs" "/tmp/bitecho-light-node.cjs"])
    sub-args (gen/vector (gen/elements ["light-node" "serve" "--state-dir" "/tmp/s" "--help" "--self-test"]) 0 6)]
   (let [res (light-rt/build-node-spawn-args exec-argv script sub-args)
         expected-exec (vec (remove #(or (nil? %) (str/blank? (str %))) exec-argv))
         expected (into (conj expected-exec script) sub-args)]
     (and (vector? res)
          (= expected res)
          (= script (nth res (count expected-exec)))))))

(deftest node18-missing-globalthis-crypto-never-throws-test
  (testing "select-webcrypto-subtle handles Node 18.20.4 shape (global=nil, globalThis.crypto=nil, node:crypto.webcrypto present)"
    (is (= :node-wc-subtle
           (crypto/select-webcrypto-subtle nil nil {:subtle :node-wc-subtle})))
    (is (nil? (crypto/select-webcrypto-subtle nil nil nil)))
    (is (nil? (crypto/select-webcrypto-subtle {} {} {})))))

#?(:cljs
   (deftest cljs-make-crypto-boundary-node-webcrypto-fallback-test
     (testing "make-crypto-boundary resolves subtle on Node even when globalThis.crypto is absent"
       (let [cb (crypto/make-crypto-boundary)]
         (is (some? cb))
         (is (some? (.subtle-digest-sha256 cb (js/Uint8Array. #js [1 2 3]))))))))

#?(:clj
   (deftest node-spawn-and-webcrypto-shell-wiring-parity-test
     (testing "crypto.cljc guards globalThis.crypto and falls back to node:crypto webcrypto"
       (let [crypto-src (slurp "src/bitecho/crypto.cljc")]
         (is (not (str/includes? crypto-src "(.. js/globalThis -crypto -subtle)"))
             "crypto.cljc must not unguardedly dereference (.. js/globalThis -crypto -subtle)")
         (is (str/includes? crypto-src "select-webcrypto-subtle")
             "crypto.cljc must expose pure select-webcrypto-subtle")
         (is (str/includes? crypto-src "webcrypto")
             "crypto.cljc must fall back to Node node:crypto.webcrypto.subtle")))
     (testing "node_main.cljs and full_node_main.cljs forward process.execArgv and ensure globalThis.crypto polyfill"
       (let [nm-src (slurp "src/bitecho/node_main.cljs")
             fnm-src (slurp "src/bitecho/full_node_main.cljs")
             node-shell-src (slurp "src/bitecho/shell/node.cljs")]
         (is (str/includes? nm-src "light-rt/build-node-spawn-args")
             "node_main.cljs must build daemon/health-check spawn args via light-rt/build-node-spawn-args")
         (is (str/includes? nm-src "(.-execArgv js/process)")
             "node_main.cljs must forward process.execArgv in --daemon and auto-update spawns")
         (is (or (str/includes? fnm-src "(.-execArgv js/process)")
                 (and (str/includes? fnm-src "node-shell/execute-node-update-swap!")
                      (str/includes? node-shell-src "(.-execArgv js/process)")))
             "full_node_main.cljs (via node-shell/execute-node-update-swap!) must forward process.execArgv in auto-update health-check spawn")
         (is (str/includes? nm-src "ensure-node-webcrypto-global!")
             "node_main.cljs must ensure Node 18 globalThis.crypto polyfill at startup")
         (is (str/includes? fnm-src "ensure-node-webcrypto-global!")
             "full_node_main.cljs must ensure Node 18 globalThis.crypto polyfill at startup")))))
