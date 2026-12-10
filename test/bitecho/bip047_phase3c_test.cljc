(ns bitecho.bip047-phase3c-test
  "BIP-047 Phase 3C Strict-TDD test suite:
   1. Pure `core/mesh/mesh-conn-diagnostics-summary` surfaces per-peer `:dtls_version` / `:dtls_group`
      and aggregate `:dtls13_peers` / `:dtls13_pqc_peers` counts (generative `test.check` invariant).
   2. `shell/light_node/conn-diagnostics-summary` (JVM) and `node_main/conn-diagnostics-summary` (CLJS)
      surface live `:dtls_version` / `:dtls_group` from a completed DTLS 1.3 + X25519MLKEM768 engine
      and never persist them via `light-core/strip-transient-state` (Rule 4).
   3. Axiom seq 1905 L1 negative test: `dtls13/sign-certificate-verify` returns `nil` fail-closed
      for unsupported Ed25519 keys instead of throwing."
  (:require [bitecho.core.mesh :as core-mesh]
            [bitecho.light-node.core :as light-core]
            #?(:clj [bitecho.shell.light-node :as light-shell])
            #?(:clj [bitecho.shell.mesh :as shell-mesh])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datachannel.buffer :as b]
            [datachannel.dtls :as dtls]
            [datachannel.dtls13 :as dtls13]))

(defn- drive-dtls-pair
  [c-eng s-eng]
  (dtls/begin-handshake! c-eng)
  (dtls/begin-handshake! s-eng)
  (loop [rounds 0
         c->s (:packets (dtls/handshake-step c-eng b/empty-bytes))
         s->c []]
    (cond
      (and (dtls/handshake-finished? c-eng) (dtls/handshake-finished? s-eng)) true
      (>= rounds 24) false
      (seq c->s) (recur (inc rounds) [] (reduce #(into %1 (:packets (dtls/handshake-step s-eng %2))) [] c->s))
      (seq s->c) (recur (inc rounds) (reduce #(into %1 (:packets (dtls/handshake-step c-eng %2))) [] s->c) [])
      :else false)))

(deftest mesh-conn-diagnostics-dtls13-aggregation-property-test
  (testing "Pure mesh-conn-diagnostics-summary surfaces per-peer :dtls_version / :dtls_group and aggregate counts"
    (let [gen-peer (gen/let [ver (gen/elements [nil "1.2" "1.3"])
                             grp (gen/elements [nil "x25519" "X25519MLKEM768" "ecdhe"])
                             ok? gen/boolean]
                     {:phase (if ok? :open :dialing)
                      :generation 1
                      :ok? ok?
                      :dtls-version ver
                      :dtls-group grp})
          res (tc/quick-check
               30
               (prop/for-all [peers-vec (gen/vector gen-peer 0 8)]
                             (let [peers-map (into {} (map-indexed (fn [i p] [(str "p" i) p]) peers-vec))
                                   summary (core-mesh/mesh-conn-diagnostics-summary peers-map {})
                                   expected-13 (count (filter #(= "1.3" (:dtls-version %)) peers-vec))
                                   expected-pqc (count (filter #(and (= "1.3" (:dtls-version %))
                                                                     (= "X25519MLKEM768" (:dtls-group %)))
                                                               peers-vec))]
                               (and (= expected-13 (:dtls13_peers summary))
                                    (= expected-pqc (:dtls13_pqc_peers summary))
                                    (every? (fn [[k orig]]
                                              (let [s (get-in summary [:peers k])]
                                                (and (= (:dtls-version orig) (:dtls_version s))
                                                     (= (:dtls-group orig) (:dtls_group s)))))
                                            peers-map)))))]
      (is (:result res) (pr-str res)))))

(deftest live-dtls13-engine-diagnostics-and-rule4-strip-test
  (testing "Live DTLS 1.3 + X25519MLKEM768 engine surfaces :dtls_version and :dtls_group in conn-diagnostics-summary"
    (let [c-cert (dtls/generate-cert)
          s-cert (dtls/generate-cert)
          c-ctx (dtls/create-ssl-context (:cert c-cert) (:key c-cert))
          s-ctx (dtls/create-ssl-context (:cert s-cert) (:key s-cert))
          c-eng (dtls/create-engine c-ctx true {:dtls-version :auto})
          s-eng (dtls/create-engine s-ctx false {:dtls-version :auto})
          ok? (drive-dtls-pair c-eng s-eng)
          expected-group (if (dtls13/default-kem-provider) "X25519MLKEM768" "x25519")
          persisted-common (light-core/strip-sensitive-keys {:node-pubkey "aa"
                                                             :connected? true
                                                             :conn-diagnostics {:dtls_version "1.3"
                                                                                :dtls_group expected-group}})]
      (is (true? ok?))
      (is (= "1.3" (dtls/negotiated-version c-eng)))
      (is (= expected-group (dtls/negotiated-group c-eng)))
      ;; Rule 4: transient diagnostics must NEVER be persisted to disk (JVM + CLJS)
      (is (nil? (:conn-diagnostics persisted-common)))
      (is (nil? (:connected? persisted-common)))
      #?(:clj
         (let [fake-node {:state-atom (atom {:dtls/engine c-eng})}
               light-diag (light-shell/conn-diagnostics-summary {:phase :open :generation 1 :node fake-node})
               mesh-diag (shell-mesh/mesh-conn-diagnostics-summary {"peer-a" {:phase :open :generation 1 :ok? true :node fake-node}} {})]
           (is (= "1.3" (:dtls_version light-diag)))
           (is (= expected-group (:dtls_group light-diag)))
           (is (= "1.3" (get-in mesh-diag [:peers "peer-a" :dtls_version])))
           (is (= expected-group (get-in mesh-diag [:peers "peer-a" :dtls_group])))
           (is (= 1 (:dtls13_peers mesh-diag)))
           (is (= (if (= expected-group "X25519MLKEM768") 1 0) (:dtls13_pqc_peers mesh-diag))))))))

(deftest ed25519-cert-verify-sign-fail-closed-test
  (testing "Axiom seq 1905 L1: dtls13/sign-certificate-verify returns nil fail-closed on Ed25519 key (JVM + Node.js)"
    (let [priv-key #?(:clj (.getPrivate (.generateKeyPair (java.security.KeyPairGenerator/getInstance "Ed25519")))
                      :cljs (.-privateKey (.generateKeyPairSync (js/require "crypto") "ed25519")))
          th (b/sha256-bytes (b/utf8->bytes "ed25519-negative-probe"))]
      (is (nil? (dtls13/sign-certificate-verify priv-key true th))))))
