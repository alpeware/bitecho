(ns bitecho.wave49-v1-wire-and-d5-deletion-test
  "Strict-TDD generative + wiring tests for Wave 49:
   - Hard-deletion of `D5` mixed-subnet `:v 1` gossip exemption across all shells & core
   - Unconditional `:v 2` outbound selection when `:emit-v2? true` (eliminating `:env2-peer-v1-only` fallback
     including `node1..node3` validator telemetry publisher -> `ns1`)
   - Strict `:v 2`-only ingress enforcement when `:pin-enforce? true` (rejecting BOTH pinned-peer
     `:v 1` downgrades AND unpinned `:v 1` wire frames with `:env2-v1-wire-retired`)
   - Co-committed `scripts/run-infra-node.sh` + `docs/SPEC.md` Rule-6 parity."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.wire-ingress :as wire-ingress]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-hex-char (gen/elements (vec "0123456789abcdef")))
(def ^:private gen-hex-32 (gen/fmap #(apply str %) (gen/vector gen-hex-char 32)))
(def ^:private gen-peer-id (gen/fmap #(str "echp1" %) gen-hex-32))

(defspec ^{:doc "Wave 49: emit-v2? true unconditionally selects :v2 with zero :env2-peer-v1-only fallback."}
  prop-wave49-unconditional-v2-emission-no-v1-fallback 50
  (prop/for-all [pid gen-peer-id
                 fam (gen/elements [:rpc/call :rpc/reply :gossip/msg :direct/msg :cas/chunk])]
                (let [st-on (env2/init-peer-wire-caps {:emit-v2? true})
                      st-off (env2/init-peer-wire-caps {:emit-v2? false})]
                  (and
       ;; Wave 49: emit-v2? true MUST unconditionally select :v2 even with empty peer-caps & empty subscribers
                   (= :v2 (env2/select-outbound-wire-version st-on {:family fam :peer-id pid}))
                   (= :v2 (env2/select-outbound-wire-version st-on {:family :gossip/msg :subnet-subscriber-ids []}))
                   (= :v2 (env2/select-outbound-wire-version st-on {:family :rpc/call :peer-id "https://ns1.bitecho.org"}))
       ;; Explicit emit-v2? false stays :v1 for legacy/unit callers
                   (= :v1 (env2/select-outbound-wire-version st-off {:family fam :peer-id pid}))))))

(defspec ^{:doc "Wave 49: D5 mixed-subnet :v1 gossip exemption is deleted; pinned :v2 peers strictly reject :v1 gossip."}
  prop-wave49-d5-mixed-subnet-gossip-deleted-and-strictly-rejected 40
  (prop/for-all [pid gen-peer-id
                 ep (gen/choose 100 500000)]
                (let [st0 (env2/init-peer-wire-caps {:emit-v2? true :pin-enforce? true :pin-persist? true})
                      [st1 _] (env2/transition-peer-wire-cap
                               st0 {:type :inbound-frame :peer-id pid :wire-version :v2 :authenticated? true :epoch ep})
                      [_ fx-cap] (env2/transition-peer-wire-cap
                                  st1 {:type :inbound-frame :peer-id pid :wire-version :v1 :authenticated? true
                                       :epoch (inc ep) :v1-mixed-subnet-gossip? true})
                      [sh1 _] (env2/record-shadow-pin-observation
                               st0 {:peer-id pid :wire-version :v2 :authenticated? true :epoch ep :pin-persist? true})
                      [sh2 fx-sh] (env2/record-shadow-pin-observation
                                   sh1 {:peer-id pid :wire-version :v1 :authenticated? true :epoch (inc ep)
                                        :pin-persist? true :v1-mixed-subnet-gossip? true})
                      srv0 (server-shared/record-server-env2-metric
                            (server-shared/init-server-env2-metrics)
                            {:type :rx-v2 :peer-id pid :authenticated? true}
                            {:pin-persist? true :pin-enforce? true :epoch ep})
                      srv1 (server-shared/record-server-env2-metric-detailed
                            srv0
                            {:type :rx-v1 :peer-id pid :authenticated? true :v1-mixed-subnet-gossip? true :event-type :broadcast}
                            {:pin-persist? true :pin-enforce? true :epoch (inc ep)})]
                  (and
       ;; Zero D5 mixed-subnet gossip exemption anywhere
                   (some #(= :env2-downgrade-rejected (:code %)) fx-cap)
                   (not (some #(= :env2-mixed-subnet-v1-gossip-allowed (:code %)) fx-cap))
                   (some #(= :env2-would-reject-downgrade (:code %)) fx-sh)
                   (not (some #(= :env2-mixed-subnet-v1-gossip-allowed (:code %)) fx-sh))
                   (zero? (long (or (get-in sh2 [:shadow-pin-stats :mixed-subnet-v1-gossip-allowed-count]) 0)))
                   (true? (:downgrade-rejected? srv1))
                   (= :env2-downgrade-rejected (get-in srv1 [:downgrade-diag :reason]))))))

(defspec ^{:doc "Wave 49: :pin-enforce? true strictly rejects unpinned :v1 wire frames with :env2-v1-wire-retired."}
  prop-wave49-pin-enforce-rejects-unpinned-v1-wire-retired 40
  (prop/for-all [pid gen-peer-id
                 ep (gen/choose 100 500000)]
                (let [st-enf (env2/init-peer-wire-caps {:emit-v2? true :pin-enforce? true :pin-persist? true})
                      st-shd (env2/init-peer-wire-caps {:emit-v2? true :pin-enforce? false :pin-persist? true})
          ;; transition-peer-wire-cap: unpinned :v1 rejected under pin-enforce? true
                      [_ fx-enf] (env2/transition-peer-wire-cap
                                  st-enf {:type :inbound-frame :peer-id pid :wire-version :v1 :authenticated? true :epoch ep})
                      [_ fx-shd] (env2/transition-peer-wire-cap
                                  st-shd {:type :inbound-frame :peer-id pid :wire-version :v1 :authenticated? true :epoch ep})
          ;; decode-inbound-wire-v1-or-v2: unpinned :v1 rejected under pin-enforce? true
                      dec-enf (env2/decode-inbound-wire-v1-or-v2
                               {:type :broadcast :subnet-id "bitecho.org/dev" :from pid}
                               {:pin-state st-enf :pin-enforce? true :epoch ep
                                :v1-authenticated-sender pid})
          ;; server-shared: unpinned :v1 rejected under pin-enforce? true, allowed under pin-enforce? false
                      srv-enf (server-shared/record-server-env2-metric-detailed
                               (server-shared/init-server-env2-metrics)
                               {:type :rx-v1 :peer-id pid :authenticated? true :event-type :rpc-req}
                               {:pin-persist? true :pin-enforce? true :epoch ep})
                      srv-shd (server-shared/record-server-env2-metric-detailed
                               (server-shared/init-server-env2-metrics)
                               {:type :rx-v1 :peer-id pid :authenticated? true :event-type :rpc-req}
                               {:pin-persist? true :pin-enforce? false :epoch ep})
          ;; browser: unpinned :v1 rejected under pin-enforce? true
                      br-node {:light-state {:envelope-v2-emit? true :envelope-v2-pin-persist? true :envelope-v2-pin-enforce? true
                                             :envelope-v2-explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-persist? :envelope-v2-pin-enforce?}
                                             :finalized-epoch ep :diagnostics {}}}
                      br-enf (browser/record-browser-inbound-env2-event
                              br-node {:type :broadcast :sender pid} :v1 env2/record-shadow-pin-observation {:authenticated? true})]
                  (and
                   (some #(= :env2-v1-wire-retired (:code %)) fx-enf)
                   (not (some #(= :env2-v1-wire-retired (:code %)) fx-shd))
                   (false? (:ok? dec-enf))
                   (= :env2-v1-wire-retired (:error dec-enf))
                   (true? (:downgrade-rejected? srv-enf))
                   (= :env2-v1-wire-retired (get-in srv-enf [:downgrade-diag :reason]))
                   (false? (:downgrade-rejected? srv-shd))
                   (true? (:last-env2-downgrade-rejected? br-enf))
                   (= :env2-v1-wire-retired (:last-env2-downgrade-reason br-enf))
                   (= 1 (long (get-in br-enf [:light-state :diagnostics :env2-rejected-count] 0)))))))

(deftest wave49-m1-unpinned-v1-peer-hash-not-misattributed-after-downgrade-test
  (testing "Lumen M1: an unpinned :v1 rejection after a prior pinned downgrade reports the unpinned peer's own hash"
    (let [pol {:pin-persist? true :pin-enforce? true :epoch 366200}
          p-pinned "echp1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          p-unpinned "echp1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          m0 (server-shared/init-server-env2-metrics)
          m1 (server-shared/record-server-env2-metric m0 {:type :rx-v2 :peer-id p-pinned :authenticated? true} pol)
          r-dg (server-shared/record-server-env2-metric-detailed m1 {:type :rx-v1 :peer-id p-pinned :authenticated? true} pol)
          r-unp (server-shared/record-server-env2-metric-detailed (:metrics r-dg) {:type :rx-v1 :peer-id p-unpinned :authenticated? true} pol)
          dg-hash (get-in r-dg [:downgrade-diag :peer-hash])
          unp-hash (get-in r-unp [:downgrade-diag :peer-hash])]
      (is (true? (:downgrade-rejected? r-dg)))
      (is (= :env2-downgrade-rejected (get-in r-dg [:downgrade-diag :reason])))
      (is (true? (:downgrade-rejected? r-unp)))
      (is (= :env2-v1-wire-retired (get-in r-unp [:downgrade-diag :reason])))
      (is (string? dg-hash))
      (is (string? unp-hash))
      (is (not= dg-hash unp-hash)))))

(deftest wave49-wire-ingress-rejects-unpinned-v1-under-enforce-test
  (testing "hub/wire-ingress rejects authenticated unpinned :v1 frames when :envelope-v2-pin-enforce? is true"
    (let [ed-kp (crypto/generate-keypair)
          ed-spki (basalt/bytes->hex (:public ed-kp))
          signed-v1 (core-mesh/wrap-agent-event {:type :receive-offer-header :session-id "s-w49-unp" :seq 1}
                                                ed-spki (:private ed-kp) nil)
          st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000001"
              :epoch 366200
              :finalized-epoch 366200
              :envelope-v2-read? true
              :envelope-v2-emit? true
              :envelope-v2-pin-persist? true
              :envelope-v2-pin-enforce? true
              :envelope-v2-explicit-cli-keys #{:envelope-v2-read? :envelope-v2-emit?
                                               :envelope-v2-pin-persist? :envelope-v2-pin-enforce?}
              :diagnostics {}}
          res (wire-ingress/handle-wire-payload st (fressian/encode-wire signed-v1) 1798263000000 {:transport :wire})]
      (is (empty? (:net-envelopes res)))
      (is (= "env2-v1-wire-retired" (get-in res [:stdout-events 0 "reason"])))
      (is (= 1 (long (get-in res [:state :diagnostics :env2-rejected-count] 0)))))))

(defn- make-test-mldsa65-signer
  [seed-str]
  (let [ml (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes seed-str)))
        pk (:public-key ml)
        sk (:private-key ml)
        pid (:principal-id (principal/derive-principal-id :mldsa65 pk))]
    {:principal-id pid
     :public-key pk
     :private-key sk
     :mldsa65-pk-hex (basalt/bytes->hex pk)
     :mldsa65-privkey-bytes sk}))

(deftest wave49-h1-p2p-link-bind-v2-upgrade-and-unwrap-test
  (testing "Vector H1: :p2p-link-bind upgrades to :v2 across Browser & register-p2p-peer-and-bind! and unwraps with intact inner Ed25519 signature"
    (let [ed-kp (crypto/generate-keypair)
          ed-spki (basalt/bytes->hex (:public ed-kp))
          ml (make-test-mldsa65-signer "w49-h1")
          bind-v1 (hub-msg/build-p2p-link-bind-envelope ed-spki (:private ed-kp) "sid-w49-h1")
          br-node {:keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                   :live-mldsa65 {:public-key (:public-key ml)
                                  :private-key (:private-key ml)
                                  :principal-id (:principal-id ml)}
                   :light-state {:pubkey ed-spki
                                 :principal-id (:principal-id ml)
                                 :envelope-v2-emit? true
                                 :envelope-v2-pin-persist? true
                                 :envelope-v2-pin-enforce? true
                                 :envelope-v2-explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-persist? :envelope-v2-pin-enforce?}
                                 :finalized-epoch 366200
                                 :diagnostics {}}}
          br-up (browser/upgrade-browser-outbound-envelope br-node bind-v1 {:peer-id "peer-1"} core-mesh/wrap-agent-event-detailed)
          br-v2 (:envelope br-up)
          br-info (hub-dispatch/unwrap-p2p-link-bind-frame br-v2)
          br-unwrapped (:event br-info)
          ;; Also verify register-p2p-peer-and-bind! upgrades outbound bind to :v2
          sa (atom (:light-state br-node))
          peers (atom {})
          gen-a (atom nil)
          sent (atom [])
          _ (ln-shared/register-p2p-peer-and-bind!
             sa peers "peer-1" "sid-w49-h1" (:private ed-kp) (fn [_] nil)
             (fn [e] (swap! sent conj e) true) (fn [] nil)
             {:transport "udp"
              :env2-ctx {:identity {:pubkey-hex ed-spki :privkey-bytes (:private ed-kp)
                                    :principal-id (:principal-id ml)
                                    :mldsa65-pk-hex (:mldsa65-pk-hex ml)
                                    :mldsa65-privkey-bytes (:mldsa65-privkey-bytes ml)}}}
             gen-a hub-msg/build-p2p-link-bind-envelope nil nil)
          ln-v2 (first @sent)
          ln-info (hub-dispatch/unwrap-p2p-link-bind-frame ln-v2)
          ln-unwrapped (:event ln-info)]
      (is (= :env2-tx-count (:counter-k br-up)))
      (is (= 2 (:v br-v2)))
      (is (:ok? (env2/validate-envelope-v2 br-v2)))
      (is (true? (:v2? br-info)))
      (is (true? (:valid-v2? br-info)))
      (is (= :p2p-link-bind (:type br-unwrapped)))
      (is (= 2 (:envelope-version br-unwrapped)))
      (is (true? (hub-msg/verify-p2p-link-bind br-unwrapped)))
      (is (= 2 (:v ln-v2)))
      (is (:ok? (env2/validate-envelope-v2 ln-v2)))
      (is (true? (:v2? ln-info)))
      (is (true? (:valid-v2? ln-info)))
      (is (= :p2p-link-bind (:type ln-unwrapped)))
      (is (true? (hub-msg/verify-p2p-link-bind ln-unwrapped)))
      (is (not (contains? (get @peers "peer-1") :env2-ctx))
          "register-p2p-peer-and-bind! MUST NOT persist :env2-ctx identity/privkey in p2p-peers-atom"))))

(deftest wave49-h2-direct-p2p-v2-upgrade-and-metadata-routing-hints-test
  (testing "Vector H2: maybe-upgrade-command-envelopes preserves routing hints via Clojure metadata without polluting :v2 outer keys, and direct-P2P upgrades to :v2"
    (let [ed-kp (crypto/generate-keypair)
          ed-spki (basalt/bytes->hex (:public ed-kp))
          ml (make-test-mldsa65-signer "w49-h2")
          peer-kp (crypto/generate-keypair)
          peer-spki (basalt/bytes->hex (:public peer-kp))
          raw-ack (assoc (hub-common/build-gossip-envelope
                          ed-spki (:private ed-kp)
                          (hub-common/freeze-payload {:bitecho/type :session-ack :session-id "sid-h2" :ack-seq 7 :recipient peer-spki})
                          0 "devnet.bitecho.org")
                         :p2p-direct? true
                         :p2p-peer peer-spki
                         :p2p-session-id "sid-h2")
          sa (atom {:pubkey ed-spki
                    :epoch 366200
                    :finalized-epoch 366200
                    :envelope-v2-emit? true
                    :envelope-v2-pin-persist? true
                    :envelope-v2-pin-enforce? true
                    :envelope-v2-explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-persist? :envelope-v2-pin-enforce?}
                    :diagnostics {}})
          direct-sent (atom [])
          mesh-sent (atom [])
          p2p-peers (atom {peer-spki {:send-fn (fn [e] (swap! direct-sent conj e) true)}})
          upgraded (ln-shared/upgrade-reactive-envelopes!
                    sa [raw-ack] {:pubkey-hex ed-spki :privkey-bytes (:private ed-kp)
                                  :principal-id (:principal-id ml)
                                  :mldsa65-pk-hex (:mldsa65-pk-hex ml)
                                  :mldsa65-privkey-bytes (:mldsa65-privkey-bytes ml)}
                    nil nil p2p-peers (atom {}))
          up-env (first upgraded)
          route-res (ln-shared/route-net-envelope!
                     up-env (fn [e] (swap! mesh-sent conj e) true)
                     p2p-peers (atom {}) sa (:private ed-kp))]
      (is (= 2 (:v up-env)))
      (is (:ok? (env2/validate-envelope-v2 up-env))
          "Upgraded :v2 envelope MUST pass validate-envelope-v2 with zero unexpected outer keys")
      (is (not (contains? up-env :p2p-direct?)))
      (is (not (contains? up-env :p2p-peer)))
      (is (true? (hub-dispatch/env-routing-hint up-env :p2p-direct?)))
      (is (= peer-spki (hub-dispatch/env-routing-hint up-env :p2p-peer)))
      (is (= "sid-h2" (hub-dispatch/env-routing-hint up-env :p2p-session-id)))
      (is (true? (:has-p2p-env? (light-rt/compute-serve-line-net-decision
                                 "send" {} {:net-envelopes [up-env]} true true)))
          "Vector r2 M1: compute-serve-line-net-decision MUST read metadata :p2p-direct?/:p2p-broadcast? hints")
      (is (true? (:p2p-direct? route-res)))
      (is (= 1 (count @direct-sent)))
      (is (= 2 (:v (first @direct-sent))))
      (is (empty? @mesh-sent)))))

#?(:clj
   (deftest wave49-deleted-d5-symbols-and-ops-parity-test
     (testing "D5 mixed-subnet :v1 helpers are hard-deleted from src/, run-infra-node.sh shares INFRA_FLAGS across Node+JVM, and spec matches Wave 49"
       (let [env2-src (slurp "src/bitecho/rpc/envelope_v2.cljc")
             br-src (slurp "src/bitecho/shell/browser.cljc")
             mesh-src (slurp "src/bitecho/core/mesh.cljc")
             fn-src (slurp "src/bitecho/full_node_main.cljs")
             http-src (slurp "src/bitecho/shell/http.clj")
             run-sh (slurp "scripts/run-infra-node.sh")
             spec-src (slurp "docs/SPEC.md")]
         (is (not (str/includes? env2-src "defn v1-mixed-subnet-gossip-frame?")))
         (is (not (str/includes? env2-src "defn extract-v1-mixed-gossip-subnet-id")))
         (is (not (str/includes? env2-src "mixed-subnet-gossip-allowed?")))
         (is (not (str/includes? br-src "browser-v1-mixed-subnet-gossip-frame?")))
         (is (not (str/includes? mesh-src "defn v1-mixed-subnet-gossip-frame?")))
         (is (str/includes? fn-src "(:reason (:downgrade-diag v1-res))"))
         (is (str/includes? http-src "(:reason (:downgrade-diag v1-res))"))
         (is (str/includes? run-sh "INFRA_FLAGS=("))
         (is (= 2 (count (re-seq #"\"\$\{INFRA_FLAGS\[@\]\}\"" run-sh))))
         (is (str/includes? run-sh "--envelope-v2-pin-enforce=true"))
         (is (str/includes? run-sh "--pre-auth-cookie-enforce=true"))
         (is (str/includes? spec-src "Wave 49"))))))
