(ns bitecho.s2-epoch-anchored-freshness-test
  "S2 (`FEAT-EPOCH-ANCHORED-FRESHNESS-NO-WALLCLOCK`) TDD generative test suite.
   Verifies that peer-RPC, pointer resolution/validation, artifact pointer normalization,
   and transport capability discovery validate freshness strictly by finalized consensus epoch
   (immune to extreme wall-clock / NTP skew such as -600s / +600s) and emit counted `:diagnose`
   effects whenever falling back to legacy wall-clock checks (Rule 1, Rule 2, Rule 5)."
  (:require [bitecho.core.data :as data]
            [bitecho.core.infra :as infra]
            [bitecho.core.storage :as storage]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private pk-peer (apply str (repeat 64 "a")))
(def ^:private pk-other (apply str (repeat 64 "b")))

(defn- make-server-state-with-peer
  [opts]
  (peer-rpc/init-peer-rpc-server-state
   (merge {:policy {:peers {pk-peer {:allow #{:peer-diag :sci-eval}
                                     :sci-tier :devops-ro
                                     :rate-limit {:max-per-min 1000}}}}}
          opts)))

(deftest peer-rpc-epoch-freshness-immune-to-extreme-wallclock-skew-prop-test
  (testing "epoch-anchored peer-RPC PASSES under extreme wall-clock skew (-1000s..+1000s) when |local-epoch - req-epoch| <= max-epoch-skew"
    (let [res (tc/quick-check
               50
               (prop/for-all [local-ep (gen/choose 100 500000)
                              max-skew (gen/choose 5 60)
                              ep-delta-raw (gen/choose -60 60)
                              wall-skew-ms (gen/choose -1000000 1000000)
                              req-num (gen/choose 1 1000000)]
                             (let [ep-delta (max (- max-skew) (min max-skew ep-delta-raw))
                                   req-ep (+ local-ep ep-delta)
                                   now-ms 1798400000000
                                   req-ts (+ now-ms wall-skew-ms)
                                   st0 (make-server-state-with-peer {:max-epoch-skew max-skew})
                                   [st1 fx] (peer-rpc/reduce-peer-rpc-server
                                             st0
                                             {:type :admit-req
                                              :req-id (str "ep-ok-" req-num)
                                              :authenticated-sender pk-peer
                                              :op :peer-diag
                                              :current-epoch local-ep
                                              :req-epoch req-ep
                                              :now-ms now-ms
                                              :req-ts-ms req-ts})]
                               (and (= :execute-peer-rpc (:effect (first fx)))
                                    (= 1 (get-in st1 [:diagnostics :allowed]))
                                    (= 0 (get-in st1 [:diagnostics :peer-rpc-wallclock-fallback]))
                                    (not-any? #(= :peer-rpc-wallclock-fallback (:reason %)) fx)))))]
      (is (:pass? res) (pr-str res)))))

(deftest peer-rpc-epoch-freshness-fails-closed-when-skew-exceeds-window-prop-test
  (testing "epoch-anchored peer-RPC FAILS CLOSED (:peer-rpc-stale-epoch) when |local-epoch - req-epoch| > max-epoch-skew even if wall-clock timestamps match"
    (let [res (tc/quick-check
               50
               (prop/for-all [local-ep (gen/choose 200 500000)
                              max-skew (gen/choose 1 50)
                              extra (gen/choose 1 100)
                              sign (gen/elements [-1 1])
                              req-num (gen/choose 1 1000000)]
                             (let [req-ep (+ local-ep (* sign (+ max-skew extra)))
                                   now-ms 1798400000000
                                   st0 (make-server-state-with-peer {:max-epoch-skew max-skew})
                                   [st1 fx] (peer-rpc/reduce-peer-rpc-server
                                             st0
                                             {:type :admit-req
                                              :req-id (str "ep-bad-" req-num)
                                              :authenticated-sender pk-peer
                                              :op :peer-diag
                                              :current-epoch local-ep
                                              :req-epoch req-ep
                                              :now-ms now-ms
                                              :req-ts-ms now-ms})]
                               (and (pos? req-ep)
                                    (= :fx/diagnose (:fx/type (first fx)))
                                    (= :peer-rpc-stale-epoch (:reason (first fx)))
                                    (= :peer-rpc-stale-epoch (get-in st1 [:diagnostics :last-error]))
                                    (= 1 (get-in st1 [:diagnostics :replayed]))
                                    (= 0 (get-in st1 [:diagnostics :allowed]))))))]
      (is (:pass? res) (pr-str res)))))

(deftest peer-rpc-legacy-wallclock-fallback-counted-diagnose-test
  (testing "legacy peer-RPC without :epoch falls back to bounded wall-clock AND emits counted :peer-rpc-wallclock-fallback diagnose"
    (let [now-ms 1798400000000
          st0 (make-server-state-with-peer {})
          [st1 fx-ok] (peer-rpc/reduce-peer-rpc-server
                       st0
                       {:type :admit-req
                        :req-id "legacy-ok-1"
                        :authenticated-sender pk-peer
                        :op :peer-diag
                        :current-epoch 500
                        :now-ms now-ms
                        :req-ts-ms (- now-ms 5000)})
          [st2 fx-stale] (peer-rpc/reduce-peer-rpc-server
                          st1
                          {:type :admit-req
                           :req-id "legacy-stale-2"
                           :authenticated-sender pk-peer
                           :op :peer-diag
                           :current-epoch 500
                           :now-ms now-ms
                           :req-ts-ms (- now-ms 600000)})]
      (is (= :execute-peer-rpc (:effect (first fx-ok))))
      (is (some #(= :peer-rpc-wallclock-fallback (:reason %)) fx-ok))
      (is (= 1 (get-in st1 [:diagnostics :peer-rpc-wallclock-fallback])))
      (is (= :peer-rpc-stale-timestamp (:reason (first fx-stale))))
      (is (some #(= :peer-rpc-wallclock-fallback (:reason %)) fx-stale))
      (is (= 2 (get-in st2 [:diagnostics :peer-rpc-wallclock-fallback]))))))

(deftest peer-rpc-grant-expiry-epoch-primary-test
  (testing "peer-RPC grant with :expires-epoch ignores wall-clock :expires-at-ms skew when current-epoch > 0"
    (let [now-ms 1798400000000
          st0 (peer-rpc/init-peer-rpc-server-state)
          [st1 _] (peer-rpc/reduce-peer-rpc-server
                   st0 {:type :grant-peer :peer pk-peer :allow #{:peer-diag}
                        :sci-tier :readonly :ttl-ms 60000 :expires-epoch 1000 :now-ms now-ms})
          ;; Wall-clock is +600s past :expires-at-ms, but consensus epoch 950 <= 1000 -> MUST ALLOW
          [_ fx-ok] (peer-rpc/reduce-peer-rpc-server
                     st1 {:type :admit-req :req-id "g-ep-ok" :authenticated-sender pk-peer
                          :op :peer-diag :current-epoch 950 :req-epoch 948
                          :now-ms (+ now-ms 600000) :req-ts-ms now-ms})
          ;; Consensus epoch 1001 > 1000 even with fresh wall-clock -> MUST DENY (:peer-rpc-grant-expired)
          [_ fx-exp] (peer-rpc/reduce-peer-rpc-server
                      st1 {:type :admit-req :req-id "g-ep-exp" :authenticated-sender pk-peer
                           :op :peer-diag :current-epoch 1001 :req-epoch 1001
                           :now-ms now-ms :req-ts-ms now-ms})]
      (is (= :execute-peer-rpc (:effect (first fx-ok))))
      (is (= :peer-rpc-grant-expired (:reason (first fx-exp)))))))

(deftest peer-rpc-frame-builders-and-hub-ops-epoch-wiring-test
  (testing "make-peer-rpc-req, make-peer-rpc-res, and hub-ops attach and enforce :epoch"
    (let [req (peer-rpc/make-peer-rpc-req "r1" :peer-diag {} {:req-ts-ms 1000 :epoch 4200})
          res (peer-rpc/make-peer-rpc-res "r1" true {:ok true} nil {:epoch 4201})]
      (is (= 4200 (:epoch req)))
      (is (= 4201 (:epoch res))))
    ;; Outbound exec-peer-rpc-send attaches :epoch from state :finalized-epoch
    (let [sent-wire (atom nil)
          state {:finalized-epoch 12345
                 :now-ms 1798400000000
                 :sessions {"s1" {:state "open" :peer pk-other}}}
          correlate-ops {:ensure-fn (fn [_] {:generation 1})
                         :sync-fn (fn [st _] st)
                         :transition-fn (fn [c _] [c [{:fx/type :fx/send}]])}
          send-fn (fn [st cmd _]
                    (reset! sent-wire (get cmd "text"))
                    {:state st :response {"ok" true} :net-envelopes [] :stdout-events []})
          out (hub-ops/exec-peer-rpc-send
               state {"session_id" "s1" "op" "peer-diag"} nil
               {:send-fn send-fn :correlate-ops correlate-ops})
          decoded (peer-rpc/decode-peer-rpc-frame @sent-wire)]
      (is (true? (get-in out [:response "ok"])))
      (is (= 12345 (:epoch decoded))))
    ;; Inbound handle-peer-rpc-frame-in-session passes :req-epoch so -600s wall-clock skew PASSES
    (let [now-ms 1798400000000
          frame {:bitecho/type :peer-rpc-req
                 :req-id "hub-skew-1"
                 :op :peer-diag
                 :ts-ms (- now-ms 600000)
                 :epoch 12340}
          state {:finalized-epoch 12345
                 :now-ms now-ms
                 :peer-rpc-state (make-server-state-with-peer {})
                 :sessions {"s1" {:state "open" :peer pk-peer}}}
          send-fn (fn [st _ _] {:state st :response {"ok" true} :net-envelopes [] :stdout-events []})
          res (hub-ops/handle-peer-rpc-frame-in-session
               state "s1" pk-peer 1 frame nil nil {:now-ms now-ms} {:send-fn send-fn})]
      (is (= 1 (get-in res [:state :peer-rpc-state :diagnostics :allowed])))
      (is (= 0 (get-in res [:state :peer-rpc-state :diagnostics :peer-rpc-wallclock-fallback]))))))

(deftest data-pointer-resolve-and-apply-epoch-freshness-test
  (testing "resolve-pointer and apply-pointer are epoch-primary (immune to +600s wall-clock skew) and count wall-clock fallback"
    (let [kp (crypto/generate-keypair)
          pk-hex (fressian/bytes->hex (:public kp))
          priv (:private kp)
          now-ms 1798400000000
          blob (data/make-blob (fressian/utf8->bytes "epoch-fresh-payload"))
          ;; Pointer with BOTH :pointer/expires (in the past by 600s) and :pointer/expires-epoch (future: 1000)
          ptr-ep (data/sign-pointer
                  priv
                  {:pointer/authority pk-hex
                   :pointer/subnet "sub-s2"
                   :pointer/path "doc/a"
                   :pointer/seq 1
                   :pointer/target (:blob/cid blob)
                   :pointer/expires (- now-ms 600000)
                   :pointer/expires-epoch 1000})
          st0 (data/init-data-state)
          ctx-ep {:subnet "sub-s2"
                  :replication-pin-only? true
                  :current-epoch 900
                  :now-ms now-ms}
          app-ep (data/apply-pointer st0 ptr-ep ctx-ep)]
      (is (true? (:ok? app-ep)))
      (is (true? (:applied? app-ep)))
      (is (not-any? #(= :pointer-wallclock-fallback (:reason %)) (:effects app-ep)))
      ;; resolve-pointer with anchor-epoch 950 and skewed +600s now-ms MUST return pointer
      (is (some? (data/resolve-pointer (:state app-ep) "sub-s2" "doc/a" {:anchor-epoch 950 :now-ms (+ now-ms 600000)})))
      ;; resolve-pointer with anchor-epoch 1000 (>= expires-epoch) MUST return nil
      (is (nil? (data/resolve-pointer (:state app-ep) "sub-s2" "doc/a" {:anchor-epoch 1000 :now-ms (- now-ms 600000)})))
      ;; Legacy wall-clock-only pointer (no :pointer/expires-epoch) emits counted :pointer-wallclock-fallback
      (let [ptr-legacy (data/sign-pointer
                        priv
                        {:pointer/authority pk-hex
                         :pointer/subnet "sub-s2"
                         :pointer/path "doc/legacy"
                         :pointer/seq 1
                         :pointer/target (:blob/cid blob)
                         :pointer/expires (+ now-ms 600000)})
            app-leg (data/apply-pointer (:state app-ep) ptr-legacy ctx-ep)]
        (is (true? (:ok? app-leg)))
        (is (some #(= :pointer-wallclock-fallback (:reason %)) (:effects app-leg)))
        (is (= 1 (get-in app-leg [:state :diagnostics :pointer-wallclock-fallback])))))))

(deftest infra-normalize-artifact-pointer-preserves-epoch-fields-test
  (testing "normalize-artifact-pointer preserves :pointer/expires-epoch and :pointer/issued-epoch from EDN and JSON keys"
    (let [p-json (infra/normalize-artifact-pointer
                  {"authority" pk-peer
                   "subnet" "bitecho.org/infra"
                   "path" "doc/p1"
                   "seq" 2
                   "target" (apply str (repeat 64 "c"))
                   "expires_epoch" 4500
                   "issued_epoch" 4000
                   "sig" (apply str (repeat 128 "d"))})
          p-edn (infra/normalize-artifact-pointer
                 {:pointer/authority pk-peer
                  :pointer/subnet "bitecho.org/infra"
                  :pointer/path "doc/p2"
                  :pointer/seq 3
                  :pointer/target (apply str (repeat 64 "c"))
                  :pointer/expires-epoch 4600
                  :pointer/issued-epoch 4100
                  :pointer/sig (apply str (repeat 128 "d"))})]
      (is (= 4500 (:pointer/expires-epoch p-json)))
      (is (= 4000 (:pointer/issued-epoch p-json)))
      (is (= 4600 (:pointer/expires-epoch p-edn)))
      (is (= 4100 (:pointer/issued-epoch p-edn))))))

(deftest transport-disco-and-storage-epoch-freshness-and-fallback-diag-test
  (testing "ingest-capability-pointer-response forwards :current-epoch/:skew-epochs and transition-disco emits :transport-expiry-wallclock-fallback on legacy descriptors"
    (let [kp (crypto/generate-keypair)
          pk-hex (fressian/bytes->hex (:public kp))
          priv (:private kp)
          now-ms 1798400000000
          ev (disco/ingest-capability-pointer-response
              {:peer-pk pk-hex :pointer {} :blob {} :current-epoch 500 :skew-epochs 30 :now-ms now-ms :seed-id "s1"})]
      (is (= 500 (:current-epoch ev)))
      (is (= 30 (:skew-epochs ev)))
      ;; Epoch-anchored transport descriptor passes under +600s wall-clock skew
      (let [cap-ep {:capability/type :network/transport
                    :capability/provider pk-hex
                    :capability/metadata {:transports [{:url "https://peer.example" :expires (- now-ms 600000) :expires-epoch 600}]}}
            blob-ep (data/make-blob (fressian/encode-canonical cap-ep))
            ptr-ep (data/sign-pointer
                    priv
                    {:pointer/authority pk-hex
                     :pointer/subnet "bitecho.org/infra"
                     :pointer/path (str "capability/" pk-hex "/transport")
                     :pointer/seq 1
                     :pointer/target (:blob/cid blob-ep)})
            unp-ep (storage/unpack-capability-descriptor
                    {:blob blob-ep :pointer ptr-ep :current-epoch 550 :skew-epochs 30 :now-ms now-ms})
            ;; Legacy wall-clock-only transport descriptor emits :wallclock-fallback? true
            cap-leg {:capability/type :network/transport
                     :capability/provider pk-hex
                     :capability/metadata {:transports [{:url "https://peer.example" :expires (+ now-ms 600000)}]}}
            blob-leg (data/make-blob (fressian/encode-canonical cap-leg))
            ptr-leg (data/sign-pointer
                     priv
                     {:pointer/authority pk-hex
                      :pointer/subnet "bitecho.org/infra"
                      :pointer/path (str "capability/" pk-hex "/transport")
                      :pointer/seq 2
                      :pointer/target (:blob/cid blob-leg)})
            unp-leg (storage/unpack-capability-descriptor
                     {:blob blob-leg :pointer ptr-leg :current-epoch 550 :skew-epochs 30 :now-ms now-ms})
            [d0 _] (disco/transition-disco (disco/init-disco-state) {:type :floor-loaded :cold? true :single-seed-lab-override? true :generation 1})
            [_ fx-leg] (disco/transition-disco
                        d0 {:type :descriptor-received
                            :peer-pk pk-hex :blob blob-leg :pointer ptr-leg
                            :current-epoch 550 :skew-epochs 30 :now-ms now-ms :seed-id "s1"})]
        (is (true? (:ok? unp-ep)))
        (is (not (:wallclock-fallback? unp-ep)))
        (is (true? (:ok? unp-leg)))
        (is (true? (:wallclock-fallback? unp-leg)))
        (is (some #(= :transport-expiry-wallclock-fallback (:reason %)) fx-leg))))))
