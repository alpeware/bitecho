(ns bitecho.rpc.epoch-auth-test
  "Canonical epoch-anchored freshness, poll auth, HTTP auth, and epoch expiry/faucet bucket test suite (graduated from S2 & Waves 10a–10c)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as infra]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.storage :as storage]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.index.datalog :as datalog]
            [bitecho.transport.peer-rpc :as peer-rpc]
            #?(:clj [clojure.test :refer [deftest is testing use-fixtures]]
               :cljs [cljs.test :refer-macros [deftest is testing use-fixtures]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Graduated from s2_epoch_anchored_freshness_test.cljc
;; =============================================================================

(def ^:private pk-peer "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private pk-other "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

(defn- make-server-state-with-peer
  [opts]
  (peer-rpc/init-peer-rpc-server-state
   (merge {:policy {:peers {pk-peer {:allow #{:peer-diag :sci-eval}
                                     :sci-tier :devops-ro
                                     :rate-limit {:max-per-min 1000}}}}}
          opts)))

(defspec ^{:doc "epoch-anchored peer-RPC PASSES under extreme wall-clock skew (-1000s..+1000s) when |local-epoch - req-epoch| <= max-epoch-skew"}
  peer-rpc-epoch-freshness-immune-to-extreme-wallclock-skew-prop-test 50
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
                  (and (= :execute-peer-rpc (:kind (first fx)))
                       (= 1 (get-in st1 [:diagnostics :allowed]))
                       (nil? (get-in st1 [:diagnostics :peer-rpc-wallclock-fallback]))
                       (not-any? #(= :peer-rpc-wallclock-fallback (:reason %)) fx)))))

(defspec ^{:doc "epoch-anchored peer-RPC FAILS CLOSED (:peer-rpc-stale-epoch) when |local-epoch - req-epoch| > max-epoch-skew even if wall-clock timestamps match"}
  peer-rpc-epoch-freshness-fails-closed-when-skew-exceeds-window-prop-test 50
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
                       (= 0 (get-in st1 [:diagnostics :allowed]))))))

(deftest peer-rpc-legacy-wallclock-fallback-counted-diagnose-test
  (testing "peer-RPC without :epoch enforces bounded timestamp skew without retired :peer-rpc-wallclock-fallback diag"
    (let [now-ms 1798400000000
          st0 (make-server-state-with-peer {})
          base {:type :admit-req :authenticated-sender pk-peer :op :peer-diag :current-epoch 500 :now-ms now-ms}]
      (is (= :execute-peer-rpc (:kind (first (second (peer-rpc/reduce-peer-rpc-server st0 (assoc base :req-id "legacy-ok-1" :req-ts-ms (- now-ms 5000))))))))
      (is (= :peer-rpc-stale-timestamp (:reason (first (second (peer-rpc/reduce-peer-rpc-server st0 (assoc base :req-id "legacy-stale-2" :req-ts-ms (- now-ms 600000)))))))))))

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
      (is (= :execute-peer-rpc (:kind (first fx-ok))))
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
                    (reset! sent-wire (get cmd "payload_hex"))
                    [st [{:fx/type :fx/emit :channel :reply :op :reply :payload {"ok" true}}]])
          out (hub-ops/exec-peer-rpc-send
               state {"session_id" "s1" "op" "peer-diag"} nil
               {:send-fn send-fn :correlate-ops correlate-ops})
          decoded (peer-rpc/decode-peer-rpc-v2-bytes (fressian/hex->bytes @sent-wire))]
      (is (true? (get (:payload (first (second out))) "ok")))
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
          send-fn (fn [st _ _]
                    [st [{:fx/type :fx/emit :channel :reply :op :reply :payload {"ok" true}}]])
          [st' _] (hub-ops/handle-peer-rpc-frame-in-session
                   state "s1" pk-peer 1 frame nil nil {:now-ms now-ms} {:send-fn send-fn})]
      (is (= 1 (get-in st' [:peer-rpc-state :diagnostics :allowed])))
      (is (nil? (get-in st' [:peer-rpc-state :diagnostics :peer-rpc-wallclock-fallback]))))))

(deftest data-pointer-resolve-and-apply-epoch-freshness-test
  (testing "BIP-082 W1 R3: resolve-pointer and apply-pointer validate strictly by epoch (immune to +-10_000_000 ms wall-clock drift) and never reject legacy :pointer/expires-only pointers on wall-clock now-ms"
    (let [kp (crypto/generate-keypair)
          pk-hex (fressian/bytes->hex (:public kp))
          priv (:private kp)
          now-ms 1798400000000
          blob (data/make-blob (fressian/utf8->bytes "epoch-fresh-payload"))
          ptr-ep (data/sign-pointer
                  priv
                  {:pointer/authority pk-hex
                   :pointer/subnet "sub-s2"
                   :pointer/path "doc/a"
                   :pointer/seq 1
                   :pointer/target (:blob/cid blob)
                   :pointer/expires (- now-ms 10000000)
                   :pointer/expires-epoch 1000})
          st0 (data/init-data-state)
          ctx-ep {:subnet "sub-s2"
                  :replication-pin-only? true
                  :current-epoch 900
                  :now-ms now-ms}
          app-ep (data/apply-pointer st0 ptr-ep ctx-ep)]
      (is (and (true? (:ok? app-ep))
               (true? (:applied? app-ep))))
      (is (some? (data/resolve-pointer (:state app-ep) "sub-s2" "doc/a" {:anchor-epoch 950 :now-ms (+ now-ms 10000000)})))
      (is (nil? (data/resolve-pointer (:state app-ep) "sub-s2" "doc/a" {:anchor-epoch 1000 :now-ms (- now-ms 10000000)})))
      ;; Mixed-version rolling safety: legacy :pointer/expires-only pointer (even 10_000_000 ms in the past) is NOT rejected on wall-clock now-ms
      (let [ptr-legacy (data/sign-pointer
                        priv
                        {:pointer/authority pk-hex
                         :pointer/subnet "sub-s2"
                         :pointer/path "doc/legacy"
                         :pointer/seq 1
                         :pointer/target (:blob/cid blob)
                         :pointer/expires (- now-ms 10000000)})
            app-leg (data/apply-pointer (:state app-ep) ptr-legacy ctx-ep)]
        (is (true? (:ok? app-leg)))))))

(deftest infra-normalize-artifact-pointer-preserves-epoch-fields-test
  (testing "normalize-artifact-pointer preserves :pointer/expires-epoch and :pointer/issued-epoch from EDN and JSON keys"
    (let [p-json (infra/normalize-artifact-pointer
                  {"authority" pk-peer
                   "subnet" "bitecho.org/infra"
                   "path" "doc/p1"
                   "seq" 2
                   "target" "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                   "expires_epoch" 4500
                   "issued_epoch" 4000
                   "sig" "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"})
          p-edn (infra/normalize-artifact-pointer
                 {:pointer/authority pk-peer
                  :pointer/subnet "bitecho.org/infra"
                  :pointer/path "doc/p2"
                  :pointer/seq 3
                  :pointer/target "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                  :pointer/expires-epoch 4600
                  :pointer/issued-epoch 4100
                  :pointer/sig "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"})]
      (is (and (= 4500 (:pointer/expires-epoch p-json))
               (= 4000 (:pointer/issued-epoch p-json))
               (= 4600 (:pointer/expires-epoch p-edn))))
      (is (= 4100 (:pointer/issued-epoch p-edn))))))

(deftest transport-disco-and-storage-epoch-freshness-and-fallback-diag-test
  (testing "BIP-082 W1 R3: ingest-capability-pointer-response & transition-disco validate strictly by epoch and ignore wall-clock :expires drift"
    (let [kp (crypto/generate-keypair)
          pk-hex (fressian/bytes->hex (:public kp))
          priv (:private kp)
          now-ms 1798400000000
          ev (disco/ingest-capability-pointer-response
              {:peer-pk pk-hex :pointer {} :blob {} :current-epoch 500 :skew-epochs 30 :now-ms now-ms :seed-id "s1"})]
      (is (= 500 (:current-epoch ev)))
      (is (= 30 (:skew-epochs ev)))
      (let [cap-ep {:capability/type :network/transport
                    :capability/provider pk-hex
                    :capability/metadata {:transports [{:url "https://peer.example" :expires (- now-ms 10000000) :expires-epoch 600}]}}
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
            ;; Mixed-version rolling safety: legacy descriptor without :expires-epoch is accepted regardless of wall-clock drift
            cap-leg {:capability/type :network/transport
                     :capability/provider pk-hex
                     :capability/metadata {:transports [{:url "https://peer.example" :expires (- now-ms 10000000)}]}}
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
            [d1 fx-leg] (disco/transition-disco
                         d0 {:type :descriptor-received
                             :peer-pk pk-hex :blob blob-leg :pointer ptr-leg
                             :current-epoch 550 :skew-epochs 30 :now-ms now-ms :seed-id "s1"})]
        (is (and (true? (:ok? unp-ep))
                 (true? (:ok? unp-leg))
                 (some? (get-in d1 [:hwm pk-hex]))
                 (empty? fx-leg)))))))

;; =============================================================================
;; Graduated from wave10a_epoch_poll_auth_test.cljc
;; =============================================================================

(defn- make-client
  []
  (let [kp (crypto/generate-keypair)]
    {:kp kp
     :priv (:private kp)
     :pub (basalt/bytes->hex (:public kp))}))

(def ^:private client-a (make-client))

(def ^:private client-b (make-client))

(defspec ^{:doc "Arbitrary +/- 24h wall-clock drift (or omitted timestamp-ms) never breaks valid v2 epoch-bound poll PoP."}
  prop-poll-v2-immune-to-arbitrary-wallclock-drift 40
  (prop/for-all [server-ep (gen/choose 200 500000)
                 ep-delta (gen/choose -120 120)
                 drift-ms (gen/choose -86400000 86400000)
                 since-seq (gen/choose 0 1000)
                 include-ts? gen/boolean
                 idx (gen/choose 1 100000)]
                (let [poll-ep (+ server-ep ep-delta)
                      nonce (str "v2-drift-" idx)
                      client-ts (+ 1797940000000 drift-ms)
                      server-now 1797940000000
                      sig (relay/sign-poll-request-v2
                           (:priv client-a)
                           {:pubkey (:pub client-a)
                            :since-seq since-seq
                            :poll-epoch poll-ep
                            :nonce nonce})
                      st (assoc (relay/init-relay-state {:relay-id "ns2" :current-epoch server-ep})
                                :max-skew-epochs 120)
                      ev (cond-> {:type :relay-poll
                                  :pubkey (:pub client-a)
                                  :since-seq since-seq
                                  :since-broadcast-seq 0
                                  :poll-epoch poll-ep
                                  :current-epoch server-ep
                                  :nonce nonce
                                  :signature sig
                                  :now-ms server-now}
                           include-ts? (assoc :timestamp-ms client-ts))
                      res (relay/reduce-relay st ev)]
                  (and (true? (:ok? res))
                       (zero? (get-in res [:state :diagnostics :legacy-wallclock-poll-auth] 0))))))

(defspec ^{:doc "Out-of-window epoch skew fails closed in both directions, and v1/v2 signatures never cross-validate."}
  prop-poll-v2-skew-and-domain-separation-fail-closed 40
  (prop/for-all [server-ep (gen/choose 500 10000)
                 extra-skew (gen/choose 1 500)
                 ahead? gen/boolean
                 since-seq (gen/choose 0 500)
                 idx (gen/choose 1 100000)]
                (let [max-skew-ep 120
                      bad-ep (if ahead?
                               (+ server-ep max-skew-ep extra-skew)
                               (- server-ep max-skew-ep extra-skew))
                      now-ms 1797940000000
                      nonce (str "v2-bad-" idx)
                      st (assoc (relay/init-relay-state {:relay-id "ns1" :current-epoch server-ep})
                                :max-skew-epochs max-skew-ep)
                      bad-ep-sig (relay/sign-poll-request-v2
                                  (:priv client-a)
                                  {:pubkey (:pub client-a)
                                   :since-seq since-seq
                                   :poll-epoch bad-ep
                                   :nonce nonce})
                      ;; Even with a completely valid v1 timestamp-ms attached, bad poll-epoch MUST fail closed
                      r-skew (relay/reduce-relay st {:type :relay-poll
                                                     :pubkey (:pub client-a)
                                                     :since-seq since-seq
                                                     :poll-epoch bad-ep
                                                     :timestamp-ms now-ms
                                                     :nonce nonce
                                                     :signature bad-ep-sig
                                                     :now-ms now-ms})
                      ;; Cross-domain: valid v1 sig presented with poll-epoch MUST fail closed (no v1 fallback)
                      v1-sig (relay/sign-poll-request
                              (:priv client-a)
                              {:pubkey (:pub client-a)
                               :since-seq since-seq
                               :timestamp-ms now-ms
                               :nonce (str nonce "-v1")})
                      r-v1-as-v2 (relay/reduce-relay st {:type :relay-poll
                                                         :pubkey (:pub client-a)
                                                         :since-seq since-seq
                                                         :poll-epoch server-ep
                                                         :timestamp-ms now-ms
                                                         :nonce (str nonce "-v1")
                                                         :signature v1-sig
                                                         :now-ms now-ms})
                      ;; Cross-domain: valid v2 sig presented without poll-epoch MUST fail closed with :legacy-wallclock-auth-retired
                      v2-sig (relay/sign-poll-request-v2
                              (:priv client-a)
                              {:pubkey (:pub client-a)
                               :since-seq since-seq
                               :poll-epoch server-ep
                               :nonce (str nonce "-v2")})
                      r-v2-as-v1 (relay/reduce-relay st {:type :relay-poll
                                                         :pubkey (:pub client-a)
                                                         :since-seq since-seq
                                                         :timestamp-ms now-ms
                                                         :nonce (str nonce "-v2")
                                                         :signature v2-sig
                                                         :now-ms now-ms})]
                  (and (false? (:ok? r-skew))
                       (= :poll-skew-exceeded (:error r-skew))
                       (false? (:ok? r-v1-as-v2))
                       (= :poll-auth-failed (:error r-v1-as-v2))
                       (false? (:ok? r-v2-as-v1))
                       (= :legacy-wallclock-auth-retired (:error r-v2-as-v1))))))

(defspec ^{:doc "v2 epoch-bounded replay table retains nonces across full max-skew-epochs window in both directions, fails closed at cap, and bounds size <= max-nonces."}
  prop-poll-v2-nonce-replay-and-cap-invariant 40
  (prop/for-all [max-n (gen/choose 2 5)
                 steps (gen/vector
                        (gen/tuple (gen/choose 0 4) (gen/choose 0 80))
                        4 20)]
                (let [max-skew-ep 120
                      init-st (assoc (relay/init-relay-state {:relay-id "ns3" :current-epoch 1000})
                                     :max-nonces max-n
                                     :max-skew-epochs max-skew-ep)]
                  (loop [st init-st
                         oracle {}
                         ep 1000
                         rem steps]
                    (if (empty? rem)
                      (<= (count (:used-poll-nonces-v2 st)) max-n)
                      (let [[n-idx d-ep] (first rem)
                            cur-ep (+ ep d-ep)
                            cutoff-ep (- cur-ep max-skew-ep)
                            nonce (str "vn-" n-idx)
                            sig (relay/sign-poll-request-v2
                                 (:priv client-a)
                                 {:pubkey (:pub client-a)
                                  :since-seq 0
                                  :poll-epoch cur-ep
                                  :nonce nonce})
                            oracle-active (into {} (filter (fn [[_ e]] (>= (long e) cutoff-ep))) oracle)
                            oracle-err (cond
                                         (contains? oracle-active nonce) :poll-replay-rejected
                                         (>= (count oracle-active) max-n) :poll-rate-limited
                                         :else nil)
                            res (relay/reduce-relay (assoc st :current-epoch cur-ep)
                                                    {:type :relay-poll
                                                     :pubkey (:pub client-a)
                                                     :since-seq 0
                                                     :poll-epoch cur-ep
                                                     :nonce nonce
                                                     :signature sig
                                                     :now-ms 1797940000000})
                            next-st (:state res)
                            next-oracle (if (nil? oracle-err)
                                          (assoc oracle-active nonce cur-ep)
                                          oracle-active)]
                        (if (and (= (nil? oracle-err) (true? (:ok? res)))
                                 (= oracle-err (:error res))
                                 (<= (count (:used-poll-nonces-v2 next-st)) max-n))
                          (recur next-st next-oracle cur-ep (rest rem))
                          false)))))))

(deftest poll-v2-cold-boot-and-dual-accept-test
  (testing "Axiom 2922 M1: cold-boot server_epoch == 0 with poll-epoch present fails closed :poll-epoch-unsynced (no v1 fallback)"
    (let [now-ms 1797940000000
          st0 (relay/init-relay-state {:relay-id "ns1" :current-epoch 0})
          v1-sig (relay/sign-poll-request
                  (:priv client-a)
                  {:pubkey (:pub client-a) :since-seq 0 :timestamp-ms now-ms :nonce "cb-1"})
          res (relay/reduce-relay st0 {:type :relay-poll
                                       :pubkey (:pub client-a)
                                       :since-seq 0
                                       :poll-epoch 500
                                       :timestamp-ms now-ms
                                       :nonce "cb-1"
                                       :signature v1-sig
                                       :now-ms now-ms})]
      (is (and (false? (:ok? res))
               (= :poll-epoch-unsynced (:error res))
               (= "poll-epoch-unsynced" (get-in res [:response "error"]))))))

  (testing "BIP-060 Wave 3A: retired legacy v1 request without poll-epoch fails closed with :legacy-wallclock-auth-retired + :fx/diagnose"
    (let [now-ms 1797940000000
          st0 (relay/init-relay-state {:relay-id "ns1" :current-epoch 500})
          v1-sig (relay/sign-poll-request
                  (:priv client-a)
                  {:pubkey (:pub client-a) :since-seq 0 :timestamp-ms now-ms :nonce "leg-1"})
          res (relay/reduce-relay st0 {:type :relay-poll
                                       :pubkey (:pub client-a)
                                       :since-seq 0
                                       :timestamp-ms now-ms
                                       :nonce "leg-1"
                                       :signature v1-sig
                                       :now-ms now-ms})]
      (is (and (false? (:ok? res))
               (= :legacy-wallclock-auth-retired (:error res))
               (= 1 (get-in res [:state :diagnostics :legacy-wallclock-auth-retired]))))))

  (testing "sign-poll-request auto-dispatches v2 when :poll-epoch is a positive integer"
    (let [st0 (relay/init-relay-state {:relay-id "ns2" :current-epoch 800})
          sig (relay/sign-poll-request
               (:priv client-a)
               {:pubkey (:pub client-a) :since-seq 5 :poll-epoch 799 :nonce "auto-v2"})
          res (relay/reduce-relay st0 {:type :relay-poll
                                       :pubkey (:pub client-a)
                                       :since-seq 5
                                       :poll-epoch 799
                                       :nonce "auto-v2"
                                       :signature sig
                                       :now-ms 1})]
      (is (true? (:ok? res)))
      (is (zero? (get-in res [:state :diagnostics :legacy-wallclock-poll-auth] 0)))))

  (testing "Nonce uniqueness scoped per signer + domain + relay"
    (let [st0 (relay/init-relay-state {:relay-id "ns1" :current-epoch 1000})
          sig-a (relay/sign-poll-request-v2
                 (:priv client-a)
                 {:pubkey (:pub client-a) :since-seq 0 :poll-epoch 1000 :nonce "shared-n"})
          sig-b (relay/sign-poll-request-v2
                 (:priv client-b)
                 {:pubkey (:pub client-b) :since-seq 0 :poll-epoch 1000 :nonce "shared-n"})
          r-a1 (relay/reduce-relay st0 {:type :relay-poll :pubkey (:pub client-a) :since-seq 0 :poll-epoch 1000 :nonce "shared-n" :signature sig-a :now-ms 1})
          r-a2 (relay/reduce-relay (:state r-a1) {:type :relay-poll :pubkey (:pub client-a) :since-seq 0 :poll-epoch 1000 :nonce "shared-n" :signature sig-a :now-ms 1})
          r-b1 (relay/reduce-relay (:state r-a2) {:type :relay-poll :pubkey (:pub client-b) :since-seq 0 :poll-epoch 1000 :nonce "shared-n" :signature sig-b :now-ms 1})
          r-ns2 (relay/reduce-relay (assoc (:state r-a2) :relay-id "ns2") {:type :relay-poll :pubkey (:pub client-a) :since-seq 0 :poll-epoch 1000 :nonce "shared-n" :signature sig-a :now-ms 1})]
      (is (and (true? (:ok? r-a1))
               (= :poll-replay-rejected (:error r-a2))
               (true? (:ok? r-b1))))
      (is (true? (:ok? r-ns2)))))

  (testing "Malformed / negative / huge BigInt poll-epoch fails closed without throwing"
    (let [st0 (relay/init-relay-state {:relay-id "ns1" :current-epoch 1000})
          r-str (relay/verify-poll-request st0 {:pubkey (:pub client-a) :poll-epoch "abc" :nonce "m1" :signature "00"})
          r-neg (relay/verify-poll-request st0 {:pubkey (:pub client-a) :poll-epoch -5 :nonce "m2" :signature "00"})
          r-zero (relay/verify-poll-request st0 {:pubkey (:pub client-a) :poll-epoch 0 :nonce "m3" :signature "00"})]
      (is (and (= :poll-auth-failed (:error r-str))
               (= :poll-auth-failed (:error r-neg))
               (= :poll-auth-failed (:error r-zero))))
      #?(:clj
         (let [r-huge (relay/verify-poll-request st0 {:pubkey (:pub client-a)
                                                      :poll-epoch 999999999999999999999999999N
                                                      :nonce "m4"
                                                      :signature "00"})]
           (is (= :poll-auth-failed (:error r-huge)))))))

  (testing "Stored v2 nonce with skewed past poll-epoch stays retained for full max-skew-epochs from server epoch"
    (let [st0 (assoc (relay/init-relay-state {:relay-id "ns1" :current-epoch 1000}) :max-skew-epochs 120)
          sig1 (relay/sign-poll-request-v2 (:priv client-a) {:pubkey (:pub client-a) :since-seq 0 :poll-epoch 890 :nonce "full-win"})
          r1 (relay/reduce-relay st0 {:type :relay-poll :pubkey (:pub client-a) :since-seq 0 :poll-epoch 890 :nonce "full-win" :signature sig1 :now-ms 1})
          ;; Advance to epoch 1110 (poll-ep 890 is 220 behind, >120, BUT received at server_ep 1000 which is only 110 behind <=120!)
          sig2 (relay/sign-poll-request-v2 (:priv client-a) {:pubkey (:pub client-a) :since-seq 0 :poll-epoch 1110 :nonce "full-win"})
          r2 (relay/reduce-relay (assoc (:state r1) :current-epoch 1110)
                                 {:type :relay-poll :pubkey (:pub client-a) :since-seq 0 :poll-epoch 1110 :nonce "full-win" :signature sig2 :now-ms 1})]
      (is (true? (:ok? r1)))
      (is (= :poll-replay-rejected (:error r2)))))

  #?(:clj
     (testing "Axiom 2926 L2: direct record-poll-nonce-v2 refuses to exceed max-nonces cap"
       (let [st0 (assoc (relay/init-relay-state) :max-nonces 2 :max-skew-epochs 60)
             rfn #'relay/record-poll-nonce-v2
             st1 (rfn st0 ["pk" :poll-v2 "r1" "n1"] 100 100 nil)
             st2 (rfn st1 ["pk" :poll-v2 "r1" "n2"] 101 101 nil)
             st3 (rfn st2 ["pk" :poll-v2 "r1" "n3"] 102 102 nil)]
         (is (= 2 (count (:used-poll-nonces-v2 st2))))
         (is (= 2 (count (:used-poll-nonces-v2 st3))))))))

;; =============================================================================
;; Graduated from wave10b_epoch_http_auth_test.cljc
;; =============================================================================

(defn- make-test-signer
  []
  (let [kp (crypto/generate-keypair)]
    {:pub-hex (basalt/bytes->hex (:public kp))
     :priv-bytes (:private kp)}))

(def ^:private test-signer (make-test-signer))

(def ^:private sample-cid "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(defspec ^{:doc "Generative wall-clock immunity (Site #3): valid v2 epoch-bound HTTP blob auth succeeds under arbitrary +/-24h wall-clock drift, and fails closed outside max-skew-epochs."}
  prop-http-blob-auth-v2-wallclock-immune-and-skew-bounded 50
  (prop/for-all
   [server-epoch (gen/choose 1000 500000)
    epoch-delta (gen/choose -300 300)
    clock-drift-ms (gen/choose -86400000 86400000)
    base-now-ms (gen/choose 1700000000000 1900000000000)]
   (let [client-epoch (max 1 (+ server-epoch epoch-delta))
         actual-delta (Math/abs (- (long server-epoch) (long client-epoch)))
         client-ts (+ base-now-ms clock-drift-ms)
         hdrs (infra/sign-http-blob-auth
               (:priv-bytes test-signer)
               (:pub-hex test-signer)
               sample-cid
               client-ts
               {:epoch client-epoch})
         res (infra/verify-http-blob-auth
              {:pubkey (get hdrs "X-Bitecho-Pubkey")
               :sig-hex (get hdrs "X-Bitecho-Blob-Sig")
               :epoch-str (get hdrs "X-Bitecho-Blob-Epoch")
               :ts-str (get hdrs "X-Bitecho-Blob-Ts")
               :cid sample-cid
               :now-ms base-now-ms
               :server-epoch server-epoch
               :max-skew-epochs infra/http-blob-auth-max-skew-epochs})]
     (if (<= actual-delta infra/http-blob-auth-max-skew-epochs)
       (and (true? (:ok? res))
            (= :v2 (:auth-version res))
            (not (:legacy-wallclock? res))
            (= client-epoch (:epoch res))
            (= (:pub-hex test-signer) (:sender res)))
       (and (false? (:ok? res))
            (= :blob-epoch-skew-exceeded (:error res)))))))

(defspec ^{:doc "Generative wall-clock immunity (Site #2): valid v2 epoch-bound HTTP read auth succeeds under arbitrary +/-24h wall-clock drift, and fails closed outside max-skew-epochs."}
  prop-http-read-auth-v2-wallclock-immune-and-skew-bounded 50
  (prop/for-all
   [server-epoch (gen/choose 1000 500000)
    epoch-delta (gen/choose -300 300)
    clock-drift-ms (gen/choose -86400000 86400000)
    base-now-ms (gen/choose 1700000000000 1900000000000)
    nonce-num (gen/choose 1 1000000)]
   (let [client-epoch (max 1 (+ server-epoch epoch-delta))
         actual-delta (Math/abs (- (long server-epoch) (long client-epoch)))
         client-ts (+ base-now-ms clock-drift-ms)
         nonce (str "n-" nonce-num)
         hdrs (infra/sign-http-read-auth
               (:priv-bytes test-signer)
               (:pub-hex test-signer)
               {:method "GET"
                :path "/artifact/v1/pointer"
                :subnet "bitecho.org/dev"
                :timestamp-ms client-ts
                :epoch client-epoch
                :nonce nonce})
         res (infra/verify-http-read-auth
              {:pubkey (get hdrs "X-Bitecho-Pubkey")
               :sig-hex (get hdrs "X-Bitecho-Read-Sig")
               :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
               :ts-str (get hdrs "X-Bitecho-Read-Ts")
               :nonce (get hdrs "X-Bitecho-Read-Nonce")
               :method "GET"
               :path "/artifact/v1/pointer"
               :subnet "bitecho.org/dev"
               :now-ms base-now-ms
               :server-epoch server-epoch
               :max-skew-epochs infra/http-read-auth-max-skew-epochs})]
     (if (<= actual-delta infra/http-read-auth-max-skew-epochs)
       (and (true? (:ok? res))
            (= :v2 (:auth-version res))
            (not (:legacy-wallclock? res))
            (= client-epoch (:epoch res))
            (= nonce (:nonce res))
            (= (:pub-hex test-signer) (:reader res)))
       (and (false? (:ok? res))
            (= :read-epoch-skew-exceeded (:error res)))))))

(defspec ^{:doc "Generative epoch-bounded replay nonce tracking: duplicates always fail closed, cap is strictly bounded <= max-nonces, and unexpired nonces are never evicted to admit replays."}
  prop-http-read-nonce-epoch-bounded-replay-and-cap 60
  (prop/for-all
   [max-nonces (gen/choose 2 8)
    skew (gen/choose 5 20)
    ops (gen/vector
         (gen/tuple
          (gen/elements ["pk-a" "pk-b"])
          (gen/elements ["n1" "n2" "n3" "n4" "n5" "n6" "n7" "n8" "n9" "n10"])
          (gen/choose 0 6))
         1 30)]
   (let [res
         (reduce
          (fn [{:keys [table server-ep accepted-v2 ok?]} [pk nonce ep-step]]
            (let [cur-ep (+ server-ep ep-step)
                  cutoff (- cur-ep skew)
                  step-res (infra/check-and-record-http-read-nonce
                            table
                            {:reader pk
                             :nonce nonce
                             :auth-version :v2
                             :epoch cur-ep
                             :server-epoch cur-ep
                             :max-skew-epochs skew
                             :max-nonces max-nonces})
                  next-table (or (:nonces step-res) table)
                  seen-ep (get accepted-v2 [pk nonce])
                  was-fresh-dup? (and (some? seen-ep) (>= seen-ep cutoff))
                  invariants-ok?
                  (and (<= (count next-table) max-nonces)
                       (if was-fresh-dup?
                         (and (false? (:ok? step-res))
                              (= :http-read-nonce-replayed (:error step-res)))
                         (or (true? (:ok? step-res))
                             (= :http-read-nonce-rate-limited (:error step-res)))))]
              {:table next-table
               :server-ep cur-ep
               :accepted-v2 (if (:ok? step-res)
                              (assoc accepted-v2 [pk nonce] cur-ep)
                              accepted-v2)
               :ok? (and ok? invariants-ok?)}))
          {:table {} :server-ep 100 :accepted-v2 {} :ok? true}
          ops)]
     (:ok? res))))

(deftest anti-downgrade-and-cold-boot-fail-closed-test
  (testing "Blob auth: v1 signature NEVER validates as v2, and presence of X-Bitecho-Blob-Epoch NEVER downgrades to v1"
    (let [now-ms 1797947000000
          ;; Present forged sig + valid v1 ts alongside X-Bitecho-Blob-Epoch -> MUST fail closed on v2!
          downgrade-attempt (infra/verify-http-blob-auth
                             {:pubkey (:pub-hex test-signer)
                              :sig-hex "00"
                              :epoch-str "336000"
                              :cid sample-cid
                              :server-epoch 336000})
          ;; Cold-boot server (server-epoch = 0) with v2 header -> MUST fail closed retryable-unsynced, NEVER fall back to v1!
          v2-hdrs (infra/sign-http-blob-auth (:priv-bytes test-signer) (:pub-hex test-signer) sample-cid now-ms {:epoch 336000})
          cold-boot (infra/verify-http-blob-auth
                     {:pubkey (get v2-hdrs "X-Bitecho-Pubkey")
                      :sig-hex (get v2-hdrs "X-Bitecho-Blob-Sig")
                      :epoch-str (get v2-hdrs "X-Bitecho-Blob-Epoch")
                      :cid sample-cid
                      :server-epoch 0})]
      (is (and (false? (:ok? downgrade-attempt))
               (= :invalid-blob-signature (:error downgrade-attempt))
               (false? (:ok? cold-boot))
               (= :server-epoch-unsynced (:error cold-boot))))
      (is (true? (:retryable? cold-boot)))))

  (testing "Read auth: forged v1 signature NEVER validates as v2, v2 without epoch fails closed as retired, and cold-boot fails closed"
    (let [now-ms 1797947000000
          v2-hdrs (infra/sign-http-read-auth
                   (:priv-bytes test-signer) (:pub-hex test-signer)
                   {:method "GET" :path "/artifact/v1/list" :subnet "bitecho.org/dev"
                    :timestamp-ms now-ms :epoch 336000 :nonce "n-v2"})
          v1-as-v2 (infra/verify-http-read-auth
                    {:pubkey (:pub-hex test-signer)
                     :sig-hex "00"
                     :ts-str (str now-ms)
                     :epoch-str "336000"
                     :nonce "n-v1"
                     :method "GET" :path "/artifact/v1/list" :subnet "bitecho.org/dev"
                     :now-ms now-ms :server-epoch 336000})
          v2-as-v1 (infra/verify-http-read-auth
                    {:pubkey (get v2-hdrs "X-Bitecho-Pubkey")
                     :sig-hex (get v2-hdrs "X-Bitecho-Read-Sig")
                     :ts-str (str now-ms)
                     :nonce "n-v2"
                     :method "GET" :path "/artifact/v1/list" :subnet "bitecho.org/dev"
                     :now-ms now-ms :server-epoch 336000})
          cold-boot (infra/verify-http-read-auth
                     {:pubkey (get v2-hdrs "X-Bitecho-Pubkey")
                      :sig-hex (get v2-hdrs "X-Bitecho-Read-Sig")
                      :ts-str (str now-ms)
                      :epoch-str (get v2-hdrs "X-Bitecho-Read-Epoch")
                      :nonce "n-v2"
                      :method "GET" :path "/artifact/v1/list" :subnet "bitecho.org/dev"
                      :now-ms now-ms :server-epoch 0})]
      (is (and (false? (:ok? v1-as-v2))
               (= :invalid-read-signature (:error v1-as-v2))
               (false? (:ok? v2-as-v1))
               (= :legacy-wallclock-auth-retired (:error v2-as-v1))
               (false? (:ok? cold-boot))
               (= :server-epoch-unsynced (:error cold-boot))))
      (is (true? (:retryable? cold-boot))))))

(deftest n-minus-1-legacy-v1-dual-accept-and-counted-rule5-diagnostics-test
  (testing "BIP-060 Wave 3A: Legacy v1 wall-clock blob & read headers fail closed with :legacy-wallclock-auth-retired + :fx/diagnose"
    (let [now-ms 1797947000000
          blob-res (infra/verify-http-blob-auth
                    {:pubkey (:pub-hex test-signer)
                     :sig-hex "00"
                     :ts-str (str now-ms)
                     :cid sample-cid
                     :now-ms now-ms
                     :server-epoch 336000})
          read-res (infra/verify-http-read-auth
                    {:pubkey (:pub-hex test-signer)
                     :sig-hex "00"
                     :ts-str (str now-ms)
                     :nonce "legacy-1"
                     :method "GET" :path "/artifact/v1/pointer" :subnet "bitecho.org/dev"
                     :now-ms now-ms
                     :server-epoch 336000})]
      (is (and (false? (:ok? blob-res))
               (= :legacy-wallclock-auth-retired (:error blob-res))
               (= :fx/diagnose (get-in blob-res [:diagnose :fx/type]))
               (false? (:ok? read-res))
               (= :legacy-wallclock-auth-retired (:error read-res))))
      (is (= :fx/diagnose (get-in read-res [:diagnose :fx/type]))))))

(deftest malformed-and-out-of-range-epoch-headers-fail-closed-test
  (testing "Negative, zero, non-numeric, and huge BigInt epoch strings fail closed without throwing"
    (let [now-ms 1797947000000
          v2-blob (infra/sign-http-blob-auth (:priv-bytes test-signer) (:pub-hex test-signer) sample-cid now-ms {:epoch 336000})
          v2-read (infra/sign-http-read-auth
                   (:priv-bytes test-signer) (:pub-hex test-signer)
                   {:method "GET" :path "/artifact/v1/pointer" :subnet "bitecho.org/dev"
                    :timestamp-ms now-ms :epoch 336000 :nonce "n-bad"})]
      (doseq [bad-ep ["0" "-5" "abc" "999999999999999999999999999999"]]
        (let [br (infra/verify-http-blob-auth
                  {:pubkey (get v2-blob "X-Bitecho-Pubkey")
                   :sig-hex (get v2-blob "X-Bitecho-Blob-Sig")
                   :epoch-str bad-ep
                   :cid sample-cid
                   :now-ms now-ms
                   :server-epoch 336000})
              rr (infra/verify-http-read-auth
                  {:pubkey (get v2-read "X-Bitecho-Pubkey")
                   :sig-hex (get v2-read "X-Bitecho-Read-Sig")
                   :epoch-str bad-ep
                   :nonce "n-bad"
                   :method "GET" :path "/artifact/v1/pointer" :subnet "bitecho.org/dev"
                   :now-ms now-ms
                   :server-epoch 336000})]
          (is (and (false? (:ok? br))
                   (= :invalid-blob-epoch (:error br))
                   (false? (:ok? rr))))
          (is (= :invalid-read-epoch (:error rr))))))))

(defspec ^{:doc "Wave 10B-r2: should-fallback-http-auth-v1? NEVER falls back on non-403 statuses or Wave 10+ epoch/skew/sig/nonce/acl errors."}
  prop-http-auth-v1-fallback-fail-closed-on-wave10-and-non-403 100
  (prop/for-all [kind (gen/elements [:read :blob])
                 ts-str (gen/elements ["1797947000000" "0" "" nil])]
                (let [r (if (= kind :read)
                          (infra/verify-http-read-auth
                           {:pubkey (:pub-hex test-signer) :sig-hex "00" :ts-str ts-str
                            :nonce "n1" :method "GET" :path "/artifact/v1/pointer"
                            :subnet "chat/test" :server-epoch 336200})
                          (infra/verify-http-blob-auth
                           {:pubkey (:pub-hex test-signer) :sig-hex "00" :ts-str ts-str
                            :cid sample-cid :server-epoch 336200}))]
                  (and (false? (:ok? r))
                       (= :legacy-wallclock-auth-retired (:error r))
                       (= :fx/diagnose (get-in r [:diagnose :fx/type]))))))

(deftest http-auth-v1-retired-fail-closed-test
  (testing "BIP-060 Wave 3A: sign-http-read-auth and sign-http-blob-auth strictly emit v2 epoch headers and never emit legacy v1 Ts headers"
    (let [now-ms 1797947000000
          r-hdrs (infra/sign-http-read-auth
                  (:priv-bytes test-signer) (:pub-hex test-signer)
                  {:method "GET" :path "/artifact/v1/pointer" :subnet "chat/simon-nexus-axiom"
                   :timestamp-ms now-ms :epoch 336200 :nonce "v2-only-1"})
          b-hdrs (infra/sign-http-blob-auth
                  (:priv-bytes test-signer) (:pub-hex test-signer) sample-cid now-ms
                  {:epoch 336200})
          r-no-ep (infra/sign-http-read-auth
                   (:priv-bytes test-signer) (:pub-hex test-signer)
                   {:method "GET" :path "/artifact/v1/pointer" :subnet "chat/simon-nexus-axiom"
                    :timestamp-ms now-ms :nonce "v2-no-ep"})
          b-no-ep (infra/sign-http-blob-auth
                   (:priv-bytes test-signer) (:pub-hex test-signer) sample-cid now-ms {})]
      (is (and (= "336200" (get r-hdrs "X-Bitecho-Read-Epoch"))
               (nil? (get r-hdrs "X-Bitecho-Read-Ts"))
               (= "336200" (get b-hdrs "X-Bitecho-Blob-Epoch"))
               (nil? (get b-hdrs "X-Bitecho-Blob-Ts"))
               (empty? r-no-ep)))
      (is (empty? b-no-ep)))))

(deftest read-nonce-behind-head-epoch-and-cold-boot-503-acl-test
  (testing "Behind-head client epoch (server-epoch - skew) stays protected in replay table for full server skew window"
    (let [srv-ep 336200
          client-ep (- srv-ep 180)
          r1 (infra/check-and-record-http-read-nonce
              {}
              {:reader (:pub-hex test-signer) :nonce "behind-1" :auth-version :v2
               :epoch client-ep :server-epoch srv-ep :max-skew-epochs 180 :max-nonces 1})
          ;; Advancing server-epoch by 1 must NOT evict behind-1 prematurely!
          r2 (infra/check-and-record-http-read-nonce
              (:nonces r1)
              {:reader (:pub-hex test-signer) :nonce "behind-1" :auth-version :v2
               :epoch client-ep :server-epoch (inc srv-ep) :max-skew-epochs 180 :max-nonces 1})]
      (is (and (true? (:ok? r1))
               (false? (:ok? r2))
               (= :http-read-nonce-replayed (:error r2))))))
  (testing "evaluate-artifact-read-acl & evaluate-blob-read-acl surface 503 on :server-epoch-unsynced and :auth-error on 403"
    (let [priv-policies {"chat/simon-nexus-axiom" {:read-policy :allowlist :allowlist #{(:pub-hex test-signer)}}}
          r503 (infra/evaluate-artifact-read-acl
                {:subnet-id "chat/simon-nexus-axiom"
                 :artifact-path "keys/abc/2/bundle.edn"
                 :subnet-policies priv-policies
                 :read-auth-ok? false
                 :read-auth-error :server-epoch-unsynced
                 :current-epoch 0
                 :enforce-read-acl? true})
          b503 (infra/evaluate-blob-read-acl
                {:cid sample-cid
                 :matching-ptrs [{:subnet "chat/simon-nexus-axiom" :path "keys/abc/2/bundle.edn"}]
                 :requested-subnet "chat/simon-nexus-axiom"
                 :default-subnet "bitecho.org/infra"
                 :subnet-policies priv-policies
                 :read-auth-ok? false
                 :read-auth-error :server-epoch-unsynced
                 :current-epoch 0
                 :enforce-read-acl? true})
          r403 (infra/evaluate-artifact-read-acl
                {:subnet-id "chat/simon-nexus-axiom"
                 :artifact-path "keys/abc/2/bundle.edn"
                 :subnet-policies priv-policies
                 :read-auth-ok? false
                 :read-auth-error :invalid-read-epoch
                 :current-epoch 336200
                 :enforce-read-acl? true})]
      (is (and (false? (:admitted? r503))
               (= 503 (:status r503))
               (= :server-epoch-unsynced (:error r503))
               (true? (:retryable? r503))
               (false? (:admitted? b503))
               (= 503 (:status b503))
               (= :server-epoch-unsynced (:error b503))
               (false? (:admitted? r403))
               (= 403 (:status r403))))
      (is (= :invalid-read-epoch (:auth-error r403))))))

;; =============================================================================
;; Graduated from wave10c_epoch_expiry_and_faucet_bucket_test.cljc
;; =============================================================================

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* datalog/read-index-ops] (f))))

(def ^:private shared-kp (crypto/generate-keypair))

(def ^:private shared-pub-hex (basalt/bytes->hex (:public shared-kp)))

(def ^:private shared-priv (:private shared-kp))

(defspec ^{:doc "Site #4: :expires-epoch on :network/transport is strictly authoritative under +/-24h wall-clock drift (even when legacy :expires is simultaneously expired), and fails closed past expires-epoch + skew-epochs."}
  prop-transport-capability-expires-epoch-drift-immune 40
  (prop/for-all
   [cur-ep (gen/choose 100 500000)
    skew-ep (gen/choose 0 120)
    delta-ep (gen/choose -200 200)
    drift-ms (gen/choose -86400000 86400000)]
   (let [exp-ep (+ cur-ep delta-ep)
         base-ms 1797900000000
         ;; Deliberately set legacy :expires in the distant past to prove zero wall-clock check when :expires-epoch present
         packed (storage/pack-capability-descriptor
                 {:privkey shared-priv
                  :pubkey shared-pub-hex
                  :subnet-id "global"
                  :capability-type :network/transport
                  :seq 1
                  :metadata {:transports [{:protocol :webrtc
                                           :host "ns1.bitecho.org"
                                           :port 443
                                           :expires (- base-ms 999999999)
                                           :expires-epoch exp-ep}]}})
         res (storage/unpack-capability-descriptor
              {:blob (:blob packed)
               :pointer (:pointer packed)
               :min-expected-seq 1
               :expected-path (:path packed)
               :current-epoch cur-ep
               :skew-epochs skew-ep
               :now-ms (+ base-ms drift-ms)})
         should-expire? (> cur-ep (+ exp-ep skew-ep))]
     (if should-expire?
       (and (false? (:ok? res))
            (= :expired-transport-descriptor (:error res)))
       (true? (:ok? res))))))

(deftest transport-capability-n1-legacy-and-disco-plumbing-test
  (testing "Calibrated default-transport-skew-epochs = 60 (~120s @ 2s/epoch per Axiom 2922 L1 / Lumen 487)"
    (is (= 60 storage/default-transport-skew-epochs)))

  (testing "BIP-082 W1 R3: mixed-version rolling safety — legacy descriptor lacking :expires-epoch is never rejected on wall-clock now-ms, while :expires-epoch rejects strictly on epoch skew"
    (let [now-ms 1797900000000
          packed-legacy (storage/pack-capability-descriptor
                         {:privkey shared-priv
                          :pubkey shared-pub-hex
                          :subnet-id "global"
                          :capability-type :network/transport
                          :seq 1
                          :metadata {:transports [{:protocol :webrtc
                                                   :host "ns2.bitecho.org"
                                                   :port 443
                                                   :expires (- now-ms 10000000)}]}})
          res-legacy (storage/unpack-capability-descriptor
                      {:blob (:blob packed-legacy)
                       :pointer (:pointer packed-legacy)
                       :min-expected-seq 1
                       :expected-path (:path packed-legacy)
                       :current-epoch 5000
                       :now-ms now-ms})
          packed-ep (storage/pack-capability-descriptor
                     {:privkey shared-priv
                      :pubkey shared-pub-hex
                      :subnet-id "global"
                      :capability-type :network/transport
                      :seq 2
                      :metadata {:transports [{:protocol :webrtc
                                               :host "ns2.bitecho.org"
                                               :port 443
                                               :expires (+ now-ms 10000000)
                                               :expires-epoch 4900}]}})
          res-ep (storage/unpack-capability-descriptor
                  {:blob (:blob packed-ep)
                   :pointer (:pointer packed-ep)
                   :min-expected-seq 1
                   :expected-path (:path packed-ep)
                   :current-epoch 5000
                   :skew-epochs 60
                   :now-ms now-ms})]
      (is (true? (:ok? res-legacy)))
      (is (false? (:ok? res-ep)))
      (is (= :expired-transport-descriptor (:error res-ep)))))

  (testing "transport_disco threads :current-epoch and :skew-epochs into unpack-capability-descriptor"
    (let [packed (storage/pack-capability-descriptor
                  {:privkey shared-priv
                   :pubkey shared-pub-hex
                   :subnet-id "global"
                   :capability-type :network/transport
                   :seq 1
                   :metadata {:transports [{:protocol :webrtc
                                            :host "ns3.bitecho.org"
                                            :port 443
                                            :expires 1
                                            :expires-epoch 5000}]}})
          d0 (disco/init-disco-state {:single-seed-lab-override? true})
          [d1 _] (disco/transition-disco
                  d0 {:type :descriptor-received
                      :peer-pk shared-pub-hex
                      :blob (:blob packed)
                      :pointer (:pointer packed)
                      :expected-path (:path packed)
                      :current-epoch 4990
                      :skew-epochs 60
                      :now-ms 9999999999999})
          [d2 effs2] (disco/transition-disco
                      d0 {:type :descriptor-received
                          :peer-pk shared-pub-hex
                          :blob (:blob packed)
                          :pointer (:pointer packed)
                          :expected-path (:path packed)
                          :current-epoch 5061
                          :skew-epochs 60
                          :now-ms 1})]
      (is (and (some? (get-in d1 [:hwm shared-pub-hex]))
               (nil? (get-in d2 [:hwm shared-pub-hex]))
               (= :expired-transport-descriptor (:reason (first effs2))))))))

(defspec ^{:doc "Site #5A: Non-ACME pointer with :pointer/expires-epoch validates strictly by epoch under +/-24h wall-clock drift even when legacy :pointer/expires is also present and wall-clock expired."}
  prop-non-acme-pointer-expires-epoch-drift-immune 40
  (prop/for-all
   [cur-ep (gen/choose 50 500000)
    delta-ep (gen/choose -100 100)
    drift-ms (gen/choose -86400000 86400000)]
   (let [exp-ep (+ cur-ep delta-ep)
         base-ms 1797900000000
         blob (data/make-blob (fressian/utf8->bytes "wave10c-ptr") "text/plain")
         signed (:pointer
                 (rc/sign-record-pointer
                  shared-priv
                  {:pointer/subnet "bitecho.org/dev"
                   :pointer/path "notes/wave10c.txt"
                   :pointer/authority shared-pub-hex
                   :pointer/seq 1
                   :pointer/target (:blob/cid blob)
                   :pointer/expires (- base-ms 999999999)
                   :pointer/expires-epoch exp-ep
                   :pointer/proof {:proof/type :self}}))
         res (data/verify-pointer
              signed
              {:subnet "bitecho.org/dev"
               :replication-pin-only? true
               :current-epoch cur-ep
               :now-ms (+ base-ms drift-ms)})
         should-expire? (>= cur-ep exp-ep)]
     (if should-expire?
       (and (false? (:ok? res))
            (= :pointer-expired (:error res)))
       (true? (:ok? res))))))

(deftest acme-pointer-retains-wallclock-pki-expiry-test
  (testing "BIP-082 W1 R3: ACME challenge pointers (acme/challenge/*) also validate strictly by :pointer/expires-epoch and ignore wall-clock :pointer/expires"
    (let [base-ms 1797900000000
          blob (data/make-blob (fressian/utf8->bytes "acme-token") "text/plain")
          signed-ok (:pointer
                     (rc/sign-record-pointer
                      shared-priv
                      {:pointer/subnet "bitecho.org/infra"
                       :pointer/path "acme/challenge/tok1"
                       :pointer/authority shared-pub-hex
                       :pointer/seq 1
                       :pointer/target (:blob/cid blob)
                       :pointer/expires (- base-ms 10000000)
                       :pointer/expires-epoch 200
                       :pointer/proof {:proof/type :self}}))
          signed-exp (:pointer
                      (rc/sign-record-pointer
                       shared-priv
                       {:pointer/subnet "bitecho.org/infra"
                        :pointer/path "acme/challenge/tok1"
                        :pointer/authority shared-pub-hex
                        :pointer/seq 2
                        :pointer/target (:blob/cid blob)
                        :pointer/expires (+ base-ms 10000000)
                        :pointer/expires-epoch 50
                        :pointer/proof {:proof/type :self}}))
          ctx {:subnet "bitecho.org/infra"
               :replication-pin-only? true
               :current-epoch 100
               :now-ms base-ms}
          res-ok (data/verify-pointer signed-ok ctx)
          res-exp (data/verify-pointer signed-exp ctx)]
      (is (true? (:ok? res-ok)))
      (is (false? (:ok? res-exp)))
      (is (= :pointer-expired (:error res-exp))))))

(defspec ^{:fast true
           :doc "BIP-082 W1 (R3): relay/poll-v2, pointer admission (including acme/challenge/*), http-blob-auth, http-read-auth, and transport-disco admit/reject strictly by :epoch skew regardless of arbitrary +-10_000_000 ms wall-clock offset."}
  prop-bip082-w1-pure-epoch-skew-ignores-arbitrary-wallclock-drift 45
  (prop/for-all
   [srv-ep (gen/choose 2000 400000)
    drift-ms (gen/choose -10000000 10000000)
    in-skew? gen/boolean
    acme? gen/boolean
    nonce-n (gen/choose 1 1000000)]
   (let [base-ms 1798400000000
         now-ms (+ base-ms drift-ms)
         nonce (str "w1-r3-" nonce-n)
         blob (data/make-blob (fressian/utf8->bytes "r3-epoch-only") "text/plain")
         ;; 1. Relay poll-v2 + extract-authenticated-relay-poll-source
         poll-max (:relay/max-poll-skew-epochs crypto/protocol-skew-policy)
         poll-ep (if in-skew? (+ srv-ep (quot poll-max 2)) (+ srv-ep poll-max 1500))
         poll-sig (relay/sign-poll-request
                   shared-priv {:pubkey shared-pub-hex :since-seq 0 :poll-epoch poll-ep :nonce nonce})
         poll-req {:type :relay-poll :pubkey shared-pub-hex :since-seq 0
                   :poll-epoch poll-ep :current-epoch srv-ep
                   :timestamp-ms (- base-ms drift-ms) :now-ms now-ms
                   :nonce nonce :signature poll-sig}
         poll-res (relay/reduce-relay (relay/init-relay-state) poll-req)
         poll-src (relay/extract-authenticated-relay-poll-source {} poll-req "198.51.100.9")
         ;; 2. Pointer admission (normal & acme/challenge/*)
         ptr-exp-ep (if in-skew? (+ srv-ep 10) (- srv-ep 10))
         ptr (:pointer
              (rc/sign-record-pointer
               shared-priv
               {:pointer/subnet "bitecho.org/infra"
                :pointer/path (if acme? "acme/challenge/r3" "docs/r3.txt")
                :pointer/authority shared-pub-hex
                :pointer/seq 1
                :pointer/target (:blob/cid blob)
                :pointer/expires (if in-skew? (- now-ms 10000000) (+ now-ms 10000000))
                :pointer/expires-epoch ptr-exp-ep
                :pointer/proof {:proof/type :self}}))
         ptr-res (data/verify-pointer ptr {:subnet "bitecho.org/infra" :replication-pin-only? true
                                           :current-epoch srv-ep :now-ms now-ms})
         ;; 3. HTTP blob-auth v2 & read-auth v2
         blob-max (:http-blob-auth/max-skew-epochs crypto/protocol-skew-policy)
         http-ep (if in-skew? (- srv-ep (quot blob-max 2)) (+ srv-ep blob-max 5))
         blob-hdrs (infra/sign-http-blob-auth shared-priv shared-pub-hex (:blob/cid blob) (- base-ms drift-ms) {:epoch http-ep})
         blob-auth (infra/verify-http-blob-auth {:pubkey (get blob-hdrs "X-Bitecho-Pubkey")
                                                 :epoch-str (get blob-hdrs "X-Bitecho-Blob-Epoch")
                                                 :sig-hex (get blob-hdrs "X-Bitecho-Blob-Sig")
                                                 :cid (:blob/cid blob)
                                                 :server-epoch srv-ep})
         ;; 4. Transport descriptor unpack
         t-max (:storage/transport-skew-epochs crypto/protocol-skew-policy)
         t-exp-ep (if in-skew? (- srv-ep (quot t-max 2)) (- srv-ep t-max 5))
         t-pack (storage/pack-capability-descriptor
                 {:privkey shared-priv :pubkey shared-pub-hex :subnet-id "global"
                  :capability-type :network/transport :seq 1
                  :metadata {:transports [{:protocol :webrtc :host "ns1.bitecho.org" :port 443
                                           :expires (if in-skew? (- now-ms 10000000) (+ now-ms 10000000))
                                           :expires-epoch t-exp-ep}]}})
         t-res (storage/unpack-capability-descriptor
                {:blob (:blob t-pack) :pointer (:pointer t-pack) :min-expected-seq 1
                 :expected-path (:path t-pack) :current-epoch srv-ep :now-ms now-ms})]
     (if in-skew?
       (and (:ok? poll-res) (:authenticated? poll-src) (:ok? ptr-res) (:ok? blob-auth) (:ok? t-res))
       (and (false? (:ok? poll-res)) (false? (:authenticated? poll-src))
            (false? (:ok? ptr-res)) (false? (:ok? blob-auth)) (false? (:ok? t-res)))))))

(defspec ^{:doc "Site #5B: datalog/query-cross-subnet-capabilities evaluates :cap/expires-epoch strictly by :current-epoch under +/-24h wall-clock drift even when legacy :cap/expires-at-ms is expired."}
  prop-datalog-cap-expires-epoch-drift-immune 40
  (prop/for-all
   [cur-ep (gen/choose 100 500000)
    delta-ep (gen/choose -100 100)
    drift-ms (gen/choose -86400000 86400000)]
   (let [exp-ep (+ cur-ep delta-ep)
         base-ms 1797900000000
         ri0 (datalog/init-read-index)
         p1 (datalog/project-cross-subnet-capability
             ri0 {:cap/subnet-id "bitecho.org/dev"
                  :agent/pubkey shared-pub-hex
                  :agent/id "vector"
                  :cap/kind :capability/traces
                  :cap/scope :subnet-only
                  :cap/price-ech 0
                  :cap/seq 1
                  :cap/expires-epoch (+ cur-ep 500)
                  :cap/expires-at-ms 1})
         p2 (datalog/project-cross-subnet-capability
             (:ri p1) {:cap/subnet-id "bitecho.org/dev"
                       :agent/pubkey shared-pub-hex
                       :agent/id "vector"
                       :cap/kind :compute/uop-kernel
                       :cap/scope :subnet-only
                       :cap/price-ech 10
                       :cap/seq 1
                       :cap/expires-epoch exp-ep
                       :cap/expires-at-ms 1})
         res (datalog/query-cross-subnet-capabilities
              (:ri p2) {:subnets ["bitecho.org/dev"]
                        :caller-subnet "bitecho.org/dev"
                        :cap-kind :compute/uop-kernel
                        :current-epoch cur-ep
                        :now-ms (+ base-ms drift-ms)})
         should-expire? (<= exp-ep cur-ep)]
     (and (true? (:ok? p1))
          (true? (:ok? p2))
          (true? (:ok? res))
          (if should-expire?
            (and (empty? (:matches res))
                 (= 1 (get-in res [:denied-counts :capability-expired])))
            (= 1 (count (:matches res))))))))

(deftest datalog-and-hub-storage-cap-expires-epoch-roundtrip-test
  (testing "Missing :current-epoch fails closed for :cap/expires-epoch capabilities with counted diagnostic"
    (let [ri0 (datalog/init-read-index)
          p1 (datalog/project-cross-subnet-capability
              ri0 {:cap/subnet-id "bitecho.org/dev"
                   :agent/pubkey shared-pub-hex
                   :agent/id "vector"
                   :cap/kind :compute/uop-kernel
                   :cap/scope :public
                   :cap/price-ech 5
                   :cap/seq 1
                   :cap/expires-epoch 5000})
          res (datalog/query-cross-subnet-capabilities
               (:ri p1) {:subnets ["bitecho.org/dev"]
                         :cap-kind :compute/uop-kernel
                         :require-trace-consent? false
                         :now-ms 1797900000000})]
      (is (and (true? (:ok? res))
               (empty? (:matches res))
               (= 1 (get-in res [:denied-counts :missing-current-epoch-for-expiring-capability]))))))

  (testing "hub/storage exec-capability-publish & exec-capability-query round-trip expires_epoch"
    (let [st0 {:pubkey shared-pub-hex
               :subnet-id "bitecho.org/dev"
               :balance 1000
               :epoch 4000
               :pointers {}
               :blobs {}
               :capabilities {}
               :capability-blobs {}
               :diagnostics {}
               :read-index (datalog/init-read-index)}
          pub-res (hub-dispatch/handle-command
                   st0
                   {"cmd" "capability-publish"
                    "capability_type" "compute/uop-kernel"
                    "subnet_id" "bitecho.org/dev"
                    "scope" "public"
                    "expires_epoch" 4500
                    "expires_at_ms" 1
                    "seq" 1}
                   shared-priv)
          pub-st (:state pub-res)
          pub-resp (hub-common/fx-reply pub-res)
          q-ok-resp (hub-common/fx-reply
                     (hub-storage/exec-capability-list
                      pub-st
                      {"mode" "cross-subnet"
                       "subnet_id" "bitecho.org/dev"
                       "capability_type" "compute/uop-kernel"
                       "require_trace_consent" false
                       "current_epoch" 4100
                       "now_ms" 9999999999999}))
          q-exp-resp (hub-common/fx-reply
                      (hub-storage/exec-capability-list
                       pub-st
                       {"mode" "cross-subnet"
                        "subnet_id" "bitecho.org/dev"
                        "capability_type" "compute/uop-kernel"
                        "require_trace_consent" false
                        "current_epoch" 4500
                        "now_ms" 1}))]
      (is (and (true? (get pub-resp "ok"))
               (= 4500 (get pub-resp "expires_epoch"))
               (= 1 (get q-ok-resp "count"))
               (= 4500 (get-in q-ok-resp ["capabilities" 0 "expires_epoch"]))
               (= 0 (get q-exp-resp "count"))))
      (is (= 1 (get-in q-exp-resp ["denied_counts" :capability-expired]))))))

(defspec ^{:doc "Site #6: resolve-faucet-day-bucket is strictly invariant under +/-24h wall-clock drift when epoch is provided (0 fallback diagnostics), and emits counted :faucet-day-bucket-wallclock-fallback when epoch is nil."}
  prop-faucet-day-bucket-epoch-drift-immune-and-rule5-fallback 50
  (prop/for-all
   [ep (gen/choose 0 1000000)
    epd (gen/choose 1 43200)
    base-ms (gen/choose 100000000000 1800000000000)
    drift-ms (gen/choose -86400000 86400000)]
   (let [r1 (faucet/resolve-faucet-day-bucket ep base-ms epd)
         r2 (faucet/resolve-faucet-day-bucket ep (+ base-ms drift-ms) epd)
         r-nil (faucet/resolve-faucet-day-bucket nil base-ms epd)]
     (and (= (:bucket r1) (:bucket r2) (quot ep epd))
          (false? (:wallclock-fallback? r1))
          (empty? (:effects r1))
          (true? (:wallclock-fallback? r-nil))
          (= :faucet-day-bucket-wallclock-fallback (get-in r-nil [:effects 0 :reason]))))))

(deftest faucet-spend-dac-emits-rule5-fallback-diag-when-epoch-nil-test
  (testing "reduce-faucet-spend-dac-issue emits counted :faucet-day-bucket-wallclock-fallback when :epoch is nil, and 0 when :epoch is provided"
    (let [faucet-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          faucet-pk (basalt/bytes->hex (:public faucet-kp))
          holder-pk (basalt/bytes->hex (:public holder-kp))
          net-uri "devnet.bitecho.org"
          st0 (-> (faucet/init-faucet-state
                   {:network-uri net-uri
                    :network-genesis-cid "abcd"
                    :spend-dac-endpoint-enabled? true
                    :faucet-vault-id "v-wave10c"
                    :treasury-pubkey faucet-pk
                    :treasury-privkey (:private faucet-kp)})
                  (faucet/register-faucet-invite {:invite-code "INV-EP"})
                  :state
                  (faucet/register-faucet-invite {:invite-code "INV-NIL"})
                  :state)
          ch1 (faucet/issue-faucet-challenge st0 {:network-uri net-uri} 1000000)
          n1 (or (get-in ch1 [:challenge :nonce]) (:nonce ch1))
          b1 (:body (hub-sync/build-spend-dac-claim-request
                     {:nonce n1
                      :network-uri net-uri
                      :holder-pubkey holder-pk
                      :holder-privkey (:private holder-kp)
                      :invite-code "INV-EP"}))
          req-ep {:nonce (get b1 "nonce")
                  :network-uri (get b1 "network_uri")
                  :holder-pubkey (get b1 "holder_pubkey")
                  :holder-pop-sig (get b1 "holder_pop_sig")
                  :invite-code (get b1 "invite_code")
                  :epoch 4800}
          res-ep (faucet/reduce-faucet-spend-dac-issue (:state ch1) req-ep 1001000)
          ch2 (faucet/issue-faucet-challenge (:state res-ep) {:network-uri net-uri} 1002000)
          n2 (or (get-in ch2 [:challenge :nonce]) (:nonce ch2))
          b2 (:body (hub-sync/build-spend-dac-claim-request
                     {:nonce n2
                      :network-uri net-uri
                      :holder-pubkey holder-pk
                      :holder-privkey (:private holder-kp)
                      :invite-code "INV-NIL"}))
          req-nil {:nonce (get b2 "nonce")
                   :network-uri (get b2 "network_uri")
                   :holder-pubkey (get b2 "holder_pubkey")
                   :holder-pop-sig (get b2 "holder_pop_sig")
                   :invite-code (get b2 "invite_code")}
          res-nil (faucet/reduce-faucet-spend-dac-issue (:state ch2) req-nil 1003000)]
      (is (and (true? (:ok? res-ep))
               (zero? (long (or (get-in res-ep [:state :diagnostics :faucet-day-bucket-wallclock-fallback]) 0)))
               (true? (:ok? res-nil))
               (= 1 (get-in res-nil [:state :diagnostics :faucet-day-bucket-wallclock-fallback]))))
      (is (some #(= :faucet-day-bucket-wallclock-fallback (:reason %)) (:effects res-nil))))))
