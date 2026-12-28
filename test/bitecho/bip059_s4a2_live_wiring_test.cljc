(ns bitecho.bip059-s4a2-live-wiring-test
  "BIP-059 Phase A Wave S4 (`S4a-2`) — Strict TDD Rule-1 Live Wiring & Hardening Suite.
   Covers:
   1. Axiom 2854 M1 + Lumen 415 M1: paid services MUST use `:retention :wal-pinned` (rejecting
      `:window-ttl` / `:durable-ring` / `:none` fail-closed in `rpc.registry`).
   2. Axiom 2854 L2: `service_gateway/init-gateway-state` safely guards non-numeric/negative opts.
   3. `plugin_rpc.cljc` H2b per-service generation fence (sibling lifecycle NEVER wedges live
      `:in-flight` calls), canonical Fressian `:result-sha256` (zero `pr-str` hash), and
      `:skip-idempotency? true` single-authority mode for paid plugins.
   4. `peer_rpc.cljc` DevOps single-authority idempotency: `:devops-inflight` (`:rpc-request-in-flight`),
      canonical Fressian `:payload-sha256` (`:rpc-idempotency-payload-mismatch`), fail-closed
      `:devops-idempotency-ring-full` (committed + in-flight), and Axiom 2854 L1 DevOps descriptor
      (`:require-grant? true`).
   5. `light_node/core.cljc` live `bitecho.rpc.correlate` adoption: `[session-id req-id]` isolation
      for identical `req-id`s across concurrent sessions, per-session reset isolation, timeout sweep,
      and stale-generation reply safety.
   6. Static wiring & CI ratchet gates (`update-in ... :diagnostics <= 830`)."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.rpc.correlate :as correlate]
            [bitecho.rpc.registry :as rpc-reg]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.plugin-rpc :as prpc]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private pk-auth-1 (str "302a300506032b6570032100" (apply str (repeat 64 "1"))))
(def ^:private pk-caller-1 (str "302a300506032b6570032100" (apply str (repeat 64 "a"))))

(defn- make-plugin-bundle
  [{:keys [service-id version source ops]}]
  (let [sid (or service-id "svc-a")
        src (or source "(defn handle-rpc [ctx payload] {:ok? true :data payload})")
        sbytes (fressian/utf8->bytes src)
        scid (crypto/sha256-hex sbytes)
        manifest {:schema prpc/plugin-manifest-schema
                  :service-id sid
                  :version (or version 1)
                  :source-cid scid
                  :handler-symbol "handle-rpc"
                  :ops (or ops [{:op (keyword (str "plugin." sid) "run") :readonly? false}])
                  :requested-capabilities #{:cap/none}
                  :caller-policy {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
                  :bounds {:max-eval-ms 1500 :max-steps 5000 :max-call-depth 32
                           :max-alloc-bytes 16384 :max-output-bytes 4096 :max-state-bytes 4096}
                  :price-ech 0
                  :payment-mode :free}
        mbytes (fressian/utf8->bytes (pr-str manifest))
        mcid (crypto/sha256-hex mbytes)]
    {:service-id sid
     :manifest-bytes mbytes
     :manifest-cid mcid
     :source-bytes sbytes
     :source-cid scid}))

(defn- install-and-enable
  [reg bundle]
  (let [[r1 _] (prpc/transition-plugin-registry
                reg {:type :install-plugin
                     :manifest-bytes (:manifest-bytes bundle)
                     :expected-manifest-cid (:manifest-cid bundle)
                     :source-bytes (:source-bytes bundle)
                     :expected-authority pk-auth-1
                     :actual-authority pk-auth-1
                     :operator-policy {:allowed-capabilities #{:cap/none}}
                     :now-ms 1000})
        [r2 _] (prpc/transition-plugin-registry
                r1 {:type :enable-plugin :service-id (:service-id bundle) :now-ms 1001})]
    r2))

;; =============================================================================
;; 1. Axiom 2854 M1/L2 + Lumen 415 M1: Paid Retention Lock & Gateway Init Guards
;; =============================================================================

(deftest s4a2-paid-retention-and-gateway-init-guards-test
  (testing "Axiom 2854 M1 + Lumen 415 M1: paid services reject :window-ttl, :durable-ring, and :none"
    (doseq [smode [:burn :escrow]
            bad-ret [:window-ttl :durable-ring :none]]
      (let [v (rpc-reg/validate-service-descriptor
               {:service-id (str "paid." (name smode) "." (name bad-ret))
                :ops #{:query}
                :pricing-model :flat
                :settlement-mode smode
                :price-ech 10
                :retention bad-ret
                :recipient-principal pk-auth-1
                :manifest-cid (apply str (repeat 64 "a"))
                :split-policy {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0}})]
        (is (false? (:ok? v)) (str "Expected fail-closed for " smode " + " bad-ret))
        (is (= :rpc-invalid-retention-mode (:error v)))))
    ;; Paid + :wal-pinned still succeeds
    (let [ok-v (rpc-reg/validate-service-descriptor
                {:service-id "paid.ok"
                 :ops #{:query}
                 :pricing-model :flat
                 :settlement-mode :escrow
                 :price-ech 10
                 :retention :wal-pinned
                 :recipient-principal pk-auth-1
                 :manifest-cid (apply str (repeat 64 "a"))
                 :split-policy {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0}})]
      (is (true? (:ok? ok-v)))))

  (testing "Axiom 2854 L2: service_gateway/init-gateway-state never throws on non-numeric/negative operator opts"
    (let [gw-bad (gw/init-gateway-state {:committed-ring-cap "not-a-num"
                                         :active-reserve-cap -5
                                         :max-pinned-escrows :bogus
                                         :replay-window-epochs -10})]
      (is (= gw/default-committed-ring-cap (:committed-ring-cap gw-bad)))
      (is (= gw/default-active-reserve-cap (:active-reserve-cap gw-bad)))
      (is (= gw/default-max-pinned-escrows (:max-pinned-escrows gw-bad)))
      (is (= gw/default-replay-window-epochs (:replay-window-epochs gw-bad))))))

;; =============================================================================
;; 2. `plugin_rpc.cljc`: H2b Per-Service Gen, Fressian result-sha256, Paid Skip-Idemp
;; =============================================================================

(deftest prop-plugin-rpc-sibling-lifecycle-isolation-test
  (testing "H2b: sibling svc-b lifecycle transitions NEVER wedge svc-a live :in-flight completion"
    (let [b-a (make-plugin-bundle {:service-id "svc-a" :version 1})
          b-b1 (make-plugin-bundle {:service-id "svc-b" :version 1})
          b-b2 (make-plugin-bundle {:service-id "svc-b" :version 2})
          res
          (tc/quick-check
           40
           (prop/for-all
            [b-ops (gen/vector (gen/elements [:disable-b :enable-b :upgrade-b :rollback-b :remove-b]) 1 8)]
            (let [r0 (-> (prpc/init-plugin-registry {})
                         (install-and-enable b-a)
                         (install-and-enable b-b1))
                  ;; Admit live invocation on svc-a
                  [r1 fx1] (prpc/transition-plugin-registry
                            r0 {:type :admit-invoke
                                :op :plugin.svc-a/run
                                :sender pk-caller-1
                                :member-subnets #{"bitecho.org/dev"}
                                :req-id "req-a-live"
                                :payload {:x 42}
                                :now-ms 2000})
                  exec-a (first (filter #(= :execute-plugin-invoke (:effect %)) fx1))
                  ;; Churn sibling svc-b through arbitrary lifecycle transitions
                  r2 (reduce
                      (fn [acc op]
                        (first
                         (case op
                           :disable-b (prpc/transition-plugin-registry acc {:type :disable-plugin :service-id "svc-b"})
                           :enable-b (prpc/transition-plugin-registry acc {:type :enable-plugin :service-id "svc-b"})
                           :upgrade-b (prpc/transition-plugin-registry
                                       acc {:type :install-plugin
                                            :manifest-bytes (:manifest-bytes b-b2)
                                            :expected-manifest-cid (:manifest-cid b-b2)
                                            :source-bytes (:source-bytes b-b2)
                                            :expected-authority pk-auth-1
                                            :actual-authority pk-auth-1
                                            :operator-policy {:allowed-capabilities #{:cap/none}}})
                           :rollback-b (prpc/transition-plugin-registry acc {:type :rollback-plugin :service-id "svc-b"})
                           :remove-b (prpc/transition-plugin-registry acc {:type :remove-plugin :service-id "svc-b"}))))
                      r1
                      b-ops)
                  ;; Complete svc-a with its original generation & service-generation -> MUST SUCCEED!
                  [r3 fx3] (prpc/transition-plugin-registry
                            r2 {:type :complete-invoke
                                :service-id "svc-a"
                                :sender pk-caller-1
                                :req-id "req-a-live"
                                :generation (:generation exec-a)
                                :service-generation (:service-generation exec-a)
                                :ok? true
                                :data {:z 1 :a 2}
                                :now-ms 2100})
                  res-fx (first (filter #(= :send-peer-rpc-res (:effect %)) fx3))
                  audit-fx (first (filter #(= :audit (:effect %)) fx3))]
              (and (some? exec-a)
                   (integer? (:service-generation exec-a))
                   (some? res-fx)
                   (true? (get-in res-fx [:response :ok?]))
                   (nil? (get-in r3 [:plugins "svc-a" :in-flight]))
                   (= (:result-sha256 audit-fx)
                      (rpc-reg/canonical-payload-sha256 {:ok? true :data {:a 2 :z 1}}))))))]
      (is (:pass? res) (pr-str res)))))

(deftest plugin-rpc-stale-service-gen-fressian-and-skip-idempotency-test
  (testing "Stale :service-generation fails closed leaving live slot intact; :skip-idempotency? keeps paid single-authority"
    (let [b-a (make-plugin-bundle {:service-id "svc-a" :version 1})
          r0 (install-and-enable (prpc/init-plugin-registry {}) b-a)
          [r1 fx1] (prpc/transition-plugin-registry
                    r0 {:type :admit-invoke
                        :op :plugin.svc-a/run
                        :sender pk-caller-1
                        :member-subnets #{"bitecho.org/dev"}
                        :req-id "paid-1"
                        :skip-idempotency? true
                        :payload {:b 2 :a 1}
                        :now-ms 1000})
          ex1 (first (filter #(= :execute-plugin-invoke (:effect %)) fx1))
          ;; Stale :service-generation MUST be rejected leaving live :in-flight untouched!
          [r-stale fx-stale] (prpc/transition-plugin-registry
                              r1 {:type :complete-invoke
                                  :service-id "svc-a"
                                  :sender pk-caller-1
                                  :req-id "paid-1"
                                  :generation (:generation ex1)
                                  :service-generation (dec (:service-generation ex1))
                                  :ok? true
                                  :data {:bad true}
                                  :now-ms 1010})
          ;; Valid completion with :skip-idempotency? true commits ZERO entries into :applied-req-ids!
          [r2 fx2] (prpc/transition-plugin-registry
                    r-stale {:type :complete-invoke
                             :service-id "svc-a"
                             :sender pk-caller-1
                             :req-id "paid-1"
                             :generation (:generation ex1)
                             :service-generation (:service-generation ex1)
                             :ok? true
                             :data {:y 2 :x 1}
                             :now-ms 1020})
          audit2 (first (filter #(= :audit (:effect %)) fx2))]
      (is (= :stale-generation-ignored (:reason (first (filter #(= :fx/diagnose (:fx/type %)) fx-stale)))))
      (is (some? (get-in r-stale [:plugins "svc-a" :in-flight])))
      (is (empty? (get-in r2 [:plugins "svc-a" :applied-req-ids])))
      ;; Canonical Fressian result-sha256 is key-order invariant
      (is (= (:result-sha256 audit2)
             (rpc-reg/canonical-payload-sha256 {:ok? true :data {:x 1 :y 2}}))))))

;; =============================================================================
;; 3. `peer_rpc.cljc`: DevOps In-Flight, Payload-SHA256, Ring-Full, Axiom L1
;; =============================================================================

(deftest peer-rpc-devops-inflight-payload-sha-and-ring-full-test
  (testing "DevOps idempotency: in-flight retry -> :rpc-request-in-flight, tampered payload -> :rpc-idempotency-payload-mismatch, ring full -> :devops-idempotency-ring-full"
    (let [st0 (peer-rpc/init-peer-rpc-server-state
               {:max-devops-idempotency 1
                :policy {:enable-peer-devops-admin? true
                         :peers {pk-caller-1 {:allow #{:devops/service-restart :devops/service-status}
                                              :sci-tier :devops-admin
                                              :rate-limit {:max-per-min 100}}}}})
          ;; 1. Fresh admit -> enters :devops-inflight (NOT committed ring yet!)
          [st1 fx1] (peer-rpc/reduce-peer-rpc-server
                     st0 {:type :admit-req
                          :req-id "d-1"
                          :authenticated-sender pk-caller-1
                          :op :devops/service-restart
                          :payload {:service "bitecho-validator" :idempotency-key "idem-1"}
                          :now-ms 1000
                          :req-ts-ms 1000})
          ;; 2. Concurrent retry while STILL IN FLIGHT -> :rpc-request-in-flight (NEVER nil cached response!)
          [st-inf fx-inf] (peer-rpc/reduce-peer-rpc-server
                           st1 {:type :admit-req
                                :req-id "d-1-retry"
                                :authenticated-sender pk-caller-1
                                :op :devops/service-restart
                                :payload {:service "bitecho-validator" :idempotency-key "idem-1"}
                                :now-ms 1005
                                :req-ts-ms 1005})
          ;; 3. Concurrent burst of 2nd fresh key with max-devops-idempotency=1 -> :devops-idempotency-ring-full!
          [_ fx-burst-full] (peer-rpc/reduce-peer-rpc-server
                             st1 {:type :admit-req
                                  :req-id "d-2"
                                  :authenticated-sender pk-caller-1
                                  :op :devops/service-restart
                                  :payload {:service "bitecho-infra" :idempotency-key "idem-2"}
                                  :now-ms 1006
                                  :req-ts-ms 1006})
          ;; 4. Complete d-1 via :record-devops-response -> moves from :devops-inflight to :devops-admin-idempotency
          [st2 _] (peer-rpc/reduce-peer-rpc-server
                   st1 {:type :record-devops-response
                        :sender pk-caller-1
                        :op :devops/service-restart
                        :req-id "d-1"
                        :idempotency-key "idem-1"
                        :response {:ok? true :op :devops/service-restart :output "restarted"}
                        :now-ms 1020})
          ;; 5. Replay idem-1 with SAME payload -> cached response!
          [_ fx-hit] (peer-rpc/reduce-peer-rpc-server
                      st2 {:type :admit-req
                           :req-id "d-1-rep"
                           :authenticated-sender pk-caller-1
                           :op :devops/service-restart
                           :payload {:service "bitecho-validator" :idempotency-key "idem-1"}
                           :now-ms 1030
                           :req-ts-ms 1030})
          ;; 6. Replay idem-1 with TAMPERED payload (different service!) -> :rpc-idempotency-payload-mismatch!
          [_ fx-tamp] (peer-rpc/reduce-peer-rpc-server
                       st2 {:type :admit-req
                            :req-id "d-1-tamper"
                            :authenticated-sender pk-caller-1
                            :op :devops/service-restart
                            :payload {:service "bitecho-infra" :idempotency-key "idem-1"}
                            :now-ms 1040
                            :req-ts-ms 1040})
          ;; 7. Fresh idem-2 after commit with cap=1 -> :devops-idempotency-ring-full!
          [_ fx-full] (peer-rpc/reduce-peer-rpc-server
                       st2 {:type :admit-req
                            :req-id "d-2-after"
                            :authenticated-sender pk-caller-1
                            :op :devops/service-restart
                            :payload {:service "bitecho-infra" :idempotency-key "idem-2"}
                            :now-ms 1050
                            :req-ts-ms 1050})]
      (is (some #(= :execute-peer-rpc (:effect %)) fx1))
      (is (empty? (:devops-admin-idempotency st1)))
      (is (= 1 (count (:devops-inflight st1))))
      (is (not-any? #(= :return-cached-devops-response (:effect %)) fx-inf))
      (is (some #(= :rpc-request-in-flight (:reason %)) fx-inf))
      (is (= (dissoc st1 :diagnostics) (dissoc st-inf :diagnostics)))
      (is (some #(= :devops-idempotency-ring-full (:reason %)) fx-burst-full))
      (is (empty? (:devops-inflight st2)))
      (is (= 1 (count (:devops-admin-idempotency st2))))
      (is (some #(= :return-cached-devops-response (:effect %)) fx-hit))
      (is (some #(= :rpc-idempotency-payload-mismatch (:reason %)) fx-tamp))
      (is (not-any? #(= :return-cached-devops-response (:effect %)) fx-tamp))
      (is (some #(= :devops-idempotency-ring-full (:reason %)) fx-full))))

  (testing "Axiom 2854 L1: canonical DevOps service descriptor enforces :durable-ring and :require-grant? true"
    (let [desc (peer-rpc/devops-service-descriptor)
          v (rpc-reg/validate-service-descriptor desc)]
      (is (true? (:ok? v)))
      (is (= :durable-ring (get-in v [:service :retention])))
      (is (true? (get-in v [:service :require-grant?]))))))

;; =============================================================================
;; 4. `light_node/core.cljc`: Live `bitecho.rpc.correlate` Cross-Session Isolation
;; =============================================================================

(deftest light-node-correlate-cross-session-req-id-isolation-test
  (testing "Identical req-id on two sessions stays isolated via bitecho.rpc.correlate; closing s1 leaves s2 intact"
    (let [kp-a (crypto/generate-keypair (let [bs #?(:clj (byte-array 32) :cljs (js/Uint8Array. 32))]
                                          (dotimes [i 32] #?(:clj (aset bs i (unchecked-byte (+ 10 i))) :cljs (aset bs i (+ 10 i))))
                                          bs))
          kp-b (crypto/generate-keypair (let [bs #?(:clj (byte-array 32) :cljs (js/Uint8Array. 32))]
                                          (dotimes [i 32] #?(:clj (aset bs i (unchecked-byte (+ 50 i))) :cljs (aset bs i (+ 50 i))))
                                          bs))
          pk-a (str/lower-case (basalt/bytes->hex (:public kp-a)))
          pk-b (str/lower-case (basalt/bytes->hex (:public kp-b)))
          ;; Seed a minimal state with two sessions and use correlate directly via light-core helpers
          c0 (correlate/init-correlate-state {:max-pending 256 :default-timeout-ms 30000})
          [c1 _] (correlate/transition c0 {:type :call/send :peer-key "s1" :req-id "shared-1"
                                           :op :status-summary :payload {} :now-ms 1000 :timeout-ms 5000
                                           :meta {:session-id "s1" :peer pk-a}})
          [c2 _] (correlate/transition c1 {:type :call/send :peer-key "s2" :req-id "shared-1"
                                           :op :status-summary :payload {} :now-ms 1000 :timeout-ms 5000
                                           :meta {:session-id "s2" :peer pk-b}})
          st0 {:peer-rpc-correlate c2
               :peer-rpc-generation 1
               :peer-rpc-session-generation {"s1" 1 "s2" 1}
               :peer-rpc-pending {}
               :diagnostics {}}
          ;; Close s1 -> ONLY ["s1" "shared-1"] is evicted; ["s2" "shared-1"] stays live!
          st1 (hub-dispatch/bump-peer-rpc-generation st0 "s1")
          ;; Sweep at 7000ms -> ["s2" "shared-1"] times out via correlate!
          swept (hub-dispatch/sweep-expired-peer-rpc-pending st1 7000)]
      (is (not (contains? (get-in st1 [:peer-rpc-correlate :pending]) ["s1" "shared-1"])))
      (is (contains? (get-in st1 [:peer-rpc-correlate :pending]) ["s2" "shared-1"]))
      (is (= 1 (get-in st1 [:diagnostics :peer-rpc-session-closed])))
      (is (empty? (get-in (:state swept) [:peer-rpc-correlate :pending])))
      (is (= ["shared-1"] (:expired-ids swept)))
      (is (= 1 (get-in (:state swept) [:diagnostics :peer-rpc-timeout])))))

  (testing "Nexus/Axiom/Lumen/Prism M1 & L1: exec-peer-rpc-send fails closed BEFORE exec-send on duplicate req-id & table-full; evicted idle peers drop from :peer-rpc-session-generation"
    (let [kp-a (crypto/generate-keypair (let [bs #?(:clj (byte-array 32) :cljs (js/Uint8Array. 32))]
                                          (dotimes [i 32] #?(:clj (aset bs i (unchecked-byte (+ 71 i))) :cljs (aset bs i (+ 71 i))))
                                          bs))
          kp-b (crypto/generate-keypair (let [bs #?(:clj (byte-array 32) :cljs (js/Uint8Array. 32))]
                                          (dotimes [i 32] #?(:clj (aset bs i (unchecked-byte (+ 91 i))) :cljs (aset bs i (+ 91 i))))
                                          bs))
          pk-a (str/lower-case (basalt/bytes->hex (:public kp-a)))
          pk-b (str/lower-case (basalt/bytes->hex (:public kp-b)))
          ;; Minimal open session with max-pending = 1 in :peer-rpc-correlate
          c0 (correlate/init-correlate-state {:max-pending 1 :default-timeout-ms 30000 :max-peer-generations 2})
          [c1 _] (correlate/transition c0 {:type :call/send :peer-key "s1" :req-id "dup-1"
                                           :op :status-summary :payload {} :now-ms 1000 :timeout-ms 5000
                                           :meta {:session-id "s1" :peer pk-b}})
          st0 {:pubkey pk-a
               :sessions {"s1" {:state "open" :peer pk-b :tx-seq 0 :session-id "s1"}}
               :peer-rpc-correlate c1
               :peer-rpc-generation 1
               :peer-rpc-session-generation {"s1" 1}
               :peer-rpc-pending {"dup-1" {:session-id "s1" :peer pk-b :op :status-summary :ts-ms 1000 :timeout-ms 5000 :deadline-ms 6000}}
               :diagnostics {}}
          ;; Duplicate req_id -> MUST fail closed BEFORE exec-send (ok:false, 0 :net-envelopes, tx-seq unchanged!)
          res-dup (hub-dispatch/handle-command st0
                                               {"cmd" "rpc"
                                                "session_id" "s1"
                                                "op" "status"
                                                "req_id" "dup-1"
                                                "now_ms" 1010}
                                               (:private kp-a))
          ;; Fresh req_id when max-pending=1 is full -> MUST fail closed BEFORE exec-send!
          res-full (hub-dispatch/handle-command st0
                                                {"cmd" "rpc"
                                                 "session_id" "s1"
                                                 "op" "status"
                                                 "req_id" "fresh-over-cap"
                                                 "now_ms" 1015}
                                                (:private kp-a))
          ;; L1: bumping 3 idle sessions with max-peer-generations=2 evicts oldest from BOTH correlate AND :peer-rpc-session-generation!
          st-ev0 {:peer-rpc-correlate (correlate/init-correlate-state {:max-peer-generations 2})
                  :peer-rpc-session-generation {}
                  :diagnostics {}}
          st-ev3 (-> st-ev0
                     (hub-dispatch/bump-peer-rpc-generation "p1")
                     (hub-dispatch/bump-peer-rpc-generation "p2")
                     (hub-dispatch/bump-peer-rpc-generation "p3"))]
      (is (false? (get-in res-dup [:response "ok"])))
      (is (= "rpc-duplicate-pending-req-id" (get-in res-dup [:response "error"])))
      (is (empty? (:net-envelopes res-dup)))
      (is (= 0 (get-in res-dup [:state :sessions "s1" :tx-seq])))
      (is (false? (get-in res-full [:response "ok"])))
      (is (= "rpc-pending-table-full" (get-in res-full [:response "error"])))
      (is (empty? (:net-envelopes res-full)))
      (is (= 0 (get-in res-full [:state :sessions "s1" :tx-seq])))
      (is (<= (count (:peer-rpc-session-generation st-ev3)) 2))
      (is (not (contains? (:peer-rpc-session-generation st-ev3) "p1"))))))

;; =============================================================================
;; 5. Static Wiring & CI Diagnostics Ratchet Gate
;; =============================================================================

#?(:clj
   (deftest s4a2-static-wiring-and-ratchet-test
     (testing "Live wiring pins: plugin_rpc Fressian result-sha, node_main H3/single-auth/svc-gen, light_node correlate, diag ratchet <= 830"
       (let [prpc-src (slurp (io/file "src/bitecho/transport/plugin_rpc.cljc"))
             nm-src (slurp (io/file "src/bitecho/node_main.cljs"))
             bm-src (slurp (io/file "src/bitecho/browser_main.cljs"))
             ln-src (slurp (io/file "src/bitecho/hub/dispatch.cljc"))
             src-files (->> (file-seq (io/file "src/bitecho"))
                            (filter #(and (.isFile ^java.io.File %)
                                          (or (str/ends-with? (.getName ^java.io.File %) ".clj")
                                              (str/ends-with? (.getName ^java.io.File %) ".cljc")
                                              (str/ends-with? (.getName ^java.io.File %) ".cljs")))))
             diag-sites (reduce (fn [acc ^java.io.File f]
                                  (+ acc (count (filter #(re-find #"update-in.*:diagnostics" %)
                                                        (str/split-lines (slurp f))))))
                                0 src-files)]
         (is (not (str/includes? prpc-src "(crypto/sha256-hex (utf8-bytes (pr-str resp)))")))
         (is (str/includes? nm-src ":channel-raw-cap"))
         (is (str/includes? nm-src ":channel-spent"))
         (is (str/includes? nm-src ":skip-idempotency?"))
         (is (str/includes? nm-src ":service-generation"))
         (is (str/includes? nm-src "res-accepted?"))
         (is (str/includes? bm-src ":peer-rpc-correlate"))
         (is (str/includes? ln-src "[bitecho.rpc.correlate"))
         (is (<= diag-sites 830) (str "Expected <= 830 :diagnostics update-in sites, found " diag-sites))))))
