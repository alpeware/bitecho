(ns bitecho.rpc.paid-service-test
  "Consolidated generative & property test suite for Paid Service RPC (`bitecho.rpc.pipeline`
   and `bitecho.rpc.service-gateway`):
   - Free/paid admission, dual-signed settlement receipts, 25% burn floor, MAX_SAFE_INTEGER bounds
   - Stateful reserve/commit/cancel/expiry conservation (`defspec`)
   - 3-table WAL replay, torn-tail trimming, interior corruption halt, `:compaction-meta`, auto-unpin
   - BPR1 wire framing, paid plugin billing + reload/rollback pricing overrides, JSON payment normalization
   - `:capability/rpc-service` <= 192 KiB descriptor, opt-in `:advertise?`, dry-run remote quoting
   - Browser `:paid-mutation` one-shot scope isolation (`defspec`)
   - Native `:datalog-query` Mode B parity across P2P & HTTP + JVM `build-jvm-rpc-ctx` integration"
  (:require [bitecho.core.storage :as core-storage]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.light-node.cli :as cli]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.registry :as registry]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.plugin-rpc :as plugin-rpc]
            [bitecho.transport.rpc :as transport-rpc]
            [bitecho.transport.sci-plugin :as sci-plugin]
            [clojure.test :refer [deftest is testing]]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [bitecho.shell.http :as http])))

(def ^:private echo-calc-source
  "(defn handle [ctx payload]
     {:ok? true :data {:sum (+ (get payload :a 0) (get payload :b 0))}})")

(defn- make-test-service
  [provider-hex {:keys [service-id price-ech settlement-mode pricing-model ops]
                 :or {service-id "echo-calc"
                      price-ech 100
                      settlement-mode :escrow
                      pricing-model :flat}}]
  (let [mcid (crypto/sha256-hex (fressian/utf8->bytes (str "manifest-" service-id)))
        base {:service-id service-id
              :version 1
              :manifest-cid mcid
              :ops (or ops [(keyword (str "plugin." service-id) "eval")])
              :settlement-mode settlement-mode
              :recipient-principal (when (= settlement-mode :escrow) provider-hex)
              :pricing-model pricing-model
              :price-ech price-ech
              :retention (if (= :free settlement-mode) :none :wal-pinned)
              :reserve-ttl-ms 60000}]
    (assoc base :descriptor-hash (hub-common/compute-local-service-spec-hash base))))

(defn- make-paid-bundle
  ([price-ech] (make-paid-bundle 1 price-ech))
  ([version price-ech]
   (let [src-bytes (fressian/utf8->bytes echo-calc-source)
         scid (crypto/sha256-hex src-bytes)
         manifest {:schema plugin-rpc/plugin-manifest-schema
                   :service-id "echo-calc"
                   :version version
                   :source-cid scid
                   :handler-symbol "handle"
                   :price-ech price-ech
                   :ops [{:op :plugin.echo-calc/eval :readonly? true}]
                   :requested-capabilities #{:cap/none}}
         mbytes (fressian/utf8->bytes (pr-str manifest))]
     {:manifest manifest
      :manifest-bytes mbytes
      :manifest-cid (crypto/sha256-hex mbytes)
      :source-str echo-calc-source
      :source-bytes src-bytes
      :source-cid scid})))

(defn- make-paid-admit-ev
  [{:keys [caller-kp svc op req-id payload channel-id seq-n epoch now-ms max-price-ech faucet? locked-balance]}]
  (let [caller-hex (fressian/bytes->hex (:public caller-kp))
        p-sha (registry/canonical-payload-sha256 payload)
        q (hub-common/make-quote {:service-id (:service-id svc)
                                  :op op
                                  :manifest-cid (:manifest-cid svc)
                                  :descriptor-hash (:descriptor-hash svc)
                                  :pricing-model (:pricing-model svc)
                                  :max-price-ech (or max-price-ech (:price-ech svc))
                                  :settlement-mode (:settlement-mode svc)
                                  :recipient-principal (:recipient-principal svc)
                                  :quoted-epoch epoch
                                  :quote-expires-epoch (+ epoch 120)})
        auth (pipeline/sign-caller-auth
              (:private caller-kp)
              {:channel-id channel-id
               :holder caller-hex
               :recipient-principal (:recipient-principal svc)
               :settlement-mode (:settlement-mode svc)
               :max-price-ech (:max-price-ech q)
               :seq seq-n
               :quote-hash (hub-common/compute-quote-hash q)
               :req-id req-id
               :payload-sha256 p-sha})]
    {:sender caller-hex
     :service-id (:service-id svc)
     :op op
     :req-id req-id
     :payload payload
     :current-epoch epoch
     :now-ms now-ms
     :channel-id channel-id
     :channel-cap (or locked-balance 10000)
     :channel-expiry-epoch (+ epoch 10000)
     :faucet-dac? (boolean faucet?)
     :payment {:max-price-ech (:max-price-ech q)
               :quote-binding q
               :caller-auth auth
               :dac-id channel-id
               :voucher-nonce (str "n-" seq-n)}}))

(defn- admit-and-wal-reserve
  [st ev]
  (let [[s1 fx1] (pipeline/admit-call st ev {})
        wal-res (first (filter #(and (= :fx/persist (:fx/type %)) (= :wal-append-fsync (:op %))) fx1))]
    (if wal-res
      (let [[s2 fx2] (pipeline/complete-wal-write s1 {:lease-id (:lease-id wal-res) :kind :reserve :ok? true})]
        {:state s2 :wal wal-res :exec (first (filter #(= :fx/exec (:fx/type %)) fx2)) :fx (into fx1 fx2)})
      {:state s1 :fx fx1})))

(defn- complete-and-wal-commit
  [st req]
  (let [[s1 fx1] (pipeline/complete-execution st req)
        wal-c (first (filter #(and (= :fx/persist (:fx/type %)) (= :commit (get-in % [:record :kind]))) fx1))]
    (if wal-c
      (let [[s2 fx2] (pipeline/complete-wal-write s1 {:lease-id (:lease-id req) :kind :commit :ok? true})]
        {:state s2 :wal wal-c :send (first (filter #(= :fx/send (:fx/type %)) fx2)) :fx (into fx1 fx2)})
      {:state s1 :send (first (filter #(= :fx/send (:fx/type %)) fx1)) :fx fx1})))

(defn- init-dl-pipeline
  [prov-pk spec]
  (first (pipeline/register-service
          (pipeline/init-pipeline-state {:provider-principal prov-pk :signing-configured? true :role :relay})
          (assoc spec :executor-id :exec/datalog))))

;; =============================================================================
;; Generative Properties (defspecs)
;; =============================================================================

(defspec ^{:doc "Stateful reserve commit conservation."}
  prop-stateful-reserve-commit-conservation 25
  (let [prov-kp (crypto/generate-keypair)
        prov-hex (fressian/bytes->hex (:public prov-kp))
        caller-kp (crypto/generate-keypair)
        svc (make-test-service prov-hex {:service-id "echo-calc" :price-ech 50 :settlement-mode :escrow})]
    (prop/for-all [cmds (gen/vector (gen/elements [:admit-commit-ok :admit-fail :admit-expire-late :admit-cancel]) 1 12)]
                  (let [cap 300
                        st0 (first (pipeline/register-service
                                    (pipeline/init-pipeline-state {:provider-principal prov-hex :signing-configured? true})
                                    svc))]
                    (loop [st st0 remaining cmds idx 1 now-ms 10000 expected-spent 0]
                      (if (empty? remaining)
                        (and (= expected-spent (get-in st [:channel-hwm "ch-m" :spent] 0))
                             (<= expected-spent cap)
                             (empty? (:active-leases st)))
                        (let [cmd (first remaining)
                              ev (make-paid-admit-ev {:caller-kp caller-kp :svc svc :op :plugin.echo-calc/eval
                                                      :req-id (str "m-" idx) :payload {:i idx}
                                                      :channel-id "ch-m" :seq-n idx :epoch 500
                                                      :now-ms now-ms :locked-balance cap})
                              {st1 :state disp :exec} (admit-and-wal-reserve st ev)]
                          (if-not disp
                            (if (> (+ expected-spent 50) cap)
                              (recur st1 (rest remaining) (inc idx) (+ now-ms 100) expected-spent)
                              false)
                            (case cmd
                              :admit-commit-ok
                              (let [{st2 :state} (complete-and-wal-commit
                                                  st1 {:lease-id (:lease-id disp) :lease-generation (:lease-generation disp)
                                                       :service-generation (:service-generation disp) :ok? true :result {:ok idx}
                                                       :now-ms (+ now-ms 50) :current-epoch 500 :provider-privkey (:private prov-kp)})]
                                (recur st2 (rest remaining) (inc idx) (+ now-ms 100) (+ expected-spent 50)))

                              :admit-fail
                              (let [[st2 _] (pipeline/complete-execution
                                             st1 {:lease-id (:lease-id disp) :lease-generation (:lease-generation disp)
                                                  :service-generation (:service-generation disp) :ok? false
                                                  :error :plugin-step-limit :now-ms (+ now-ms 50) :current-epoch 500})]
                                (recur st2 (rest remaining) (inc idx) (+ now-ms 100) expected-spent))

                              :admit-expire-late
                              (let [[st2 _] (pipeline/tick-and-prune st1 {:now-ms (+ now-ms 70000) :current-epoch 500})
                                    [st3 fx3] (pipeline/complete-execution
                                               st2 {:lease-id (:lease-id disp) :lease-generation (:lease-generation disp)
                                                    :service-generation (:service-generation disp) :ok? true :result {:late true}
                                                    :now-ms (+ now-ms 70050) :current-epoch 500})]
                                (if (and (not (some #(= :fx/send (:fx/type %)) fx3))
                                         (some #(= :rpc-late-commit-dropped (:code %)) fx3))
                                  (recur st3 (rest remaining) (inc idx) (+ now-ms 70100) expected-spent)
                                  false))

                              :admit-cancel
                              (let [[st2 _] (pipeline/release-service-leases
                                             st1 "echo-calc" :plugin-cancelled-by-lifecycle (+ now-ms 50))]
                                (recur st2 (rest remaining) (inc idx) (+ now-ms 100) expected-spent)))))))))))

(defspec ^{:doc "Browser paid mutation never cached."}
  prop-browser-paid-mutation-never-cached 40
  (prop/for-all [t (gen/choose 1 100000)
                 dt (gen/choose 0 1000)]
                (let [origin "bitecho://auth/apps/gen.html"
                      cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                      [g1 _] (artifact-browser/transition-app-grants
                              (artifact-browser/init-app-grant-state)
                              {:type :grant :app-origin origin :cid cid :scope :mutation :now-ms t})
                      [g2 _] (artifact-browser/transition-app-grants
                              g1 {:type :grant :app-origin origin :cid cid :scope :paid-mutation :now-ms t})]
                  (false? (:granted? (artifact-browser/check-app-grant g2 origin cid :paid-mutation (+ t dt)))))))

(defspec ^{:doc "Native datalog burn credit conservation."}
  prop-native-datalog-burn-credit-conservation 30
  (let [prov-kp (crypto/generate-keypair)
        prov-pk (fressian/bytes->hex (:public prov-kp))
        caller-kp (crypto/generate-keypair)
        caller-pk (fressian/bytes->hex (:public caller-kp))]
    (prop/for-all [price (gen/choose 1 1000)
                   mode (gen/elements [:burn :escrow])
                   ok? gen/boolean]
                  (let [spec (gw/make-native-datalog-service-spec
                              {:price-ech price :settlement-mode mode
                               :recipient-principal (when (= :escrow mode) prov-pk) :advertise? true})
                        gw0 (init-dl-pipeline prov-pk spec)
                        q (pipeline/dry-run-quote-service gw0 {:service-id "core.datalog" :op :datalog-query :current-epoch 500})
                        payload {:where [[:e :a price]]}
                        req-id (str "gen-" price "-" (name mode))
                        ca (pipeline/sign-caller-auth (:private caller-kp)
                                                      {:channel-id "ch-gen" :holder caller-pk
                                                       :recipient-principal (when (= :escrow mode) prov-pk)
                                                       :settlement-mode mode :max-price-ech price :seq 1
                                                       :quote-hash (:quote-hash q) :req-id req-id
                                                       :payload-sha256 (registry/canonical-payload-sha256 payload)})
                        adm (env2-h/admit-dl-pipeline
                             gw0 {:sender caller-pk :req-id req-id :payload payload :current-epoch 500 :now-ms 1000
                                  :channel-id "ch-gen" :channel-cap (+ price 500) :channel-expiry-epoch 2000
                                  :faucet-dac? false
                                  :payment {:dac-id "ch-gen" :voucher-nonce "vn-gen" :max-price-ech price
                                            :quote-binding (:quote q) :caller-auth ca}})
                        comp (env2-h/complete-dl-pipeline
                              (:gateway adm)
                              {:lease-id (:lease-id adm) :lease-generation (:lease-generation adm)
                               :service-generation (:service-generation adm) :ok? ok?
                               :result (when ok? {:results [] :count 0})
                               :error (when-not ok? :datalog-query-failed)
                               :now-ms 1010 :current-epoch 500 :claim-deadline-epoch 1900
                               :provider-privkey (:private prov-kp)})]
                    (if ok?
                      (let [rcpt (:settlement-receipt comp)
                            min-burn (if (= :escrow mode) (quot (+ (* price 2500) 9999) 10000) price)]
                        (and (:ok? comp)
                             (= price (:actual-charge-ech rcpt))
                             (= price (+ (:burn-ech rcpt) (:provider-credit-ech rcpt)))
                             (>= (:burn-ech rcpt) min-burn)))
                      (and (false? (:ok? comp))
                           (empty? (get-in comp [:gateway :active-leases]))
                           (= 0 (long (get-in comp [:gateway :channel-hwm "ch-gen" :spent] 0)))))))))

;; =============================================================================
;; Pipeline Admission, Economics, WAL Replay & Hardening
;; =============================================================================

(deftest pipeline-admission-economics-and-hardening-test
  (testing "Free path, nil sender, deferred :transfer, dual-sig receipts, burn floor, HWM serialization & idempotency"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          other-hex (fressian/bytes->hex (:public (crypto/generate-keypair)))
          caller-kp (crypto/generate-keypair)
          caller-hex (fressian/bytes->hex (:public caller-kp))
          free-svc (make-test-service prov-hex {:service-id "free-calc" :price-ech 0 :settlement-mode :free :pricing-model :free})
          esc-svc (make-test-service prov-hex {:service-id "echo-calc" :price-ech 100 :settlement-mode :escrow})
          burn-svc (make-test-service prov-hex {:service-id "burn-calc" :price-ech 10 :settlement-mode :burn})
          st0 (-> (pipeline/init-pipeline-state {:provider-principal prov-hex :signing-configured? true :committed-ring-cap 8})
                  (pipeline/register-service free-svc) first
                  (pipeline/register-service esc-svc) first
                  (pipeline/register-service burn-svc) first)
          [_ fx-free] (pipeline/admit-call st0 {:sender caller-hex :service-id "free-calc" :op :plugin.free-calc/eval
                                                :req-id "free-1" :payload {:x 1} :current-epoch 100 :now-ms 1000} {})
          [_ fx-nil] (pipeline/admit-call st0 {:sender nil :service-id "free-calc" :op :plugin.free-calc/eval
                                               :req-id "nil-1" :payload {:x 1} :current-epoch 100 :now-ms 1000} {})
          [_ fx-tx] (pipeline/register-service st0 (make-test-service prov-hex {:service-id "tx-svc" :price-ech 50 :settlement-mode :transfer}))
          [_ fx-sub] (pipeline/register-service st0 (assoc esc-svc :service-id "sub-svc"
                                                           :split-policy {:burn-bps 2000 :operator-bps 8000 :subnet-bps 0}))
          [_ fx-bad-sp] (pipeline/register-service st0 {:service-id "free-bad-sp" :ops #{:eval} :pricing-model :flat
                                                        :price-ech 0 :settlement-mode :burn
                                                        :split-policy {:burn-bps 100 :operator-bps 9900 :subnet-bps 0}})
          ev (make-paid-admit-ev {:caller-kp caller-kp :svc esc-svc :op :plugin.echo-calc/eval
                                  :req-id "r-1" :payload {:a 2 :b 3} :channel-id "ch-1" :seq-n 1 :epoch 500 :now-ms 10000})
          diag-codes (fn [fx] (set (keep #(when (= :fx/diagnose (:fx/type %)) (:code %)) fx)))
          admit-diags (fn [st e] (diag-codes (second (pipeline/admit-call st e {}))))
          verify-r (fn [r] (pipeline/verify-settlement-receipt r {:provider-pubkey prov-hex}))]
      (is (and (some #(= :fx/exec (:fx/type %)) fx-free) (not (some #(= :wal-append-fsync (:op %)) fx-free))))
      (doseq [[codes exp] [[(diag-codes fx-nil) :rpc-unauthenticated-sender]
                           [(diag-codes fx-tx) :rpc-invalid-settlement-mode]
                           [(diag-codes fx-sub) :rpc-burn-floor-violated]
                           [(diag-codes fx-bad-sp) :rpc-burn-floor-violated]
                           [(admit-diags st0 (assoc ev :faucet-dac? true)) :rpc-faucet-escrow-forbidden]
                           [(admit-diags st0 (assoc ev :payload {:a 999 :b 3})) :rpc-caller-auth-invalid]
                           [(admit-diags st0 (assoc-in ev [:payment :quote-binding :descriptor-hash] "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")) :rpc-quote-binding-mismatch]
                           [(admit-diags st0 (assoc ev :current-epoch 999)) :rpc-quote-expired]
                           [(admit-diags st0 (assoc-in ev [:payment :dac-id] "ch-evil")) :rpc-channel-id-mismatch]]]
        (is (contains? codes exp)))
      (doseq [bad-v #?(:clj [99999999999999999999N "99999" -1] :cljs ["99999" -1])]
        (is (contains? (admit-diags st0 (assoc-in ev [:payment :quote-binding :quote-expires-epoch] bad-v)) :rpc-quote-binding-mismatch)))
      ;; Clean reserve -> concurrent HWM busy -> commit -> dual-sig receipt + idempotent retry + payload mismatch
      (let [{st1 :state wal-res :wal disp :exec} (admit-and-wal-reserve st0 ev)
            ev2 (make-paid-admit-ev {:caller-kp caller-kp :svc esc-svc :op :plugin.echo-calc/eval
                                     :req-id "r-2" :payload {:a 4} :channel-id "ch-1" :seq-n 2 :epoch 500 :now-ms 10005})
            {st2 :state send-fx :send} (complete-and-wal-commit
                                        st1 {:lease-id (:lease-id disp) :lease-generation (:lease-generation disp)
                                             :service-generation (:service-generation disp) :ok? true :result {:sum 5}
                                             :now-ms 10050 :current-epoch 500 :provider-privkey (:private prov-kp)})
            rcpt (:settlement-receipt send-fx)
            [st3 fx-retry] (pipeline/admit-call st2 ev {})
            cached (first (filter #(and (= :fx/send (:fx/type %)) (:idempotent-replay? %)) fx-retry))]
        (is (= [true :reserve false true 100 25 75 true false :provider-principal-mismatch
                :receipt-id-mismatch false {:sum 5} 100 true]
               [(some? disp) (get-in wal-res [:record :kind]) (pipeline/can-refund-escrow? st1 "ch-1" 500)
                (contains? (admit-diags st1 ev2) :rpc-hwm-channel-busy)
                (:actual-charge-ech rcpt) (:burn-ech rcpt) (:provider-credit-ech rcpt)
                (:ok? (verify-r rcpt)) (:ok? (verify-r (assoc-in rcpt [:caller-auth :sig] "0000")))
                (:error (verify-r (assoc rcpt :provider-principal other-hex)))
                (:error (verify-r (assoc rcpt :receipt-id "deadbeef")))
                (pipeline/can-refund-escrow? st2 "ch-1" 505) (:result cached)
                (get-in st3 [:channel-hwm "ch-1" :spent])
                (contains? (admit-diags st2 (assoc ev :payload {:a 42})) :rpc-idempotency-payload-mismatch)])))
      ;; Burn split tamper, duplicate in-flight seq, missing provider key & pinned escrow non-eviction
      (let [ev-b1 (make-paid-admit-ev {:caller-kp caller-kp :svc burn-svc :op :plugin.burn-calc/eval
                                       :req-id "dup-1" :payload {:a 1} :channel-id "ch-dup" :seq-n 7 :epoch 500 :now-ms 1000})
            ev-b2 (make-paid-admit-ev {:caller-kp caller-kp :svc burn-svc :op :plugin.burn-calc/eval
                                       :req-id "dup-2" :payload {:a 2} :channel-id "ch-dup" :seq-n 7 :epoch 500 :now-ms 1005})
            {stb1 :state dispb :exec} (admit-and-wal-reserve st0 ev-b1)
            {send-b :send} (complete-and-wal-commit stb1 {:lease-id (:lease-id dispb) :lease-generation (:lease-generation dispb)
                                                          :service-generation (:service-generation dispb) :ok? true :result {:ok 1}
                                                          :now-ms 1050 :current-epoch 500 :provider-privkey (:private prov-kp)})
            rcpt-b (:settlement-receipt send-b)]
        (is (= :invalid-burn-split (:error (pipeline/verify-settlement-receipt (assoc rcpt-b :burn-ech 0 :provider-credit-ech 10) {:provider-pubkey prov-hex}))))
        (is (contains? (diag-codes (second (pipeline/admit-call stb1 ev-b2 {}))) :rpc-voucher-replay))
        (is (contains? (diag-codes (second (pipeline/admit-call (assoc st0 :signing-configured? false) ev-b1 {}))) :rpc-missing-provider-key)))
      ;; MAX_SAFE_INTEGER receipt roundtrip
      (let [max-ech receipt/max-safe-integer
            whale-svc (make-test-service prov-hex {:service-id "whale-calc" :price-ech max-ech :settlement-mode :escrow})
            stw0 (first (pipeline/register-service st0 whale-svc))
            ev-w (make-paid-admit-ev {:caller-kp caller-kp :svc whale-svc :op :plugin.whale-calc/eval
                                      :req-id "whale-1" :payload {:big true} :channel-id "ch-whale"
                                      :seq-n 1 :epoch 500 :now-ms 1000 :locked-balance max-ech})
            {stw1 :state dw :exec} (admit-and-wal-reserve stw0 ev-w)
            {sw :send} (complete-and-wal-commit stw1 {:lease-id (:lease-id dw) :lease-generation (:lease-generation dw)
                                                      :service-generation (:service-generation dw) :ok? true :result {:ok true}
                                                      :now-ms 1050 :current-epoch 500 :provider-privkey (:private prov-kp)})
            rw (:settlement-receipt sw)]
        (is (= max-ech (:actual-charge-ech rw)))
        (is (= max-ech (+ (:burn-ech rw) (:provider-credit-ech rw))))
        (is (true? (:ok? (pipeline/verify-settlement-receipt rw {:provider-pubkey prov-hex}))))))))

(deftest wal-replay-compaction-and-pinned-escrow-test
  (testing "WAL replay boot-expires active leases, trims torn tail, halts on interior corruption/unknown kind, preserves :compaction-meta, auto-unpin & pinned escrow"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          svc-esc (make-test-service prov-hex {:service-id "echo-calc" :price-ech 50 :settlement-mode :escrow})
          svc-burn (make-test-service prov-hex {:service-id "burn-calc" :price-ech 10 :settlement-mode :burn})
          st0 (-> (pipeline/init-pipeline-state {:provider-principal prov-hex :signing-configured? true
                                                 :replay-window-epochs 10 :committed-ring-cap 8})
                  (pipeline/register-service svc-esc) first
                  (pipeline/register-service svc-burn) first)
          ev1 (make-paid-admit-ev {:caller-kp caller-kp :svc svc-esc :op :plugin.echo-calc/eval
                                   :req-id "w-1" :payload {:x 1} :channel-id "ch-w" :seq-n 1 :epoch 500 :now-ms 1000})
          {st1 :state wal1 :wal disp1 :exec} (admit-and-wal-reserve st0 ev1)
          {st2 :state wal2 :wal} (complete-and-wal-commit
                                  st1 {:lease-id (:lease-id disp1) :lease-generation (:lease-generation disp1)
                                       :service-generation (:service-generation disp1) :ok? true :result {:v 1}
                                       :now-ms 1050 :current-epoch 500 :claim-deadline-epoch 520 :provider-privkey (:private prov-kp)})
          ev2 (make-paid-admit-ev {:caller-kp caller-kp :svc svc-esc :op :plugin.echo-calc/eval
                                   :req-id "w-2" :payload {:x 2} :channel-id "ch-w" :seq-n 2 :epoch 500 :now-ms 2000})
          {wal3 :wal} (admit-and-wal-reserve st2 ev2)
          replayed (pipeline/replay-wal-lines {:provider-principal prov-hex :signing-configured? true}
                                              [(pr-str (:record wal1)) (pr-str (:record wal2)) (pr-str (:record wal3))
                                               "{:kind :reserve :truncated-torn-tail"]
                                              3000)
          bad-replay (pipeline/replay-wal-lines {:provider-principal prov-hex}
                                                [(pr-str (:record wal1)) "{:corrupt-interior-line" (pr-str (:record wal2))] 3000)
          unk-replay (pipeline/replay-wal-lines {:provider-principal prov-hex}
                                                ["{:kind :unknown-future-kind :x 1}" "{:kind :release :lease-id \"l1\"}"] 1000)
          meta-replay (pipeline/replay-wal-lines {:provider-principal prov-hex}
                                                 [(pr-str {:kind :compaction-meta :generation 7 :lease-seq 42})] 1000)
          [st-settled fx-settled] (pipeline/tick-and-prune st2 {:now-ms 2000 :current-epoch 535})
          wal-set (first (filter #(= :wal-append-fsync (:op %)) fx-settled))
          settled-replay (pipeline/replay-wal-lines {:provider-principal prov-hex :signing-configured? true}
                                                    [(pr-str (:record wal1)) (pr-str (:record wal2)) (pr-str (:record wal-set))]
                                                    2000)
          ;; Push 20 burn commits past committed-ring-cap=8 -> pinned escrow ch-w never evicted
          st-filled (reduce (fn [acc i]
                              (let [ev-i (make-paid-admit-ev {:caller-kp caller-kp :svc svc-burn :op :plugin.burn-calc/eval
                                                              :req-id (str "fill-" i) :payload {:i i}
                                                              :channel-id "ch-fill" :seq-n i :epoch 500 :now-ms (+ 2000 (* i 10))})
                                    {a1 :state d1 :exec} (admit-and-wal-reserve acc ev-i)
                                    {a2 :state} (complete-and-wal-commit
                                                 a1 {:lease-id (:lease-id d1) :lease-generation (:lease-generation d1)
                                                     :service-generation (:service-generation d1) :ok? true :result {:i i}
                                                     :now-ms (+ 2005 (* i 10)) :current-epoch 500 :provider-privkey (:private prov-kp)})]
                                a2))
                            st2 (range 1 21))
          rs (:state replayed)
          has-code? (fn [r c] (boolean (some #(= c (:code %)) (:diagnostics r))))]
      (is (= [false true 50 1 1 true true true true true 7 42 true true true true 50 200 false]
             [(:paid-admission-halted? rs) (empty? (:active-leases rs))
              (get-in rs [:channel-hwm "ch-w" :spent]) (get-in rs [:channel-hwm "ch-w" :seq])
              (count (:committed-receipts rs))
              (has-code? replayed :rpc-wal-torn-tail-trimmed)
              (has-code? replayed :rpc-reserve-boot-expired)
              (:paid-admission-halted? (:state bad-replay))
              (has-code? bad-replay :rpc-receipts-load-failed)
              (:paid-admission-halted? (:state unk-replay))
              (:generation (:state meta-replay)) (:lease-seq (:state meta-replay))
              (pipeline/can-refund-escrow? st-settled "ch-w" 505)
              (pipeline/can-refund-escrow? (:state settled-replay) "ch-w" 505)
              (pipeline/needs-wal-compaction? {:wal-record-count pipeline/default-wal-compaction-records} 0)
              (pipeline/needs-wal-compaction? {:wal-record-count 1} pipeline/default-wal-compaction-bytes)
              (get-in st-filled [:channel-hwm "ch-w" :spent])
              (get-in st-filled [:channel-hwm "ch-fill" :spent])
              (pipeline/can-refund-escrow? st-filled "ch-w" 505)])))))

;; =============================================================================
;; BPR1 Framing, Paid Plugin E2E, Reload/Rollback Overrides & Channel Meta
;; =============================================================================

(deftest bpr1-framing-paid-plugin-e2e-and-channel-meta-test
  (testing "BPR1 top-level :payment, :dac, and :settlement-receipt round-trip within wire cap with ML-DSA-65 sigs"
    (let [mldsa-sig-hex (apply str (repeat 6618 "a"))
          req-wire (peer-rpc/encode-peer-rpc-v2-bytes
                    {:bitecho/type :peer-rpc-req :req-id "paid-req-1" :op :plugin.echo-calc/eval :ts-ms 1797810000000
                     :payload {:a 10 :b 20}
                     :payment {:max-price-ech 50 :dac-id "ch-1" :voucher-nonce "n-1"
                               :caller-auth {:sig mldsa-sig-hex :seq 1}
                               :quote-binding {:schema :bitecho.rpc.quote/v1 :service-id "echo-calc" :max-price-ech 50}}
                     :dac {:dac-id "dac-1" :scopes ["capability-invoke" "plugin:echo-calc"]}})
          req-dec (peer-rpc/decode-peer-rpc-v2-bytes req-wire)
          res-wire (peer-rpc/encode-peer-rpc-v2-bytes
                    {:bitecho/type :peer-rpc-res :req-id "paid-req-1" :op :plugin.echo-calc/eval :ok? true :ts-ms 1797810000050
                     :result {:sum 30}
                     :settlement-receipt {:schema :bitecho.rpc.settlement-receipt/v1 :receipt-id "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                          :actual-charge-ech 50 :burn-ech 13 :provider-credit-ech 37
                                          :caller-auth {:sig mldsa-sig-hex :seq 1} :provider-sig mldsa-sig-hex}})
          res-dec (peer-rpc/decode-peer-rpc-v2-bytes res-wire)]
      (is (every? #(and (fressian/bytes? %) (<= (fressian/count-bytes %) peer-rpc/max-peer-rpc-wire-bytes)) [req-wire res-wire]))
      (is (= [{:a 10 :b 20} 50 "dac-1" 50]
             [(:payload req-dec) (get-in req-dec [:payment :max-price-ech]) (get-in req-dec [:dac :dac-id])
              (get-in res-dec [:settlement-receipt :actual-charge-ech])]))))

  (testing "Paid plugin billing, TTL cap, E2E SCI flow, cached-response release, JSON payment normalization & boot reload/rollback overrides"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-hex (fressian/bytes->hex (:public caller-kp))
          b1 (make-paid-bundle 1 50)
          b2 (make-paid-bundle 2 40)
          v-def (plugin-rpc/validate-plugin-manifest (:manifest-bytes b1)
                                                     {:expected-manifest-cid (:manifest-cid b1) :source-bytes (:source-bytes b1)
                                                      :expected-authority prov-hex :actual-authority prov-hex})
          v-paid (plugin-rpc/validate-plugin-manifest (:manifest-bytes b1)
                                                      {:expected-manifest-cid (:manifest-cid b1) :source-bytes (:source-bytes b1)
                                                       :expected-authority prov-hex :actual-authority prov-hex :allow-paid-billing? true})
          spec-clamped (plugin-rpc/resolve-plugin-service-spec v-paid {:price-ech 100 :settlement-mode :escrow
                                                                       :recipient-principal prov-hex :reserve-ttl-ms 200000})
          spec-no-recip (plugin-rpc/resolve-plugin-service-spec v-paid {})
          [_ fx-no-recip] (pipeline/register-service (pipeline/init-pipeline-state {}) spec-no-recip)
          svc-spec (plugin-rpc/resolve-plugin-service-spec v-paid {:settlement-mode :escrow :recipient-principal prov-hex})
          gw0 (first (pipeline/register-service (pipeline/init-pipeline-state {:provider-principal prov-hex :signing-configured? true}) svc-spec))
          [reg1 fx-inst] (plugin-rpc/transition-plugin-registry
                          (plugin-rpc/init-plugin-registry {:allow-paid-billing? true})
                          {:type :install-plugin :manifest-bytes (:manifest-bytes b1) :expected-manifest-cid (:manifest-cid b1)
                           :source-bytes (:source-bytes b1) :expected-authority prov-hex :actual-authority prov-hex
                           :operator-policy {:granted-capabilities #{:cap/none} :caller-policy {:required-subnet "bitecho.org/dev"}}
                           :pricing-override {:price-ech 75 :settlement-mode :escrow :recipient-principal prov-hex} :now-ms 1000})
          [reg2 fx-en] (plugin-rpc/transition-plugin-registry reg1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          ;; Full E2E paid plugin call -> SCI eval -> dual-sig receipt
          payload {:a 19 :b 23}
          q (hub-common/make-quote {:service-id "echo-calc" :op :plugin.echo-calc/eval :manifest-cid (:manifest-cid svc-spec)
                                    :descriptor-hash (:descriptor-hash svc-spec) :pricing-model :flat :max-price-ech 50
                                    :settlement-mode :escrow :recipient-principal prov-hex :quoted-epoch 500 :quote-expires-epoch 620})
          mk-auth (fn [ch req-id seq-n p]
                    (pipeline/sign-caller-auth (:private caller-kp)
                                               {:channel-id ch :holder caller-hex :recipient-principal prov-hex
                                                :settlement-mode :escrow :max-price-ech 50 :seq seq-n
                                                :quote-hash (hub-common/compute-quote-hash q) :req-id req-id
                                                :payload-sha256 (registry/canonical-payload-sha256 p)}))
          {gw1 :state disp :exec} (admit-and-wal-reserve
                                   gw0 {:sender caller-hex :service-id "echo-calc" :op :plugin.echo-calc/eval
                                        :req-id "e2e-1" :payload payload :current-epoch 500 :now-ms 2000
                                        :channel-id "ch-e2e" :channel-cap 1000 :channel-expiry-epoch 2000 :faucet-dac? false
                                        :payment {:max-price-ech 50 :quote-binding q :caller-auth (mk-auth "ch-e2e" "e2e-1" 1 payload)
                                                  :dac-id "ch-e2e" :voucher-nonce "n-1"}})
          [_ p-fx] (plugin-rpc/transition-plugin-registry
                    reg2 {:type :admit-invoke :sender caller-hex :member-subnets #{"bitecho.org/dev"}
                          :op :plugin.echo-calc/eval :req-id "e2e-1" :payload payload :now-ms 2001})
          exec-fx (first (filter #(= :execute-plugin-invoke (:op %)) p-fx))
          eval-res (sci-plugin/eval-plugin-invocation
                    {:source (:source-str b1) :handler-symbol "handle" :bounds (:bounds exec-fx)
                     :granted-capabilities #{:cap/none} :ctx {:caller caller-hex :op :plugin.echo-calc/eval} :payload (:payload exec-fx)})
          {gw2 :state send-fx :send} (complete-and-wal-commit
                                      gw1 {:lease-id (:lease-id disp) :lease-generation (:lease-generation disp)
                                           :service-generation (:service-generation disp) :ok? (:ok? eval-res) :result (:data eval-res)
                                           :now-ms 2050 :current-epoch 500 :claim-deadline-epoch 1900 :provider-privkey (:private prov-kp)})
          ;; Cached-response release immediately unblocks HWM channel
          {gwc1 :state dc1 :exec} (admit-and-wal-reserve
                                   gw0 {:sender caller-hex :service-id "echo-calc" :op :plugin.echo-calc/eval
                                        :req-id "r-m2-1" :payload {:a 1 :b 2} :current-epoch 500 :now-ms 1000
                                        :channel-id "ch-m2" :channel-cap 500 :channel-expiry-epoch 2000 :faucet-dac? false
                                        :payment {:dac-id "ch-m2" :voucher-nonce "vn-1" :max-price-ech 50 :quote-binding q
                                                  :caller-auth (mk-auth "ch-m2" "r-m2-1" 1 {:a 1 :b 2})}})
          [gwc2 _] (pipeline/complete-execution gwc1 {:lease-id (:lease-id dc1) :lease-generation (:lease-generation dc1)
                                                      :service-generation (:service-generation dc1) :ok? false
                                                      :error :plugin-cached-response :now-ms 1010 :current-epoch 500})
          [_ fx-m2-next] (pipeline/admit-call gwc2 {:sender caller-hex :service-id "echo-calc" :op :plugin.echo-calc/eval
                                                    :req-id "r-m2-2" :payload {:a 3 :b 4} :current-epoch 500 :now-ms 1020
                                                    :channel-id "ch-m2" :channel-cap 500 :channel-expiry-epoch 2000 :faucet-dac? false
                                                    :payment {:dac-id "ch-m2" :voucher-nonce "vn-2" :max-price-ech 50 :quote-binding q
                                                              :caller-auth (mk-auth "ch-m2" "r-m2-2" 2 {:a 3 :b 4})}} {})
          ;; String-keyed snake_case JSON payment normalization
          ca-json (mk-auth "ch-json" "r-json-1" 1 {:a 1 :b 2})
          json-pay {"dac_id" "ch-json" "voucher_nonce" "vn-json-1" "max_price_ech" 50
                    "quote_binding" {"schema" (:schema q) "service_id" "echo-calc" "op" "plugin.echo-calc/eval"
                                     "manifest_cid" (:manifest-cid svc-spec) "descriptor_hash" (:descriptor-hash svc-spec)
                                     "pricing_model" "flat" "max_price_ech" 50 "settlement_mode" "escrow"
                                     "recipient_principal" prov-hex "quoted_epoch" 500 "quote_expires_epoch" 620}
                    "caller_auth" {"schema" (:schema ca-json) "channel_id" "ch-json" "holder" caller-hex
                                   "recipient_principal" prov-hex "settlement_mode" "escrow" "max_price_ech" 50 "seq" 1
                                   "quote_hash" (:quote-hash ca-json) "req_id" "r-json-1"
                                   "payload_sha256" (:payload-sha256 ca-json) "sig" (:sig ca-json)}}
          [_ fx-json] (pipeline/admit-call gw0 {:sender caller-hex :service-id "echo-calc" :op :plugin.echo-calc/eval
                                                :req-id "r-json-1" :payload {:a 1 :b 2} :current-epoch 500 :now-ms 1000
                                                :channel-id "ch-json" :channel-cap 500 :channel-expiry-epoch 2000 :faucet-dac? false
                                                :payment json-pay} {})
          ;; Boot reload preserves operator pricing override; :burn rollback preserves nil recipient & :lkg-pricing-override
          pins2 (:pins (first (filter #(= :persist-plugin-pins (:op %)) fx-en)))
          blobs {(:manifest-cid b1) (:manifest-bytes b1) (:source-cid b1) (:source-bytes b1)}
          reloaded (plugin-rpc/reload-durable-pins {:allow-paid-billing? true} pins2 #(get blobs %) 2000)
          gw-reloaded (plugin-rpc/register-reloaded-plugins-in-gateway
                       (pipeline/init-pipeline-state {:provider-principal prov-hex :signing-configured? true :role :light-node})
                       (:registry reloaded))
          [reg-b1 _] (plugin-rpc/transition-plugin-registry
                      (plugin-rpc/init-plugin-registry {:allow-paid-billing? true})
                      {:type :install-plugin :manifest-bytes (:manifest-bytes b1) :expected-manifest-cid (:manifest-cid b1)
                       :source-bytes (:source-bytes b1) :expected-authority prov-hex :actual-authority prov-hex
                       :operator-policy {:granted-capabilities #{:cap/none} :caller-policy {:required-subnet "bitecho.org/dev"}}
                       :pricing-override {:price-ech 25 :settlement-mode :burn} :now-ms 1000})
          spec-b1 (plugin-rpc/resolve-plugin-service-spec (get-in reg-b1 [:plugins "echo-calc" :active]) {:price-ech 25 :settlement-mode :burn})
          gw-b1 (plugin-rpc/register-reloaded-plugins-in-gateway
                 (pipeline/init-pipeline-state {:provider-principal prov-hex :signing-configured? true :role :light-node}) reg-b1)
          [reg-b2 _] (plugin-rpc/transition-plugin-registry
                      reg-b1 {:type :install-plugin :manifest-bytes (:manifest-bytes b2) :expected-manifest-cid (:manifest-cid b2)
                              :source-bytes (:source-bytes b2) :expected-authority prov-hex :actual-authority prov-hex
                              :operator-policy {:granted-capabilities #{:cap/none} :caller-policy {:required-subnet "bitecho.org/dev"}}
                              :pricing-override {:price-ech 99 :settlement-mode :escrow :recipient-principal prov-hex} :now-ms 1005})
          [reg-b3 _] (plugin-rpc/transition-plugin-registry reg-b2 {:type :rollback-plugin :service-id "echo-calc" :now-ms 1010})]
      (is (= [:plugin-billing-not-wired 100 :escrow 90000 :rpc-missing-recipient-principal "echo-calc"
              true {:sum 42} [50 13 37] true 50 true true true 75 :escrow nil
              (:descriptor-hash spec-b1) {:price-ech 25 :settlement-mode :burn}]
             [(:error v-def) (:price-ech spec-clamped) (:settlement-mode spec-clamped) (:reserve-ttl-ms spec-clamped)
              (:code (first (filter #(= :fx/diagnose (:fx/type %)) fx-no-recip)))
              (:installed-service-id (first (filter #(= :persist-plugin-pins (:op %)) fx-inst)))
              (pipeline/lease-alive? gw1 (:lease-id disp) 2002)
              (:result send-fx)
              (mapv #(% (:settlement-receipt send-fx)) [:actual-charge-ech :burn-ech :provider-credit-ech])
              (:ok? (pipeline/verify-settlement-receipt (:settlement-receipt send-fx) {:provider-pubkey prov-hex}))
              (get-in gw2 [:channel-hwm "ch-e2e" :spent])
              (empty? (:active-leases gwc2))
              (boolean (some #(= :wal-append-fsync (:op %)) fx-m2-next))
              (boolean (some #(= :wal-append-fsync (:op %)) fx-json))
              (get-in gw-reloaded [:gateway :registry :services "echo-calc" :price-ech])
              (get-in gw-reloaded [:gateway :registry :services "echo-calc" :settlement-mode])
              (get-in gw-b1 [:gateway :registry :services "echo-calc" :recipient-principal])
              (get-in gw-b1 [:gateway :registry :services "echo-calc" :descriptor-hash])
              (get-in reg-b3 [:plugins "echo-calc" :pricing-override])]))))

  (testing "resolve-local-channel-meta: spend-dacs, faucet, escrow, holder match, revocation, refunded & 64/88-hex normalization"
    (let [raw64 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          spki88 (str "302a300506032b6570032100" raw64)
          core-st {:spend-dacs {"dac-paid" {:dac-id "dac-paid" :holder "aa11" :cap 500 :spent 120 :expiry-epoch 2500}
                                "dac-rev" {:dac-id "dac-rev" :holder "aa11" :cap 500 :revoked? true :expiry-epoch 2500}
                                "dac-rev2" {:dac-id "dac-rev2" :holder "aa11" :cap 500 :expiry-epoch 2500}}
                   :revoked-dacs #{"dac-rev2"}
                   :faucet-spend-dacs {"dac-faucet" {:dac-id "dac-faucet" :cap 120 :spend-dac {"cap" 120 "expiry_epoch" 1800}}}
                   :escrow-channels {"ch-escrow" {:locked-ech 900 :expiry-epoch 3000}
                                     "esc-1" {:holder "aa11" :locked-ech 800 :spent 100 :expiry-epoch 3000}
                                     "esc-live" {:holder raw64 :locked-ech 600 :expiry-epoch 3000}
                                     "esc-ref" {:holder raw64 :locked-ech 600 :refunded? true :expiry-epoch 3000}
                                     "esc-anon" {:locked-ech 600 :expiry-epoch 3000}}}
          cap (fn [id & [opts]] (:channel-cap (if opts (pipeline/resolve-local-channel-meta core-st id 500 opts)
                                                  (pipeline/resolve-local-channel-meta core-st id 500))))]
      (is (= [{:channel-id "dac-faucet" :channel-cap 120 :channel-expiry-epoch 1800 :faucet-dac? true}
              {:channel-id "ch-escrow" :channel-cap 900 :channel-expiry-epoch 3000 :faucet-dac? false}
              0 380 0 0 0 0 700 600 0 0]
             [(pipeline/resolve-local-channel-meta core-st "dac-faucet" 500)
              (pipeline/resolve-local-channel-meta core-st "ch-escrow" 500)
              (cap "ch-missing")
              (cap "dac-paid" {:sender "aa11" :settlement-mode :burn})
              (cap "dac-paid" {:sender "bb22" :settlement-mode :burn})
              (cap "dac-rev" {:sender "aa11" :settlement-mode :burn})
              (cap "dac-rev2" {:sender "aa11" :settlement-mode :burn})
              (cap "dac-paid" {:sender "aa11" :settlement-mode :escrow})
              (cap "esc-1" {:sender "aa11" :settlement-mode :escrow})
              (cap "esc-live" {:sender spki88 :settlement-mode :escrow})
              (cap "esc-ref" {:sender spki88 :settlement-mode :escrow})
              (cap "esc-anon" {:sender spki88 :settlement-mode :escrow :require-explicit-holder? true})])))))

;; =============================================================================
;; Capability Descriptors, Opt-In Advertise, Remote Quoting & Browser Scope
;; =============================================================================

(deftest capability-descriptors-quoting-and-browser-scope-test
  (testing ":capability/rpc-service pack/unpack, <= 192 KiB cap, malformed remote metadata skipping, and opt-in :advertise?"
    (is (contains? core-storage/supported-capability-types :capability/rpc-service))
    (is (= 196608 core-storage/max-capability-descriptor-bytes))
    (let [bob-kp (crypto/generate-keypair)
          bob-pk (fressian/bytes->hex (:public bob-kp))
          charlie-kp (crypto/generate-keypair)
          charlie-pk (fressian/bytes->hex (:public charlie-kp))
          good-svc {:service-id "remote-calc" :version 2 :manifest-cid "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                    :ops [:plugin.remote-calc/eval] :settlement-mode :escrow :recipient-principal bob-pk
                    :pricing-model :flat :price-ech 88 :reserve-ttl-ms 60000 :advertise? true}
          packed (core-storage/pack-capability-descriptor
                  {:privkey (:private bob-kp) :pubkey bob-pk :subnet-id "bitecho.org/dev"
                   :capability-id "rpc-services" :capability-type :capability/rpc-service
                   :price-echo 88 :burn-floor 22
                   :metadata {:schema :bitecho.rpc.services/v1
                              :rpc-services (into [good-svc]
                                                  [{:service-id "bad-ops" :version 1 :ops "not-a-vec" :price-ech 10}
                                                   {:service-id "empty-ops" :version 1 :ops [] :price-ech 10}
                                                   {:service-id "bad-ver" :version 0 :ops [:plugin.bad-ver/eval] :price-ech 10}
                                                   {:service-id "bad-dhash" :version 1 :ops [:plugin.bad-dhash/eval] :price-ech 10 :descriptor-hash "short"}
                                                   "not-a-map"])}
                   :seq 1})
          unpacked (core-storage/unpack-capability-descriptor {:blob (:blob packed) :pointer (:pointer packed) :expected-path (:path packed)})
          over-packed (core-storage/pack-capability-descriptor
                       {:privkey (:private bob-kp) :pubkey bob-pk :subnet-id "bitecho.org/dev"
                        :capability-id "rpc-services" :capability-type :capability/rpc-service
                        :metadata {:rpc-services [{:service-id "huge" :note (apply str (repeat 200000 "x"))}]} :seq 2})
          big-bytes (fressian/utf8->bytes (apply str (repeat 200000 "y")))
          unp-big (core-storage/unpack-capability-descriptor {:blob {:blob/cid (crypto/sha256-hex big-bytes) :blob/bytes big-bytes}
                                                              :pointer (:pointer packed)})
          core-st {:pubkey charlie-pk :subnet-id "bitecho.org/dev" :epoch 500 :finalized-epoch 500
                   :capabilities {["bitecho.org/dev" (:path packed)] (:pointer packed)}
                   :capability-blobs {(:cid packed) (:blob packed)}}
          resolved (hub-common/resolve-remote-rpc-services core-st {:peer bob-pk})
          ls-res (hub-dispatch/handle-command core-st {"cmd" "service" "subcommand" "list" "peer" bob-pk} nil)
          qt-res (hub-dispatch/handle-command core-st {"cmd" "service" "subcommand" "quote"
                                                       "peer" bob-pk "service_id" "remote-calc" "op" "plugin.remote-calc/eval"} nil)
          qt-wrong (hub-dispatch/handle-command core-st {"cmd" "service" "subcommand" "quote"
                                                         "peer" charlie-pk "service_id" "remote-calc" "op" "plugin.remote-calc/eval"} nil)
          remote-q (hub-common/dry-run-quote-remote-service core-st {:peer bob-pk :service-id "remote-calc" :op :plugin.remote-calc/eval
                                                                     :subnet-id "bitecho.org/dev" :current-epoch 500 :ttl-epochs 120})
          bob-spec (assoc good-svc :descriptor-hash (hub-common/compute-local-service-spec-hash good-svc))
          bob-gw0 (first (pipeline/register-service (pipeline/init-pipeline-state {:provider-principal bob-pk :signing-configured? true}) bob-spec))
          ca (pipeline/sign-caller-auth (:private charlie-kp)
                                        {:channel-id "ch-rem" :holder charlie-pk :recipient-principal bob-pk
                                         :settlement-mode :escrow :max-price-ech 88 :seq 1
                                         :quote-hash (:quote-hash remote-q) :req-id "req-rem-1"
                                         :payload-sha256 (registry/canonical-payload-sha256 {:x 7})})
          {exec-rem :exec} (admit-and-wal-reserve
                            bob-gw0 {:sender charlie-pk :service-id "remote-calc" :op :plugin.remote-calc/eval
                                     :req-id "req-rem-1" :payload {:x 7} :current-epoch 500 :now-ms 1000
                                     :channel-id "ch-rem" :channel-cap 500 :channel-expiry-epoch 2000 :faucet-dac? false
                                     :payment {:dac-id "ch-rem" :voucher-nonce "vn-1" :max-price-ech 88
                                               :quote-binding (:quote remote-q) :caller-auth ca}})
          ;; Private service hidden from default list and dry-run-quote-service unless :include-private? true
          priv-spec (let [s {:service-id "hidden-oracle" :version 1 :manifest-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                             :ops [:plugin.hidden-oracle/eval] :settlement-mode :burn :pricing-model :flat
                             :price-ech 42 :reserve-ttl-ms 60000 :advertise? false}]
                      (assoc s :descriptor-hash (hub-common/compute-local-service-spec-hash s)))
          [gw-priv _] (pipeline/register-service (pipeline/init-pipeline-state {}) priv-spec)
          ;; Plugin default :advertise? false & CLI parsing
          b (make-paid-bundle 1 50)
          [reg1 _] (plugin-rpc/transition-plugin-registry
                    (plugin-rpc/init-plugin-registry {:allow-paid-billing? true})
                    {:type :install-plugin :manifest-bytes (:manifest-bytes b) :expected-manifest-cid (:manifest-cid b)
                     :source-bytes (:source-bytes b) :expected-authority bob-pk :actual-authority bob-pk
                     :operator-policy {:granted-capabilities #{:cap/none} :caller-policy {:required-subnet "bitecho.org/dev"}}
                     :pricing-override {:price-ech 50 :settlement-mode :escrow :recipient-principal bob-pk} :now-ms 1000})
          [reg-priv _] (plugin-rpc/transition-plugin-registry reg1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          [reg-pub _] (plugin-rpc/transition-plugin-registry reg1 {:type :enable-plugin :service-id "echo-calc" :advertise? true :now-ms 1002})]
      (is (= [true true :capability/rpc-service
              :capability-descriptor-too-large :capability-descriptor-too-large :capability-descriptor-too-large
              ["remote-calc"] true 1 "remote-calc" true 88 (:descriptor-hash bob-spec)
              "rpc-service-not-registered" true true 0 1
              :rpc-service-not-registered 42 false true true false "list"
              ["quote" "echo-calc" "plugin.echo-calc/eval" bob-pk]]
             [(:ok? packed) (:ok? unpacked) (get-in unpacked [:capability :capability/type])
              (:error over-packed) (get-in over-packed [:diagnose :reason]) (:error unp-big)
              (mapv :service-id resolved) (hub-common/fx-reply ls-res "ok") (hub-common/fx-reply ls-res "count")
              (get-in (hub-common/fx-reply ls-res) ["services" 0 "service_id"]) (hub-common/fx-reply qt-res "ok")
              (get-in (hub-common/fx-reply qt-res) ["quote" "max_price_ech"]) (get-in (hub-common/fx-reply qt-res) ["quote" "descriptor_hash"])
              (hub-common/fx-reply qt-wrong "error") (:ok? remote-q) (some? exec-rem)
              (count (pipeline/list-registered-services gw-priv))
              (count (pipeline/list-registered-services gw-priv {:include-private? true}))
              (:error (pipeline/dry-run-quote-service gw-priv {:service-id "hidden-oracle" :op :plugin.hidden-oracle/eval :current-epoch 500}))
              (get-in (pipeline/dry-run-quote-service gw-priv {:service-id "hidden-oracle" :op :plugin.hidden-oracle/eval :current-epoch 500 :include-private? true}) [:quote :max-price-ech])
              (boolean (get-in reg-priv [:plugins "echo-calc" :advertise?]))
              (get-in reg-pub [:plugins "echo-calc" :advertise?])
              (get (cli/build-cmd-map "plugin" ["enable" "--name" "echo-calc" "--advertise"]) "advertise")
              (get (cli/build-cmd-map "plugin" ["enable" "--name" "echo-calc" "--no-advertise"]) "advertise")
              (get (cli/build-cmd-map "service" ["list"]) "subcommand")
              (mapv #(get (cli/build-cmd-map "service" ["quote" "--peer" bob-pk "--service" "echo-calc" "--op" "plugin.echo-calc/eval"]) %)
                    ["subcommand" "service_id" "op" "peer"])]))))

  (testing "Browser :paid-mutation scope isolation, strip-payment-fields & confirmation summary"
    (let [plugin-args {"cmd" "rpc"
                       "args" {"op" "plugin.echo-calc/eval"
                               "peer" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                               "payment" {"max_price_ech" 50 "settlement_mode" "escrow"
                                          "quote_binding" {"service_id" "echo-calc" "op" "plugin.echo-calc/eval"
                                                           "max_price_ech" 50 "settlement_mode" "escrow"
                                                           "recipient_principal" "echp1provider"}}}}
          stripped (artifact-browser/strip-payment-fields
                    {"cmd" "rpc" "all" true "payment" {"max_price_ech" 9999}
                     "args" {"op" "mealy/launch" "all" true "payment" {"max_price_ech" 10}}})
          cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          origin "bitecho://auth/apps/demo.html"
          [gs1 _] (artifact-browser/transition-app-grants (artifact-browser/init-app-grant-state)
                                                          {:type :grant :app-origin origin :cid cid :scope :mutation :now-ms 1000})
          [gs2 fx2] (artifact-browser/transition-app-grants gs1 {:type :grant :app-origin origin :cid cid :scope :paid-mutation :now-ms 1001})
          summary (artifact-browser/format-paid-mutation-confirm-summary plugin-args)]
      (is (= [:forbidden :paid-mutation :paid-mutation :sensitive-read :sensitive-read
              [nil nil nil nil] true {:granted? false :reason :paid-mutation-per-call-required}
              :paid-mutation-one-shot-approved
              {:service-id "echo-calc" :op "plugin.echo-calc/eval" :max-price-ech 50
               :recipient-principal "echp1provider" :settlement-mode "escrow"}]
             [(artifact-browser/classify-app-rpc-scope "tools/call" "bitecho_ctl" plugin-args)
              (artifact-browser/classify-app-rpc-scope "tools/call" "bitecho_ctl" plugin-args {:allowed-paid-plugin-ops #{"plugin.echo-calc/eval"}})
              (artifact-browser/classify-app-rpc-scope "tools/call" "bitecho_ctl" {"cmd" "rpc" "payment" {"max_price_ech" 9999} "args" {"op" "mealy/launch"}})
              (artifact-browser/classify-app-rpc-scope "tools/call" "bitecho_ctl" {"cmd" "service" "args" {"subcommand" "list"}})
              (artifact-browser/classify-app-rpc-scope "tools/call" "bitecho_ctl" {"cmd" "service" "args" {"subcommand" "quote"}})
              [(get stripped "payment") (get-in stripped ["args" "payment"]) (get stripped "all") (get-in stripped ["args" "all"])]
              (:granted? (artifact-browser/check-app-grant gs2 origin cid :mutation 2000))
              (select-keys (artifact-browser/check-app-grant gs2 origin cid :paid-mutation 2000) [:granted? :reason])
              (:reason (first fx2))
              (select-keys summary [:service-id :op :max-price-ech :recipient-principal :settlement-mode])])))))

;; =============================================================================
;; Native `:datalog-query` Mode B Parity & JVM HTTP Integration
;; =============================================================================

(deftest native-datalog-query-mode-b-parity-test
  (testing "Native :datalog-query Mode B (100 ECH/read) idempotency & transport-invariant P2P/HTTP parity"
    (let [prov-kp (crypto/generate-keypair)
          prov-pk (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-pk (fressian/bytes->hex (:public caller-kp))
          spec (gw/make-native-datalog-service-spec {:advertise? true})
          gw0 (init-dl-pipeline prov-pk spec)
          q (pipeline/dry-run-quote-service gw0 {:service-id "core.datalog" :op :datalog-query :current-epoch 500})
          mk-pay (fn [ch req-id seq-n payload]
                   (let [ca (pipeline/sign-caller-auth (:private caller-kp)
                                                       {:channel-id ch :holder caller-pk :recipient-principal nil
                                                        :settlement-mode :burn :max-price-ech 100 :seq seq-n
                                                        :quote-hash (:quote-hash q) :req-id req-id
                                                        :payload-sha256 (registry/canonical-payload-sha256 payload)})]
                     {:dac-id ch :voucher-nonce (str "vn-" seq-n) :max-price-ech 100 :quote-binding (:quote q) :caller-auth ca}))
          p1 {:where '[[:e :a :v]] :subnet-id "devnet.bitecho.org"}
          adm1 (env2-h/admit-dl-pipeline gw0 {:sender caller-pk :req-id "dl-req-1" :payload p1 :current-epoch 500 :now-ms 1000
                                              :channel-id "dac-dl-1" :channel-cap 500 :channel-expiry-epoch 2000 :faucet-dac? true
                                              :payment (mk-pay "dac-dl-1" "dl-req-1" 1 p1)})
          comp1 (env2-h/complete-dl-pipeline (:gateway adm1) {:lease-id (:lease-id adm1) :lease-generation (:lease-generation adm1)
                                                              :service-generation (:service-generation adm1) :ok? true
                                                              :result {:results [[1 :p "v"]] :count 1 :total-count 1 :truncated? false}
                                                              :fuel-used 12 :now-ms 1010 :current-epoch 500 :claim-deadline-epoch 1900
                                                              :provider-privkey (:private prov-kp)})
          retry1 (env2-h/admit-dl-pipeline (:gateway comp1) {:sender caller-pk :req-id "dl-req-1" :payload p1 :current-epoch 500 :now-ms 1020
                                                             :channel-id "dac-dl-1" :channel-cap 500 :channel-expiry-epoch 2000 :faucet-dac? true
                                                             :payment (mk-pay "dac-dl-1" "dl-req-1" 1 p1)})
          rcpt (:settlement-receipt comp1)
          ;; Transport-invariant dispatch across :wire & :http
          gw-atom (atom gw0)
          handler (fn [payload auth-ctx]
                    (let [adm-cell (volatile! nil)]
                      (swap! gw-atom (fn [g]
                                       (let [r (env2-h/admit-dl-pipeline
                                                g {:sender (:sender auth-ctx) :req-id (:req-id auth-ctx) :payload payload
                                                   :current-epoch 500 :now-ms 1000 :channel-id "dac-tr" :channel-cap 500
                                                   :channel-expiry-epoch 2000 :faucet-dac? true :payment (:payment auth-ctx)})]
                                         (vreset! adm-cell r) (:gateway r))))
                      (let [adm @adm-cell]
                        (if-not (:ok? adm)
                          {:ok? false :error (:error adm)}
                          (let [comp-cell (volatile! nil)]
                            (swap! gw-atom (fn [g]
                                             (let [c (env2-h/complete-dl-pipeline
                                                      g {:lease-id (:lease-id adm) :lease-generation (:lease-generation adm)
                                                         :service-generation (:service-generation adm) :ok? true
                                                         :result {:results [[1 :a :v]] :count 1} :now-ms 1010 :current-epoch 500
                                                         :claim-deadline-epoch 1900 :provider-privkey (:private prov-kp)})]
                                               (vreset! comp-cell c) (:gateway c))))
                            {:ok? true :data {:results [[1 :a :v]] :count 1} :settlement-receipt (:settlement-receipt @comp-cell)})))))
          ctx {:paid-reads-enabled? true :require-verified-sender? true :gateway-paid-ops #{:datalog-query}
               :verified-sender caller-pk :handlers {:datalog-query handler}}
          mk-tr (fn [rid sn] {:type :rpc-req :req-id rid :op :datalog-query :payload {:where [[:e :a sn]]}
                              :payment (mk-pay "dac-tr" rid sn {:where [[:e :a sn]]})})
          wire-res (transport-rpc/dispatch-rpc-request :wire (mk-tr "tr-wire-1" 1) ctx)
          http-res (transport-rpc/dispatch-rpc-request :http (mk-tr "tr-http-2" 2) ctx)
          no-sender (transport-rpc/dispatch-rpc-request :http (mk-tr "tr-unauth-3" 3) (dissoc ctx :verified-sender))]
      (is (= ["core.datalog" [:datalog-query] 100 :burn 100 100 0 :datalog-query true true rcpt 100 true true 100 100 true :rpc-unverified-sender]
             [(:service-id spec) (:ops spec) (:price-ech spec) (:settlement-mode spec)
              (:actual-charge-ech rcpt) (:burn-ech rcpt) (:provider-credit-ech rcpt) (:op rcpt)
              (:ok? (pipeline/verify-settlement-receipt rcpt {:provider-pubkey prov-pk}))
              (:cached? retry1) (:settlement-receipt retry1)
              (get-in (:gateway comp1) [:channel-hwm "dac-dl-1" :spent])
              (:ok? wire-res) (:ok? http-res)
              (get-in wire-res [:settlement-receipt :actual-charge-ech])
              (get-in http-res [:settlement-receipt :actual-charge-ech])
              (some? (get (transport-rpc/rpc-res->json-map http-res) "settlement_receipt"))
              (:error no-sender)])))))

#?(:clj
   (deftest live-build-jvm-rpc-ctx-integration-test
     (testing "build-jvm-rpc-ctx uses config :current-epoch, fires WAL hook, maps expired quote to HTTP 402, and drops late commit"
       (let [prov-kp (crypto/generate-keypair)
             prov-pk (fressian/bytes->hex (:public prov-kp))
             caller-kp (crypto/generate-keypair)
             caller-pk (fressian/bytes->hex (:public caller-kp))
             spec (gw/make-native-datalog-service-spec {:advertise? true})
             gw-atom (atom (init-dl-pipeline prov-pk spec))
             wal-log (atom [])
             subnet-atom (atom {:spend-dacs {"dac-live" {:dac-id "dac-live" :holder caller-pk :cap 500 :expiry-epoch 2000}}
                                :data {:mode-b-datoms [[1 :p "hello"]]}})
             rpc-ctx (http/build-jvm-rpc-ctx
                      (atom {}) {:subnet-atom subnet-atom}
                      {:paid-reads-enabled? true :current-epoch 500 :subnet-id "devnet.bitecho.org"
                       :service-gateway-atom gw-atom :service-gateway-sign-fn #(crypto/sign (:private prov-kp) %)
                       :service-gateway-wal-fn #(swap! wal-log into %)})
             q-500 (pipeline/dry-run-quote-service @gw-atom {:service-id "core.datalog" :op :datalog-query :current-epoch 500})
             q-exp (hub-common/make-quote {:service-id "core.datalog" :op :datalog-query :manifest-cid nil
                                           :descriptor-hash (:descriptor-hash spec) :pricing-model :flat
                                           :max-price-ech 100 :settlement-mode :burn :recipient-principal nil
                                           :quoted-epoch 0 :quote-expires-epoch 1})
             query-p {:datalog {:where '[[:e :p :v]]}}
             mk-req (fn [req-id seq-n q-map]
                      {:type :rpc-req :req-id req-id :op :datalog-query :payload query-p
                       :payment {:dac-id "dac-live" :voucher-nonce (str "vn-" seq-n) :max-price-ech 100
                                 :quote-binding q-map
                                 :caller-auth (pipeline/sign-caller-auth (:private caller-kp)
                                                                         {:channel-id "dac-live" :holder caller-pk :recipient-principal nil
                                                                          :settlement-mode :burn :max-price-ech 100 :seq seq-n
                                                                          :quote-hash (hub-common/compute-quote-hash q-map) :req-id req-id
                                                                          :payload-sha256 (registry/canonical-payload-sha256 query-p)})}})
             ok-res (transport-rpc/dispatch-rpc-request :http (mk-req "live-1" 1 (:quote q-500))
                                                        (assoc rpc-ctx :verified-sender caller-pk :now-ms 1000))
             exp-http (transport-rpc/try-dispatch-relay-rpc-envelope
                       (env2-h/wrap-v2 (mk-req "live-exp" 2 q-exp) caller-pk (:private caller-kp)) rpc-ctx)
             late-res (transport-rpc/dispatch-rpc-request :http (mk-req "live-late" 3 (:quote q-500))
                                                          (assoc rpc-ctx :verified-sender caller-pk :now-ms 1000 :complete-now-ms 90000))]
         (is (and (true? (:ok? ok-res)) (= 500 (get-in ok-res [:settlement-receipt :epoch]))
                  (= 100 (get-in ok-res [:settlement-receipt :actual-charge-ech]))))
         (is (some #(= :wal-append-fsync (:op %)) @wal-log))
         (is (and (false? (get-in exp-http [:rpc-res :ok?]))
                  (= :rpc-quote-expired (get-in exp-http [:rpc-res :error]))
                  (= 402 (:status exp-http))))
         (is (and (false? (:ok? late-res)) (= :rpc-late-commit-dropped (:error late-res))
                  (nil? (:settlement-receipt late-res))))))))

(defspec ^{:fast true
           :doc "BIP-073 §4.5: build-rpc-service-capability-metadata projects only :advertise? true services sorted by :service-id."}
  prop-build-rpc-service-capability-metadata-projects-advertised 30
  (prop/for-all [s1 (gen/not-empty gen/string-alphanumeric)
                 s2 (gen/not-empty gen/string-alphanumeric)]
                (let [a (str "a-" s1)
                      b (str "b-" s2)
                      res (pipeline/build-rpc-service-capability-metadata
                           [{:service-id b :advertise? true :manifest-cid "cid-b"}
                            {:service-id "hidden" :advertise? false}
                            {:service-id a :advertise? true :recipient-principal "pk-a"}])]
                  (and (= :bitecho.rpc.services/v1 (:schema res))
                       (= [a b] (mapv :service-id (:rpc-services res)))
                       (= "pk-a" (:recipient-principal (first (:rpc-services res))))
                       (= "cid-b" (:manifest-cid (second (:rpc-services res))))))))
