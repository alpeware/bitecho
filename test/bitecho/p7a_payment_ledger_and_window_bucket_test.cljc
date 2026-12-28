(ns bitecho.p7a-payment-ledger-and-window-bucket-test
  "Slice P7-A (`Unified Payment-Ledger Authority + Window/Bucket Migration`) Strict TDD Suite:
   1. Unified `[:payment-ledger]` state map (`{:voucher ... :gateway ... :seq-window ...}`)
      conservation (`st_spent + st_reserved + max(core_spent, gw_spent) + gw_reserved <= cap`)
      across arbitrary interleaved storage-RPC + gateway reserve/commit/release sequences.
   2. Strictly monotonic `:seq` HWM via `bitecho.util.window/check-and-record-seq`
      (`:accept-out-of-order? false`), rejecting replays and regressions fail-closed.
   3. `bitecho.transport.peer-rpc` replay dedup & token-bucket rate limiting migrated onto
      `bitecho.util.window` + `bitecho.util.bucket`, immune to extreme peer clock skew (±1000s).
   4. Static JVM ratchets:
      - `src/` `(atom ...)` count <= 109 (< 110),
      - >0 production callers in `src/` for BOTH `bitecho.util.window` and `bitecho.util.bucket`
        (excluding `src/bitecho/rpc/pipeline.cljc`),
      - Zero `(locking voucher-atom ...)` and zero `:make-atom-fn atom` in `src/bitecho/shell/http.clj`."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.test.check.clojure-test :refer [#?(:clj defspec)]
             #?@(:cljs [:refer-macros [defspec]])]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- utf8-bytes
  [^String s]
  #?(:clj (.getBytes s "UTF-8")
     :cljs (.encode (js/TextEncoder.) s)))

(defn- make-test-kp
  [seed-str]
  (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (utf8-bytes seed-str)))]
    {:priv (:private kp)
     :pub (basalt/bytes->hex (:public kp))}))

(defn- make-signed-spend-dac
  [issuer-kp holder-pub dac-id cap expiry-epoch]
  (spend-dac/issue-spend-dac
   (:pub issuer-kp)
   (:priv issuer-kp)
   {:dac-id dac-id
    :holder holder-pub
    :cap (long cap)
    :issued-epoch 1
    :expiry-epoch (long expiry-epoch)
    :allowed-ops #{:blob-put :blob-put-chunk :blob-get-chunk :pointer-put :datalog-query}}))

(defn- make-gw-state
  [prov-pub]
  (first
   (gw/transition-gateway
    (gw/init-gateway-state {:provider-principal prov-pub
                            :signing-configured? true})
    {:type :register-service
     :service (assoc (gw/make-native-datalog-service-spec
                      {:recipient-principal prov-pub
                       :settlement-mode :burn
                       :price-ech 1})
                     :pricing-model :fuel-ceiling)})))

;; =============================================================================
;; 1. Unified `[:payment-ledger]` Conservation Across Interleaved Ops
;; =============================================================================

(def ^:private gen-ledger-cmd
  (gen/one-of
   [(gen/fmap (fn [amt] {:cmd :storage-reserve :amount amt}) (gen/choose 1 35))
    (gen/return {:cmd :storage-commit-oldest})
    (gen/return {:cmd :storage-release-oldest})
    (gen/fmap (fn [[amt ok?]] {:cmd :gw-call :amount amt :ok? ok?})
              (gen/tuple (gen/choose 1 35) gen/boolean))]))

(defspec ^{:fast true
           :doc "Unified [:payment-ledger] preserves exact algebraic conservation st_spent + st_reserved + max(core_spent, gw_spent) + gw_reserved <= cap across interleaved storage & gateway ops."}
  prop-unified-payment-ledger-conservation 40
  (let [issuer (make-test-kp "p7a-issuer")
        caller (make-test-kp "p7a-caller")
        prov (make-test-kp "p7a-prov")
        dac-id "dac-p7a-unified-1"
        gw0 (make-gw-state (:pub prov))
        svc (get-in gw0 [:services gw/native-datalog-service-id])]
    (prop/for-all [raw-cap (gen/choose 20 150)
                   core-frac (gen/choose 0 40)
                   cmds (gen/vector gen-ledger-cmd 1 20)]
                  (let [core-spent (quot (* raw-cap core-frac) 100)
                        dac (make-signed-spend-dac issuer (:pub caller) dac-id raw-cap 500)
                        subnet-st {:epoch 10
                                   :spend-dacs {dac-id {:dac-id dac-id
                                                        :holder (:pub caller)
                                                        :cap raw-cap
                                                        :spent core-spent
                                                        :expiry-epoch 500}}}
                        v-opts {:current-epoch 10
                                :trusted-dac-anchors #{(:pub issuer)}
                                :revoked-dacs #{}}
                        init {:ledger (server-ctx/init-payment-ledger nil gw0)
                              :pending []
                              :next-seq 1
                              :ok? true}
                        final
                        (reduce
                         (fn [{:keys [ledger pending next-seq ok?] :as acc} c]
                           (if-not ok?
                             acc
                             (let [inv-ok? (fn [l]
                                             (let [used (server-ctx/payment-ledger-used l dac-id core-spent)]
                                               (and (<= used raw-cap)
                                                    (>= used core-spent))))]
                               (case (:cmd c)
                                 :storage-reserve
                                 (let [v (assoc dac :seq next-seq :nonce (str "st-" next-seq))
                                       [l1 r1] (server-ctx/step-payment-ledger
                                                ledger
                                                {:op :reserve-storage
                                                 :req {:op :blob-put
                                                       :voucher v
                                                       :req-id (str "st-req-" next-seq)
                                                       :charge-amount (:amount c)
                                                       :core-spent core-spent
                                                       :verified-sender (:pub caller)
                                                       :require-verified-sender? true}
                                                 :opts v-opts})]
                                   (assoc acc
                                          :ledger l1
                                          :pending (if (:ok? r1) (conj pending (:reserve-id r1)) pending)
                                          :next-seq (inc next-seq)
                                          :ok? (inv-ok? l1)))

                                 :storage-commit-oldest
                                 (if (empty? pending)
                                   acc
                                   (let [rid (first pending)
                                         [l1 r1] (server-ctx/step-payment-ledger
                                                  ledger
                                                  {:op :commit-storage
                                                   :reserve-id rid
                                                   :opts v-opts})]
                                     (assoc acc
                                            :ledger l1
                                            :pending (vec (rest pending))
                                            :ok? (and (:ok? r1) (inv-ok? l1)))))

                                 :storage-release-oldest
                                 (if (empty? pending)
                                   acc
                                   (let [rid (first pending)
                                         [l1 r1] (server-ctx/step-payment-ledger
                                                  ledger
                                                  {:op :release-storage
                                                   :reserve-id rid})]
                                     (assoc acc
                                            :ledger l1
                                            :pending (vec (rest pending))
                                            :ok? (and (:ok? r1) (inv-ok? l1)))))

                                 :gw-call
                                 (let [amt (long (:amount c))
                                       req-id (str "gw-req-" next-seq)
                                       payload {:where '[[:e :a :v]] :subnet-id "global"}
                                       q {:service-id gw/native-datalog-service-id
                                          :op :datalog-query
                                          :manifest-cid (:manifest-cid svc)
                                          :descriptor-hash (:descriptor-hash svc)
                                          :settlement-mode :burn
                                          :recipient-principal (:pub prov)
                                          :pricing-model :fuel-ceiling
                                          :max-price-ech amt
                                          :quoted-epoch 10
                                          :quote-expires-epoch 50}
                                       qh (gw/compute-quote-hash q)
                                       ca (gw/sign-caller-auth
                                           (:priv caller)
                                           {:channel-id dac-id
                                            :holder (:pub caller)
                                            :recipient-principal (:pub prov)
                                            :settlement-mode :burn
                                            :max-price-ech amt
                                            :seq next-seq
                                            :quote-hash qh
                                            :req-id req-id
                                            :payload-sha256 (gw/canonical-payload-sha256 payload)})
                                       norm-pm {:dac-id dac-id
                                                :voucher-nonce (str "gw-n-" next-seq)
                                                :max-price-ech amt
                                                :quote-binding q
                                                :caller-auth ca}
                                       [l1 adm] (server-ctx/step-payment-ledger
                                                 ledger
                                                 {:op :admit-gateway
                                                  :subnet-st subnet-st
                                                  :cur-ep 10
                                                  :now-ms (+ 1000 next-seq)
                                                  :sender (:pub caller)
                                                  :req-id req-id
                                                  :payload payload
                                                  :norm-pm norm-pm
                                                  :ch-id dac-id
                                                  :config {}})]
                                   (if-not (:ok? adm)
                                     (assoc acc :ledger l1 :next-seq (inc next-seq) :ok? (inv-ok? l1))
                                     (let [mid-ok? (inv-ok? l1)
                                           [l2 _comp] (server-ctx/step-payment-ledger
                                                       l1
                                                       {:op :complete-gateway
                                                        :req {:lease-id (:lease-id adm)
                                                              :generation (:generation adm)
                                                              :ok? (:ok? c)
                                                              :result (when (:ok? c) {:results []})
                                                              :error (when-not (:ok? c) :sim-fail)
                                                              :fuel-used (if (:ok? c) (:amount c) 0)
                                                              :now-ms (+ 1001 next-seq)
                                                              :current-epoch 10
                                                              :claim-deadline-epoch 499}})]
                                       (assoc acc
                                              :ledger l2
                                              :next-seq (inc next-seq)
                                              :ok? (and mid-ok? (inv-ok? l2))))))))))
                         init
                         cmds)]
                    (:ok? final)))))

;; =============================================================================
;; 2. Strictly Monotonic `:seq` HWM via `bitecho.util.window`
;; =============================================================================

(defspec ^{:fast true
           :doc "Payment-ledger :seq HWM via util.window/check-and-record-seq strictly accepts seq > hwm and rejects replays/regressions fail-closed."}
  prop-payment-ledger-seq-window-strict-monotonic 50
  (prop/for-all [deltas (gen/vector (gen/choose -5 50) 1 30)]
                (let [dac-id "dac-seq-mono-1"
                      init {:ledger (server-ctx/init-payment-ledger)
                            :hwm 0
                            :ok? true}
                      final
                      (reduce
                       (fn [{:keys [ledger hwm ok?] :as acc} d]
                         (if-not ok?
                           acc
                           (let [cand (+ hwm d)
                                 [l' res] (server-ctx/check-and-record-payment-seq ledger dac-id cand)
                                 new-hwm (server-ctx/payment-ledger-seq-hwm l' dac-id)]
                             (if (and (pos? cand) (> cand hwm))
                               (assoc acc
                                      :ledger l'
                                      :hwm cand
                                      :ok? (and (true? (:ok? res))
                                                (= cand new-hwm)))
                               (assoc acc
                                      :ledger l'
                                      :ok? (and (false? (:ok? res))
                                                (= hwm new-hwm)
                                                (some #(= :fx/diagnose (:fx/type %)) (:effects res))))))))
                       init
                       deltas)]
                  (:ok? final))))

;; =============================================================================
;; 3. `peer_rpc` Window + Bucket Migration & Extreme Clock-Skew Immunity
;; =============================================================================

(defspec ^{:fast true
           :doc "peer_rpc on util.window + util.bucket is immune to ±1000s peer clock skew, rejects replays within TTL, and enforces bounded per-peer token-bucket rate limits."}
  prop-peer-rpc-window-bucket-skew-immunity-and-rate-limit 40
  (prop/for-all [local-ep (gen/choose 100 50000)
                 ep-delta (gen/choose -10 10)
                 skew-ms (gen/choose -1000000 1000000)
                 max-pm (gen/choose 1 5)]
                (let [peer-pk (apply str (repeat 64 "a"))
                      now-ms 1800000000000
                      st0 (peer-rpc/init-peer-rpc-server-state
                           {:policy {:peers {peer-pk {:allow #{:peer-diag}
                                                      :sci-tier :readonly
                                                      :rate-limit {:max-per-min max-pm}}}}
                            :max-epoch-skew 30
                            :max-seen-req-ids 64
                            :max-rate-peers 16})
                      make-ev (fn [rid t]
                                {:type :admit-req
                                 :req-id rid
                                 :authenticated-sender peer-pk
                                 :op :peer-diag
                                 :current-epoch local-ep
                                 :req-epoch (+ local-ep ep-delta)
                                 :now-ms t
                                 :req-ts-ms (+ t skew-ms)})
                      ;; 1. Admit `max-pm` distinct fresh requests at `now-ms` under ±1000s peer clock skew
                      [st-burst all-ok?]
                      (reduce
                       (fn [[s ok?] i]
                         (let [[s' fx] (peer-rpc/reduce-peer-rpc-server s (make-ev (str "r-" i) now-ms))]
                           [s' (and ok? (= :execute-peer-rpc (:effect (first fx))))]))
                       [st0 true]
                       (range max-pm))
                      ;; 2. Replay of "r-0" must be rejected by util.window with :peer-rpc-replay-detected
                      [_ fx-rep] (peer-rpc/reduce-peer-rpc-server st-burst (make-ev "r-0" now-ms))
                      ;; 3. Fresh request exceeding burst at same now-ms must be rejected by util.bucket with :peer-rpc-rate-limited
                      [_ fx-rl] (peer-rpc/reduce-peer-rpc-server st-burst (make-ev "r-over" now-ms))
                      ;; 4. After 60,000ms receiver-local refill, fresh request is admitted again
                      [st-refill fx-after] (peer-rpc/reduce-peer-rpc-server st-burst (make-ev "r-after" (+ now-ms 60000)))]
                  (and all-ok?
                       (= 0 (get-in st-burst [:diagnostics :peer-rpc-wallclock-fallback]))
                       (= :peer-rpc-replay-detected (:reason (first fx-rep)))
                       (= :peer-rpc-rate-limited (:reason (first fx-rl)))
                       (= :execute-peer-rpc (:effect (first fx-after)))
                       (= 0 (get-in st-refill [:diagnostics :peer-rpc-wallclock-fallback]))
                       (<= (count (get-in st-refill [:seen-window :seen-map])) 64)
                       (<= (count (get-in st-refill [:rate-bucket :tokens])) 16)))))

(deftest p7a-unified-payment-ledger-cross-stack-seq-replay-test
  (testing "Storage commit advances shared :seq-window HWM and blocks subsequent gateway seq replay"
    (let [issuer (make-test-kp "p7a-x-issuer")
          caller (make-test-kp "p7a-x-caller")
          prov (make-test-kp "p7a-x-prov")
          dac-id "dac-p7a-xseq-1"
          dac (make-signed-spend-dac issuer (:pub caller) dac-id 100 500)
          gw0 (make-gw-state (:pub prov))
          svc (get-in gw0 [:services gw/native-datalog-service-id])
          v-opts {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revoked-dacs #{}}
          l0 (server-ctx/init-payment-ledger nil gw0)
          [l1 r1] (server-ctx/step-payment-ledger
                   l0 {:op :reserve-and-commit-storage
                       :req {:op :blob-put
                             :voucher (assoc dac :seq 5 :nonce "st-5")
                             :req-id "st-req-5"
                             :charge-amount 20
                             :core-spent 0
                             :verified-sender (:pub caller)
                             :require-verified-sender? true}
                       :opts v-opts})
          payload {:where '[[:e :a :v]] :subnet-id "global"}
          q {:service-id gw/native-datalog-service-id
             :op :datalog-query
             :manifest-cid (:manifest-cid svc)
             :descriptor-hash (:descriptor-hash svc)
             :settlement-mode :burn
             :recipient-principal (:pub prov)
             :pricing-model :fuel-ceiling
             :max-price-ech 10
             :quoted-epoch 10
             :quote-expires-epoch 50}
          ca (gw/sign-caller-auth (:priv caller)
                                  {:channel-id dac-id
                                   :holder (:pub caller)
                                   :recipient-principal (:pub prov)
                                   :settlement-mode :burn
                                   :max-price-ech 10
                                   :seq 5
                                   :quote-hash (gw/compute-quote-hash q)
                                   :req-id "gw-replay-5"
                                   :payload-sha256 (gw/canonical-payload-sha256 payload)})
          [_ adm] (server-ctx/step-payment-ledger
                   l1 {:op :admit-gateway
                       :subnet-st {:epoch 10 :spend-dacs {dac-id {:dac-id dac-id :holder (:pub caller) :cap 100 :spent 0 :expiry-epoch 500}}}
                       :cur-ep 10
                       :now-ms 5000
                       :sender (:pub caller)
                       :req-id "gw-replay-5"
                       :payload payload
                       :norm-pm {:dac-id dac-id :voucher-nonce "gw-n-5" :max-price-ech 10 :quote-binding q :caller-auth ca}
                       :ch-id dac-id
                       :config {}})]
      (is (true? (:ok? r1)))
      (is (= 5 (server-ctx/payment-ledger-seq-hwm l1 dac-id)))
      (is (false? (:ok? adm)))
      (is (= :rpc-voucher-replay (:error adm))))))

;; =============================================================================
;; 4. Static JVM Ratchets (Atom Ceiling, Production Callers, Zero Locking)
;; =============================================================================

#?(:clj
   (defn- all-src-files []
     (->> (file-seq (io/file "src"))
          (filter #(and (.isFile ^java.io.File %)
                        (re-find #"\.cljc?s?$" (.getName ^java.io.File %))))
          (sort-by #(.getPath ^java.io.File %)))))

#?(:clj
   (deftest p7a-static-ratchet-test
     (let [files (all-src-files)
           http-src (slurp (io/file "src/bitecho/shell/http.clj"))
           full-node-src (slurp (io/file "src/bitecho/full_node_main.cljs"))
           peer-rpc-src (slurp (io/file "src/bitecho/transport/peer_rpc.cljc"))
           server-ctx-src (slurp (io/file "src/bitecho/rpc/server_ctx.cljc"))]
       (testing "src/ (atom ...) count strictly <= 109 (< 110)"
         (let [atom-count (reduce + 0 (map #(count (re-seq #"\(atom\s" (slurp %))) files))]
           (is (<= atom-count 109)
               (str "Expected src/ (atom ...) count <= 109, got " atom-count))))

       (testing ">0 production callers in src/ for BOTH bitecho.util.window and bitecho.util.bucket (excluding rpc/pipeline.cljc)"
         (let [non-pipeline (remove #(let [p (.getPath ^java.io.File %)]
                                       (or (str/ends-with? p "util/window.cljc")
                                           (str/ends-with? p "util/bucket.cljc")
                                           (str/ends-with? p "rpc/pipeline.cljc")))
                                    files)
               win-callers (count (filter #(str/includes? (slurp %) "bitecho.util.window") non-pipeline))
               bkt-callers (count (filter #(str/includes? (slurp %) "bitecho.util.bucket") non-pipeline))]
           (is (pos? win-callers) "Expected >0 production callers of bitecho.util.window outside rpc/pipeline.cljc")
           (is (pos? bkt-callers) "Expected >0 production callers of bitecho.util.bucket outside rpc/pipeline.cljc")))

       (testing "Zero (locking voucher-atom ...) and zero :make-atom-fn atom in src/bitecho/shell/http.clj"
         (is (not (str/includes? http-src "(locking voucher-atom")))
         (is (not (str/includes? http-src ":make-atom-fn atom"))))

       (testing "Unified :payment-ledger cursor wired in JVM http.clj & Node full_node_main.cljs"
         (is (str/includes? http-src ":payment-ledger"))
         (is (str/includes? full-node-src ":payment-ledger"))
         (is (str/includes? server-ctx-src "window/check-and-record-seq"))
         (is (str/includes? peer-rpc-src "window/check-and-record-id"))
         (is (str/includes? peer-rpc-src "bucket/consume-token"))))))
