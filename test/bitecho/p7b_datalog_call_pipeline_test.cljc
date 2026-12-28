(ns bitecho.p7b-datalog-call-pipeline-test
  "Slice P7-B (Strict TDD Rule-1): Native `core.datalog` (`:datalog-query`) wired onto
   `bitecho.rpc.pipeline` + `bitecho.rpc.registry` + `bitecho.core.grant/authorized?`
   inside the unified `[:payment-ledger]` authority with two-phase WAL fsync commit
   barrier (`H1`) and `:validator` hard-forbid (`Lumen 930`, `Vector 2181`, `Axiom 3386`)."
  (:require #?(:clj [bitecho.homoiconic-compression-ratchet-test :as ratchet])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [bitecho.basalt.core :as basalt]
            [bitecho.core.grant :as grant]
            [bitecho.crypto :as crypto]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.registry :as registry]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.string :as str]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-kp
  [seed-str]
  (let [seed (crypto/sha256 #?(:clj (.getBytes ^String seed-str "UTF-8")
                               :cljs (.encode (js/TextEncoder.) seed-str)))
        kp (crypto/pure-ed25519-keypair seed)]
    {:pub (str/lower-case (basalt/bytes->hex (:public kp)))
     :priv (:private kp)}))

(def ^:private genesis-cid-hex (apply str (repeat 64 "a")))
(def ^:private net-uri "devnet.bitecho.org")
(def ^:private test-subnet "bitecho.org/dev")

(defn- init-datalog-pipeline
  [{:keys [prov role price-ech settlement-mode require-grant?]
    :or {role :relay price-ech 25 settlement-mode :burn require-grant? false}}]
  (let [st0 (pipeline/init-pipeline-state {:provider-principal (:pub prov)
                                           :signing-configured? true
                                           :role role})
        spec (cond-> (gw/make-native-datalog-service-spec
                      {:price-ech price-ech
                       :settlement-mode settlement-mode
                       :recipient-principal (when (= :escrow settlement-mode) (:pub prov))
                       :advertise? false})
               true (assoc :executor-id :exec/datalog)
               (true? require-grant?) (assoc :require-grant? true))
        [st1 _] (pipeline/register-service st0 spec)]
    st1))

(defn- make-signed-datalog-req
  [{:keys [caller svc dac-id req-id seq-n max-price cur-ep query-body grant-map]}]
  (let [q-body (or query-body {:where []})
        payload {:datalog q-body}
        psha (registry/canonical-payload-sha256 payload)
        qb (gw/make-quote {:service-id gw/native-datalog-service-id
                           :op :datalog-query
                           :manifest-cid (:manifest-cid svc)
                           :descriptor-hash (:descriptor-hash svc)
                           :pricing-model (:pricing-model svc)
                           :max-price-ech max-price
                           :settlement-mode (:settlement-mode svc)
                           :recipient-principal (:recipient-principal svc)
                           :quoted-epoch cur-ep
                           :quote-expires-epoch (+ cur-ep 50)})
        qh (gw/compute-quote-hash qb)
        ca (gw/sign-caller-auth (:priv caller)
                                {:channel-id dac-id
                                 :holder (:pub caller)
                                 :recipient-principal (:recipient-principal svc)
                                 :settlement-mode (:settlement-mode svc)
                                 :max-price-ech max-price
                                 :quote-hash qh
                                 :req-id req-id
                                 :payload-sha256 psha
                                 :seq seq-n})]
    (cond-> {:datalog q-body
             :payment {:dac-id dac-id
                       :voucher-nonce (str "vn-" req-id)
                       :max-price-ech max-price
                       :quote-binding qb
                       :caller-auth ca}}
      grant-map (assoc :grant grant-map))))

(defn- make-datalog-grant
  [issuer caller {:keys [subnet ops not-before expires]
                  :or {subnet test-subnet ops #{:datalog-query} not-before 1 expires 500}}]
  (grant/sign-grant (:priv issuer)
                    {:bitecho/type :grant-v1
                     :grant/kind :peer-rpc
                     :grant/issuer (:pub issuer)
                     :grant/subject (:pub caller)
                     :grant/network-uri net-uri
                     :grant/genesis-cid genesis-cid-hex
                     :grant/subnet subnet
                     :grant/ops ops
                     :grant/path-glob nil
                     :grant/budget {:kind :none}
                     :grant/not-before not-before
                     :grant/expires expires}))

;; =============================================================================
;; 1. Generative Invariant: :validator ALWAYS hard-forbidden on core.datalog
;; =============================================================================

(defspec ^{:doc "Validator role is always hard-forbidden on core.datalog via registry/op-allowed-for-role? and server_ctx."}
  prop-p7b-validator-always-forbidden-on-core-datalog
  {:num-tests 25}
  (prop/for-all [smode (gen/elements [:burn :escrow])
                 price (gen/choose 1 200)
                 extra-roles (gen/set (gen/elements [:relay :node :light-node :validator]) {:min-elements 1})]
                (let [prov (make-kp "p7b-val-prov")
                      caller (make-kp "p7b-val-caller")
                      desc (cond-> {:service-id "core.datalog"
                                    :ops #{:datalog-query}
                                    :pricing-model :flat
                                    :settlement-mode smode
                                    :price-ech price
                                    :retention :wal-pinned
                                    :allowed-roles (conj extra-roles :validator)
                                    :executor-id :exec/datalog}
                             (= :escrow smode) (assoc :recipient-principal (:pub prov)))
                      v (registry/validate-service-descriptor desc)
                      st0 (pipeline/init-pipeline-state {:provider-principal (:pub prov)
                                                         :signing-configured? true
                                                         :role :validator})
                      [st1 _] (pipeline/register-service st0 desc)
                      svc (registry/lookup-service (:registry st1) "core.datalog")
                      pl-atom (atom (server-ctx/init-payment-ledger nil st1))
                      executed? (atom false)
                      ctx (server-ctx/build-server-rpc-ctx
                           {:runtime-name "p7b-validator-test"
                            :node-role :validator
                            :config {}
                            :subnet-read-fn (fn [] {:subnet-id test-subnet
                                                    :epoch 10
                                                    :spend-dacs {"dac-val" {:dac-id "dac-val" :holder (:pub caller) :cap 1000 :spent 0 :expiry-epoch 500}}})
                            :current-epoch-fn (fn [] 10)
                            :now-ms-fn (fn [] 5000)
                            :payment-ledger-step-fn (fn [f] (server-shared/step-atom-pair! pl-atom f))
                            :payment-ledger-read-fn (fn [] @pl-atom)
                            :gw-sign-fn (fn [msg] (crypto/sign (:priv prov) msg))
                            :dl-run-fn (fn [_ _] (reset! executed? true) {:ok? true :data {:results [] :fuel-used 1}})})
                      req (make-signed-datalog-req {:caller caller :svc svc :dac-id "dac-val"
                                                    :req-id "req-val-1" :seq-n 1 :max-price price :cur-ep 10})
                      res ((:datalog-query (:handlers ctx)) req {:sender (:pub caller) :req-id "req-val-1"})]
                  (and (:ok? v)
                       (false? (registry/op-allowed-for-role? (:service v) :validator))
                       (false? (registry/op-allowed-for-role? svc :validator))
                       (false? (:ok? res))
                       (= :rpc-role-forbidden (:error res))
                       (false? @executed?)))))

;; =============================================================================
;; 2. Generative Invariant: Two-Phase WAL Barrier (H1) & E2E Pipeline Conservation
;; =============================================================================

(defspec ^{:doc "Two-phase WAL fsync commit barrier (H1) fails closed on reserve/commit WAL errors and preserves E2E conservation."}
  prop-p7b-two-phase-wal-barrier-and-e2e-conservation
  {:num-tests 25}
  (prop/for-all [price (gen/choose 10 40)
                 steps (gen/vector (gen/elements [:ok :fail-reserve :fail-commit :replay]) 1 8)]
                (let [prov (make-kp "p7b-wal-prov")
                      caller (make-kp "p7b-wal-caller")
                      dac-id "dac-p7b-wal"
                      cap 1000
                      st0 (init-datalog-pipeline {:prov prov :role :relay :price-ech price :settlement-mode :burn})
                      svc (registry/lookup-service (:registry st0) "core.datalog")
                      pl-atom (atom (server-ctx/init-payment-ledger nil st0))
                      wal-mode (atom :ok)
                      exec-count (atom 0)
                      wal-log (atom [])
                      mk-ctx (fn []
                               (server-ctx/build-server-rpc-ctx
                                {:runtime-name "p7b-wal-test"
                                 :node-role :relay
                                 :config {}
                                 :subnet-read-fn (fn [] {:subnet-id test-subnet
                                                         :epoch 10
                                                         :spend-dacs {dac-id {:dac-id dac-id :holder (:pub caller) :cap cap :spent 0 :expiry-epoch 500}}})
                                 :current-epoch-fn (fn [] 10)
                                 :now-ms-fn (fn [] 10000)
                                 :payment-ledger-step-fn (fn [f] (server-shared/step-atom-pair! pl-atom f))
                                 :payment-ledger-read-fn (fn [] @pl-atom)
                                 :gw-wal-fn (fn [effs]
                                              (let [recs (keep :record effs)
                                                    kinds (set (map :kind recs))]
                                                (swap! wal-log into (map (fn [r] {:kind (:kind r) :execs @exec-count}) recs))
                                                (cond
                                                  (and (= :fail-reserve @wal-mode) (contains? kinds :reserve))
                                                  {:ok? false :error :disk-full-reserve}
                                                  (and (= :fail-commit @wal-mode) (contains? kinds :commit))
                                                  {:ok? false :error :disk-full-commit}
                                                  :else {:ok? true})))
                                 :gw-sign-fn (fn [msg] (crypto/sign (:priv prov) msg))
                                 :dl-run-fn (fn [_ _]
                                              (swap! exec-count inc)
                                              {:ok? true :data {:results [[1 :a "v"]] :fuel-used 3} :charged-ech 0})}))]
                  (loop [rem-steps steps
                         next-seq 1
                         expected-spent 0
                         last-ok nil]
                    (if (empty? rem-steps)
                      (let [gw-end (:gateway @pl-atom)]
                        (and (empty? (:active-leases gw-end))
                             (= expected-spent (long (or (get-in gw-end [:channel-hwm dac-id :spent]) 0)))))
                      (let [step (first rem-steps)
                            before-execs @exec-count
                            before-gw (:gateway @pl-atom)]
                        (case step
                          :ok
                          (let [_ (reset! wal-mode :ok)
                                rid (str "ok-" next-seq)
                                req (make-signed-datalog-req {:caller caller :svc svc :dac-id dac-id
                                                              :req-id rid :seq-n next-seq :max-price price :cur-ep 10})
                                res ((:datalog-query (:handlers (mk-ctx))) req {:sender (:pub caller) :req-id rid})
                                rcpt (:settlement-receipt res)
                                vrcpt (gw/verify-settlement-receipt rcpt {:provider-pubkey (:pub prov)})]
                            (if (and (true? (:ok? res))
                                     (= (inc before-execs) @exec-count)
                                     (:ok? vrcpt)
                                     (empty? (get-in @pl-atom [:gateway :active-leases]))
                                     (= (+ expected-spent price)
                                        (long (or (get-in @pl-atom [:gateway :channel-hwm dac-id :spent]) 0))))
                              (recur (rest rem-steps) (inc next-seq) (+ expected-spent price) {:req req :rid rid :rcpt rcpt})
                              false))

                          :fail-reserve
                          (let [_ (reset! wal-mode :fail-reserve)
                                rid (str "fr-" next-seq)
                                req (make-signed-datalog-req {:caller caller :svc svc :dac-id dac-id
                                                              :req-id rid :seq-n next-seq :max-price price :cur-ep 10})
                                res ((:datalog-query (:handlers (mk-ctx))) req {:sender (:pub caller) :req-id rid})]
                            (if (and (false? (:ok? res))
                                     (= :rpc-wal-write-failed (:error res))
                                     (map? (:diagnose res))
                         ;; H1 barrier: query MUST NEVER execute when :reserve WAL fsync fails!
                                     (= before-execs @exec-count)
                                     (empty? (get-in @pl-atom [:gateway :active-leases]))
                                     (= (:committed-receipts before-gw) (get-in @pl-atom [:gateway :committed-receipts]))
                                     (= (:channel-hwm before-gw) (get-in @pl-atom [:gateway :channel-hwm])))
                              (recur (rest rem-steps) (inc next-seq) expected-spent last-ok)
                              false))

                          :fail-commit
                          (let [_ (reset! wal-mode :fail-commit)
                                rid (str "fc-" next-seq)
                                req (make-signed-datalog-req {:caller caller :svc svc :dac-id dac-id
                                                              :req-id rid :seq-n next-seq :max-price price :cur-ep 10})
                                res ((:datalog-query (:handlers (mk-ctx))) req {:sender (:pub caller) :req-id rid})]
                            (if (and (false? (:ok? res))
                                     (= :rpc-wal-write-failed (:error res))
                                     (map? (:diagnose res))
                                     (nil? (:settlement-receipt res))
                                     (empty? (get-in @pl-atom [:gateway :active-leases]))
                         ;; H1 barrier: RAM :committed-receipts & :channel-hwm stay 100% unmutated!
                                     (= (:committed-receipts before-gw) (get-in @pl-atom [:gateway :committed-receipts]))
                                     (= (:channel-hwm before-gw) (get-in @pl-atom [:gateway :channel-hwm])))
                              (recur (rest rem-steps) (inc next-seq) expected-spent last-ok)
                              false))

                          :replay
                          (if-not last-ok
                            (recur (rest rem-steps) next-seq expected-spent last-ok)
                            (let [_ (reset! wal-mode :ok)
                                  res ((:datalog-query (:handlers (mk-ctx))) (:req last-ok) {:sender (:pub caller) :req-id (:rid last-ok)})]
                              (if (and (true? (:ok? res))
                                       (= before-execs @exec-count)
                                       (= (:rcpt last-ok) (:settlement-receipt res)))
                                (recur (rest rem-steps) next-seq expected-spent last-ok)
                                false))))))))))

;; =============================================================================
;; 3. Generative Invariant: Stage 3 Grant Authorization (`grant/authorized?`)
;; =============================================================================

(defspec ^{:doc "Stage 3 grant/authorized? passes valid scoped grants and fails closed on revoked/wrong-scope/missing grants."}
  prop-p7b-grant-authorization-stage3-enforcement
  {:num-tests 20}
  (prop/for-all [scenario (gen/elements [:valid :revoked :wrong-op :wrong-subnet :missing])]
                (let [issuer (make-kp "p7b-grant-issuer")
                      prov (make-kp "p7b-grant-prov")
                      caller (make-kp "p7b-grant-caller")
                      dac-id "dac-p7b-grant"
                      st0 (init-datalog-pipeline {:prov prov :role :relay :price-ech 20 :settlement-mode :burn :require-grant? true})
                      svc (registry/lookup-service (:registry st0) "core.datalog")
                      pl-atom (atom (server-ctx/init-payment-ledger nil st0))
                      g-valid (make-datalog-grant issuer caller {})
                      g-wrong-op (make-datalog-grant issuer caller {:ops #{:blob-put}})
                      g-wrong-sub (make-datalog-grant issuer caller {:subnet "bitecho.org/other"})
                      grant-map (case scenario
                                  :valid g-valid
                                  :revoked g-valid
                                  :wrong-op g-wrong-op
                                  :wrong-subnet g-wrong-sub
                                  :missing nil)
                      revoked-set (if (= :revoked scenario) #{(grant/grant-id g-valid)} #{})
                      executed? (atom false)
                      wal-writes (atom 0)
                      ctx (server-ctx/build-server-rpc-ctx
                           {:runtime-name "p7b-grant-test"
                            :node-role :relay
                            :config {:trusted-dac-anchors #{(:pub issuer)}
                                     :grant-policy {:network-uri net-uri
                                                    :genesis-cid genesis-cid-hex
                                                    :trust-anchors #{(:pub issuer)}
                                                    :revoked-ids revoked-set
                                                    :current-epoch 10}}
                            :subnet-read-fn (fn [] {:subnet-id test-subnet
                                                    :epoch 10
                                                    :spend-dacs {dac-id {:dac-id dac-id :holder (:pub caller) :cap 500 :spent 0 :expiry-epoch 500}}})
                            :current-epoch-fn (fn [] 10)
                            :now-ms-fn (fn [] 20000)
                            :payment-ledger-step-fn (fn [f] (server-shared/step-atom-pair! pl-atom f))
                            :payment-ledger-read-fn (fn [] @pl-atom)
                            :gw-wal-fn (fn [_] (swap! wal-writes inc) {:ok? true})
                            :gw-sign-fn (fn [msg] (crypto/sign (:priv prov) msg))
                            :dl-run-fn (fn [_ _] (reset! executed? true) {:ok? true :data {:results [[7 :ok true]] :fuel-used 2}})})
                      req (make-signed-datalog-req {:caller caller :svc svc :dac-id dac-id
                                                    :req-id (str "gr-" (name scenario)) :seq-n 1 :max-price 20 :cur-ep 10
                                                    :grant-map grant-map})
                      res ((:datalog-query (:handlers ctx)) req {:sender (:pub caller) :req-id (str "gr-" (name scenario))})]
                  (if (= :valid scenario)
                    (and (true? (:ok? res))
                         (true? @executed?)
                         (some? (:settlement-receipt res)))
                    (and (false? (:ok? res))
                         (= :rpc-unauthorized (:error res))
                         (map? (:diagnose res))
                         (false? @executed?)
                         (zero? @wal-writes))))))

;; =============================================================================
;; 4. Unit Test: Shell Init Registers core.datalog via pipeline + 5-Tag WAL Parity
;; =============================================================================

(deftest p7b-shell-init-pipeline-and-5tag-wal-parity-test
  (testing "validate-and-init-native-datalog-gateway initializes pipeline + registry and replays 5-tag WAL"
    (let [prov (make-kp "p7b-shell-prov")
          caller (make-kp "p7b-shell-caller")
          ident {:pubkey (:pub prov) :privkey (:priv prov)}
          wal-lines (atom [])
          init-res (server-shared/validate-and-init-native-datalog-gateway
                    {:cfg {:enable-datalog-service-gateway? true
                           :state-dir "/tmp/p7b-wal-test"
                           :datalog-service-price-ech 25
                           :datalog-service-settlement-mode :burn
                           :node-role :relay}
                     :ident ident
                     :default-state-dir "/tmp/p7b-wal-test"
                     :load-wal-lines-fn (fn [_] @wal-lines)
                     :now-ms 1000})
          gw0 (:gw-st init-res)
          svc (registry/lookup-service (:registry gw0) "core.datalog")
          pl-atom (atom (server-ctx/init-payment-ledger nil gw0))
          ctx (server-ctx/build-server-rpc-ctx
               {:runtime-name "p7b-shell-test"
                :node-role :relay
                :config {}
                :subnet-read-fn (fn [] {:subnet-id test-subnet
                                        :epoch 10
                                        :spend-dacs {"dac-shell-1" {:dac-id "dac-shell-1" :holder (:pub caller) :cap 500 :spent 0 :expiry-epoch 500}}})
                :current-epoch-fn (fn [] 10)
                :now-ms-fn (fn [] 2000)
                :payment-ledger-step-fn (fn [f] (server-shared/step-atom-pair! pl-atom f))
                :payment-ledger-read-fn (fn [] @pl-atom)
                :gw-wal-fn (fn [effs]
                             (when-let [s (server-shared/format-service-gateway-wal-payload "/tmp/p7b-wal-test" effs)]
                               (swap! wal-lines into (remove str/blank? (str/split-lines s))))
                             {:ok? true})
                :gw-sign-fn (fn [msg] (crypto/sign (:priv prov) msg))
                :dl-run-fn (fn [_ _] {:ok? true :data {:results [[9 :k "v"]] :fuel-used 4}})})
          req (make-signed-datalog-req {:caller caller :svc svc :dac-id "dac-shell-1"
                                        :req-id "req-shell-1" :seq-n 1 :max-price 25 :cur-ep 10})
          r1 ((:datalog-query (:handlers ctx)) req {:sender (:pub caller) :req-id "req-shell-1"})
          restarted (server-shared/validate-and-init-native-datalog-gateway
                     {:cfg {:enable-datalog-service-gateway? true
                            :state-dir "/tmp/p7b-wal-test"
                            :datalog-service-price-ech 25
                            :datalog-service-settlement-mode :burn
                            :node-role :relay}
                      :ident ident
                      :default-state-dir "/tmp/p7b-wal-test"
                      :load-wal-lines-fn (fn [_] @wal-lines)
                      :now-ms 3000})
          gw-restarted (:gw-st restarted)]
      (is (map? (:registry gw0)))
      (is (= :relay (get-in gw0 [:registry :role])))
      (is (some? svc))
      (is (true? (:ok? r1)))
      (is (some? (:settlement-receipt r1)))
      (is (= 2 (count @wal-lines)))
      (is (= 25 (get-in gw-restarted [:channel-hwm "dac-shell-1" :spent])))
      (is (contains? (:committed-receipts gw-restarted) [(:pub caller) "core.datalog" :datalog-query "req-shell-1"])))))

;; =============================================================================
;; 5. Static JVM Ratchets (Atom Ceiling <= 109, All 4 P7 Primitives Live, Sexprs <= 335,980)
;; =============================================================================

#?(:clj
   (defn- all-src-files []
     (->> (file-seq (io/file "src"))
          (filter #(and (.isFile ^java.io.File %)
                        (re-find #"\.cljc?s?$" (.getName ^java.io.File %))))
          (sort-by #(.getPath ^java.io.File %)))))

#?(:clj
   (deftest p7b-static-ratchets-test
     (let [files (all-src-files)
           non-self (fn [exclude-suffixes]
                      (remove #(let [p (.getPath ^java.io.File %)]
                                 (some (fn [suf] (str/ends-with? p suf)) exclude-suffixes))
                              files))]
       (testing "src/ (atom ...) count strictly <= 109 (< 110)"
         (let [atom-count (reduce + 0 (map #(count (re-seq #"\(atom\s" (slurp %))) files))]
           (is (<= atom-count 109)
               (str "Expected src/ (atom ...) count <= 109, got " atom-count))))

       (testing ">0 production callers in src/ for ALL FOUR P7 primitives (pipeline, registry, window, bucket)"
         (let [pipe-callers (count (filter #(str/includes? (slurp %) "bitecho.rpc.pipeline")
                                           (non-self ["rpc/pipeline.cljc"])))
               reg-files (non-self ["rpc/registry.cljc"])
               reg-init (count (filter #(str/includes? (slurp %) "init-registry") reg-files))
               reg-register (count (filter #(str/includes? (slurp %) "register-service") reg-files))
               reg-role (count (filter #(str/includes? (slurp %) "op-allowed-for-role?") reg-files))
               win-callers (count (filter #(str/includes? (slurp %) "bitecho.util.window")
                                          (non-self ["util/window.cljc" "rpc/pipeline.cljc"])))
               bkt-callers (count (filter #(str/includes? (slurp %) "bitecho.util.bucket")
                                          (non-self ["util/bucket.cljc" "rpc/pipeline.cljc"])))]
           (is (pos? pipe-callers) "Expected >0 production callers of bitecho.rpc.pipeline in src/")
           (is (pos? reg-init) "Expected >0 production callers of registry/init-registry in src/")
           (is (pos? reg-register) "Expected >0 production callers of registry/register-service in src/")
           (is (pos? reg-role) "Expected >0 production callers of registry/op-allowed-for-role? in src/")
           (is (pos? win-callers) "Expected >0 production callers of bitecho.util.window outside pipeline.cljc")
           (is (pos? bkt-callers) "Expected >0 production callers of bitecho.util.bucket outside pipeline.cljc")))

       (testing "total-sexprs strictly <= 335,980"
         (let [{:keys [total-sexprs]} (ratchet/compute-ratchet-metrics)]
           (is (<= total-sexprs 335980)
               (str "Expected total-sexprs <= 335980, got " total-sexprs)))))))
