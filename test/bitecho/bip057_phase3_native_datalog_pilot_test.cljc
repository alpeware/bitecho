(ns bitecho.bip057-phase3-native-datalog-pilot-test
  "BIP-057 Phase 3 (`S-BIP057-R6` + Axiom `M1`/`L2` pre-Phase-3 gates):
   - Native `:datalog-query` Mode B (`100 ECH`/read) convergence through `service-gateway`
     with zero wire op-name changes, preserving bit-exact `100 ECH`/read parity over both
     P2P & `/relay/v1/send` (both `:burn` and `BIP-049` `:escrow` with 25% burn floor).
   - `Axiom M1` / `Lumen L1`: `dry-run-quote-service` rejects `:advertise? false` private
     services by default (`:rpc-service-not-registered`), requiring explicit `{:include-private? true}`.
   - `Axiom L2`: `resolve-remote-rpc-services` validates `:ops`, `:version`, and `:descriptor-hash`
     without throwing on malformed remote capability entries."
  (:require [bitecho.core.storage :as core-storage]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [bitecho.core.mesh :as core-mesh])
            #?(:clj [bitecho.shell.http :as http])))

;; =============================================================================
;; 1. Axiom M1 / Lumen L1: Private-Service Local Quote Gate
;; =============================================================================

(deftest axiom-m1-private-service-local-quote-gate-test
  (testing "dry-run-quote-service refuses :advertise? false private services by default and allows only with :include-private? true"
    (let [priv-spec {:service-id "hidden-oracle"
                     :version 1
                     :manifest-cid (apply str (repeat 64 "a"))
                     :ops [:plugin.hidden-oracle/eval]
                     :settlement-mode :burn
                     :pricing-model :flat
                     :price-ech 42
                     :reserve-ttl-ms 60000
                     :advertise? false}
          priv-spec (assoc priv-spec :descriptor-hash (gw/compute-local-service-spec-hash priv-spec))
          [gw0 _] (gw/transition-gateway (gw/init-gateway-state {}) {:type :register-service :service priv-spec})
          q-default (gw/dry-run-quote-service gw0 {:service-id "hidden-oracle"
                                                   :op :plugin.hidden-oracle/eval
                                                   :current-epoch 500})
          q-operator (gw/dry-run-quote-service gw0 {:service-id "hidden-oracle"
                                                    :op :plugin.hidden-oracle/eval
                                                    :current-epoch 500
                                                    :include-private? true})]
      (is (false? (:ok? q-default)))
      (is (= :rpc-service-not-registered (:error q-default)))
      (is (true? (:ok? q-operator)))
      (is (= 42 (get-in q-operator [:quote :max-price-ech]))))))

;; =============================================================================
;; 2. Axiom L2: Strict Metadata Validation in resolve-remote-rpc-services
;; =============================================================================

(deftest axiom-l2-remote-descriptor-metadata-validation-test
  (testing "resolve-remote-rpc-services skips entries with invalid :ops, :version, or :descriptor-hash without throwing"
    (let [bob-kp (crypto/generate-keypair)
          bob-pk (fressian/bytes->hex (:public bob-kp))
          good-svc {:service-id "valid-svc"
                    :version 1
                    :manifest-cid (apply str (repeat 64 "b"))
                    :ops [:plugin.valid-svc/eval]
                    :settlement-mode :burn
                    :pricing-model :flat
                    :price-ech 10
                    :reserve-ttl-ms 60000
                    :advertise? true}
          bad-entries [{:service-id "bad-ops" :version 1 :ops "not-a-vec" :price-ech 10}
                       {:service-id "empty-ops" :version 1 :ops [] :price-ech 10}
                       {:service-id "bad-ver" :version 0 :ops [:plugin.bad-ver/eval] :price-ech 10}
                       {:service-id "bad-dhash" :version 1 :ops [:plugin.bad-dhash/eval] :price-ech 10 :descriptor-hash "short"}
                       "not-a-map"]
          packed (core-storage/pack-capability-descriptor
                  {:privkey (:private bob-kp)
                   :pubkey bob-pk
                   :subnet-id "bitecho.org/dev"
                   :capability-id "rpc-services"
                   :capability-type :capability/rpc-service
                   :metadata {:schema :bitecho.rpc.services/v1
                              :rpc-services (into [good-svc] bad-entries)}
                   :seq 1})
          core-st {:capabilities {["bitecho.org/dev" (:path packed)] (:pointer packed)}
                   :capability-blobs {(:cid packed) (:blob packed)}}
          resolved (gw/resolve-remote-rpc-services core-st {:peer bob-pk})]
      (is (= 1 (count resolved)))
      (is (= "valid-svc" (:service-id (first resolved)))))))

;; =============================================================================
;; 3. S-BIP057-R6: Native `:datalog-query` Mode B (100 ECH/read) Gateway Pilot
;; =============================================================================

(deftest s-bip057-r6-native-datalog-query-mode-b-parity-test
  (testing "Native :datalog-query gateway pilot preserves bit-exact 100 ECH/read Mode B behavior with zero op-name changes"
    (let [prov-kp (crypto/generate-keypair)
          prov-pk (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-pk (fressian/bytes->hex (:public caller-kp))
          ;; 1) :burn Mode B (100 ECH/read)
          burn-spec (gw/make-native-datalog-service-spec {:advertise? true})
          _ (is (= "core.datalog" (:service-id burn-spec)))
          _ (is (= [:datalog-query] (:ops burn-spec)))
          _ (is (= 100 (:price-ech burn-spec)))
          _ (is (= :burn (:settlement-mode burn-spec)))
          [gw0 _] (gw/transition-gateway
                   (gw/init-gateway-state {:provider-principal prov-pk :provider-privkey (:private prov-kp)})
                   {:type :register-service :service burn-spec})
          q-burn (gw/dry-run-quote-service gw0 {:service-id "core.datalog"
                                                :op :datalog-query
                                                :current-epoch 500})
          query-payload {:where '[[:e :a :v]] :subnet-id "devnet.bitecho.org"}
          ca-burn (gw/sign-caller-auth (:private caller-kp)
                                       {:channel-id "dac-dl-1"
                                        :holder caller-pk
                                        :recipient-principal nil
                                        :settlement-mode :burn
                                        :max-price-ech 100
                                        :seq 1
                                        :quote-hash (:quote-hash q-burn)
                                        :req-id "dl-req-1"
                                        :payload-sha256 (gw/canonical-payload-sha256 query-payload)})
          admit-res (gw/admit-native-datalog-gateway-request
                     gw0 {:sender caller-pk
                          :req-id "dl-req-1"
                          :payload query-payload
                          :current-epoch 500
                          :now-ms 1000
                          :channel-id "dac-dl-1"
                          :channel-cap 500
                          :channel-expiry-epoch 2000
                          :faucet-dac? true
                          :payment {:dac-id "dac-dl-1"
                                    :voucher-nonce "vn-dl-1"
                                    :max-price-ech 100
                                    :quote-binding (:quote q-burn)
                                    :caller-auth ca-burn}})
          _ (is (true? (:ok? admit-res)))
          _ (is (some? (:lease-id admit-res)))
          comp-res (gw/complete-native-datalog-gateway-request
                    (:gateway admit-res)
                    {:lease-id (:lease-id admit-res)
                     :generation (:generation admit-res)
                     :ok? true
                     :result {:results [[1 :p "v"]] :count 1 :total-count 1 :truncated? false}
                     :fuel-used 12
                     :now-ms 1010
                     :current-epoch 500
                     :claim-deadline-epoch 1900
                     :provider-privkey (:private prov-kp)})
          rcpt (:settlement-receipt comp-res)
          ;; Idempotent retry returns cached result + receipt with 0 extra debit
          retry-res (gw/admit-native-datalog-gateway-request
                     (:gateway comp-res)
                     {:sender caller-pk
                      :req-id "dl-req-1"
                      :payload query-payload
                      :current-epoch 500
                      :now-ms 1020
                      :channel-id "dac-dl-1"
                      :channel-cap 500
                      :channel-expiry-epoch 2000
                      :faucet-dac? true
                      :payment {:dac-id "dac-dl-1"
                                :voucher-nonce "vn-dl-1"
                                :max-price-ech 100
                                :quote-binding (:quote q-burn)
                                :caller-auth ca-burn}})]
      (is (true? (:ok? comp-res)))
      (is (= 100 (:actual-charge-ech rcpt)))
      (is (= 100 (:burn-ech rcpt)))
      (is (= 0 (:provider-credit-ech rcpt)))
      (is (= :datalog-query (:op rcpt)))
      (is (true? (:ok? (gw/verify-settlement-receipt rcpt {:provider-pubkey prov-pk}))))
      (is (true? (:cached? retry-res)))
      (is (= rcpt (:settlement-receipt retry-res)))
      (is (= 100 (get-in (:gateway comp-res) [:channel-hwm "dac-dl-1" :spent])))))

  (testing "Transport-invariant dispatch-rpc-request parity across :wire (P2P) and :http (/relay/v1/send) with :gateway-paid-ops #{:datalog-query}"
    (let [prov-kp (crypto/generate-keypair)
          prov-pk (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-pk (fressian/bytes->hex (:public caller-kp))
          spec (gw/make-native-datalog-service-spec {:advertise? true})
          [gw0 _] (gw/transition-gateway
                   (gw/init-gateway-state {:provider-principal prov-pk :provider-privkey (:private prov-kp)})
                   {:type :register-service :service spec})
          gw-atom (atom gw0)
          q (gw/dry-run-quote-service gw0 {:service-id "core.datalog" :op :datalog-query :current-epoch 500})
          mk-req (fn [req-id seq-n]
                   (let [payload {:where [[:e :a seq-n]]}
                         ca (gw/sign-caller-auth (:private caller-kp)
                                                 {:channel-id "dac-tr"
                                                  :holder caller-pk
                                                  :recipient-principal nil
                                                  :settlement-mode :burn
                                                  :max-price-ech 100
                                                  :seq seq-n
                                                  :quote-hash (:quote-hash q)
                                                  :req-id req-id
                                                  :payload-sha256 (gw/canonical-payload-sha256 payload)})]
                     {:type :rpc-req
                      :req-id req-id
                      :op :datalog-query
                      :payload payload
                      :payment {:dac-id "dac-tr"
                                :voucher-nonce (str "vn-" seq-n)
                                :max-price-ech 100
                                :quote-binding (:quote q)
                                :caller-auth ca}}))
          handler (fn [payload auth-ctx]
                    (let [adm-cell (volatile! nil)]
                      (swap! gw-atom (fn [g]
                                       (let [r (gw/admit-native-datalog-gateway-request
                                                g {:sender (:sender auth-ctx)
                                                   :req-id (:req-id auth-ctx)
                                                   :payload payload
                                                   :current-epoch 500
                                                   :now-ms 1000
                                                   :channel-id "dac-tr"
                                                   :channel-cap 500
                                                   :channel-expiry-epoch 2000
                                                   :faucet-dac? true
                                                   :payment (:payment auth-ctx)})]
                                         (vreset! adm-cell r)
                                         (:gateway r))))
                      (let [adm @adm-cell]
                        (if-not (:ok? adm)
                          {:ok? false :error (:error adm)}
                          (let [comp-cell (volatile! nil)]
                            (swap! gw-atom (fn [g]
                                             (let [c (gw/complete-native-datalog-gateway-request
                                                      g {:lease-id (:lease-id adm)
                                                         :generation (:generation adm)
                                                         :ok? true
                                                         :result {:results [[1 :a :v]] :count 1}
                                                         :now-ms 1010
                                                         :current-epoch 500
                                                         :claim-deadline-epoch 1900
                                                         :provider-privkey (:private prov-kp)})]
                                               (vreset! comp-cell c)
                                               (:gateway c))))
                            {:ok? true
                             :data {:results [[1 :a :v]] :count 1}
                             :settlement-receipt (:settlement-receipt @comp-cell)})))))
          ctx {:paid-reads-enabled? true
               :require-verified-sender? true
               :gateway-paid-ops #{:datalog-query}
               :verified-sender caller-pk
               :handlers {:datalog-query handler}}
          wire-res (transport-rpc/dispatch-rpc-request :wire (mk-req "tr-wire-1" 1) ctx)
          http-res (transport-rpc/dispatch-rpc-request :http (mk-req "tr-http-2" 2) ctx)
          no-sender-res (transport-rpc/dispatch-rpc-request :http (mk-req "tr-unauth-3" 3) (dissoc ctx :verified-sender))
          json-http (transport-rpc/rpc-res->json-map http-res)]
      (is (true? (:ok? wire-res)))
      (is (true? (:ok? http-res)))
      (is (= 100 (get-in wire-res [:settlement-receipt :actual-charge-ech])))
      (is (= 100 (get-in http-res [:settlement-receipt :actual-charge-ech])))
      (is (some? (get json-http "settlement_receipt")))
      (is (false? (:ok? no-sender-res)))
      (is (= :rpc-unverified-sender (:error no-sender-res)))))

  (testing "Generative check: native :datalog-query gateway conserves burn+credit == actual and releases on failure"
    (let [prov-kp (crypto/generate-keypair)
          prov-pk (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-pk (fressian/bytes->hex (:public caller-kp))
          res (tc/quick-check
               30
               (prop/for-all [price (gen/choose 1 1000)
                              mode (gen/elements [:burn :escrow])
                              ok? gen/boolean]
                             (let [spec (gw/make-native-datalog-service-spec
                                         {:price-ech price
                                          :settlement-mode mode
                                          :recipient-principal (when (= :escrow mode) prov-pk)
                                          :advertise? true})
                                   [gw0 _] (gw/transition-gateway
                                            (gw/init-gateway-state {:provider-principal prov-pk :provider-privkey (:private prov-kp)})
                                            {:type :register-service :service spec})
                                   q (gw/dry-run-quote-service gw0 {:service-id "core.datalog"
                                                                    :op :datalog-query
                                                                    :current-epoch 500})
                                   payload {:where [[:e :a price]]}
                                   ca (gw/sign-caller-auth (:private caller-kp)
                                                           {:channel-id "ch-gen"
                                                            :holder caller-pk
                                                            :recipient-principal (when (= :escrow mode) prov-pk)
                                                            :settlement-mode mode
                                                            :max-price-ech price
                                                            :seq 1
                                                            :quote-hash (:quote-hash q)
                                                            :req-id (str "gen-" price "-" (name mode))
                                                            :payload-sha256 (gw/canonical-payload-sha256 payload)})
                                   adm (gw/admit-native-datalog-gateway-request
                                        gw0 {:sender caller-pk
                                             :req-id (str "gen-" price "-" (name mode))
                                             :payload payload
                                             :current-epoch 500
                                             :now-ms 1000
                                             :channel-id "ch-gen"
                                             :channel-cap (+ price 500)
                                             :channel-expiry-epoch 2000
                                             :faucet-dac? false
                                             :payment {:dac-id "ch-gen"
                                                       :voucher-nonce "vn-gen"
                                                       :max-price-ech price
                                                       :quote-binding (:quote q)
                                                       :caller-auth ca}})
                                   comp (gw/complete-native-datalog-gateway-request
                                         (:gateway adm)
                                         {:lease-id (:lease-id adm)
                                          :generation (:generation adm)
                                          :ok? ok?
                                          :result (when ok? {:results [] :count 0})
                                          :error (when-not ok? :datalog-query-failed)
                                          :now-ms 1010
                                          :current-epoch 500
                                          :claim-deadline-epoch 1900
                                          :provider-privkey (:private prov-kp)})]
                               (if ok?
                                 (let [rcpt (:settlement-receipt comp)
                                       min-burn (if (= :escrow mode) (quot (+ (* price 2500) 9999) 10000) price)]
                                   (and (:ok? comp)
                                        (= price (:actual-charge-ech rcpt))
                                        (= price (+ (:burn-ech rcpt) (:provider-credit-ech rcpt)))
                                        (>= (:burn-ech rcpt) min-burn)))
                                 (and (false? (:ok? comp))
                                      (empty? (get-in comp [:gateway :active-reserves]))
                                      (= 0 (long (get-in comp [:gateway :channel-hwm "ch-gen" :spent] 0))))))))]
      (is (true? (:result res))))))

#?(:clj
   (deftest live-build-jvm-rpc-ctx-h1-h2-m2-m3-integration-test
     (testing "Lumen H1/H2/M2/M3: build-jvm-rpc-ctx uses config :current-epoch (not 0), fails closed on late-commit expiry, invokes WAL hook, and maps gateway errors to HTTP 402"
       (let [prov-kp (crypto/generate-keypair)
             prov-pk (fressian/bytes->hex (:public prov-kp))
             caller-kp (crypto/generate-keypair)
             caller-pk (fressian/bytes->hex (:public caller-kp))
             spec (gw/make-native-datalog-service-spec {:advertise? true})
             [gw0 _] (gw/transition-gateway
                      (gw/init-gateway-state {:provider-principal prov-pk :provider-privkey (:private prov-kp)})
                      {:type :register-service :service spec})
             gw-atom (atom gw0)
             wal-log (atom [])
             relay-atom (atom {})
             ;; Canonical subnet-st with NO top-level :epoch (forcing cur-ep from :current-epoch config = 500)
             subnet-atom (atom {:spend-dacs {"dac-live" {:dac-id "dac-live" :holder caller-pk :cap 500 :expiry-epoch 2000}}
                                :data {:mode-b-datoms [[1 :p "hello"]]}})
             rpc-ctx (http/build-jvm-rpc-ctx
                      relay-atom
                      {:subnet-atom subnet-atom}
                      {:paid-reads-enabled? true
                       :current-epoch 500
                       :subnet-id "devnet.bitecho.org"
                       :service-gateway-atom gw-atom
                       :service-gateway-sign-fn #(crypto/sign (:private prov-kp) %)
                       :service-gateway-wal-fn #(swap! wal-log into %)})
             q-500 (gw/dry-run-quote-service @gw-atom {:service-id "core.datalog" :op :datalog-query :current-epoch 500})
             q-exp (gw/make-quote {:service-id "core.datalog" :op :datalog-query :manifest-cid nil
                                   :descriptor-hash (:descriptor-hash spec) :pricing-model :flat
                                   :max-price-ech 100 :settlement-mode :burn :recipient-principal nil
                                   :quoted-epoch 0 :quote-expires-epoch 1})
             query-p {:datalog {:where '[[:e :p :v]]}}
             mk-req (fn [req-id seq-n q-map]
                      (let [ca (gw/sign-caller-auth (:private caller-kp)
                                                    {:channel-id "dac-live"
                                                     :holder caller-pk
                                                     :recipient-principal nil
                                                     :settlement-mode :burn
                                                     :max-price-ech 100
                                                     :seq seq-n
                                                     :quote-hash (gw/compute-quote-hash q-map)
                                                     :req-id req-id
                                                     :payload-sha256 (gw/canonical-payload-sha256 query-p)})]
                        {:type :rpc-req
                         :req-id req-id
                         :op :datalog-query
                         :payload query-p
                         :payment {:dac-id "dac-live"
                                   :voucher-nonce (str "vn-" seq-n)
                                   :max-price-ech 100
                                   :quote-binding q-map
                                   :caller-auth ca}}))
             ;; 1) H2: Valid epoch-500 quote succeeds with receipt :epoch == 500 and fires WAL hook
             ok-res (transport-rpc/dispatch-rpc-request
                     :http (mk-req "live-1" 1 (:quote q-500))
                     (assoc rpc-ctx :verified-sender caller-pk :now-ms 1000))
             ;; 2) H2 + M3: Expired epoch 0..1 quote fails closed with :rpc-quote-expired and HTTP 402
             exp-req (mk-req "live-exp" 2 q-exp)
             exp-env (core-mesh/wrap-agent-event exp-req caller-pk (:private caller-kp))
             exp-http (transport-rpc/try-dispatch-relay-rpc-envelope exp-env rpc-ctx)
             ;; 3) H1: Expired reserve at completion (:complete-now-ms past 30s TTL) fails closed (no unbilled data!)
             late-res (transport-rpc/dispatch-rpc-request
                       :http (mk-req "live-late" 3 (:quote q-500))
                       (assoc rpc-ctx :verified-sender caller-pk :now-ms 1000 :complete-now-ms 90000))]
         (is (true? (:ok? ok-res)))
         (is (= 500 (get-in ok-res [:settlement-receipt :epoch])))
         (is (= 100 (get-in ok-res [:settlement-receipt :actual-charge-ech])))
         (is (some #(= :wal-append-fsync (:effect %)) @wal-log))
         (is (false? (get-in exp-http [:rpc-res :ok?])))
         (is (= :rpc-quote-expired (get-in exp-http [:rpc-res :error])))
         (is (= 402 (:status exp-http)))
         (is (false? (:ok? late-res)))
         (is (= :rpc-late-commit-dropped (:error late-res)))
         (is (nil? (:settlement-receipt late-res)))))))
