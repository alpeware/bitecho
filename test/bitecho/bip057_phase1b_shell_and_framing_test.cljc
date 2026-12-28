(ns bitecho.bip057-phase1b-shell-and-framing-test
  "BIP-057 Phase 1b Strict-TDD tests:
   - BPR1: top-level `:payment` / `:dac` on `:peer-rpc-req` and `:settlement-receipt` on `:peer-rpc-res`
     (strictly `<= 73728` wire chars even with 6.6 KiB ML-DSA-65 sigs, excluded from `:payload`).
   - `plugin_rpc`: `:allow-paid-billing? true` + `resolve-plugin-service-spec` (operator price override,
     `<= 90000 ms` plugin TTL cap per Axiom L1).
   - `service_gateway`: `:compaction-meta` WAL restore (`Prism L1`) + split-policy validation on all modes (`Axiom L2`).
   - Full paid `BIP-056` plugin flow: gateway `:admit-paid-rpc` -> `plugin-rpc :admit-invoke` ->
     `:check-reserve-liveness` -> `sci-plugin` -> `:complete-paid-rpc` -> dual-signed receipt + lifecycle cancel release."
  (:require
   [bitecho.crypto :as crypto]
   [bitecho.fressian :as fressian]
   [bitecho.rpc.service-gateway :as gw]
   [bitecho.transport.peer-rpc :as peer-rpc]
   [bitecho.transport.plugin-rpc :as plugin-rpc]
   [bitecho.transport.sci-plugin :as sci-plugin]
   [clojure.test :refer [deftest is testing]]))

(def ^:private echo-calc-source
  "(defn handle [ctx payload]
     {:ok? true :data {:sum (+ (get payload :a 0) (get payload :b 0))}})")

(defn- make-paid-bundle
  [price-ech]
  (let [src-bytes (fressian/utf8->bytes echo-calc-source)
        scid (crypto/sha256-hex src-bytes)
        manifest {:schema plugin-rpc/plugin-manifest-schema
                  :service-id "echo-calc"
                  :version 1
                  :source-cid scid
                  :handler-symbol "handle"
                  :price-ech price-ech
                  :ops [{:op :plugin.echo-calc/eval :readonly? true}]
                  :requested-capabilities #{:cap/none}}
        mbytes (fressian/utf8->bytes (pr-str manifest))
        mcid (crypto/sha256-hex mbytes)]
    {:manifest manifest :manifest-bytes mbytes :manifest-cid mcid
     :source-str echo-calc-source :source-bytes src-bytes :source-cid scid}))

(deftest bpr1-payment-dac-and-settlement-receipt-roundtrip-test
  (testing "BIP-057 Phase 1b (Twin B H1): top-level :payment, :dac, and :settlement-receipt round-trip in BPR1: <= 73728 chars even with ML-DSA-65 sigs"
    (let [mldsa-sig-hex (apply str (repeat 6618 "a"))
          req-frame {:bitecho/type :peer-rpc-req
                     :req-id "paid-req-1"
                     :op :plugin.echo-calc/eval
                     :ts-ms 1797810000000
                     :payload {:a 10 :b 20}
                     :payment {:max-price-ech 50
                               :dac-id "ch-1"
                               :voucher-nonce "n-1"
                               :caller-auth {:sig mldsa-sig-hex :seq 1}
                               :quote-binding {:schema :bitecho.rpc.quote/v1 :service-id "echo-calc" :max-price-ech 50}}
                     :dac {:dac-id "dac-1" :scopes ["capability-invoke" "plugin:echo-calc"]}}
          req-wire (peer-rpc/encode-peer-rpc-frame req-frame)
          req-dec (when req-wire (peer-rpc/decode-peer-rpc-frame req-wire))
          res-frame {:bitecho/type :peer-rpc-res
                     :req-id "paid-req-1"
                     :op :plugin.echo-calc/eval
                     :ok? true
                     :ts-ms 1797810000050
                     :result {:sum 30}
                     :settlement-receipt {:schema :bitecho.rpc.settlement-receipt/v1
                                          :receipt-id (apply str (repeat 64 "b"))
                                          :actual-charge-ech 50
                                          :burn-ech 13
                                          :provider-credit-ech 37
                                          :caller-auth {:sig mldsa-sig-hex :seq 1}
                                          :provider-sig mldsa-sig-hex}}
          res-wire (peer-rpc/encode-peer-rpc-frame res-frame)
          res-dec (when res-wire (peer-rpc/decode-peer-rpc-frame res-wire))]
      (is (string? req-wire))
      (is (<= (count req-wire) peer-rpc/max-peer-rpc-wire-chars))
      (is (= {:a 10 :b 20} (:payload req-dec)))
      (is (= 50 (get-in req-dec [:payment :max-price-ech])))
      (is (= "dac-1" (get-in req-dec [:dac :dac-id])))
      (is (string? res-wire))
      (is (<= (count res-wire) peer-rpc/max-peer-rpc-wire-chars))
      (is (= 50 (get-in res-dec [:settlement-receipt :actual-charge-ech]))))))

(deftest plugin-rpc-paid-billing-wired-and-ttl-cap-test
  (testing "BIP-057 Phase 1b: validate-plugin-manifest honors :allow-paid-billing? true; resolve-plugin-service-spec enforces operator override & <= 90s TTL cap (Axiom L1)"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          b (make-paid-bundle 50)
          ;; Default (billing not wired) still fails closed for backward compatibility
          v-default (plugin-rpc/validate-plugin-manifest
                     (:manifest-bytes b)
                     {:expected-manifest-cid (:manifest-cid b)
                      :source-bytes (:source-bytes b)
                      :expected-authority prov-hex
                      :actual-authority prov-hex})
          ;; With :allow-paid-billing? true, manifest passes validation preserving :price-ech 50
          v-paid (plugin-rpc/validate-plugin-manifest
                  (:manifest-bytes b)
                  {:expected-manifest-cid (:manifest-cid b)
                   :source-bytes (:source-bytes b)
                   :expected-authority prov-hex
                   :actual-authority prov-hex
                   :allow-paid-billing? true})
          svc-spec (plugin-rpc/resolve-plugin-service-spec
                    v-paid
                    {:price-ech 100
                     :settlement-mode :escrow
                     :recipient-principal prov-hex
                     :reserve-ttl-ms 200000})]
      (is (false? (:ok? v-default)))
      (is (= :plugin-billing-not-wired (:error v-default)))
      (is (true? (:ok? v-paid)))
      (is (= 50 (get-in v-paid [:manifest :price-ech])))
      ;; Operator price override (100) wins over manifest suggested 50; TTL clamped to <= 90000 ms
      (is (= 100 (:price-ech svc-spec)))
      (is (= :escrow (:settlement-mode svc-spec)))
      (is (= 90000 (:reserve-ttl-ms svc-spec)))
      (is (string? (:descriptor-hash svc-spec))))))

(deftest service-gateway-compaction-meta-and-mode-flip-test
  (testing "BIP-057 Phase 1b (Prism L1 / Axiom L2): :compaction-meta restores generation & lease-seq; :register-service validates split-policy even on :price-ech 0 / :burn"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          lines [(pr-str {:kind :compaction-meta :generation 7 :lease-seq 42})]
          replayed (gw/replay-wal-lines {:provider-principal prov-hex} lines 1000)
          st0 (gw/init-gateway-state {:provider-principal prov-hex})
          [_ fx-bad-sp] (gw/transition-gateway
                         st0
                         {:type :register-service
                          :service {:service-id "free-bad-sp"
                                    :price-ech 0
                                    :settlement-mode :burn
                                    :split-policy {:burn-bps 100 :operator-bps 9900 :subnet-bps 0}}})]
      (is (= 7 (:generation (:state replayed))))
      (is (= 42 (:lease-seq (:state replayed))))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-invalid-split-policy (:reason %))) fx-bad-sp)))))

(deftest end-to-end-paid-plugin-gateway-and-sci-flow-test
  (testing "BIP-057 Phase 1b: full paid plugin flow (gateway reserve -> plugin admit -> liveness -> SCI eval -> gateway commit -> dual-sig receipt + lifecycle cancel release)"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-hex (fressian/bytes->hex (:public caller-kp))
          b (make-paid-bundle 50)
          v-paid (plugin-rpc/validate-plugin-manifest
                  (:manifest-bytes b)
                  {:expected-manifest-cid (:manifest-cid b)
                   :source-bytes (:source-bytes b)
                   :expected-authority prov-hex
                   :actual-authority prov-hex
                   :allow-paid-billing? true})
          svc-spec (plugin-rpc/resolve-plugin-service-spec
                    v-paid
                    {:settlement-mode :escrow
                     :recipient-principal prov-hex})
          gw0 (-> (gw/init-gateway-state {:provider-principal prov-hex
                                          :provider-privkey (:private prov-kp)})
                  (gw/transition-gateway {:type :register-service :service svc-spec})
                  first)
          [reg1 _] (plugin-rpc/transition-plugin-registry
                    (plugin-rpc/init-plugin-registry {:allow-paid-billing? true})
                    {:type :install-plugin
                     :manifest-bytes (:manifest-bytes b)
                     :expected-manifest-cid (:manifest-cid b)
                     :source-bytes (:source-bytes b)
                     :expected-authority prov-hex
                     :actual-authority prov-hex
                     :operator-policy {:granted-capabilities #{:cap/none}
                                       :caller-policy {:required-subnet "bitecho.org/dev"}}
                     :now-ms 1000})
          [reg2 _] (plugin-rpc/transition-plugin-registry reg1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          payload {:a 19 :b 23}
          p-sha (gw/canonical-payload-sha256 payload)
          q (gw/make-quote {:service-id "echo-calc"
                            :op :plugin.echo-calc/eval
                            :manifest-cid (:manifest-cid svc-spec)
                            :descriptor-hash (:descriptor-hash svc-spec)
                            :pricing-model :flat
                            :max-price-ech 50
                            :settlement-mode :escrow
                            :recipient-principal prov-hex
                            :quoted-epoch 500
                            :quote-expires-epoch 620})
          auth (gw/sign-caller-auth
                (:private caller-kp)
                {:channel-id "ch-e2e"
                 :holder caller-hex
                 :recipient-principal prov-hex
                 :settlement-mode :escrow
                 :max-price-ech 50
                 :seq 1
                 :quote-hash (gw/compute-quote-hash q)
                 :req-id "e2e-1"
                 :payload-sha256 p-sha})
          [gw1 gw-fx1] (gw/transition-gateway
                        gw0
                        {:type :admit-paid-rpc
                         :sender caller-hex
                         :service-id "echo-calc"
                         :op :plugin.echo-calc/eval
                         :req-id "e2e-1"
                         :payload payload
                         :current-epoch 500
                         :now-ms 2000
                         :channel-id "ch-e2e"
                         :channel-cap 1000
                         :channel-expiry-epoch 2000
                         :faucet-dac? false
                         :payment {:max-price-ech 50 :quote-binding q :caller-auth auth :dac-id "ch-e2e" :voucher-nonce "n-1"}})
          disp (first (filter #(= :dispatch-gateway-service (:effect %)) gw-fx1))
          [reg3 p-fx] (plugin-rpc/transition-plugin-registry
                       reg2
                       {:type :admit-invoke
                        :sender caller-hex
                        :member-subnets #{"bitecho.org/dev"}
                        :op :plugin.echo-calc/eval
                        :req-id "e2e-1"
                        :payload payload
                        :now-ms 2001})
          exec-fx (first (filter #(= :execute-plugin-invoke (:effect %)) p-fx))
          [_ live-fx] (gw/transition-gateway gw1 {:type :check-reserve-liveness :lease-id (:lease-id disp) :now-ms 2002})
          _ (is (some #(= :reserve-alive (:effect %)) live-fx))
          eval-res (sci-plugin/eval-plugin-invocation
                    {:source (:source-str b)
                     :handler-symbol "handle"
                     :bounds (:bounds exec-fx)
                     :granted-capabilities #{:cap/none}
                     :ctx {:caller caller-hex :op :plugin.echo-calc/eval}
                     :payload (:payload exec-fx)})
          [gw2 gw-fx2] (gw/transition-gateway
                        gw1
                        {:type :complete-paid-rpc
                         :lease-id (:lease-id disp)
                         :generation (:generation disp)
                         :ok? (:ok? eval-res)
                         :result (:data eval-res)
                         :now-ms 2050
                         :current-epoch 500
                         :claim-deadline-epoch 1900
                         :provider-privkey (:private prov-kp)})
          send-fx (first (filter #(= :send-gateway-response (:effect %)) gw-fx2))
          rcpt (:settlement-receipt send-fx)]
      (is (true? (:ok? eval-res)))
      (is (= {:sum 42} (:result send-fx)))
      (is (= 50 (:actual-charge-ech rcpt)))
      (is (= 13 (:burn-ech rcpt)))
      (is (= 37 (:provider-credit-ech rcpt)))
      (is (true? (:ok? (gw/verify-settlement-receipt rcpt {:provider-pubkey prov-hex}))))
      (is (some? reg3))
      (is (= 50 (get-in gw2 [:channel-hwm "ch-e2e" :spent]))))))

(deftest r2-h1-boot-reload-registers-paid-plugins-with-pricing-override-test
  (testing "BIP-057 Phase 1b r2 (Nexus H1): reload-durable-pins + register-reloaded-plugins-in-gateway preserves operator pricing overrides across restart so paid plugins NEVER execute for free"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          b (make-paid-bundle 50)
          [reg1 fx1] (plugin-rpc/transition-plugin-registry
                      (plugin-rpc/init-plugin-registry {:allow-paid-billing? true})
                      {:type :install-plugin
                       :manifest-bytes (:manifest-bytes b)
                       :expected-manifest-cid (:manifest-cid b)
                       :source-bytes (:source-bytes b)
                       :expected-authority prov-hex
                       :actual-authority prov-hex
                       :operator-policy {:granted-capabilities #{:cap/none}
                                         :caller-policy {:required-subnet "bitecho.org/dev"}}
                       :pricing-override {:price-ech 75
                                          :settlement-mode :escrow
                                          :recipient-principal prov-hex}
                       :now-ms 1000})
          pins-fx (first (filter #(= :persist-plugin-pins (:effect %)) fx1))
          _ (is (= "echo-calc" (:installed-service-id pins-fx)))
          [reg2 fx2] (plugin-rpc/transition-plugin-registry reg1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          pins2 (:pins (first (filter #(= :persist-plugin-pins (:effect %)) fx2)))
          blobs {(:manifest-cid b) (:manifest-bytes b)
                 (:source-cid b) (:source-bytes b)}
          reloaded (plugin-rpc/reload-durable-pins {:allow-paid-billing? true} pins2 #(get blobs %) 2000)
          gw0 (gw/init-gateway-state {:provider-principal prov-hex :provider-privkey (:private prov-kp)})
          gw-reloaded (plugin-rpc/register-reloaded-plugins-in-gateway gw0 (:registry reloaded))]
      (is (some? reg2))
      (is (empty? (:diagnostics reloaded)))
      (is (empty? (:diagnostics gw-reloaded)))
      (is (= 75 (get-in gw-reloaded [:gateway :services "echo-calc" :price-ech])))
      (is (= :escrow (get-in gw-reloaded [:gateway :services "echo-calc" :settlement-mode]))))))

(deftest r2-axiom-h1-m2-l2-regressions-test
  (testing "Axiom H1: paid :escrow plugin without :recipient-principal fails gateway registration with :diagnose"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          b (make-paid-bundle 50)
          vres (plugin-rpc/validate-plugin-manifest
                (:manifest-bytes b)
                {:expected-manifest-cid (:manifest-cid b)
                 :source-bytes (:source-bytes b)
                 :expected-authority prov-hex
                 :actual-authority prov-hex
                 :allow-paid-billing? true})
          spec (plugin-rpc/resolve-plugin-service-spec vres {})
          [gw1 fx1] (gw/transition-gateway (gw/init-gateway-state {}) {:type :register-service :service spec})
          diag1 (first (filter #(= :fx/diagnose (:fx/type %)) fx1))]
      (is (true? (:ok? vres)))
      (is (nil? (get-in gw1 [:services "echo-calc"])))
      (is (= :rpc-missing-recipient-principal (:reason diag1)))))

  (testing "Axiom L2: resolve-local-channel-meta reads map-keyed :spend-dacs, :faucet-spend-dacs, and :escrow-channels"
    (let [core-st {:spend-dacs {"dac-paid" {:dac-id "dac-paid" :cap 500 :expiry-epoch 2500}}
                   :faucet-spend-dacs {"dac-faucet" {:dac-id "dac-faucet" :cap 120 :spend-dac {"cap" 120 "expiry_epoch" 1800}}}
                   :escrow-channels {"ch-escrow" {:locked-ech 900 :expiry-epoch 3000}}}
          m-paid (gw/resolve-local-channel-meta core-st "dac-paid" 500)
          m-faucet (gw/resolve-local-channel-meta core-st "dac-faucet" 500)
          m-escrow (gw/resolve-local-channel-meta core-st "ch-escrow" 500)
          m-unknown (gw/resolve-local-channel-meta core-st "ch-missing" 500)]
      (is (= {:channel-id "dac-paid" :channel-cap 500 :channel-expiry-epoch 2500 :faucet-dac? false} m-paid))
      (is (= {:channel-id "dac-faucet" :channel-cap 120 :channel-expiry-epoch 1800 :faucet-dac? true} m-faucet))
      (is (= {:channel-id "ch-escrow" :channel-cap 900 :channel-expiry-epoch 3000 :faucet-dac? false} m-escrow))
      (is (= 0 (:channel-cap m-unknown)))
      (is (false? (:faucet-dac? m-unknown)))))

  (testing "Axiom M2: releasing gateway reserve on plugin-cached-response immediately unblocks the HWM channel for the next paid call"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-hex (fressian/bytes->hex (:public caller-kp))
          b (make-paid-bundle 50)
          vres (plugin-rpc/validate-plugin-manifest
                (:manifest-bytes b)
                {:expected-manifest-cid (:manifest-cid b)
                 :source-bytes (:source-bytes b)
                 :expected-authority prov-hex
                 :actual-authority prov-hex
                 :allow-paid-billing? true})
          spec (plugin-rpc/resolve-plugin-service-spec vres {:recipient-principal prov-hex})
          [gw0 _] (gw/transition-gateway
                   (gw/init-gateway-state {:provider-principal prov-hex :provider-privkey (:private prov-kp)})
                   {:type :register-service :service spec})
          q (gw/make-quote {:service-id "echo-calc"
                            :op :plugin.echo-calc/eval
                            :manifest-cid (:manifest-cid spec)
                            :descriptor-hash (:descriptor-hash spec)
                            :pricing-model :flat
                            :max-price-ech 50
                            :settlement-mode :escrow
                            :recipient-principal prov-hex
                            :quoted-epoch 500
                            :quote-expires-epoch 620})
          mk-pay (fn [req-id seq-n payload]
                   (let [ca (gw/sign-caller-auth (:private caller-kp)
                                                 {:channel-id "ch-m2"
                                                  :holder caller-hex
                                                  :recipient-principal prov-hex
                                                  :seq seq-n
                                                  :settlement-mode :escrow
                                                  :max-price-ech 50
                                                  :quote-hash (gw/compute-quote-hash q)
                                                  :req-id req-id
                                                  :payload-sha256 (gw/canonical-payload-sha256 payload)})]
                     {:dac-id "ch-m2" :voucher-nonce (str "vn-" seq-n)
                      :max-price-ech 50 :quote-binding q :caller-auth ca}))
          [gw1 fx1] (gw/transition-gateway gw0 {:type :admit-paid-rpc :sender caller-hex :service-id "echo-calc"
                                                :op :plugin.echo-calc/eval :req-id "r-m2-1" :payload {:a 1 :b 2}
                                                :current-epoch 500 :now-ms 1000 :channel-id "ch-m2"
                                                :channel-cap 500 :channel-expiry-epoch 2000 :faucet-dac? false
                                                :payment (mk-pay "r-m2-1" 1 {:a 1 :b 2})})
          disp1 (first (filter #(= :dispatch-gateway-service (:effect %)) fx1))
          [gw2 _] (gw/transition-gateway gw1 {:type :complete-paid-rpc :lease-id (:lease-id disp1)
                                              :generation (:generation disp1) :ok? false
                                              :error :plugin-cached-response :now-ms 1010 :current-epoch 500})
          [gw3 fx3] (gw/transition-gateway gw2 {:type :admit-paid-rpc :sender caller-hex :service-id "echo-calc"
                                                :op :plugin.echo-calc/eval :req-id "r-m2-2" :payload {:a 3 :b 4}
                                                :current-epoch 500 :now-ms 1020 :channel-id "ch-m2"
                                                :channel-cap 500 :channel-expiry-epoch 2000 :faucet-dac? false
                                                :payment (mk-pay "r-m2-2" 2 {:a 3 :b 4})})]
      (is (empty? (:active-reserves gw2)))
      (is (some? gw3))
      (is (some #(= :dispatch-gateway-service (:effect %)) fx3))))

  (testing "Lumen H2: resolve-local-channel-meta enforces holder match, revocation, pre-existing :spent, and :escrow-only isolation"
    (let [alice "aa11"
          bob "bb22"
          core-st {:spend-dacs {"dac-ok" {:dac-id "dac-ok" :holder alice :cap 500 :spent 120 :expiry-epoch 2500}
                                "dac-rev" {:dac-id "dac-rev" :holder alice :cap 500 :revoked? true :expiry-epoch 2500}
                                "dac-rev2" {:dac-id "dac-rev2" :holder alice :cap 500 :expiry-epoch 2500}}
                   :revoked-dacs #{"dac-rev2"}
                   :rollup-ledger {:escrows {"esc-1" {:holder alice :locked-ech 800 :spent 100 :expiry-epoch 3000}}}}]
      (is (= 380 (:channel-cap (gw/resolve-local-channel-meta core-st "dac-ok" 500 {:sender alice :settlement-mode :burn}))))
      (is (= 0 (:channel-cap (gw/resolve-local-channel-meta core-st "dac-ok" 500 {:sender bob :settlement-mode :burn}))))
      (is (= 0 (:channel-cap (gw/resolve-local-channel-meta core-st "dac-rev" 500 {:sender alice :settlement-mode :burn}))))
      (is (= 0 (:channel-cap (gw/resolve-local-channel-meta core-st "dac-rev2" 500 {:sender alice :settlement-mode :burn}))))
      (is (= 0 (:channel-cap (gw/resolve-local-channel-meta core-st "dac-ok" 500 {:sender alice :settlement-mode :escrow}))))
      (is (= 700 (:channel-cap (gw/resolve-local-channel-meta core-st "esc-1" 500 {:sender alice :settlement-mode :escrow}))))))

  (testing "Lumen M3: string-keyed snake_case JSON payment maps normalize cleanly at :admit-paid-rpc"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-hex (fressian/bytes->hex (:public caller-kp))
          b (make-paid-bundle 50)
          vres (plugin-rpc/validate-plugin-manifest
                (:manifest-bytes b)
                {:expected-manifest-cid (:manifest-cid b)
                 :source-bytes (:source-bytes b)
                 :expected-authority prov-hex
                 :actual-authority prov-hex
                 :allow-paid-billing? true})
          spec (plugin-rpc/resolve-plugin-service-spec vres {:recipient-principal prov-hex})
          [gw0 _] (gw/transition-gateway
                   (gw/init-gateway-state {:provider-principal prov-hex :provider-privkey (:private prov-kp)})
                   {:type :register-service :service spec})
          q (gw/make-quote {:service-id "echo-calc"
                            :op :plugin.echo-calc/eval
                            :manifest-cid (:manifest-cid spec)
                            :descriptor-hash (:descriptor-hash spec)
                            :pricing-model :flat
                            :max-price-ech 50
                            :settlement-mode :escrow
                            :recipient-principal prov-hex
                            :quoted-epoch 500
                            :quote-expires-epoch 620})
          ca (gw/sign-caller-auth (:private caller-kp)
                                  {:channel-id "ch-json"
                                   :holder caller-hex
                                   :recipient-principal prov-hex
                                   :seq 1
                                   :settlement-mode :escrow
                                   :max-price-ech 50
                                   :quote-hash (gw/compute-quote-hash q)
                                   :req-id "r-json-1"
                                   :payload-sha256 (gw/canonical-payload-sha256 {:a 1 :b 2})})
          json-pay {"dac_id" "ch-json"
                    "voucher_nonce" "vn-json-1"
                    "max_price_ech" 50
                    "quote_binding" {"schema" (:schema q)
                                     "service_id" "echo-calc"
                                     "op" "plugin.echo-calc/eval"
                                     "manifest_cid" (:manifest-cid spec)
                                     "descriptor_hash" (:descriptor-hash spec)
                                     "pricing_model" "flat"
                                     "max_price_ech" 50
                                     "settlement_mode" "escrow"
                                     "recipient_principal" prov-hex
                                     "quoted_epoch" 500
                                     "quote_expires_epoch" 620}
                    "caller_auth" {"schema" (:schema ca)
                                   "channel_id" "ch-json"
                                   "holder" caller-hex
                                   "recipient_principal" prov-hex
                                   "settlement_mode" "escrow"
                                   "max_price_ech" 50
                                   "seq" 1
                                   "quote_hash" (:quote-hash ca)
                                   "req_id" "r-json-1"
                                   "payload_sha256" (:payload-sha256 ca)
                                   "sig" (:sig ca)}}
          [_ fx-json] (gw/transition-gateway gw0 {:type :admit-paid-rpc
                                                  :sender caller-hex
                                                  :service-id "echo-calc"
                                                  :op :plugin.echo-calc/eval
                                                  :req-id "r-json-1"
                                                  :payload {:a 1 :b 2}
                                                  :current-epoch 500
                                                  :now-ms 1000
                                                  :channel-id "ch-json"
                                                  :channel-cap 500
                                                  :channel-expiry-epoch 2000
                                                  :faucet-dac? false
                                                  :payment json-pay})]
      (is (some #(= :dispatch-gateway-service (:effect %)) fx-json)))))
