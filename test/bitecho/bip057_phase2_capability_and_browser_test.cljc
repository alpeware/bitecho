(ns bitecho.bip057-phase2-capability-and-browser-test
  "BIP-057 Phase 2 (`S-BIP057-R5` + Phase 1b `L1–L3` polish):
   - Non-cyclic, size-bounded (`<= 192 KiB`) `:capability/rpc-service` descriptor in `core/storage`
   - Default-private `:advertise? false` opt-in advertisement (`ctl plugin enable --name <id> --advertise`)
   - Dry-run quoting (`ctl service list`, `ctl service quote --peer <pk> --service <id> --op <op>`)
   - `/app/browser/` dedicated `:paid-mutation` scope (never reuses 30-min `:mutation` session grant cache;
     `:plugin.*/*` remains `:forbidden` by default)
   - Phase 1b `L1–L3` regressions (preserve `:burn` `:descriptor-hash` across restart/rollback,
     snapshot `:lkg-pricing-override` on upgrade, reject `:refunded?` escrows & canonicalize holder)."
  (:require [bitecho.core.storage :as core-storage]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.light-node.cli :as cli]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.transport.plugin-rpc :as plugin-rpc]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-bundle
  [version price-ech]
  (let [src-str "(defn handle [ctx payload] {:ok? true :data {:sum (+ (:a payload) (:b payload))}})"
        src-bytes (fressian/utf8->bytes src-str)
        src-cid (crypto/sha256-hex src-bytes)
        manifest {:schema plugin-rpc/plugin-manifest-schema
                  :service-id "echo-calc"
                  :version version
                  :source-cid src-cid
                  :handler-symbol "handle"
                  :price-ech price-ech
                  :ops [{:op :plugin.echo-calc/eval :readonly? true}]
                  :requested-capabilities #{:cap/none}}
        m-bytes (fressian/utf8->bytes (pr-str manifest))
        m-cid (crypto/sha256-hex m-bytes)]
    {:manifest manifest
     :manifest-bytes m-bytes
     :manifest-cid m-cid
     :source-str src-str
     :source-bytes src-bytes
     :source-cid src-cid}))

;; =============================================================================
;; 1. S-BIP057-R5: `:capability/rpc-service` + `<= 192 KiB` Descriptor Bounds
;; =============================================================================

(deftest rpc-service-capability-descriptor-pack-unpack-and-192kib-cap-test
  (testing "core/storage supports :capability/rpc-service and enforces <= 192 KiB (196608 B) on pack & unpack"
    (is (contains? core-storage/supported-capability-types :capability/rpc-service))
    (is (= 196608 core-storage/max-capability-descriptor-bytes))
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          svc-spec {:service-id "echo-calc"
                    :version 1
                    :manifest-cid (apply str (repeat 64 "a"))
                    :ops [:plugin.echo-calc/eval]
                    :settlement-mode :escrow
                    :recipient-principal pk
                    :pricing-model :flat
                    :price-ech 50
                    :reserve-ttl-ms 60000
                    :advertise? true}
          meta-map (gw/build-rpc-service-capability-metadata [svc-spec])
          packed (core-storage/pack-capability-descriptor
                  {:privkey (:private kp)
                   :pubkey pk
                   :subnet-id "bitecho.org/dev"
                   :capability-id "rpc-services"
                   :capability-type :capability/rpc-service
                   :price-echo 50
                   :burn-floor 13
                   :metadata meta-map
                   :seq 1})]
      (is (true? (:ok? packed)))
      (is (string? (:cid packed)))
      (let [unpacked (core-storage/unpack-capability-descriptor
                      {:blob (:blob packed)
                       :pointer (:pointer packed)
                       :expected-path (:path packed)})]
        (is (true? (:ok? unpacked)))
        (is (= :capability/rpc-service (get-in unpacked [:capability :capability/type])))
        (is (= "echo-calc" (get-in unpacked [:capability :capability/metadata :rpc-services 0 :service-id]))))
      ;; Oversized metadata (> 192 KiB) must fail closed on pack
      (let [big-pad (apply str (repeat 200000 "x"))
            over-packed (core-storage/pack-capability-descriptor
                         {:privkey (:private kp)
                          :pubkey pk
                          :subnet-id "bitecho.org/dev"
                          :capability-id "rpc-services"
                          :capability-type :capability/rpc-service
                          :metadata {:rpc-services [{:service-id "huge" :note big-pad}]}
                          :seq 2})]
        (is (false? (:ok? over-packed)))
        (is (= :capability-descriptor-too-large (:error over-packed)))
        (is (= :capability-descriptor-too-large (get-in over-packed [:diagnose :reason]))))
      ;; Tampered oversized blob (> 192 KiB) must fail closed on unpack
      (let [big-bytes (fressian/utf8->bytes (apply str (repeat 200000 "y")))
            big-blob {:blob/cid (crypto/sha256-hex big-bytes) :blob/bytes big-bytes}
            unp-big (core-storage/unpack-capability-descriptor
                     {:blob big-blob
                      :pointer (:pointer packed)})]
        (is (false? (:ok? unp-big)))
        (is (= :capability-descriptor-too-large (:error unp-big)))))))

;; =============================================================================
;; 2. Opt-In `:advertise? false` Default & Dry-Run Quote (`ctl service`)
;; =============================================================================

(deftest opt-in-advertise-default-private-and-dry-run-quote-test
  (testing "Plugins default to :advertise? false; --advertise opts in cleanly and persists in durable pins"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          b (make-bundle 1 50)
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
                     :pricing-override {:price-ech 50 :settlement-mode :escrow :recipient-principal prov-hex}
                     :now-ms 1000})
          [reg-priv fx-priv] (plugin-rpc/transition-plugin-registry
                              reg1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          pins-priv (:pins (first (filter #(= :persist-plugin-pins (:op %)) fx-priv)))
          [reg-pub fx-pub] (plugin-rpc/transition-plugin-registry
                            reg1 {:type :enable-plugin :service-id "echo-calc" :advertise? true :now-ms 1002})
          pins-pub (:pins (first (filter #(= :persist-plugin-pins (:op %)) fx-pub)))]
      (is (false? (boolean (get-in reg-priv [:plugins "echo-calc" :advertise?]))))
      (is (false? (boolean (get-in pins-priv ["echo-calc" :advertise?]))))
      (is (true? (get-in reg-pub [:plugins "echo-calc" :advertise?])))
      (is (true? (get-in pins-pub ["echo-calc" :advertise?])))))

  (testing "Dry-run service listing & quoting via pure gateway helpers + CLI parsing"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          b (make-bundle 1 50)
          vres (plugin-rpc/validate-plugin-manifest
                (:manifest-bytes b)
                {:expected-manifest-cid (:manifest-cid b)
                 :source-bytes (:source-bytes b)
                 :expected-authority prov-hex
                 :actual-authority prov-hex
                 :allow-paid-billing? true})
          spec (plugin-rpc/resolve-plugin-service-spec
                vres {:recipient-principal prov-hex :advertise? true})
          [gw1 _] (pipeline/register-service
                   (pipeline/init-pipeline-state {:provider-principal prov-hex :signing-configured? true})
                   spec)
          listed (gw/list-registered-services gw1)
          q-res (gw/dry-run-quote-service gw1 {:service-id "echo-calc"
                                               :op :plugin.echo-calc/eval
                                               :current-epoch 500
                                               :ttl-epochs 120})]
      (is (= 1 (count listed)))
      (is (= "echo-calc" (:service-id (first listed))))
      (is (true? (:advertise? (first listed))))
      (is (true? (:ok? q-res)))
      (is (= 50 (get-in q-res [:quote :max-price-ech])))
      (is (= 620 (get-in q-res [:quote :quote-expires-epoch])))
      (is (= (gw/compute-quote-hash (:quote q-res)) (:quote-hash q-res)))
      ;; CLI parsing for ctl plugin enable --advertise and ctl service list/quote
      (let [en-cmd (cli/build-cmd-map "plugin" ["enable" "--name" "echo-calc" "--advertise"])
            ls-cmd (cli/build-cmd-map "service" ["list"])
            qt-cmd (cli/build-cmd-map "service" ["quote" "--peer" prov-hex "--service" "echo-calc" "--op" "plugin.echo-calc/eval"])]
        (is (true? (get en-cmd "advertise")))
        (is (= "service" (get ls-cmd "cmd")))
        (is (= "list" (get ls-cmd "subcommand")))
        (is (= "quote" (get qt-cmd "subcommand")))
        (is (= "echo-calc" (get qt-cmd "service_id")))
        (is (= "plugin.echo-calc/eval" (get qt-cmd "op")))
        (is (= prov-hex (get qt-cmd "peer")))))))

;; =============================================================================
;; 3. S-BIP057-R5: `/app/browser/` Dedicated `:paid-mutation` Scope
;; =============================================================================

(deftest browser-paid-mutation-never-reuses-mutation-grant-cache-test
  (testing ":plugin.*/* remains :forbidden by default; allowlisted paid calls classify as :paid-mutation and NEVER reuse 30m :mutation grant"
    (let [plugin-args {"cmd" "rpc"
                       "args" {"op" "plugin.echo-calc/eval"
                               "peer" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                               "payment" {"max_price_ech" 50
                                          "settlement_mode" "escrow"
                                          "quote_binding" {"service_id" "echo-calc"
                                                           "op" "plugin.echo-calc/eval"
                                                           "max_price_ech" 50
                                                           "settlement_mode" "escrow"
                                                           "recipient_principal" "echp1provider"}}}}
          ;; Default (no allowlist): :plugin.*/* MUST remain :forbidden
          default-scope (artifact-browser/classify-app-rpc-scope "tools/call" "bitecho_ctl" plugin-args)
          ;; Explicitly allowlisted paid op: classifies as :paid-mutation
          paid-scope (artifact-browser/classify-app-rpc-scope
                      "tools/call" "bitecho_ctl" plugin-args
                      {:allowed-paid-plugin-ops #{"plugin.echo-calc/eval"}})
          ;; Read-only dry-run service list/quote classifies as :sensitive-read (Axiom M2 / Lumen H2)
          svc-list-scope (artifact-browser/classify-app-rpc-scope "tools/call" "bitecho_ctl" {"cmd" "service" "args" {"subcommand" "list"}})
          svc-quote-scope (artifact-browser/classify-app-rpc-scope "tools/call" "bitecho_ctl" {"cmd" "service" "args" {"subcommand" "quote"}})
          ;; Lumen H1: top-level "payment" MUST classify as :paid-mutation (NEVER :mutation grant bypass!)
          top-level-pay-scope (artifact-browser/classify-app-rpc-scope
                               "tools/call" "bitecho_ctl"
                               {"cmd" "rpc"
                                "payment" {"max_price_ech" 9999 "dac_id" "victim-ch"}
                                "args" {"op" "mealy/launch"}})
          stripped-pay (artifact-browser/strip-payment-fields
                        {"cmd" "rpc"
                         "payment" {"max_price_ech" 9999}
                         "args" {"op" "mealy/launch" "payment" {"max_price_ech" 10}}})
          cid (apply str (repeat 64 "b"))
          origin "bitecho://auth/apps/demo.html"
          ;; Grant a 30-min :mutation session grant
          [gs1 _] (artifact-browser/transition-app-grants
                   (artifact-browser/init-app-grant-state)
                   {:type :grant :app-origin origin :cid cid :scope :mutation :now-ms 1000})
          ;; Attempt to grant :paid-mutation — MUST NOT be cached for subsequent calls
          [gs2 fx2] (artifact-browser/transition-app-grants
                     gs1 {:type :grant :app-origin origin :cid cid :scope :paid-mutation :now-ms 1001})
          mut-chk (artifact-browser/check-app-grant gs2 origin cid :mutation 2000)
          paid-chk (artifact-browser/check-app-grant gs2 origin cid :paid-mutation 2000)
          summary (artifact-browser/format-paid-mutation-confirm-summary plugin-args)]
      (is (= :forbidden default-scope))
      (is (= :paid-mutation paid-scope))
      (is (= :paid-mutation top-level-pay-scope))
      (is (nil? (get stripped-pay "payment")))
      (is (nil? (get-in stripped-pay ["args" "payment"])))
      (is (= :sensitive-read svc-list-scope))
      (is (= :sensitive-read svc-quote-scope))
      (is (true? (:granted? mut-chk)))
      (is (false? (:granted? paid-chk)))
      (is (= :paid-mutation-per-call-required (:reason paid-chk)))
      (is (= :paid-mutation-one-shot-approved (:reason (first fx2))))
      (is (= "echo-calc" (:service-id summary)))
      (is (= "plugin.echo-calc/eval" (:op summary)))
      (is (= 50 (:max-price-ech summary)))
      (is (= "echp1provider" (:recipient-principal summary)))
      (is (= "escrow" (:settlement-mode summary)))))

  (testing "Generative check: :paid-mutation is never satisfied by any cached session grant"
    (let [res (tc/quick-check
               40
               (prop/for-all [t (gen/choose 1 100000)
                              dt (gen/choose 0 1000)]
                             (let [origin "bitecho://auth/apps/gen.html"
                                   cid (apply str (repeat 64 "c"))
                                   [g1 _] (artifact-browser/transition-app-grants
                                           (artifact-browser/init-app-grant-state)
                                           {:type :grant :app-origin origin :cid cid :scope :mutation :now-ms t})
                                   [g2 _] (artifact-browser/transition-app-grants
                                           g1 {:type :grant :app-origin origin :cid cid :scope :paid-mutation :now-ms t})]
                               (false? (:granted? (artifact-browser/check-app-grant g2 origin cid :paid-mutation (+ t dt)))))))]
      (is (true? (:result res))))))

;; =============================================================================
;; 4. Phase 1b L1–L3 Follow-Up Polish Regressions
;; =============================================================================

(deftest phase1b-l1-l3-polish-regressions-test
  (testing "Lumen L1: :burn plugin preserves nil :recipient-principal & exact :descriptor-hash across restart; upgrade snapshots :lkg-pricing-override"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          b1 (make-bundle 1 25)
          b2 (make-bundle 2 40)
          [reg1 _] (plugin-rpc/transition-plugin-registry
                    (plugin-rpc/init-plugin-registry {:allow-paid-billing? true})
                    {:type :install-plugin
                     :manifest-bytes (:manifest-bytes b1)
                     :expected-manifest-cid (:manifest-cid b1)
                     :source-bytes (:source-bytes b1)
                     :expected-authority prov-hex
                     :actual-authority prov-hex
                     :operator-policy {:granted-capabilities #{:cap/none}
                                       :caller-policy {:required-subnet "bitecho.org/dev"}}
                     :pricing-override {:price-ech 25 :settlement-mode :burn}
                     :now-ms 1000})
          spec1 (plugin-rpc/resolve-plugin-service-spec (get-in reg1 [:plugins "echo-calc" :active])
                                                        {:price-ech 25 :settlement-mode :burn})
          gw0 (pipeline/init-pipeline-state {:provider-principal prov-hex :signing-configured? true :role :light-node})
          gw-reloaded (plugin-rpc/register-reloaded-plugins-in-gateway gw0 reg1)
          reloaded-spec (get-in gw-reloaded [:gateway :registry :services "echo-calc"])
          ;; Upgrade to v2 with a different override, then rollback -> restores v1 override!
          [reg2 _] (plugin-rpc/transition-plugin-registry
                    reg1
                    {:type :install-plugin
                     :manifest-bytes (:manifest-bytes b2)
                     :expected-manifest-cid (:manifest-cid b2)
                     :source-bytes (:source-bytes b2)
                     :expected-authority prov-hex
                     :actual-authority prov-hex
                     :operator-policy {:granted-capabilities #{:cap/none}
                                       :caller-policy {:required-subnet "bitecho.org/dev"}}
                     :pricing-override {:price-ech 99 :settlement-mode :escrow :recipient-principal prov-hex}
                     :now-ms 1005})
          [reg3 _] (plugin-rpc/transition-plugin-registry
                    reg2 {:type :rollback-plugin :service-id "echo-calc" :now-ms 1010})]
      (is (nil? (:recipient-principal reloaded-spec)))
      (is (= (:descriptor-hash spec1) (:descriptor-hash reloaded-spec)))
      (is (= {:price-ech 25 :settlement-mode :burn}
             (get-in reg3 [:plugins "echo-calc" :pricing-override])))))

  (testing "Lumen L3 / Prism L2: resolve-local-channel-meta rejects :refunded? escrows and normalizes 64/88-hex Ed25519 holders"
    (let [raw64 (apply str (repeat 64 "a"))
          spki88 (str "302a300506032b6570032100" raw64)
          core-st {:rollup-ledger {:escrows {"esc-live" {:holder raw64 :locked-ech 600 :expiry-epoch 3000}
                                             "esc-ref" {:holder raw64 :locked-ech 600 :refunded? true :expiry-epoch 3000}
                                             "esc-anon" {:locked-ech 600 :expiry-epoch 3000}}}}]
      (is (= 600 (:channel-cap (gw/resolve-local-channel-meta core-st "esc-live" 500 {:sender spki88 :settlement-mode :escrow}))))
      (is (= 0 (:channel-cap (gw/resolve-local-channel-meta core-st "esc-ref" 500 {:sender spki88 :settlement-mode :escrow}))))
      (is (= 0 (:channel-cap (gw/resolve-local-channel-meta core-st "esc-anon" 500 {:sender spki88 :settlement-mode :escrow :require-explicit-holder? true}))))))

  (testing "Lumen H2 / M1 / M2: private services hidden by default, --no-advertise parses false, remote --peer quotes from verified :capability/rpc-service via core handle-command"
    (let [bob-kp (crypto/generate-keypair)
          bob-pk (fressian/bytes->hex (:public bob-kp))
          charlie-kp (crypto/generate-keypair)
          charlie-pk (fressian/bytes->hex (:public charlie-kp))
          ;; Private service (:advertise? false) hidden from default list-registered-services
          priv-spec {:service-id "secret-svc"
                     :version 1
                     :manifest-cid (apply str (repeat 64 "d"))
                     :ops [:plugin.secret-svc/run]
                     :settlement-mode :burn
                     :pricing-model :flat
                     :price-ech 10
                     :reserve-ttl-ms 60000
                     :advertise? false
                     :descriptor-hash (apply str (repeat 64 "e"))}
          [gw-priv _] (pipeline/register-service (pipeline/init-pipeline-state {}) priv-spec)
          ;; Bob advertises a remote :capability/rpc-service descriptor
          bob-meta (gw/build-rpc-service-capability-metadata
                    [{:service-id "remote-calc"
                      :version 2
                      :manifest-cid (apply str (repeat 64 "f"))
                      :ops [:plugin.remote-calc/eval]
                      :settlement-mode :escrow
                      :recipient-principal bob-pk
                      :pricing-model :flat
                      :price-ech 88
                      :reserve-ttl-ms 60000
                      :advertise? true}])
          packed (core-storage/pack-capability-descriptor
                  {:privkey (:private bob-kp)
                   :pubkey bob-pk
                   :subnet-id "bitecho.org/dev"
                   :capability-id "rpc-services"
                   :capability-type :capability/rpc-service
                   :metadata bob-meta
                   :seq 1})
          core-st {:pubkey charlie-pk
                   :subnet-id "bitecho.org/dev"
                   :epoch 500
                   :finalized-epoch 500
                   :capabilities {["bitecho.org/dev" (:path packed)] (:pointer packed)}
                   :capability-blobs {(:cid packed) (:blob packed)}}
          ;; Pure light-core handle-command "service" list & quote (Lumen M2)
          ls-res (hub-dispatch/handle-command core-st {"cmd" "service" "subcommand" "list" "peer" bob-pk} nil)
          qt-res (hub-dispatch/handle-command core-st {"cmd" "service" "subcommand" "quote"
                                                       "peer" bob-pk "service_id" "remote-calc" "op" "plugin.remote-calc/eval"} nil)
          qt-wrong-peer (hub-dispatch/handle-command core-st {"cmd" "service" "subcommand" "quote"
                                                              "peer" charlie-pk "service_id" "remote-calc" "op" "plugin.remote-calc/eval"} nil)
          no-adv-cmd (cli/build-cmd-map "plugin" ["enable" "--name" "echo-calc" "--no-advertise"])]
      (is (empty? (gw/list-registered-services gw-priv)))
      (is (= 1 (count (gw/list-registered-services gw-priv {:include-private? true}))))
      (is (false? (get no-adv-cmd "advertise")))
      (is (true? (get-in ls-res [:response "ok"])))
      (is (= 1 (get-in ls-res [:response "count"])))
      (is (= "remote-calc" (get-in ls-res [:response "services" 0 "service_id"])))
      (is (true? (get-in qt-res [:response "ok"])))
      (is (= 88 (get-in qt-res [:response "quote" "max_price_ech"])))
      (is (= (gw/compute-local-service-spec-hash
              {:service-id "remote-calc"
               :version 2
               :manifest-cid (apply str (repeat 64 "f"))
               :ops [:plugin.remote-calc/eval]
               :settlement-mode :escrow
               :recipient-principal bob-pk})
             (get-in qt-res [:response "quote" "descriptor_hash"])))
      (is (false? (get-in qt-wrong-peer [:response "ok"])))
      (is (= "rpc-service-not-registered" (get-in qt-wrong-peer [:response "error"])))
      ;; Lumen H_r2_1 end-to-end RED test: quote from dry-run-quote-remote-service MUST pass provider admit-paid-rpc!
      (let [remote-q (gw/dry-run-quote-remote-service
                      core-st {:peer bob-pk
                               :service-id "remote-calc"
                               :op :plugin.remote-calc/eval
                               :subnet-id "bitecho.org/dev"
                               :current-epoch 500
                               :ttl-epochs 120})
            bob-spec {:service-id "remote-calc"
                      :version 2
                      :manifest-cid (apply str (repeat 64 "f"))
                      :ops [:plugin.remote-calc/eval]
                      :settlement-mode :escrow
                      :recipient-principal bob-pk
                      :pricing-model :flat
                      :price-ech 88
                      :reserve-ttl-ms 60000
                      :advertise? true}
            bob-spec (assoc bob-spec :descriptor-hash (gw/compute-local-service-spec-hash bob-spec))
            [bob-gw0 _] (pipeline/register-service
                         (pipeline/init-pipeline-state {:provider-principal bob-pk :signing-configured? true})
                         bob-spec)
            payload {:x 7}
            ca (gw/sign-caller-auth (:private charlie-kp)
                                    {:channel-id "ch-remote-e2e"
                                     :holder charlie-pk
                                     :recipient-principal bob-pk
                                     :settlement-mode :escrow
                                     :max-price-ech 88
                                     :seq 1
                                     :quote-hash (:quote-hash remote-q)
                                     :req-id "req-remote-e2e-1"
                                     :payload-sha256 (gw/canonical-payload-sha256 payload)})
            [bob-gw1 admit-fx] (pipeline/admit-call
                                bob-gw0 {:sender charlie-pk
                                         :service-id "remote-calc"
                                         :op :plugin.remote-calc/eval
                                         :req-id "req-remote-e2e-1"
                                         :payload payload
                                         :current-epoch 500
                                         :now-ms 1000
                                         :channel-id "ch-remote-e2e"
                                         :channel-cap 500
                                         :channel-expiry-epoch 2000
                                         :faucet-dac? false
                                         :payment {:dac-id "ch-remote-e2e"
                                                   :voucher-nonce "vn-e2e-1"
                                                   :max-price-ech 88
                                                   :quote-binding (:quote remote-q)
                                                   :caller-auth ca}}
                                {})
            wal-fx (first (filter #(and (= :fx/persist (:fx/type %)) (= :wal-append-fsync (:op %))) admit-fx))
            [_ exec-fx] (pipeline/complete-wal-write bob-gw1 {:lease-id (:lease-id wal-fx) :kind :reserve :ok? true})]
        (is (true? (:ok? remote-q)))
        (is (some? wal-fx))
        (is (some #(= :fx/exec (:fx/type %)) exec-fx)))
      ;; Axiom M1: strip-payment-fields also strips operator-only "all" / :all from bridged app args
      (let [s-all (artifact-browser/strip-payment-fields {"cmd" "service" "all" true "args" {"subcommand" "list" "all" true}})]
        (is (nil? (get s-all "all")))
        (is (nil? (get-in s-all ["args" "all"])))))))
