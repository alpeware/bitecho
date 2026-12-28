(ns bitecho.bip057-phase3-dormant-enablement-test
  "BIP-057 Phase 3 Dormant Enablement Wiring (`L1`–`L3`, Overnight GO #7):
   - Strict default-OFF dormant proof: omitting `--enable-datalog-service-gateway` leaves
     `:service-gateway-atom` and `:service-gateway-wal-fn` strictly `nil` (zero live fleet impact).
   - Pure Sans-IO CLI flag parsing (`parse-service-gateway-cli-flags`), fail-closed policy
     resolution (`resolve-native-datalog-gateway-policy`), and WAL-replaying initialization
     (`init-native-datalog-gateway-state`) with `test.check` generative invariants.
   - JVM opt-in dormant proof: explicit `:enable-datalog-service-gateway? true` creates `0600`
     fsync `rpc-receipts.wal.edn`, registers `core.datalog` (`100 ECH`/read), persists settlement
     receipts, and preserves HWM + idempotent replay across cold restart.
   - Co-committed CLI/doc inventory check across `main.clj`, `full_node_main.cljs`, and `BIP-057`."
  (:require [bitecho.cap.datalog :as cap-dl]
            [bitecho.config.flags :as flags]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [bitecho.shell.http :as http])
            #?(:clj [clojure.java.io :as io]))
  #?(:clj (:import [java.nio.file Files]
                   [java.nio.file.attribute PosixFilePermissions])))

;; =============================================================================
;; 1. Rule 1 Generative Invariants: CLI Flag Parsing & Default-OFF Policy
;; =============================================================================

(deftest prop-parse-service-gateway-cli-flags-and-default-off-test
  (testing "Generative check: default is strictly OFF; valid opt-in flags parse deterministically; bad values fail closed"
    (let [res (tc/quick-check
               50
               (prop/for-all [enable? gen/boolean
                              advertise? gen/boolean
                              price (gen/choose 1 5000)
                              mode (gen/elements ["burn" "escrow"])
                              use-eq? gen/boolean]
                             (let [args (cond-> ["infra-node" "cfg.edn"]
                                          enable? (conj "--enable-datalog-service-gateway")
                                          advertise? (conj "--datalog-service-advertise")
                                          use-eq? (conj (str "--datalog-service-price-ech=" price)
                                                        (str "--datalog-service-settlement-mode=" mode))
                                          (not use-eq?) (into ["--datalog-service-price-ech" (str price)
                                                               "--datalog-service-settlement-mode" mode]))
                                   parsed (gw/parse-service-gateway-cli-flags args)
                                   pol (gw/resolve-native-datalog-gateway-policy parsed)]
                               (and (= enable? (boolean (:enable-datalog-service-gateway? parsed)))
                                    (= enable? (:enabled? pol))
                                    (= price (:price-ech pol))
                                    (= (keyword mode) (:settlement-mode pol))
                                    (= advertise? (:advertise? pol))))))]
      (is (true? (:result res)) (pr-str res))))

  (testing "Omitting all flags resolves strictly dormant (:enabled? false) with 100 ECH / :burn / :advertise? false"
    (is (= {} (gw/parse-service-gateway-cli-flags ["infra-node" "cfg.edn"])))
    (is (= {:enabled? false
            :price-ech 100
            :settlement-mode :burn
            :advertise? false}
           (gw/resolve-native-datalog-gateway-policy {}))))

  (testing "Invalid price or settlement mode fails closed loudly with ex-info"
    (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                          #"Invalid --datalog-service-price-ech"
                          (gw/parse-service-gateway-cli-flags ["--datalog-service-price-ech" "0"])))
    (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                          #"Invalid --datalog-service-price-ech"
                          (gw/parse-service-gateway-cli-flags ["--datalog-service-price-ech" "abc"])))
    (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                          #"Missing value for --datalog-service-price-ech"
                          (gw/parse-service-gateway-cli-flags ["--datalog-service-price-ech"])))
    (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                          #"Invalid --datalog-service-settlement-mode"
                          (gw/parse-service-gateway-cli-flags ["--datalog-service-settlement-mode" "free"])))
    (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                          #"Invalid :datalog-service-settlement-mode"
                          (gw/resolve-native-datalog-gateway-policy {:datalog-service-settlement-mode :invalid})))))

;; =============================================================================
;; 2. Pure WAL Replay Initialization (`init-native-datalog-gateway-state`)
;; =============================================================================

(deftest init-native-datalog-gateway-state-registers-core-datalog-and-replays-wal-test
  (testing "Registers core.datalog with configured price/mode and replays persisted WAL entries"
    (let [prov-kp (crypto/generate-keypair)
          prov-pk (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-pk (fressian/bytes->hex (:public caller-kp))
          gw0 (gw/init-native-datalog-gateway-state
               {:provider-principal prov-pk
                :provider-privkey (:private prov-kp)
                :price-ech 100
                :settlement-mode :burn
                :advertise? false})
          q (gw/dry-run-quote-service gw0 {:service-id gw/native-datalog-service-id
                                           :op :datalog-query
                                           :current-epoch 500
                                           :include-private? true})
          payload {:where '[[:e :a :v]] :subnet-id "devnet.bitecho.org"}
          ca (gw/sign-caller-auth (:private caller-kp)
                                  {:channel-id "dac-wal-1"
                                   :holder caller-pk
                                   :recipient-principal nil
                                   :settlement-mode :burn
                                   :max-price-ech 100
                                   :seq 1
                                   :quote-hash (:quote-hash q)
                                   :req-id "req-wal-1"
                                   :payload-sha256 (gw/canonical-payload-sha256 payload)})
          admit (gw/admit-native-datalog-gateway-request
                 gw0 {:sender caller-pk
                      :req-id "req-wal-1"
                      :payload payload
                      :current-epoch 500
                      :now-ms 1000
                      :channel-id "dac-wal-1"
                      :channel-cap 500
                      :channel-expiry-epoch 2000
                      :faucet-dac? true
                      :payment {:dac-id "dac-wal-1"
                                :voucher-nonce "vn-wal-1"
                                :max-price-ech 100
                                :quote-binding (:quote q)
                                :caller-auth ca}})
          comp (gw/complete-native-datalog-gateway-request
                (:gateway admit)
                {:lease-id (:lease-id admit)
                 :generation (:generation admit)
                 :ok? true
                 :result {:results [[1 :p "v"]] :count 1}
                 :fuel-used 5
                 :now-ms 1010
                 :current-epoch 500
                 :claim-deadline-epoch 1900
                 :provider-privkey (:private prov-kp)})
          wal-lines (mapv #(pr-str (:record %))
                          (filter #(= :wal-append-fsync (:op %))
                                  (concat (:effects admit) (:effects comp))))
          gw-restarted (gw/init-native-datalog-gateway-state
                        {:provider-principal prov-pk
                         :provider-privkey (:private prov-kp)
                         :price-ech 100
                         :settlement-mode :burn
                         :advertise? false
                         :wal-lines wal-lines
                         :now-ms 1020})
          retry (gw/admit-native-datalog-gateway-request
                 gw-restarted {:sender caller-pk
                               :req-id "req-wal-1"
                               :payload payload
                               :current-epoch 500
                               :now-ms 1030
                               :channel-id "dac-wal-1"
                               :channel-cap 500
                               :channel-expiry-epoch 2000
                               :faucet-dac? true
                               :payment {:dac-id "dac-wal-1"
                                         :voucher-nonce "vn-wal-1"
                                         :max-price-ech 100
                                         :quote-binding (:quote q)
                                         :caller-auth ca}})]
      (is (= 100 (get-in gw0 [:services gw/native-datalog-service-id :price-ech])))
      (is (pos? (count wal-lines)))
      (is (= 100 (get-in gw-restarted [:channel-hwm "dac-wal-1" :spent])))
      (is (true? (:cached? retry)))
      (is (= (:settlement-receipt comp) (:settlement-receipt retry))))))

;; =============================================================================
;; 3. JVM Shell Dormant Proof + 0600 Fsync WAL Restart Durability + Flag Inventory
;; =============================================================================

#?(:clj
   (deftest jvm-dormant-by-default-and-opt-in-0600-wal-restart-proof-test
     (let [tmp-dir (.toFile (Files/createTempDirectory "bip057-dormant-wal-" (make-array java.nio.file.attribute.FileAttribute 0)))
           prov-kp (crypto/generate-keypair)
           prov-pk (fressian/bytes->hex (:public prov-kp))
           ident {:pubkey prov-pk :privkey (:private prov-kp)}]
       (try
         (testing "Default config (flag omitted) stays strictly dormant: returns nil and creates no WAL file"
           (is (nil? (http/maybe-init-native-datalog-service-gateway!
                      {:state-dir (.getAbsolutePath tmp-dir)}
                      ident)))
           (is (false? (.exists (io/file tmp-dir "rpc-receipts.wal.edn")))))

         (testing "Axiom M1/L2: opt-in init fails closed on blank :state-dir or missing provider signing key"
           (is (thrown-with-msg? clojure.lang.ExceptionInfo #"blank or invalid :state-dir"
                                 (http/maybe-init-native-datalog-service-gateway!
                                  {:state-dir "" :enable-datalog-service-gateway? true}
                                  ident)))
           (is (thrown-with-msg? clojure.lang.ExceptionInfo #"missing provider signing key"
                                 (http/maybe-init-native-datalog-service-gateway!
                                  {:state-dir (.getAbsolutePath tmp-dir) :enable-datalog-service-gateway? true}
                                  {:pubkey prov-pk :privkey nil})))
           (is (thrown-with-msg? clojure.lang.ExceptionInfo #"blank or missing state-dir"
                                 (http/append-service-gateway-wal-effects!
                                  ""
                                  [{:fx/type :fx/persist :op :wal-append-fsync :record {:kind :release :lease-id "l1"}}]))))

         (testing "Explicit opt-in initializes gateway, persists 0600 fsync WAL, and replays HWM/receipt across restart"
           (let [opt-cfg {:state-dir (.getAbsolutePath tmp-dir)
                          :enable-datalog-service-gateway? true
                          :datalog-service-price-ech 100
                          :datalog-service-settlement-mode :burn
                          :datalog-service-advertise? false}
                 gw-ctx (http/maybe-init-native-datalog-service-gateway! opt-cfg ident)
                 gw-atom (:service-gateway-atom gw-ctx)
                 gw-sign-fn (:service-gateway-sign-fn gw-ctx)
                 wal-fn (:service-gateway-wal-fn gw-ctx)
                 caller-kp (crypto/generate-keypair)
                 caller-pk (fressian/bytes->hex (:public caller-kp))
                 q (gw/dry-run-quote-service @gw-atom {:service-id gw/native-datalog-service-id
                                                       :op :datalog-query
                                                       :current-epoch 600
                                                       :include-private? true})
                 payload {:where '[[:e :a :v]] :subnet-id "devnet.bitecho.org"}
                 ca (gw/sign-caller-auth (:private caller-kp)
                                         {:channel-id "dac-jvm-wal-1"
                                          :holder caller-pk
                                          :recipient-principal nil
                                          :settlement-mode :burn
                                          :max-price-ech 100
                                          :seq 1
                                          :quote-hash (:quote-hash q)
                                          :req-id "req-jvm-wal-1"
                                          :payload-sha256 (gw/canonical-payload-sha256 payload)})
                 admit (gw/admit-native-datalog-gateway-request
                        @gw-atom {:sender caller-pk
                                  :req-id "req-jvm-wal-1"
                                  :payload payload
                                  :current-epoch 600
                                  :now-ms 2000
                                  :channel-id "dac-jvm-wal-1"
                                  :channel-cap 500
                                  :channel-expiry-epoch 2500
                                  :faucet-dac? true
                                  :payment {:dac-id "dac-jvm-wal-1"
                                            :voucher-nonce "vn-jvm-wal-1"
                                            :max-price-ech 100
                                            :quote-binding (:quote q)
                                            :caller-auth ca}})
                 _ (reset! gw-atom (:gateway admit))
                 _ (wal-fn (:effects admit))
                 comp (gw/complete-native-datalog-gateway-request
                       @gw-atom {:lease-id (:lease-id admit)
                                 :generation (:generation admit)
                                 :ok? true
                                 :result {:results [[42 :k "v"]] :count 1}
                                 :fuel-used 7
                                 :now-ms 2010
                                 :current-epoch 600
                                 :claim-deadline-epoch 2400
                                 :provider-sign-fn gw-sign-fn})
                 _ (reset! gw-atom (:gateway comp))
                 _ (wal-fn (:effects comp))
                 wal-file (io/file tmp-dir "rpc-receipts.wal.edn")
                 perms (PosixFilePermissions/toString (Files/getPosixFilePermissions (.toPath wal-file) (make-array java.nio.file.LinkOption 0)))
                 ;; Cold restart: fresh gateway replays WAL from disk
                 gw-ctx-2 (http/maybe-init-native-datalog-service-gateway! opt-cfg ident)
                 gw2 @(:service-gateway-atom gw-ctx-2)
                 retry2 (gw/admit-native-datalog-gateway-request
                         gw2 {:sender caller-pk
                              :req-id "req-jvm-wal-1"
                              :payload payload
                              :current-epoch 600
                              :now-ms 2030
                              :channel-id "dac-jvm-wal-1"
                              :channel-cap 500
                              :channel-expiry-epoch 2500
                              :faucet-dac? true
                              :payment {:dac-id "dac-jvm-wal-1"
                                        :voucher-nonce "vn-jvm-wal-1"
                                        :max-price-ech 100
                                        :quote-binding (:quote q)
                                        :caller-auth ca}})]
             (is (some? gw-atom))
             (is (fn? wal-fn))
             (is (.exists wal-file))
             (is (= "rw-------" perms) "WAL file MUST be 0600 (rw-------)")
             (is (= 100 (get-in gw2 [:channel-hwm "dac-jvm-wal-1" :spent])))
             (is (true? (:cached? retry2)))
             (is (= (:settlement-receipt comp) (:settlement-receipt retry2)))))
         (finally
           (doseq [f (reverse (file-seq tmp-dir))]
             (.delete f)))))))

#?(:clj
   (deftest bip057-dormant-flag-inventory-and-doc-parity-test
     (testing "Rule 6: --enable-datalog-service-gateway wired in main.clj, full_node_main.cljs, and BIP-057 doc (default-OFF)"
       (let [jvm-main (slurp "src/bitecho/main.clj")
             node-full (slurp "src/bitecho/full_node_main.cljs")
             node-shell (slurp "src/bitecho/shell/node.cljs")
             bip-doc (slurp "docs/bips/BIP-057-unified-paid-rpc-services.md")]
         (is (str/includes? jvm-main "parse-service-gateway-cli-flags"))
         (is (str/includes? jvm-main "maybe-init-native-datalog-service-gateway!"))
         (is (str/includes? jvm-main "--enable-datalog-service-gateway"))
         (is (str/includes? node-full "parse-service-gateway-cli-flags"))
         (is (str/includes? node-full "maybe-init-native-datalog-service-gateway!"))
         (is (or (str/includes? node-full "rpc-receipts.wal.edn")
                 (and (str/includes? node-full "node-shell/read-service-gateway-wal-lines!")
                      (str/includes? node-shell "rpc-receipts.wal.edn"))))
         (is (str/includes? bip-doc "--enable-datalog-service-gateway"))
         (is (str/includes? jvm-main ":service-gateway-sign-fn (:service-gateway-sign-fn gw-ctx)"))
         (is (str/includes? node-full ":service-gateway-sign-fn (:service-gateway-sign-fn gw-ctx)"))))))

;; =============================================================================
;; 4. Gate HH-1a: PQC 0x03/0x04 + :rotation-registry + Cooperative Timeout + Rule 6
;; =============================================================================

(deftest prop-hh1a-pqc-caller-auth-receipt-and-rotation-test
  (let [dsa-prov (pqc/default-mldsa65-provider)
        prov-dsa (pqc/mldsa65-keygen dsa-prov)
        prov-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key prov-dsa)))
        prov-signer {:signer-alg :mldsa65 :signer-pk (:public-key prov-dsa) :signer-sk (:private-key prov-dsa) :principal-id prov-pid}
        caller-dsa (pqc/mldsa65-keygen dsa-prov)
        caller-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key caller-dsa)))
        caller-signer {:signer-alg :mldsa65 :signer-pk (:public-key caller-dsa) :signer-sk (:private-key caller-dsa) :principal-id caller-pid}
        ;; 0x04 2-of-3 multisig caller
        ms-kps (mapv (fn [_] (pqc/mldsa65-keygen dsa-prov)) (range 3))
        ms-desc-res (principal/build-mldsa65-multisig-descriptor 2 (mapv :public-key ms-kps))
        ms-pid (:principal-id ms-desc-res)
        ms-signer {:signer-alg :multisig-mldsa65
                   :principal-id ms-pid
                   :multisig-descriptor (:descriptor ms-desc-res)
                   :member-signers (mapv (fn [kp]
                                           {:signer-alg :mldsa65
                                            :signer-pk (:public-key kp)
                                            :signer-sk (:private-key kp)})
                                         (take 2 ms-kps))}
        ;; Classical Ed25519 caller rotated -> caller-pid
        old-kp (crypto/generate-keypair)
        old-pk (fressian/bytes->hex (:public old-kp))
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id old-pk
                           :prev-signer {:signer-alg :ed25519 :signer-pk (:public old-kp) :signer-sk (:private old-kp)}
                           :new-principal-id caller-pid
                           :new-signer caller-signer
                           :epoch 100}))
        rot-reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec))]
    (testing "Generative check: PQC 0x03/0x04 caller-auth + receipt + :rotation-registry + :require-pqc-identity?"
      (let [res (tc/quick-check
                 12
                 (prop/for-all [price (gen/choose 10 500)
                                seq-n (gen/choose 1 20)
                                mode (gen/elements [:burn :escrow])
                                use-ms? gen/boolean
                                req-pqc? gen/boolean]
                               (let [active-pid (if use-ms? ms-pid caller-pid)
                                     active-signer (if use-ms? ms-signer caller-signer)
                                     rec-p (when (= :escrow mode) prov-pid)
                                     spec (gw/make-native-datalog-service-spec
                                           {:price-ech price :settlement-mode mode
                                            :recipient-principal rec-p :advertise? true})
                                     [gw0 _] (gw/transition-gateway
                                              (gw/init-gateway-state {:provider-principal prov-pid :signing-configured? true})
                                              {:type :register-service :service spec})
                                     q (gw/dry-run-quote-service gw0 {:service-id gw/native-datalog-service-id
                                                                      :op :datalog-query
                                                                      :current-epoch 500})
                                     payload {:where '[[:e :a :v]] :n seq-n}
                                     ca (gw/sign-caller-auth active-signer
                                                             {:channel-id "ch-pqc-1"
                                                              :holder active-pid
                                                              :recipient-principal rec-p
                                                              :settlement-mode mode
                                                              :max-price-ech price
                                                              :seq seq-n
                                                              :quote-hash (:quote-hash q)
                                                              :req-id (str "req-pqc-" seq-n)
                                                              :payload-sha256 (gw/canonical-payload-sha256 payload)})
                                     admit (gw/admit-native-datalog-gateway-request
                                            gw0 {:sender active-pid
                                                 :req-id (str "req-pqc-" seq-n)
                                                 :payload payload
                                                 :current-epoch 500
                                                 :now-ms 1000
                                                 :channel-id "ch-pqc-1"
                                                 :channel-cap 5000
                                                 :channel-expiry-epoch 2000
                                                 :faucet-dac? false
                                                 :require-pqc-identity? req-pqc?
                                                 :rotation-registry rot-reg
                                                 :payment {:dac-id "ch-pqc-1"
                                                           :voucher-nonce (str "vn-" seq-n)
                                                           :max-price-ech price
                                                           :quote-binding (:quote q)
                                                           :caller-auth ca}})
                                     comp (when (:ok? admit)
                                            (gw/complete-native-datalog-gateway-request
                                             (:gateway admit)
                                             {:lease-id (:lease-id admit)
                                              :generation (:generation admit)
                                              :ok? true
                                              :result {:results [[1 :a "v"]] :count 1}
                                              :fuel-used 4
                                              :now-ms 1010
                                              :current-epoch 500
                                              :claim-deadline-epoch 1900
                                              :provider-sign-fn (fn [msg]
                                                                  (:proof (principal/sign-principal-proof
                                                                           (assoc prov-signer :context :tx)
                                                                           msg)))}))
                                     rcpt (:settlement-receipt comp)
                                     ver (when rcpt
                                           (gw/verify-settlement-receipt
                                            rcpt {:provider-pubkey prov-pid
                                                  :rotation-registry rot-reg
                                                  :require-pqc-identity? req-pqc?}))]
                                 (and (true? (:ok? admit))
                                      (true? (:ok? comp))
                                      (map? (:provider-principal-proof rcpt))
                                      (true? (:ok? ver))))))]
        (is (true? (:result res)) (pr-str res))))

    (testing ":rotation-registry matches rotated holder in resolve-local-channel-meta and verify-caller-auth"
      (let [core-st {:spend-dacs {"dac-rot" {:dac-id "dac-rot" :holder old-pk :cap 500 :expiry-epoch 2000}}}
            meta-no-reg (gw/resolve-local-channel-meta core-st "dac-rot" 500 {:sender caller-pid :settlement-mode :burn :require-explicit-holder? true})
            meta-with-reg (gw/resolve-local-channel-meta core-st "dac-rot" 500 {:sender caller-pid :settlement-mode :burn :require-explicit-holder? true :rotation-registry rot-reg})]
        (is (= 0 (:channel-cap meta-no-reg)))
        (is (= 500 (:channel-cap meta-with-reg)))))

    (testing ":require-pqc-identity? true rejects classical-only Ed25519 caller-auth fail-closed"
      (let [q-hash (apply str (repeat 64 "a"))
            p-sha (apply str (repeat 64 "b"))
            ca-ed (gw/sign-caller-auth (:private old-kp)
                                       {:channel-id "ch-ed"
                                        :holder old-pk
                                        :recipient-principal nil
                                        :settlement-mode :burn
                                        :max-price-ech 100
                                        :seq 1
                                        :quote-hash q-hash
                                        :req-id "req-ed"
                                        :payload-sha256 p-sha})
            v-compat (gw/verify-caller-auth ca-ed {:channel-id "ch-ed" :holder old-pk :settlement-mode :burn
                                                   :max-price-ech 100 :quote-hash q-hash :req-id "req-ed"
                                                   :payload-sha256 p-sha :require-pqc-identity? false})
            v-strict (gw/verify-caller-auth ca-ed {:channel-id "ch-ed" :holder old-pk :settlement-mode :burn
                                                   :max-price-ech 100 :quote-hash q-hash :req-id "req-ed"
                                                   :payload-sha256 p-sha :require-pqc-identity? true})]
        (is (true? (:ok? v-compat)))
        (is (false? (:ok? v-strict)))
        (is (= :rpc-pqc-identity-required (:error v-strict)))))))

(deftest hh1a-server-shared-pqc-sign-fn-test
  (testing "maybe-init-native-datalog-service-gateway! uses PQC :principal-id + :mldsa65-keypair when present, else Ed25519"
    (let [dsa-kp (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
          ed-kp (crypto/generate-keypair)
          ed-pk (fressian/bytes->hex (:public ed-kp))
          pqc-ident {:pubkey-hex ed-pk :privkey-bytes (:private ed-kp)
                     :principal-id pid :mldsa65-keypair dsa-kp}
          gw-pqc (server-shared/maybe-init-native-datalog-service-gateway!
                  {:cfg {:enable-datalog-service-gateway? true :state-dir "/tmp/hh1a-pqc"}
                   :ident pqc-ident
                   :make-atom-fn atom
                   :append-wal-fn (fn [_ _] {:ok? true})
                   :now-ms 1000})
          msg (fressian/encode-canonical ["test-msg"])
          proof ((:service-gateway-sign-fn gw-pqc) msg)
          v-pqc (principal/verify-principal-proof pid msg proof (pqc/default-mldsa65-provider) {:context :tx})]
      (is (= pid (:provider-principal @(:service-gateway-atom gw-pqc))))
      (is (map? proof))
      (is (= :mldsa65 (:signer-alg proof)))
      (is (true? (:ok? v-pqc))))))

(deftest prop-hh1a-cooperative-query-timeout-test
  (testing "Generative check: run-mode-b-server-query triggers :rpc-eval-timeout when :now-ms-fn exceeds :max-eval-ms"
    (let [res (tc/quick-check
               20
               (prop/for-all [max-ms (gen/choose 10 200)
                              over-ms (gen/choose 1 500)]
                             (let [t0 10000
                                   calls (atom 0)
                                   now-fn #(let [n (swap! calls inc)]
                                             (if (> n 1) (+ t0 max-ms over-ms) t0))
                                   datoms (mapv (fn [i] [i :k (str "v" i)]) (range 10))
                                   r-to (cap-dl/run-mode-b-server-query
                                         nil nil
                                         {:node-role :relay
                                          :trusted-socket-addr "127.0.0.1"
                                          :query {:where []}
                                          :datoms datoms
                                          :paid? true
                                          :now-ms t0
                                          :now-ms-fn now-fn
                                          :limits (assoc cap-dl/default-datalog-limits :max-eval-ms max-ms)})
                                   r-ok (cap-dl/run-mode-b-server-query
                                         nil nil
                                         {:node-role :relay
                                          :trusted-socket-addr "127.0.0.1"
                                          :query {:where []}
                                          :datoms datoms
                                          :paid? true
                                          :now-ms t0
                                          :now-ms-fn (constantly t0)
                                          :limits (assoc cap-dl/default-datalog-limits :max-eval-ms max-ms)})]
                               (and (false? (:ok? r-to))
                                    (= 504 (:status r-to))
                                    (= :rpc-eval-timeout (:error r-to))
                                    (true? (:ok? r-ok))))))]
      (is (true? (:result res)) (pr-str res))))

  (testing "server-ctx vector :datalog-query forwards :now-ms-fn and :timeout-ms into dq/q"
    (let [ticks (atom 0)
          now-fn #(let [n (swap! ticks inc)] (* n 10000))
          dl-atom (atom (cap-dl/init-datalog-conn))
          def-atom (atom {})
          sub-st {:subnet-id "devnet.bitecho.org"
                  :data {:pointers {"p1" {:pointer/path "p1" :pointer/target (apply str (repeat 64 "a")) :pointer/seq 1 :pointer/authority (apply str (repeat 64 "b"))}}}}
          ctx (server-ctx/build-server-rpc-ctx
               {:runtime-name :test
                :config {:subnet-id "devnet.bitecho.org"
                         :datalog-limits (assoc cap-dl/default-datalog-limits :max-eval-ms 50)}
                :subnet-read-fn (constantly sub-st)
                :current-epoch-fn (constantly 100)
                :now-ms-fn now-fn
                :dl-run-fn (fn [dl-req _cfg]
                             (server-shared/run-mode-b-datalog-step!
                              dl-atom def-atom (dissoc dl-req :now-ms-fn) {}))})
          handler (get-in ctx [:handlers :datalog-query])
          res (handler {:datalog '[:find ?e ?v :where [?e :pointer/path ?v]]}
                       {:sender nil :trusted-socket-addr "127.0.0.1" :now-ms 1000})]
      (is (false? (:ok? res)))
      (is (= :query-budget-exceeded (:error res))))))

(deftest hh1a-rule6-flag-registry-and-statusz-observability-test
  (testing "Rule 6: datalog service gateway flags registered in flag-registry (default-OFF) and echoed in security-flags & /statusz"
    (let [reg-map (into {} (map (juxt :flag identity) flags/flag-registry))]
      (is (= false (get-in reg-map ["--enable-datalog-service-gateway" :default])))
      (is (= 100 (get-in reg-map ["--datalog-service-price-ech" :default])))
      (is (= "burn" (get-in reg-map ["--datalog-service-settlement-mode" :default])))
      (is (= false (get-in reg-map ["--datalog-service-advertise" :default]))))
    (let [echo-off (flags/build-security-flags-echo {})
          wire-off (flags/security-flags->wire echo-off)
          echo-on (flags/build-security-flags-echo {:enable-datalog-service-gateway? true
                                                    :datalog-service-settlement-mode :escrow})
          wire-on (flags/security-flags->wire echo-on)
          sz (server-shared/build-full-node-statusz-payload
              {:cfg {:enable-datalog-service-gateway? false :datalog-service-settlement-mode :burn}
               :rt {} :sub {} :fin-ep 10 :egress 0 :memory {} :rt-metrics {} :ab-dm {} :pt-reg {}
               :tcp-socket-wraps 0 :open-fds 0 :shell-summaries {} :telem-missing-cnt 0 :all-missing []
               :agent-conns-cnt 0 :live-agent-conns-cnt 0 :ice-pwds-cnt 0 :hot-blob-bytes 0
               :relay-q-bytes 0 :dc-q-bytes 0 :scratch-ab-bytes 0 :st-ab-bytes 0 :dc-sess-ab-bytes 0
               :tls-ab-bytes 0 :mem-acct {} :storage-metering-state {} :voucher-ledger-state {} :now-ms 1000})]
      (is (false? (:datalog-service-gateway-enabled echo-off)))
      (is (= :burn (:datalog-service-settlement-mode echo-off)))
      (is (false? (get wire-off "datalog_service_gateway_enabled")))
      (is (= "burn" (get wire-off "datalog_service_settlement_mode")))
      (is (true? (:datalog-service-gateway-enabled echo-on)))
      (is (= :escrow (:datalog-service-settlement-mode echo-on)))
      (is (true? (get wire-on "datalog_service_gateway_enabled")))
      (is (= "escrow" (get wire-on "datalog_service_settlement_mode")))
      (is (false? (get-in sz [:security_flags "datalog_service_gateway_enabled"])))
      (is (= "burn" (get-in sz [:security_flags "datalog_service_settlement_mode"]))))))

;; =============================================================================
;; 5. Gate HH-1b: JSON/HTTP Proof Normalization (L1), Rotated Concurrency Cap (L2),
;;    and Rule 6 Ops Opt-In (`scripts/run-infra-node.sh` + `BIP-057`)
;; =============================================================================

(defn- stringify-wire-value
  [v snake?]
  (let [k->str (fn [k]
                 (let [s (if (keyword? k)
                           (if-let [ns-s (namespace k)]
                             (str ns-s "/" (name k))
                             (name k))
                           (str k))]
                   (if snake?
                     (str/replace s "-" "_")
                     s)))]
    (cond
      (map? v)
      (reduce-kv (fn [acc k val]
                   (assoc acc (k->str k) (stringify-wire-value val snake?)))
                 {}
                 v)

      (sequential? v)
      (mapv #(stringify-wire-value % snake?) v)

      (keyword? v)
      (if-let [ns-s (namespace v)]
        (str ns-s "/" (name v))
        (name v))

      #?(:clj (bytes? v) :cljs (instance? js/Uint8Array v))
      (fressian/bytes->hex v)

      :else v)))

(deftest prop-hh1b-json-string-keyed-proof-normalization-test
  (let [dsa-prov (pqc/default-mldsa65-provider)
        prov-dsa (pqc/mldsa65-keygen dsa-prov)
        prov-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key prov-dsa)))
        prov-signer {:signer-alg :mldsa65 :signer-pk (:public-key prov-dsa) :signer-sk (:private-key prov-dsa) :principal-id prov-pid}
        ;; 0x03 ML-DSA-65 caller
        caller-dsa (pqc/mldsa65-keygen dsa-prov)
        caller-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key caller-dsa)))
        caller-signer {:signer-alg :mldsa65 :signer-pk (:public-key caller-dsa) :signer-sk (:private-key caller-dsa) :principal-id caller-pid}
        ;; 0x02 Hybrid Ed25519+ML-DSA-65 caller
        hyb-ed (crypto/generate-keypair)
        hyb-dsa (pqc/mldsa65-keygen dsa-prov)
        hyb-pk {:ed25519-pk (:public hyb-ed) :mldsa65-pk (:public-key hyb-dsa)}
        hyb-pid (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65 hyb-pk))
        hyb-signer {:signer-alg :hybrid-ed25519-mldsa65
                    :signer-pk hyb-pk
                    :signer-sk {:ed25519-sk (:private hyb-ed) :mldsa65-sk (:private-key hyb-dsa)}
                    :principal-id hyb-pid}
        ;; 0x04 2-of-3 Multisig ML-DSA-65 caller
        ms-kps (mapv (fn [_] (pqc/mldsa65-keygen dsa-prov)) (range 3))
        ms-desc-res (principal/build-mldsa65-multisig-descriptor 2 (mapv :public-key ms-kps))
        ms-pid (:principal-id ms-desc-res)
        ms-signer {:signer-alg :multisig-mldsa65
                   :principal-id ms-pid
                   :multisig-descriptor (:descriptor ms-desc-res)
                   :member-signers (mapv (fn [kp]
                                           {:signer-alg :mldsa65
                                            :signer-pk (:public-key kp)
                                            :signer-sk (:private-key kp)})
                                         (take 2 ms-kps))}]
    (testing "L1 Generative check: HTTP/JSON string-keyed PQC proofs (mldsa65, hybrid, multisig) verify identically to Fressian wire callers"
      (let [res (tc/quick-check
                 12
                 (prop/for-all [kind (gen/elements [:mldsa65 :hybrid :multisig])
                                snake? gen/boolean
                                price (gen/choose 10 500)
                                seq-n (gen/choose 1 20)
                                mode (gen/elements [:burn :escrow])
                                req-pqc? gen/boolean]
                               (let [[active-pid active-signer] (case kind
                                                                  :mldsa65 [caller-pid caller-signer]
                                                                  :hybrid [hyb-pid hyb-signer]
                                                                  :multisig [ms-pid ms-signer])
                                     rec-p (when (= :escrow mode) prov-pid)
                                     spec (gw/make-native-datalog-service-spec
                                           {:price-ech price :settlement-mode mode
                                            :recipient-principal rec-p :advertise? true})
                                     [gw0 _] (gw/transition-gateway
                                              (gw/init-gateway-state {:provider-principal prov-pid :signing-configured? true})
                                              {:type :register-service :service spec})
                                     q (gw/dry-run-quote-service gw0 {:service-id gw/native-datalog-service-id
                                                                      :op :datalog-query
                                                                      :current-epoch 500})
                                     payload {:where '[[:e :a :v]] :n seq-n}
                                     ca (gw/sign-caller-auth active-signer
                                                             {:channel-id "ch-json-pqc-1"
                                                              :holder active-pid
                                                              :recipient-principal rec-p
                                                              :settlement-mode mode
                                                              :max-price-ech price
                                                              :seq seq-n
                                                              :quote-hash (:quote-hash q)
                                                              :req-id (str "req-json-pqc-" seq-n)
                                                              :payload-sha256 (gw/canonical-payload-sha256 payload)})
                                     json-payment (stringify-wire-value
                                                   {:dac-id "ch-json-pqc-1"
                                                    :voucher-nonce (str "vn-json-" seq-n)
                                                    :max-price-ech price
                                                    :quote-binding (:quote q)
                                                    :caller-auth ca}
                                                   snake?)
                                     norm-pay (gw/normalize-wire-payment json-payment)
                                     admit (gw/admit-native-datalog-gateway-request
                                            gw0 {:sender active-pid
                                                 :req-id (str "req-json-pqc-" seq-n)
                                                 :payload payload
                                                 :current-epoch 500
                                                 :now-ms 1000
                                                 :channel-id "ch-json-pqc-1"
                                                 :channel-cap 5000
                                                 :channel-expiry-epoch 2000
                                                 :faucet-dac? false
                                                 :require-pqc-identity? req-pqc?
                                                 :payment json-payment})
                                     comp (when (:ok? admit)
                                            (gw/complete-native-datalog-gateway-request
                                             (:gateway admit)
                                             {:lease-id (:lease-id admit)
                                              :generation (:generation admit)
                                              :ok? true
                                              :result {:results [[1 :a "v"]] :count 1}
                                              :fuel-used 4
                                              :now-ms 1010
                                              :current-epoch 500
                                              :claim-deadline-epoch 1900
                                              :provider-sign-fn (fn [msg]
                                                                  (:proof (principal/sign-principal-proof
                                                                           (assoc prov-signer :context :tx)
                                                                           msg)))}))
                                     rcpt (:settlement-receipt comp)
                                     ;; Also verify receipt when :provider-principal-proof is string-keyed (JSON round-trip)
                                     rcpt-json-proof (when rcpt
                                                       (update rcpt :provider-principal-proof #(stringify-wire-value % snake?)))
                                     ver-json (when rcpt-json-proof
                                                (gw/verify-settlement-receipt
                                                 rcpt-json-proof {:provider-pubkey prov-pid
                                                                  :require-pqc-identity? req-pqc?}))]
                                 (and (keyword? (get-in norm-pay [:caller-auth :principal-proof :signer-alg]))
                                      (keyword? (get-in norm-pay [:caller-auth :principal-proof :context]))
                                      (true? (:ok? admit))
                                      (true? (:ok? comp))
                                      (true? (:ok? ver-json))))))]
        (is (true? (:result res)) (pr-str res))))

    (testing "L1: normalize-wire-payment normalizes top-level principal_proof and provider_principal_proof maps"
      (let [norm (gw/normalize-wire-payment
                  {"principal_proof" {"signer_alg" "mldsa65" "context" "pointer" "principal_id" caller-pid}
                   "provider_principal_proof" {"signer_alg" "multisig-mldsa65"
                                               "context" "tx"
                                               "multisig_descriptor" {"threshold" 2 "member_pids" [caller-pid]}
                                               "member_proofs" [{"signer_alg" "mldsa65" "context" "tx"}]}})]
        (is (= :mldsa65 (get-in norm [:principal-proof :signer-alg])))
        (is (= :pointer (get-in norm [:principal-proof :context])))
        (is (= :multisig-mldsa65 (get-in norm [:provider-principal-proof :signer-alg])))
        (is (= 2 (get-in norm [:provider-principal-proof :multisig-descriptor :threshold])))
        (is (= :mldsa65 (get-in norm [:provider-principal-proof :member-proofs 0 :signer-alg])))))))

(deftest prop-hh1b-rotated-caller-concurrency-cap-test
  (let [dsa-prov (pqc/default-mldsa65-provider)
        prov-kp (crypto/generate-keypair)
        prov-pk (fressian/bytes->hex (:public prov-kp))
        old-kp (crypto/generate-keypair)
        old-pk (fressian/bytes->hex (:public old-kp))
        caller-dsa (pqc/mldsa65-keygen dsa-prov)
        caller-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key caller-dsa)))
        caller-signer {:signer-alg :mldsa65 :signer-pk (:public-key caller-dsa) :signer-sk (:private-key caller-dsa) :principal-id caller-pid}
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id old-pk
                           :prev-signer {:signer-alg :ed25519 :signer-pk (:public old-kp) :signer-sk (:private old-kp)}
                           :new-principal-id caller-pid
                           :new-signer caller-signer
                           :epoch 100}))
        rot-reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec))]
    (testing "L2 Generative check: rotated echp1... caller cannot bypass :burn per-caller concurrency cap via classical vs PQC alias"
      (let [res (tc/quick-check
                 10
                 (prop/for-all [a1 (gen/elements [:old :new])
                                a2 (gen/elements [:old :new])
                                a3 (gen/elements [:old :new])]
                               (let [spec (gw/make-native-datalog-service-spec
                                           {:price-ech 100 :settlement-mode :burn :advertise? true})
                                     [gw0 _] (gw/transition-gateway
                                              (gw/init-gateway-state {:provider-principal prov-pk :signing-configured? true})
                                              {:type :register-service :service spec})
                                     q (gw/dry-run-quote-service gw0 {:service-id gw/native-datalog-service-id
                                                                      :op :datalog-query
                                                                      :current-epoch 500})
                                     mk-admit (fn [gw alias-k idx]
                                                (let [sender (if (= :old alias-k) old-pk caller-pid)
                                                      signer (if (= :old alias-k) (:private old-kp) caller-signer)
                                                      ch-id (str "dac-rot-conc-" idx)
                                                      req-id (str "req-rot-conc-" idx)
                                                      payload {:where '[[:e :a :v]] :idx idx}
                                                      ca (gw/sign-caller-auth
                                                          signer
                                                          {:channel-id ch-id
                                                           :holder sender
                                                           :recipient-principal nil
                                                           :settlement-mode :burn
                                                           :max-price-ech 100
                                                           :seq 1
                                                           :quote-hash (:quote-hash q)
                                                           :req-id req-id
                                                           :payload-sha256 (gw/canonical-payload-sha256 payload)})]
                                                  (gw/admit-native-datalog-gateway-request
                                                   gw {:sender sender
                                                       :req-id req-id
                                                       :payload payload
                                                       :current-epoch 500
                                                       :now-ms (+ 1000 idx)
                                                       :channel-id ch-id
                                                       :channel-cap 5000
                                                       :channel-expiry-epoch 2000
                                                       :faucet-dac? true
                                                       :rotation-registry rot-reg
                                                       :payment {:dac-id ch-id
                                                                 :voucher-nonce (str "vn-conc-" idx)
                                                                 :max-price-ech 100
                                                                 :quote-binding (:quote q)
                                                                 :caller-auth ca}})))
                                     r1 (mk-admit gw0 a1 1)
                                     r2 (mk-admit (:gateway r1) a2 2)
                                     r3 (mk-admit (:gateway r2) a3 3)]
                                 (and (true? (:ok? r1))
                                      (true? (:ok? r2))
                                      (false? (:ok? r3))
                                      (= :rpc-caller-concurrency-limit (:error r3))))))]
        (is (true? (:result res)) (pr-str res))))))

#?(:clj
   (deftest hh1b-run-infra-node-optin-and-doc-parity-test
     (testing "Rule 6: scripts/run-infra-node.sh keeps Datalog gateway strictly default-OFF and supports BITECHO_ENABLE_DATALOG_GATEWAY=true"
       (let [script (slurp "scripts/run-infra-node.sh")
             bip-doc (slurp "docs/bips/BIP-057-unified-paid-rpc-services.md")
             tmp-dir (.toFile (Files/createTempDirectory "hh1b-infra-script-" (make-array java.nio.file.attribute.FileAttribute 0)))]
         (try
           (is (str/includes? script "BITECHO_ENABLE_DATALOG_GATEWAY"))
           (is (str/includes? script "--enable-datalog-service-gateway"))
           (is (str/includes? script "BITECHO_ENABLE_PLUGIN_RPC:-false"))
           (is (str/includes? script "BITECHO_PLUGIN_ALLOW_DESCRIBE:-false"))
           (is (str/includes? script "BITECHO_ENABLE_PEER_DEVOPS_ADMIN:-false"))
           (is (str/includes? script "--enable-peer-devops-admin"))
           (is (str/includes? bip-doc "BITECHO_ENABLE_DATALOG_GATEWAY=true"))
           (is (str/includes? bip-doc "BITECHO_ENABLE_PEER_DEVOPS_ADMIN=true"))
           (is (str/includes? bip-doc ":principal-proof"))
           ;; Execute run-infra-node.sh with stubbed JAVA_BIN to verify exact argv under default vs opt-in
           (let [fake-java (io/file tmp-dir "fake-java.sh")
                 fake-jar (io/file tmp-dir "bitecho.jar")
                 fake-env (io/file tmp-dir "active-runtime.env")
                 _ (spit fake-java "#!/usr/bin/env bash\nprintf '%s\\n' \"$@\"\n")
                 _ (.setExecutable fake-java true)
                 _ (spit fake-jar "stub-jar")
                 _ (spit fake-env "RUNTIME=jvm\n")
                 run-sh (fn [extra-env]
                          (let [pb (ProcessBuilder. ["bash" "scripts/run-infra-node.sh"])
                                env (.environment pb)]
                            (.put env "BITECHO_MAINTENANCE_HOLD" (.getAbsolutePath (io/file tmp-dir "no-hold")))
                            (.put env "BITECHO_RUNTIME_ENV" (.getAbsolutePath fake-env))
                            (.put env "BITECHO_JVM_JAR" (.getAbsolutePath fake-jar))
                            (.put env "BITECHO_JAVA_BIN" (.getAbsolutePath fake-java))
                            (.put env "BITECHO_INFRA_CONFIG" "/etc/bitecho-infra/config.edn")
                            (.remove env "BITECHO_ENABLE_DATALOG_GATEWAY")
                            (.remove env "BITECHO_DATALOG_SETTLEMENT_MODE")
                            (.remove env "BITECHO_DATALOG_PRICE_ECH")
                            (.remove env "BITECHO_ENABLE_PEER_DEVOPS_ADMIN")
                            (doseq [[k v] extra-env] (.put env k v))
                            (let [p (.start pb)
                                  out (slurp (.getInputStream p))
                                  code (.waitFor p)]
                              {:exit code :args (str/split-lines out)})))
                 res-default (run-sh {})
                 res-false (run-sh {"BITECHO_ENABLE_DATALOG_GATEWAY" "false"
                                    "BITECHO_ENABLE_PEER_DEVOPS_ADMIN" "false"})
                 res-on (run-sh {"BITECHO_ENABLE_DATALOG_GATEWAY" "true"})
                 res-devops-on (run-sh {"BITECHO_ENABLE_PEER_DEVOPS_ADMIN" "true"})
                 res-custom (run-sh {"BITECHO_ENABLE_DATALOG_GATEWAY" "true"
                                     "BITECHO_DATALOG_SETTLEMENT_MODE" "escrow"
                                     "BITECHO_DATALOG_PRICE_ECH" "250"})]
             (is (= 0 (:exit res-default)))
             (is (not (some #{"--enable-datalog-service-gateway"} (:args res-default))))
             (is (not (some #{"--enable-peer-devops-admin"} (:args res-default))))
             (is (= 0 (:exit res-false)))
             (is (not (some #{"--enable-datalog-service-gateway"} (:args res-false))))
             (is (not (some #{"--enable-peer-devops-admin"} (:args res-false))))
             (is (= 0 (:exit res-devops-on)))
             (is (some #{"--enable-peer-devops-admin"} (:args res-devops-on)))
             (is (= 0 (:exit res-on)))
             (is (some #{"--enable-datalog-service-gateway"} (:args res-on)))
             (is (some #{"--datalog-service-settlement-mode"} (:args res-on)))
             (is (some #{"burn"} (:args res-on)))
             (is (some #{"--datalog-service-price-ech"} (:args res-on)))
             (is (some #{"100"} (:args res-on)))
             (is (= 0 (:exit res-custom)))
             (is (some #{"escrow"} (:args res-custom)))
             (is (some #{"250"} (:args res-custom))))
           (finally
             (doseq [f (reverse (file-seq tmp-dir))]
               (.delete f))))))))

(deftest prop-hh1c-pqc-wal-hex-normalization-cold-restart-test
  (let [dsa-prov (pqc/default-mldsa65-provider)
        prov-ed (crypto/generate-keypair)
        prov-ed-pk (fressian/bytes->hex (:public prov-ed))
        prov-pqc (pqc/mldsa65-keygen dsa-prov)
        prov-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key prov-pqc)))
        c-ed (crypto/generate-keypair)
        c-pqc (pqc/mldsa65-keygen dsa-prov)
        c-pqc-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key c-pqc)))
        c-hyb-pk {:ed25519-pk (:public c-ed) :mldsa65-pk (:public-key c-pqc)}
        c-hyb-sk {:ed25519-sk (:private c-ed) :mldsa65-sk (:private-key c-pqc)}
        c-hyb-pid (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65 c-hyb-pk))
        ms-kps (mapv (fn [_] (pqc/mldsa65-keygen dsa-prov)) (range 3))
        ms-desc-res (principal/build-mldsa65-multisig-descriptor 2 (mapv :public-key ms-kps))
        ms-pid (:principal-id ms-desc-res)
        ms-signer {:signer-alg :multisig-mldsa65
                   :principal-id ms-pid
                   :multisig-descriptor (:descriptor ms-desc-res)
                   :member-signers (mapv (fn [kp]
                                           {:signer-alg :mldsa65
                                            :signer-pk (:public-key kp)
                                            :signer-sk (:private-key kp)})
                                         (take 2 ms-kps))}
        ident {:pubkey-hex prov-ed-pk
               :privkey-bytes (:private prov-ed)
               :principal-id prov-pid
               :mldsa65-keypair prov-pqc}]
    (testing "Gate HH-1c (Vector 2122): PQC 0x03/0x04 gateway proofs & settlement receipts hex-normalize byte arrays for EDN WAL cold-restart replay"
      (let [res (tc/quick-check
                 9
                 (prop/for-all [alg (gen/elements [:mldsa65 :hybrid :multisig])
                                idx (gen/choose 1 1000)]
                               (let [wal-buf (atom [])
                                     gw-ctx (server-shared/maybe-init-native-datalog-service-gateway!
                                             {:cfg {:enable-datalog-service-gateway? true
                                                    :datalog-service-price-ech 100
                                                    :datalog-service-settlement-mode :burn
                                                    :datalog-service-advertise? true}
                                              :ident ident
                                              :default-state-dir "/tmp/hh1c-wal-test"
                                              :load-wal-lines-fn (fn [_] [])
                                              :make-atom-fn atom
                                              :append-wal-fn (fn [dir effs]
                                                               (when-let [s (server-shared/format-service-gateway-wal-payload dir effs)]
                                                                 (swap! wal-buf conj s)))
                                              :now-ms 1000})
                                     gw0 @(:service-gateway-atom gw-ctx)
                                     sign-fn (:service-gateway-sign-fn gw-ctx)
                                     q (gw/dry-run-quote-service gw0 {:service-id gw/native-datalog-service-id
                                                                      :op :datalog-query
                                                                      :current-epoch 500})
                                     [sender signer]
                                     (case alg
                                       :mldsa65 [c-pqc-pid {:signer-alg :mldsa65 :signer-pk (:public-key c-pqc) :signer-sk (:private-key c-pqc)}]
                                       :hybrid [c-hyb-pid {:signer-alg :hybrid-ed25519-mldsa65 :signer-pk c-hyb-pk :signer-sk c-hyb-sk}]
                                       :multisig [ms-pid ms-signer])
                                     req-id (str "hh1c-req-" (name alg) "-" idx)
                                     ch-id (str "dac-hh1c-" idx)
                                     payload {:where '[[:e :a :v]] :idx idx}
                                     ca (gw/sign-caller-auth
                                         signer
                                         {:channel-id ch-id
                                          :holder sender
                                          :recipient-principal nil
                                          :settlement-mode :burn
                                          :max-price-ech 100
                                          :seq 1
                                          :quote-hash (:quote-hash q)
                                          :req-id req-id
                                          :payload-sha256 (gw/canonical-payload-sha256 payload)})
                                     adm (gw/admit-native-datalog-gateway-request
                                          gw0 {:sender sender
                                               :req-id req-id
                                               :payload payload
                                               :current-epoch 500
                                               :now-ms 2000
                                               :channel-id ch-id
                                               :channel-cap 5000
                                               :channel-expiry-epoch 2000
                                               :faucet-dac? true
                                               :require-pqc-identity? true
                                               :payment {:dac-id ch-id
                                                         :voucher-nonce (str "vn-hh1c-" idx)
                                                         :max-price-ech 100
                                                         :quote-binding (:quote q)
                                                         :caller-auth ca}})
                                     [gw2 effs2] (gw/transition-gateway
                                                  (:gateway adm)
                                                  {:type :complete-paid-rpc
                                                   :ok? true
                                                   :lease-id (:lease-id adm)
                                                   :generation (:generation (:gateway adm))
                                                   :current-epoch 500
                                                   :actual-charge-ech 100
                                                   :now-ms 2005
                                                   :provider-sign-fn sign-fn})
                                     _ ((:service-gateway-wal-fn gw-ctx) (concat (:effects adm) effs2))
                                     wal-text (apply str @wal-buf)
                                     wal-lines (remove str/blank? (str/split-lines wal-text))
                                     replayed (gw/init-native-datalog-gateway-state
                                               {:provider-principal prov-pid
                                                :signing-configured? true
                                                :policy {:enabled? true :price-ech 100 :settlement-mode :burn :advertise? true}
                                                :wal-lines wal-lines
                                                :now-ms 3000})
                                     receipt (:receipt (first (vals (:committed-receipts replayed))))
                                     ver (gw/verify-settlement-receipt
                                          receipt
                                          {:provider-pubkey prov-pid
                                           :require-pqc-identity? true})]
                                 (and (true? (:ok? adm))
                                      (some? gw2)
                                      (seq wal-lines)
                                      (not (str/includes? wal-text "#object"))
                                      (false? (:paid-admission-halted? replayed))
                                      (some? receipt)
                                      (true? (:ok? ver))))))]
        (is (true? (:result res)) (pr-str res))))))
