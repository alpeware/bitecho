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
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.service-gateway :as gw]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [bitecho.shell.http :as http])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str]))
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
                          (filter #(= :wal-append-fsync (:effect %))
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
                                  [{:effect :wal-append-fsync :record {:kind :release :lease-id "l1"}}]))))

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
         (is (str/includes? bip-doc "--enable-datalog-service-gateway"))))))
