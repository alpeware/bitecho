(ns bitecho.storage-pr4-client-voucher-test
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.economy.spend-dac :as spend-dac]
            #?(:clj [bitecho.shell.http :as shell-http])
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.transport.rpc :as rpc]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-test-keypair
  []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(deftest prop-select-storage-rpc-voucher-invariants-test
  (testing "Pure Sans-IO select-storage-rpc-voucher filters revoked/expired/exhausted/disallowed-op, stamps unique :nonce, and emits :diagnose on miss"
    (let [issuer (make-test-keypair)
          holder (make-test-keypair)
          res (tc/quick-check
               50
               (prop/for-all [cur-ep (gen/choose 100 500)
                              req-ech (gen/choose 1 50)
                              revoked? gen/boolean
                              expired? gen/boolean
                              exhausted? gen/boolean
                              op-allowed? gen/boolean
                              from-faucet? gen/boolean
                              req-id-num (gen/choose 1 9999)]
                             (let [cap (if exhausted? (max 1 (dec req-ech)) (+ req-ech 100))
                                   spent (if exhausted? cap 0)
                                   exp-ep (if expired? (dec cur-ep) (+ cur-ep 50))
                                   allowed-ops (if op-allowed?
                                                 #{:blob-put-chunk :blob-get-chunk :pointer-put :pointer-get}
                                                 #{:datalog-query})
                                   dac (cond-> (spend-dac/issue-spend-dac
                                                (:pubkey-hex issuer)
                                                (:privkey-bytes issuer)
                                                {:dac-id "dac-gen-1"
                                                 :holder (:pubkey-hex holder)
                                                 :cap cap
                                                 :spent spent
                                                 :issued-epoch 1
                                                 :expiry-epoch exp-ep
                                                 :allowed-ops allowed-ops})
                                         revoked? (assoc :revoked? true))
                                   st (if from-faucet?
                                        {:faucet-spend-dacs {"dac-gen-1" {:dac-id "dac-gen-1"
                                                                          :spend-dac dac}}}
                                        {:spend-dacs {"dac-gen-1" dac}})
                                   req-id (str "rpc-" req-id-num)
                                   sel (rpc/select-storage-rpc-voucher
                                        st
                                        {:op :blob-put-chunk
                                         :current-epoch cur-ep
                                         :required-ech req-ech
                                         :req-id req-id})
                                   expected-ok? (and (not revoked?)
                                                     (not expired?)
                                                     (not exhausted?)
                                                     op-allowed?)]
                               (if expected-ok?
                                 (and (true? (:ok? sel))
                                      (= "dac-gen-1" (get-in sel [:voucher :dac-id]))
                                      (= req-id (get-in sel [:voucher :nonce]))
                                      (>= (:remaining-ech sel) req-ech))
                                 (and (false? (:ok? sel))
                                      (nil? (:voucher sel))
                                      (= :diagnose (get-in sel [:diagnose :effect])))))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-verify-storage-rpc-voucher-balance-fail-closed-test
  (testing "verify-storage-rpc-voucher-balance rejects forged/untrusted/expired/revoked vouchers (balance=0) and computes exact ledger-adjusted balance for valid signed Spend-DACs"
    (let [trusted (make-test-keypair)
          untrusted (make-test-keypair)
          holder (make-test-keypair)
          res (tc/quick-check
               50
               (prop/for-all [cap (gen/choose 10 500)
                              v-spent (gen/choose 0 50)
                              l-spent (gen/choose 0 50)
                              cur-ep (gen/choose 10 200)]
                             (let [valid-dac (spend-dac/issue-spend-dac
                                              (:pubkey-hex trusted)
                                              (:privkey-bytes trusted)
                                              {:dac-id "dac-valid"
                                               :holder (:pubkey-hex holder)
                                               :cap cap
                                               :spent (min v-spent (dec cap))
                                               :issued-epoch 1
                                               :expiry-epoch (+ cur-ep 100)
                                               :allowed-ops #{:blob-put-chunk :blob-get-chunk :pointer-put :pointer-get}})
                                   untrusted-dac (spend-dac/issue-spend-dac
                                                  (:pubkey-hex untrusted)
                                                  (:privkey-bytes untrusted)
                                                  {:dac-id "dac-untrusted"
                                                   :holder (:pubkey-hex holder)
                                                   :cap cap
                                                   :spent 0
                                                   :issued-epoch 1
                                                   :expiry-epoch (+ cur-ep 100)})
                                   forged-map {:dac-id "forged"
                                               :type :spend-dac
                                               :issuer (:pubkey-hex trusted)
                                               :holder (:pubkey-hex holder)
                                               :cap 999999
                                               :spent 0
                                               :expiry-epoch (+ cur-ep 100)
                                               :signature "deadbeef"}
                                   opts {:current-epoch cur-ep
                                         :trusted-dac-anchors #{(:pubkey-hex trusted)}
                                         :op :blob-put-chunk
                                         :ledger-spent l-spent}
                                   v-ok (rpc/verify-storage-rpc-voucher-balance valid-dac opts)
                                   v-untrusted (rpc/verify-storage-rpc-voucher-balance untrusted-dac opts)
                                   v-forged (rpc/verify-storage-rpc-voucher-balance forged-map opts)
                                   v-nil (rpc/verify-storage-rpc-voucher-balance nil opts)
                                   expected-bal (max 0 (- cap (max (min v-spent (dec cap)) l-spent)))]
                               (and (true? (:ok? v-ok))
                                    (= expected-bal (:balance v-ok))
                                    (= "dac-valid" (:dac-id v-ok))
                                    (false? (:ok? v-untrusted))
                                    (= 0 (:balance v-untrusted))
                                    (= :invalid-voucher (:reason v-untrusted))
                                    (false? (:ok? v-forged))
                                    (= 0 (:balance v-forged))
                                    (= :invalid-voucher (:reason v-forged))
                                    (false? (:ok? v-nil))
                                    (= 0 (:balance v-nil))
                                    (= :missing-voucher (:reason v-nil))))))]
      (is (:pass? res) (pr-str res)))))

(deftest shadow-and-enforce-voucher-auth-telemetry-test
  (testing "Shadow mode counts voucher_auth_ok on verified paid vouchers (without inflating would_charge_count) and voucher_auth_failed on forged vouchers; enforce mode rejects forged vouchers"
    (let [cid-1 (apply str (repeat 64 "a"))
          cid-2 (apply str (repeat 64 "b"))
          cid-3 (apply str (repeat 64 "c"))
          shadow-pol {:metering-mode :shadow :write-ech-per-kib 2}
          enforce-pol {:metering-mode :enforce :write-ech-per-kib 2}
          ;; 1. Verified paid voucher in shadow -> voucher_auth_ok = 1, would_charge_count = 0
          [s1 r1] (rpc/reduce-storage-rpc-metering
                   (rpc/init-storage-metering-state)
                   {:op :blob-put-chunk :sender "alice" :cid cid-1 :bytes-count 1024
                    :voucher-present? true :voucher-verified? true :voucher-balance 10}
                   shadow-pol)
          ;; 2. Forged/invalid voucher in shadow -> voucher_auth_failed = 1, would_charge_count = 1
          [s2 r2] (rpc/reduce-storage-rpc-metering
                   s1
                   {:op :blob-put-chunk :sender "alice" :cid cid-2 :bytes-count 1024
                    :voucher-present? true :voucher-verified? false :voucher-balance 0}
                   shadow-pol)
          ;; 3. Missing voucher in shadow -> would_charge_count = 2, voucher_auth_failed stays 1
          [s3 _] (rpc/reduce-storage-rpc-metering
                  s2
                  {:op :blob-put-chunk :sender "alice" :cid cid-3 :bytes-count 1024
                   :voucher-present? false :voucher-verified? false :voucher-balance 0}
                  shadow-pol)
          ssum (rpc/storage-metering-status-summary s3 shadow-pol)
          ;; 4. Forged voucher in enforce -> rejected fail-closed + voucher_auth_failed = 1
          [e1 er1] (rpc/reduce-storage-rpc-metering
                    (rpc/init-storage-metering-state)
                    {:op :blob-put-chunk :sender "alice" :cid cid-2 :bytes-count 1024
                     :voucher-present? true :voucher-verified? false :voucher-balance 0}
                    enforce-pol)
          ;; 5. Valid paid voucher in enforce -> charged + voucher_auth_ok = 1
          [e2 er2] (rpc/reduce-storage-rpc-metering
                    e1
                    {:op :blob-put-chunk :sender "alice" :cid cid-1 :bytes-count 1024
                     :voucher-present? true :voucher-verified? true :voucher-balance 10}
                    enforce-pol)
          esum (rpc/storage-metering-status-summary e2 enforce-pol)]
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (= 1 (:voucher_auth_ok ssum)))
      (is (= 1 (:voucher_auth_failed ssum)))
      (is (= 2 (:would_charge_count ssum)))
      (is (false? (:ok? er1)))
      (is (= :storage-voucher-insufficient (:error er1)))
      (is (true? (:ok? er2)))
      (is (= 1 (:voucher_auth_ok esum)))
      (is (= 1 (:voucher_auth_failed esum)))
      (is (= 1 (:charged_count esum)))
      (is (= 1 (:rejected_unpaid_count esum))))))

(deftest storage-rpc-client-auto-attaches-voucher-with-unique-nonces-test
  (testing "storage-rpc-get-blob! and storage-rpc-put-artifact! auto-select signed Spend-DAC from state-atom with unique per-chunk :nonce so multi-chunk RPCs never hit :voucher-replay"
    (let [issuer (make-test-keypair)
          client (make-test-keypair)
          dac (spend-dac/issue-spend-dac
               (:pubkey-hex issuer)
               (:privkey-bytes issuer)
               {:dac-id "dac-auto-1"
                :holder (:pubkey-hex client)
                :cap 1000
                :spent 0
                :issued-epoch 1
                :expiry-epoch 500
                :allowed-ops #{:blob-put-chunk :blob-get-chunk :pointer-put :pointer-get}})
          state-atom (atom {:epoch 100
                            :spend-dacs {"dac-auto-1" dac}})
          ledger-atom (atom (rpc/init-voucher-ledger-state))
          seen-nonces (atom [])
          ;; Construct a 2-chunk payload (> 192 KiB? Use 10 bytes + server returning 5-byte slices to force 2 chunks cleanly)
          full-bytes #?(:clj (.getBytes "0123456789" "UTF-8")
                        :cljs (js/Uint8Array. [48 49 50 51 52 53 54 55 56 57]))
          expected-cid (crypto/sha256-hex full-bytes)
          rpc-ctx {:paid-reads-enabled? true
                   :current-epoch 100
                   :trusted-dac-anchors #{(:pubkey-hex issuer)}
                   :voucher-ledger-atom ledger-atom
                   :verified-sender (:pubkey-hex client)
                   :handlers
                   {:blob-get-chunk
                    (fn [p auth-ctx]
                      (let [v (:voucher auth-ctx)
                            off (long (or (:offset p) 0))
                            slice-bytes (if (zero? off)
                                          #?(:clj (.getBytes "01234" "UTF-8")
                                             :cljs (js/Uint8Array. [48 49 50 51 52]))
                                          #?(:clj (.getBytes "56789" "UTF-8")
                                             :cljs (js/Uint8Array. [53 54 55 56 57])))]
                        (swap! seen-nonces conj (:nonce v))
                        {:ok? true
                         :data {:cid expected-cid
                                :offset off
                                :length 5
                                :total-bytes 10
                                :bytes slice-bytes}}))}}
          mock-http-sender! (fn [_url wire-bytes _rpc-req on-done]
                              (let [res (rpc/try-dispatch-relay-rpc-envelope wire-bytes rpc-ctx)]
                                (on-done {:ok? true :rpc-res (:rpc-res res)})))
          result-box (atom nil)]
      (ln-shared/storage-rpc-get-blob!
       state-atom
       {:cid expected-cid :subnet "bitecho.org/dev"}
       {:pubkey-hex (:pubkey-hex client)
        :privkey-bytes (:privkey-bytes client)
        :relay-url "https://ns2.bitecho.org"
        :relay-only? true
        :wire-available? false}
       {:send-http-rpc! mock-http-sender!}
       #(reset! result-box %))
      (is (true? (:ok? @result-box)) (pr-str @result-box))
      (is (= 2 (count @seen-nonces)))
      (is (= 2 (count (set @seen-nonces))) "Every chunk RPC must carry a distinct :nonce to avoid :voucher-replay")
      (is (= 2 (get-in @ledger-atom [:diagnostics :charged]))))))

(deftest m1-browser-light-state-unwrap-and-l1-holder-binding-and-l2-anchor-filter-test
  (testing "M1: select-storage-rpc-voucher unwraps browser {:light-state ...} wrapper; L1: verify-storage-rpc-voucher-balance enforces :holder == :verified-sender; L2: skips untrusted/blank-issuer vouchers when :trusted-dac-anchors is provided"
    (let [trusted (make-test-keypair)
          untrusted (make-test-keypair)
          holder (make-test-keypair)
          attacker (make-test-keypair)
          good-dac (spend-dac/issue-spend-dac
                    (:pubkey-hex trusted)
                    (:privkey-bytes trusted)
                    {:dac-id "dac-trusted"
                     :holder (:pubkey-hex holder)
                     :cap 500
                     :spent 0
                     :issued-epoch 1
                     :expiry-epoch 400
                     :allowed-ops #{:blob-get-chunk :blob-put-chunk}})
          bad-anchor-dac (spend-dac/issue-spend-dac
                          (:pubkey-hex untrusted)
                          (:privkey-bytes untrusted)
                          {:dac-id "dac-untrusted-sooner"
                           :holder (:pubkey-hex holder)
                           :cap 999
                           :spent 0
                           :issued-epoch 1
                           :expiry-epoch 250
                           :allowed-ops #{:blob-get-chunk :blob-put-chunk}})
          browser-wrapper {:identity {:pubkey-hex (:pubkey-hex holder)}
                           :light-state {:epoch 100
                                         :trusted-dac-anchors #{(:pubkey-hex trusted)}
                                         :spend-dacs {"dac-untrusted-sooner" bad-anchor-dac
                                                      "dac-trusted" good-dac}}}
          sel (rpc/select-storage-rpc-voucher
               browser-wrapper
               {:op :blob-get-chunk :req-id "br-1"})
          v-holder-ok (rpc/verify-storage-rpc-voucher-balance
                       good-dac
                       {:current-epoch 100
                        :trusted-dac-anchors #{(:pubkey-hex trusted)}
                        :op :blob-put-chunk
                        :verified-sender (:pubkey-hex holder)})
          v-holder-mismatch (rpc/verify-storage-rpc-voucher-balance
                             good-dac
                             {:current-epoch 100
                              :trusted-dac-anchors #{(:pubkey-hex trusted)}
                              :op :blob-put-chunk
                              :verified-sender (:pubkey-hex attacker)})]
      (is (true? (:ok? sel)))
      (is (= "dac-trusted" (:dac-id sel)) "Must unwrap :light-state and skip untrusted issuer anchor")
      (is (= "br-1" (get-in sel [:voucher :nonce])))
      (is (true? (:ok? v-holder-ok)))
      (is (= 500 (:balance v-holder-ok)))
      (is (false? (:ok? v-holder-mismatch)))
      (is (= 0 (:balance v-holder-mismatch)))
      (is (= :holder-mismatch (:reason v-holder-mismatch))))))

(deftest resolve-trusted-dac-anchors-fallback-test
  (testing "FIX-STORAGE-PR4-TRUSTED-DAC-ANCHORS-FALLBACK: explicit :trusted-dac-anchors takes strict precedence; cold-boot fallback resolves :release-signers, :gate/trust-anchors, :subnet/trust-anchors, and Circle anchors"
    (let [explicit-kp (make-test-keypair)
          gate-kp (make-test-keypair)
          rel-kp (make-test-keypair)
          stranger-kp (make-test-keypair)
          holder-kp (make-test-keypair)
          circle-nexus (:nexus config/default-circle-member-pubkeys)
          inst {:policy {:subnet/gate {:gate/trust-anchors #{(:pubkey-hex gate-kp)}}}}
          ;; 1. Explicit override in config takes strict precedence (does NOT merge fallback/Circle)
          explicit-set (rpc/resolve-trusted-dac-anchors
                        {:trusted-dac-anchors #{(:pubkey-hex explicit-kp)}
                         :release-signers #{(:pubkey-hex rel-kp)}}
                        inst)
          ;; 2. Cold boot (no explicit :trusted-dac-anchors) merges release-signers + gate/trust-anchors + Circle anchors
          fallback-set (rpc/resolve-trusted-dac-anchors
                        {:release-signers #{(:pubkey-hex rel-kp)}}
                        inst)
          gate-dac (spend-dac/issue-spend-dac
                    (:pubkey-hex gate-kp)
                    (:privkey-bytes gate-kp)
                    {:dac-id "dac-gate-anchor"
                     :holder (:pubkey-hex holder-kp)
                     :cap 1000
                     :issued-epoch 1
                     :expiry-epoch 500
                     :allowed-ops #{:blob-get-chunk :blob-put-chunk}})
          stranger-dac (spend-dac/issue-spend-dac
                        (:pubkey-hex stranger-kp)
                        (:privkey-bytes stranger-kp)
                        {:dac-id "dac-stranger"
                         :holder (:pubkey-hex holder-kp)
                         :cap 1000
                         :issued-epoch 1
                         :expiry-epoch 500
                         :allowed-ops #{:blob-get-chunk :blob-put-chunk}})]
      (is (= #{(:pubkey-hex explicit-kp)} explicit-set))
      (is (not (contains? explicit-set (:pubkey-hex gate-kp))))
      (is (not (contains? explicit-set circle-nexus)))
      (is (contains? fallback-set (:pubkey-hex gate-kp)))
      (is (contains? fallback-set (:pubkey-hex rel-kp)))
      (is (contains? fallback-set circle-nexus))
      (is (not (contains? fallback-set (:pubkey-hex stranger-kp))))
      ;; End-to-end cryptographic verification using fallback-set
      (let [v-ok (rpc/verify-storage-rpc-voucher-balance
                  gate-dac
                  {:current-epoch 100
                   :trusted-dac-anchors fallback-set
                   :op :blob-get-chunk
                   :verified-sender (:pubkey-hex holder-kp)})
            v-bad (rpc/verify-storage-rpc-voucher-balance
                   stranger-dac
                   {:current-epoch 100
                    :trusted-dac-anchors fallback-set
                    :op :blob-get-chunk
                    :verified-sender (:pubkey-hex holder-kp)})]
        (is (true? (:ok? v-ok)))
        (is (= 1000 (:balance v-ok)))
        (is (false? (:ok? v-bad)))
        (is (= :invalid-voucher (:reason v-bad))))
      #?(:clj
         (testing "JVM build-jvm-rpc-ctx uses resolve-trusted-dac-anchors fallback on cold boot and increments :voucher-auth-ok in :shadow"
           (let [meter-atom (atom (rpc/init-storage-metering-state))
                 voucher-atom (atom (rpc/init-voucher-ledger-state))
                 subnet-atom (atom inst)
                 ctx (shell-http/build-jvm-rpc-ctx
                      (atom {})
                      {:subnet-atom subnet-atom}
                      {:current-epoch 100
                       :storage-metering-mode :shadow
                       :storage-metering-atom meter-atom
                       :voucher-ledger-atom voucher-atom})]
             (is (contains? (:trusted-dac-anchors ctx) (:pubkey-hex gate-kp)))
             (is (contains? (:trusted-dac-anchors ctx) circle-nexus))
             (is (not (contains? (:trusted-dac-anchors ctx) (:pubkey-hex stranger-kp))))
             (let [v-ok (rpc/verify-storage-rpc-voucher-balance
                         gate-dac
                         {:current-epoch 100
                          :trusted-dac-anchors (:trusted-dac-anchors ctx)
                          :op :blob-get-chunk
                          :verified-sender (:pubkey-hex holder-kp)})
                   v-bad (rpc/verify-storage-rpc-voucher-balance
                          stranger-dac
                          {:current-epoch 100
                           :trusted-dac-anchors (:trusted-dac-anchors ctx)
                           :op :blob-get-chunk
                           :verified-sender (:pubkey-hex holder-kp)})]
               (is (true? (:ok? v-ok)))
               (is (false? (:ok? v-bad))))))))))
