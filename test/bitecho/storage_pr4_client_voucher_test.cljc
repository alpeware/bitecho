(ns bitecho.storage-pr4-client-voucher-test
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.shell.browser :as browser]
            #?(:clj [bitecho.shell.http :as shell-http])
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.java.shell :as sh])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.clojure-test :refer [defspec]]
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
          derived-pid (:principal-id (ln-shared/identity->mldsa65-signer client))
          dac (spend-dac/issue-spend-dac
               (:pubkey-hex issuer)
               (:privkey-bytes issuer)
               {:dac-id "dac-auto-1"
                :holder derived-pid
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
                   :rotation-registry {:aliases {(:pubkey-hex client) derived-pid
                                                 derived-pid (:pubkey-hex client)}}
                   :voucher-ledger-read-fn #(deref ledger-atom)
                   :voucher-charge-fn (fn [reduce-fn]
                                        (let [box (volatile! nil)]
                                          (swap! ledger-atom
                                                 (fn [st]
                                                   (let [[st' r] (reduce-fn st)]
                                                     (vreset! box r)
                                                     st')))
                                          @box))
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

(defn- make-test-cursor
  "Mimics `node_main.cljs/cursor`: an IDeref/IReset/ISwap lens over a single-authority
   root atom (NOT an instance of `cljs.core/Atom` in CLJS)."
  [root-atom ks]
  #?(:clj
     (reify
       clojure.lang.IDeref
       (deref [_] (get-in @root-atom ks))
       clojure.lang.IAtom
       (reset [_ new-val]
         (swap! root-atom assoc-in ks new-val)
         new-val)
       (swap [_ f]
         (get-in (swap! root-atom update-in ks f) ks))
       (swap [_ f a]
         (get-in (swap! root-atom update-in ks f a) ks))
       (swap [_ f a b]
         (get-in (swap! root-atom update-in ks f a b) ks))
       (swap [_ f a b args]
         (get-in (swap! root-atom update-in ks #(apply f % a b args)) ks))
       (compareAndSet [_ oldv newv]
         (let [cur (get-in @root-atom ks)]
           (if (= cur oldv)
             (do (swap! root-atom assoc-in ks newv) true)
             false))))
     :cljs
     (reify
       IDeref
       (-deref [_] (get-in @root-atom ks))
       IReset
       (-reset! [_ new-val]
         (swap! root-atom assoc-in ks new-val)
         new-val)
       ISwap
       (-swap! [_ f]
         (get-in (swap! root-atom update-in ks f) ks))
       (-swap! [_ f a]
         (get-in (swap! root-atom update-in ks f a) ks))
       (-swap! [_ f a b]
         (get-in (swap! root-atom update-in ks f a b) ks))
       (-swap! [_ f a b xs]
         (get-in (swap! root-atom update-in ks #(apply f % a b xs)) ks)))))

(deftest cursor-atom-instance-voucher-attachment-and-diagnostics-test
  (testing "FIX-STORAGE-RPC-ENFORCE-CURSOR-AND-COLD-BLOB-READ: atom-instance? recognizes cursor/lens reifications (IDeref+IReset+ISwap), attach-publish-rpc-context captures :storage-rpc-state-snapshot, storage-rpc-get-blob! attaches vouchers, and diagnostics increment on the cursor"
    (let [root (atom {:core {:epoch 100}})
          lens (make-test-cursor root [:core])]
      (is (true? (ln-shared/atom-instance? (atom {}))))
      (is (true? (ln-shared/atom-instance? lens)))
      (is (false? (ln-shared/atom-instance? nil)))
      (is (false? (ln-shared/atom-instance? {})))
      (is (false? (ln-shared/atom-instance? "not-an-atom"))))
    (let [issuer (make-test-keypair)
          client (make-test-keypair)
          derived-pid (:principal-id (ln-shared/identity->mldsa65-signer client))
          dac (spend-dac/issue-spend-dac
               (:pubkey-hex issuer)
               (:privkey-bytes issuer)
               {:dac-id "dac-cursor-1"
                :holder derived-pid
                :cap 1000
                :spent 0
                :issued-epoch 1
                :expiry-epoch 500
                :allowed-ops #{:blob-put-chunk :blob-get-chunk :pointer-put :pointer-get}})
          root (atom {:core {:epoch 100
                             :spend-dacs {"dac-cursor-1" dac}
                             :diagnostics {}}})
          lens (make-test-cursor root [:core])
          enriched (ln-shared/attach-publish-rpc-context
                    {:blob {:blob/cid "deadbeef"}}
                    {:pubkey-hex (:pubkey-hex client)}
                    lens
                    {"spend_dac_id" "dac-cursor-1"})
          full-bytes #?(:clj (.getBytes "cursor-voucher-ok" "UTF-8")
                        :cljs (js/Uint8Array. [99 117 114 115 111 114]))
          expected-cid (crypto/sha256-hex full-bytes)
          seen-vouchers (atom [])
          ledger-atom (atom (rpc/init-voucher-ledger-state))
          rpc-ctx {:paid-reads-enabled? true
                   :current-epoch 100
                   :trusted-dac-anchors #{(:pubkey-hex issuer)}
                   :rotation-registry {:aliases {(:pubkey-hex client) derived-pid
                                                 derived-pid (:pubkey-hex client)}}
                   :voucher-ledger-read-fn #(deref ledger-atom)
                   :voucher-charge-fn (fn [reduce-fn]
                                        (let [box (volatile! nil)]
                                          (swap! ledger-atom
                                                 (fn [st]
                                                   (let [[st' r] (reduce-fn st)]
                                                     (vreset! box r)
                                                     st')))
                                          @box))
                   :verified-sender (:pubkey-hex client)
                   :handlers
                   {:blob-get-chunk
                    (fn [_p auth-ctx]
                      (swap! seen-vouchers conj (:voucher auth-ctx))
                      {:ok? true
                       :data {:cid expected-cid
                              :offset 0
                              :length #?(:clj (alength ^bytes full-bytes)
                                         :cljs (.-length full-bytes))
                              :total-bytes #?(:clj (alength ^bytes full-bytes)
                                              :cljs (.-length full-bytes))
                              :bytes full-bytes}})}}
          mock-http-sender! (fn [_url wire-bytes _rpc-req on-done]
                              (let [res (rpc/try-dispatch-relay-rpc-envelope wire-bytes rpc-ctx)]
                                (on-done {:ok? true :rpc-res (:rpc-res res)})))
          ok-box (atom nil)
          miss-box (atom nil)]
      (is (= 100 (get-in enriched [:storage-rpc-state-snapshot :epoch])))
      (is (contains? (get-in enriched [:storage-rpc-state-snapshot :spend-dacs]) "dac-cursor-1"))
      (is (= "dac-cursor-1" (:spend-dac-id enriched)))
      (ln-shared/storage-rpc-get-blob!
       lens
       {:cid expected-cid :subnet "devnet.bitecho.org"}
       {:pubkey-hex (:pubkey-hex client)
        :privkey-bytes (:privkey-bytes client)
        :relay-url "https://ns3.bitecho.org"
        :relay-only? true
        :wire-available? false}
       {:send-http-rpc! mock-http-sender!}
       #(reset! ok-box %))
      (is (true? (:ok? @ok-box)) (pr-str @ok-box))
      (is (= 1 (count @seen-vouchers)))
      (is (= "dac-cursor-1" (:dac-id (first @seen-vouchers))))
      (ln-shared/storage-rpc-get-blob!
       lens
       {:cid expected-cid :subnet "devnet.bitecho.org" :spend-dac-id "dac-missing"}
       {:pubkey-hex (:pubkey-hex client)
        :privkey-bytes (:privkey-bytes client)
        :relay-url "https://ns3.bitecho.org"
        :relay-only? true
        :wire-available? false}
       {:send-http-rpc! mock-http-sender!}
       #(reset! miss-box %))
      (is (pos? (long (get-in @root [:core :diagnostics :storage-voucher-not-found] 0)))
          "Diagnostics recorded via cursor lens must update the underlying root atom")))
  (testing "Generative property: attach-publish-rpc-context produces identical :storage-rpc-state-snapshot for plain atoms and cursor lenses"
    (let [res (tc/quick-check
               40
               (prop/for-all [ep (gen/choose 0 500000)
                              dac-count (gen/choose 0 4)]
                             (let [dacs (into {}
                                              (for [i (range dac-count)]
                                                [(str "dac-" i) {:dac-id (str "dac-" i) :cap 100}]))
                                   st {:epoch ep :spend-dacs dacs :faucet-spend-dacs {}}
                                   plain-a (atom st)
                                   cursor-a (make-test-cursor (atom {:core st}) [:core])
                                   e1 (ln-shared/attach-publish-rpc-context {:k 1} {:pubkey-hex "aa"} plain-a {})
                                   e2 (ln-shared/attach-publish-rpc-context {:k 1} {:pubkey-hex "aa"} cursor-a {})]
                               (and (= (:storage-rpc-state-snapshot e1) (:storage-rpc-state-snapshot e2))
                                    (= ep (get-in e2 [:storage-rpc-state-snapshot :epoch]))
                                    (= dac-count (count (get-in e2 [:storage-rpc-state-snapshot :spend-dacs])))))))]
      (is (:pass? res) (pr-str res)))))

(deftest disk-blob-candidate-paths-sharded-and-fail-closed-test
  (testing "rpc/disk-blob-candidate-paths checks sharded blobs/<2-char>/<cid> before legacy flat blobs/<cid> and fails closed on invalid/traversal CIDs"
    (let [cid-upper "EAD12A989E44DC327ABCAD987C0964B7F8CB2AB32F8E7A89AB005A527051CD4E"
          cid-lower "ead12a989e44dc327abcad987c0964b7f8cb2ab32f8e7a89ab005a527051cd4e"
          paths (rpc/disk-blob-candidate-paths ["/var/lib/bitecho/" nil "" "/var/lib/bitecho" "/srv/infra"] cid-upper)]
      (is (= [["/var/lib/bitecho" "blobs" "ea" cid-lower]
              ["/var/lib/bitecho" "blobs" cid-lower]
              ["/srv/infra" "blobs" "ea" cid-lower]
              ["/srv/infra" "blobs" cid-lower]]
             paths))
      (doseq [bad [nil "" "   " "../etc/passwd" "deadbeef" (str cid-lower "/../x")]]
        (is (= [] (rpc/disk-blob-candidate-paths ["/var/lib/bitecho"] bad))
            (str "Expected fail-closed empty candidates for invalid CID: " (pr-str bad))))))
  (testing "Generative property: valid 64-hex CIDs always yield sharded path before flat path with lowercase 2-char prefix"
    (let [hex-ch (gen/elements (vec "0123456789abcdefABCDEF"))
          cid-gen (gen/fmap #(apply str %) (gen/vector hex-ch 64))
          res (tc/quick-check
               50
               (prop/for-all [cid cid-gen]
                             (let [norm (str/lower-case cid)
                                   out (rpc/disk-blob-candidate-paths ["/data/state"] cid)]
                               (and (= 2 (count out))
                                    (= ["/data/state" "blobs" (subs norm 0 2) norm] (first out))
                                    (= ["/data/state" "blobs" norm] (second out))))))]
      (is (:pass? res) (pr-str res)))))

(deftest storage-rpc-artifact-put-skips-trailing-legacy-rep-envelope-and-jvm-infra-keys-acl-test
  (testing "FIX-STORAGE-RPC-SPEND-DAC-DEFAULTS-AND-INFRA-PARITY: pure helper suppresses trailing legacy rep-envelope when Storage-RPC already succeeded"
    (is (false? (ln-shared/emit-legacy-artifact-rep-envelopes? {:ok? true :transport :http})))
    (is (false? (ln-shared/emit-legacy-artifact-rep-envelopes? {:ok? true :transport :wire})))
    (is (false? (ln-shared/emit-legacy-artifact-rep-envelopes? {:ok? true :storage-rpc? true})))
    (is (true? (ln-shared/emit-legacy-artifact-rep-envelopes? {:ok? true :endpoints ["https://ns1.bitecho.org"]})))
    (is (false? (ln-shared/emit-legacy-artifact-rep-envelopes? {:ok? false :endpoints ["https://ns1.bitecho.org"]}))))
  #?(:clj
     (testing "JVM shell/infra.clj delegates default-infra-policy to core/infra.cljc which includes keys/* allowlist rule for doc-blog-signers"
       (let [shell-src (slurp "src/bitecho/shell/infra.clj")
             core-src (slurp "src/bitecho/core/infra.cljc")]
         (is (str/includes? shell-src "(core-infra/default-infra-policy opts)"))
         (is (str/includes? core-src "{:pattern \"keys/*\"           :principal {:type :allowlist :signers doc-blog-signers}}"))))))

(defspec ^{:doc "Bug B1: prepare/ensure-self-signed-storage-voucher binds :holder to :holder-id (echp1...) while keeping :issuer = Ed25519 anchor, re-provisions stale mismatched cached vouchers, and verifies cleanly for unrotated Envelope-v2 senders."}
  prop-b1-self-signed-voucher-holder-id-env2-unrotated 25
  (let [kp (crypto/generate-keypair "b1-holder-id-ed25519-seed")
        pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        priv (:private kp)
        derived-pid (:principal-id (ln-shared/identity->mldsa65-signer {:pubkey-hex pub-hex
                                                                        :privkey-bytes priv}))
        other-kp (crypto/generate-keypair "b1-other-actor-seed")
        other-pid (:principal-id (ln-shared/identity->mldsa65-signer {:pubkey-hex (str/lower-case (basalt/bytes->hex (:public other-kp)))
                                                                      :privkey-bytes (:private other-kp)}))]
    (prop/for-all [ep (gen/choose 100 500000)
                   cap (gen/choose 100 200000)
                   op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-put :pointer-get])
                   stale-cached? gen/boolean
                   pass-holder-id? gen/boolean]
                  (let [stale-dac (when stale-cached?
                                    (spend-dac/issue-spend-dac
                                     pub-hex priv
                                     {:dac-id (rpc/auto-storage-voucher-dac-id "vdac-browser-storage" (max 1 (- ep 5)) pub-hex)
                                      :holder pub-hex
                                      :cap cap
                                      :issued-epoch (max 1 (- ep 5))
                                      :expiry-epoch (+ ep 1000)
                                      :allowed-ops spend-dac/default-faucet-allowed-ops}))
                        init-st (cond-> {:epoch ep}
                                  stale-dac (assoc :spend-dacs {(:dac-id stale-dac) stale-dac}))
                        opts (cond-> {:op op
                                      :pubkey-hex pub-hex
                                      :privkey-bytes priv
                                      :current-epoch ep
                                      :cap cap
                                      :req-id "req-b1-1"
                                      :dac-id-prefix "vdac-browser-storage"}
                               pass-holder-id? (assoc :holder-id derived-pid))
                        prep (rpc/prepare-self-signed-storage-voucher-unsigned init-st opts)
                        ens (rpc/ensure-self-signed-storage-voucher init-st opts)
                        v (:voucher ens)
                        expected-holder (if pass-holder-id? derived-pid pub-hex)
                        v-ok (rpc/verify-storage-rpc-voucher-balance
                              v
                              {:current-epoch ep
                               :trusted-dac-anchors #{pub-hex}
                               :op op
                               :require-verified-sender? true
                               :verified-sender expected-holder})
                        v-wrong (rpc/verify-storage-rpc-voucher-balance
                                 v
                                 {:current-epoch ep
                                  :trusted-dac-anchors #{pub-hex}
                                  :op op
                                  :require-verified-sender? true
                                  :verified-sender other-pid})]
                    (and (true? (:ok? prep))
                         (true? (:ok? ens))
                         (if pass-holder-id?
                           (and (true? (:needs-sign? prep))
                                (true? (:provisioned? ens))
                                (= derived-pid (:holder v)))
                           (= pub-hex (:holder v)))
                         (= pub-hex (:issuer v))
                         (true? (:ok? v-ok))
                         (= cap (:balance v-ok))
                         (false? (:ok? v-wrong))
                         (= :holder-mismatch (:reason v-wrong)))))))

(defspec ^{:doc "Bug B2: select-storage-rpc-voucher normalizes string-keyed JS explicit vouchers (kebab/snake/camel/wrapped) identically to keyword-keyed EDN vouchers."}
  prop-b2-select-storage-rpc-voucher-string-keyed-explicit-voucher 30
  (let [issuer (make-test-keypair)
        holder (make-test-keypair)]
    (prop/for-all [ep (gen/choose 100 500000)
                   cap (gen/choose 50 10000)
                   spent (gen/choose 0 40)
                   req-n (gen/choose 1 99999)
                   op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-put :pointer-get])
                   key-style (gen/elements [:kebab-str :snake-str :camel-str :wrapped-kebab-str])
                   colon-type? gen/boolean]
                  (let [dac (spend-dac/issue-spend-dac
                             (:pubkey-hex issuer)
                             (:privkey-bytes issuer)
                             {:dac-id (str "dac-b2-" req-n)
                              :holder (:pubkey-hex holder)
                              :cap cap
                              :spent spent
                              :issued-epoch (max 1 (- ep 10))
                              :expiry-epoch (+ ep 500)
                              :allowed-ops #{:blob-get-chunk :blob-put-chunk :pointer-put :pointer-get}})
                        type-str (if colon-type? ":spend-dac" "spend-dac")
                        ops-vec (mapv name (:allowed-ops dac))
                        js-map (case key-style
                                 :kebab-str
                                 {"dac-id" (:dac-id dac)
                                  "type" type-str
                                  "issuer" (:issuer dac)
                                  "holder" (:holder dac)
                                  "cap" (:cap dac)
                                  "issued-epoch" (:issued-epoch dac)
                                  "expiry-epoch" (:expiry-epoch dac)
                                  "spent" (:spent dac)
                                  "revoked?" false
                                  "allowed-ops" ops-vec
                                  "signature" (:signature dac)}

                                 :snake-str
                                 {"dac_id" (:dac-id dac)
                                  "type" type-str
                                  "issuer" (:issuer dac)
                                  "holder" (:holder dac)
                                  "cap" (:cap dac)
                                  "issued_epoch" (:issued-epoch dac)
                                  "expiry_epoch" (:expiry-epoch dac)
                                  "spent" (:spent dac)
                                  "revoked" false
                                  "allowed_ops" ops-vec
                                  "signature" (:signature dac)}

                                 :camel-str
                                 {"dacId" (:dac-id dac)
                                  "type" type-str
                                  "issuer" (:issuer dac)
                                  "holder" (:holder dac)
                                  "cap" (:cap dac)
                                  "issuedEpoch" (:issued-epoch dac)
                                  "expiryEpoch" (:expiry-epoch dac)
                                  "spent" (:spent dac)
                                  "revoked" false
                                  "allowedOps" ops-vec
                                  "signature" (:signature dac)}

                                 :wrapped-kebab-str
                                 {"spend-dac"
                                  {"dac-id" (:dac-id dac)
                                   "type" type-str
                                   "issuer" (:issuer dac)
                                   "holder" (:holder dac)
                                   "cap" (:cap dac)
                                   "issued-epoch" (:issued-epoch dac)
                                   "expiry-epoch" (:expiry-epoch dac)
                                   "spent" (:spent dac)
                                   "revoked?" false
                                   "allowed-ops" ops-vec
                                   "signature" (:signature dac)}})
                        req-id (str "b2-req-" req-n)
                        sel-edn (rpc/select-storage-rpc-voucher {} {:op op :explicit-voucher dac :current-epoch ep :req-id req-id})
                        sel-js (rpc/select-storage-rpc-voucher {} {:op op :explicit-voucher js-map :current-epoch ep :req-id req-id})
                        sel-bad (rpc/select-storage-rpc-voucher {} {:op op :explicit-voucher (assoc (if (= key-style :wrapped-kebab-str) (get js-map "spend-dac") js-map) "type" "admission-dac") :current-epoch ep :req-id req-id})
                        ver (rpc/verify-storage-rpc-voucher-balance
                             (:voucher sel-js)
                             {:current-epoch ep
                              :trusted-dac-anchors #{(:pubkey-hex issuer)}
                              :op op
                              :require-verified-sender? true
                              :verified-sender (:pubkey-hex holder)})]
                    (and (true? (:ok? sel-edn))
                         (true? (:ok? sel-js))
                         (= :explicit (:source sel-js))
                         (= (:voucher sel-edn) (:voucher sel-js))
                         (= (:remaining-ech sel-edn) (:remaining-ech sel-js))
                         (true? (:ok? ver))
                         (= (- cap spent) (:balance ver))
                         (false? (:ok? sel-bad))
                         (= :storage-voucher-ineligible (:error sel-bad)))))))

(deftest b1-b3-browser-voucher-helpers-wiring-and-tracker-403-ux-test
  (testing "B1 pure helpers: merge-browser-storage-voucher-dacs evicts stale mismatched vdac-browser-storage-* while preserving unrelated entries; best-known-browser-epoch picks max epoch"
    (let [kp (crypto/generate-keypair "b1-helper-seed")
          pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
          pid (:principal-id (ln-shared/identity->mldsa65-signer {:pubkey-hex pub-hex
                                                                  :privkey-bytes (:private kp)}))
          stale-id "vdac-browser-storage-100-aaaaaaaaaaaa"
          fresh-id "vdac-browser-storage-200-aaaaaaaaaaaa"
          merged (browser/merge-browser-storage-voucher-dacs
                  {stale-id {:dac-id stale-id :holder pub-hex :issuer pub-hex}
                   "vdac-concurrent-existing-1" {:dac-id "vdac-concurrent-existing-1" :holder pub-hex}
                   "faucet-dac-9" {:dac-id "faucet-dac-9" :holder pub-hex}}
                  {fresh-id {:dac-id fresh-id :holder pid :issuer pub-hex}}
                  pid)]
      (is (not (contains? merged stale-id)) "Stale mismatched vdac-browser-storage-* must be evicted")
      (is (contains? merged fresh-id) "Fresh echp1-bound voucher must be present")
      (is (contains? merged "vdac-concurrent-existing-1") "Unrelated existing entry must not be clobbered")
      (is (contains? merged "faucet-dac-9") "Faucet DAC must be preserved")
      (is (= 365432 (browser/best-known-browser-epoch {:light-state {:epoch 0 :account {:finalized-epoch 365432}}})))
      (is (= 365999 (browser/best-known-browser-epoch {:light-state {:epoch 100 :latest-checkpoint {:epoch 365999}}})))
      (is (= 0 (browser/best-known-browser-epoch {:light-state {}})))))
  #?(:clj
     (testing "B1 browser_main.cljs wiring: :holder-id resolution, cold-refresh /statusz epoch fetch, and eager hydrate-browser-live-mldsa65! in init-node"
       (let [bm-src (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? bm-src "browser/resolve-browser-principal-summary"))
         (is (str/includes? bm-src ":holder-id"))
         (is (str/includes? bm-src "browser/merge-browser-storage-voucher-dacs"))
         (is (str/includes? bm-src "/statusz?format=json"))
         (let [init-idx (.indexOf bm-src "(defn init-node")
               poll-idx (.indexOf bm-src "(defn start-browser-relay-poll!")
               init-body (when (and (>= init-idx 0) (> poll-idx init-idx))
                           (subs bm-src init-idx poll-idx))]
           (is (some? init-body))
           (is (str/includes? init-body "(hydrate-browser-live-mldsa65! node-atom)")
               "init-node must eagerly hydrate :live-mldsa65 when unlocked")))))
  #?(:clj
     (testing "B3 web/app/tracker/tracker.js shows actionable /app/ unlock/pair UX on HTTP 403 while preserving fallback error on non-403"
       (let [js-script
             (str "const t = require('./web/app/tracker/tracker.js');"
                  "(async () => {"
                  "  global.fetch = async () => ({ ok: false, status: 403, text: async () => 'forbidden' });"
                  "  let err403 = null;"
                  "  try { await t.requestStandaloneReadOnly(); } catch (e) { err403 = e.message; }"
                  "  const expected403 = 'Unlock and connect your member identity in /app/ (same browser) so the read-only MCP bridge can sign bitecho.org/dev tracker reads.';"
                  "  if (err403 !== expected403) throw new Error('Expected 403 UX message, got: ' + err403);"
                  "  global.fetch = async () => ({ ok: false, status: 500, text: async () => 'err' });"
                  "  let err500 = null;"
                  "  try { await t.requestStandaloneReadOnly(); } catch (e) { err500 = e.message; }"
                  "  const expected500 = 'Unable to load plans/tracker.edn via MCP bridge or standalone read-only endpoints.';"
                  "  if (err500 !== expected500) throw new Error('Expected 500 fallback message, got: ' + err500);"
                  "  console.log('TRACKER_403_UX_OK');"
                  "})().catch((e) => { console.error(e); process.exit(1); });")
             res (sh/sh "node" "-e" js-script)]
         (is (= 0 (:exit res)) (str "tracker.js 403 UX check failed: " (:err res) " " (:out res)))))))
