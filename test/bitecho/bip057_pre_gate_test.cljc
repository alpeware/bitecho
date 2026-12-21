(ns bitecho.bip057-pre-gate-test
  "BIP-057 Pre-Phase 1 Gate Strict-TDD tests:
   - Closes `b88a897 M1` (`:defer-voucher-commit? true` avoids 1-ECH pre-debit `[dac-id req-id]` collision).
   - Closes `rpc.cljc:443` 1-epoch nullifier bypass across all retained buckets + monotonic `:seq` HWM.
   - Closes `verify-storage-rpc-voucher-balance` `nil` `:verified-sender` bypass + 64/88-hex Ed25519 SPKI normalization.
   - Closes `BIP-056` Wave 2b `L1` (`verify-signed-pointer-for-plugin-install` subnet/path scope assertion)."
  (:require
   [bitecho.core.data :as data]
   [bitecho.crypto :as crypto]
   [bitecho.economy.spend-dac :as spend-dac]
   [bitecho.fressian :as fressian]
   [bitecho.transport.plugin-rpc :as plugin-rpc]
   [bitecho.transport.rpc :as rpc]
   [clojure.test :refer [deftest is testing]]
   [clojure.test.check :as tc]
   [clojure.test.check.generators :as gen]
   [clojure.test.check.properties :as prop]))

(defn- make-test-spend-dac
  [issuer-kp holder-hex cap ops]
  (spend-dac/issue-spend-dac
   (fressian/bytes->hex (:public issuer-kp))
   (:private issuer-kp)
   {:holder holder-hex
    :cap cap
    :issued-epoch 0
    :expiry-epoch 100000
    :allowed-ops ops
    :dac-id (str "dac-pregate-" (crypto/sha256-hex (fressian/utf8->bytes (str holder-hex "-" cap))))}))

(deftest prop-nullifier-multi-epoch-and-monotonic-seq-hwm-test
  (testing "BIP-057 Pre-Gate (Twin A H6): spent [dac-id nonce] rejected across retained epochs E..E+15 and monotonic :seq HWM rejects replays even at E+100"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-hex (fressian/bytes->hex (:public holder-kp))
          dac (make-test-spend-dac issuer-kp holder-hex 10000 #{:datalog-query :blob-get-chunk})
          base-opts {:trusted-dac-anchors #{issuer-hex}
                     :revoked-dacs #{}
                     :charge-amount 100}
          res (tc/quick-check
               25
               (prop/for-all [ep-delta (gen/choose 0 15)
                              seq-a (gen/choose 1 50)]
                             (let [ep0 1000
                                   req1 {:op :datalog-query
                                         :req-id (str "req-a-" seq-a)
                                         :voucher (assoc dac :nonce (str "n-" seq-a))}
                                   [st1 r1] (rpc/reduce-rpc-voucher-charge
                                             (rpc/init-voucher-ledger-state)
                                             req1
                                             (assoc base-opts :current-epoch ep0))
                                   [_st2 r2] (rpc/reduce-rpc-voucher-charge
                                              st1
                                              req1
                                              (assoc base-opts :current-epoch (+ ep0 ep-delta)))
                                   ;; Monotonic :seq HWM test across 100 epochs (beyond 16-epoch bucket window)
                                   req-s1 {:op :datalog-query
                                           :req-id "req-seq-1"
                                           :voucher (assoc dac :nonce "sn-1" :seq seq-a)}
                                   req-s-replay {:op :datalog-query
                                                 :req-id "req-seq-replay"
                                                 :voucher (assoc dac :nonce "sn-2" :seq seq-a)}
                                   req-s-next {:op :datalog-query
                                               :req-id "req-seq-next"
                                               :voucher (assoc dac :nonce "sn-3" :seq (inc seq-a))}
                                   [sts1 rs1] (rpc/reduce-rpc-voucher-charge
                                               (rpc/init-voucher-ledger-state)
                                               req-s1
                                               (assoc base-opts :current-epoch ep0))
                                   [_sts2 rs-replay] (rpc/reduce-rpc-voucher-charge
                                                      sts1
                                                      req-s-replay
                                                      (assoc base-opts :current-epoch (+ ep0 100)))
                                   [sts3 rs-next] (rpc/reduce-rpc-voucher-charge
                                                   sts1
                                                   req-s-next
                                                   (assoc base-opts :current-epoch (+ ep0 100)))]
                               (and (true? (:ok? r1))
                                    (false? (:ok? r2))
                                    (= :voucher-replay (:error r2))
                                    (true? (:ok? rs1))
                                    (false? (:ok? rs-replay))
                                    (= :voucher-replay (:error rs-replay))
                                    (true? (:ok? rs-next))
                                    (= (inc seq-a) (get-in sts3 [:seen-seq-hwm (:dac-id dac)]))))))]
      (is (:pass? res) (pr-str res)))))

(deftest enforce-rpc-voucher-policy-defer-commit-no-predebit-collision-test
  (testing "BIP-057 Pre-Gate (b88a897 M1): :defer-voucher-commit? true validates without 1-ECH pre-debit so variable-price commit charges exact 100 ECH with same req-id"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-hex (fressian/bytes->hex (:public holder-kp))
          dac (make-test-spend-dac issuer-kp holder-hex 500 #{:datalog-query})
          ledger-atom (atom (rpc/init-voucher-ledger-state))
          req {:op :datalog-query
               :req-id "dl-req-42"
               :voucher dac}
          opts {:paid-reads-enabled? true
                :defer-voucher-commit? true
                :current-epoch 1000
                :trusted-dac-anchors #{issuer-hex}
                :revoked-dacs #{}
                :verified-sender holder-hex
                :voucher-ledger-read-fn #(deref ledger-atom)}
          vp (rpc/enforce-rpc-voucher-policy :http req opts)]
      (is (true? (:ok? vp)))
      (is (false? (:charged? vp)))
      (is (= 0 (get-in @ledger-atom [:spent (:dac-id dac)] 0)))
      ;; Now commit exact 100 ECH using the same req-id — must NOT hit :voucher-replay!
      (let [[st' res] (rpc/reduce-rpc-voucher-charge
                       @ledger-atom
                       req
                       {:current-epoch 1000
                        :trusted-dac-anchors #{issuer-hex}
                        :revoked-dacs #{}
                        :charge-amount 100})]
        (is (true? (:ok? res)))
        (is (= 100 (:spent res)))
        (is (= 400 (:remaining res)))
        (is (= 100 (get-in st' [:spent (:dac-id dac)])))))))

(deftest verify-storage-rpc-voucher-balance-nil-sender-and-spki-norm-test
  (testing "BIP-057 Pre-Gate (Twin A L1): :require-verified-sender? true rejects nil sender; 88-hex SPKI matches raw 64-hex Ed25519 canonically"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          other-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-spki (fressian/bytes->hex (:public holder-kp))
          other-spki (fressian/bytes->hex (:public other-kp))
          raw64 (if (= 88 (count holder-spki)) (subs holder-spki 24) holder-spki)
          dac (make-test-spend-dac issuer-kp holder-spki 250 #{:datalog-query})
          base-opts {:current-epoch 1000
                     :trusted-dac-anchors #{issuer-hex}
                     :revoked-dacs #{}
                     :op :datalog-query
                     :require-verified-sender? true}]
      (is (= raw64 (rpc/canonical-principal-str holder-spki)))
      (is (= raw64 (rpc/canonical-principal-str raw64)))
      (let [r-nil (rpc/verify-storage-rpc-voucher-balance dac (assoc base-opts :verified-sender nil))]
        (is (false? (:ok? r-nil)))
        (is (= :missing-verified-sender (:reason r-nil))))
      (let [r-raw64 (rpc/verify-storage-rpc-voucher-balance dac (assoc base-opts :verified-sender raw64))]
        (is (true? (:ok? r-raw64)))
        (is (= 250 (:balance r-raw64))))
      (let [r-other (rpc/verify-storage-rpc-voucher-balance dac (assoc base-opts :verified-sender other-spki))]
        (is (false? (:ok? r-other)))
        (is (= :holder-mismatch (:reason r-other)))))))

(deftest plugin-pointer-scope-assert-test
  (testing "BIP-057 Pre-Gate (BIP-056 Wave 2b L1): verify-signed-pointer-for-plugin-install asserts :pointer/subnet and :pointer/path when supplied"
    (let [auth-kp (crypto/generate-keypair)
          auth-hex (fressian/bytes->hex (:public auth-kp))
          mcid (crypto/sha256-hex (fressian/utf8->bytes "plugin-manifest-bytes"))
          ptr (data/sign-pointer (:private auth-kp)
                                 {:pointer/subnet "bitecho.org/dev"
                                  :pointer/path "plugins/echo-calc.edn"
                                  :pointer/seq 1
                                  :pointer/authority auth-hex
                                  :pointer/target mcid
                                  :pointer/leader-term 1
                                  :pointer/proof {:proof/type :self}})
          ok-res (plugin-rpc/verify-signed-pointer-for-plugin-install
                  ptr mcid "bitecho.org/dev" "plugins/echo-calc.edn")
          bad-sub (plugin-rpc/verify-signed-pointer-for-plugin-install
                   ptr mcid "bitecho.org/other" "plugins/echo-calc.edn")
          bad-path (plugin-rpc/verify-signed-pointer-for-plugin-install
                    ptr mcid "bitecho.org/dev" "plugins/other.edn")]
      (is (true? (:ok? ok-res)))
      (is (false? (:ok? bad-sub)))
      (is (= :plugin-pointer-scope-mismatch (:error bad-sub)))
      (is (false? (:ok? bad-path)))
      (is (= :plugin-pointer-scope-mismatch (:error bad-path))))))

(deftest h1-defer-commit-rejects-replay-and-malformed-seq-at-admission-test
  (testing "BIP-057 Pre-Gate r2 (Lumen H1 / Axiom M1-M2): defer-commit checks multi-epoch nullifier + HWM + malformed :seq BEFORE admitting handler"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-hex (fressian/bytes->hex (:public holder-kp))
          dac (make-test-spend-dac issuer-kp holder-hex 500 #{:datalog-query :blob-get-chunk})
          ledger-atom (atom (rpc/init-voucher-ledger-state))
          base-opts {:paid-reads-enabled? true
                     :require-verified-sender? true
                     :defer-voucher-commit-ops #{:datalog-query :blob-get-chunk}
                     :current-epoch 1000
                     :trusted-dac-anchors #{issuer-hex}
                     :revoked-dacs #{}
                     :verified-sender holder-hex
                     :voucher-ledger-read-fn #(deref ledger-atom)
                     :voucher-charge-fn (fn [reduce-fn]
                                          (let [box (volatile! nil)]
                                            (swap! ledger-atom
                                                   (fn [st]
                                                     (let [[st' r] (reduce-fn st)]
                                                       (vreset! box r)
                                                       st')))
                                            @box))}
          req1 {:op :blob-get-chunk
                :req-id "r1"
                :voucher (assoc dac :nonce "fixed-nonce" :seq 1)}]
      ;; 1. First request admitted under defer-commit, then committed at 100 ECH
      (is (true? (:ok? (rpc/enforce-rpc-voucher-policy :http req1 base-opts))))
      (let [[st1 c1] (rpc/reduce-rpc-voucher-charge
                      @ledger-atom req1
                      (assoc base-opts :charge-amount 100))]
        (is (true? (:ok? c1)))
        (reset! ledger-atom st1))
      ;; 2. Replaying same [:nonce "fixed-nonce" :seq 1] on a NEW req-id / :datalog-query MUST fail closed AT ADMISSION!
      (let [replay-dl {:op :datalog-query
                       :req-id "r2-new-id"
                       :voucher (assoc dac :nonce "fixed-nonce" :seq 1)}
            vp-replay (rpc/enforce-rpc-voucher-policy :http replay-dl (assoc base-opts :current-epoch 1005))]
        (is (false? (:ok? vp-replay)))
        (is (= :voucher-replay (:error vp-replay))))
      ;; 3. Replaying same :nonce even without :seq across epochs MUST fail closed AT ADMISSION!
      (let [replay-nonce {:op :blob-get-chunk
                          :req-id "r3-new-id"
                          :voucher (assoc dac :nonce "fixed-nonce")}
            vp-nonce (rpc/enforce-rpc-voucher-policy :http replay-nonce (assoc base-opts :current-epoch 1010))]
        (is (false? (:ok? vp-nonce)))
        (is (= :voucher-replay (:error vp-nonce))))
      ;; 4. Malformed / non-positive :seq fails closed in both admission and reduce-rpc-voucher-charge
      (doseq [bad-seq [0 -5 "999" :abc]]
        (let [bad-req {:op :datalog-query
                       :req-id "r-bad-seq"
                       :voucher (assoc dac :nonce "fresh-n" :seq bad-seq)}
              vp-bad (rpc/enforce-rpc-voucher-policy :http bad-req base-opts)
              [_ r-bad] (rpc/reduce-rpc-voucher-charge @ledger-atom bad-req (assoc base-opts :charge-amount 10))]
          (is (false? (:ok? vp-bad)))
          (is (= :voucher-invalid-seq (:error vp-bad)))
          (is (false? (:ok? r-bad)))
          (is (= :voucher-invalid-seq (:error r-bad))))))))

(deftest h2-untrusted-wire-dac-forgery-rejected-test
  (testing "BIP-057 Pre-Gate r2 (Lumen H2): forged wire :dac {:verified? true ...} is stripped & rejected fail-closed by verify-wire-dac-for-plugin-invoke"
    (let [anchor-kp (crypto/generate-keypair)
          attacker-kp (crypto/generate-keypair)
          anchor-hex (fressian/bytes->hex (:public anchor-kp))
          attacker-hex (fressian/bytes->hex (:public attacker-kp))
          forged-dac {:verified? true
                      :subject attacker-hex
                      :ops [:capability-invoke]
                      :plugin-scopes [[:plugin "echo-calc"]]}
          verified (plugin-rpc/verify-wire-dac-for-plugin-invoke
                    forged-dac
                    {:sender attacker-hex
                     :trust-anchors #{anchor-hex}
                     :current-epoch 1000
                     :revoked-dac-ids #{}})]
      (is (nil? verified))
      (let [auth-res (plugin-rpc/authorize-plugin-caller
                      {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
                      {:sender attacker-hex
                       :member-subnets #{}
                       :dac verified
                       :service-id "echo-calc"
                       :op :plugin.echo-calc/eval})]
        (is (false? (:ok? auth-res)))
        (is (= :plugin-caller-subnet-or-dac-required (:error auth-res)))))))

(deftest r3-h1-bigint-seq-fails-closed-without-throw-test
  (testing "BIP-057 Pre-Gate r3 (Lumen H1): out-of-range / BigInt :seq fails closed with :voucher-invalid-seq and NEVER throws IllegalArgumentException"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-hex (fressian/bytes->hex (:public holder-kp))
          dac (make-test-spend-dac issuer-kp holder-hex 500 #{:datalog-query :blob-put-chunk})
          ledger-atom (atom (rpc/init-voucher-ledger-state))
          huge-seqs #?(:clj [99999999999999999999N 9007199254740992]
                       :cljs [9007199254740992])
          opts {:paid-reads-enabled? true
                :require-verified-sender? true
                :defer-voucher-commit-ops #{:datalog-query}
                :current-epoch 1000
                :trusted-dac-anchors #{issuer-hex}
                :revoked-dacs #{}
                :verified-sender holder-hex
                :voucher-ledger-read-fn #(deref ledger-atom)}]
      (doseq [big-seq huge-seqs]
        (let [bad-v (assoc dac :nonce "big-n" :seq big-seq)
              req {:op :datalog-query :req-id "r-big" :voucher bad-v}
              [_ r-charge] (rpc/reduce-rpc-voucher-charge @ledger-atom req (assoc opts :charge-amount 10))
              r-defer (rpc/enforce-rpc-voucher-policy :http req opts)
              r-bal (rpc/verify-storage-rpc-voucher-balance bad-v (assoc opts :op :blob-put-chunk :voucher-ledger-state @ledger-atom))]
          (is (false? (:ok? r-charge)))
          (is (= :voucher-invalid-seq (:error r-charge)))
          (is (false? (:ok? r-defer)))
          (is (= :voucher-invalid-seq (:error r-defer)))
          (is (false? (:ok? r-bal)))
          (is (= :voucher-invalid-seq (:reason r-bal))))))))

(deftest r3-h2-storage-put-replay-rejected-before-write-test
  (testing "BIP-057 Pre-Gate r3 (Lumen H2): verify-storage-rpc-voucher-balance rejects replayed [:nonce :seq] across :blob-put, :blob-put-chunk, and :pointer-put BEFORE storage mutation"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-hex (fressian/bytes->hex (:public holder-kp))
          dac (make-test-spend-dac issuer-kp holder-hex 500 #{:blob-put :blob-put-chunk :pointer-put})
          v1 (assoc dac :nonce "put-n1" :seq 1)
          base-opts {:current-epoch 1000
                     :trusted-dac-anchors #{issuer-hex}
                     :revoked-dacs #{}
                     :verified-sender holder-hex
                     :require-verified-sender? true}
          ;; Commit first write at 50 ECH
          [st1 c1] (rpc/reduce-rpc-voucher-charge
                    (rpc/init-voucher-ledger-state)
                    {:op :blob-put-chunk :req-id "put-1" :voucher v1}
                    (assoc base-opts :charge-amount 50))]
      (is (true? (:ok? c1)))
      (is (= 50 (:spent c1)))
      ;; Replaying v1 across all 3 write ops MUST fail closed with :voucher-replay and :balance 0
      (doseq [wop [:blob-put-chunk :blob-put :pointer-put]]
        (let [chk (rpc/verify-storage-rpc-voucher-balance
                   v1
                   (assoc base-opts :op wop :req-id (str "replay-" (name wop)) :voucher-ledger-state st1))]
          (is (false? (:ok? chk)))
          (is (= 0 (:balance chk)))
          (is (= :voucher-replay (:reason chk))))))))
