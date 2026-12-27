(ns bitecho.bip057-pre-gate-test
  "BIP-057 Pre-Phase 1 Gate Strict-TDD tests:
   - Closes `b88a897 M1` (`:defer-voucher-commit? true` avoids 1-ECH pre-debit `[dac-id req-id]` collision).
   - Closes `rpc.cljc:443` 1-epoch nullifier bypass across all retained buckets + monotonic `:seq` HWM.
   - Closes `verify-storage-rpc-voucher-balance` `nil` `:verified-sender` bypass + 64/88-hex Ed25519 SPKI normalization.
   - Closes `BIP-056` Wave 2b `L1` (`verify-signed-pointer-for-plugin-install` subnet/path scope assertion)."
  (:require
   [bitecho.core.data :as data]
   [bitecho.core.grant :as grant]
   [bitecho.crypto :as crypto]
   [bitecho.crypto.pqc :as pqc]
   [bitecho.crypto.principal :as principal]
   [bitecho.economy.spend-dac :as spend-dac]
   [bitecho.fressian :as fressian]
   [bitecho.rpc.service-gateway :as service-gw]
   [bitecho.transport.plugin-rpc :as plugin-rpc]
   [bitecho.transport.rpc :as rpc]
   [clojure.edn :as edn]
   [clojure.string :as str]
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

(deftest gate-hh3a-wire-dac-and-pqc-grant-v1-peer-rpc-test
  (testing "Gate HH-3a #2 (Nexus #2 + V-HH3-3): wire DAC rotation/never-expires + first-class PQC :grant-v1 :peer-rpc (0x03 & 0x04) + Rule 5 :diagnose"
    (let [prov (pqc/default-mldsa65-provider)
          gen-cid (apply str (repeat 64 "a"))
          net-uri "bitecho://devnet"
          mk-dsa (fn [tag]
                   (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes tag)))
                         pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
                     {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp) :principal-id pid}))
          issuer-03 (mk-dsa "hh3a-issuer-03")
          caller-03 (mk-dsa "hh3a-caller-03")
          ms-kps (mapv #(pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes (str "hh3a-ms-" %)))) [1 2 3])
          ms-res (principal/build-mldsa65-multisig-descriptor 2 (mapv :public-key ms-kps))
          ms-desc (:descriptor ms-res)
          ms-pid (:principal-id ms-res)
          issuer-04 {:signer-alg :multisig-mldsa65
                     :principal-id ms-pid
                     :multisig-descriptor ms-desc
                     :member-signers (mapv (fn [kp]
                                             {:signer-alg :mldsa65
                                              :signer-pk (:public-key kp)
                                              :signer-sk (:private-key kp)})
                                           (take 2 ms-kps))}
          g03 (:grant (grant/issue-peer-rpc-grant
                       issuer-03
                       {:grant/issuer (:principal-id issuer-03)
                        :grant/subject (:principal-id caller-03)
                        :grant/network-uri net-uri
                        :grant/genesis-cid gen-cid
                        :grant/subnet "bitecho.org/dev"
                        :grant/ops #{:capability-invoke :plugin.echo-calc/eval}
                        :grant/path-glob "plugin/echo-calc/*"
                        :grant/budget {:kind :none}
                        :grant/not-before 1
                        :grant/expires 200}
                       prov))
          g04-base {:bitecho/type :grant-v1
                    :grant/kind :peer-rpc
                    :grant/issuer ms-pid
                    :grant/subject (:principal-id caller-03)
                    :grant/network-uri net-uri
                    :grant/genesis-cid gen-cid
                    :grant/subnet "bitecho.org/dev"
                    :grant/ops #{:capability-invoke :plugin.echo-calc/eval}
                    :grant/path-glob "plugin/echo-calc/*"
                    :grant/budget {:kind :none}
                    :grant/not-before 1
                    :grant/expires 200
                    :grant/depth 0}
          g04-sb (:bytes (principal/signing-bytes "bitecho-grant-v1" net-uri (grant/canonical-grant-body g04-base)))
          g04-proof (grant/normalize-proof-hex
                     {:principal-id ms-pid
                      :signer-alg :multisig-mldsa65
                      :multisig-descriptor ms-desc
                      :member-proofs (mapv #(:proof (principal/sign-principal-proof (assoc % :context :grant) g04-sb prov))
                                           (:member-signers issuer-04))
                      :context :grant})
          g04 (assoc g04-base :grant/id (grant/grant-id g04-base) :grant/proof g04-proof)
          base-opts {:sender (:principal-id caller-03)
                     :trust-anchors #{(:principal-id issuer-03) ms-pid}
                     :current-epoch 50
                     :revoked-ids #{}
                     :require-pqc-identity? true
                     :network-uri net-uri
                     :genesis-cid gen-cid
                     :dsa-provider prov
                     :return-result? true}]
      ;; 0x03 ML-DSA-65 :grant-v1 :peer-rpc succeeds & authorizes plugin caller
      (let [r03 (plugin-rpc/verify-wire-dac-for-plugin-invoke g03 base-opts)
            auth03 (plugin-rpc/authorize-plugin-caller
                    {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
                    {:sender (:principal-id caller-03)
                     :member-subnets #{}
                     :dac (:dac r03)
                     :service-id "echo-calc"
                     :op :plugin.echo-calc/eval})]
        (is (true? (:ok? r03)) (pr-str r03))
        (is (true? (get-in r03 [:dac :verified?])))
        (is (true? (:ok? auth03)) (pr-str auth03)))
      ;; 0x04 Multisig ML-DSA-65 :grant-v1 :peer-rpc succeeds & authorizes plugin caller
      (let [r04 (plugin-rpc/verify-wire-dac-for-plugin-invoke g04 base-opts)
            auth04 (plugin-rpc/authorize-plugin-caller
                    {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
                    {:sender (:principal-id caller-03)
                     :member-subnets #{}
                     :dac (:dac r04)
                     :service-id "echo-calc"
                     :op :plugin.echo-calc/eval})]
        (is (true? (:ok? r04)) (pr-str r04))
        (is (true? (get-in r04 [:dac :verified?])))
        (is (true? (:ok? auth04)) (pr-str auth04)))
      ;; Forged / revoked / expired grant emits structured Rule 5 :diagnose
      (let [r-rev (plugin-rpc/verify-wire-dac-for-plugin-invoke
                   g03 (assoc base-opts :revoked-ids #{(:grant/id g03)}))
            r-exp (plugin-rpc/verify-wire-dac-for-plugin-invoke
                   g03 (assoc base-opts :current-epoch 250))
            diag-box (volatile! nil)
            r-cb (plugin-rpc/verify-wire-dac-for-plugin-invoke
                  (assoc g03 :grant/expires 999)
                  (-> base-opts (dissoc :return-result?) (assoc :on-diagnose #(vreset! diag-box %))))]
        (is (false? (:ok? r-rev)))
        (is (= :plugin-wire-grant-rejected (get-in r-rev [:diagnose :reason])))
        (is (false? (:ok? r-exp)))
        (is (= :plugin-wire-grant-rejected (get-in r-exp [:diagnose :reason])))
        (is (nil? r-cb))
        (is (= :plugin-wire-grant-rejected (:reason @diag-box))))
      ;; Legacy DAC rejected under :require-pqc-identity? true and on never-expires (expires-epoch 0)
      (let [anc-kp (crypto/generate-keypair)
            ag-kp (crypto/generate-keypair)
            anc-hex (fressian/bytes->hex (:public anc-kp))
            ag-hex (fressian/bytes->hex (:public ag-kp))
            dac-fields {:anchor-pubkey anc-hex
                        :agent-pubkey ag-hex
                        :issued-epoch 10
                        :expires-epoch 0
                        :max-spend-per-epoch 0
                        :scopes ["capability-invoke" "plugin:echo-calc"]}
            canon-s (data/canonical-dac-string dac-fields)
            legacy-never-exp (assoc dac-fields
                                    :dac-id (data/canonical-dac-id dac-fields)
                                    :signature (fressian/bytes->hex
                                                (crypto/sign (:private anc-kp) (fressian/utf8->bytes canon-s))))
            r-never (plugin-rpc/verify-wire-dac-for-plugin-invoke
                     legacy-never-exp
                     {:sender ag-hex :trust-anchors #{anc-hex} :current-epoch 20 :return-result? true})
            r-pqc (plugin-rpc/verify-wire-dac-for-plugin-invoke
                   legacy-never-exp
                   {:sender ag-hex :trust-anchors #{anc-hex} :current-epoch 20
                    :require-pqc-identity? true :return-result? true})]
        (is (false? (:ok? r-never)))
        (is (= :plugin-wire-dac-rejected (get-in r-never [:diagnose :reason])))
        (is (false? (:ok? r-pqc)))
        (is (= :plugin-wire-dac-rejected (get-in r-pqc [:diagnose :reason]))))
      ;; Generative tamper check: tampered grants/DACs NEVER verify and ALWAYS emit :diagnose
      (let [prop-res (tc/quick-check
                      15
                      (prop/for-all [bad-exp (gen/choose 201 999)]
                                    (let [tampered (assoc g03 :grant/expires bad-exp)
                                          r (plugin-rpc/verify-wire-dac-for-plugin-invoke tampered base-opts)]
                                      (and (false? (:ok? r))
                                           (= :plugin-wire-grant-rejected (get-in r [:diagnose :reason]))))))]
        (is (:pass? prop-res) (pr-str prop-res))))))

(deftest gate-hh3a-paid-plugin-gateway-pqc-provider-proof-wal-test
  (testing "Gate HH-3a #4 (V-HH3-1): :complete-paid-rpc accepts :provider-proof-fn producing hex-safe PQC WAL (0 #object)"
    (let [prov (pqc/default-mldsa65-provider)
          p-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "hh3a-provider-03")))
          p-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key p-kp)))
          p-signer {:signer-alg :mldsa65 :signer-pk (:public-key p-kp) :signer-sk (:private-key p-kp)
                    :principal-id p-pid :context :tx}
          c-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "hh3a-caller-gw-03")))
          c-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key c-kp)))
          c-signer {:signer-alg :mldsa65 :signer-pk (:public-key c-kp) :signer-sk (:private-key c-kp)
                    :principal-id c-pid}
          gw0 (service-gw/init-gateway-state {:provider-principal p-pid :signing-configured? true})
          [gw1 _] (service-gw/transition-gateway
                   gw0 {:type :register-service
                        :service {:service-id "echo-calc" :version 1 :ops [:plugin.echo-calc/eval]
                                  :settlement-mode :burn :recipient-principal p-pid
                                  :pricing-model :flat :price-ech 5 :reserve-ttl-ms 5000}})
          svc (get-in gw1 [:services "echo-calc"])
          quote-map (service-gw/make-quote
                     {:service-id "echo-calc" :op :plugin.echo-calc/eval
                      :manifest-cid (:manifest-cid svc) :descriptor-hash (:descriptor-hash svc)
                      :pricing-model :flat :max-price-ech 5 :settlement-mode :burn
                      :recipient-principal (:recipient-principal svc) :quoted-epoch 10 :quote-expires-epoch 20})
          quote-hash (service-gw/compute-quote-hash quote-map)
          payload {:nums [1 2]}
          payload-sha (service-gw/canonical-payload-sha256 payload)
          caller-auth (service-gw/sign-caller-auth
                       c-signer
                       {:channel-id "dac-hh3a-1" :seq 1 :max-price-ech 5 :holder c-pid
                        :settlement-mode :burn :recipient-principal (:recipient-principal svc)
                        :quote-hash quote-hash :req-id "req-hh3a-1" :payload-sha256 payload-sha})
          [gw2 afx] (service-gw/transition-gateway
                     gw1 {:type :admit-paid-rpc
                          :sender c-pid :service-id "echo-calc" :op :plugin.echo-calc/eval
                          :req-id "req-hh3a-1" :payload payload :current-epoch 10 :now-ms 1000
                          :channel-id "dac-hh3a-1" :channel-cap 100 :channel-expiry-epoch 500
                          :require-pqc-identity? true
                          :payment {:dac-id "dac-hh3a-1" :seq 1 :max-price-ech 5
                                    :quote-binding quote-map :caller-auth caller-auth}})
          disp (first (filter #(= :dispatch-gateway-service (:effect %)) afx))
          proof-fn #(some-> (principal/sign-principal-proof p-signer % prov) :proof service-gw/hex-normalize-proof)
          [_ cfx] (service-gw/transition-gateway
                   gw2 {:type :complete-paid-rpc
                        :lease-id (:lease-id disp) :generation (:generation disp)
                        :ok? true :result {:total 6} :now-ms 1100 :current-epoch 10
                        :provider-proof-fn proof-fn})
          wal-rec (:record (first (filter #(= :wal-append-fsync (:effect %)) cfx)))
          wal-str (pr-str wal-rec)
          rcpt (:settlement-receipt (first (filter #(= :send-gateway-response (:effect %)) cfx)))]
      (is (some? disp) (pr-str afx))
      (is (map? (:provider-principal-proof rcpt)))
      (is (not (str/includes? wal-str "#object")) wal-str)
      (is (= wal-rec (edn/read-string {:readers {}} wal-str))))))

(deftest gate-hh3b-vector-l1-l2-l3-and-optin-test
  (testing "Gate HH-3b Vector L1: JSON string-keyed :grant-v1 (0x03 ML-DSA-65 & 0x04 multisig) round-trip + generative tamper"
    (let [prov (pqc/default-mldsa65-provider)
          gen-cid (apply str (repeat 64 "b"))
          net-uri "devnet.bitecho.org"
          mk-dsa (fn [tag]
                   (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes tag)))
                         pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
                     {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp) :principal-id pid}))
          issuer-03 (mk-dsa "hh3b-issuer-03")
          caller-03 (mk-dsa "hh3b-caller-03")
          ms-kps (mapv #(pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes (str "hh3b-ms-" %)))) [1 2 3])
          ms-res (principal/build-mldsa65-multisig-descriptor 2 (mapv :public-key ms-kps))
          ms-desc (:descriptor ms-res)
          ms-pid (:principal-id ms-res)
          g03 (:grant (grant/issue-peer-rpc-grant
                       issuer-03
                       {:grant/issuer (:principal-id issuer-03)
                        :grant/subject (:principal-id caller-03)
                        :grant/network-uri net-uri
                        :grant/genesis-cid gen-cid
                        :grant/subnet "bitecho.org/dev"
                        :grant/ops #{:capability-invoke :plugin.echo-calc/eval}
                        :grant/path-glob "plugin/echo-calc/*"
                        :grant/budget {:kind :none}
                        :grant/not-before 1
                        :grant/expires 200}
                       prov))
          g04-base {:bitecho/type :grant-v1
                    :grant/kind :peer-rpc
                    :grant/issuer ms-pid
                    :grant/subject (:principal-id caller-03)
                    :grant/network-uri net-uri
                    :grant/genesis-cid gen-cid
                    :grant/subnet "bitecho.org/dev"
                    :grant/ops #{:capability-invoke :plugin.echo-calc/eval}
                    :grant/path-glob "plugin/echo-calc/*"
                    :grant/budget {:kind :none}
                    :grant/not-before 1
                    :grant/expires 200
                    :grant/depth 0}
          g04-sb (:bytes (principal/signing-bytes "bitecho-grant-v1" net-uri (grant/canonical-grant-body g04-base)))
          g04-proof (grant/normalize-proof-hex
                     {:principal-id ms-pid
                      :signer-alg :multisig-mldsa65
                      :multisig-descriptor ms-desc
                      :member-proofs (mapv (fn [kp]
                                             (:proof (principal/sign-principal-proof
                                                      {:signer-alg :mldsa65 :signer-pk (:public-key kp)
                                                       :signer-sk (:private-key kp) :context :grant}
                                                      g04-sb prov)))
                                           (take 2 ms-kps))
                      :context :grant})
          g04 (assoc g04-base :grant/id (grant/grant-id g04-base) :grant/proof g04-proof)
          kw->str (fn [k snake?]
                    (let [s (if (namespace k) (str (namespace k) "/" (name k)) (name k))]
                      (if snake? (str/replace s "-" "_") s)))
          ->json-map (fn walk-j [x snake?]
                       (cond
                         (map? x) (into {} (map (fn [[k v]] [(kw->str k snake?) (walk-j v snake?)]) x))
                         (set? x) (mapv #(walk-j % snake?) x)
                         (vector? x) (mapv #(walk-j % snake?) x)
                         (keyword? x) (kw->str x false)
                         :else x))
          base-opts {:sender (:principal-id caller-03)
                     :trust-anchors #{(:principal-id issuer-03) ms-pid}
                     :current-epoch 50
                     :revoked-ids #{}
                     :require-pqc-identity? true
                     :network-uri net-uri
                     :genesis-cid gen-cid
                     :dsa-provider prov
                     :return-result? true}]
      ;; Both snake_case and kebab-case JSON string-keyed 0x03 & 0x04 grants verify cleanly
      (doseq [snake? [false true]
              g [g03 g04]]
        (let [j-grant (->json-map g snake?)
              res (plugin-rpc/verify-wire-dac-for-plugin-invoke j-grant base-opts)]
          (is (true? (:ok? res)) (str "snake?=" snake? " res=" (pr-str res)))
          (is (true? (get-in res [:dac :verified?])))
          (is (= (:grant/id g) (get-in res [:dac :grant-id])))))
      ;; Vector L2: revoked grant-id or revoked caller rejected fail-closed across verify, describe, admit
      (let [r-rev-grant (plugin-rpc/verify-wire-dac-for-plugin-invoke
                         (->json-map g03 true)
                         (assoc base-opts :revoked-ids #{(:grant/id g03)}))
            r-rev-caller (plugin-rpc/authorize-plugin-caller
                          {:allowed-peers #{(:principal-id caller-03)}}
                          {:sender (:principal-id caller-03)
                           :revoked-ids #{(:principal-id caller-03)}})]
        (is (false? (:ok? r-rev-grant)))
        (is (= :plugin-wire-grant-rejected (get-in r-rev-grant [:diagnose :reason])))
        (is (false? (:ok? r-rev-caller)))
        (is (= :plugin-caller-revoked (:error r-rev-caller))))
      ;; Generative check: snake/kebab JSON round-trip preserves verification; tampering always fails closed
      (let [prop-res (tc/quick-check
                      15
                      (prop/for-all [snake? gen/boolean
                                     bad-exp (gen/choose 201 999)]
                                    (let [j-ok (->json-map g03 snake?)
                                          j-bad (assoc j-ok "grant/expires" bad-exp)
                                          r-ok (plugin-rpc/verify-wire-dac-for-plugin-invoke j-ok base-opts)
                                          r-bad (plugin-rpc/verify-wire-dac-for-plugin-invoke j-bad base-opts)]
                                      (and (true? (:ok? r-ok))
                                           (false? (:ok? r-bad))
                                           (= :plugin-wire-grant-rejected (get-in r-bad [:diagnose :reason]))))))]
        (is (:pass? prop-res) (pr-str prop-res)))))
  #?(:clj
     (testing "Gate HH-3b Vector L2/L3 node_main wiring + default-OFF ops opt-in scripts"
       (let [node-src (slurp "src/bitecho/node_main.cljs")
             infra-sh (slurp "scripts/run-infra-node.sh")
             val-sh (slurp "scripts/run-validator-node.sh")]
         ;; Vector L2: :revoked-ids derived from core-st and passed into describe, verify, admit
         (is (str/includes? node-src ":revoked-principals core-st"))
         (is (str/includes? node-src ":grant-revocations :revoked-ids"))
         (is (str/includes? node-src ":revoked-ids revoked-ids"))
         ;; Vector L3: :network-uri fallback chain ends with devnet.bitecho.org
         (is (str/includes? node-src "(or (:network-uri core-st) (get-in core-st [:bootstrap :network-uri]) (:subnet-id core-st) \"devnet.bitecho.org\")"))
         ;; Ops scripts: strictly default-OFF opt-in for Plugin RPC & Peer-devops admin
         (doseq [[label src] [["run-infra-node.sh" infra-sh] ["run-validator-node.sh" val-sh]]]
           (is (str/includes? src "BITECHO_ENABLE_PLUGIN_RPC:-false") label)
           (is (str/includes? src "BITECHO_PLUGIN_ALLOW_DESCRIBE:-false") label)
           (is (str/includes? src "--enable-plugin-rpc") label)
           (is (str/includes? src "--plugin-allow-describe") label)
           (is (str/includes? src "BITECHO_ENABLE_PEER_DEVOPS_ADMIN:-false") label)
           (is (str/includes? src "--enable-peer-devops-admin") label))))))
