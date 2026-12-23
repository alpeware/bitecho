(ns bitecho.bip059-s0-safety-and-metrics-test
  "BIP-059 Phase A Wave S0 Strict-TDD safety & purity verification suite (Rules 1-6):
   - S0-1: `kernel :storage/put` rejects unsigned, forged, mismatched, and unauthorized puts fail-closed
   - S0-2: `transport/rpc.cljc` zero `swap!` purity + single unified nullifier/HWM check
   - S0-3: `rpc/service_gateway.cljc` never stores `:provider-privkey` in reducer state (transient signer only)
   - S0-4: `transport/plugin_rpc.cljc` canonical Fressian payload-sha256 matches `service_gateway`
   - S0-5: `transport/peer_rpc.cljc` N/N-1 `:bitecho/type` frame compat + server `:generation` fence
           + `light_node/core.cljc` bounded `:peer-rpc-pending` timeout & generation fence."
  (:require [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.kernel :as kernel]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.plugin-rpc :as plugin-rpc]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-genesis
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(defn- flip-first-hex-char
  [s]
  (let [c (first s)
        repl (if (= c \0) \1 \0)]
    (str repl (subs s 1))))

(deftest prop-s0-1-kernel-storage-put-fail-closed-test
  (testing "S0-1: kernel :storage/put requires verified signed pointer matching bytes/subnet/path/seq and subnet ACL"
    (let [kp-auth (crypto/generate-keypair)
          pk-auth (fressian/bytes->hex (:public kp-auth))
          sk-auth (:private kp-auth)
          kp-other (crypto/generate-keypair)
          pk-other (fressian/bytes->hex (:public kp-other))
          sk-other (:private kp-other)
          res (tc/quick-check
               25
               (prop/for-all [seg (gen/fmap #(str "item-" %) (gen/choose 1 999))
                              body-str (gen/not-empty gen/string-alphanumeric)
                              seq-n (gen/choose 1 50)]
                             (let [sub "bitecho.org/dev"
                                   path (str "patches/" seg)
                                   bs (fressian/utf8->bytes body-str)
                                   cid (crypto/sha256-hex bs)
                                   s0 (kernel/seed-subnet-policies
                                       (kernel/init-kernel-state)
                                       {sub {:path-acl [{:pattern "patches/*"
                                                         :principal {:type :pubkey :pubkey pk-auth}}]}})
                                   ;; 1. Unsigned put -> fail closed, zero storage mutation
                                   [s-unsig fx-unsig]
                                   (kernel/step-one s0 {:op :storage/put
                                                        :genesis-cid sample-genesis
                                                        :subnet-uri sub
                                                        :path path
                                                        :cid cid
                                                        :bytes bs
                                                        :seq seq-n})
                                   ;; 2. Validly signed pointer
                                   valid-ptr (data/sign-pointer
                                              sk-auth
                                              {:pointer/subnet sub
                                               :pointer/path path
                                               :pointer/target cid
                                               :pointer/seq seq-n
                                               :pointer/leader-term 1
                                               :pointer/authority pk-auth})
                                   ;; 3. Forged signature -> fail closed
                                   forged-ptr (update valid-ptr :pointer/sig flip-first-hex-char)
                                   [s-forged fx-forged]
                                   (kernel/step-one s0 {:op :storage/put
                                                        :genesis-cid sample-genesis
                                                        :subnet-uri sub
                                                        :path path
                                                        :cid cid
                                                        :bytes bs
                                                        :seq seq-n
                                                        :pointer forged-ptr})
                                   ;; 4. Mismatched target bytes -> fail closed
                                   [s-mis fx-mis]
                                   (kernel/step-one s0 {:op :storage/put
                                                        :genesis-cid sample-genesis
                                                        :subnet-uri sub
                                                        :path path
                                                        :bytes (fressian/utf8->bytes (str body-str "-tampered"))
                                                        :seq seq-n
                                                        :pointer valid-ptr})
                                   ;; 5. Unauthorized under strict durable state subnet-policy -> fail closed
                                   policy {:path-acl [{:pattern "patches/*"
                                                       :principal {:type :pubkey :pubkey pk-auth}}]}
                                   s0-pol (assoc-in s0 [:durable :subnet-policies sub] policy)
                                   permissive-ev-policy {:path-acl [{:pattern "patches/*"
                                                                     :principal {:type :pubkey :pubkey pk-other}}]}
                                   other-ptr (data/sign-pointer
                                              sk-other
                                              {:pointer/subnet sub
                                               :pointer/path path
                                               :pointer/target cid
                                               :pointer/seq seq-n
                                               :pointer/leader-term 1
                                               :pointer/authority pk-other})
                                   [s-unauth fx-unauth]
                                   (kernel/step-one s0-pol {:op :storage/put
                                                            :genesis-cid sample-genesis
                                                            :subnet-uri sub
                                                            :path path
                                                            :cid cid
                                                            :bytes bs
                                                            :seq seq-n
                                                            :pointer other-ptr})
                                   ;; 5b. Axiom M1 regression: permissive event :subnet-policy MUST NOT override durable state policy
                                   [s-spoof-pol fx-spoof-pol]
                                   (kernel/step-one s0-pol {:op :storage/put
                                                            :genesis-cid sample-genesis
                                                            :subnet-uri sub
                                                            :path path
                                                            :cid cid
                                                            :bytes bs
                                                            :seq seq-n
                                                            :pointer other-ptr
                                                            :subnet-policy permissive-ev-policy})
                                   ;; Even bypassing schema ingress via apply-verb directly, event :subnet-policy is ignored!
                                   [s-spoof-direct fx-spoof-direct]
                                   (kernel/apply-verb s0-pol {:op :storage/put
                                                              :genesis-cid sample-genesis
                                                              :subnet-uri sub
                                                              :path path
                                                              :cid cid
                                                              :bytes bs
                                                              :seq seq-n
                                                              :pointer other-ptr
                                                              :subnet-policy permissive-ev-policy})
                                   ;; 5c. Axiom M1 regression: spoofed unsigned :leader-term != signed :pointer/leader-term fails closed
                                   [s-spoof-term fx-spoof-term]
                                   (kernel/step-one s0-pol {:op :storage/put
                                                            :genesis-cid sample-genesis
                                                            :subnet-uri sub
                                                            :path path
                                                            :cid cid
                                                            :bytes bs
                                                            :seq seq-n
                                                            :leader-term 99
                                                            :pointer valid-ptr})
                                   ;; 6. Valid + authorized under durable state policy -> succeeds and pins CID
                                   [s-ok fx-ok]
                                   (kernel/step-one s0-pol {:op :storage/put
                                                            :genesis-cid sample-genesis
                                                            :subnet-uri sub
                                                            :path path
                                                            :cid cid
                                                            :bytes bs
                                                            :seq seq-n
                                                            :pointer valid-ptr})]
                               (and (nil? (get-in s-unsig [:durable :physics/storage]))
                                    (some #(= :storage-put-unsigned (:code %)) fx-unsig)
                                    (nil? (get-in s-forged [:durable :physics/storage]))
                                    (seq fx-forged)
                                    (nil? (get-in s-mis [:durable :physics/storage]))
                                    (some #(= :storage-put-pointer-mismatch (:code %)) fx-mis)
                                    (nil? (get-in s-unauth [:durable :physics/storage]))
                                    (seq fx-unauth)
                                    (nil? (get-in s-spoof-pol [:durable :physics/storage]))
                                    (seq fx-spoof-pol)
                                    (nil? (get-in s-spoof-direct [:durable :physics/storage]))
                                    (some #(= :unauthorized-pointer-authority (:code %)) fx-spoof-direct)
                                    (nil? (get-in s-spoof-term [:durable :physics/storage]))
                                    (some #(= :storage-put-pointer-mismatch (:code %)) fx-spoof-term)
                                    (contains? (get-in s-ok [:durable :physics/storage :pinned-cids]) cid)
                                    (some #(= :fx/cas (:fx/type %)) fx-ok))))
               :seed 20261221)]
      (is (:pass? res) (pr-str res)))))

(deftest prop-s0-2-rpc-voucher-pure-no-swap-and-unified-nullifier-test
  (testing "S0-2: enforce-rpc-voucher-policy-pure is 100% pure [ledger' res] with unified multi-epoch nullifier + seq HWM parity"
    (let [issuer-kp (crypto/generate-keypair)
          issuer-pk (fressian/bytes->hex (:public issuer-kp))
          holder-kp (crypto/generate-keypair)
          holder-pk (fressian/bytes->hex (:public holder-kp))
          res (tc/quick-check
               25
               (prop/for-all [cap (gen/choose 2 20)
                              ep (gen/choose 100 500)
                              nonce-n (gen/choose 1 1000)]
                             (let [dac-id (str "dac-s0-" nonce-n)
                                   dac (spend-dac/issue-spend-dac
                                        issuer-pk
                                        (:private issuer-kp)
                                        {:dac-id dac-id
                                         :holder holder-pk
                                         :cap cap
                                         :issued-epoch ep
                                         :expiry-epoch (+ ep 100)
                                         :allowed-ops #{:datalog-query :blob-get-chunk}})
                                   req1 {:req-id (str "r-" nonce-n)
                                         :op :blob-get-chunk
                                         :voucher (assoc dac :nonce (str "n-" nonce-n) :seq 1)}
                                   opts {:paid-reads-enabled? true
                                         :trusted-dac-anchors #{issuer-pk}
                                         :current-epoch ep
                                         :charge-amount 1
                                         :require-verified-sender? true
                                         :verified-sender holder-pk}
                                   l0 (rpc/init-voucher-ledger-state)
                                   ;; First charge succeeds purely
                                   [l1 r1] (rpc/enforce-rpc-voucher-policy-pure :wire l0 req1 opts)
                                   ;; Replay of same nonce/seq fails identically under immediate & defer? modes
                                   [l2 r-rep-imm] (rpc/enforce-rpc-voucher-policy-pure :wire l1 req1 opts)
                                   [l3 r-rep-def] (rpc/enforce-rpc-voucher-policy-pure :wire l1 req1 (assoc opts :defer-voucher-commit? true))]
                               (and (true? (:ok? r1))
                                    (true? (:charged? r1))
                                    (= 1 (get-in l1 [:spent dac-id]))
                                    (= 1 (get-in l1 [:seen-seq-hwm dac-id]))
                                    (false? (:ok? r-rep-imm))
                                    (= (:error r-rep-imm) (:error r-rep-def))
                                    (contains? #{:voucher-replay :voucher-seq-replay} (:error r-rep-imm))
                                    (false? (:ok? r-rep-def))
                                    (= 1 (get-in l2 [:spent dac-id]))
                                    (= 1 (get-in l2 [:diagnostics :replayed]))
                                    (= l1 l3))))
               :seed 20261222)]
      (is (:pass? res) (pr-str res)))
    (testing "Vector L1 / Axiom L2: defer? without ledger fails closed (:voucher-ledger-unconfigured) and stateless fallback uses unified evaluate-rpc-voucher-check"
      (let [issuer-kp (crypto/generate-keypair)
            issuer-pk (fressian/bytes->hex (:public issuer-kp))
            holder-kp (crypto/generate-keypair)
            holder-pk (fressian/bytes->hex (:public holder-kp))
            other-kp (crypto/generate-keypair)
            other-pk (fressian/bytes->hex (:public other-kp))
            dac (spend-dac/issue-spend-dac
                 issuer-pk
                 (:private issuer-kp)
                 {:dac-id "dac-l2-1"
                  :holder holder-pk
                  :cap 10
                  :issued-epoch 100
                  :expiry-epoch 200
                  :allowed-ops #{:blob-get-chunk}})
            base-opts {:paid-reads-enabled? true
                       :trusted-dac-anchors #{issuer-pk}
                       :current-epoch 100
                       :charge-amount 1
                       :require-verified-sender? true
                       :verified-sender holder-pk}
            req {:req-id "r-l2" :op :blob-get-chunk :voucher (assoc dac :nonce "n-l2" :seq 1)}
            r-defer-no-ledger (rpc/enforce-rpc-voucher-policy :http req (assoc base-opts :defer-voucher-commit? true))
            r-stateless-holder-mismatch (rpc/enforce-rpc-voucher-policy :http req (assoc base-opts :verified-sender other-pk))
            r-stateless-bad-seq (rpc/enforce-rpc-voucher-policy :http (assoc-in req [:voucher :seq] 0) base-opts)]
        (is (false? (:ok? r-defer-no-ledger)))
        (is (= :voucher-ledger-unconfigured (:error r-defer-no-ledger)))
        (is (false? (:ok? r-stateless-holder-mismatch)))
        (is (= :voucher-holder-mismatch (:error r-stateless-holder-mismatch)))
        (is (false? (:ok? r-stateless-bad-seq)))
        (is (= :voucher-invalid-seq (:error r-stateless-bad-seq))))))
  #?(:clj
     (testing "S0-2 static Rule-2 purity gate: src/bitecho/transport/rpc.cljc has ZERO swap! calls"
       (let [rpc-src (slurp "src/bitecho/transport/rpc.cljc")]
         (is (not (re-find #"\(swap!" rpc-src))
             "Rule 2 violation: pure .cljc transport/rpc.cljc must not call swap!")))))

(deftest prop-s0-3-service-gateway-never-stores-provider-privkey-test
  (testing "S0-3: service_gateway state never stores :provider-privkey; transient signer on :complete-paid-rpc produces valid dual-signed receipt and fails closed when omitted"
    (let [prov-kp (crypto/generate-keypair)
          prov-pk (fressian/bytes->hex (:public prov-kp))
          prov-sk (:private prov-kp)
          caller-kp (crypto/generate-keypair)
          caller-pk (fressian/bytes->hex (:public caller-kp))
          caller-sk (:private caller-kp)
          gw0 (gw/init-gateway-state {:provider-principal prov-pk
                                      :signing-configured? true})
          gw0-legacy-arg (gw/init-gateway-state {:provider-principal prov-pk
                                                 :provider-privkey prov-sk})
          mcid (crypto/sha256-hex (fressian/utf8->bytes "manifest-svc-s0"))
          base-spec {:service-id "svc/s0"
                     :version 1
                     :manifest-cid mcid
                     :ops [:svc/echo]
                     :pricing-model :flat
                     :price-ech 10
                     :settlement-mode :escrow
                     :recipient-principal prov-pk
                     :reserve-ttl-ms 60000}
          spec (assoc base-spec :descriptor-hash (gw/compute-local-service-spec-hash base-spec))
          [gw1 _] (gw/transition-gateway gw0 {:type :register-service :service spec})
          payload {:k "v"}
          req-id "req-gw-s0-1"
          p-sha (gw/canonical-payload-sha256 payload)
          quote-m (gw/make-quote {:service-id "svc/s0"
                                  :op :svc/echo
                                  :manifest-cid mcid
                                  :descriptor-hash (:descriptor-hash spec)
                                  :pricing-model :flat
                                  :max-price-ech 10
                                  :settlement-mode :escrow
                                  :recipient-principal prov-pk
                                  :quoted-epoch 100
                                  :quote-expires-epoch 220})
          q-hash (gw/compute-quote-hash quote-m)
          caller-auth (gw/sign-caller-auth
                       caller-sk
                       {:channel-id "dac-gw-s0"
                        :holder caller-pk
                        :recipient-principal prov-pk
                        :settlement-mode :escrow
                        :max-price-ech 10
                        :seq 1
                        :quote-hash q-hash
                        :req-id req-id
                        :payload-sha256 p-sha})
          [gw2 fx2] (gw/transition-gateway
                     gw1
                     {:type :admit-paid-rpc
                      :sender caller-pk
                      :service-id "svc/s0"
                      :op :svc/echo
                      :req-id req-id
                      :payload payload
                      :current-epoch 100
                      :now-ms 1000
                      :channel-id "dac-gw-s0"
                      :channel-cap 100
                      :channel-expiry-epoch 2000
                      :faucet-dac? false
                      :payment {:max-price-ech 10
                                :quote-binding quote-m
                                :caller-auth caller-auth
                                :dac-id "dac-gw-s0"
                                :voucher-nonce "n-1"}})
          disp (first (filter #(= :dispatch-gateway-service (:effect %)) fx2))]
      (is (not (contains? gw0 :provider-privkey)) "init-gateway-state must never store :provider-privkey")
      (is (not (contains? gw0-legacy-arg :provider-privkey)) "even if passed :provider-privkey, init-gateway-state must strip it and store only :signing-configured? true")
      (is (true? (:signing-configured? gw0-legacy-arg)))
      (is (some? disp) (str "expected dispatch effect, got: " (pr-str fx2)))
      ;; Completion WITHOUT transient signer/privkey fails closed (zero silent unsigned receipt)
      (let [[gw-no-sk fx-no-sk]
            (gw/transition-gateway
             gw2
             {:type :complete-paid-rpc
              :lease-id (:lease-id disp)
              :generation (:generation disp)
              :ok? true
              :result {:echo "hi"}
              :actual-charge-ech 10
              :current-epoch 100
              :now-ms 1005})]
        (is (some #(= :rpc-missing-provider-key (:reason %)) fx-no-sk))
        (is (not (contains? gw-no-sk :provider-privkey))))
      ;; Completion WITH transient :provider-sign-fn succeeds and produces verified receipt
      (let [sign-fn (fn [msg-bytes] (crypto/sign prov-sk msg-bytes))
            [gw3 fx3]
            (gw/transition-gateway
             gw2
             {:type :complete-paid-rpc
              :lease-id (:lease-id disp)
              :generation (:generation disp)
              :ok? true
              :result {:echo "hi"}
              :actual-charge-ech 10
              :current-epoch 100
              :now-ms 1005
              :provider-sign-fn sign-fn})
            send-fx (first (filter #(= :send-gateway-response (:effect %)) fx3))
            rcpt (:settlement-receipt send-fx)]
        (is (not (contains? gw3 :provider-privkey)))
        (is (some? rcpt))
        (is (string? (:provider-sig rcpt)))
        (is (:ok? (gw/verify-settlement-receipt rcpt {:provider-pubkey prov-pk})))))))

(deftest prop-s0-4-plugin-rpc-canonical-fressian-payload-hash-test
  (testing "S0-4: plugin_rpc payload-sha256 uses canonical Fressian matching service_gateway and is map-key-order invariant"
    (let [res (tc/quick-check
               40
               (prop/for-all [a gen/small-integer
                              b gen/string-alphanumeric
                              c gen/boolean]
                             (let [m1 (array-map :a a :b b :c c)
                                   m2 (array-map :c c :b b :a a)
                                   h1 (plugin-rpc/canonical-plugin-payload-sha256 m1)
                                   h2 (plugin-rpc/canonical-plugin-payload-sha256 m2)
                                   gw-h (crypto/sha256-hex (fressian/encode-canonical m1))]
                               (and (= h1 h2)
                                    (= h1 gw-h)
                                    (= 64 (count h1)))))
               :seed 20261224)]
      (is (:pass? res) (pr-str res)))))

(deftest prop-s0-5-peer-rpc-compat-gen-fence-and-client-timeout-test
  (testing "S0-5a: make-peer-rpc-req/res emit :bitecho/type + :type and round-trip cleanly through encode/decode/validate"
    (let [res (tc/quick-check
               30
               (prop/for-all [req-id (gen/fmap #(str "req-" %) (gen/choose 1 9999))
                              val-n gen/small-integer]
                             (let [req (peer-rpc/make-peer-rpc-req req-id :status-summary {:n val-n})
                                   wire-req (peer-rpc/encode-peer-rpc-frame req)
                                   dec-req (peer-rpc/decode-peer-rpc-frame wire-req)
                                   val-res (peer-rpc/validate-peer-rpc-req dec-req)
                                   res-m (peer-rpc/make-peer-rpc-res req-id true {:ok-n val-n})
                                   wire-res (peer-rpc/encode-peer-rpc-frame res-m)
                                   dec-res (peer-rpc/decode-peer-rpc-frame wire-res)
                                   ;; Legacy :type-only frame accepted on decode
                                   legacy-wire (str peer-rpc/peer-rpc-wire-prefix
                                                    (pr-str {:type :peer-rpc-req :req-id req-id :op :status-summary :payload {}}))
                                   dec-legacy (peer-rpc/decode-peer-rpc-frame legacy-wire)]
                               (and (= :peer-rpc-req (:bitecho/type req))
                                    (= :peer-rpc-req (:type req))
                                    (string? wire-req)
                                    (str/includes? wire-req ":bitecho/type :peer-rpc-req")
                                    (= :peer-rpc-req (:bitecho/type dec-req))
                                    (true? (:ok? val-res))
                                    (string? wire-res)
                                    (= :peer-rpc-res (:bitecho/type dec-res))
                                    (= :peer-rpc-req (:bitecho/type dec-legacy)))))
               :seed 20261225)]
      (is (:pass? res) (pr-str res))))
  (testing "S0-5b: reduce-peer-rpc-server fences stale :generation callbacks with counted diagnose (Rule 4)"
    (let [st0 (peer-rpc/init-peer-rpc-server-state {})
          [st1 _] (peer-rpc/reduce-peer-rpc-server st0 {:type :set-policy :policy {:enable-plugin-rpc? true}})
          ;; Generation is now 2; event with :generation 1 must be ignored with zero mutation + diagnose
          [st2 fx2] (peer-rpc/reduce-peer-rpc-server
                     st1
                     {:type :set-policy
                      :generation 1
                      :policy {:enable-plugin-rpc? false}})]
      (is (= 2 (:generation st1)))
      (is (true? (get-in st2 [:policy :enable-plugin-rpc?])) "stale-generation event must not mutate policy")
      (is (= 1 (get-in st2 [:diagnostics :ignored-stale])))
      (is (some #(= :stale-peer-rpc-generation (:reason %)) fx2))))
  (testing "S0-5c: light_node/core sweep-expired-peer-rpc-pending evicts timed-out entries with counted :peer-rpc-timeout"
    (let [st0 {:peer-rpc-generation 2
               :peer-rpc-pending {"req-old" {:session-id "s1" :peer "aa" :op :status-summary :ts-ms 1000 :timeout-ms 5000 :deadline-ms 6000 :generation 2}
                                  "req-fresh" {:session-id "s1" :peer "aa" :op :status-summary :ts-ms 5000 :timeout-ms 5000 :deadline-ms 10000 :generation 2}}
               :diagnostics {}}
          {:keys [state events expired-ids]} (hub-dispatch/sweep-expired-peer-rpc-pending st0 7000)]
      (is (= ["req-old"] expired-ids))
      (is (not (contains? (:peer-rpc-pending state) "req-old")))
      (is (contains? (:peer-rpc-pending state) "req-fresh"))
      (is (= 1 (get-in state [:diagnostics :peer-rpc-timeout])))
      (is (some #(= "peer-rpc-timeout" (get % "reason")) events))))
  (testing "S0-5d (Axiom L1): bump-peer-rpc-generation advances per-session and global generation fences and evicts closed-session pending RPCs"
    (let [st0 {:peer-rpc-generation 1
               :peer-rpc-session-generation {"s1" 1 "s2" 1}
               :peer-rpc-pending {"req-s1" {:session-id "s1" :peer "aa" :op :status-summary :ts-ms 1000 :timeout-ms 5000 :deadline-ms 6000 :generation 1 :session-generation 1}
                                  "req-s2" {:session-id "s2" :peer "bb" :op :status-summary :ts-ms 1000 :timeout-ms 5000 :deadline-ms 6000 :generation 1 :session-generation 1}}
               :diagnostics {}}
          st-s1-closed (hub-dispatch/bump-peer-rpc-generation st0 "s1")
          st-global (hub-dispatch/bump-peer-rpc-generation st-s1-closed)]
      (is (= 2 (get-in st-s1-closed [:peer-rpc-session-generation "s1"])))
      (is (= 1 (get-in st-s1-closed [:peer-rpc-session-generation "s2"])))
      (is (not (contains? (:peer-rpc-pending st-s1-closed) "req-s1")))
      (is (contains? (:peer-rpc-pending st-s1-closed) "req-s2"))
      (is (= 1 (get-in st-s1-closed [:diagnostics :peer-rpc-session-closed])))
      (is (= 2 (:peer-rpc-generation st-global))))))
