(ns bitecho.wave17b-outbound-envelope-v2-test
  "Wave 17B (`FEAT-WAVE17-ENVELOPE-V2-OUTBOUND-SHELL-WIRING`) RED-first generative & unit tests.
   Verifies:
   1. Backward-compatible 5-arity `core-mesh/wrap-agent-event` & `hub-common/wrap-agent-event`
      with `:envelope-v2-emit?` strictly `false` by default (zero wire drift).
   2. Opt-in real signed ML-DSA-65 Envelope v2 outbound encoding via `env2/select-outbound-wire-version`
      + `env2/sign-envelope-v2`, round-tripping through `fressian/encode-wire` ->
      `core-mesh/unwrap-authenticated-agent-event` across JVM and CLJS.
   3. N-1 mixed v1/v2 decode safety and mixed-subnet gossip v1 downgrade preservation.
   4. Fail-closed v1 fallback with Rule 5 counted `:diagnose` when emit is enabled without PQC signer.
   5. `light-node-shared` RPC wrap sites (`build-signed-storage-rpc-envelope`,
      `make-statusz-query-callbacks`) default-v1 + opt-in-v2 wiring.
   6. S6 static ratchet preservation (`hub/common.cljc` keeps 0 `bitecho.rpc.*` requires & 0 atoms)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.light-node-shared :as lns]
            #?(:clj [clojure.java.io :as io])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-ed-kp
  (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "wave17b-ed25519-seed"))))

(def ^:private test-ed-pub-hex
  (basalt/bytes->hex (:public test-ed-kp)))

(def ^:private test-ed-priv-bytes
  (:private test-ed-kp))

(def ^:private test-mldsa-kp
  (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "wave17b-mldsa65-seed"))))

(def ^:private test-mldsa-signer
  {:signer-alg :mldsa65
   :signer-pk (:public-key test-mldsa-kp)
   :signer-sk (:private-key test-mldsa-kp)})

(def ^:private test-mldsa-pid
  (:principal-id (principal/derive-principal-id :mldsa65 (:public-key test-mldsa-kp))))

(def ^:private test-net-uri
  "bitecho:devnet/bitecho.org")

(def ^:private gen-nonempty-id
  (gen/fmap (fn [s] (str "req-" s))
            (gen/not-empty gen/string-alphanumeric)))

(def ^:private gen-rpc-op
  (gen/elements [:blob-put-chunk :blob-get-chunk :pointer-put :pointer-get :chain-state :statusz]))

(def ^:private gen-rpc-req
  (gen/let [req-id gen-nonempty-id
            op gen-rpc-op
            n (gen/choose 1 100000)
            ts-ms (gen/choose 1700000000000 1899999999999)]
    {:bitecho/type :rpc-req
     :type :rpc-req
     :req-id req-id
     :op op
     :payload {:seq n :probe "w17b"}
     :ts-ms ts-ms}))

(def ^:private gen-broadcast-event
  (gen/let [n (gen/choose 1 100000)
            txt (gen/not-empty gen/string-alphanumeric)]
    (let [body {:text txt :n n}
          msg-id (env2/canonical-gossip-content-id body)]
      {:type :broadcast
       :subnet-id "bitecho.org/dev"
       :msg-id msg-id
       :seq n
       :body body})))

(defn- v2-capable-env2-state
  [peer-ids]
  (reduce (fn [st pid]
            (let [[st' _] (env2/transition-peer-wire-cap
                           st
                           {:type :inbound-frame
                            :peer-id pid
                            :wire-version :v2
                            :authenticated? true
                            :cap {:min-v 1 :max-v 2}
                            :generation 1
                            :epoch 339900})]
              st'))
          (env2/init-peer-wire-caps {:emit-v2? true})
          peer-ids))

(defspec ^{:doc "Default-OFF invariant: 3-, 4-, and 5-arity wrap-agent-event strictly emits v1 when emit is omitted, false, non-boolean, or CLI-overridden false."}
  prop-default-off-strictly-v1 40
  (prop/for-all [req gen-rpc-req
                 off-opts (gen/elements [nil
                                         {}
                                         {:envelope-v2-emit? false}
                                         {:envelope-v2-emit? "true"
                                          :mldsa65-signer test-mldsa-signer
                                          :peer-id "ns1"
                                          :peer-supports-v2? true}
                                         {:env2-policy-inputs {:cli-flags {:envelope-v2-emit? false}
                                                               :explicit-cli-keys #{:envelope-v2-emit?}
                                                               :config-pointer-override {:envelope-v2-emit? true}}
                                          :mldsa65-signer test-mldsa-signer
                                          :peer-id "ns1"
                                          :peer-supports-v2? true}])]
                (let [v1-base (core-mesh/wrap-agent-event req test-ed-pub-hex test-ed-priv-bytes)
                      v1-5 (core-mesh/wrap-agent-event req test-ed-pub-hex test-ed-priv-bytes nil off-opts)
                      det (core-mesh/wrap-agent-event-detailed req test-ed-pub-hex test-ed-priv-bytes nil off-opts)
                      hub-base (hub-common/wrap-agent-event req test-ed-pub-hex test-ed-priv-bytes)
                      hub-5 (hub-common/wrap-agent-event req test-ed-pub-hex test-ed-priv-bytes nil off-opts)]
                  (and (= :v1 (:wire-version det))
                       (nil? (:diagnose det))
                       (= v1-base v1-5)
                       (= v1-base (:envelope det))
                       (= 1 (:protocol-version v1-5))
                       (nil? (:v v1-5))
                       (= hub-base hub-5)
                       (= 1 (:protocol-version hub-5))))))

(defspec ^{:doc "Opt-in ML-DSA-65 Envelope v2 RPC wrap round-trips byte-faithfully through Fressian wire and unwrap-authenticated-agent-event alongside N-1 v1 peers."}
  prop-rpc-req-v2-roundtrip-and-mixed-n-minus-1 30
  (prop/for-all [req gen-rpc-req]
                (let [env2-st (v2-capable-env2-state ["ns1"])
                      det-v2 (core-mesh/wrap-agent-event-detailed
                              req test-ed-pub-hex test-ed-priv-bytes nil
                              {:envelope-v2-emit? true
                               :env2-state env2-st
                               :peer-id "ns1"
                               :net-uri test-net-uri
                               :mldsa65-signer test-mldsa-signer})
                      env-v2 (:envelope det-v2)
                      wire-v2 (core-mesh/encode-agent-envelope-wire env-v2)
                      unwrapped-v2 (core-mesh/unwrap-authenticated-agent-event
                                    wire-v2 {:net-uri test-net-uri})
                      ;; Same decoder also handles N-1 legacy v1 peer frame
                      det-v1 (core-mesh/wrap-agent-event-detailed
                              req test-ed-pub-hex test-ed-priv-bytes nil
                              {:envelope-v2-emit? true
                               :env2-state env2-st
                               :peer-id "legacy-v1-peer"
                               :net-uri test-net-uri
                               :mldsa65-signer test-mldsa-signer})
                      wire-v1 (core-mesh/encode-agent-envelope-wire (:envelope det-v1))
                      unwrapped-v1 (core-mesh/unwrap-authenticated-agent-event
                                    wire-v1 {:net-uri test-net-uri})]
                  (and (= :v2 (:wire-version det-v2))
                       (= 2 (:v env-v2))
                       (= :rpc/call (:t env-v2))
                       (= :mldsa65 (get-in env-v2 [:proof :signer-alg]))
                       (some? unwrapped-v2)
                       (= 2 (:envelope-version unwrapped-v2))
                       (= :rpc-req (:type unwrapped-v2))
                       (= (:req-id req) (:req-id unwrapped-v2))
                       (= (:op req) (:op unwrapped-v2))
                       (= (:payload req) (:payload unwrapped-v2))
                       (= test-mldsa-pid (:sender unwrapped-v2))
                       ;; N-1 peer cleanly falls back to v1 and decodes through same unwrap path
                       (= :v1 (:wire-version det-v1))
                       (= :env2-peer-v1-only (:fallback-reason det-v1))
                       (some? unwrapped-v1)
                       (= :rpc-req (:type unwrapped-v1))
                       (= (:req-id req) (:req-id unwrapped-v1))
                       (= test-ed-pub-hex (:sender unwrapped-v1))))))

(defspec ^{:doc "Gossip/broadcast outbound v2 honors mixed-subnet safety: emits v2 only when all subscribers support v2, otherwise cleanly selects v1."}
  prop-gossip-mixed-subnet-downgrade-safety 20
  (prop/for-all [bcast gen-broadcast-event]
                (let [env2-st (v2-capable-env2-state ["peer-a" "peer-b"])
                      all-v2 (core-mesh/wrap-agent-event-detailed
                              bcast test-ed-pub-hex test-ed-priv-bytes nil
                              {:envelope-v2-emit? true
                               :env2-state env2-st
                               :subnet-subscriber-ids ["peer-a" "peer-b"]
                               :net-uri test-net-uri
                               :mldsa65-signer test-mldsa-signer})
                      mixed (core-mesh/wrap-agent-event-detailed
                             bcast test-ed-pub-hex test-ed-priv-bytes nil
                             {:envelope-v2-emit? true
                              :env2-state env2-st
                              :subnet-subscriber-ids ["peer-a" "legacy-peer-c"]
                              :net-uri test-net-uri
                              :mldsa65-signer test-mldsa-signer})
                      decoded-v2 (env2/decode-inbound-wire-v1-or-v2
                                  (core-mesh/encode-agent-envelope-wire (:envelope all-v2))
                                  {:net-uri test-net-uri})
                      v2-body (get-in decoded-v2 [:envelope :body])]
                  (and (= :v2 (:wire-version all-v2))
                       (= :gossip/msg (get-in all-v2 [:envelope :t]))
                       (:ok? decoded-v2)
                       (= 2 (:wire-version decoded-v2))
                       (= :gossip/msg (:type decoded-v2))
                       (not (contains? decoded-v2 :v1-message))
                       (= (:msg-id bcast) (:msg-id v2-body))
                       (= (:body bcast) (:body v2-body))
                       (= test-mldsa-pid (:verified-sender decoded-v2))
                       (= :v1 (:wire-version mixed))
                       (= :env2-peer-v1-only (:fallback-reason mixed))))))

(deftest fail-closed-fallback-and-rule5-diagnostics-test
  (let [req {:bitecho/type :rpc-req
             :type :rpc-req
             :req-id "req-fallback-1"
             :op :chain-state
             :payload {:local-only? true}
             :ts-ms 1797985000000}]
    (testing "emit enabled without ML-DSA-65 signer falls back safely to v1 with counted diagnose"
      (let [det (core-mesh/wrap-agent-event-detailed
                 req test-ed-pub-hex test-ed-priv-bytes nil
                 {:envelope-v2-emit? true
                  :peer-id "ns1"
                  :peer-supports-v2? true
                  :net-uri test-net-uri})]
        (is (= :v1 (:wire-version det)))
        (is (= :env2-missing-signer (:fallback-reason det)))
        (is (= :env2-outbound-fallback-v1 (get-in det [:diagnose :reason])))
        (is (= 1 (get-in det [:envelope :protocol-version])))))

    (testing "emit enabled with classical Ed25519 signer (allow-v0? false default) falls back safely to v1 with diagnose"
      (let [det (core-mesh/wrap-agent-event-detailed
                 req test-ed-pub-hex test-ed-priv-bytes nil
                 {:envelope-v2-emit? true
                  :peer-id "ns1"
                  :peer-supports-v2? true
                  :net-uri test-net-uri
                  :mldsa65-signer {:signer-alg :ed25519
                                   :signer-pk (:public test-ed-kp)
                                   :signer-sk (:private test-ed-kp)}})]
        (is (= :v1 (:wire-version det)))
        (is (= :env2-pqc-signer-required (:fallback-reason det)))
        (is (= :env2-outbound-fallback-v1 (get-in det [:diagnose :reason])))))

    (testing "emit enabled on unsupported legacy event type falls back cleanly to v1"
      (let [legacy-ev {:type :legacy-unsupported-event :subnet-id "devnet.bitecho.org"}
            det (core-mesh/wrap-agent-event-detailed
                 legacy-ev test-ed-pub-hex test-ed-priv-bytes nil
                 {:envelope-v2-emit? true
                  :peer-id "ns1"
                  :peer-supports-v2? true
                  :net-uri test-net-uri
                  :mldsa65-signer test-mldsa-signer})]
        (is (= :v1 (:wire-version det)))
        (is (= :env2-unsupported-v1-event (:fallback-reason det)))
        (is (= 1 (get-in det [:envelope :protocol-version])))))

    (testing "hub-common/wrap-agent-event 5-arity delegates to :envelope-v2-encoder and rejects unsigned v2 output"
      (let [v2-env (:envelope (core-mesh/wrap-agent-event-detailed
                               req test-ed-pub-hex test-ed-priv-bytes nil
                               {:envelope-v2-emit? true
                                :peer-id "ns1"
                                :peer-supports-v2? true
                                :net-uri test-net-uri
                                :mldsa65-signer test-mldsa-signer}))
            ok-hub (hub-common/wrap-agent-event
                    req test-ed-pub-hex test-ed-priv-bytes nil
                    {:envelope-v2-emit? true
                     :envelope-v2-encoder (fn [_ _ _ _ _] v2-env)})
            bad-hub (hub-common/wrap-agent-event
                     req test-ed-pub-hex test-ed-priv-bytes nil
                     {:envelope-v2-emit? true
                      :envelope-v2-encoder (fn [_ _ _ _ _] {:v 2 :t :rpc/call})})]
        (is (= v2-env ok-hub))
        (is (= 1 (:protocol-version bad-hub)))
        (is (nil? (:v bad-hub)))))))

(deftest light-node-shared-rpc-wrap-sites-test
  (let [rpc-req {:bitecho/type :rpc-req
                 :type :rpc-req
                 :req-id "lns-rpc-1"
                 :op :pointer-get
                 :payload {:subnet "bitecho.org/dev" :path "patches/test.txt"}
                 :ts-ms 1797985000123}]
    (testing "build-signed-storage-rpc-envelope defaults strictly to v1"
      (let [res (lns/build-signed-storage-rpc-envelope
                 rpc-req {:pubkey-hex test-ed-pub-hex
                          :privkey-bytes test-ed-priv-bytes})
            unwrapped (core-mesh/unwrap-authenticated-agent-event (:wire-bytes res) {:net-uri test-net-uri})]
        (is (:ok? res))
        (is (= :v1 (:wire-version res)))
        (is (nil? (:diagnose res)))
        (is (= :rpc-req (:type unwrapped)))
        (is (= "lns-rpc-1" (:req-id unwrapped)))))

    (testing "build-signed-storage-rpc-envelope emits real signed ML-DSA-65 v2 when opted in"
      (let [res (lns/build-signed-storage-rpc-envelope
                 rpc-req {:pubkey-hex test-ed-pub-hex
                          :privkey-bytes test-ed-priv-bytes
                          :envelope-v2-emit? true
                          :peer-id "ns1"
                          :peer-supports-v2? true
                          :net-uri test-net-uri
                          :mldsa65-signer test-mldsa-signer})
            decoded (env2/decode-inbound-wire-v1-or-v2 (:wire-bytes res) {:net-uri test-net-uri})
            unwrapped (core-mesh/unwrap-authenticated-agent-event (:wire-bytes res) {:net-uri test-net-uri})]
        (is (:ok? res))
        (is (= :v2 (:wire-version res)))
        (is (:ok? decoded))
        (is (= 2 (:wire-version decoded)))
        (is (= :rpc/call (:type decoded)))
        (is (= test-mldsa-pid (:sender unwrapped)))
        (is (= 2 (:envelope-version unwrapped)))
        (is (= "lns-rpc-1" (:req-id unwrapped)))))

    (testing "build-signed-storage-rpc-envelope surfaces Rule 5 fallback diagnose on missing PQC signer"
      (let [res (lns/build-signed-storage-rpc-envelope
                 rpc-req {:pubkey-hex test-ed-pub-hex
                          :privkey-bytes test-ed-priv-bytes
                          :envelope-v2-emit? true
                          :peer-id "ns1"
                          :peer-supports-v2? true
                          :net-uri test-net-uri})]
        (is (:ok? res))
        (is (= :v1 (:wire-version res)))
        (is (= :env2-outbound-fallback-v1 (get-in res [:diagnose :reason])))))

    (testing "make-statusz-query-callbacks defaults to v1 and emits signed v2 when opted in"
      (let [sent-v1 (atom nil)
            sent-v2 (atom nil)
            statusz-req {:bitecho/type :rpc-req
                         :type :rpc-req
                         :req-id "statusz-req-1"
                         :op :statusz
                         :payload {}
                         :ts-ms 1797985000999}
            cb-v1 (lns/make-statusz-query-callbacks
                   :node
                   {:pubkey-hex test-ed-pub-hex :privkey-bytes test-ed-priv-bytes}
                   statusz-req
                   (fn [_] nil)
                   {:api-send! (fn [_ frozen _] (reset! sent-v1 frozen))
                    :bytes-pred fressian/bytes?})
            cb-v2 (lns/make-statusz-query-callbacks
                   :node
                   {:pubkey-hex test-ed-pub-hex
                    :privkey-bytes test-ed-priv-bytes
                    :envelope-v2-emit? true
                    :peer-id "ns1"
                    :peer-supports-v2? true
                    :net-uri test-net-uri
                    :mldsa65-signer test-mldsa-signer}
                   statusz-req
                   (fn [_] nil)
                   {:api-send! (fn [_ frozen _] (reset! sent-v2 frozen))
                    :bytes-pred fressian/bytes?})]
        ((:on-open cb-v1) {:channel-id 1})
        ((:on-open cb-v2) {:channel-id 1})
        (let [d1 (env2/decode-inbound-wire-v1-or-v2 @sent-v1 {:net-uri test-net-uri})
              d2 (env2/decode-inbound-wire-v1-or-v2 @sent-v2 {:net-uri test-net-uri})]
          (is (:ok? d1))
          (is (= 1 (:wire-version d1)))
          (is (:ok? d2))
          (is (= 2 (:wire-version d2)))
          (is (= :rpc/call (:type d2)))
          (is (= test-mldsa-pid (:verified-sender d2))))))))

#?(:clj
   (deftest wave17b-static-ratchets-test
     (testing "hub/common.cljc retains S6 static purity ratchets (0 rpc/shell/sci requires, 0 atoms, 0 wall-clock, 1 diag update-in)"
       (let [common-src (slurp (io/file "src/bitecho/hub/common.cljc"))]
         (is (nil? (re-find #"\[bitecho\.rpc\.|\[bitecho\.shell\.|\[sci\.core|\[edamame\.core" common-src)))
         (is (nil? (re-find #"\(atom\s" common-src)))
         (is (nil? (re-find #"System/currentTimeMillis|js/Date" common-src)))
         (is (= 1 (count (re-seq #"update-in.*:diagnostics" common-src))))))
     (testing "envelope_v2.cljc retains S5 purity (0 atoms, 0 wall-clock, 0 direct diagnostics update-in)"
       (let [env2-src (slurp (io/file "src/bitecho/rpc/envelope_v2.cljc"))]
         (is (nil? (re-find #"\(atom\s" env2-src)))
         (is (nil? (re-find #"System/currentTimeMillis|js/Date" env2-src)))
         (is (nil? (re-find #"update-in.*:diagnostics" env2-src)))))))
