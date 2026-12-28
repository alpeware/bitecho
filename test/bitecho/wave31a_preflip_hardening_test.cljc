(ns bitecho.wave31a-preflip-hardening-test
  "Wave 31A (Pre-Flip Hardening) Strict TDD tests for:
   - Risk 1: Fail-closed grant trust root in `grant/verify-attenuation-chain` & `pipeline/admit-call`
     when `:trust-anchors` is omitted/empty.
   - Risk 2: Fail-closed v2 `:chain/consensus` verification unless DTLS attestation is explicitly
     enforced with integer `:term` OR valid ML-DSA-65 `:proof` is verified.
   - Env2 `:record/put`: Explicit counted fail-closed rejection (`:env2-record-put-unsupported`)
     while `env2_read=true`.
   - 30A L1: Production-shaped 2-hop deployed fleet config (`:cluster :nodes :pubkey` -> strip SPKI
     -> `:validator-keys` -> `:principal-id`) resolving to `:rx-v2`-learned peer caps."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.grant :as grant]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defonce ^:private test-ed-kp
  (let [seed #?(:clj (byte-array (map unchecked-byte (range 11 43)))
                :cljs (js/Uint8Array. (clj->js (vec (range 11 43)))))]
    (crypto/pure-ed25519-keypair seed)))

(defonce ^:private test-ed-pub-hex
  (str/lower-case (basalt/bytes->hex (:public test-ed-kp))))

(defonce ^:private test-ed-priv-bytes
  (:private test-ed-kp))

(defonce ^:private test-dsa-kp
  (let [prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen prov)
        derived (principal/derive-principal-id :mldsa65 (:public-key kp))]
    (assoc kp :principal-id (:principal-id derived))))

(def ^:private test-mldsa-signer
  {:signer-alg :mldsa65
   :signer-pk (:public-key test-dsa-kp)
   :signer-sk (:private-key test-dsa-kp)
   :principal-id (:principal-id test-dsa-kp)})

(def ^:private test-identity-with-mldsa
  {:pubkey-hex test-ed-pub-hex
   :privkey-bytes test-ed-priv-bytes
   :principal-id (:principal-id test-dsa-kp)
   :mldsa65-keypair {:public-key (:public-key test-dsa-kp)
                     :private-key (:private-key test-dsa-kp)
                     :principal-id (:principal-id test-dsa-kp)}})

(def ^:private test-genesis-cid
  (apply str (repeat 64 "1")))

(defn- make-signed-test-grant
  []
  (let [issuer (:principal-id test-dsa-kp)
        base {:bitecho/type :grant-v1
              :grant/kind :peer-rpc
              :grant/network-uri "devnet.bitecho.org"
              :grant/genesis-cid test-genesis-cid
              :grant/issuer issuer
              :grant/subject test-ed-pub-hex
              :grant/subnet "bitecho.org/dev"
              :grant/ops #{:query}
              :grant/path-glob nil
              :grant/budget {:kind :none}
              :grant/not-before 0
              :grant/expires 1000000
              :grant/depth 0}]
    (grant/sign-grant test-mldsa-signer base)))

(deftest test-risk1-grant-and-pipeline-fail-closed-without-trust-anchors
  (let [g (make-signed-test-grant)
        issuer (:principal-id test-dsa-kp)]
    (testing "grant/verify-attenuation-chain fails closed when :trust-anchors is omitted, nil, or empty"
      (doseq [opts [{} {:trust-anchors nil} {:trust-anchors #{}}]]
        (let [res (grant/verify-attenuation-chain g [] opts)]
          (is (false? (:ok? res)) (str "Expected fail-closed for opts=" (pr-str opts)))
          (is (= :grant-untrusted-root (:error res)))
          (is (some #(or (= :fx/diagnose (:fx/type %)) (= :fx/diagnose (:fx/type %))) (:effects res))))))

    (testing "grant/verify-attenuation-chain succeeds when :trust-anchors includes issuer"
      (let [res (grant/verify-attenuation-chain g [] {:trust-anchors #{issuer}})]
        (is (true? (:ok? res)))))

    (testing "pipeline/admit-call fails closed when ctx omits :trust-anchors even with valid self-signed grant"
      (let [st0 (pipeline/init-pipeline-state {:provider-principal test-ed-pub-hex
                                               :signing-configured? true
                                               :role :node})
            svc {:service-id "core.datalog"
                 :ops #{:query}
                 :pricing-model :flat
                 :settlement-mode :free
                 :price-ech 0
                 :retention :window-ttl
                 :executor-id :exec/datalog
                 :allowed-roles #{:relay :node :light-node}
                 :recipient-principal test-ed-pub-hex
                 :manifest-cid (apply str (repeat 64 "a"))
                 :reserve-ttl-ms 5000
                 :split-policy {:burn-bps 0 :operator-bps 10000 :subnet-bps 0}
                 :require-grant? true}
            [st1 _] (pipeline/register-service st0 svc)
            call {:req-id "w31a-risk1-call-1"
                  :service-id "core.datalog"
                  :op :query
                  :sender test-ed-pub-hex
                  :subnet "bitecho.org/dev"
                  :payload {:q [:find '?x]}
                  :grant g}
            [_ fx] (pipeline/admit-call st1 call
                                        {:require-grant? true
                                         :grant-policy {:network-uri "devnet.bitecho.org"
                                                        :genesis-cid test-genesis-cid
                                                        :current-epoch 100}
                                         :subnet "bitecho.org/dev"})]
        (is (some #(and (= :fx/diagnose (:fx/type %))
                        (= :rpc-unauthorized (:code %))
                        (= :missing-trust-anchors (:detail %))) fx)
            (str "Expected :rpc-unauthorized :missing-trust-anchors diagnose, got: " (pr-str fx)))))))

(deftest test-risk2-env2-chain-consensus-verify-or-counted-reject
  (let [unsigned-cons {:v 2
                       :t :chain/consensus
                       :id "cons-w31a-1"
                       :net env2/default-net-uri
                       :from (:principal-id test-dsa-kp)
                       :to {:kind :validator :id "node1"}
                       :cap {:min-v 1 :max-v 2}
                       :epoch 100
                       :body {:kind :vote :view 1 :epoch 100
                              :block-cid "0000000000000000000000000000000000000000000000000000000000000001"}}
        att-no-term (env2/make-dtls-attestation {:peer-principal (:principal-id test-dsa-kp)
                                                 :generation 1})
        att-with-term (env2/make-dtls-attestation {:peer-principal (:principal-id test-dsa-kp)
                                                   :generation 1
                                                   :term 7})]
    (testing "Unsigned :chain/consensus with unenforced DTLS attestation (missing :term or :enforce-dtls-attestation?) fails closed with counted :diagnose"
      (let [r1 (env2/decode-inbound-wire-v1-or-v2
                unsigned-cons {:envelope-v2-read? true :dtls-attestation att-no-term})
            r2 (env2/decode-inbound-wire-v1-or-v2
                unsigned-cons {:envelope-v2-read? true :dtls-attestation att-with-term})
            r3 (env2/decode-inbound-wire-v1-or-v2
                unsigned-cons {:envelope-v2-read? true :enforce-dtls-attestation? true :dtls-attestation att-no-term})]
        (is (false? (:ok? r1)))
        (is (= :env2-consensus-unverified (:error r1)))
        (is (some #(= :env2-consensus-unverified (:code %)) (:effects r1)))
        (is (false? (:ok? r2)))
        (is (= :env2-consensus-unverified (:error r2)))
        (is (false? (:ok? r3)))
        (is (= :env2-consensus-unverified (:error r3)))))

    (testing "Unsigned :chain/consensus with :enforce-dtls-attestation? true AND integer :term verifies cleanly"
      (let [r-att (env2/decode-inbound-wire-v1-or-v2
                   unsigned-cons {:envelope-v2-read? true
                                  :enforce-dtls-attestation? true
                                  :dtls-attestation att-with-term})]
        (is (true? (:ok? r-att)))
        (is (= 2 (:wire-version r-att)))))))

(deftest test-env2-record-put-explicit-counted-rejection
  (testing "Signed :v 2 :t :record/put is explicitly rejected fail-closed with counted :diagnose when env2_read=true"
    (let [unsigned-rec {:v 2
                        :t :record/put
                        :id "rec-w31a-1"
                        :net env2/default-net-uri
                        :from (:principal-id test-dsa-kp)
                        :to {:kind :subnet :id "bitecho.org/dev"}
                        :cap {:min-v 1 :max-v 2}
                        :subnet "bitecho.org/dev"
                        :epoch 100
                        :body {:subnet "bitecho.org/dev"
                               :path "test/item.edn"
                               :seq 1
                               :target-cid "0000000000000000000000000000000000000000000000000000000000000001"}}
          signed-rec (:envelope (env2/sign-envelope-v2 unsigned-rec test-mldsa-signer {}))
          wire-bytes (core-mesh/encode-agent-envelope-wire signed-rec)
          d-res (env2/decode-inbound-wire-v1-or-v2 wire-bytes {:envelope-v2-read? true})
          u-res (server-shared/unwrap-server-agent-event-and-track
                 wire-bytes (server-shared/build-agent-unwrap-opts {:envelope-v2-read? true}))
          m1 (server-shared/record-server-env2-metric
              (server-shared/init-server-env2-metrics) (:metric-event u-res))
          sz (server-shared/server-env2-metrics->statusz-map m1)]
      (is (false? (:ok? d-res)))
      (is (= :env2-record-put-unsupported (:error d-res)))
      (is (some #(= :env2-record-put-unsupported (:code %)) (:effects d-res)))
      (is (nil? (:unwrapped u-res)))
      (is (= :rejected-v2 (get-in u-res [:metric-event :type])))
      (is (= 1 (get sz "env2_rejected_count")))
      (is (empty? (:env2-peer-caps m1))))))

(defspec ^{:doc "30A L1: Exact deployed /etc/bitecho/config.edn 2-hop join (:cluster :nodes :pubkey SPKI -> raw-64 :validator-keys :principal-id) resolves hostnames & node-ids to rx-v2 learned caps with NO :peer-supports-v2?."}
  prop-30a-l1-deployed-fleet-two-hop-principal-id-resolution 10
  (prop/for-all [ep (gen/large-integer* {:min 1 :max 500000})
                 dest (gen/elements ["ns1.bitecho.org" "https://ns1.bitecho.org" "node1"])]
                (let [raw-ed64 (subs test-ed-pub-hex 24)
                      target-pid (:principal-id test-dsa-kp)
                      ev {:type :rpc-req
                          :req-id (str "val-tel-2hop-" ep)
                          :op :pointer-put
                          :subnet-id "bitecho.org/infra"
                          :payload {:path "telemetry/node1/digest.edn" :seq ep}
                          :epoch ep}
          ;; Learn target-pid cap via authentic inbound rx-v2
                      seed-opts (server-shared/build-server-env2-wrap-opts
                                 {:rt {:envelope-v2-emit? true :explicit-cli-keys #{:envelope-v2-emit?}}
                                  :identity test-identity-with-mldsa
                                  :peer-id "seed"
                                  :peer-supports-v2? true
                                  :epoch ep})
                      seed-tx (server-shared/wrap-server-agent-event-and-track
                               ev test-ed-pub-hex test-ed-priv-bytes nil seed-opts)
                      rx-res (server-shared/unwrap-server-agent-event-and-track
                              (:wire-bytes seed-tx) (server-shared/build-agent-unwrap-opts {:envelope-v2-read? true}))
                      learned (server-shared/record-server-env2-metric
                               (server-shared/init-server-env2-metrics) (:metric-event rx-res))
          ;; EXACT deployed /etc/bitecho/config.edn shape: :nodes has SPKI :pubkey only, :validator-keys keyed by raw-64!
                      deployed-cfg {:envelope-v2-emit? true
                                    :explicit-cli-keys #{:envelope-v2-emit?}
                                    :cluster {:nodes {:ns1 {:pubkey test-ed-pub-hex}
                                                      :node1 {:pubkey test-ed-pub-hex}}}
                                    :validator-keys {raw-ed64 {:alg :mldsa65 :principal-id target-pid}}}
                      wrap-opts (server-shared/build-server-env2-wrap-opts
                                 {:rt deployed-cfg
                                  :cfg deployed-cfg
                                  :identity test-identity-with-mldsa
                                  :peer-id dest
                                  :env2-metrics learned
                                  :epoch ep})
                      tx-res (server-shared/wrap-server-agent-event-and-track
                              ev test-ed-pub-hex test-ed-priv-bytes nil wrap-opts)
                      m1 (server-shared/record-server-env2-metric learned (:metric-event tx-res))]
                  (and (nil? (:peer-supports-v2? wrap-opts))
                       (= target-pid (:peer-id wrap-opts))
                       (= :v2 (:wire-version tx-res))
                       (= 1 (get (server-shared/server-env2-metrics->statusz-map m1) "env2_tx_count"))))))
