(ns bitecho.wave17a-full-node-s6-and-relay-auth-test
  "Wave 17A (Nexus): Strict TDD generative + structural invariant tests for:
   1. BUG-RELAY-RATE-LIMIT-PRISM-STALL (signed /relay/v1/{poll,send} auth before defense bucketing,
      shared-NAT isolation, zero raw IP leakage).
   2. CHORE-STAGE-CONFIG-POINTER-L1-ADMISSION-EPOCH (finalized-epoch admission binding).
   3. Live (:config @sa) :domains :envelope-v2 + CLI precedence via resolve-effective-envelope-v2-policy.
   4. S6-final full_node_main.cljs atom collapse (62 -> <=5 single-authority roots) & zero light_node/core refs."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-ip
  (gen/fmap (fn [[a b]] (str "198.51." a "." b))
            (gen/tuple (gen/choose 0 255) (gen/choose 1 254))))

(def ^:private gen-seed
  (gen/fmap #(str "w17a-seed-" %) (gen/choose 1 100000)))

(def ^:private gen-nonce
  (gen/fmap #(str "nonce-" %) (gen/choose 1 1000000)))

(deftest prop-poll-v2-authenticates-by-principal-test
  (testing "Valid signed v2 /relay/v1/poll requests classify as :zero-burn-relay-authenticated keyed by principal"
    (let [res (tc/quick-check
               50
               (prop/for-all [seed gen-seed
                              ip gen-ip
                              nonce gen-nonce
                              ep (gen/choose 1000 500000)
                              since-seq (gen/choose 0 5000)]
                             (let [kp (crypto/generate-keypair seed)
                                   pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))
                                   sig (relay/sign-poll-request-v2
                                        (:private kp)
                                        {:pubkey pk-hex :since-seq since-seq :poll-epoch ep :nonce nonce})
                                   req {:pubkey pk-hex
                                        :since-seq since-seq
                                        :poll-epoch ep
                                        :nonce nonce
                                        :signature sig
                                        :current-epoch ep
                                        :now-ms 1700000000000}
                                   src (relay/extract-authenticated-relay-poll-source {} req ip)]
                               (and (true? (:authenticated? src))
                                    (= :zero-burn-relay-authenticated (:traffic-class src))
                                    (= (str "principal:" pk-hex) (:source-id src))
                                    (= pk-hex (:source-pubkey src))))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-poll-v1-authenticates-by-principal-test
  (testing "Valid legacy v1 /relay/v1/poll requests also classify as :zero-burn-relay-authenticated keyed by principal"
    (let [res (tc/quick-check
               30
               (prop/for-all [seed gen-seed
                              ip gen-ip
                              nonce gen-nonce
                              since-seq (gen/choose 0 5000)]
                             (let [kp (crypto/generate-keypair seed)
                                   pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))
                                   now-ms 1700000000000
                                   sig (relay/sign-poll-request
                                        (:private kp)
                                        {:pubkey pk-hex :since-seq since-seq :timestamp-ms now-ms :nonce nonce})
                                   req {:pubkey pk-hex
                                        :since-seq since-seq
                                        :timestamp-ms now-ms
                                        :nonce nonce
                                        :signature sig
                                        :now-ms now-ms}
                                   src (relay/extract-authenticated-relay-poll-source {} req ip)]
                               (and (true? (:authenticated? src))
                                    (= :zero-burn-relay-authenticated (:traffic-class src))
                                    (= (str "principal:" pk-hex) (:source-id src))
                                    (= pk-hex (:source-pubkey src))))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-invalid-or-tampered-poll-falls-back-to-unauth-ip-test
  (testing "Missing, malformed, tampered, or out-of-skew /relay/v1/poll falls back fail-closed to :unauthenticated-ingress"
    (let [res (tc/quick-check
               50
               (prop/for-all [seed gen-seed
                              ip gen-ip
                              nonce gen-nonce
                              ep (gen/choose 1000 500000)]
                             (let [kp (crypto/generate-keypair seed)
                                   pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))
                                   sig (relay/sign-poll-request-v2
                                        (:private kp)
                                        {:pubkey pk-hex :since-seq 0 :poll-epoch ep :nonce nonce})
                                   tampered (relay/extract-authenticated-relay-poll-source
                                             {}
                                             {:pubkey pk-hex
                                              :since-seq 0
                                              :poll-epoch ep
                                              :nonce (str nonce "-tampered")
                                              :signature sig
                                              :current-epoch ep
                                              :now-ms 1700000000000}
                                             ip)
                                   unsigned (relay/extract-authenticated-relay-poll-source
                                             {}
                                             {:pubkey pk-hex :since-seq 0}
                                             ip)
                                   bad-skew (relay/extract-authenticated-relay-poll-source
                                             {}
                                             {:pubkey pk-hex
                                              :since-seq 0
                                              :poll-epoch ep
                                              :nonce nonce
                                              :signature sig
                                              :current-epoch (+ ep 200)
                                              :now-ms 1700000000000}
                                             ip)]
                               (every? (fn [s]
                                         (and (false? (:authenticated? s))
                                              (= :unauthenticated-ingress (:traffic-class s))
                                              (= ip (:source-id s))
                                              (nil? (:source-pubkey s))))
                                       [tampered unsigned bad-skew]))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-send-envelope-auth-classification-test
  (testing "Valid signed /relay/v1/send envelopes classify by verified sender; forged/malformed fall back to unauth IP"
    (let [res (tc/quick-check
               30
               (prop/for-all [seed gen-seed
                              ip gen-ip
                              seq-n (gen/choose 1 1000)]
                             (let [kp (crypto/generate-keypair seed)
                                   pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))
                                   wrapped (core-mesh/wrap-agent-event
                                            {:type :broadcast :subnet-id "devnet.bitecho.org" :seq seq-n :text "hi"}
                                            pk-hex
                                            (:private kp))
                                   wire-bytes (fressian/encode-wire wrapped)
                                   ok-bytes (relay/extract-authenticated-relay-send-source wire-bytes ip)
                                   ok-map (relay/extract-authenticated-relay-send-source wrapped ip)
                                   forged-map (relay/extract-authenticated-relay-send-source
                                               (assoc wrapped :signature "0000") ip)
                                   garbage (relay/extract-authenticated-relay-send-source "not-valid-envelope" ip)]
                               (and (true? (:authenticated? ok-bytes))
                                    (= :zero-burn-relay-authenticated (:traffic-class ok-bytes))
                                    (= (str "principal:" pk-hex) (:source-id ok-bytes))
                                    (= pk-hex (:source-pubkey ok-bytes))
                                    (true? (:authenticated? ok-map))
                                    (= (str "principal:" pk-hex) (:source-id ok-map))
                                    (false? (:authenticated? forged-map))
                                    (= :unauthenticated-ingress (:traffic-class forged-map))
                                    (= ip (:source-id forged-map))
                                    (false? (:authenticated? garbage))
                                    (= :unauthenticated-ingress (:traffic-class garbage))
                                    (= ip (:source-id garbage))))))]
      (is (:pass? res) (pr-str res))))

  (testing "M1: deeply nested / oversized Fressian payloads fail closed under bounded decode before defense bucketing"
    (let [ip "198.51.100.88"
          deep-nested (reduce (fn [acc _] {:nested acc}) {:leaf 1} (range 40))
          deep-bytes (fressian/encode-wire deep-nested)
          res-deep (relay/extract-authenticated-relay-send-source deep-bytes ip)
          oversized-hex (apply str (repeat 600000 "a"))
          res-big (relay/extract-authenticated-relay-send-source oversized-hex ip)]
      (is (false? (:authenticated? res-deep)))
      (is (= :unauthenticated-ingress (:traffic-class res-deep)))
      (is (= ip (:source-id res-deep)))
      (is (nil? (:source-pubkey res-deep)))
      (is (false? (:authenticated? res-big)))
      (is (= :unauthenticated-ingress (:traffic-class res-big)))
      (is (= ip (:source-id res-big)))
      (is (nil? (:source-pubkey res-big)))))

  (testing "L1: verified :v 2 envelope callback classifies into :zero-burn-relay-authenticated by verified sender"
    (let [ip "198.51.100.89"
          v2-bytes (fressian/encode-canonical {:v 2 :t :gossip/msg :from "echp1exampleprincipal"})
          res-ok (relay/extract-authenticated-relay-send-source
                  v2-bytes ip
                  {:verify-v2-fn (fn [_] {:ok? true :wire-version 2 :verified-sender "echp1exampleprincipal"})})
          res-bad (relay/extract-authenticated-relay-send-source
                   v2-bytes ip
                   {:verify-v2-fn (fn [_] {:ok? false :error :invalid-signature})})]
      (is (true? (:authenticated? res-ok)))
      (is (= :zero-burn-relay-authenticated (:traffic-class res-ok)))
      (is (= "principal:echp1exampleprincipal" (:source-id res-ok)))
      (is (= "echp1exampleprincipal" (:source-pubkey res-ok)))
      (is (false? (:authenticated? res-bad)))
      (is (= :unauthenticated-ingress (:traffic-class res-bad)))
      (is (= ip (:source-id res-bad))))))

(deftest shared-nat-isolation-and-no-raw-ip-leak-test
  (testing "Unauthenticated IP flood triggers :ban on shared NAT IP without impacting authenticated principals behind that NAT"
    (let [shared-ip "198.51.100.77"
          kp-a (crypto/generate-keypair "w17a-nat-prism")
          kp-b (crypto/generate-keypair "w17a-nat-axiom")
          pk-a (str/lower-case (basalt/bytes->hex (:public kp-a)))
          pk-b (str/lower-case (basalt/bytes->hex (:public kp-b)))
          src-a (relay/extract-authenticated-relay-poll-source
                 {}
                 {:pubkey pk-a :since-seq 0 :poll-epoch 340000 :nonce "n-a"
                  :signature (relay/sign-poll-request-v2
                              (:private kp-a)
                              {:pubkey pk-a :since-seq 0 :poll-epoch 340000 :nonce "n-a"})
                  :current-epoch 340000 :now-ms 1000}
                 shared-ip)
          src-b (relay/extract-authenticated-relay-poll-source
                 {}
                 {:pubkey pk-b :since-seq 0 :poll-epoch 340000 :nonce "n-b"
                  :signature (relay/sign-poll-request-v2
                              (:private kp-b)
                              {:pubkey pk-b :since-seq 0 :poll-epoch 340000 :nonce "n-b"})
                  :current-epoch 340000 :now-ms 1000}
                 shared-ip)
          src-flood (relay/extract-authenticated-relay-poll-source {} {:pubkey pk-a :signature "forged"} shared-ip)
          st0 (defense/init-defense-state {:token-bucket-capacity 3
                                           :refill-per-sec 0
                                           :ban-threshold 3
                                           :ban-duration-ms 300000})
          ;; Flood the unauthenticated bucket on shared-ip until banned
          [st-after-flood last-flood-dec flood-effs]
          (reduce (fn [[st _ effs] i]
                    (let [[st' dec fx] (defense/evaluate-request
                                        st (assoc src-flood :route "/relay/v1/poll" :now-ms (+ 1000 i)))]
                      [st' dec (into effs fx)]))
                  [st0 nil []]
                  (range 10))]
      (is (= :ban (:action last-flood-dec)))
      ;; Zero raw IP leakage in any emitted diagnostic or obs record
      (is (not (str/includes? (pr-str flood-effs) shared-ip)))
      ;; Both authenticated principals behind the exact same NAT IP still pass cleanly!
      (let [[st1 dec-a _] (defense/evaluate-request
                           st-after-flood (assoc src-a :route "/relay/v1/poll" :now-ms 1050))
            [_ dec-b _] (defense/evaluate-request
                         st1 (assoc src-b :route "/relay/v1/poll" :now-ms 1051))]
        (is (= :allow (:action dec-a)))
        (is (= :zero-burn-relay-authenticated (:traffic-class dec-a)))
        (is (= :allow (:action dec-b)))
        (is (= :zero-burn-relay-authenticated (:traffic-class dec-b)))))))

(deftest prop-stage-admission-epoch-and-env2-policy-test
  (testing "resolve-full-node-stage-admission-epoch binds monotonically to finalized epoch"
    (let [res (tc/quick-check
               100
               (prop/for-all [ep (gen/choose 0 500000)
                              fin (gen/choose 0 500000)
                              last-exec (gen/choose 0 500000)]
                             (let [st {:epoch ep
                                       :last-executed-finalized-epoch last-exec
                                       :streamlet {:finalized-epoch fin}}
                                   out (core-infra/resolve-full-node-stage-admission-epoch st)]
                               (and (true? (:bft? out))
                                    (= (max ep fin last-exec) (:block-epoch out))))))]
      (is (:pass? res) (pr-str res))))

  (testing "resolve-full-node-effective-env2-policy honors default holds OFF, live :domains :envelope-v2, CLI precedence, and fail-closed"
    (let [def-res (core-infra/resolve-full-node-effective-env2-policy {} {} {})
          live-ovr (core-infra/resolve-full-node-effective-env2-policy
                    {}
                    {:config {:domains {:envelope-v2 {:envelope-v2-emit? true}}}}
                    {})
          cli-wins (core-infra/resolve-full-node-effective-env2-policy
                    {:envelope-v2-emit? false :explicit-cli-keys #{:envelope-v2-emit?}}
                    {:config {:domains {:envelope-v2 {:envelope-v2-emit? true}}}}
                    {})
          bad-ovr (core-infra/resolve-full-node-effective-env2-policy
                   {}
                   {:config {:domains {:envelope-v2 {:envelope-v2-pin-enforce? true
                                                     :envelope-v2-emit? false}}}}
                   {})]
      (is (true? (:ok? def-res)))
      (is (true? (:envelope-v2-read? def-res)))
      (is (false? (:envelope-v2-emit? def-res)))
      (is (false? (:envelope-v2-pin-enforce? def-res)))
      (is (false? (:envelope-v2-pin-persist? def-res)))
      (is (true? (:ok? live-ovr)))
      (is (true? (:envelope-v2-emit? live-ovr)))
      (is (true? (:ok? cli-wins)))
      (is (false? (:envelope-v2-emit? cli-wins)))
      ;; Fail-closed on invalid pin-without-emit override
      (is (false? (:ok? bad-ovr)))
      (is (false? (:envelope-v2-emit? bad-ovr)))
      (is (false? (:envelope-v2-pin-enforce? bad-ovr))))))

#?(:clj
   (deftest full-node-main-s6-and-wiring-invariants-test
     (let [src (slurp "src/bitecho/full_node_main.cljs")
           atom-count (count (re-seq #"\(atom\s" src))]
       (testing "S6-final full_node_main.cljs atom collapse: <= 5 single-authority atoms"
         (is (<= atom-count 5) (str "Expected <= 5 (atom ...) in full_node_main.cljs, found " atom-count)))
       (testing "full_node_main.cljs has zero references to bitecho.light-node.core / light-core/"
         (is (not (str/includes? src "bitecho.light-node.core")))
         (is (not (str/includes? src "light-core/"))))
       (testing "full_node_main.cljs routes /relay/v1/{poll,send} auth before eval-http-defense!"
         (is (str/includes? src "relay/extract-authenticated-relay-poll-source"))
         (is (str/includes? src "relay/extract-authenticated-relay-send-source")))
       (testing "full_node_main.cljs binds /config/v1/stage admission epoch & live env2 policy resolver"
         (is (str/includes? src "core-infra/resolve-full-node-stage-admission-epoch"))
         (is (or (str/includes? src "core-infra/resolve-full-node-effective-env2-policy")
                 (and (str/includes? src "server-shared/build-full-node-statusz-payload")
                      (str/includes? (slurp "src/bitecho/shell/server_shared.cljc")
                                     "core-infra/resolve-full-node-effective-env2-policy"))))))))
