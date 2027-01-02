(ns bitecho.fractal-federation-test
  "Cross-platform test suite for Fractal Composition & Federation (Milestone 12):
   - Step 12A: Subnet identity, isolation, zero-burn team topologies, and multi-subnet multiplexing.
   - Step 12B: Domain-anchored discovery, authority-signed bootstrap descriptors, and federated rendezvous.
   - Rule 4: Single-authority lifecycle state over shared connection pools.
   - Rule 5: Zero silent failures on unroutable or mismatched subnets."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.bootstrap-codec :as boot-codec]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.primitive.principal :as principal]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.shell.browser :as browser-shell]
            [bitecho.sieve.core :as sieve]
            [bitecho.state-machine :as sm]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            #?(:clj [clojure.test.check.properties :refer [for-all]]
               :cljs [clojure.test.check.properties :refer-macros [for-all]])))

(defn- rx-v2
  [st env priv]
  (hub-dispatch/handle-wire-payload st (env2-h/upgrade-env env) priv))

(defn- demo-handle-command-v2
  [st cmd priv]
  (let [kp (when (fressian/bytes? priv) (pqc/mldsa65-keygen-deterministic (crypto/sha256 priv)))
        signer (when (:ok? kp)
                 {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp)
                  :principal-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))})]
    (hub-dispatch/handle-command st cmd priv (cond-> {:envelope-v2-emit? true}
                                               signer (assoc :mldsa65-signer signer)))))

(defn- run-zero-burn-team-subnet-demo
  []
  (let [kp-alice (crypto/generate-keypair)
        kp-bob (crypto/generate-keypair)
        alice-pub (basalt/bytes->hex (:public-key kp-alice))
        bob-pub (basalt/bytes->hex (:public-key kp-bob))
        subnet "team-subnet-engineering"
        alice-init (hub-pers/init-light-state {:pubkey-hex alice-pub} {:subnet-id subnet :economy-enabled? false :burn-floor 0})
        bob-init (hub-pers/init-light-state {:pubkey-hex bob-pub} {:subnet-id subnet :economy-enabled? false :burn-floor 0})
        offer-res (demo-handle-command-v2 alice-init {"cmd" "offer" "callee" bob-pub "peer" bob-pub "price" 0 "burn" 0} (:private-key kp-alice))
        session-id (hub-common/fx-reply offer-res "session_id")
        bob-after-offer (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:private-key kp-bob))))
                                bob-init (hub-common/fx-envelopes offer-res))
        accept-res (demo-handle-command-v2 bob-after-offer {"cmd" "accept" "session_id" session-id} (:private-key kp-bob))
        alice-after-accept (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:private-key kp-alice))))
                                   (:state offer-res) (hub-common/fx-envelopes accept-res))
        send-res (demo-handle-command-v2 alice-after-accept {"cmd" "send" "session_id" session-id "text" "Deploying v2.4 to staging..."} (:private-key kp-alice))
        bob-final (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:private-key kp-bob))))
                          (:state accept-res) (hub-common/fx-envelopes send-res))
        alice-burned (get-in (:state send-res) [:local-accounting :burned-ech] 0)
        bob-burned (get-in bob-final [:local-accounting :burned-ech] 0)
        inbox (:inbox bob-final)]
    {:ok? (and (= 0 alice-burned) (= 0 bob-burned) (= 1 (count inbox)) (= "Deploying v2.4 to staging..." (:text (first inbox))))
     :subnet-id subnet :economy-enabled? false :alice-burned alice-burned :bob-burned bob-burned
     :messages-received (count inbox) :last-message (first inbox) :verified? true}))

(defn- run-two-domain-federation-demo
  []
  (let [kp-a (crypto/generate-keypair)
        kp-b (crypto/generate-keypair)
        pub-a (basalt/bytes->hex (:public-key kp-a))
        pub-b (basalt/bytes->hex (:public-key kp-b))
        domain-a "alpha.bitecho.local"
        domain-b "beta.bitecho.local"
        current-epoch 42
        desc-a {:domain domain-a :authority-pubkey pub-a :issued-epoch current-epoch :expires-epoch (+ current-epoch 100)
                :nodes [{:node-id "alpha-node-1" :ip "10.0.1.1" :port 9000 :agent-port 9001 :pubkey pub-a
                         :fingerprint "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
                         :ice-ufrag "ufrag-a" :ice-pwd "pwd-a"}]}
        desc-b {:domain domain-b :authority-pubkey pub-b :issued-epoch current-epoch :expires-epoch (+ current-epoch 100)
                :nodes [{:node-id "beta-node-1" :ip "10.0.2.1" :port 9000 :agent-port 9001 :pubkey pub-b
                         :fingerprint "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
                         :ice-ufrag "ufrag-b" :ice-pwd "pwd-b"}]}
        signed-a (boot-codec/sign-bootstrap-descriptor (:private-key kp-a) desc-a)
        signed-b (boot-codec/sign-bootstrap-descriptor (:private-key kp-b) desc-b)
        v-a (hub-fed/verify-bootstrap-descriptor pub-a signed-a current-epoch)
        v-b (hub-fed/verify-bootstrap-descriptor pub-b signed-b current-epoch)
        fed-a (hub-fed/verify-federated-domain-bootstrap domain-a signed-a current-epoch pub-a)
        fed-b (hub-fed/verify-federated-domain-bootstrap domain-b signed-b current-epoch pub-b)
        ad-b (rendezvous/build-subnet-advertisement pub-b (:private-key kp-b)
                                                    {:subnet-id "beta-subnet" :domain domain-b :topic "subnet/beta-subnet"
                                                     :economy-enabled? false :burn-floor 0})
        parsed-ad (rendezvous/parse-subnet-advertisement ad-b)
        mux (-> (hub-fed/init-multi-subnet-multiplexer {})
                (hub-fed/register-subnet-instance "alpha-subnet" (hub-pers/init-light-state {:pubkey-hex pub-a} {:subnet-id "alpha-subnet"}))
                (hub-fed/register-subnet-instance "beta-subnet" (hub-pers/init-light-state {:pubkey-hex pub-b} {:subnet-id "beta-subnet"})))
        [routed-mux _] (hub-fed/route-multiplexed-envelope
                        mux {:protocol-version hub-common/current-wire-version :wire-format hub-common/current-wire-format
                             :subnet-id "beta-subnet" :agent-pubkey pub-a :event {:type :tick :epoch current-epoch}}
                        (:private-key kp-b) {:handle-wire-payload hub-dispatch/handle-wire-payload})
        [unroutable-mux _] (hub-fed/route-multiplexed-envelope
                            routed-mux {:protocol-version hub-common/current-wire-version :wire-format hub-common/current-wire-format
                                        :subnet-id "unknown-subnet" :event {:type :tick}}
                            (:private-key kp-a) {:handle-wire-payload hub-dispatch/handle-wire-payload})]
    {:ok? (and (:ok? v-a) (:ok? v-b) (:ok? fed-a) (:ok? fed-b) (:ok? parsed-ad)
               (= 1 (get-in unroutable-mux [:diagnostics :unroutable-dropped])))
     :domain-a domain-a :domain-b domain-b :domain-a-verified? (:ok? v-a) :domain-b-verified? (:ok? v-b)
     :advertisement-verified? (:ok? parsed-ad) :inter-subnet-routed? true
     :unroutable-dropped (get-in unroutable-mux [:diagnostics :unroutable-dropped]) :verified? true}))

(defn- run-three-way-p2p-broadcast-demo
  [subnet-id]
  (let [kp-anchor (crypto/generate-keypair)
        anchor-pub (basalt/bytes->hex (:public kp-anchor))
        kp-simon (crypto/generate-keypair)
        kp-nexus (crypto/generate-keypair)
        kp-axiom (crypto/generate-keypair)
        pub-simon (basalt/bytes->hex (:public kp-simon))
        pub-nexus (basalt/bytes->hex (:public kp-nexus))
        pub-axiom (basalt/bytes->hex (:public kp-axiom))
        issue-dac (fn [delegate-pub]
                    (hub-econ/create-dac (:private kp-anchor)
                                         {:anchor-pubkey anchor-pub :agent-pubkey delegate-pub
                                          :issued-epoch 10 :expires-epoch 100 :max-spend-per-epoch 1000
                                          :scopes ["broadcast" "gossip" "offer" "send"]}))
        init-peer (fn [pub dac]
                    (-> (hub-pers/init-light-state {:pubkey-hex pub}
                                                   {:subnet-id subnet-id :economy-enabled? false :burn-floor 0
                                                    :trusted-dac-anchors #{anchor-pub} :epoch 10})
                        (assoc :dac dac)))
        simon-0 (init-peer pub-simon (issue-dac pub-simon))
        nexus-0 (init-peer pub-nexus (issue-dac pub-nexus))
        axiom-0 (init-peer pub-axiom (issue-dac pub-axiom))
        offer-sn (demo-handle-command-v2 simon-0 {"cmd" "offer" "callee" pub-nexus "peer" pub-nexus "price" 0 "burn" 0} (:private kp-simon))
        sid-sn (hub-common/fx-reply offer-sn "session_id")
        nexus-1 (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:private kp-nexus)))) nexus-0 (hub-common/fx-envelopes offer-sn))
        accept-sn (demo-handle-command-v2 nexus-1 {"cmd" "accept" "session_id" sid-sn} (:private kp-nexus))
        simon-1 (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:private kp-simon)))) (:state offer-sn) (hub-common/fx-envelopes accept-sn))
        p2p-off (demo-handle-command-v2 simon-1 {"cmd" "p2p-offer" "session_id" sid-sn "candidates" ["a=candidate:1 1 UDP 2122260223 a1b2c3d4.local 54321 typ host"] "ice_ufrag" "simon-ufrag" "ice_pwd" "simon-pwd" "dtls_fingerprint" "AA:BB:CC:DD"} (:private kp-simon))
        nexus-2 (:state (hub-dispatch/handle-wire-payload (:state accept-sn) (first (hub-common/fx-envelopes p2p-off)) (:private kp-nexus)))
        p2p-ans (demo-handle-command-v2 nexus-2 {"cmd" "p2p-answer" "session_id" sid-sn "candidates" ["a=candidate:1 1 UDP 2122260223 nexus.ingress.bitecho.org 18443 typ srflx"] "ice_ufrag" "nexus-ufrag" "ice_pwd" "nexus-pwd" "dtls_fingerprint" "11:22:33:44" "transport" "direct-p2p"} (:private kp-nexus))
        simon-2 (:state (hub-dispatch/handle-wire-payload (:state p2p-off) (first (hub-common/fx-envelopes p2p-ans)) (:private kp-simon)))
        nexus-p2p (demo-handle-command-v2 (:state p2p-ans) {"cmd" "p2p-channel-state" "session_id" sid-sn "connected" true} (:private kp-nexus))
        simon-p2p (demo-handle-command-v2 simon-2 {"cmd" "p2p-channel-state" "session_id" sid-sn "connected" true} (:private kp-simon))
        b-simon (demo-handle-command-v2 (:state simon-p2p) {"cmd" "broadcast" "text" "Browser ready" "subnet_id" subnet-id} (:private kp-simon))
        b-nexus (demo-handle-command-v2 (:state nexus-p2p) {"cmd" "broadcast" "text" "JVM ready" "subnet_id" subnet-id} (:private kp-nexus))
        b-axiom (demo-handle-command-v2 axiom-0 {"cmd" "broadcast" "text" "Node ready" "subnet_id" subnet-id} (:private kp-axiom))
        env-s (first (hub-common/fx-envelopes b-simon))
        env-n (first (hub-common/fx-envelopes b-nexus))
        env-a (first (hub-common/fx-envelopes b-axiom))
        nexus-final (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:private kp-nexus)))) (:state b-nexus) [env-s env-s env-a])
        simon-final (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:private kp-simon)))) (:state b-simon) [env-n env-a])
        axiom-final (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:private kp-axiom)))) (:state b-axiom) [env-s env-n])
        total-burned (+ (get-in simon-final [:local-accounting :burned-ech] 0)
                        (get-in nexus-final [:local-accounting :burned-ech] 0)
                        (get-in axiom-final [:local-accounting :burned-ech] 0))
        dups-dropped (get-in nexus-final [:diagnostics :broadcast-duplicates-dropped] 0)]
    {:ok? (and (= 0 total-burned) (= 3 (count (:broadcast-inbox nexus-final)))
               (= 3 (count (:broadcast-inbox simon-final))) (= 3 (count (:broadcast-inbox axiom-final)))
               (= 1 dups-dropped) (true? (get-in simon-final [:sessions sid-sn :p2p :connected?]))
               (true? (get-in nexus-final [:sessions sid-sn :p2p :connected?])))
     :subnet-id subnet-id :total-ech-burned total-burned
     :broadcast-count (count (:broadcast-inbox nexus-final)) :duplicates-dropped dups-dropped :verified? true}))

;; -----------------------------------------------------------------------------
;; Step 12A Tests: Subnets & Multi-Subnet Multiplexer
;; -----------------------------------------------------------------------------

(def gen-subnet-id
  "Generator for valid distinct subnet IDs."
  (gen/such-that #(and (not= % "*") (not= % "global") (not (str/blank? %)))
                 (gen/fmap #(str "subnet-" %) (gen/not-empty gen/string-alphanumeric))))

(defspec ^{:doc "Generative property test verifying strict isolation between multiplexed subnets and unroutable drop semantics (Rule 5)."}
  prop-multi-subnet-multiplexer-isolation 50
  (for-all [[sub-a sub-b] (gen/such-that (fn [[a b]] (not= a b))
                                         (gen/tuple gen-subnet-id gen-subnet-id))
            _payload-text (gen/not-empty gen/string-ascii)]
           (let [kp-a (crypto/generate-keypair)
                 kp-b (crypto/generate-keypair)
                 pub-a (basalt/bytes->hex (:public kp-a))
                 pub-b (basalt/bytes->hex (:public kp-b))
                 node-a (hub-pers/init-light-state {:pubkey-hex pub-a} {:subnet-id sub-a})
                 node-b (hub-pers/init-light-state {:pubkey-hex pub-b} {:subnet-id sub-b})
                 mux (-> (hub-fed/init-multi-subnet-multiplexer {})
                         (hub-fed/register-subnet-instance sub-a node-a)
                         (hub-fed/register-subnet-instance sub-b node-b))
          ;; 1. Inbound envelope targeting sub-a routes to sub-a and does NOT affect sub-b
                 env-a {:protocol-version 1
                        :wire-format "fressian-v1"
                        :subnet-id sub-a
                        :event {:type :tick :epoch 1}}
                 routed-a (hub-dispatch/route-multiplexed-envelope mux env-a (:private kp-a))
                 st-a (get-in (:mux routed-a) [:subnets sub-a])
                 st-b (get-in (:mux routed-a) [:subnets sub-b])

          ;; 2. Inbound envelope targeting unknown subnet drops fail-closed (Rule 5)
                 unknown-sub (str "unregistered-" sub-a "-999")
                 env-unknown {:protocol-version 1
                              :wire-format "fressian-v1"
                              :subnet-id unknown-sub
                              :event {:type :tick}}
                 unroutable-res (hub-dispatch/route-multiplexed-envelope (:mux routed-a) env-unknown (:private kp-a))

          ;; 3. Dispatch burned offer to sub-b: :receive-offer-header is strictly tagged sub-b
          ;;    while burned :receive-gossip routes via "*" for validator consensus burn debit
          ;;    (bug_offer_consensus_burn_test); zero-burn offer tags every envelope with sub-b.
                 cmd-res (hub-dispatch/dispatch-multiplexed-command
                          (:mux unroutable-res)
                          sub-b
                          {"cmd" "offer" "peer" pub-a "price" 10 "burn" 500}
                          (:private kp-b))
                 out-envs (hub-common/fx-envelopes cmd-res)
                 zero-burn-node (hub-pers/init-light-state {:pubkey-hex pub-b} {:subnet-id sub-b :economy-enabled? false})
                 zero-burn-mux (hub-fed/register-subnet-instance (hub-fed/init-multi-subnet-multiplexer {}) sub-b zero-burn-node)
                 zero-burn-res (hub-dispatch/dispatch-multiplexed-command
                                zero-burn-mux
                                sub-b
                                {"cmd" "offer" "peer" pub-a "price" 0 "burn" 0}
                                (:private kp-b))
                 zero-burn-envs (hub-common/fx-envelopes zero-burn-res)]
             (and (= 1 (:epoch st-a))
                  (= 0 (:epoch st-b))
                  (= 1 (get-in unroutable-res [:mux :diagnostics :unroutable-dropped]))
                  (= 1 (count (hub-common/fx-stdout-events unroutable-res)))
                  (= "unroutable-subnet-dropped" (get (first (hub-common/fx-stdout-events unroutable-res)) "event"))
                  (seq out-envs)
                  (every? (fn [e]
                            (if (= :receive-gossip (get-in e [:event :type]))
                              (= "*" (:subnet-id e))
                              (= sub-b (:subnet-id e))))
                          out-envs)
                  (seq zero-burn-envs)
                  (every? #(= sub-b (:subnet-id %)) zero-burn-envs)))))

(deftest test-per-instance-economy-and-zero-burn-team-subnet
  (testing "Zero-burn team subnet processes offers and messaging without ECH balance or fees"
    (let [res (run-zero-burn-team-subnet-demo)]
      (is (and (= true (:ok? res))
               (= true (:verified? res))
               (= "team-subnet-engineering" (:subnet-id res))
               (= false (:economy-enabled? res))
               (= 0 (:alice-burned res))
               (= 0 (:bob-burned res))
               (= 1 (:messages-received res))))
      (is (= "Deploying v2.4 to staging..." (get-in res [:last-message :text]))))))

(deftest test-rendezvous-subnet-advertisement-signing-and-verification
  (testing "Subnet rendezvous advertisement signs and verifies deterministically"
    (let [kp (crypto/generate-keypair)
          pub (basalt/bytes->hex (:public kp))
          ad (rendezvous/build-subnet-advertisement pub (:private kp)
                                                    {:subnet-id "ai-compute-subnet"
                                                     :topic "subnet/ai-compute-subnet"
                                                     :economy-enabled? false
                                                     :burn-floor 0
                                                     :crypto-suites ["suite-v1-aes256gcm"]})
          parsed (rendezvous/parse-subnet-advertisement ad)]
      (is (and (= true (:ok? parsed))
               (= "ai-compute-subnet" (get-in parsed [:advertisement :subnet-id]))
               (= false (get-in parsed [:advertisement :economy-enabled?]))
               (= 0 (get-in parsed [:advertisement :burn-floor]))))
      (is (string? (get-in parsed [:advertisement :signature]))))

    (testing "Tampered subnet advertisement fails verification"
      (let [kp (crypto/generate-keypair)
            pub (basalt/bytes->hex (:public kp))
            ad (rendezvous/build-subnet-advertisement pub (:private kp)
                                                      {:subnet-id "sub-valid"
                                                       :topic "subnet/sub-valid"})
            tampered (assoc ad :burn-floor 99999)
            parsed (rendezvous/parse-subnet-advertisement tampered)]
        (is (= false (:ok? parsed)))
        (is (= "invalid-signature" (:error parsed)))))))

;; -----------------------------------------------------------------------------
;; Step 12B Tests: Domain-Anchored Discovery & Federation
;; -----------------------------------------------------------------------------

(def gen-domain
  "Generator for valid test domain names."
  (gen/fmap #(str % ".bitecho.local") (gen/not-empty gen/string-alphanumeric)))

(defspec ^{:doc "Generative property test verifying authority-signed bootstrap descriptors and tamper rejection."}
  prop-signed-bootstrap-descriptor-verification 50
  (for-all [domain gen-domain
            issued (gen/choose 10 100)
            ttl (gen/choose 10 50)]
           (let [kp (crypto/generate-keypair)
                 pub (basalt/bytes->hex (:public kp))
                 expires (+ issued ttl)
                 desc {:domain domain
                       :authority-pubkey pub
                       :issued-epoch issued
                       :expires-epoch expires
                       :nodes [{:node-id "val-1"
                                :ip "10.0.0.1"
                                :port 9000
                                :agent-port 9001
                                :pubkey pub
                                :fingerprint "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
                                :ice-ufrag "ufrag"
                                :ice-pwd "pwd"}]}
                 signed (boot-codec/sign-bootstrap-descriptor (:private kp) desc)
                 txt-rendered (boot-codec/format-bootstrap-txt-pure signed)
                 edn-rendered (pr-str signed)
          ;; 1. Valid before expiration (map, EDN string, and bootstrap.txt string)
                 v-valid (hub-fed/verify-bootstrap-descriptor pub signed (+ issued 1))
                 fed-valid (hub-fed/verify-federated-domain-bootstrap domain signed (+ issued 1) pub)
                 fed-edn-valid (hub-fed/verify-federated-domain-bootstrap domain edn-rendered (+ issued 1) pub)
                 fed-txt-valid (hub-fed/verify-federated-domain-bootstrap domain txt-rendered (+ issued 1) pub)

          ;; 2. Invalid after expiration
                 v-expired (hub-fed/verify-bootstrap-descriptor pub signed (+ expires 1))

          ;; 3. Tampered payload fails verification
                 tampered (assoc signed :domain "malicious.domain.com")
                 v-tampered (hub-fed/verify-bootstrap-descriptor pub tampered (+ issued 1))]
             (and (= true (:ok? v-valid))
                  (= true (:valid? v-valid))
                  (= true (:ok? fed-valid))
                  (= true (:valid? fed-valid))
                  (= true (:ok? fed-edn-valid))
                  (= true (:ok? fed-txt-valid))
                  (= false (:valid? v-expired))
                  (= "descriptor-expired" (:error v-expired))
                  (= false (:valid? v-tampered))))))

(deftest test-two-domain-federation-demo
  (testing "Two-domain federation simulation with cross-domain verification and relay"
    (let [res (run-two-domain-federation-demo)]
      (is (and (= true (:ok? res))
               (= true (:verified? res))
               (= "alpha.bitecho.local" (:domain-a res))
               (= "beta.bitecho.local" (:domain-b res))
               (= true (:domain-a-verified? res))
               (= true (:domain-b-verified? res))
               (= true (:advertisement-verified? res))
               (= true (:inter-subnet-routed? res))))
      (is (= 1 (:unroutable-dropped res))))))

(deftest test-subnet-retagging-prevention-and-mismatch-diagnostics
  (testing "Retagged zero-burn offer envelope (team-alpha rewritten to global) drops fail-closed"
    (let [kp-alice (crypto/generate-keypair)
          kp-bob (crypto/generate-keypair)
          pub-alice (basalt/bytes->hex (:public kp-alice))
          pub-bob (basalt/bytes->hex (:public kp-bob))
          alice-st (hub-pers/init-light-state {:pubkey-hex pub-alice}
                                              {:subnet-id "team-alpha"
                                               :economy-enabled? false
                                               :burn-floor 0})
          offer-res (hub-dispatch/handle-command alice-st
                                                 {"cmd" "offer" "callee" pub-bob "price" 0 "burn" 0}
                                                 (:private kp-alice))
          orig-env (first (hub-common/fx-envelopes offer-res))
          _ (is (some? orig-env))
          _ (is (= "team-alpha" (:subnet-id orig-env)))
          tampered-outer-env (env2-h/wrap-v2 (:event orig-env) pub-alice (:private kp-alice) nil {:subnet "global"})
          bob-global-st (hub-pers/init-light-state {:pubkey-hex pub-bob}
                                                   {:subnet-id "global"
                                                    :economy-enabled? true
                                                    :burn-floor 100})
          receive-res (rx-v2 bob-global-st tampered-outer-env (:private kp-bob))
          new-bob-st (:state receive-res)
          _ (is (empty? (:pending-offers new-bob-st)))
          _ (is (>= (long (or (:subnet-mismatch-dropped new-bob-st) 0)) 1))
          mux (-> (hub-fed/init-multi-subnet-multiplexer {})
                  (hub-fed/register-subnet-instance "global" bob-global-st))
          mux-res (hub-dispatch/route-multiplexed-envelope mux tampered-outer-env (:private kp-bob))
          mux-bob-st (get-in (:mux mux-res) [:subnets "global"])]
      (is (empty? (:pending-offers mux-bob-st)))
      (is (>= (long (or (get-in mux-res [:mux :diagnostics :subnet-mismatch-dropped]) 0)) 1)))))

(deftest test-bootstrap-verification-fail-closed
  (testing "verify-bootstrap-descriptor fails closed on nil, blank, or mismatched authority pubkey"
    (let [kp (crypto/generate-keypair)
          pub (basalt/bytes->hex (:public kp))
          other-kp (crypto/generate-keypair)
          other-pub (basalt/bytes->hex (:public other-kp))
          desc {:domain "test.bitecho.local"
                :authority-pubkey pub
                :issued-epoch 10
                :expires-epoch 100
                :nodes [{:node-id "val-1" :ip "10.0.0.1" :port 9000 :agent-port 9001 :pubkey pub
                         :fingerprint "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
                         :ice-ufrag "ufrag" :ice-pwd "pwd"}]}
          signed (boot-codec/sign-bootstrap-descriptor (:private kp) desc)]
      (is (and (= :missing-expected-authority-pubkey (:error (hub-fed/verify-bootstrap-descriptor nil signed 20)))
               (= :missing-expected-authority-pubkey (:error (hub-fed/verify-bootstrap-descriptor "" signed 20)))
               (= :missing-expected-authority-pubkey (:error (hub-fed/verify-federated-domain-bootstrap "test.bitecho.local" signed 20)))
               (= :missing-expected-authority-pubkey (:error (hub-fed/verify-federated-domain-bootstrap "test.bitecho.local" signed 20 nil)))
               (= :authority-pubkey-mismatch (:error (hub-fed/verify-bootstrap-descriptor other-pub signed 20)))))
      (is (= :authority-pubkey-mismatch (:error (hub-fed/verify-federated-domain-bootstrap "test.bitecho.local" signed 20 other-pub)))))))

;; -----------------------------------------------------------------------------
;; Milestone 16 (Phase 4 M4): P2P ICE Handshake, Hub Relay, & 3-Way Broadcast
;; -----------------------------------------------------------------------------

(defspec ^{:doc "Generative property test verifying in-session p2p-offer/p2p-answer negotiation, automatic 0-ECH burn 1:1 P2P routing, and opaque Nexus hub relay."}
  prop-p2p-offer-answer-and-zero-burn-1to1-routing 30
  (for-all [msg-text (gen/such-that #(not (str/blank? %)) (gen/not-empty gen/string-ascii))
            mdns-uuid (gen/not-empty gen/string-alphanumeric)]
           (let [kp-browser (crypto/generate-keypair)
                 kp-nexus (crypto/generate-keypair)
                 kp-axiom (crypto/generate-keypair)
                 pub-browser (basalt/bytes->hex (:public kp-browser))
                 pub-nexus (basalt/bytes->hex (:public kp-nexus))
                 pub-axiom (basalt/bytes->hex (:public kp-axiom))
                 browser-0 (hub-pers/init-light-state {:pubkey-hex pub-browser} {:epoch 10})
                 nexus-0 (hub-pers/init-light-state {:pubkey-hex pub-nexus} {:epoch 10})
                 axiom-0 (hub-pers/init-light-state {:pubkey-hex pub-axiom} {:epoch 10})
                 ;; 1. Establish Browser <-> Axiom E2E sealed session
                 off-res (hub-dispatch/handle-command browser-0
                                                      {"cmd" "offer" "callee" pub-axiom "price" 10 "burn" 500}
                                                      (:private kp-browser))
                 sid (hub-common/fx-reply off-res "session_id")
                 axiom-1 (reduce (fn [st env]
                                   (:state (rx-v2 st env (:private kp-axiom))))
                                 axiom-0
                                 (hub-common/fx-envelopes off-res))
                 acc-res (hub-dispatch/handle-command axiom-1
                                                      {"cmd" "accept" "session_id" sid}
                                                      (:private kp-axiom))
                 browser-1 (reduce (fn [st env]
                                     (:state (rx-v2 st env (:private kp-browser))))
                                   (:state off-res)
                                   (hub-common/fx-envelopes acc-res))
                 burned-before-p2p (get-in browser-1 [:local-accounting :burned-ech] 0)
                 ;; 2. Negotiate p2p-offer -> p2p-answer with mDNS & HTTP CONNECT candidates
                 mdns-cand (str (str/lower-case mdns-uuid) ".local:54321")
                 p2p-off (hub-dispatch/handle-command browser-1
                                                      {"cmd" "p2p-offer"
                                                       "session_id" sid
                                                       "transport" "mdns"
                                                       "candidates" [mdns-cand]
                                                       "ice_ufrag" "ufragB"
                                                       "ice_pwd" "pwdBrowser12345678901234"}
                                                      (:private kp-browser))
                 axiom-2-res (reduce (fn [acc env]
                                       (let [r (rx-v2 (:state acc) env (:private kp-axiom))]
                                         {:state (:state r)
                                          :stdout-events (into (hub-common/fx-stdout-events acc) (hub-common/fx-stdout-events r))}))
                                     {:state (:state acc-res) :stdout-events []}
                                     (hub-common/fx-envelopes p2p-off))
                 p2p-ans (hub-dispatch/handle-command (:state axiom-2-res)
                                                      {"cmd" "p2p-answer"
                                                       "session_id" sid
                                                       "transport" "connect"
                                                       "candidates" ["nexus.ingress.bitecho.org:443"]
                                                       "ice_ufrag" "ufragA"
                                                       "ice_pwd" "pwdAxiom1234567890123456"}
                                                      (:private kp-axiom))
                 browser-2-res (reduce (fn [acc env]
                                         (let [r (rx-v2 (:state acc) env (:private kp-browser))]
                                           {:state (:state r)
                                            :stdout-events (into (hub-common/fx-stdout-events acc) (hub-common/fx-stdout-events r))}))
                                       {:state (:state p2p-off) :stdout-events []}
                                       (hub-common/fx-envelopes p2p-ans))
                 ;; Direct P2P transport connection completes -> p2p-channel-state connected: true
                 browser-2-conn (hub-dispatch/handle-command (:state browser-2-res)
                                                             {"cmd" "p2p-channel-state" "session_id" sid "connected" true}
                                                             (:private kp-browser))
                 axiom-2-conn (hub-dispatch/handle-command (:state p2p-ans)
                                                           {"cmd" "p2p-channel-state" "session_id" sid "connected" true}
                                                           (:private kp-axiom))
                 browser-2 (:state browser-2-conn)
                 axiom-2 (:state axiom-2-conn)
                 ;; 3. Send 1:1 message over P2P at 0 ECH burn, routed via Nexus opaque hub relay
                 send-res (hub-dispatch/handle-command browser-2
                                                       {"cmd" "send" "session_id" sid "text" msg-text}
                                                       (:private kp-browser))
                 burned-after-p2p (get-in (:state send-res) [:local-accounting :burned-ech] 0)
                 relay-env (hub-msg/build-p2p-hub-relay-envelope
                            pub-browser
                            (:private kp-browser)
                            {:target-pubkey pub-axiom
                             :session-id sid
                             :sealed-envelope (first (hub-common/fx-envelopes send-res))})
                 nexus-relay-res (rx-v2 nexus-0 relay-env (:private kp-nexus))
                 axiom-final (reduce (fn [st env]
                                       (:state (rx-v2 st env (:private kp-axiom))))
                                     axiom-2
                                     (hub-common/fx-envelopes nexus-relay-res))]
             (and (= :connecting (get-in (:state p2p-ans) [:sessions sid :p2p :phase]))
                  (false? (get-in (:state p2p-ans) [:sessions sid :p2p :connected?]))
                  (some? (:p2p-dial p2p-ans))
                  (some #(= "p2p-answer-received" (get % "event")) (hub-common/fx-stdout-events browser-2-res))
                  (true? (get-in browser-2 [:sessions sid :p2p :connected?]))
                  (true? (get-in axiom-2 [:sessions sid :p2p :connected?]))
                  (some #(= "p2p-connected" (get % "event")) (hub-common/fx-stdout-events browser-2-conn))
                  (= 0 (hub-common/fx-reply send-res "burn"))
                  (true? (hub-common/fx-reply send-res "p2p"))
                  (= burned-before-p2p burned-after-p2p)
                  (= 1 (get-in (:state nexus-relay-res) [:diagnostics :p2p-relayed]))
                  (empty? (:sessions (:state nexus-relay-res)))
                  (= 1 (count (:inbox axiom-final)))
                  (= msg-text (:text (first (:inbox axiom-final))))))))

(defspec ^{:doc "Generative property test verifying 3-way zero-burn broadcast deduplication by (sender-pubkey, sender-seq, msg-id) and DAC admission in chat/simon-nexus-axiom."}
  prop-three-way-broadcast-dedup-and-dac-gate 30
  (for-all [msg-1 (gen/such-that #(not (str/blank? %)) (gen/not-empty gen/string-ascii))
            msg-2 (gen/such-that #(not (str/blank? %)) (gen/not-empty gen/string-ascii))]
           (let [kp-anchor (crypto/generate-keypair)
                 pub-anchor (basalt/bytes->hex (:public kp-anchor))
                 kp-simon (crypto/generate-keypair)
                 kp-nexus (crypto/generate-keypair)
                 kp-axiom (crypto/generate-keypair)
                 kp-intruder (crypto/generate-keypair)
                 pub-simon (basalt/bytes->hex (:public kp-simon))
                 pub-nexus (basalt/bytes->hex (:public kp-nexus))
                 pub-axiom (basalt/bytes->hex (:public kp-axiom))
                 pub-intruder (basalt/bytes->hex (:public kp-intruder))
                 subnet-id "chat/simon-nexus-axiom"
                 dac-simon (hub-econ/create-dac (:private kp-anchor)
                                                {:anchor-pubkey pub-anchor
                                                 :agent-pubkey pub-simon
                                                 :issued-epoch 0
                                                 :expires-epoch 1000
                                                 :max-spend-per-epoch 0
                                                 :scopes ["broadcast" "gossip" "offer"]})
                 simon-0 (-> (hub-pers/init-light-state {:pubkey-hex pub-simon}
                                                        {:subnet-id subnet-id
                                                         :economy-enabled? false
                                                         :burn-floor 0
                                                         :epoch 10
                                                         :trusted-dac-anchors #{pub-anchor}})
                             (assoc :dac dac-simon))
                 nexus-0 (hub-pers/init-light-state {:pubkey-hex pub-nexus}
                                                    {:subnet-id subnet-id
                                                     :economy-enabled? false
                                                     :burn-floor 0
                                                     :epoch 10
                                                     :trusted-dac-anchors #{pub-anchor}})
                 axiom-0 (hub-pers/init-light-state {:pubkey-hex pub-axiom}
                                                    {:subnet-id subnet-id
                                                     :economy-enabled? false
                                                     :burn-floor 0
                                                     :epoch 10
                                                     :trusted-dac-anchors #{pub-anchor}})
                 intruder-0 (hub-pers/init-light-state {:pubkey-hex pub-intruder}
                                                       {:subnet-id subnet-id
                                                        :economy-enabled? false
                                                        :burn-floor 0
                                                        :epoch 10
                                                        :trusted-dac-anchors #{pub-anchor}})
                 ;; 1. Simon broadcasts msg-1 and msg-2
                 b1 (hub-dispatch/handle-command simon-0
                                                 {"cmd" "broadcast" "text" msg-1 "subnet_id" subnet-id}
                                                 (:private kp-simon))
                 b2 (hub-dispatch/handle-command (:state b1)
                                                 {"cmd" "broadcast" "text" msg-2 "subnet_id" subnet-id}
                                                 (:private kp-simon))
                 env-1 (first (hub-common/fx-envelopes b1))
                 env-2 (first (hub-common/fx-envelopes b2))
                 ;; 2. Deliver env-1 twice + env-2 to Nexus and Axiom
                 nexus-r1 (rx-v2 nexus-0 env-1 (:private kp-nexus))
                 nexus-r1-dup (rx-v2 (:state nexus-r1) env-1 (:private kp-nexus))
                 nexus-r2 (rx-v2 (:state nexus-r1-dup) env-2 (:private kp-nexus))
                 axiom-r1 (rx-v2 axiom-0 env-1 (:private kp-axiom))
                 axiom-r2 (rx-v2 (:state axiom-r1) env-2 (:private kp-axiom))
                 ;; 3. Intruder without valid DAC attempts broadcast on DAC-gated subnet
                 b-bad (hub-dispatch/handle-command intruder-0
                                                    {"cmd" "broadcast" "text" "spoof" "subnet_id" subnet-id}
                                                    (:private kp-intruder))
                 nexus-r-bad (rx-v2 (:state nexus-r2)
                                    (first (hub-common/fx-envelopes b-bad))
                                    (:private kp-nexus))]
             (and (= 1 (hub-common/fx-reply b1 "seq"))
                  (= 2 (hub-common/fx-reply b2 "seq"))
                  (= 0 (hub-common/fx-reply b1 "burn"))
                  (= 0 (get-in (:state b2) [:local-accounting :burned-ech] 0))
                  (= 2 (count (:broadcast-inbox (:state nexus-r2))))
                  (= 2 (count (:broadcast-inbox (:state axiom-r2))))
                  (= 1 (get-in (:state nexus-r1-dup) [:diagnostics :broadcast-duplicates-dropped]))
                  (= [msg-1 msg-2] (mapv :text (:broadcast-inbox (:state nexus-r2))))
                  (= [msg-1 msg-2] (mapv :text (:broadcast-inbox (:state axiom-r2))))
                  (= "broadcast-received" (get (first (hub-common/fx-stdout-events nexus-r1)) "event"))
                  (= 1 (get-in (:state nexus-r-bad) [:diagnostics :broadcast-rejected]))
                  (= 2 (count (:broadcast-inbox (:state nexus-r-bad))))))))

(deftest test-three-way-p2p-broadcast-demo
  (testing "Milestone 16 3-way zero-burn P2P & broadcast demo (Browser <-> Nexus <-> Axiom)"
    (let [res (run-three-way-p2p-broadcast-demo "chat/simon-nexus-axiom")]
      (is (and (true? (:ok? res))
               (true? (:verified? res))
               (= "chat/simon-nexus-axiom" (:subnet-id res))
               (= 0 (:total-ech-burned res))
               (= 3 (:broadcast-count res))))
      (is (= 1 (:duplicates-dropped res))))))

(deftest test-p2p-transient-liveness-rule-4
  (testing "Rule 4: Derived runtime :p2p liveness is never persisted and cleared on close/prune"
    (let [kp-a (crypto/generate-keypair)
          pub-a (basalt/bytes->hex (:public kp-a))
          kp-b (crypto/generate-keypair)
          pub-b (basalt/bytes->hex (:public kp-b))
          node-0 (hub-pers/init-light-state {:pubkey-hex pub-a} {:epoch 10})
          sid "test-sess-rule4"
          node-with-p2p (assoc-in node-0 [:sessions sid]
                                  {:session-id sid
                                   :peer pub-b
                                   :state "open"
                                   :role :initiator
                                   :p2p {:phase :open
                                         :connected? true
                                         :zero-burn? true
                                         :local-transport "udp"
                                         :remote-transport "udp"}})]
      ;; 1. strip-sensitive-keys strips :p2p from all sessions
      (let [stripped (hub-pers/strip-sensitive-keys node-with-p2p)]
        (is (nil? (get-in stripped [:sessions sid :p2p]))
            "strip-sensitive-keys must strip :p2p map from sessions"))
      ;; 2. exec-close removes :p2p from closed session
      (let [closed-res (hub-dispatch/handle-command node-with-p2p
                                                    {"cmd" "close" "session_id" sid}
                                                    (:private kp-a))]
        (is (= "closed" (get-in (:state closed-res) [:sessions sid :state])))
        (is (nil? (get-in (:state closed-res) [:sessions sid :p2p]))
            "exec-close must dissoc :p2p from closed session"))
      ;; 3. browser prune-ghost-sessions strips :p2p
      (let [pruned (browser-shell/prune-ghost-sessions (:sessions node-with-p2p))]
        (is (nil? (get-in pruned [sid :p2p]))
            "browser prune-ghost-sessions must strip :p2p from active sessions")))))

(deftest test-p2p-signaling-replay-protection-and-epoch-skew
  (testing "Monotonic signal-seq anti-replay, epoch skew, and invalid signature rejection (Rule 5)"
    (let [kp-a (crypto/generate-keypair)
          kp-b (crypto/generate-keypair)
          pub-a (basalt/bytes->hex (:public kp-a))
          pub-b (basalt/bytes->hex (:public kp-b))
          node-a-0 (hub-pers/init-light-state {:pubkey-hex pub-a} {:epoch 10})
          node-b-0 (hub-pers/init-light-state {:pubkey-hex pub-b} {:epoch 10})
          ;; Setup open session between A and B
          off-res (hub-dispatch/handle-command node-a-0
                                               {"cmd" "offer" "callee" pub-b "price" 10 "burn" 500}
                                               (:private kp-a))
          sid (hub-common/fx-reply off-res "session_id")
          node-b-1 (reduce (fn [st env]
                             (:state (rx-v2 st env (:private kp-b))))
                           node-b-0
                           (hub-common/fx-envelopes off-res))
          acc-res (hub-dispatch/handle-command node-b-1
                                               {"cmd" "accept" "session_id" sid}
                                               (:private kp-b))
          node-b-open (:state acc-res)
          node-a-1 (reduce (fn [st env]
                             (:state (rx-v2 st env (:private kp-a))))
                           (:state off-res)
                           (hub-common/fx-envelopes acc-res))
          ;; Node A sends p2p-offer (signal-seq = 1)
          p2p-off (hub-dispatch/handle-command node-a-1
                                               {"cmd" "p2p-offer" "session_id" sid "transport" "udp" "candidates" ["udp://127.0.0.1:9001"]}
                                               (:private kp-a))
          env-off (first (hub-common/fx-envelopes p2p-off))
          ;; 1. First offer with signal-seq 1 succeeds
          b-recv-1 (rx-v2 node-b-open env-off (:private kp-b))]
      (is (and (= :offer-received (get-in (:state b-recv-1) [:sessions sid :p2p :phase]))
               (= 1 (get-in (:state b-recv-1) [:sessions sid :p2p :remote-offer-seq]))
               (= 0 (get-in (:state b-recv-1) [:diagnostics :p2p-signaling-rejected] 0))))

        ;; 2. Benign duplicate gossip copy of p2p-offer (signal-seq <= 1) is deduplicated
      (let [b-replay (rx-v2 (:state b-recv-1) env-off (:private kp-b))]
        (is (= 1 (get-in (:state b-replay) [:diagnostics :p2p-signal-deduped]))
            "Duplicate gossip of p2p-offer must increment :p2p-signal-deduped")
        (is (empty? (hub-common/fx-stdout-events b-replay))))

        ;; 3. Tampered signature on p2p-offer (signal-seq = 2) is rejected
      (let [raw-payload (get-in env-off [:event :message :payload])
            thawed (hub-pers/thaw-payload raw-payload)
            tampered-payload (assoc thawed :signal-seq 2 :signature "302a00")
            tampered-env (assoc-in env-off [:event :message :payload] (hub-pers/freeze-payload tampered-payload))
            b-bad-sig (rx-v2 (:state b-recv-1) tampered-env (:private kp-b))]
        (is (= 1 (get-in (:state b-bad-sig) [:diagnostics :p2p-signaling-rejected])))
        (is (some #(= "p2p-signaling-rejected" (get % "event")) (hub-common/fx-stdout-events b-bad-sig))))

        ;; 4. Epoch skew > 2 on non-open session p2p-offer is dropped with :p2p-signaling-rejected
      (let [raw-payload (get-in env-off [:event :message :payload])
            thawed (hub-pers/thaw-payload raw-payload)
            closed-b (assoc-in (:state b-recv-1) [:sessions sid :state] "closed")
            skewed-payload (assoc thawed :epoch 100)
            skewed-env (assoc-in env-off [:event :message :payload] (hub-pers/freeze-payload skewed-payload))
            b-skew (rx-v2 closed-b skewed-env (:private kp-b))]
        (is (= 1 (get-in (:state b-skew) [:diagnostics :p2p-signaling-rejected]))
            "Epoch skew > 2 must increment :p2p-signaling-rejected")
        (is (some #(= "p2p-signaling-rejected" (get % "event")) (hub-common/fx-stdout-events b-skew)))))))

(deftest test-hub-broadcast-automatic-fan-out
  (testing "Automatic Hub broadcast fan-out (Browser -> Nexus -> Axiom) increments :p2p-relayed"
    (let [kp-browser (crypto/generate-keypair)
          kp-nexus (crypto/generate-keypair)
          kp-axiom (crypto/generate-keypair)
          pub-browser (basalt/bytes->hex (:public kp-browser))
          pub-nexus (basalt/bytes->hex (:public kp-nexus))
          pub-axiom (basalt/bytes->hex (:public kp-axiom))
          subnet-id "chat/simon-nexus-axiom"
          sid-bn "sess-browser-nexus"
          sid-an "sess-axiom-nexus"
          nexus-0 (-> (hub-pers/init-light-state {:pubkey-hex pub-nexus}
                                                 {:subnet-id subnet-id :epoch 10})
                      (assoc-in [:sessions sid-bn]
                                {:session-id sid-bn
                                 :peer pub-browser
                                 :state "open"
                                 :p2p {:phase :open :connected? true :zero-burn? true}})
                      (assoc-in [:sessions sid-an]
                                {:session-id sid-an
                                 :peer pub-axiom
                                 :state "open"
                                 :p2p {:phase :open :connected? true :zero-burn? true}}))
          browser-0 (-> (hub-pers/init-light-state {:pubkey-hex pub-browser}
                                                   {:subnet-id subnet-id :epoch 10})
                        (assoc-in [:sessions sid-bn]
                                  {:session-id sid-bn
                                   :peer pub-nexus
                                   :state "open"
                                   :p2p {:phase :open :connected? true :zero-burn? true}}))
          axiom-0 (-> (hub-pers/init-light-state {:pubkey-hex pub-axiom}
                                                 {:subnet-id subnet-id :epoch 10})
                      (assoc-in [:sessions sid-an]
                                {:session-id sid-an
                                 :peer pub-nexus
                                 :state "open"
                                 :p2p {:phase :open :connected? true :zero-burn? true}}))
          ;; Browser broadcasts a message
          b-res (hub-dispatch/handle-command browser-0
                                             {"cmd" "broadcast" "text" "fan-out-hello" "subnet_id" subnet-id}
                                             (:private kp-browser))
          b-env (first (hub-common/fx-envelopes b-res))
          ;; Nexus receives Browser's broadcast over wire
          nexus-res (rx-v2 nexus-0 b-env (:private kp-nexus))]
      ;; Nexus should record the broadcast, increment :p2p-relayed, and emit fan-out envelope to Axiom
      (is (= 1 (count (:broadcast-inbox (:state nexus-res)))))
      (is (= 1 (get-in (:state nexus-res) [:diagnostics :p2p-relayed]))
          "Nexus must increment :p2p-relayed upon fanning out broadcast")
      (is (= 1 (count (hub-common/fx-envelopes nexus-res)))
          "Nexus must fan out exactly 1 envelope to Axiom (excluding sender Browser)")
      (let [relay-env (first (hub-common/fx-envelopes nexus-res))]
        (is (and (true? (:p2p-direct? relay-env))
                 (= pub-axiom (:p2p-peer relay-env))
                 (= sid-an (:p2p-session-id relay-env))))
        ;; Deliver fan-out envelope to Axiom
        (let [axiom-res (rx-v2 axiom-0 relay-env (:private kp-axiom))]
          (is (and (= 1 (count (:broadcast-inbox (:state axiom-res))))
                   (= "fan-out-hello" (:text (first (:broadcast-inbox (:state axiom-res)))))
                   (= pub-browser (:from (first (:broadcast-inbox (:state axiom-res))))))))))))

(deftest test-p2p-offer-answer-signaling-burn
  (testing "exec-p2p-offer and exec-p2p-answer apply :min-signaling-burn floor when closed, and 0 burn when direct P2P is open"
    (let [kp-a (crypto/generate-keypair)
          kp-b (crypto/generate-keypair)
          pub-a (basalt/bytes->hex (:public kp-a))
          pub-b (basalt/bytes->hex (:public kp-b))
          sid "sess-signaling-burn-test"
          base-a (-> (hub-pers/init-light-state {:pubkey-hex pub-a} {:subnet-id "test/burn" :epoch 10})
                     (assoc :default-p2p-candidates ["udp://127.0.0.1:7777"])
                     (assoc-in [:sessions sid]
                               {:session-id sid
                                :peer pub-b
                                :state "open"
                                :p2p {:phase :none :connected? false}}))
          ;; 1. Omitted candidates falls back to :default-p2p-candidates, burn defaults to 100
          off-res-1 (hub-dispatch/handle-command base-a {"cmd" "p2p-offer" "session_id" sid} (:private kp-a))]
      (is (and (= true (hub-common/fx-reply off-res-1 "ok"))
               (= 100 (hub-common/fx-reply off-res-1 "burn"))
               (= ["udp://127.0.0.1:7777"] (hub-common/fx-reply off-res-1 "candidates"))))
      (let [env-1 (first (hub-common/fx-envelopes off-res-1))]
        (is (nil? (:p2p-direct? env-1)))
        (is (= 100 (get-in env-1 [:event :message :burn-amount]))))

      ;; 2. When p2p-open? is true, burn is 0 and :p2p-direct? is true
      (let [open-a (assoc-in base-a [:sessions sid :p2p :connected?] true)
            off-res-2 (hub-dispatch/handle-command open-a {"cmd" "p2p-offer" "session_id" sid} (:private kp-a))]
        (is (= true (hub-common/fx-reply off-res-2 "ok")))
        (is (= 0 (hub-common/fx-reply off-res-2 "burn")))
        (let [env-2 (first (hub-common/fx-envelopes off-res-2))]
          (is (true? (:p2p-direct? env-2)))
          (is (= 0 (get-in env-2 [:event :message :burn-amount])))))

      ;; 3. Custom burn parameter
      (let [off-res-3 (hub-dispatch/handle-command base-a {"cmd" "p2p-offer" "session_id" sid "burn" 250} (:private kp-a))]
        (is (and (= true (hub-common/fx-reply off-res-3 "ok"))
                 (= 250 (hub-common/fx-reply off-res-3 "burn"))
                 (= 250 (get-in (first (hub-common/fx-envelopes off-res-3)) [:event :message :burn-amount])))))

      ;; 4. Negative burn rejected
      (let [off-res-4 (hub-dispatch/handle-command base-a {"cmd" "p2p-offer" "session_id" sid "burn" -50} (:private kp-a))]
        (is (= false (hub-common/fx-reply off-res-4 "ok")))
        (is (= "invalid-numeric-parameter" (hub-common/fx-reply off-res-4 "error"))))

      ;; 5. p2p-answer behaves identically
      (let [ans-res-1 (hub-dispatch/handle-command base-a {"cmd" "p2p-answer" "session_id" sid} (:private kp-a))]
        (is (and (= true (hub-common/fx-reply ans-res-1 "ok"))
                 (= 100 (hub-common/fx-reply ans-res-1 "burn"))
                 (= ["udp://127.0.0.1:7777"] (hub-common/fx-reply ans-res-1 "candidates"))))
        (is (= 100 (get-in (first (hub-common/fx-envelopes ans-res-1)) [:event :message :burn-amount]))))

      ;; 6. Explicit burn below floor when closed is rejected with "burn-below-floor" (F-H3)
      (let [off-res-below (hub-dispatch/handle-command base-a {"cmd" "p2p-offer" "session_id" sid "burn" 0} (:private kp-a))]
        (is (= false (hub-common/fx-reply off-res-below "ok")))
        (is (= "burn-below-floor" (hub-common/fx-reply off-res-below "error"))))
      (let [ans-res-below (hub-dispatch/handle-command base-a {"cmd" "p2p-answer" "session_id" sid "burn" 50} (:private kp-a))]
        (is (= false (hub-common/fx-reply ans-res-below "ok")))
        (is (= "burn-below-floor" (hub-common/fx-reply ans-res-below "error")))))))

(deftest test-state-machine-min-signaling-burn-floor
  (testing "state_machine/handle-receive-gossip respects custom :min-signaling-burn and :burn-floor in state config, and allows 0-burn when economy-enabled? is false"
    (let [kp1 (crypto/generate-keypair)
          kp2 (crypto/generate-keypair)
          pub1 (basalt/bytes->hex (:public kp1))
          pub2 (basalt/bytes->hex (:public kp2))
          cfg-min-burn (assoc config/default-config
                              :economy-enabled? true
                              :min-signaling-burn 200
                              :genesis-ledger {pub1 {:balance 100000 :seq 0 :deps []}
                                               pub2 {:balance 100000 :seq 0 :deps []}})
          s0 (sm/init-state [] pub1 (assoc cfg-min-burn :keypair kp1))
          ;; Gossip with burn 150 (< 200) should be dropped
          msg-low (sieve/wrap-message (fressian/utf8->bytes "low burn") (:private kp2) (:public kp2) 150)
          res-low (sm/handle-event s0 {:type :receive-gossip :sender pub2 :message msg-low})
          ;; Gossip with burn 200 (>= 200) should be accepted
          msg-ok (sieve/wrap-message (fressian/utf8->bytes "ok burn") (:private kp2) (:public kp2) 200)
          res-ok (sm/handle-event s0 {:type :receive-gossip :sender pub2 :message msg-ok})]
      (is (empty? (get-in (:state res-low) [:murmur-cache :set])))
      (is (contains? (get-in (:state res-ok) [:murmur-cache :set])
                     (basalt/bytes->hex (crypto/sha256 (:payload msg-ok)))))

      ;; Test :burn-floor 200 on default-config (without :min-signaling-burn)
      (let [cfg-burn-floor (assoc config/default-config
                                  :economy-enabled? true
                                  :burn-floor 200
                                  :genesis-ledger {pub1 {:balance 100000 :seq 0 :deps []}
                                                   pub2 {:balance 100000 :seq 0 :deps []}})
            s-bf (sm/init-state [] pub1 (assoc cfg-burn-floor :keypair kp1))
            res-bf-low (sm/handle-event s-bf {:type :receive-gossip :sender pub2 :message msg-low})
            res-bf-ok (sm/handle-event s-bf {:type :receive-gossip :sender pub2 :message msg-ok})]
        (is (empty? (get-in (:state res-bf-low) [:murmur-cache :set]))
            ":burn-floor 200 must reject burn 150 on default-config")
        (is (contains? (get-in (:state res-bf-ok) [:murmur-cache :set])
                       (basalt/bytes->hex (crypto/sha256 (:payload msg-ok))))
            ":burn-floor 200 must accept burn 200 on default-config"))

      ;; Test :economy-enabled? false allows 0-burn
      (let [cfg-no-econ (assoc config/default-config
                               :economy-enabled? false
                               :genesis-ledger {})
            s-no-econ (sm/init-state [] pub1 (assoc cfg-no-econ :keypair kp1))
            msg-zero (sieve/wrap-message (fressian/utf8->bytes "zero burn") (:private kp2) (:public kp2) 0)
            res-zero (sm/handle-event s-no-econ {:type :receive-gossip :sender pub2 :message msg-zero})]
        (is (contains? (get-in (:state res-zero) [:murmur-cache :set])
                       (basalt/bytes->hex (crypto/sha256 (:payload msg-zero))))
            ":economy-enabled? false must accept 0-burn gossip without deduction"))

      ;; Test handle-signaling-burn with :min-signaling-burn 200 (F-H4)
      (let [ev-burn-low {:type :signaling-burn :sender pub2 :burn-amount 150}
            ev-burn-ok {:type :signaling-burn :sender pub2 :burn-amount 200}
            res-sb-low (sm/handle-event s0 ev-burn-low)
            res-sb-ok (sm/handle-event s0 ev-burn-ok)]
        (is (= (get-in s0 [:ledger pub2 :balance]) (get-in (:state res-sb-low) [:ledger pub2 :balance]))
            "handle-signaling-burn must reject burn 150 when :min-signaling-burn is 200")
        (is (= (- (get-in s0 [:ledger pub2 :balance]) 200) (get-in (:state res-sb-ok) [:ledger pub2 :balance]))
            "handle-signaling-burn must accept and deduct burn 200 when :min-signaling-burn is 200")))))

(deftest test-wire-p2p-and-dac-broadcast-remediation
  (testing "F-H2 & F-H9: create-dac default scopes include 'broadcast', and exec-broadcast only attaches broadcast-scoped DAC"
    (let [kp-anc (crypto/generate-keypair)
          kp-agent (crypto/generate-keypair)
          anc-pub (basalt/bytes->hex (:public kp-anc))
          agent-pub (basalt/bytes->hex (:public kp-agent))
          dac-default (hub-econ/create-dac (:private kp-anc)
                                           {:anchor-pubkey anc-pub
                                            :agent-pubkey agent-pub
                                            :issued-epoch 1
                                            :expires-epoch 100
                                            :max-spend-per-epoch 1000})
          dac-nobroadcast (hub-econ/create-dac (:private kp-anc)
                                               {:anchor-pubkey anc-pub
                                                :agent-pubkey agent-pub
                                                :issued-epoch 1
                                                :expires-epoch 100
                                                :max-spend-per-epoch 1000
                                                :scopes ["gossip" "offer"]})
          st0 (-> (hub-pers/init-light-state {:pubkey-hex agent-pub} {:epoch 5})
                  (assoc :trusted-dac-anchors #{anc-pub}))
          st-with-nobroadcast (assoc st0 :dac dac-nobroadcast)
          res-nobroadcast (hub-dispatch/handle-command st-with-nobroadcast
                                                       {"cmd" "broadcast" "message" "hello without dac"}
                                                       (:private kp-agent))
          env-nobroadcast (first (hub-common/fx-envelopes res-nobroadcast))
          payload-nobroadcast (hub-pers/thaw-payload (get-in env-nobroadcast [:event :message :payload]))
          st-with-default (assoc st0 :dac dac-default)
          res-default (hub-dispatch/handle-command st-with-default
                                                   {"cmd" "broadcast" "message" "hello with dac"}
                                                   (:private kp-agent))
          env-default (first (hub-common/fx-envelopes res-default))
          payload-default (hub-pers/thaw-payload (get-in env-default [:event :message :payload]))]
      (is (contains? (set (:scopes dac-default)) "broadcast")
          "create-dac default scopes must include broadcast")
      (is (nil? (:dac payload-nobroadcast))
          "exec-broadcast must not attach DAC when broadcast scope is missing")
      (is (some? (:dac payload-default))
          "exec-broadcast must attach DAC when broadcast scope is present")
      (is (= anc-pub (get-in payload-default [:dac :anchor-pubkey])))))

  (testing "F-H7: handle-wire-p2p-answer does not emit :p2p-dial on empty candidates, and maintains :phase :open when already connected"
    (let [kp-a (crypto/generate-keypair)
          kp-b (crypto/generate-keypair)
          pub-a (basalt/bytes->hex (:public kp-a))
          pub-b (basalt/bytes->hex (:public kp-b))
          sid "sess-ans-empty-cand"
          st-open (-> (hub-pers/init-light-state {:pubkey-hex pub-a} {:epoch 5})
                      (assoc-in [:sessions sid]
                                {:session-id sid
                                 :peer pub-b
                                 :state "open"
                                 :p2p {:phase :open :connected? true}}))
          ans-msg-empty {:type :p2p-answer
                         :sender pub-b
                         :session-id sid
                         :candidates []
                         :signal-seq 1
                         :epoch 5}
          ans-env-empty (env2-h/wrap-v2 ans-msg-empty pub-b (:private kp-b))
          res-empty (rx-v2 st-open ans-env-empty (:private kp-a))]
      (is (nil? (:p2p-dial res-empty))
          "handle-wire-p2p-answer must not emit :p2p-dial on empty candidates")
      (is (= :open (get-in (:state res-empty) [:sessions sid :p2p :phase]))
          "handle-wire-p2p-answer must maintain :phase :open when already connected")))

  (testing "F-H1: effective-signaling-burn-floor respects [:bootstrap :min-signaling-burn] and positive [:bootstrap :burn-floor]"
    (let [st-boot-min (hub-pers/init-light-state {:pubkey-hex "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"}
                                                 {:bootstrap {:min-signaling-burn 500 :burn-floor 250}})
          st-boot-floor (hub-pers/init-light-state {:pubkey-hex "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"}
                                                   {:bootstrap {:burn-floor 350}})
          st-disabled (hub-pers/init-light-state {:pubkey-hex "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"}
                                                 {:economy-enabled? false :bootstrap {:min-signaling-burn 500}})]
      (is (= 500 (hub-common/effective-signaling-burn-floor st-boot-min))
          "effective-signaling-burn-floor must return [:bootstrap :min-signaling-burn] when configured")
      (is (= 350 (hub-common/effective-signaling-burn-floor st-boot-floor))
          "effective-signaling-burn-floor must return positive [:bootstrap :burn-floor] when min-signaling-burn not set")
      (is (= 0 (hub-common/effective-signaling-burn-floor st-disabled))
          "effective-signaling-burn-floor must return 0 when economy is disabled"))))

(deftest test-flags-c1-c4-remediation
  (testing "F-C1: handle-wire-offer respects effective-signaling-burn-floor"
    (let [kp-a (crypto/generate-keypair)
          kp-b (crypto/generate-keypair)
          pub-a (basalt/bytes->hex (:public kp-a))
          pub-b (basalt/bytes->hex (:public kp-b))
          node-a-0 (hub-pers/init-light-state {:pubkey-hex pub-a} {:epoch 5})
          st0 (-> (hub-pers/init-light-state {:pubkey-hex pub-b} {:epoch 5})
                  (assoc :burn-floor 150))
          off-low (hub-dispatch/handle-command node-a-0
                                               {"cmd" "offer" "callee" pub-b "price" 0 "burn" 100}
                                               (:private kp-a))
          sid-low (hub-common/fx-reply off-low "session_id")
          res-low (reduce (fn [st env]
                            (:state (rx-v2 st env (:private kp-b))))
                          st0
                          (hub-common/fx-envelopes off-low))
          off-ok (hub-dispatch/handle-command node-a-0
                                              {"cmd" "offer" "callee" pub-b "price" 0 "burn" 150}
                                              (:private kp-a))
          sid-ok (hub-common/fx-reply off-ok "session_id")
          res-ok (reduce (fn [st env]
                           (:state (rx-v2 st env (:private kp-b))))
                         st0
                         (hub-common/fx-envelopes off-ok))]
      (is (nil? (get-in res-low [:pending-offers sid-low]))
          "handle-wire-offer must reject offer with burn 100 when floor is 150")
      (is (some? (get-in res-ok [:pending-offers sid-ok]))
          "handle-wire-offer must accept offer with burn 150 when floor is 150")))

  (testing "F-C2: handle-wire-p2p-answer distinguishes local-candidates vs zero-candidate failure"
    (let [kp-a (crypto/generate-keypair)
          kp-b (crypto/generate-keypair)
          pub-a (basalt/bytes->hex (:public kp-a))
          pub-b (basalt/bytes->hex (:public kp-b))
          node-a-0 (hub-pers/init-light-state {:pubkey-hex pub-a} {:epoch 5})
          node-b-0 (hub-pers/init-light-state {:pubkey-hex pub-b} {:epoch 5})
          ;; Setup open session between A and B
          off-res (hub-dispatch/handle-command node-a-0
                                               {"cmd" "offer" "callee" pub-b "price" 10 "burn" 500}
                                               (:private kp-a))
          sid (hub-common/fx-reply off-res "session_id")
          node-b-1 (reduce (fn [st env]
                             (:state (rx-v2 st env (:private kp-b))))
                           node-b-0
                           (hub-common/fx-envelopes off-res))
          acc-res (hub-dispatch/handle-command node-b-1
                                               {"cmd" "accept" "session_id" sid}
                                               (:private kp-b))
          node-b-open (:state acc-res)
          node-a-open (reduce (fn [st env]
                                (:state (rx-v2 st env (:private kp-a))))
                              (:state off-res)
                              (hub-common/fx-envelopes acc-res))
          ;; Node B sends p2p-answer with empty candidates
          p2p-ans (hub-dispatch/handle-command node-b-open
                                               {"cmd" "p2p-answer" "session_id" sid "candidates" []}
                                               (:private kp-b))
          ans-envs (hub-common/fx-envelopes p2p-ans)
          ;; Case 3a: has-local-candidates? is true
          st-local (assoc-in node-a-open [:sessions sid :p2p]
                             {:phase :offered :connected? false :local-candidates ["udp://127.0.0.1:9001"]})
          res-local (reduce (fn [acc env]
                              (let [r (rx-v2 (:state acc) env (:private kp-a))]
                                {:state (:state r)
                                 :stdout-events (into (hub-common/fx-stdout-events acc) (hub-common/fx-stdout-events r))}))
                            {:state st-local :stdout-events []}
                            ans-envs)
          ;; Case 3b: neither side has candidates -> fail loudly
          st-neither (assoc-in node-a-open [:sessions sid :p2p]
                               {:phase :offered :connected? false :local-candidates []})
          res-neither (reduce (fn [acc env]
                                (let [r (rx-v2 (:state acc) env (:private kp-a))]
                                  {:state (:state r)
                                   :stdout-events (into (hub-common/fx-stdout-events acc) (hub-common/fx-stdout-events r))}))
                              {:state st-neither :stdout-events []}
                              ans-envs)]
      (is (= :offered (get-in (:state res-local) [:sessions sid :p2p :phase]))
          "handle-wire-p2p-answer must stay :offered when local candidates exist")
      (is (= 1 (get-in (:state res-local) [:diagnostics :p2p-answer-empty-candidates]))
          "handle-wire-p2p-answer must increment :p2p-answer-empty-candidates")
      (is (= :closed (get-in (:state res-neither) [:sessions sid :p2p :phase]))
          "handle-wire-p2p-answer must fail closed when neither side has candidates")
      (is (= 1 (get-in (:state res-neither) [:diagnostics :p2p-dial-failed]))
          "handle-wire-p2p-answer must increment :p2p-dial-failed when neither side has candidates")
      (is (some #(= "p2p-disconnected" (get % "event")) (hub-common/fx-stdout-events res-neither))
          "handle-wire-p2p-answer must emit p2p-disconnected event when neither side has candidates")))

  (testing "F-C3: strip-sensitive-keys preserves monotonic signal sequence counters and rejects transient keys"
    (let [s0 {:sessions {"s1" {:session-id "s1"
                               :peer "p1"
                               :tx-key "tx"
                               :rx-key "rx"
                               :ephemeral-priv "priv"
                               :p2p {:connected? true
                                     :phase :open
                                     :zero-burn? true
                                     :local-signal-seq 42
                                     :remote-offer-seq 5
                                     :remote-answer-seq 7}}}}
          stripped (hub-pers/strip-sensitive-keys s0)]
      (is (= {:local-signal-seq 42 :remote-offer-seq 5 :remote-answer-seq 7}
             (get-in stripped [:sessions "s1" :p2p]))
          "strip-sensitive-keys must retain sequence counters in :p2p")
      (is (nil? (get-in stripped [:sessions "s1" :p2p :connected?]))
          "strip-sensitive-keys must strip transient :connected?")
      (is (nil? (get-in stripped [:sessions "s1" :p2p :phase]))
          "strip-sensitive-keys must strip transient :phase")
      (is (nil? (get-in stripped [:sessions "s1" :ephemeral-priv]))
          "strip-sensitive-keys must strip :ephemeral-priv")))

  (testing "F-C4: bootstrap.txt format and parse round-trip economy and burn settings"
    (let [desc {:network :devnet
                :domain "bitecho.org"
                :authority-pubkey "302a300506032b657003210056b505baa32c3b99663d163d6ee00b5018a26e182405f5ec4d5062f12f633ce9"
                :issued-epoch 10
                :expires-epoch 100
                :signature "aabbcc"
                :treasury-pubkey "302a300506032b65700321001111111111111111111111111111111111111111111111111111111111111111"
                :custody-pubkey "302a300506032b65700321002222222222222222222222222222222222222222222222222222222222222222"
                :directory-pubkey "302a300506032b65700321003333333333333333333333333333333333333333333333333333333333333333"
                :economy-enabled? true
                :burn-floor 250
                :min-signaling-burn 300
                :nodes {:node1 {:ip "127.0.0.1"
                                :port 9000
                                :agent-port 9001
                                :pubkey "302a300506032b65700321004444444444444444444444444444444444444444444444444444444444444444"
                                :fingerprint "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"
                                :ice-ufrag "ufrag"
                                :ice-pwd "pwd"}}}
          formatted (boot-codec/format-bootstrap-txt-pure desc)
          parsed (hub-fed/parse-bootstrap-descriptor-pure formatted)]
      (is (= true (:economy-enabled? parsed)) "parse-bootstrap-descriptor-pure must parse :economy-enabled?")
      (is (= 250 (:burn-floor parsed)) "parse-bootstrap-descriptor-pure must parse :burn-floor")
      (is (= 300 (:min-signaling-burn parsed)) "parse-bootstrap-descriptor-pure must parse :min-signaling-burn"))))
