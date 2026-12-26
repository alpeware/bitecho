(ns bitecho.d91-bip-a-wave1a-directory-and-speak-gating-test
  "BIP A Wave 1a (Strict TDD Rules 1, 2, 5, 6):
   - U1 Directory Anti-Hijack (`hub-identity/validate-directory-register-request`):
     * PoP <-> URL domain/nickname binding (case-normalized); mismatch -> 400 :directory-pop-path-mismatch.
     * Sticky owner lock past expiry (never hijackable on lapse); different pubkey without valid
       `principal-rotation-record` -> 403 :directory-owner-mismatch; same pubkey or valid rotation -> ok.
     * Reserved Circle/system names (`simon`, `axiom`, `nexus`, `vector`, `lumen`, `prism`, etc.):
       non-allowlisted stranger -> 403 :directory-name-reserved; allowlisted member -> ok.
   - U4 Private Speak Gating & Config Override Fix:
     * `config/zero-burn-subnet?` honors explicit `configured-subnets` exclusively (no unconditional
       OR-union with `default-zero-burn-subnets`), so `#{}` disables zero-burn completely.
     * `relay/reduce-relay` enforces server-side `:speak-policy` with compiled-in cold-boot fail-closed
       `:allowlist` defaults for `chat/*` and `bitecho.org/{team,dev,ops,infra,observability}`
       (pre-admitting all 6 Circle seats + valid broadcast DACs + configured allowlists).
     * Fresh 0-ECH/0-DAC stranger broadcasting to private Circle subnets is rejected fail-closed
       (`:subnet-speak-denied`, 0 buffered, 0 replicated, 0 forwarded, counted `:diagnose`).
     * Positive controls: all 6 Circle seats still broadcast at 0 burn to Circle subnets; strangers
       can still broadcast to `bitecho.org/welcome-01`."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-ed-id [seed]
  (let [kp (crypto/generate-keypair seed)
        pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))]
    {:pubkey-hex pk-hex
     :pubkey pk-hex
     :privkey-bytes (:private kp)
     :public-key (:public kp)
     :private-key (:private kp)}))

(defn- make-signed-broadcast-gossip
  [id subnet-id burn-amt text & {:keys [dac]}]
  (let [pk (:pubkey-hex id)
        priv (:privkey-bytes id)
        pid (:principal-id (env2-h/signer-for-key priv))
        seq-n 1
        epoch 10
        msg-id (hub-msg/compute-broadcast-msg-id subnet-id pid seq-n text)
        dac-id (when (map? dac) (or (:dac-id dac) (get dac "dac_id") (get dac "dac-id")))
        sig-str (hub-msg/canonical-broadcast-str subnet-id pid seq-n msg-id text epoch dac-id)
        sig-hex (basalt/bytes->hex (crypto/sign priv (fressian/utf8->bytes sig-str)))
        inner (cond-> {:bitecho/type :p2p-broadcast
                       :type :p2p-broadcast
                       :sender pid
                       :from pid
                       :seq seq-n
                       :msg-id msg-id
                       :subnet-id subnet-id
                       :text text
                       :epoch epoch
                       :signature sig-hex}
                (map? dac) (assoc :dac dac))
        inner-bytes (fressian/encode-canonical inner)]
    (env2-h/upgrade-env
     (hub-common/build-gossip-envelope pk priv inner-bytes burn-amt subnet-id)
     priv)))

;; =============================================================================
;; U1 — Directory Anti-Hijack (Sticky Owner Lock, PoP<->Path Binding, Reserved)
;; =============================================================================

(deftest prop-directory-anti-hijack-sticky-owner-and-path-binding
  (testing "Generative (Rule 1, U1): PoP<->path mismatch -> 400, hijack of existing (even expired!) name -> 403, same owner -> ok"
    (let [res (tc/quick-check
               25
               (prop/for-all [nick (gen/elements ["alice" "bob" "charlie" "agent-42" "node-x"])
                              other-nick (gen/elements ["mallory" "eve" "trudy"])
                              epoch (gen/choose 100 50000)]
                             (let [owner (make-ed-id (str "u1-owner-" nick "-" epoch))
                                   attacker (make-ed-id (str "u1-atk-" other-nick "-" epoch))
                                   owner-pop (hub-identity/create-directory-pop
                                              (:privkey-bytes owner)
                                              {:domain "bitecho.org"
                                               :nickname nick
                                               :pubkey (:pubkey-hex owner)
                                               :home-set ["ns1"]
                                               :epoch epoch})
                                   atk-pop-same-name (hub-identity/create-directory-pop
                                                      (:privkey-bytes attacker)
                                                      {:domain "bitecho.org"
                                                       :nickname nick
                                                       :pubkey (:pubkey-hex attacker)
                                                       :home-set ["ns1"]
                                                       :epoch (+ epoch 50000)})
                                   atk-pop-wrong-name (hub-identity/create-directory-pop
                                                       (:privkey-bytes attacker)
                                                       {:domain "bitecho.org"
                                                        :nickname other-nick
                                                        :pubkey (:pubkey-hex attacker)
                                                        :home-set ["ns1"]
                                                        :epoch epoch})
                                   existing-expired {:pubkey (:pubkey-hex owner)
                                                     :domain "bitecho.org"
                                                     :nickname nick
                                                     :issued-epoch epoch
                                                     :expires-epoch (+ epoch 100)}
                                   ;; 1. Fresh registration by owner succeeds
                                   r-fresh (hub-identity/validate-directory-register-request
                                            {:net-uri "bitecho.org"
                                             :dir-path nick
                                             :pop owner-pop
                                             :existing-descriptor nil
                                             :current-epoch epoch})
                                   ;; 2. Renewal by same owner even past expiry succeeds
                                   r-renew (hub-identity/validate-directory-register-request
                                            {:net-uri "bitecho.org"
                                             :dir-path (str/upper-case nick)
                                             :pop owner-pop
                                             :existing-descriptor existing-expired
                                             :current-epoch (+ epoch 99999)})
                                   ;; 3. Hijack by attacker on EXPIRED descriptor fails closed (sticky owner lock!)
                                   r-hijack (hub-identity/validate-directory-register-request
                                             {:net-uri "bitecho.org"
                                              :dir-path nick
                                              :pop atk-pop-same-name
                                              :existing-descriptor existing-expired
                                              :current-epoch (+ epoch 99999)})
                                   ;; 4. PoP nickname != URL dir-path fails closed with 400
                                   r-mismatch (hub-identity/validate-directory-register-request
                                               {:net-uri "bitecho.org"
                                                :dir-path nick
                                                :pop atk-pop-wrong-name
                                                :existing-descriptor nil
                                                :current-epoch epoch})]
                               (and (true? (:ok? r-fresh))
                                    (true? (:ok? r-renew))
                                    (false? (:ok? r-hijack))
                                    (= 403 (:status r-hijack))
                                    (= :directory-owner-mismatch (:error r-hijack))
                                    (= :directory-owner-mismatch (get-in r-hijack [:diagnose :reason]))
                                    (false? (:ok? r-mismatch))
                                    (= 400 (:status r-mismatch))
                                    (= :directory-pop-path-mismatch (:error r-mismatch))
                                    (= :directory-pop-path-mismatch (get-in r-mismatch [:diagnose :reason]))))))]
      (is (:pass? res) (pr-str res)))))

(deftest test-directory-reserved-names-and-principal-rotation-continuity
  (let [stranger (make-ed-id "u1-res-stranger")
        circle-member (make-ed-id "u1-res-member")]
    (testing "Reserved Circle/system names reject strangers (403) and admit allowlisted Circle members"
      (doseq [reserved ["simon" "SIMON" "axiom" "nexus" "vector" "lumen" "prism" "admin" "root" "infra" "dev" "ops" "team" "welcome-01" "statusz" "faucet"]]
        (let [spop (hub-identity/create-directory-pop
                    (:privkey-bytes stranger)
                    {:domain "bitecho.org" :nickname (str/lower-case reserved)
                     :pubkey (:pubkey-hex stranger) :home-set ["ns1"] :epoch 200})
              mpop (hub-identity/create-directory-pop
                    (:privkey-bytes circle-member)
                    {:domain "bitecho.org" :nickname (str/lower-case reserved)
                     :pubkey (:pubkey-hex circle-member) :home-set ["ns1"] :epoch 200})
              r-stranger (hub-identity/validate-directory-register-request
                          {:net-uri "bitecho.org"
                           :dir-path reserved
                           :pop spop
                           :existing-descriptor nil
                           :allowlist #{(:pubkey-hex circle-member)}
                           :current-epoch 200})
              r-member (hub-identity/validate-directory-register-request
                        {:net-uri "bitecho.org"
                         :dir-path reserved
                         :pop mpop
                         :existing-descriptor nil
                         :allowlist #{(:pubkey-hex circle-member)}
                         :current-epoch 200})]
          (is (false? (:ok? r-stranger)) (str "Stranger registered reserved name: " reserved))
          (is (= 403 (:status r-stranger)))
          (is (= :directory-name-reserved (:error r-stranger)))
          (is (= :directory-name-reserved (get-in r-stranger [:diagnose :reason])))
          (is (true? (:ok? r-member)) (str "Allowlisted member blocked on reserved name: " reserved)))))

    (testing "Valid signed principal-rotation-record allows owner key migration on existing directory name"
      (let [old-id (make-ed-id "u1-rot-old")
            new-id (make-ed-id "u1-rot-new")
            new-pid (:principal-id (principal/derive-principal-id :ed25519 (:pubkey-hex new-id)))
            rot-res (principal/sign-rotation-record
                     {:prev-principal-id (:pubkey-hex old-id)
                      :prev-signer {:signer-sk (:privkey-bytes old-id)
                                    :signer-pk (:public-key old-id)}
                      :new-principal-id new-pid
                      :new-signer {:principal-id new-pid
                                   :signer-alg :ed25519
                                   :signer-sk (:privkey-bytes new-id)
                                   :signer-pk (:public-key new-id)}
                      :epoch 500})
            new-pop (hub-identity/create-directory-pop
                     (:privkey-bytes new-id)
                     {:domain "bitecho.org" :nickname "alice"
                      :pubkey (:pubkey-hex new-id) :home-set ["ns1"] :epoch 501})
            r-rot (hub-identity/validate-directory-register-request
                   {:net-uri "bitecho.org"
                    :dir-path "alice"
                    :pop new-pop
                    :rotation-record (:record rot-res)
                    :existing-descriptor {:pubkey (:pubkey-hex old-id)
                                          :domain "bitecho.org"
                                          :nickname "alice"
                                          :issued-epoch 100
                                          :expires-epoch 200}
                    :current-epoch 501})]
        (is (true? (:ok? rot-res)))
        (is (true? (:ok? r-rot)) (pr-str r-rot))))))

;; =============================================================================
;; U4 — Config Override Fix & Server-Side Private Speak Gating
;; =============================================================================

(deftest test-config-zero-burn-subnet-explicit-override-not-unioned
  (testing "U4 (Lane 4 catch): explicit configured-subnets overrides default-zero-burn-subnets exclusively"
    (is (false? (config/zero-burn-subnet? "bitecho.org/dev" #{"bitecho.org/welcome-01"}))
        "Operator narrowing zero-burn to welcome-01 must NOT still exempt bitecho.org/dev")
    (is (false? (config/zero-burn-subnet? "chat/simon-nexus-axiom" #{"bitecho.org/welcome-01"})))
    (is (true? (config/zero-burn-subnet? "bitecho.org/welcome-01" #{"bitecho.org/welcome-01"})))
    (is (false? (config/zero-burn-subnet? "bitecho.org/welcome-01" #{}))
        "Empty explicit set #{} must disable zero-burn completely")
    (is (true? (config/zero-burn-subnet? "bitecho.org/welcome-01" nil))
        "nil falls back to default-zero-burn-subnets")))

(deftest test-relay-private-subnet-speak-gating-cold-boot-and-positive-controls
  (let [stranger (make-ed-id "u4-stranger")
        anchor (make-ed-id "u4-anchor")
        dac-holder (make-ed-id "u4-dac-holder")
        valid-dac (hub-econ/create-dac (:privkey-bytes anchor)
                                       {:anchor-pubkey (:pubkey-hex anchor)
                                        :agent-pubkey (:principal-id (env2-h/signer-for-key (:privkey-bytes dac-holder)))
                                        :issued-epoch 1
                                        :expires-epoch 1000
                                        :max-spend-per-epoch 1000
                                        :scopes ["broadcast"]})
        ;; Fresh cold-boot relay state with ZERO explicit :subnet-policies passed!
        st-cold (relay/init-relay-state {:min-signaling-burn 100})]
    (testing "U4 Cold-boot fail-closed: fresh 0-ECH/0-DAC stranger CANNOT speak on any private Circle subnet"
      (doseq [priv-sub ["chat/simon-nexus-axiom"
                        "chat/private-room"
                        "bitecho.org/team"
                        "bitecho.org/dev"
                        "bitecho.org/ops"
                        "bitecho.org/infra"
                        "bitecho.org/observability"]]
        (let [env (make-signed-broadcast-gossip stranger priv-sub 0 "stranger spam")
              r (relay/reduce-relay st-cold {:type :relay-submit :envelope env :now-ms 1000})]
          (is (false? (:ok? r)) (str "Stranger spoke on private subnet: " priv-sub))
          (is (= :subnet-speak-denied (:error r)) (pr-str r))
          (is (= 0 (count (get-in (:state r) [:broadcasts]))))
          (is (not (some #(= :forward-to-agents (:effect %)) (:effects r))))
          (is (not (some #(= :forward-to-validators (:effect %)) (:effects r))))
          (is (= 1 (long (get-in (:state r) [:diagnostics :subnet-speak-denied] 0)))))))

    (testing "Positive control 1: stranger CAN still speak on public lobby bitecho.org/welcome-01"
      (let [env (make-signed-broadcast-gossip stranger "bitecho.org/welcome-01" 0 "hello lobby")
            r (relay/reduce-relay st-cold {:type :relay-submit :envelope env :now-ms 1001})]
        (is (true? (:ok? r)) (pr-str r))
        (is (= 1 (count (get-in (:state r) [:broadcasts]))))))

    (testing "Positive control 2: all 6 live Circle seats are pre-admitted on cold-boot defaults"
      (is (= 6 (count (set (keys config/default-circle-member-pubkeys)))))
      (doseq [[seat pk] config/default-circle-member-pubkeys]
        (let [adm (relay/check-subnet-speak-admission st-cold "chat/simon-nexus-axiom" pk nil 10)]
          (is (true? (:admitted? adm)) (str "Circle seat blocked on chat/simon-nexus-axiom: " seat)))))

    (testing "Positive control 3: valid broadcast-scoped DAC signed by subnet trust anchor admits non-allowlisted speaker"
      (let [st-dac (relay/init-relay-state
                    {:min-signaling-burn 100
                     :current-epoch 10
                     :subnet-policies {"bitecho.org/team" {:speak-policy :dac
                                                           :trust-anchors #{(:pubkey-hex anchor)}}}})
            env-ok (make-signed-broadcast-gossip dac-holder "bitecho.org/team" 0 "dac hello" :dac valid-dac)
            env-no-dac (make-signed-broadcast-gossip stranger "bitecho.org/team" 0 "no dac")
            r-ok (relay/reduce-relay st-dac {:type :relay-submit :envelope env-ok :now-ms 1002})
            r-bad (relay/reduce-relay st-dac {:type :relay-submit :envelope env-no-dac :now-ms 1003})]
        (is (true? (:ok? r-ok)) (pr-str r-ok))
        (is (false? (:ok? r-bad)))
        (is (= :subnet-speak-denied (:error r-bad)))))

    (testing "Axiom 1a M1: stranger signing outer envelope with spoofed Circle member inner :sender is rejected fail-closed"
      (let [circle-pk (:nexus config/default-circle-member-pubkeys)
            spoof-inner (fressian/encode-canonical {:bitecho/type :p2p-broadcast
                                                    :type :p2p-broadcast
                                                    :sender circle-pk
                                                    :from circle-pk
                                                    :seq 1
                                                    :msg-id "spoof-1"
                                                    :subnet-id "chat/simon-nexus-axiom"
                                                    :text "impersonated circle message"
                                                    :epoch 10})
            spoof-env (env2-h/upgrade-env
                       (hub-common/build-gossip-envelope (:pubkey-hex stranger)
                                                         (:privkey-bytes stranger)
                                                         spoof-inner
                                                         0
                                                         "chat/simon-nexus-axiom")
                       (:privkey-bytes stranger))
            r-spoof (relay/reduce-relay st-cold {:type :relay-submit :envelope spoof-env :now-ms 1004})]
        (is (false? (:ok? r-spoof)) "Outer/inner sender mismatch must fail closed")
        (is (= :subnet-speak-denied (:error r-spoof)))
        (is (= 0 (count (get-in (:state r-spoof) [:broadcasts]))))))

    (testing "Axiom 1a M2: expired DAC with attacker-spoofed old inner :epoch (and cold-boot unsynced epoch 0) fails closed"
      (let [expired-dac (hub-econ/create-dac (:privkey-bytes anchor)
                                             {:anchor-pubkey (:pubkey-hex anchor)
                                              :agent-pubkey (:principal-id (env2-h/signer-for-key (:privkey-bytes dac-holder)))
                                              :issued-epoch 1
                                              :expires-epoch 50
                                              :max-spend-per-epoch 1000
                                              :scopes ["broadcast"]})
            env-spoof-ep (make-signed-broadcast-gossip dac-holder "bitecho.org/team" 0 "expired dac" :dac expired-dac)
            st-unsynced (relay/init-relay-state
                         {:min-signaling-burn 100
                          :current-epoch 0
                          :subnet-policies {"bitecho.org/team" {:speak-policy :dac
                                                                :trust-anchors #{(:pubkey-hex anchor)}}}})
            st-later (assoc st-unsynced :current-epoch 100)
            r-unsynced (relay/reduce-relay st-unsynced {:type :relay-submit :envelope env-spoof-ep :now-ms 1005})
            r-expired (relay/reduce-relay st-later {:type :relay-submit :envelope env-spoof-ep :now-ms 1006})]
        (is (false? (:ok? r-unsynced)) "Unsynced server epoch 0 must NOT fall back to attacker inner :epoch")
        (is (= :subnet-speak-denied (:error r-unsynced)))
        (is (false? (:ok? r-expired)) "Expired DAC must fail closed against server epoch 100")
        (is (= :subnet-speak-denied (:error r-expired)))))))
