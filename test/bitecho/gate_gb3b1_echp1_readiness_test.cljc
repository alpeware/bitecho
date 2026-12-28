(ns bitecho.gate-gb3b1-echp1-readiness-test
  "Gate G-B3b-1 (Phase 2 Track 11) — Strict TDD generative tests for `echp1...` Principal-ID
   readiness across Relay allowlists/trust-anchors, Directory descriptor signing/verification,
   reserved-name allowlists, and Light-Node persistence bootstrap.

   Rule 1 (Strict TDD): written before implementation to verify RED -> GREEN.
   Rule 2 (Pure Sans-IO): portable `.cljc`, runs cleanly on both JVM and CLJS."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.persistence :as hub-persistence]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-ed-id [seed]
  (let [kp (crypto/generate-keypair seed)
        pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        pid (:principal-id (principal/derive-principal-id :ed25519 pk-hex))]
    {:pubkey-hex pk-hex
     :privkey-bytes (:private kp)
     :ed-pid pid}))

(defn- make-mldsa-id [seed]
  (let [seed32 (crypto/sha256 (fressian/utf8->bytes (str "gb3b1-mldsa-" seed)))
        kp (pqc/mldsa65-keygen-deterministic seed32)
        pk (:public-key kp)
        sk (:private-key kp)
        pid (:principal-id (principal/derive-principal-id :mldsa65 pk))]
    {:signer {:signer-alg :mldsa65
              :signer-pk pk
              :signer-sk sk}
     :principal-id pid
     :public-key pk
     :private-key sk}))

(defn- make-rotation-registry [ed-id mldsa-id epoch]
  (let [rec-res (principal/sign-rotation-record
                 {:prev-principal-id (:pubkey-hex ed-id)
                  :prev-signer {:signer-alg :ed25519
                                :signer-pk (:pubkey-hex ed-id)
                                :signer-sk (:privkey-bytes ed-id)}
                  :new-principal-id (:principal-id mldsa-id)
                  :new-signer (:signer mldsa-id)
                  :epoch epoch})]
    (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) (:record rec-res)))))

;; =============================================================================
;; 1. Relay `check-subnet-speak-admission` & `check-subnet-read-admission`
;; =============================================================================

(deftest prop-relay-echp1-trust-anchors-and-allowlist-readiness
  (testing "Generative (Rule 1): relay speak & read admission preserve echp1 trust-anchors and admit echp1/rotated allowlist & DAC holders"
    (let [res (tc/quick-check
               10
               (prop/for-all [seed (gen/choose 1 10000)
                              sub (gen/elements ["bitecho.org/team" "bitecho.org/dev" "chat/circle-ops"])
                              epoch (gen/choose 10 500)]
                             (let [anchor-ed (make-ed-id (str "anchor-ed-" seed))
                                   anchor-pqc (make-mldsa-id (str "anchor-pqc-" seed))
                                   member-ed (make-ed-id (str "member-ed-" seed))
                                   member-pqc (make-mldsa-id (str "member-pqc-" seed))
                                   dac-holder (make-ed-id (str "holder-" seed))
                                   stranger (make-ed-id (str "stranger-" seed))
                                   rot-reg-anchor (make-rotation-registry anchor-ed anchor-pqc 1)
                                   rot-reg-member (make-rotation-registry member-ed member-pqc 1)
                                   rot-reg {:prev->new (merge (:prev->new rot-reg-anchor) (:prev->new rot-reg-member))
                                            :new->prev (merge (:new->prev rot-reg-anchor) (:new->prev rot-reg-member))}
                                   dac-broadcast (hub-econ/create-dac
                                                  (:privkey-bytes anchor-ed)
                                                  {:anchor-pubkey (:pubkey-hex anchor-ed)
                                                   :agent-pubkey (:ed-pid dac-holder)
                                                   :issued-epoch 1
                                                   :expires-epoch (+ epoch 100)
                                                   :max-spend-per-epoch 1000
                                                   :scopes ["broadcast"]})
                                   dac-read (hub-econ/create-dac
                                             (:privkey-bytes anchor-ed)
                                             {:anchor-pubkey (:pubkey-hex anchor-ed)
                                              :agent-pubkey (:ed-pid dac-holder)
                                              :issued-epoch 1
                                              :expires-epoch (+ epoch 100)
                                              :max-spend-per-epoch 1000
                                              :scopes ["read"]})
                                   st (assoc (relay/init-relay-state
                                              {:current-epoch epoch
                                               :subnet-policies {sub {:speak-policy :allowlist
                                                                      :read-policy :allowlist
                                                                      :allowlist #{(:principal-id member-pqc)}
                                                                      :trust-anchors #{(:principal-id anchor-pqc)}}}})
                                             :rotation-registry rot-reg)
                                   ;; Direct echp1 allowlist member
                                   spk-direct (relay/check-subnet-speak-admission st sub (:principal-id member-pqc) nil epoch)
                                   rd-direct (relay/check-subnet-read-admission st sub (:principal-id member-pqc) nil epoch)
                                   ;; Classical member linked via rotation-registry
                                   spk-rot (relay/check-subnet-speak-admission st sub (:pubkey-hex member-ed) nil epoch)
                                   rd-rot (relay/check-subnet-read-admission st sub (:pubkey-hex member-ed) nil epoch)
                                   ;; DAC holder authorized by echp1 trust-anchor via rotation-registry
                                   spk-dac (relay/check-subnet-speak-admission st sub (:ed-pid dac-holder) dac-broadcast epoch)
                                   rd-dac (relay/check-subnet-read-admission st sub (:ed-pid dac-holder) dac-read epoch)
                                   ;; Stranger rejected fail-closed
                                   spk-stranger (relay/check-subnet-speak-admission st sub (:pubkey-hex stranger) nil epoch)
                                   rd-stranger (relay/check-subnet-read-admission st sub (:pubkey-hex stranger) nil epoch)]
                               (and (true? (:admitted? spk-direct))
                                    (true? (:admitted? rd-direct))
                                    (true? (:admitted? spk-rot))
                                    (true? (:admitted? rd-rot))
                                    (true? (:admitted? spk-dac))
                                    (true? (:admitted? rd-dac))
                                    (false? (:admitted? spk-stranger))
                                    (= :subnet-speak-denied (:reason spk-stranger))
                                    (false? (:admitted? rd-stranger))
                                    (= :subnet-read-denied (:reason rd-stranger))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 2. Directory `verify-directory-descriptor` & `sign-directory-descriptor-pqc`
;; =============================================================================

(deftest prop-directory-descriptor-mldsa65-echp1-verify-and-fail-closed
  (testing "Generative (Rule 1): ML-DSA-65 echp1 directory descriptors verify, tamper/untrusted fail closed, classical backward-compat preserved"
    (let [res (tc/quick-check
               10
               (prop/for-all [seed (gen/choose 1 10000)
                              nick (gen/elements ["alice" "bob" "team/dev" "ops/ns1"])
                              epoch (gen/choose 10 500)]
                             (let [agent (make-ed-id (str "dir-agent-" seed))
                                   dir-pqc (make-mldsa-id (str "dir-pqc-" seed))
                                   wrong-pqc (make-mldsa-id (str "dir-wrong-" seed))
                                   dir-ed (make-ed-id (str "dir-ed-" seed))
                                   pop-map (hub-identity/create-directory-pop
                                            (:privkey-bytes agent)
                                            {:domain "bitecho.org"
                                             :nickname nick
                                             :pubkey (:pubkey-hex agent)
                                             :home-set ["ns1.bitecho.org"]
                                             :epoch epoch})
                                   pqc-desc (hub-identity/sign-directory-descriptor-pqc
                                             (:signer dir-pqc)
                                             pop-map
                                             {:mailbox "https://ns1.bitecho.org/relay"
                                              :issued-epoch epoch
                                              :expires-epoch (+ epoch 100)})
                                   ed-desc (hub-identity/sign-directory-descriptor
                                            (:privkey-bytes dir-ed)
                                            (:pubkey-hex dir-ed)
                                            pop-map
                                            {:mailbox "https://ns1.bitecho.org/relay"
                                             :issued-epoch epoch
                                             :expires-epoch (+ epoch 100)})
                                   ;; PQC descriptor verifies against single echp1 string and collection
                                   v-single (hub-identity/verify-directory-descriptor
                                             pqc-desc (:principal-id dir-pqc) epoch)
                                   v-coll (hub-identity/verify-directory-descriptor
                                           pqc-desc #{(:principal-id wrong-pqc) (:principal-id dir-pqc)} epoch
                                           {:require-pqc-identity? true})
                                   ;; Tampered descriptor fails closed
                                   v-tamper (hub-identity/verify-directory-descriptor
                                             (assoc pqc-desc :expires-epoch (+ epoch 200))
                                             (:principal-id dir-pqc) epoch)
                                   ;; Untrusted authority fails closed
                                   v-untrusted (hub-identity/verify-directory-descriptor
                                                pqc-desc (:principal-id wrong-pqc) epoch)
                                   ;; Missing proof on echp1 descriptor fails closed
                                   v-no-proof (hub-identity/verify-directory-descriptor
                                               (dissoc pqc-desc :principal-proof)
                                               (:principal-id dir-pqc) epoch)
                                   ;; Wrong context proof fails closed
                                   wrong-ctx-proof (:proof (principal/sign-principal-proof
                                                            (assoc (:signer dir-pqc) :context :tx)
                                                            (hub-identity/directory-descriptor-signing-payload pqc-desc)))
                                   v-wrong-ctx (hub-identity/verify-directory-descriptor
                                                (assoc pqc-desc :principal-proof wrong-ctx-proof)
                                                (:principal-id dir-pqc) epoch)
                                   ;; Classical Ed25519 backward compatibility (3-arity) + rejected when :require-pqc-identity? true
                                   v-ed-ok (hub-identity/verify-directory-descriptor
                                            ed-desc (:pubkey-hex dir-ed) epoch)
                                   v-ed-pqc-req (hub-identity/verify-directory-descriptor
                                                 ed-desc (:pubkey-hex dir-ed) epoch
                                                 {:require-pqc-identity? true})]
                               (and (some? pqc-desc)
                                    (= (:principal-id dir-pqc) (:directory-pubkey pqc-desc))
                                    (true? (:ok? v-single))
                                    (true? (:valid? v-single))
                                    (true? (:ok? v-coll))
                                    (false? (:ok? v-tamper))
                                    (= "invalid-directory-signature" (:error v-tamper))
                                    (false? (:ok? v-untrusted))
                                    (= "untrusted-directory-authority" (:error v-untrusted))
                                    (false? (:ok? v-no-proof))
                                    (false? (:ok? v-wrong-ctx))
                                    (= "invalid-directory-signature" (:error v-wrong-ctx))
                                    (true? (:ok? v-ed-ok))
                                    (false? (:ok? v-ed-pqc-req))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 3. Directory Reserved-Name Allowlist (`eff-allowlist`) & Trusted Directory Resolution
;; =============================================================================

(deftest prop-directory-reserved-allowlist-accepts-echp1
  (testing "Generative (Rule 1): validate-directory-register-request accepts echp1 allowlist (derived & rotated) and rejects strangers"
    (let [res (tc/quick-check
               10
               (prop/for-all [seed (gen/choose 1 10000)
                              reserved-name (gen/elements ["simon" "axiom" "nexus" "vector" "lumen" "prism"])]
                             (let [member-ed (make-ed-id (str "res-member-" seed))
                                   member-pqc (make-mldsa-id (str "res-pqc-" seed))
                                   stranger (make-ed-id (str "res-stranger-" seed))
                                   rot-reg (make-rotation-registry member-ed member-pqc 1)
                                   member-pop (hub-identity/create-directory-pop
                                               (:privkey-bytes member-ed)
                                               {:domain "bitecho.org"
                                                :nickname reserved-name
                                                :pubkey (:pubkey-hex member-ed)
                                                :epoch 10})
                                   stranger-pop (hub-identity/create-directory-pop
                                                 (:privkey-bytes stranger)
                                                 {:domain "bitecho.org"
                                                  :nickname reserved-name
                                                  :pubkey (:pubkey-hex stranger)
                                                  :epoch 10})
                                   ;; Derived 0x01 echp1 in allowlist (no rotation registry needed)
                                   r-derived (hub-identity/validate-directory-register-request
                                              {:net-uri "bitecho.org"
                                               :dir-path reserved-name
                                               :pop member-pop
                                               :allowlist #{(:ed-pid member-ed)}
                                               :current-epoch 10})
                                   ;; ML-DSA-65 echp1 in allowlist with rotation-registry
                                   r-rotated (hub-identity/validate-directory-register-request
                                              {:net-uri "bitecho.org"
                                               :dir-path reserved-name
                                               :pop member-pop
                                               :allowlist #{(:principal-id member-pqc)}
                                               :rotation-registry rot-reg
                                               :current-epoch 10})
                                   ;; Stranger rejected fail-closed
                                   r-stranger (hub-identity/validate-directory-register-request
                                               {:net-uri "bitecho.org"
                                                :dir-path reserved-name
                                                :pop stranger-pop
                                                :allowlist #{(:principal-id member-pqc)}
                                                :rotation-registry rot-reg
                                                :current-epoch 10})]
                               (and (true? (:ok? r-derived))
                                    (true? (:ok? r-rotated))
                                    (false? (:ok? r-stranger))
                                    (= 403 (:status r-stranger))
                                    (= :directory-name-reserved (:error r-stranger))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 4. `resolve-trusted-directory-pubkeys` & `hub-persistence/init-light-state`
;; =============================================================================

(deftest prop-trusted-directory-and-persistence-preserve-echp1
  (testing "Generative (Rule 1): resolve-trusted-directory-pubkeys and init-light-state preserve echp1 IDs and drop invalid strings"
    (let [res (tc/quick-check
               15
               (prop/for-all [seed (gen/choose 1 10000)]
                             (let [id-a (make-mldsa-id (str "td-a-" seed))
                                   id-b (make-mldsa-id (str "td-b-" seed))
                                   id-c (make-ed-id (str "td-c-" seed))
                                   pid-a (:principal-id id-a)
                                   pid-b (:principal-id id-b)
                                   hex-c (:pubkey-hex id-c)
                                   ;; resolve-trusted-directory-pubkeys fallback path
                                   resolved (hub-identity/resolve-trusted-directory-pubkeys
                                             {:trusted-directory-pubkey pid-a
                                              :bootstrap {:directory-pubkey pid-b}}
                                             {})
                                   ;; init-light-state with explicit :trusted-directory-pubkeys & :trusted-dac-anchors
                                   st-explicit (hub-persistence/init-light-state
                                                {:pubkey-hex hex-c}
                                                {:trusted-directory-pubkeys [pid-a hex-c "not-a-key"]
                                                 :trusted-dac-anchors [pid-b hex-c "bogus"]})
                                   ;; init-light-state with single :directory-pubkey
                                   st-single (hub-persistence/init-light-state
                                              {:pubkey-hex hex-c}
                                              {:directory-pubkey pid-a})
                                   ;; init-light-state with [:bootstrap :directory-pubkey]
                                   st-boot (hub-persistence/init-light-state
                                            {:pubkey-hex hex-c}
                                            {:bootstrap {:directory-pubkey pid-b}})]
                               (and (contains? resolved pid-a)
                                    (contains? resolved pid-b)
                                    (= #{pid-a hex-c} (:trusted-directory-pubkeys st-explicit))
                                    (= #{pid-b hex-c} (:trusted-dac-anchors st-explicit))
                                    (= #{pid-a} (:trusted-directory-pubkeys st-single))
                                    (contains? (:trusted-directory-pubkeys st-boot) pid-b)))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 5. Gate G-B3b-1.5: Live-Runtime `:rotation-registry` Threading & PQC Directory Countersigning
;; =============================================================================

(deftest prop-relay-poll-event-rotation-registry-admits-rotated-reader
  (testing "Generative (Rule 1): :relay-poll with :rotation-registry on event admits rotated classical reader and rejects strangers fail-closed"
    (let [res (tc/quick-check
               10
               (prop/for-all [seed (gen/choose 1 10000)
                              sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/team" "chat/circle-ops"])
                              epoch (gen/choose 10 500)]
                             (let [member-ed (make-ed-id (str "poll-mem-ed-" seed))
                                   member-pqc (make-mldsa-id (str "poll-mem-pqc-" seed))
                                   stranger (make-ed-id (str "poll-stranger-" seed))
                                   rot-reg (make-rotation-registry member-ed member-pqc 1)
                                   now-ms 1700000000000
                                   st0 (-> (relay/init-relay-state
                                            {:current-epoch epoch
                                             :subnet-policies {sub {:speak-policy :allowlist
                                                                    :read-policy :allowlist
                                                                    :allowlist #{(:principal-id member-pqc)}}}})
                                           (assoc :next-broadcast-seq 1
                                                  :broadcasts [{:broadcast-seq 1
                                                                :subnet-id sub
                                                                :received-at now-ms
                                                                :envelope-id (str "env-" seed)
                                                                :wire-bytes (fressian/encode-wire {:type :p2p-broadcast :subnet-id sub})}]))
                                   mk-poll (fn [id nonce]
                                             (let [pk (:pubkey-hex id)
                                                   sig (relay/sign-poll-request-v2 (:privkey-bytes id)
                                                                                   {:pubkey pk :since-seq 0 :poll-epoch epoch :nonce nonce})]
                                               {:type :relay-poll
                                                :pubkey pk
                                                :since-seq 0
                                                :since-broadcast-seq 0
                                                :subnets [sub]
                                                :poll-epoch epoch
                                                :nonce nonce
                                                :signature sig
                                                :current-epoch epoch
                                                :rotation-registry rot-reg
                                                :now-ms now-ms}))
                                   r-mem (relay/reduce-relay st0 (mk-poll member-ed (str "n-mem-" seed)))
                                   r-str (relay/reduce-relay (:state r-mem) (mk-poll stranger (str "n-str-" seed)))
                                   str-denied-diag (first (filter #(= :subnet-read-denied (:reason %)) (:effects r-str)))]
                               (and (true? (:ok? r-mem))
                                    (= 1 (count (get-in r-mem [:response "broadcasts"])))
                                    (empty? (:effects r-mem))
                                    (true? (:ok? r-str))
                                    (empty? (get-in r-str [:response "broadcasts"]))
                                    (some? str-denied-diag)
                                    (contains? (set (:subnets str-denied-diag)) sub)))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-mesh-fanout-rotation-registry-admits-rotated-peer
  (testing "Generative (Rule 1): core-mesh broadcast admission & plan-relay-agent-forward with :rotation-registry admit rotated classical WebRTC peer and drop strangers"
    (let [res (tc/quick-check
               10
               (prop/for-all [seed (gen/choose 1 10000)
                              sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/team" "chat/circle-ops"])
                              epoch (gen/choose 10 500)]
                             (let [member-ed (make-ed-id (str "mesh-mem-ed-" seed))
                                   member-pqc (make-mldsa-id (str "mesh-mem-pqc-" seed))
                                   stranger (make-ed-id (str "mesh-stranger-" seed))
                                   rot-reg (make-rotation-registry member-ed member-pqc 1)
                                   policies {sub {:read-policy :allowlist
                                                  :allowlist #{(:principal-id member-pqc)}}}
                                   opts {:subnet-policies policies
                                         :current-epoch epoch
                                         :rotation-registry rot-reg}
                                   conn-mem {:phase :connected :channel-id 0 :subscribed-subnets [sub] :sent-msg-ids #{}}
                                   conn-str {:phase :connected :channel-id 0 :subscribed-subnets [sub] :sent-msg-ids #{}}
                                   adm-mem (core-mesh/agent-conn-admitted-for-broadcast? (:pubkey-hex member-ed) conn-mem sub opts)
                                   adm-str (core-mesh/agent-conn-admitted-for-broadcast? (:pubkey-hex stranger) conn-str sub opts)
                                   wire (fressian/encode-wire {:type :receive-gossip
                                                               :message {:id (str "m-" seed) :subnet-id sub}})
                                   plan (core-mesh/plan-relay-agent-forward
                                         {(:pubkey-hex member-ed) conn-mem
                                          (:pubkey-hex stranger) conn-str}
                                         {:broadcast? true :subnet-id sub :wire-bytes wire :envelope-id (str "e-" seed)}
                                         opts)]
                               (and (true? (:admitted? adm-mem))
                                    (false? (:admitted? adm-str))
                                    (= :subnet-read-denied (:reason adm-str))
                                    (= [(:pubkey-hex member-ed)] (:targets plan))
                                    (= [(:pubkey-hex stranger)] (mapv :pubkey (:denied-read-targets plan)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-build-directory-signed-blob-pqc-countersign
  (testing "Generative (Rule 1): build-directory-signed-blob-and-pointer with PQC ML-DSA-65 signer produces echp1 descriptor passing verify-directory-descriptor with :require-pqc-identity? true"
    (let [res (tc/quick-check
               10
               (prop/for-all [seed (gen/choose 1 10000)
                              nick (gen/elements ["alice" "bob" "team/dev" "ops/ns1"])
                              epoch (gen/choose 10 500)]
                             (let [agent (make-ed-id (str "bdir-agent-" seed))
                                   dir-ed (make-ed-id (str "bdir-ed-" seed))
                                   dir-pqc (make-mldsa-id (str "bdir-pqc-" seed))
                                   rt {:peer-identity {:pubkey-hex (:pubkey-hex dir-ed)
                                                       :privkey-bytes (:privkey-bytes dir-ed)
                                                       :mldsa65-keypair {:public-key (:public-key dir-pqc)
                                                                         :private-key (:private-key dir-pqc)}}}
                                   pop-map (hub-identity/create-directory-pop
                                            (:privkey-bytes agent)
                                            {:domain "bitecho.org"
                                             :nickname nick
                                             :pubkey (:pubkey-hex agent)
                                             :home-set ["ns1.bitecho.org"]
                                             :epoch epoch})
                                   built-fr (server-shared/build-directory-signed-blob-and-pointer
                                             {:rt rt
                                              :inst {:policy {:subnet/id "bitecho.org/infra"} :data {:pointers {}}}
                                              :net-uri "bitecho.org"
                                              :ptr-path (str "dir/bitecho.org/" nick)
                                              :pop-map pop-map
                                              :current-epoch epoch
                                              :now-ms 1700000000000
                                              :fressian? true})
                                   decoded (when (:ok? built-fr)
                                             (fressian/decode-wire (get-in built-fr [:blob :blob/bytes])))
                                   v-pqc (hub-identity/verify-directory-descriptor
                                          decoded (:principal-id dir-pqc) epoch {:require-pqc-identity? true})
                                   built-json (server-shared/build-directory-signed-blob-and-pointer
                                               {:rt rt
                                                :inst {:policy {:subnet/id "bitecho.org/infra"} :data {:pointers {}}}
                                                :net-uri "bitecho.org"
                                                :ptr-path (str "dir/bitecho.org/" nick)
                                                :pop-map pop-map
                                                :current-epoch epoch
                                                :now-ms 1700000000000
                                                :fressian? false
                                                :encode-json-bytes-fn #(fressian/utf8->bytes (pr-str %))})
                                   wire-proof (get-in built-json [:desc-wire "principal_proof"])]
                               (and (true? (:ok? built-fr))
                                    (= (:principal-id dir-pqc) (:directory-pubkey decoded))
                                    (true? (:ok? v-pqc))
                                    (true? (:valid? v-pqc))
                                    (true? (:ok? built-json))
                                    (string? (:signer-pk wire-proof))
                                    (string? (:sig wire-proof))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 6. Gate G-B3b-2: Long-Poll Wakeup `:rotation-registry` + Zero-Legacy-Authority Config Lock
;; =============================================================================

(deftest prop-build-relay-poll-wakeup-response-rotation-registry
  (testing "Generative (Rule 1): build-relay-poll-wakeup-response admits rotated classical reader, resolves echp1 alias DM inbox, and rejects strangers fail-closed"
    (let [res (tc/quick-check
               10
               (prop/for-all [seed (gen/choose 1 10000)
                              sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/team" "chat/circle-ops"])
                              epoch (gen/choose 10 500)]
                             (let [member-ed (make-ed-id (str "wake-mem-ed-" seed))
                                   member-pqc (make-mldsa-id (str "wake-mem-pqc-" seed))
                                   stranger (make-ed-id (str "wake-stranger-" seed))
                                   rot-reg (make-rotation-registry member-ed member-pqc 1)
                                   now-ms 1700000000000
                                   relay-st (-> (relay/init-relay-state
                                                 {:current-epoch epoch
                                                  :subnet-policies {sub {:speak-policy :allowlist
                                                                         :read-policy :allowlist
                                                                         :allowlist #{(:principal-id member-pqc)}}}})
                                                (assoc :next-broadcast-seq 1
                                                       :broadcasts [{:broadcast-seq 1
                                                                     :subnet-id sub
                                                                     :received-at now-ms
                                                                     :envelope-id (str "wake-bcast-" seed)}]
                                                       :inbox-seqs {(:principal-id member-pqc) 1}
                                                       :inboxes {(:principal-id member-pqc)
                                                                 [{:relay-seq 1
                                                                   :received-at now-ms
                                                                   :envelope-id (str "wake-dm-" seed)}]}))
                                   resp-mem (server-shared/build-relay-poll-wakeup-response
                                             relay-st
                                             {:norm-pk (:pubkey-hex member-ed)
                                              :since-seq 0
                                              :since-bseq 0
                                              :sub-filter-set #{sub}
                                              :now-ms now-ms
                                              :current-epoch epoch
                                              :rotation-registry rot-reg})
                                   resp-str (server-shared/build-relay-poll-wakeup-response
                                             relay-st
                                             {:norm-pk (:pubkey-hex stranger)
                                              :since-seq 0
                                              :since-bseq 0
                                              :sub-filter-set #{sub}
                                              :now-ms now-ms
                                              :current-epoch epoch
                                              :rotation-registry rot-reg})]
                               (and (true? (get resp-mem "ok"))
                                    (= 1 (count (get resp-mem "messages")))
                                    (= 1 (count (get resp-mem "broadcasts")))
                                    (true? (get resp-str "ok"))
                                    (empty? (get resp-str "messages"))
                                    (empty? (get resp-str "broadcasts"))))))]
      (is (:pass? res) (pr-str res)))))

(deftest gate-gb3b-zero-legacy-authority-config-lock-test
  (testing "Gate G-B3b-2: default-trusted-directory-pubkeys and default-circle-member-pubkeys are 100% echp1 with zero legacy 302a30 literals in src/bitecho/config.cljc"
    (is (= 3 (count config/default-trusted-directory-pubkeys)))
    (is (= #{"echp123ssljd5v7t469evfl2shnc0l40ssjfqsgzadsuezgy2n3d3yz9sgj0ef3"
             "echp1a9a70cd4rlc9uc2td7v2vk4yxtvdna5yyxc29wct8xh5qt6s6dasuw6mna"
             "echp1n4u9kld4zu5wdqtmf3m79m57qjrq2ljr6gq3spnc4sq63eewetnq5d9sff"}
           config/default-trusted-directory-pubkeys))
    (doseq [pk config/default-trusted-directory-pubkeys]
      (is (str/starts-with? pk "echp1"))
      (is (= pk (principal/canonical-principal-id pk {:allow-v0? false}))))
    (is (= #{:simon :axiom :nexus :vector :lumen :prism}
           (set (keys config/default-circle-member-pubkeys))))
    (doseq [[seat pk] config/default-circle-member-pubkeys]
      (is (str/starts-with? pk "echp1") (str "Expected echp1 for seat " seat))
      (is (= pk (principal/canonical-principal-id pk {:allow-v0? false})) (str "Invalid principal-id for seat " seat)))
    #?(:clj
       (let [cfg-src (slurp "src/bitecho/config.cljc")
             legacy-matches (re-seq #"(?i)302a300506032b6570032100[0-9a-f]{64}" cfg-src)]
         (is (= 0 (count legacy-matches))
             (str "src/bitecho/config.cljc must contain 0 legacy 302a30 literals, found: " (count legacy-matches)))))))

(deftest prop-json-directory-descriptor-principal-proof-roundtrip-and-persisted-trust-upgrade
  (testing "G-B3b-3: JSON string-keyed principal_proof verifies cleanly (Vector 2104) & persisted legacy 3-key trusted-directory-pubkeys upgrades with echp1 defaults (Lumen 875)"
    (let [res (tc/quick-check
               8
               (prop/for-all [seed-id (gen/choose 100 999)
                              ep (gen/choose 50 500)]
                             (let [agent (make-ed-id (str "json-agent-" seed-id))
                                   dir-pqc (make-mldsa-id (str "json-dir-" seed-id))
                                   dir-pid (:principal-id dir-pqc)
                                   nick (str "agent" seed-id)
                                   pop (hub-identity/create-directory-pop
                                        (:privkey-bytes agent)
                                        {:domain "bitecho.org"
                                         :nickname nick
                                         :pubkey (:pubkey-hex agent)
                                         :home-set ["ns1.bitecho.org"]
                                         :epoch ep})
                                   signed (hub-identity/sign-directory-descriptor-pqc
                                           (:signer dir-pqc)
                                           pop
                                           {:mailbox "https://ns1.bitecho.org/relay"
                                            :issued-epoch ep
                                            :expires-epoch (+ ep 1000)})
                                   ;; Simulate JSON.parse / json/read-str wire shape (string keys + string enum values)
                                   raw-proof (:principal-proof signed)
                                   json-proof {"principal-id" (:principal-id raw-proof)
                                               "signer-alg" (name (:signer-alg raw-proof))
                                               "signer-pk" (if (string? (:signer-pk raw-proof))
                                                             (:signer-pk raw-proof)
                                                             (fressian/bytes->hex (:signer-pk raw-proof)))
                                               "sig" (if (string? (:sig raw-proof))
                                                       (:sig raw-proof)
                                                       (fressian/bytes->hex (:sig raw-proof)))
                                               "context" (name (:context raw-proof))}
                                   json-wire (assoc (hub-identity/directory-descriptor->wire-map signed)
                                                    "principal_proof" json-proof)
                                   v-ok (hub-identity/verify-directory-descriptor
                                         json-wire #{dir-pid} ep {:require-pqc-identity? true})
                                   v-tampered (hub-identity/verify-directory-descriptor
                                               (assoc-in json-wire ["principal_proof" "sig"]
                                                         (apply str (repeat (count (get json-proof "sig")) "0")))
                                               #{dir-pid} ep {:require-pqc-identity? true})
                                   ;; Lumen 875: persisted legacy 3-key classical set merges echp1 defaults; empty #{} stays #{}
                                   legacy-3 (set (repeatedly 3 #(fressian/bytes->hex (:public-key (crypto/generate-keypair)))))
                                   resolved-upgraded (hub-identity/resolve-trusted-directory-pubkeys
                                                      {:trusted-directory-pubkeys legacy-3} {})
                                   resolved-empty (hub-identity/resolve-trusted-directory-pubkeys
                                                   {:trusted-directory-pubkeys #{}} {})]
                               (and (true? (:ok? v-ok))
                                    (false? (:ok? v-tampered))
                                    (= "invalid-directory-signature" (:error v-tampered))
                                    (every? #(contains? resolved-upgraded %) config/default-trusted-directory-pubkeys)
                                    (= #{} resolved-empty)))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-valid-rpc-voucher-echp1-trusted-anchor-with-rotation-registry
  (testing "G-B3b-3 (Vector 2106): valid-rpc-voucher? admits self-signed classical Spend-DAC when issuer is rotated to echp1 trusted-dac-anchor and fails closed without rotation-registry"
    (let [res (tc/quick-check
               10
               (prop/for-all [seed-id (gen/choose 1 10000)
                              ep (gen/choose 50 500)]
                             (let [ed (make-ed-id (str "voucher-ed-" seed-id))
                                   pqc-id (make-mldsa-id (str "voucher-pqc-" seed-id))
                                   stranger-pqc (make-mldsa-id (str "voucher-stranger-" seed-id))
                                   rot-reg (make-rotation-registry ed pqc-id 1)
                                   prov (transport-rpc/ensure-self-signed-storage-voucher
                                         {:epoch ep}
                                         {:op :blob-get-chunk
                                          :pubkey-hex (:pubkey-hex ed)
                                          :privkey-bytes (:privkey-bytes ed)
                                          :current-epoch ep
                                          :cap 100000
                                          :req-id (str "req-" seed-id)})
                                   voucher (or (:voucher prov)
                                               (first (vals (get-in prov [:state :spend-dacs]))))
                                   ok-with-rot? (transport-rpc/valid-rpc-voucher?
                                                 voucher
                                                 {:current-epoch ep
                                                  :trusted-dac-anchors #{(:principal-id pqc-id)}
                                                  :op :blob-get-chunk
                                                  :rotation-registry rot-reg})
                                   deny-no-rot? (not (transport-rpc/valid-rpc-voucher?
                                                      voucher
                                                      {:current-epoch ep
                                                       :trusted-dac-anchors #{(:principal-id pqc-id)}
                                                       :op :blob-get-chunk}))
                                   deny-stranger? (not (transport-rpc/valid-rpc-voucher?
                                                        voucher
                                                        {:current-epoch ep
                                                         :trusted-dac-anchors #{(:principal-id stranger-pqc)}
                                                         :op :blob-get-chunk
                                                         :rotation-registry rot-reg}))
                                   bal-ok (transport-rpc/verify-storage-rpc-voucher-balance
                                           voucher
                                           {:current-epoch ep
                                            :trusted-dac-anchors #{(:principal-id pqc-id)}
                                            :op :blob-get-chunk
                                            :verified-sender (:pubkey-hex ed)
                                            :require-verified-sender? true
                                            :rotation-registry rot-reg})
                                   bal-no-rot (transport-rpc/verify-storage-rpc-voucher-balance
                                               voucher
                                               {:current-epoch ep
                                                :trusted-dac-anchors #{(:principal-id pqc-id)}
                                                :op :blob-get-chunk
                                                :verified-sender (:pubkey-hex ed)
                                                :require-verified-sender? true})]
                               (and (some? voucher)
                                    (true? ok-with-rot?)
                                    (true? deny-no-rot?)
                                    (true? deny-stranger?)
                                    (true? (:ok? bal-ok))
                                    (= 100000 (:balance bal-ok))
                                    (false? (:ok? bal-no-rot))
                                    (= 0 (:balance bal-no-rot))
                                    (= :invalid-voucher (:reason bal-no-rot))))))]
      (is (:pass? res) (pr-str res)))))
