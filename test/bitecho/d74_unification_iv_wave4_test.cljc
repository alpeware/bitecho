(ns bitecho.d74-unification-iv-wave4-test
  "Unification IV Wave 4 (`BIP-037`) — Shell Diet (§A), Quick Wins (§B #5/#7/#8),
   and Carried Flags (§C 7–12) Generative & Contract Verification Suite."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.config :as config]
            [bitecho.core.caretaker :as ct]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-node [seed]
  (let [kp (crypto/generate-keypair seed)
        pub-hex (str/lower-case (fressian/bytes->hex (:public kp)))
        st (hub-pers/init-light-state {:pubkey pub-hex}
                                      {:subnet-id "bitecho.org/lab-01"
                                       :subscribed-subnets #{"bitecho.org/lab-01" "bitecho.org/dev"}
                                       :epoch 10})]
    {:pubkey pub-hex :privkey (:private kp) :state st}))

;; =============================================================================
;; §A4: Shared Pure Connection Reducer (bitecho.light-node.conn)
;; =============================================================================

(deftest prop-a4-shared-conn-stale-generation-and-failover-test
  (testing "Generative (Rule 1 & Rule 4): conn/transition-conn ignores stale generations without mutating phase"
    (let [res (tc/quick-check
               40
               (prop/for-all [cur-gen (gen/choose 2 20)
                              stale-delta (gen/choose 1 10)]
                             (let [stale-gen (max 0 (- cur-gen stale-delta))
                                   c0 (assoc (conn-core/init-conn-state) :generation cur-gen :phase :open :ok? true)
                                   [c1 effs] (conn-core/transition-conn c0 {:type :on-close :generation stale-gen :error "old"})]
                               (and (= :open (:phase c1))
                                    (true? (:ok? c1))
                                    (= 1 (:ignored-stale c1))
                                    (= :ignore-stale (:op (first effs)))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; §A3: Atomic state + events-cursor & schema migration
;; =============================================================================

(deftest a3-atomic-state-schema-migration-and-events-cursor-test
  (testing "migrate-light-state-schema upgrades v1 -> v2 and record-events-cursor commits cursor in state"
    (let [{:keys [state]} (make-node "w4-a3")
          migrated (hub-ops/migrate-light-state-schema (dissoc state :state-schema-version :events-cursor))
          with-cur (hub-ops/record-events-cursor migrated {:seq 42 :offset 8192})]
      (is (= hub-ops/current-state-schema-version (:state-schema-version migrated)))
      (is (= {:seq 0 :offset 0} (:events-cursor migrated)))
      (is (= {:seq 42 :offset 8192} (:events-cursor with-cur))))))

;; =============================================================================
;; §B #5: Protocol introspection verb ("protocols")
;; =============================================================================

(deftest b5-protocols-introspection-verb-test
  (testing "protocols verb returns schema_version, verbs, command_specs, wire_versions, and capabilities"
    (let [{:keys [state privkey]} (make-node "w4-b5")
          pub-res (hub-dispatch/handle-command state
                                               {"cmd" "capability-publish"
                                                "subnet_id" "bitecho.org/lab-01"
                                                "capability_id" "introspect-cap-1"
                                                "capability_type" "storage/blob-pinning"
                                                "price_echo" 5
                                                "burn_floor" 1
                                                "seq" 1}
                                               privkey)
          proto-res (hub-dispatch/handle-command (:state pub-res)
                                                 (cli/build-cmd-map "protocols" ["--subnet-id" "bitecho.org/lab-01"])
                                                 privkey)
          resp (:response proto-res)]
      (is (true? (get resp "ok")))
      (is (= "bitecho.protocols/v1" (get resp "schema_version")))
      (is (some #{"protocols"} (get resp "verbs")))
      (is (some #{"spend-dac-issue"} (get resp "command_specs")))
      (is (= 1 (get resp "capabilities_count"))))))

;; =============================================================================
;; §B #7: Caretaker / (stop) Self-Terminating Capability Wrapper
;; =============================================================================

(deftest prop-b7-caretaker-monotonic-attenuation-and-self-stop-test
  (testing "Generative (Rule 1): caretaker attenuates monotonically, fails closed on violation, and self-stops on exhaustion"
    (let [res (tc/quick-check
               40
               (prop/for-all [quota (gen/choose 1 6)
                              child-quota (gen/choose 1 10)
                              budget (gen/choose 100 500)]
                             (let [parent (ct/create-caretaker {:id "p1"
                                                                :target :agent-1
                                                                :allowed-verbs #{"broadcast" "storage-put"}
                                                                :allowed-subnets #{"bitecho.org/lab-01"}
                                                                :max-calls quota
                                                                :max-budget-ech budget
                                                                :expires-epoch 100})
                                   child (ct/attenuate-caretaker parent {:id "c1"
                                                                         :allowed-verbs #{"broadcast" "transfer"}
                                                                         :max-calls child-quota
                                                                         :max-budget-ech (+ budget 500)
                                                                         :expires-epoch 200})
                       ;; Child cannot widen verbs, quota, budget, or expiry
                                   attenuated-ok? (and (= #{"broadcast"} (:caretaker/allowed-verbs child))
                                                       (<= (:caretaker/quota-left child) quota)
                                                       (<= (:caretaker/budget-left-ech child) budget)
                                                       (<= (:caretaker/expires-epoch child) 100))
                       ;; Disallowed verb fails closed
                                   denied (ct/caretaker-authorize child {:verb "transfer" :subnet-id "bitecho.org/lab-01" :epoch 50})
                       ;; Exhausting quota self-stops permanently
                                   after-exhaust (reduce (fn [c _]
                                                           (:caretaker (ct/caretaker-authorize c {:verb "broadcast" :subnet-id "bitecho.org/lab-01" :cost-ech 1 :epoch 50})))
                                                         child
                                                         (range (:caretaker/quota-left child)))
                                   post-stop (ct/caretaker-authorize after-exhaust {:verb "broadcast" :subnet-id "bitecho.org/lab-01" :cost-ech 1 :epoch 50})]
                               (and attenuated-ok?
                                    (false? (:ok? denied))
                                    (= :capability-denied (:failure-type denied))
                                    (= :stopped (:caretaker/status after-exhaust))
                                    (= :caretaker-exhausted (:caretaker/stopped-reason after-exhaust))
                                    (false? (:ok? post-stop))
                                    (seq (:caretaker/audit after-exhaust))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; §C Items 7, 8, 9, 10, 11, 12
;; =============================================================================

(deftest c7-rule6-cli-verb-completeness-test
  (testing "Item 7 (Rule 6): EVERY verb in supported-cli-verbs has an explicit entry in cli/command-specs (zero unmapped verbs)"
    (let [verbs cli/supported-cli-verbs
          specs (cli/supported-command-specs)]
      (is (= verbs (vec (sort (distinct verbs))))
          "supported-cli-verbs must be strictly sorted and duplicate-free")
      (is (= (set verbs) (set (keys specs)))
          "Every verb in supported-cli-verbs must have an exact 1-to-1 entry in cli/command-specs"))))

(deftest c8-protocol-mismatch-typed-record-test
  (testing "Item 8: unknown command and invalid directory descriptor emit typed :protocol-mismatch in diagnostics"
    (let [{:keys [state privkey]} (make-node "w4-c8")
          unk (hub-dispatch/handle-command state {"cmd" "nonexistent-verb-xyz"} privkey)
          bad-dir (hub-identity/commit-directory-register-outcome
                   (:state unk)
                   {:response {"ok" true "nickname" "alice"}}
                   {:ok? true :status 200 :descriptor {"bad" "sig"}})]
      (is (false? (get-in unk [:response "ok"])))
      (is (= "protocol-mismatch" (get-in unk [:response "failure_type"])))
      (is (= 1 (get-in unk [:state :diagnostics :protocol-mismatch])))
      (is (false? (get-in bad-dir [:response "ok"])))
      (is (= "protocol-mismatch" (get-in bad-dir [:response "failure_type"])))
      (is (= 2 (get-in bad-dir [:state :diagnostics :protocol-mismatch]))))))

(deftest prop-c9-f1-pending-transfer-seq-ttl-expiry-test
  (testing "Item 9 (Generative): pending-transfer-seq is preserved within TTL (<= 5 epochs) and expires cleanly with counted diagnostic past TTL"
    (let [res (tc/quick-check
               40
               (prop/for-all [pending-ep (gen/choose 10 100)
                              lag (gen/choose 0 12)
                              pending-seq (gen/choose 2 20)]
                             (let [{:keys [state]} (make-node (str "c9-" pending-ep "-" lag))
                                   st-p (-> state
                                            (assoc :transfer-seq pending-seq
                                                   :pending-transfer-seq pending-seq
                                                   :pending-transfer-epoch pending-ep)
                                            (assoc-in [:account :seq] pending-seq))
                                   snap-seq (dec pending-seq)
                                   fin-ep (+ pending-ep lag)
                                   st-s (hub-sync/apply-verified-chain-state-snapshot
                                         st-p
                                         {:balance 50000 :spendable 50000 :seq snap-seq :deps [] :finalized-epoch fin-ep})]
                               (if (> lag 5)
                                 (and (= snap-seq (get-in st-s [:account :seq]))
                                      (nil? (:pending-transfer-seq st-s))
                                      (= 1 (get-in st-s [:diagnostics :pending-transfer-seq-expired])))
                                 (and (= pending-seq (get-in st-s [:account :seq]))
                                      (= pending-seq (:pending-transfer-seq st-s)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest c10-f3-alias-to-canonical-key-test
  (testing "Item 10: --cap/--max-amount and --expiry-epoch/--expires-epoch resolve strictly to canonical keys cap and expiry_epoch (no parallel spellings)"
    (let [m1 (cli/build-cmd-map "spend-dac-issue" ["--dac-id" "d1" "--holder" "aa" "--max-amount" "5000" "--expires-epoch" "999"])
          m2 (cli/build-cmd-map "spend-dac-issue" ["--dac-id" "d2" "--holder" "bb" "--cap" "7500" "--expiry-epoch" "888"])]
      (is (= 5000 (get m1 "cap")))
      (is (not (contains? m1 "max_amount")))
      (is (= 999 (get m1 "expiry_epoch")))
      (is (not (contains? m1 "expires_epoch")))
      (is (= 7500 (get m2 "cap")))
      (is (= 888 (get m2 "expiry_epoch"))))))

(deftest c11-c12-relay-origin-normalization-and-capability-list-readthrough-test
  (testing "Item 11: relay/normalize-relay-base-url strips /relay/v1 suffix"
    (is (= "https://ns1.bitecho.org" (relay/normalize-relay-base-url "https://ns1.bitecho.org/relay/v1")))
    (is (= "https://ns1.bitecho.org" (relay/normalize-relay-base-url "https://ns1.bitecho.org/relay/v1/")))
    (is (= "https://ns1.bitecho.org" (relay/normalize-relay-base-url "https://ns1.bitecho.org/"))))
  (testing "Item 12: plan-pointer-readthrough returns {:needed? true :kind :capability-list :prefix ...} for capability-list"
    (let [{:keys [state]} (make-node "w4-c12")
          plan (hub-storage/plan-pointer-readthrough state "capability-list" {"subnet_id" "bitecho.org/lab-01"})]
      (is (true? (:needed? plan)))
      (is (= :capability-list (:kind plan)))
      (is (= "bitecho.org/lab-01" (:subnet plan)))
      (is (= "subnet/bitecho.org/lab-01/capability/" (:prefix plan))))))

;; =============================================================================
;; Item 13 (F4): Directory Authority Resolution & dir/* Admission + Version Bump
;; =============================================================================

(deftest prop-item13-directory-authority-resolution-and-admission-test
  (testing "Generative (Rule 1): resolve-directory-authority admits dir/* pointers for node identity and rejects untrusted fallback"
    (let [gen-nick (gen/fmap #(str "nick-" %) (gen/choose 1 10000))
          res (tc/quick-check
               25
               (prop/for-all [seed (gen/choose 1 500)
                              nick gen-nick]
                             (let [kp (crypto/generate-keypair (str "ns1-dir-node-" seed))
                                   pk (str/lower-case (fressian/bytes->hex (:public kp)))
                                   sk (:private kp)
                                   ephem (crypto/generate-keypair (str "dir-authority-ephem-" seed))
                                   ephem-pk (str/lower-case (fressian/bytes->hex (:public ephem)))
                                   pol (core-infra/default-infra-policy {:trust-anchors #{pk} :threshold 1})
                                   inst0 (:instance (subnet/init-subnet-instance pol {:node-id :ns1 :all-nodes #{:ns1}}))
                       ;; Both :peer-identity (JVM/Node parity) and :node-privkey/:default-sender fallback shapes
                                   rt-peer {:peer-identity {:privkey-bytes sk :pubkey-hex pk}}
                                   rt-fallback {:node-privkey sk :default-sender pk}
                                   a1 (core-infra/resolve-directory-authority rt-peer)
                                   a2 (core-infra/resolve-directory-authority rt-fallback)
                                   a-nil (core-infra/resolve-directory-authority {})
                                   blob (data/make-blob (fressian/utf8->bytes (str "{\"nickname\":\"" nick "\"}"))
                                                        "application/json")
                                   ptr-path (str "dir/bitecho.org/" nick)
                                   sid (get-in inst0 [:policy :subnet/id])
                                   pop-tuple ["bitecho-pointer-pop-v1"
                                              (:auth-pub a1)
                                              (str sid)
                                              ptr-path
                                              (:blob/cid blob)
                                              (:auth-pub a1)
                                              ""]
                                   pop-sig-raw (crypto/sign-canonical (:auth-priv a1) pop-tuple)
                                   pop-sig (if (string? pop-sig-raw) pop-sig-raw (fressian/bytes->hex pop-sig-raw))
                                   ptr (data/sign-pointer (:auth-priv a1)
                                                          {:pointer/subnet sid
                                                           :pointer/path ptr-path
                                                           :pointer/authority (:auth-pub a1)
                                                           :pointer/seq 1
                                                           :pointer/leader-term 1
                                                           :pointer/target (:blob/cid blob)
                                                           :pointer/proof {:proof/type :pop
                                                                           :agent-pubkey (:auth-pub a1)
                                                                           :pop-sig pop-sig}
                                                           :pointer/timestamp 1700000000000})
                                   r-blob (subnet/reduce-subnet inst0 {:type :put-blob :blob blob :sender (:auth-pub a1) :now-ms 1700000000000})
                                   r-ptr (subnet/reduce-subnet (:state r-blob) {:type :publish-pointer :pointer ptr :sender (:auth-pub a1) :now-ms 1700000000000})
                       ;; Untrusted ephemeral keypair must fail closed with :not-in-allowlist
                                   r-untrusted (subnet/reduce-subnet inst0 {:type :put-blob :blob blob :sender ephem-pk :now-ms 1700000000000})]
                               (and (= pk (:auth-pub a1))
                                    (= pk (:auth-pub a2))
                                    (nil? a-nil)
                                    (true? (:applied? r-blob))
                                    (true? (:applied? r-ptr))
                                    (false? (:applied? r-untrusted))
                                    (= :not-in-allowlist (:error r-untrusted))))))]
      (is (:pass? res) (pr-str res))))
  (testing "Embedded version constant is bumped to 0.23.28"
    (is (= "0.23.28" config/version))))

(deftest prop-item13-directory-countersign-and-cold-lookup-test
  (testing "Generative (Rule 1): server countersign-directory-pop produces wire descriptor verified by cold directory-lookup; raw PoP and untrusted authority still fail closed"
    (let [gen-nick (gen/fmap #(str "agent-" %) (gen/choose 1 10000))
          res (tc/quick-check
               25
               (prop/for-all [seed (gen/choose 1 500)
                              nick gen-nick
                              chain-ep (gen/choose 100 250000)]
                             (let [agent (make-node (str "agent-dir-" seed))
                                   srv-kp (crypto/generate-keypair (str "srv-dir-" seed))
                                   srv-pub (str/lower-case (fressian/bytes->hex (:public srv-kp)))
                                   srv-priv (:private srv-kp)
                                   wrong-kp (crypto/generate-keypair (str "wrong-dir-" seed))
                                   wrong-pub (str/lower-case (fressian/bytes->hex (:public wrong-kp)))
                                   pop-map (hub-identity/create-directory-pop
                                            (:privkey agent)
                                            {:domain "bitecho.org"
                                             :nickname nick
                                             :pubkey (:pubkey agent)
                                             :home-set ["ns1" "ns2" "ns3"]
                                             :epoch chain-ep})
                                   cs (hub-identity/countersign-directory-pop srv-priv srv-pub pop-map chain-ep)
                                   wire (:wire-map cs)
                       ;; Cold light-node with empty :directory-cache trusting srv-pub
                                   cold-st (hub-pers/init-light-state {:pubkey (:pubkey agent)}
                                                                      {:subnet-id "devnet.bitecho.org"
                                                                       :epoch chain-ep
                                                                       :trusted-directory-pubkey srv-pub})
                                   lookup-ok (hub-dispatch/handle-command
                                              cold-st
                                              {"cmd" "directory-lookup"
                                               "domain" "bitecho.org"
                                               "nickname" nick
                                               "descriptor" wire}
                                              (:privkey agent))
                                   ;; Fail-closed check 1: raw PoP without countersignature -> malformed-descriptor
                                   lookup-raw (hub-dispatch/handle-command
                                               cold-st
                                               {"cmd" "directory-lookup"
                                                "domain" "bitecho.org"
                                                "nickname" nick
                                                "descriptor" pop-map}
                                               (:privkey agent))
                                   ;; Fail-closed check 2: wrong trusted-directory-pubkey -> untrusted-directory-authority
                                   lookup-wrong (hub-dispatch/handle-command
                                                 cold-st
                                                 {"cmd" "directory-lookup"
                                                  "domain" "bitecho.org"
                                                  "nickname" nick
                                                  "directory_pubkey" wrong-pub
                                                  "descriptor" wire}
                                                 (:privkey agent))]
                               (and (true? (:ok? cs))
                                    (string? (get wire "directory_pubkey"))
                                    (string? (get wire "directory_signature"))
                                    (integer? (get wire "issued_epoch"))
                                    (integer? (get wire "expires_epoch"))
                                    (true? (get-in lookup-ok [:response "ok"]))
                                    (= (:pubkey agent) (get-in lookup-ok [:response "descriptor" :pubkey]))
                                    (= srv-pub (get-in lookup-ok [:response "descriptor" :directory-pubkey]))
                                    (false? (get-in lookup-raw [:response "ok"]))
                                    (= "malformed-descriptor" (get-in lookup-raw [:response "error"]))
                                    (false? (get-in lookup-wrong [:response "ok"]))
                                    (= "untrusted-directory-authority" (get-in lookup-wrong [:response "error"]))))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-item13-option-b-trusted-directory-pubkeys-config-test
  (testing "Shipped defaults pre-populate ns1..ns3 pubkeys and node-owned :trusted-directory-pubkeys overrides cleanly"
    (is (= 3 (count config/default-trusted-directory-pubkeys)))
    (let [agent (make-node "optb-default-agent")
          st-default (hub-pers/init-light-state {:pubkey (:pubkey agent)}
                                                {:subnet-id "devnet.bitecho.org"
                                                 :epoch 100})
          st-empty (hub-pers/init-light-state {:pubkey (:pubkey agent)}
                                              {:subnet-id "devnet.bitecho.org"
                                               :epoch 100
                                               :trusted-directory-pubkeys #{}})]
      (is (= config/default-trusted-directory-pubkeys (:trusted-directory-pubkeys st-default)))
      (is (= #{} (:trusted-directory-pubkeys st-empty)))))
  (testing "Generative (Rule 1): multi-authority trusted-directory-pubkeys set admits any configured authority, rejects outsiders/empty/expired, and supports legacy state upgrade"
    (let [res (tc/quick-check
               25
               (prop/for-all [seed (gen/choose 1 500)
                              idx (gen/choose 0 2)
                              chain-ep (gen/choose 100 250000)]
                             (let [agent (make-node (str "optb-agent-" seed))
                                   kps (mapv #(crypto/generate-keypair (str "optb-relay-" seed "-" %)) [0 1 2])
                                   pubs (mapv #(str/lower-case (fressian/bytes->hex (:public %))) kps)
                                   chosen-kp (nth kps idx)
                                   chosen-pub (nth pubs idx)
                                   outsider-kp (crypto/generate-keypair (str "optb-outsider-" seed))
                                   outsider-pub (str/lower-case (fressian/bytes->hex (:public outsider-kp)))
                                   nick (str "optb-nick-" seed)
                                   pop-map (hub-identity/create-directory-pop
                                            (:privkey agent)
                                            {:domain "bitecho.org"
                                             :nickname nick
                                             :pubkey (:pubkey agent)
                                             :home-set ["ns1" "ns2" "ns3"]
                                             :epoch chain-ep})
                                   cs-ok (hub-identity/countersign-directory-pop (:private chosen-kp) chosen-pub pop-map chain-ep)
                                   cs-out (hub-identity/countersign-directory-pop (:private outsider-kp) outsider-pub pop-map chain-ep)
                       ;; Node-owned multi-authority config
                                   st-multi (hub-pers/init-light-state {:pubkey (:pubkey agent)}
                                                                       {:subnet-id "devnet.bitecho.org"
                                                                        :epoch chain-ep
                                                                        :trusted-directory-pubkeys (set pubs)})
                       ;; Default flagless cold lookup -> ok:true
                                   l-ok (hub-dispatch/handle-command st-multi
                                                                     {"cmd" "directory-lookup"
                                                                      "domain" "bitecho.org"
                                                                      "nickname" nick
                                                                      "descriptor" (:wire-map cs-ok)}
                                                                     (:privkey agent))
                       ;; Default flagless register commit -> ok:true, verified:true
                                   reg-ok (hub-identity/commit-directory-register-outcome
                                           st-multi
                                           {:response {"nickname" nick "domain" "bitecho.org"}}
                                           {:ok? true :status 200 :descriptor (:wire-map cs-ok)})
                       ;; Outsider authority -> fail closed untrusted-directory-authority
                                   l-out (hub-dispatch/handle-command st-multi
                                                                      {"cmd" "directory-lookup"
                                                                       "domain" "bitecho.org"
                                                                       "nickname" nick
                                                                       "descriptor" (:wire-map cs-out)}
                                                                      (:privkey agent))
                       ;; Node with empty :trusted-directory-pubkeys #{} -> fail closed
                                   st-empty (assoc st-multi :trusted-directory-pubkeys #{})
                                   l-empty (hub-dispatch/handle-command st-empty
                                                                        {"cmd" "directory-lookup"
                                                                         "domain" "bitecho.org"
                                                                         "nickname" nick
                                                                         "descriptor" (:wire-map cs-ok)}
                                                                        (:privkey agent))
                       ;; Expired descriptor rejection (Axiom seq 1255 L3)
                                   v-exp (hub-identity/verify-directory-descriptor
                                          (:wire-map cs-ok)
                                          (set pubs)
                                          (+ chain-ep hub-identity/default-directory-descriptor-ttl-epochs 1))
                       ;; Legacy persisted state without :trusted-directory-pubkeys merges defaults
                                   legacy-st (dissoc st-multi :trusted-directory-pubkeys)
                                   resolved-legacy (hub-identity/resolve-trusted-directory-pubkeys legacy-st {})]
                               (and (true? (get-in l-ok [:response "ok"]))
                                    (= chosen-pub (get-in l-ok [:response "descriptor" :directory-pubkey]))
                                    (true? (get-in reg-ok [:response "ok"]))
                                    (true? (get-in reg-ok [:response "verified"]))
                                    (false? (get-in l-out [:response "ok"]))
                                    (= "untrusted-directory-authority" (get-in l-out [:response "error"]))
                                    (false? (get-in l-empty [:response "ok"]))
                                    (= "untrusted-directory-authority" (get-in l-empty [:response "error"]))
                                    (false? (:ok? v-exp))
                                    (= "descriptor-expired" (:error v-exp))
                                    (set/subset? config/default-trusted-directory-pubkeys resolved-legacy)))))]
      (is (:pass? res) (pr-str res)))))
