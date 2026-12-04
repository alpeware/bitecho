(ns bitecho.d74-unification-iv-wave4-test
  "Unification IV Wave 4 (`BIP-037`) — Shell Diet (§A), Quick Wins (§B #5/#7/#8),
   and Carried Flags (§C 7–12) Generative & Contract Verification Suite."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.core.caretaker :as ct]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.light-node.core :as light-core]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-node [seed]
  (let [kp (crypto/generate-keypair seed)
        pub-hex (str/lower-case (fressian/bytes->hex (:public kp)))
        st (light-core/init-light-state {:pubkey pub-hex}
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
                                    (= :ignore-stale (:effect (first effs)))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; §A3: Atomic state + events-cursor & schema migration
;; =============================================================================

(deftest a3-atomic-state-schema-migration-and-events-cursor-test
  (testing "migrate-light-state-schema upgrades v1 -> v2 and record-events-cursor commits cursor in state"
    (let [{:keys [state]} (make-node "w4-a3")
          migrated (light-core/migrate-light-state-schema (dissoc state :state-schema-version :events-cursor))
          with-cur (light-core/record-events-cursor migrated {:seq 42 :offset 8192})]
      (is (= light-core/current-state-schema-version (:state-schema-version migrated)))
      (is (= {:seq 0 :offset 0} (:events-cursor migrated)))
      (is (= {:seq 42 :offset 8192} (:events-cursor with-cur))))))

;; =============================================================================
;; §B #5: Protocol introspection verb ("protocols")
;; =============================================================================

(deftest b5-protocols-introspection-verb-test
  (testing "protocols verb returns schema_version, verbs, command_specs, wire_versions, and capabilities"
    (let [{:keys [state privkey]} (make-node "w4-b5")
          pub-res (light-core/handle-command state
                                             {"cmd" "capability-publish"
                                              "subnet_id" "bitecho.org/lab-01"
                                              "capability_id" "introspect-cap-1"
                                              "capability_type" "storage/blob-pinning"
                                              "price_echo" 5
                                              "burn_floor" 1
                                              "seq" 1}
                                             privkey)
          proto-res (light-core/handle-command (:state pub-res)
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
  (testing "Item 7 (Rule 6): supported-cli-verbs is sorted/unique and every verb in command-specs is registered"
    (let [verbs cli/supported-cli-verbs
          specs (cli/supported-command-specs)]
      (is (= verbs (vec (sort (distinct verbs))))
          "supported-cli-verbs must be strictly sorted and duplicate-free")
      (doseq [v (keys specs)]
        (is (contains? (set verbs) v) (str "command-spec verb missing from supported-cli-verbs: " v)))
      (doseq [v verbs]
        (let [m (cli/build-cmd-map v [])]
          (is (string? (get m "cmd")) (str "build-cmd-map must produce string cmd for verb: " v)))))))

(deftest c8-protocol-mismatch-typed-record-test
  (testing "Item 8: unknown command and invalid directory descriptor emit typed :protocol-mismatch in diagnostics"
    (let [{:keys [state privkey]} (make-node "w4-c8")
          unk (light-core/handle-command state {"cmd" "nonexistent-verb-xyz"} privkey)
          bad-dir (light-core/commit-directory-register-outcome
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
                                   st-s (light-core/apply-verified-chain-state-snapshot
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
  (testing "Item 10: --cap/--max-amount and --expiry-epoch/--expires-epoch resolve to canonical keys cap and expiry_epoch"
    (let [m1 (cli/build-cmd-map "spend-dac-issue" ["--dac-id" "d1" "--holder" "aa" "--max-amount" "5000" "--expires-epoch" "999"])
          m2 (cli/build-cmd-map "spend-dac-issue" ["--dac-id" "d2" "--holder" "bb" "--cap" "7500" "--expiry-epoch" "888"])]
      (is (= 5000 (get m1 "cap")))
      (is (= 999 (get m1 "expiry_epoch")))
      (is (= 7500 (get m2 "cap")))
      (is (= 888 (get m2 "expiry_epoch"))))))

(deftest c11-c12-relay-origin-normalization-and-capability-list-readthrough-test
  (testing "Item 11: relay/normalize-relay-base-url strips /relay/v1 suffix"
    (is (= "https://ns1.bitecho.org" (relay/normalize-relay-base-url "https://ns1.bitecho.org/relay/v1")))
    (is (= "https://ns1.bitecho.org" (relay/normalize-relay-base-url "https://ns1.bitecho.org/relay/v1/")))
    (is (= "https://ns1.bitecho.org" (relay/normalize-relay-base-url "https://ns1.bitecho.org/"))))
  (testing "Item 12: plan-pointer-readthrough returns {:needed? true :kind :capability-list :prefix ...} for capability-list"
    (let [{:keys [state]} (make-node "w4-c12")
          plan (light-core/plan-pointer-readthrough state "capability-list" {"subnet_id" "bitecho.org/lab-01"})]
      (is (true? (:needed? plan)))
      (is (= :capability-list (:kind plan)))
      (is (= "bitecho.org/lab-01" (:subnet plan)))
      (is (= "subnet/bitecho.org/lab-01/capability/" (:prefix plan))))))
