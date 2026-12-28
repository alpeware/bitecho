(ns bitecho.p1a-chain-mount-and-hub-ratchet-test
  "Slice P1-A (`GAP2-P1-STEP-PERSISTENT-KERNEL-AND-CHAIN-MOUNT`) Strict-TDD Tests:
   1. `state_machine/handle-event` mounted at `[:durable :chain]` via `fx/mount` + `fx/lift-commands-result`
      with exact state + Schema v3 checkpoint/digest equivalence and conservation diagnostic forwarding.
   2. Typed aliases `:chain/tick`, `:chain/propose`, `:chain/vote`, `:chain/tx` + `:chain/event`.
   3. Fail-closed untrusted ingress guard (`Vector 2175` Condition 2): `:chain/*` rejects `:cli`/`:mcp`
      (and missing/unknown ingress) with counted `:chain-untrusted-ingress`, allowing `:wire`/`:timer`/`:boot`/`:internal`/`:rpc`.
   4. SC-3 generation fencing on `:chain/*` (stale generation rejected & counted).
   5. `:light/command` routes through the 8 already-mounted native `[s fx]` hub reducers with
      recursive `hub-common/strip-secret-keys` scrubbing on every emitted effect/reply.
   6. JVM static ratchet asserting `>0` production callers in `src/` for all 8 mounted hub reducers
      AND zero `exec-direct-hub-light-command` bypass remaining."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.fx :as fx]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            [bitecho.state-machine :as sm]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-genesis-cid
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private chain-verbs
  [:chain/event :chain/tick :chain/propose :chain/vote :chain/tx])

(def ^:private trusted-chain-ingresses
  [:wire :timer :boot :internal :rpc])

(def ^:private untrusted-chain-ingresses
  [:cli :mcp nil :unknown-ingress])

(defn- v3-chain-state
  ([]
   (v3-chain-state {}))
  ([overrides]
   (let [base (sm/init-state [] "node-p1a-test"
                             (assoc config/default-config
                                    :network-genesis-cid test-genesis-cid
                                    :snapshot-schema-version 3
                                    :min-snapshot-schema-version 3))]
     (merge base
            {:snapshot-schema-version 3
             :min-snapshot-schema-version 3}
            overrides))))

(defn- fresh-light-state
  []
  (let [kp (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp))
        st (-> (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id "devnet.bitecho.org"})
               (assoc :epoch 500 :finalized-epoch 500)
               (assoc-in [:account :balance] 100000)
               (assoc-in [:account :spendable] 100000))]
    {:state st
     :pubkey pub-hex
     :privkey (:private kp)}))

(defn- tree-contains-sentinel?
  [x sentinel]
  (cond
    (and (some? sentinel) (identical? x sentinel)) true
    (map? x) (boolean (some (fn [[k v]]
                              (or (tree-contains-sentinel? k sentinel)
                                  (tree-contains-sentinel? v sentinel)))
                            x))
    (coll? x) (boolean (some #(tree-contains-sentinel? % sentinel) x))
    :else false))

(defn- tree-contains-any-key?
  [x key-set]
  (cond
    (map? x)
    (boolean
     (some (fn [[k v]]
             (or (contains? key-set k)
                 (tree-contains-any-key? v key-set)))
           x))

    (coll? x)
    (boolean (some #(tree-contains-any-key? % key-set) x))

    :else false))

;; =============================================================================
;; 1. Generative Equivalence: `kernel/step-one` `:chain/event` == `sm/handle-event`
;; =============================================================================

(def ^:private gen-sm-event
  (gen/one-of
   [(gen/return {:type :tick})
    (gen/let [sub (gen/elements ["foreign.subnet.invalid" "other.net/sub"])]
      {:type :broadcast :subnet-id sub})
    (gen/let [bad-net (gen/elements ["testnet.bitecho.org" "mainnet.bitecho.org"])]
      {:type :tick :network-uri bad-net})
    (gen/let [b-hash gen/string-alphanumeric]
      {:type :receive-propose :block {:hash (str "blk-" b-hash) :epoch 1} :sender "peer-1"})
    (gen/let [b-hash gen/string-alphanumeric]
      {:type :receive-vote :vote {:block-hash (str "blk-" b-hash) :epoch 1} :sender "peer-1"})]))

(defspec ^{:doc "Lumen 925 Anchor 1: `kernel/step-one` `:chain/event` produces bit-for-bit identical state & Schema v3 checkpoint digest as `sm/handle-event`, lifting all commands into canonical `:fx/*`."}
  p1a-chain-event-equivalence-and-schema-v3-digest-prop 50
  (prop/for-all [sm-ev gen-sm-event
                 ingress (gen/elements trusted-chain-ingresses)
                 epoch (gen/choose 0 50)]
                (let [c0 (v3-chain-state {:epoch epoch})
                      k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid
                                                    :chain c0})
                      direct (sm/handle-event c0 sm-ev)
                      [k1 kfx] (kernel/step-one
                                k0
                                (cond-> {:op :chain/event
                                         :genesis-cid test-genesis-cid
                                         :ingress ingress
                                         :event sm-ev}
                                  (= :wire ingress) (assoc :schema-version 1)))
                      c1 (get-in k1 [:durable :chain])
                      snap-direct (sm/build-checkpoint-snapshot (:state direct))
                      snap-kernel (sm/build-checkpoint-snapshot c1)]
                  (and (= (:state direct) c1)
                       (= 3 (:snapshot-schema-version snap-kernel))
                       (= (:digest snap-direct) (:digest snap-kernel))
                       (= snap-direct snap-kernel)
                       (every? fx/valid-effect? kfx)
                       (= (count (:commands direct)) (count kfx))
                       (= (get-in k1 [:diagnostics :dropped])
                          (reduce + 0 (vals (get-in k1 [:diagnostics :causes]))))))))

(deftest p1a-chain-typed-aliases-and-conservation-forwarding-test
  (testing "Typed aliases :chain/tick, :chain/propose, :chain/vote, :chain/tx match sm/handle-event"
    (let [c0 (v3-chain-state {:epoch 3})
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid :chain c0})]
      ;; :chain/tick
      (let [direct (sm/handle-event c0 {:type :tick})
            [k1 kfx] (kernel/step-one k0 {:op :chain/tick
                                          :genesis-cid test-genesis-cid
                                          :ingress :timer})]
        (is (= (:state direct) (get-in k1 [:durable :chain])))
        (is (every? fx/valid-effect? kfx)))

      ;; :chain/propose
      (let [blk {:hash "blk-1" :epoch 3}
            direct (sm/handle-event c0 {:type :receive-propose :block blk :sender "p1"})
            [k1 kfx] (kernel/step-one k0 {:op :chain/propose
                                          :genesis-cid test-genesis-cid
                                          :ingress :wire
                                          :schema-version 1
                                          :block blk
                                          :sender "p1"})]
        (is (= (:state direct) (get-in k1 [:durable :chain])))
        (is (every? fx/valid-effect? kfx)))

      ;; :chain/vote
      (let [v {:block-hash "blk-1" :epoch 3}
            direct (sm/handle-event c0 {:type :receive-vote :vote v :sender "p1"})
            [k1 kfx] (kernel/step-one k0 {:op :chain/vote
                                          :genesis-cid test-genesis-cid
                                          :ingress :wire
                                          :schema-version 1
                                          :vote v
                                          :sender "p1"})]
        (is (= (:state direct) (get-in k1 [:durable :chain])))
        (is (every? fx/valid-effect? kfx)))

      ;; :chain/tx
      (let [tx-ev {:type :broadcast :subnet-id "foreign.subnet.invalid"}
            direct (sm/handle-event c0 tx-ev)
            [k1 kfx] (kernel/step-one k0 {:op :chain/tx
                                          :genesis-cid test-genesis-cid
                                          :ingress :rpc
                                          :event tx-ev})]
        (is (= (:state direct) (get-in k1 [:durable :chain])))
        (is (some #(and (= :fx/diagnose (:fx/type %))
                        (= :subnet-mismatch-dropped (:code %)))
                  kfx))
        (is (pos? (get-in k1 [:diagnostics :causes :subnet-mismatch-dropped] 0))))))

  (testing "Lumen 925 Anchor 1: check-cell-conservation :cell-conservation-mismatch is lifted & counted without drops"
    (let [c-bad (-> (v3-chain-state {:epoch 5
                                     :cell-shadow-mode :active-cutover
                                     :genesis-custody-supply 1000
                                     :total-minted 500})
                    (assoc-in [:config :cell-shadow-mode] :active-cutover)
                    (assoc :cell-shadow (assoc (cell-shadow/init-shadow-state
                                                {:mode :active-cutover
                                                 :network-genesis-cid test-genesis-cid})
                                               :healthy? true)))
          chk (sm/check-cell-conservation c-bad)
          [st-lifted fx-lifted] (fx/lift-commands-result chk)
          [k-folded fx-folded] (kernel/fold-diagnostics
                                (kernel/init-kernel-state {:genesis-cid test-genesis-cid :chain st-lifted})
                                fx-lifted)]
      (is (false? (:ok? chk))
          "Precondition: check-cell-conservation detects perturbed supply")
      (is (some #(= :cell-conservation-mismatch (:reason %)) (:commands chk))
          "Precondition: check-cell-conservation emits :cell-conservation-mismatch")
      (is (= (:state chk) st-lifted)
          "fx/lift-commands-result MUST preserve exact state_machine state")
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :cell-conservation-mismatch (:code %)))
                fx-folded)
          "fx/lift-commands-result MUST forward conservation diagnostic without dropping it")
      (is (pos? (get-in k-folded [:diagnostics :causes :cell-conservation-mismatch] 0)))
      (is (= (get-in k-folded [:diagnostics :dropped])
             (reduce + 0 (vals (get-in k-folded [:diagnostics :causes]))))))))

;; =============================================================================
;; 2. Untrusted Ingress Guard (`Vector 2175` Condition 2)
;; =============================================================================

(defspec ^{:doc "Vector 2175 Condition 2: `:chain/*` rejects `:cli`, `:mcp`, and missing/unknown ingress fail-closed with counted `:chain-untrusted-ingress` and zero state mutation."}
  p1a-chain-untrusted-ingress-rejected-fail-closed-prop 50
  (prop/for-all [op (gen/elements chain-verbs)
                 bad-ing (gen/elements untrusted-chain-ingresses)]
                (let [c0 (v3-chain-state {:epoch 7})
                      k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid :chain c0})
                      ev (cond-> {:op op
                                  :genesis-cid test-genesis-cid}
                           (contains? #{:chain/event :chain/tx} op)
                           (assoc :event {:type :tick})
                           (some? bad-ing)
                           (assoc :ingress bad-ing))
                      [k1 kfx] (kernel/step-one k0 ev)]
                  (and (= c0 (get-in k1 [:durable :chain]))
                       (= 1 (count kfx))
                       (= :fx/diagnose (:fx/type (first kfx)))
                       (= :chain-untrusted-ingress (:code (first kfx)))
                       (= 1 (get-in k1 [:diagnostics :dropped]))
                       (= 1 (get-in k1 [:diagnostics :causes :chain-untrusted-ingress]))))))

;; =============================================================================
;; 3. SC-3 Generation Fencing on `:chain/*`
;; =============================================================================

(defspec ^{:doc "SC-3 generation fencing: stale generation `< cur-gen` on any `:chain/*` verb is rejected & counted as `:stale-generation-ignored` with zero state mutation."}
  p1a-chain-stale-generation-fenced-prop 50
  (prop/for-all [op (gen/elements chain-verbs)
                 ingress (gen/elements trusted-chain-ingresses)
                 cur-gen (gen/choose 2 20)
                 delta (gen/choose 1 10)]
                (let [stale-gen (- cur-gen delta)
                      c0 (v3-chain-state {:epoch 4})
                      k0 (-> (kernel/init-kernel-state {:genesis-cid test-genesis-cid :chain c0})
                             (assoc-in [:ephemeral :kernel/generations [test-genesis-cid :chain]] cur-gen))
                      ev (cond-> {:op op
                                  :genesis-cid test-genesis-cid
                                  :ingress ingress
                                  :scope :chain
                                  :generation stale-gen}
                           (contains? #{:chain/event :chain/tx} op)
                           (assoc :event {:type :tick})
                           (= :wire ingress)
                           (assoc :schema-version 1))
                      [k1 kfx] (kernel/step-one k0 ev)]
                  (and (= c0 (get-in k1 [:durable :chain]))
                       (= 1 (count kfx))
                       (= :fx/diagnose (:fx/type (first kfx)))
                       (= :stale-generation-ignored (:code (first kfx)))
                       (= 1 (get-in k1 [:diagnostics :dropped]))
                       (= 1 (get-in k1 [:diagnostics :causes :stale-generation-ignored]))))))

;; =============================================================================
;; 4. `:light/command` Routes Through All 8 Mounted Hubs + Secret Scrubbing
;; =============================================================================

(def ^:private eight-hub-sample-commands
  [["storage"   {"cmd" "storage-list"}]
   ["economy"   {"cmd" "vault-status"}]
   ["messaging" {"cmd" "p2p-channel-state" "session_id" "missing-sid" "state" "open"}]
   ["sync"      {"cmd" "bounties"}]
   ["identity"  {"cmd" "identity"}]
   ["ops"       {"cmd" "status"}]
   ["session"   {"cmd" "inbox"}]
   ["airgap"    {"cmd" "export-poll"}]])

(defspec ^{:doc "`:light/command` routes across all 8 mounted hubs with 0 fallback calls, never pollutes `:durable`, and strips secret keys/bytes from all emitted effects & replies."}
  p1a-light-command-8-hubs-and-secret-scrubbing-prop 40
  (prop/for-all [[_label cmd] (gen/elements eight-hub-sample-commands)]
                (let [{:keys [state privkey]} (fresh-light-state)
                      k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
                      fallback-called? (volatile! false)
                      [k1 kfx] (kernel/step-one
                                k0
                                {:op :light/command
                                 :genesis-cid test-genesis-cid
                                 :light-state state
                                 :cmd-map cmd
                                 :privkey-bytes privkey
                                 :subnet-id "devnet.bitecho.org"
                                 :now-ms 1700000000000
                                 :dispatch-fn (fn [& _]
                                                (vreset! fallback-called? true)
                                                {:state state :response {"ok" false}})})
                      reply (first (filter #(and (= :fx/emit (:fx/type %))
                                                 (= :light/command-result (:op %)))
                                           kfx))]
                  (and (not @fallback-called?)
                       (some? reply)
                       (not= "unknown-command" (get-in reply [:payload :response "error"]))
                       (= (:durable k0) (:durable k1))
                       (not (tree-contains-sentinel? kfx privkey))
                       (not (tree-contains-any-key? kfx #{:privkey-bytes :privkey :mldsa65-privkey-bytes :seed-bytes}))
                       (= (get-in k1 [:diagnostics :dropped])
                          (reduce + 0 (vals (get-in k1 [:diagnostics :causes]))))))))

;; =============================================================================
;; 5. JVM Static Ratchet (`Vector 2175` Condition 3):
;;    >0 Production Callers on All 8 Mounted Hubs & ZERO Hub Bypass
;; =============================================================================

#?(:clj
   (deftest p1a-static-mounted-hub-callers-and-zero-bypass-ratchet-test
     (testing "All 8 mounted hub reducers have >0 production callers in src/ and exec-direct-hub-light-command is deleted"
       (let [src-files (->> (file-seq (io/file "src"))
                            (filter #(.isFile ^java.io.File %))
                            (filter #(re-matches #".*\.clj[cs]?$" (.getName ^java.io.File %))))
             contents (mapv (fn [^java.io.File f]
                              {:path (str/replace (.getPath f) "\\" "/")
                               :text (slurp f)})
                            src-files)
             hub-mounts ["mount-storage-hub"
                         "mount-economy-hub"
                         "mount-messaging-hub"
                         "mount-sync-hub"
                         "mount-identity-hub"
                         "mount-airgap-hub"
                         "mount-session-hub"
                         "mount-ops-hub"]]
         (testing "Zero occurrences of deleted exec-direct-hub-light-command bypass in src/"
           (doseq [{:keys [path text]} contents]
             (is (not (str/includes? text "exec-direct-hub-light-command"))
                 (str "Deleted bypass exec-direct-hub-light-command still present in " path))))

         (testing ">0 production callers in src/bitecho/kernel.cljc (and >1 call sites per hub across :hub.*/exec + :light/command)"
           (let [kernel-text (slurp "src/bitecho/kernel.cljc")]
             (doseq [mount-sym hub-mounts]
               (let [re (re-pattern (str "/" mount-sym "\\b"))
                     matches (count (re-seq re kernel-text))]
                 (is (>= matches 2)
                     (str mount-sym " must have >=2 production call/reference sites in src/bitecho/kernel.cljc "
                          "(:hub.*/exec AND :light/command), found: " matches))))))))))

(deftest p1a-schema-registry-contains-all-chain-verbs-test
  (testing "All 5 :chain/* verbs are registered in bitecho.schema/verb-registry"
    (doseq [v chain-verbs]
      (is (contains? schema/verb-registry v)
          (str "Missing verb in schema/verb-registry: " v)))))
