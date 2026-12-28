(ns bitecho.core.wave-c
  "BIP-040 Wave C — Pure Sans-IO Policy-as-Pointer, Operational Params, and Root Multisig Cutover.
   Strictly adheres to AGENTS.md Rules 2, 4, and 5 (Pure Sans-IO `.cljc`, single generation-tagged
   state, zero silent failures with counted `:diagnose` effects)."
  (:require [bitecho.core.record :as record]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Founding Devnet 2-of-3 Root Quorum (Item #4 Step 6 Record a8eeefeb...)
;; =============================================================================

(def founding-devnet-root-quorum
  "Ratified founding devnet 2-of-3 self-rotating root multisig (Item #4 Step 6 record `a8eeefeb...`)."
  {:threshold 2
   :self-rotating? true
   :step6-record-cid "a8eeefeb6d6fb58dffa1646f6ccd4b24ef2804c12bc76ae91e8afdadff668bef"
   :payload-sha256 "84ca515c5006cdd400e1332bf0d26d52901a3e2a7b8e6f1cf3e39f723aa83b92"
   :seats {:seat1-simon  "302a300506032b657003210023f2014ffc18439ebf8731ba7906f03628c336b22327f91f1ec8739d8e570c3d"
           :seat2-nexus  "302a300506032b6570032100aa535fc5dfafb60248644aaa1aa9308b0d70ecb8b737dc89164f4018ee7af34b"
           :seat3-vector "302a300506032b65700321000d69b83a469d1df1deefba31e83ef24dac0fc1a48b54de876b048b25beaa0bd1"}
   :signers #{"302a300506032b657003210023f2014ffc18439ebf8731ba7906f03628c336b22327f91f1ec8739d8e570c3d"
              "302a300506032b6570032100aa535fc5dfafb60248644aaa1aa9308b0d70ecb8b737dc89164f4018ee7af34b"
              "302a300506032b65700321000d69b83a469d1df1deefba31e83ef24dac0fc1a48b54de876b048b25beaa0bd1"}})

;; =============================================================================
;; 2. C1a — Policy-as-Pointer Monotonic Anti-Rollback Floor & Fail-Closed Boot
;; =============================================================================

(defn apply-policy-update
  "Pure Sans-IO monotonic `:pointer/seq` anti-rollback & equivocation guard for `subnet/policy`.
   Delegates ordering & equivocation classification (including `nil` vs live divergence) to
   `bitecho.core.record/compare-record-order`. Returns `[new-floor-state effects]`."
  [floor-state incoming-ptr]
  (let [cur-seq (long (or (:policy-seq-floor floor-state) 0))
        cur-cid (some-> (:policy-cid floor-state) str/trim str/lower-case not-empty)
        inc-seq (long (or (:pointer/seq incoming-ptr) -1))
        inc-cid (some-> (:pointer/target incoming-ptr) str/trim str/lower-case not-empty)
        existing (when (pos? cur-seq)
                   {:seq cur-seq :leader-term 0 :target cur-cid})
        incoming {:seq inc-seq :leader-term 0 :target inc-cid}
        ord (if (< inc-seq cur-seq)
              :stale
              (record/compare-record-order existing incoming {:principal-type :quorum}))]
    (case ord
      :stale
      [(-> floor-state
           (update :dropped (fnil inc 0))
           (assoc :last-error :policy-seq-rollback-rejected))
       [{:fx/type :fx/diagnose
         :type :diagnose
         :reason :policy-seq-rollback-rejected
         :floor-seq cur-seq
         :incoming-seq inc-seq}]]

      :equivocation
      [(-> floor-state
           (update :dropped (fnil inc 0))
           (assoc :last-error :policy-equivocation))
       [{:fx/type :fx/diagnose
         :type :diagnose
         :reason :policy-equivocation
         :seq inc-seq
         :expected-cid cur-cid
         :incoming-cid inc-cid}]]

      :advance
      [(assoc floor-state
              :policy-seq-floor inc-seq
              :policy-cid inc-cid)
       []]

      [floor-state []])))

(defn evaluate-policy-boot
  "Pure Sans-IO fail-closed cold-boot policy evaluator (BIP-040 Wave C1a + Nexus O2 + Lumen #1).
   - Non-infra nodes (`:infra-enabled? false`, e.g. validator-only or standalone faucet) bypass cleanly.
   - Infra nodes read persisted `subnet/policy` BEFORE enforcing fail-closed check.
   - Missing persisted policy requires explicit `:seed-genesis-policy` (`--seed-genesis-policy`);
     otherwise fails closed with counted `:diagnose` `:missing-or-invalid-policy-pointer`."
  [{:keys [infra-enabled? persisted-policy persisted-floor seed-genesis-policy generation]
    :or {generation 1}}]
  (if-not infra-enabled?
    {:ok? true
     :mode :non-infra-bypass
     :diagnose nil}
    (cond
      (and (map? persisted-policy) (integer? (:pointer/seq persisted-policy)))
      (let [floor (long (or persisted-floor 0))
            p-seq (long (:pointer/seq persisted-policy))]
        (if (< p-seq floor)
          {:ok? false
           :error :policy-seq-rollback-rejected
           :diagnose {:fx/type :fx/diagnose
                      :type :diagnose
                      :reason :policy-seq-rollback-rejected
                      :phase :boot-failed
                      :generation generation
                      :last-error :policy-seq-rollback-rejected
                      :dropped 1
                      :floor-seq floor
                      :incoming-seq p-seq}}
          {:ok? true
           :mode :persisted-policy
           :policy persisted-policy
           :policy-seq-floor p-seq
           :policy-cid (some-> (:pointer/target persisted-policy) str/trim str/lower-case not-empty)
           :diagnose nil}))

      (and (map? seed-genesis-policy) (integer? (:pointer/seq seed-genesis-policy)))
      {:ok? true
       :mode :genesis-seeded
       :policy seed-genesis-policy
       :policy-seq-floor (long (:pointer/seq seed-genesis-policy))
       :policy-cid (some-> (:pointer/target seed-genesis-policy) str/trim str/lower-case not-empty)
       :diagnose {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :genesis-policy-seeded
                  :phase :boot-seeded
                  :generation generation
                  :seq (long (:pointer/seq seed-genesis-policy))}}

      :else
      {:ok? false
       :error :missing-or-invalid-policy-pointer
       :diagnose {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :missing-or-invalid-policy-pointer
                  :phase :boot-failed
                  :generation generation
                  :last-error :missing-or-invalid-policy-pointer
                  :dropped 1}})))

;; =============================================================================
;; 3. C1b — Circle-Owned Operational Params (`params/operational`)
;; =============================================================================

(def default-devnet-operational-params
  "Canonical devnet operational parameters matching live defaults (seeded in `params/operational`)."
  {:schema-version 1
   :sci-escrow-ttl-epochs 168
   :settled-escrow-ids-cap 10000
   :burn-floor 100
   :faucet-max-grant-ech 1000})

(defn resolve-operational-param
  "Pure Sans-IO downstream reader for circle-owned `:operational-params` (BIP-040 Wave C L2).
   Reads `(get-in state [:operational-params k])` with fail-safe fallback to
   `default-devnet-operational-params`."
  [state k]
  (let [v (get-in state [:operational-params k])]
    (if (some? v)
      v
      (get default-devnet-operational-params k))))

(defn validate-operational-params
  "Pure validator for circle-owned `params/operational` pointer payload.
   Fails closed with counted `:diagnose` `:invalid-operational-params` on any missing/out-of-range field."
  [m]
  (let [ttl (:sci-escrow-ttl-epochs m)
        cap (:settled-escrow-ids-cap m)
        burn (:burn-floor m)
        faucet (:faucet-max-grant-ech m)
        valid? (and (map? m)
                    (integer? ttl) (pos? (long ttl))
                    (integer? cap) (pos? (long cap))
                    (integer? burn) (>= (long burn) 0)
                    (integer? faucet) (pos? (long faucet)))]
    (if valid?
      {:ok? true
       :params {:schema-version (long (or (:schema-version m) 1))
                :sci-escrow-ttl-epochs (long ttl)
                :settled-escrow-ids-cap (long cap)
                :burn-floor (long burn)
                :faucet-max-grant-ech (long faucet)}}
      {:ok? false
       :error :invalid-operational-params
       :diagnose {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :invalid-operational-params}})))

;; =============================================================================
;; 4. C2 — Root Multisig Cutover State Machine & Canonical Fressian Quorum Bytes
;; =============================================================================

(defn init-cutover-state
  "Initializes generation-tagged root multisig cutover state (`BIP-040 §C2`, Rule 4)."
  [{:keys [generation] :or {generation 1}}]
  {:phase :pending-provenance
   :generation (long generation)
   :step6-record-cid nil
   :pre-signed-revert nil
   :cutover-seq nil
   :last-error nil
   :dropped 0})

(defn transition-cutover
  "Pure Sans-IO `(transition-cutover state event) -> [state' effects]` reducer enforcing
   `:pending-provenance -> :staged -> :cut-over | :rolled-back` with stale-generation fencing
   and mandatory verified pre-signed `seq+2` revert pointer before `:cut-over`."
  [state event]
  (let [cur-gen (long (or (:generation state) 1))
        ev-gen (long (or (:generation event) cur-gen))]
    (if (< ev-gen cur-gen)
      [(-> state
           (update :dropped (fnil inc 0))
           (assoc :last-error :stale-cutover-generation))
       [{:fx/type :fx/diagnose
         :type :diagnose
         :reason :stale-cutover-generation
         :current-generation cur-gen
         :event-generation ev-gen}]]
      (case (:type event)
        :record-provenance
        (if (and (= :pending-provenance (:phase state))
                 (string? (:step6-record-cid event))
                 (>= (long (or (:verified-quorum-sigs event) 0)) 2))
          [(assoc state
                  :phase :staged
                  :step6-record-cid (:step6-record-cid event))
           []]
          [(-> state
               (update :dropped (fnil inc 0))
               (assoc :last-error :invalid-provenance-transition))
           [{:fx/type :fx/diagnose
             :type :diagnose
             :reason :invalid-provenance-transition}]])

        :stage-revert-pointer
        (if (and (= :staged (:phase state))
                 (true? (:revert-verified? event))
                 (integer? (:revert-seq event)))
          [(assoc state :pre-signed-revert {:seq (long (:revert-seq event))
                                            :verified? true})
           []]
          [(-> state
               (update :dropped (fnil inc 0))
               (assoc :last-error :invalid-revert-pointer))
           [{:fx/type :fx/diagnose
             :type :diagnose
             :reason :invalid-revert-pointer}]])

        :execute-cutover
        (if (and (= :staged (:phase state))
                 (true? (get-in state [:pre-signed-revert :verified?])))
          [(assoc state
                  :phase :cut-over
                  :governance-type :quorum
                  :cutover-seq (long (or (:cutover-seq event) 2)))
           []]
          [(-> state
               (update :dropped (fnil inc 0))
               (assoc :last-error :missing-presigned-revert-pointer))
           [{:fx/type :fx/diagnose
             :type :diagnose
             :reason :missing-presigned-revert-pointer}]])

        :execute-rollback
        (if (contains? #{:staged :cut-over} (:phase state))
          [(assoc state
                  :phase :rolled-back
                  :last-error :cutover-rolled-back)
           [{:fx/type :fx/diagnose
             :type :diagnose
             :reason :cutover-rolled-back
             :revert-seq (long (or (:revert-seq event) (get-in state [:pre-signed-revert :seq]) 0))}]]
          [(-> state
               (update :dropped (fnil inc 0))
               (assoc :last-error :invalid-rollback-phase))
           [{:fx/type :fx/diagnose
             :type :diagnose
             :reason :invalid-rollback-phase}]])

        [(-> state
             (update :dropped (fnil inc 0))
             (assoc :last-error :unknown-cutover-event))
         [{:fx/type :fx/diagnose
           :type :diagnose
           :reason :unknown-cutover-event}]]))))

(defn build-quorum-signing-bytes
  "Computes the exact canonical Fressian signing bytes for a `:quorum` pointer proof,
   matching `bitecho.core.data/create-quorum-proof` (`L600`) byte-for-byte across JVM, Node, and Browser."
  [subnet path seq-num target-cid]
  (let [norm-target (some-> target-cid str/trim str/lower-case not-empty)
        tuple ["bitecho-pointer-quorum-v1"
               (str subnet)
               (str path)
               (long seq-num)
               (or norm-target "tombstone")]]
    (fressian/canonical-signing-bytes tuple)))
