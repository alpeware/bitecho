(ns bitecho.cap.datalog
  "BIP-050 Wave 1a: Pure 0-atom Sans-IO `.cljc` Mode B Verifier, Snapshot-Pinned
   Cooperative Stepper, Deterministic Fuel Metering, and Single-Reducer Ephemeral
   Session Lifecycle (`SC-1`, `SC-3`, `SC-5`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Zero edits to `state_machine.cljc` or `streamlet/core.cljc` (`100% KEEP-NATIVE`).
   - All `:fx/diagnose` rejections carry `:phase`, `:generation`, `:last-error`, `:dropped`."
  (:require [bitecho.cap.witness :as witness]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [bitecho.state.root :as sroot]
            [clojure.edn :as edn]
            [clojure.string :as str]))

(def default-datalog-limits
  "Canonical resource & anti-DoS bounds (`BIP-050 §3.1`, `W2.2`).
   NOTE (`Prism L3`): `:witness-max-verify-us` and `:witness-anchor-interval-epochs`
   are reserved Wave 1b witness-cadence bounds intentionally unused in Wave 1a."
  {:max-public-scan-tuples 256
   :max-checkpoint-staleness-epochs 8
   :max-future-drift-epochs 2
   :max-proof-bytes 2097152
   :global-max-proof-bytes 8388608
   :max-range-snapshots 256
   :max-unsealed-bytes 4194304
   :global-max-unsealed-bytes 16777216
   :max-datoms 250000
   :scan-chunk-tuples 1024
   :max-eval-ms 5000
   :max-reap-ms 5000
   :max-concurrent-sessions 16
   :reserved-authenticated-sessions 12
   :max-sessions-per-principal 2
   :max-sessions-per-anon 1
   :eval-timeout-cooldown-ms 15000
   :max-tracked-cooldowns 1024
   :max-rebootstrap-per-peer-window 4
   :rebootstrap-window-ms 60000
   :max-advisory-clock-skew-ms (:datalog/max-advisory-clock-skew-ms crypto/protocol-skew-policy)
   ;; Wave 1b reserved witness-cadence fields (Prism L3 — intentionally unused in Wave 1a)
   :witness-max-verify-us 500
   :witness-anchor-interval-epochs 64})

(def hard-limit-ceilings
  "Hard DoS/RAM safety ceilings (`BIP-050 §3.1`): pre-merge calibration may tighten
   limits, but relaxing any value above these ceilings requires fresh Stage-1 re-consent."
  {:max-public-scan-tuples 256
   :max-checkpoint-staleness-epochs 8
   :max-future-drift-epochs 2
   :max-proof-bytes 2097152
   :global-max-proof-bytes 8388608
   :max-range-snapshots 256
   :max-unsealed-bytes 4194304
   :global-max-unsealed-bytes 16777216
   :max-datoms 250000
   :max-concurrent-sessions 16})

(def wave1b-reserved-limit-keys
  "Keys in `default-datalog-limits` intentionally reserved for Wave 1b (`Prism L3`)."
  #{:witness-max-verify-us :witness-anchor-interval-epochs})

(defn validate-datalog-limits
  "Validates a candidate `limits` map against `hard-limit-ceilings` fail-closed (`Axiom L1`).
   Merges partial override maps onto `default-datalog-limits` so callers can safely tighten a subset."
  [limits]
  (if-not (map? limits)
    {:ok? false :error :invalid-datalog-limits}
    (let [eff (merge default-datalog-limits limits)
          violated (reduce-kv
                    (fn [acc k ceil]
                      (let [v (get eff k)]
                        (cond
                          (not (and (integer? v) (pos? v)))
                          (conj acc {:key k :value v :ceiling ceil :reason :invalid-value})

                          (> v ceil)
                          (conj acc {:key k :value v :ceiling ceil :reason :exceeds-ceiling})

                          :else acc)))
                    []
                    hard-limit-ceilings)
          other-violated (reduce
                          (fn [acc k]
                            (let [v (get eff k)]
                              (if-not (and (integer? v) (pos? v))
                                (conj acc {:key k :value v :reason :invalid-value})
                                acc)))
                          violated
                          [:scan-chunk-tuples :max-eval-ms :max-reap-ms
                           :max-rebootstrap-per-peer-window :rebootstrap-window-ms
                           :max-advisory-clock-skew-ms
                           :max-sessions-per-principal :max-sessions-per-anon])]
      (cond
        (seq other-violated)
        {:ok? false :error :datalog-limit-ceiling-exceeded :violations other-violated}

        (> (long (:max-rebootstrap-per-peer-window eff)) 4)
        {:ok? false
         :error :datalog-limit-ceiling-exceeded
         :violations [{:key :max-rebootstrap-per-peer-window
                       :value (:max-rebootstrap-per-peer-window eff)
                       :ceiling 4
                       :reason :exceeds-ceiling}]}

        (> (long (:max-sessions-per-principal eff)) 2)
        {:ok? false
         :error :datalog-limit-ceiling-exceeded
         :violations [{:key :max-sessions-per-principal
                       :value (:max-sessions-per-principal eff)
                       :ceiling 2
                       :reason :exceeds-ceiling}]}

        (> (long (:max-sessions-per-anon eff)) 1)
        {:ok? false
         :error :datalog-limit-ceiling-exceeded
         :violations [{:key :max-sessions-per-anon
                       :value (:max-sessions-per-anon eff)
                       :ceiling 1
                       :reason :exceeds-ceiling}]}

        :else
        {:ok? true :limits eff}))))

(defn validate-capability-mount
  "Enforces `BIP-050 §2.1` / `S-BIP050-R4`: BFT consensus validators MUST NEVER mount
   `:protocol/datalog` or archival telemetry schemas (`:validator-forbidden-capability`)."
  [node-role capability-id]
  (if (and (= :validator node-role)
           (contains? #{:protocol/datalog :telemetry/archive} capability-id))
    {:ok? false
     :error :validator-forbidden-capability
     :effects [{:fx/type :fx/diagnose
                :code :validator-forbidden-capability
                :phase :boot
                :generation 0
                :last-error :validator-forbidden-capability
                :dropped 1
                :role node-role
                :capability capability-id}]}
    {:ok? true}))

;; =============================================================================
;; 1. Trust-Root Integrity, Domain-Separated Signing Tuples & Cold QC Retry
;; =============================================================================

(defn trust-root-digest
  "Computes canonical lowercase 64-char SHA-256 digest of a `:trusted-root-anchors` map."
  [anchors]
  (str/lower-case (crypto/sha256-hex (fressian/encode-canonical (or anchors {})))))

(defn witness-signing-tuple
  "Rolling-upgrade-safe domain-separated witness signing tuple (`BIP-050 §3.1.2.3`).
   Intentionally omits `:release-generation` so rolling upgrades/`P-UPD-1` never
   invalidate valid witness batches."
  [subnet-id witness-epoch merkle-root]
  ["bitecho-subnet-merkle-witness-v1"
   (str subnet-id)
   (long witness-epoch)
   (str/lower-case (str merkle-root))])

(defn chain-state-qc-signing-tuple
  "Domain-separated signing tuple for validator `:chain-state-qc` freshness checks (`Axiom L2`).
   Binds `:network-uri` (default `\"devnet.bitecho.org\"`) and optional `:subnet-id` to prevent cross-network replay."
  ([qc-epoch]
   (chain-state-qc-signing-tuple "devnet.bitecho.org" nil qc-epoch))
  ([network-uri qc-epoch]
   (chain-state-qc-signing-tuple network-uri nil qc-epoch))
  ([network-uri subnet-id qc-epoch]
   (if (schema/non-blank-string? subnet-id)
     ["bitecho-chain-state-qc-v1" (str network-uri) (str subnet-id) (long qc-epoch)]
     ["bitecho-chain-state-qc-v1" (str network-uri) (long qc-epoch)])))

(defn- valid-witness-committee?
  [committee]
  (and (sequential? committee)
       (>= (count committee) 3)
       (every? (fn [w]
                 (and (map? w)
                      (schema/non-blank-string? (:pubkey w))
                      (schema/non-blank-string? (:operator w))
                      (false? (:commercial? w))))
               committee)
       (= (count committee) (count (set (map #(schema/normalize-hex (:pubkey %)) committee))))
       (= (count committee) (count (set (map :operator committee))))))

(defn- norm-pubkey
  [pk]
  (or (principal/normalize-spki-pubkey pk)
      (schema/normalize-hex pk)))

(defn- resolve-active-validator-committee
  "Starts from `C_0` (`:genesis-validator-committee`) and verifies any rotated
   `:committee-chain` descriptors via `principal/verify-validator-set-descriptor`,
   gating each descriptor's `:epoch-effective <= qc-epoch` (`Axiom L2`)."
  [anchors committee-chain root-ctx qc-epoch]
  (let [raw-c0 (:genesis-validator-committee anchors)
        c0-list (if (map? raw-c0) (:members raw-c0) raw-c0)
        c0 (vec (keep norm-pubkey c0-list))
        ep-qc (long qc-epoch)]
    (if (empty? committee-chain)
      {:ok? true :committee c0}
      (reduce
       (fn [acc desc]
         (if-not (:ok? acc)
           (reduced acc)
           (let [res (principal/verify-validator-set-descriptor desc (or root-ctx {}))
                 ep-eff (when (:ok? res) (long (or (:epoch-effective res) 0)))
                 prev-eff (long (or (:last-effective acc) 0))]
             (cond
               (not (:ok? res))
               {:ok? false :error :chain-state-quorum-epoch-missing :detail (or (:error res) (:code res))}

               (or (> ep-eff ep-qc) (< ep-eff prev-eff))
               {:ok? false
                :error :chain-state-quorum-epoch-missing
                :detail :validator-descriptor-epoch-out-of-range
                :epoch-effective ep-eff
                :qc-epoch ep-qc}

               :else
               {:ok? true
                :committee (vec (keep norm-pubkey (:committee res)))
                :last-effective ep-eff}))))
       {:ok? true :committee c0 :last-effective 0}
       committee-chain))))

(defn plan-cold-qc-retry
  "Bounded validator-only cold-bootstrap retry planner (`BIP-050 §3.1.2.5`, `S-BIP050-R1`).
   Never falls back to an indexer; emits one counted `:chain-state-quorum-epoch-missing`
   `:fx/diagnose` per failed validator attempt before failing closed."
  [{:keys [attempt max-attempts generation validators only-indexer-reachable?]
    :or {attempt 0 max-attempts 3 generation 1}}]
  (let [lim (max 1 (long max-attempts))
        cur (max 0 (long attempt))
        rem-attempts (max 0 (- lim cur))]
    (if (or only-indexer-reachable? (empty? validators))
      {:ok? false
       :error :chain-state-quorum-epoch-missing
       :attempts-exhausted lim
       :effects (mapv (fn [idx]
                        {:fx/type :fx/diagnose
                         :code :chain-state-quorum-epoch-missing
                         :phase :cold-bootstrap
                         :generation generation
                         :last-error :validators-unreachable
                         :dropped (inc idx)
                         :attempt (inc idx)})
                      (range rem-attempts))}
      {:ok? true
       :next-attempt (inc cur)
       :target-validators (vec validators)
       :effects []})))

;; =============================================================================
;; 2. Pure Mode B Verifier (`verify-mode-b-response`, All 8 Invariants)
;; =============================================================================

(defn- mode-b-fail
  [code phase generation detail]
  {:ok? false
   :error code
   :effects [(merge {:fx/type :fx/diagnose
                     :code code
                     :phase phase
                     :generation (long (or generation 0))
                     :last-error code
                     :dropped 1}
                    detail)]})

(defn- match-predicate?
  [tuple {:keys [attr op val]}]
  (let [tv (get tuple attr)]
    (case (or op :=)
      := (= tv val)
      :not= (not= tv val)
      :> (and (number? tv) (number? val) (> tv val))
      :>= (and (number? tv) (number? val) (>= tv val))
      :< (and (number? tv) (number? val) (< tv val))
      :<= (and (number? tv) (number? val) (<= tv val))
      false)))

(defn- canonical-anchors?
  [anchors]
  (map? (:trusted-witness-committee anchors)))

(defn- verify-mode-b-trust-anchors
  [anchors {:keys [expected-trust-root-digest release-generation commercial-operators
                   elapsed-days-since-pin elapsed-epochs-since-pin wave1b-descriptor-active?]}]
  (if-not (map? anchors)
    {:ok? false :error :trusted-root-manifest-unavailable}
    (let [sunset (or (:witness-sunset anchors) {:max-days 90 :max-epochs 100000})
          max-days (long (or (:max-days sunset) 90))
          max-epochs (long (or (:max-epochs sunset) 100000))]
      (cond
        (and (not (true? wave1b-descriptor-active?))
             (or (and (integer? elapsed-days-since-pin) (>= (long elapsed-days-since-pin) max-days))
                 (and (integer? elapsed-epochs-since-pin) (>= (long elapsed-epochs-since-pin) max-epochs))))
        {:ok? false :error :mode-b-witness-pin-sunset-expired}

        (canonical-anchors? anchors)
        (let [res (sroot/verify-trusted-root-manifest
                   anchors
                   {:expected-digest expected-trust-root-digest
                    :active-generation release-generation
                    :commercial-operators commercial-operators})]
          (if (:ok? res)
            {:ok? true
             :pinned-witnesses (mapv :pubkey (get-in anchors [:trusted-witness-committee :members]))
             :network-uri (or (:network-uri anchors) "devnet.bitecho.org")
             :release-generation (:release-generation res)}
            {:ok? false :error (or (:error res) :trusted-root-manifest-unavailable) :detail res}))

        :else
        (let [wc (:trusted-witness-committee anchors)]
          (cond
            (not (valid-witness-committee? wc))
            {:ok? false :error :trusted-root-manifest-unavailable}

            (and (some? expected-trust-root-digest)
                 (not= (schema/normalize-hex expected-trust-root-digest)
                       (trust-root-digest anchors)))
            {:ok? false :error :trusted-root-manifest-unavailable}

            :else
            {:ok? true
             :pinned-witnesses (mapv :pubkey wc)
             :network-uri (or (:network-uri anchors) "devnet.bitecho.org")
             :release-generation (long (or (:release-generation anchors) 1))}))))))

(defn- tuple-matches-decoded-blob?
  [t decoded-blobs]
  (when (and (map? t) (schema/non-blank-string? (:source-cid t)))
    (let [scid (schema/normalize-hex (:source-cid t))
          blob-val (get decoded-blobs scid ::missing)]
      (when-not (identical? ::missing blob-val)
        (let [projected (dissoc t :source-cid)]
          (cond
            (map? blob-val)
            (every? (fn [[k v]] (= v (get blob-val k))) projected)

            (sequential? blob-val)
            (boolean
             (some #(and (map? %)
                         (every? (fn [[k v]] (= v (get % k))) projected))
                   blob-val))

            :else false))))))

(defn- tuples-match-query?
  [tuples query decoded-blobs]
  (let [preds (or (:where query) [])]
    (and (sequential? tuples)
         (every? (fn [t]
                   (and (tuple-matches-decoded-blob? t decoded-blobs)
                        (every? #(match-predicate? t %) preds)))
                 tuples))))

(defn- estimate-proofs-bytes
  [proofs]
  (if (map? proofs)
    (reduce-kv (fn [acc _ p]
                 (let [b (:blob p)]
                   (+ acc (if (schema/byte-buffer-like? b) (fressian/count-bytes b) 0) 512)))
               0
               proofs)
    0))

(defn verify-mode-b-response
  "Purely verifies a Mode B Datalog query response against all 8 invariants (`BIP-050 §3.1.2`):
   1. Immutable `:trusted-root-anchors` digest & non-commercial 3-witness committee check (delegating canonical manifests to `state.root`)
   2. Pinned `:trusted-witness-committee` (never proof-supplied signers -> `:untrusted-witness-committee`)
   3. Rolling-upgrade-safe `bitecho-subnet-merkle-witness-v1` `>= 2-of-3` witness signature
   4. Pointer `:pointer/subnet`, `:pointer/proof`, canonical `mp` pointer match, `SHA-256(blob) == target`, Fressian decode, & `data/verify-merkle-proof`
   5. Validator-only `:chain-state-qc` `>= 2/3` quorum (network/subnet domain-bound & chained via `principal/verify-validator-set-descriptor`)
   6. Two-sided `[qc-epoch - max-staleness, qc-epoch + max-future-drift]` witness epoch window
   7. Durable `(leader-term, seq, release-generation)` replay floor via `state.root/check-floor-release-generation` + equal-head matching-CID vs `:remote-pointer-equivocation`
   8. Local pure re-evaluation of query `:where` predicates bound strictly to decoded blobs (`:mode-b-proof-invalid`)."
  [query response {:keys [trusted-root-anchors expected-trust-root-digest chain-state-qc
                          committee-chain root-ctx mode-b-floors release-generation
                          generation local-clock-ms limits active-sessions used-proof-bytes
                          pointer-verify-fn commercial-operators
                          elapsed-days-since-pin elapsed-epochs-since-pin
                          witness-election-params witness-descriptor-chain archival?
                          seen-witness-buckets require-pqc-identity? dsa-provider]
                   :or {generation 1 limits default-datalog-limits active-sessions 0 used-proof-bytes 0}}]
  (let [lim-check (validate-datalog-limits (or limits {}))]
    (if-not (:ok? lim-check)
      (mode-b-fail (or (:error lim-check) :datalog-limit-ceiling-exceeded)
                   :mode-b-verify generation
                   {:violations (:violations lim-check)})
      (let [eff-limits (:limits lim-check)
            proofs (:proofs response)
            tuples (:tuples response)
            basis (:basis response)
            subnet-id (str (or (:subnet-id query) (:subnet-id basis)))
            proof-bytes (estimate-proofs-bytes proofs)
            active-gen (long (or release-generation (:release-generation trusted-root-anchors) 1))
            floors (or mode-b-floors {:known-head-floors {} :pointer-floor 0 :release-generation active-gen})
            has-w1b-chain? (boolean (seq witness-descriptor-chain))
            anchors-res (verify-mode-b-trust-anchors
                         trusted-root-anchors
                         {:expected-trust-root-digest expected-trust-root-digest
                          :release-generation active-gen
                          :commercial-operators commercial-operators
                          :elapsed-days-since-pin elapsed-days-since-pin
                          :elapsed-epochs-since-pin elapsed-epochs-since-pin
                          :wave1b-descriptor-active? has-w1b-chain?})
            floor-res (sroot/check-floor-release-generation floors active-gen {:lkg-recovery? false})
            act-epoch (when (and (map? witness-election-params)
                                 (integer? (:wave1b-election-activation-epoch witness-election-params)))
                        (long (:wave1b-election-activation-epoch witness-election-params)))]
        (cond
          ;; Pre-parse DoS / session / proof-byte bounds
          (or (> proof-bytes (:max-proof-bytes eff-limits))
              (> (+ (long used-proof-bytes) proof-bytes) (:global-max-proof-bytes eff-limits))
              (>= (long active-sessions) (:max-concurrent-sessions eff-limits)))
          (mode-b-fail :datalog-session-cap-exceeded :mode-b-verify generation {:proof-bytes proof-bytes})

          ;; Invariant 1: Trust-root presence, digest match, sunset bounds & 3 independent non-commercial witnesses
          (not (:ok? anchors-res))
          (mode-b-fail (or (:error anchors-res) :trusted-root-manifest-unavailable)
                       :mode-b-verify generation
                       (select-keys anchors-res [:detail]))

          ;; Invariant 7a: Release-generation floor monotonicity via canonical owner reducer
          (not (:ok? floor-res))
          (mode-b-fail (or (:error floor-res) :mode-b-floor-release-generation-mismatch)
                       :mode-b-verify generation
                       {:persisted-generation (:release-generation floors) :active-generation active-gen})

          ;; Invariant 5: Validator-only :chain-state-qc >= 2/3 quorum
          (or (not (map? chain-state-qc))
              (not= :validator (:source chain-state-qc))
              (not (integer? (:epoch chain-state-qc))))
          (mode-b-fail :chain-state-quorum-epoch-missing :mode-b-verify generation {:source (:source chain-state-qc)})

          :else
          (let [qc-epoch (long (:epoch chain-state-qc))
                comm-res (resolve-active-validator-committee trusted-root-anchors committee-chain root-ctx qc-epoch)]
            (if-not (:ok? comm-res)
              (mode-b-fail :chain-state-quorum-epoch-missing :mode-b-verify generation {:detail (:detail comm-res)})
              (let [val-comm (:committee comm-res)
                    net-uri (or (:network-uri root-ctx) (:network-uri anchors-res) "devnet.bitecho.org")
                    bind-sub? (true? (:bind-qc-subnet? root-ctx))
                    qc-tuple (if bind-sub?
                               (chain-state-qc-signing-tuple net-uri subnet-id qc-epoch)
                               (chain-state-qc-signing-tuple net-uri qc-epoch))
                    req-qc (max 1 (long (Math/ceil (* (/ 2.0 3.0) (count val-comm)))))
                    valid-qc (long (or (:verified-count (principal/verify-threshold val-comm qc-tuple (:signatures chain-state-qc) req-qc
                                                                                    {:rotation-registry (:rotation-registry root-ctx)}))
                                       0))]
                (if (< valid-qc req-qc)
                  (mode-b-fail :chain-state-quorum-epoch-missing :mode-b-verify generation
                               {:valid-qc valid-qc :required-qc req-qc :network-uri net-uri})
                  (let [wchain-res (when has-w1b-chain?
                                     (witness/verify-committee-descriptor-chain
                                      witness-descriptor-chain
                                      {:validator-committee val-comm
                                       :final-qc chain-state-qc
                                       :genesis-cid (or (:genesis-cid root-ctx)
                                                        (:network-genesis-cid trusted-root-anchors)
                                                        (:network-genesis-cid (first witness-descriptor-chain)))
                                       :network-uri net-uri
                                       :require-pqc-identity? require-pqc-identity?
                                       :dsa-provider dsa-provider}))]
                    (if (and has-w1b-chain? (not (:ok? wchain-res)))
                      (mode-b-fail (or (:error wchain-res) :untrusted-witness-committee)
                                   :mode-b-verify generation
                                   (select-keys wchain-res [:effects]))
                      ;; Verify every proof entry in :proofs
                      (let [pinned-witnesses (:pinned-witnesses anchors-res)
                            verified-wchain (when has-w1b-chain? (:chain wchain-res))
                            interval-epochs (long (or (:witness-anchor-interval-epochs eff-limits) 64))
                            max-stale (long (:max-checkpoint-staleness-epochs eff-limits))
                            max-future (long (:max-future-drift-epochs eff-limits))
                            floor-ep (long (or (:pointer-floor floors) 0))
                            max-skew (long (:max-advisory-clock-skew-ms eff-limits))
                            proof-check
                            (reduce-kv
                             (fn [acc source-cid p]
                               (if-not (:ok? acc)
                                 (reduced acc)
                                 (let [ptr (:pointer p)
                                       blob (:blob p)
                                       mp (:merkle-proof p)
                                       wb (:witness-batch p)
                                       qp (:quorum-proof p)
                                       w-ep (:witness-epoch wb)
                                       w-root (schema/normalize-hex (:merkle-root wb))
                                       w-sigs (:signatures qp)
                                       need-w1b? (or (true? archival?)
                                                     has-w1b-chain?
                                                     (and (integer? w-ep) (integer? act-epoch) (>= (long w-ep) act-epoch)))
                                       active-desc (when (and need-w1b? (integer? w-ep) (seq verified-wchain))
                                                     (first (filter #(and (= (str (:subnet-id %)) subnet-id)
                                                                          (<= (long (:valid-from-epoch %)) (long w-ep) (long (:valid-until-epoch %))))
                                                                    verified-wchain)))
                                       w-batch-res (when (and (integer? w-ep) (string? w-root))
                                                     (if need-w1b?
                                                       (let [cad (witness/check-witness-cadence (:buckets acc) subnet-id w-ep w-root interval-epochs)]
                                                         (if-not (:ok? cad)
                                                           cad
                                                           (let [vres (witness/verify-witness-batch-quorum
                                                                       subnet-id w-ep w-root w-sigs active-desc
                                                                       {:require-pqc-identity? require-pqc-identity?
                                                                        :dsa-provider dsa-provider})]
                                                             (if (:ok? vres)
                                                               (assoc vres :buckets (:buckets cad))
                                                               vres))))
                                                       (let [cnt (long (or (:verified-count (principal/verify-threshold
                                                                                             pinned-witnesses
                                                                                             (witness-signing-tuple subnet-id w-ep w-root)
                                                                                             w-sigs
                                                                                             2
                                                                                             {:rotation-registry (:rotation-registry root-ctx)}))
                                                                           0))]
                                                         (if (>= cnt 2)
                                                           {:ok? true :buckets (:buckets acc)}
                                                           {:ok? false :error :untrusted-witness-committee :valid-witness-sigs cnt}))))
                                       blob-sha (when (schema/byte-buffer-like? blob)
                                                  (str/lower-case (crypto/sha256-hex blob)))
                                       blob-decoded (when (schema/byte-buffer-like? blob)
                                                      (try
                                                        (fressian/decode-canonical blob)
                                                        (catch #?(:clj Throwable :cljs :default) _ ::decode-failed)))
                                       ptr-target (schema/normalize-hex (:pointer/target ptr))
                                       ptr-path (str (:pointer/path ptr))
                                       ptr-key [subnet-id ptr-path]
                                       prev-head (get-in acc [:floors :known-head-floors ptr-key])
                                       cur-term (long (or (:pointer/leader-term ptr) 0))
                                       cur-seq (long (or (:pointer/seq ptr) 0))
                                       prev-term (long (or (:leader-term prev-head) 0))
                                       prev-seq (long (or (:seq prev-head) 0))
                                       prev-cid (schema/normalize-hex (:pointer-cid prev-head))
                                       in-cid (schema/normalize-hex (or (:pointer/cid ptr) ptr-target (str source-cid)))
                                       src-key (schema/normalize-hex (str source-cid))
                                       mp-res (when (and (map? mp) (string? w-root))
                                                (data/verify-merkle-proof mp w-root))
                                       mp-ptr-match? (and (:ok? mp-res)
                                                          (map? ptr)
                                                          (= (data/canonical-pointer-map ptr)
                                                             (data/canonical-pointer-map (:pointer mp))))
                                       ptr-proof (:pointer/proof ptr)
                                       ptr-proof-ok? (and (map? ptr-proof)
                                                          (some? (or (:proof/type ptr-proof) (:type ptr-proof))))
                                       skew-ms (when (and (integer? local-clock-ms) (integer? (:pointer/timestamp ptr)))
                                                 (abs (- (long local-clock-ms) (long (:pointer/timestamp ptr)))))]
                                   (cond
                                     ;; Invariant 2 & 3: Witness batch quorum / Wave 1b descriptor & cadence enforcement
                                     (or (not (integer? w-ep)) (not (string? w-root)) (not (:ok? w-batch-res)))
                                     (mode-b-fail (or (:error w-batch-res) :untrusted-witness-committee)
                                                  :mode-b-verify generation
                                                  (select-keys w-batch-res [:valid-witness-sigs]))

                                     ;; Invariant 6: Two-sided witness epoch window
                                     (> w-ep (+ qc-epoch max-future))
                                     (mode-b-fail :mode-b-future-witness-epoch-rejected :mode-b-verify generation
                                                  {:witness-epoch w-ep :qc-epoch qc-epoch :max-future-drift max-future})

                                     (or (< w-ep (- qc-epoch max-stale))
                                         (< w-ep floor-ep))
                                     (mode-b-fail :mode-b-stale-checkpoint :mode-b-verify generation
                                                  {:witness-epoch w-ep :qc-epoch qc-epoch :floor-epoch floor-ep})

                                     ;; Invariant 4: Pointer subnet, proof map, exact Merkle pointer match, blob hash, Fressian decode, & Merkle inclusion
                                     (or (not (map? ptr))
                                         (not= (str (:pointer/subnet ptr)) subnet-id)
                                         (not= blob-sha ptr-target)
                                         (not mp-ptr-match?)
                                         (not ptr-proof-ok?)
                                         (nil? blob-decoded)
                                         (identical? ::decode-failed blob-decoded)
                                         (and (fn? pointer-verify-fn) (not (:ok? (pointer-verify-fn ptr)))))
                                     (mode-b-fail :mode-b-proof-invalid :mode-b-verify generation
                                                  {:source-cid source-cid :merkle-error (:error mp-res)})

                                     ;; Invariant 7b: Tombstone or regression
                                     (or (true? (:pointer/tombstoned? ptr))
                                         (and prev-head
                                              (or (< cur-term prev-term)
                                                  (and (= cur-term prev-term) (< cur-seq prev-seq)))))
                                     (mode-b-fail :mode-b-stale-or-superseded :mode-b-verify generation
                                                  {:subnet subnet-id :path ptr-path :seq cur-seq :prev-seq prev-seq})

                                     ;; Invariant 7c: Equal-head differing CID -> :remote-pointer-equivocation
                                     (and prev-head
                                          (= cur-term prev-term)
                                          (= cur-seq prev-seq)
                                          (not= in-cid prev-cid))
                                     (mode-b-fail :remote-pointer-equivocation :mode-b-verify generation
                                                  {:subnet subnet-id :path ptr-path :existing-cid prev-cid :incoming-cid in-cid})

                                     :else
                                     (let [next-floors (-> (:floors acc)
                                                           (update :pointer-floor max w-ep)
                                                           (assoc :release-generation active-gen)
                                                           (assoc-in [:known-head-floors ptr-key]
                                                                     {:leader-term cur-term
                                                                      :seq cur-seq
                                                                      :floor-epoch w-ep
                                                                      :pointer-cid in-cid}))
                                           next-decoded (cond-> (:decoded-blobs acc)
                                                          src-key (assoc src-key blob-decoded)
                                                          blob-sha (assoc blob-sha blob-decoded)
                                                          in-cid (assoc in-cid blob-decoded))
                                           info-fx (if (and skew-ms (> skew-ms max-skew))
                                                     (conj (:info-fx acc)
                                                           {:fx/type :fx/diagnose
                                                            :severity :info
                                                            :code :local-clock-skew-detected
                                                            :skew-ms skew-ms})
                                                     (:info-fx acc))]
                                       {:ok? true
                                        :floors next-floors
                                        :buckets (or (:buckets w-batch-res) (:buckets acc))
                                        :decoded-blobs next-decoded
                                        :info-fx info-fx})))))
                             {:ok? true :floors floors :buckets (or seen-witness-buckets {}) :decoded-blobs {} :info-fx []}
                             proofs)]
                        (cond
                          (not (:ok? proof-check))
                          proof-check

                          (or (empty? proofs)
                              (not (tuples-match-query? tuples query (:decoded-blobs proof-check))))
                          (mode-b-fail :mode-b-proof-invalid :mode-b-verify generation {:reason :tuple-or-predicate-mismatch})

                          :else
                          {:ok? true
                           :tuples (vec tuples)
                           :mode-b-floors (:floors proof-check)
                           :seen-witness-buckets (:buckets proof-check)
                           :effects (:info-fx proof-check)})))))))))))))

;; =============================================================================
;; 3. Snapshot-Pinned Cooperative Stepper & Deterministic Fuel Metering
;; =============================================================================

(defn init-scan-cursor
  "Pins an immutable snapshot of `datoms` at step `0` (`BIP-050 §3.1.3`, `Axiom 2678 L1`).
   Enforces `validate-datalog-limits` internally (`Axiom L1`) and rejects snapshots
   exceeding `:max-datoms` fail-closed with `:datalog-index-cap-exceeded`.
   4-arity enforces public `<= :max-public-scan-tuples` (`256`) ceiling whenever `:paid?` is false."
  ([datoms query limits]
   (init-scan-cursor datoms query limits nil))
  ([datoms query limits opts]
   (let [lim-check (validate-datalog-limits (or limits {}))]
     (if-not (:ok? lim-check)
       {:ok? false
        :error (or (:error lim-check) :datalog-limit-ceiling-exceeded)
        :violations (:violations lim-check)}
       (let [eff-limits (:limits lim-check)
             snap (vec datoms)
             n (count snap)
             max-d (long (:max-datoms eff-limits))]
         (if (> n max-d)
           {:ok? false
            :error :datalog-index-cap-exceeded
            :datom-count n
            :max-datoms max-d}
           (let [pub-cap (long (:max-public-scan-tuples eff-limits))
                 raw-req (when (integer? (:fuel-budget query)) (max 0 (long (:fuel-budget query))))
                 paid-opt? (when (map? opts) (:paid? opts))
                 paid-max (long (or (when (map? opts) (:max-paid-fuel-budget opts)) max-d))
                 budget (cond
                          (true? paid-opt?) (min paid-max (long (or raw-req paid-max)))
                          (and (map? opts) (false? paid-opt?)) (min pub-cap (long (or raw-req pub-cap)))
                          :else (long (or raw-req pub-cap)))]
             {:ok? true
              :snapshot snap
              :offset 0
              :total n
              :chunk-size (max 1 (long (:scan-chunk-tuples eff-limits)))
              :query (or query {})
              :fuel-budget budget
              :fuel-used 0
              :matched []})))))))

(defn scan-step
  "Pure cooperative scan stepper: evaluates up to `:chunk-size` tuples from the
   immutable `:snapshot`, returning `[:more next-cursor]` or `[:done result]`.
   Preserves partial-chunk matches up to remaining budget before emitting `:datalog-fuel-exceeded` (`Axiom L3`, `W2.2`)."
  [cursor]
  (if-not (:ok? cursor)
    [:done cursor]
    (let [{:keys [snapshot offset total chunk-size query fuel-budget fuel-used matched]} cursor
          preds (or (:where query) [])
          end (min total (+ offset chunk-size))
          slice-count (- end offset)
          next-fuel (+ fuel-used slice-count)]
      (if (> next-fuel fuel-budget)
        (let [rem-budget (max 0 (- fuel-budget fuel-used))
              partial-end (min total (+ offset rem-budget))
              partial-matches (loop [i offset acc (transient matched)]
                                (if (< i partial-end)
                                  (let [d (nth snapshot i)]
                                    (if (every? #(match-predicate? d %) preds)
                                      (recur (inc i) (conj! acc d))
                                      (recur (inc i) acc)))
                                  (persistent! acc)))
              inspected (+ offset (- partial-end offset))]
          [:done {:ok? false
                  :error :datalog-fuel-exceeded
                  :fuel-used (+ fuel-used (- partial-end offset))
                  :fuel-budget fuel-budget
                  :scanned inspected
                  :partial-tuples partial-matches}])
        (let [new-matches (loop [i offset acc (transient matched)]
                            (if (< i end)
                              (let [d (nth snapshot i)]
                                (if (every? #(match-predicate? d %) preds)
                                  (recur (inc i) (conj! acc d))
                                  (recur (inc i) acc)))
                              (persistent! acc)))]
          (if (< end total)
            [:more (assoc cursor
                          :offset end
                          :fuel-used next-fuel
                          :matched new-matches)]
            [:done {:ok? true
                    :tuples new-matches
                    :fuel-used next-fuel
                    :scanned total}]))))))

(defn datalog-scan-ech-cost
  "Pure fuel metering calculator (`W2.2`, `Axiom 2678 L1`): scans `<= free-public-tuples`
   are free when `free-public-tuples > 0`; when `free-public-tuples = 0` and `ech-base-paid > 0`,
   even 0-tuple scans charge `ech-base-paid`; measured scans exceeding `free-public-tuples`
   debit deterministic ECH proportional to actual tuples inspected."
  ([fuel-used] (datalog-scan-ech-cost fuel-used nil))
  ([fuel-used {:keys [free-public-tuples ech-base-paid ech-per-tuple]
               :or {free-public-tuples 256 ech-base-paid 1 ech-per-tuple 1}}]
   (let [used (max 0 (long (or fuel-used 0)))
         free (max 0 (long (if (some? free-public-tuples) free-public-tuples 256)))
         base (max 0 (long (or ech-base-paid 0)))
         per (max 0 (long (or ech-per-tuple 0)))]
     (cond
       (and (pos? free) (<= used free))
       0

       (and (zero? free) (zero? used))
       (if (pos? base) base 0)

       :else
       (max 1 (long (+ base (* per (- used free)))))))))

(defn derive-principal-key
  "Derives non-PII per-principal admission fairness key (`Axiom 2678 L2`):
   - Authenticated requests with verified sender key strictly by `\"auth:<norm-pubkey>\"`.
   - Unauthenticated callers key strictly by HMAC/SHA-256 truncated hash `\"anon:<16-hex>\"`
     of trusted OS socket address ONLY — never HTTP forwarded headers (`X-Forwarded-For` ignored)."
  [{:keys [verified-sender trusted-socket-addr hmac-salt]}]
  (let [norm-auth (when (schema/non-blank-string? verified-sender)
                    (norm-pubkey verified-sender))]
    (if (schema/non-blank-string? norm-auth)
      {:principal-kind :authenticated
       :principal-key (str "auth:" norm-auth)}
      (let [raw-addr (if (schema/non-blank-string? trusted-socket-addr)
                       (str/trim (str trusted-socket-addr))
                       "unknown")
            hx (str/lower-case
                (crypto/sha256-hex
                 (fressian/encode-canonical [(or hmac-salt "bitecho-datalog-v1") raw-addr])))]
        {:principal-kind :anon
         :principal-key (str "anon:" (subs hx 0 (min 16 (count hx))))}))))

;; =============================================================================
;; 4. Single-Reducer Ephemeral Session Lifecycle (`(transition conn event)`)
;; =============================================================================

(defn init-datalog-conn
  "Initializes ephemeral generation-tagged Datalog session state (`<= 1` atom invariant).
   Enforces `validate-datalog-limits` fail-closed at construction (`Axiom L1`).
   MUST NEVER be persisted to `state.fressian` or IndexedDB."
  ([] (init-datalog-conn {}))
  ([{:keys [generation now-ms limits]
     :or {generation 1 now-ms 0 limits default-datalog-limits}}]
   (let [lim-check (validate-datalog-limits (or limits {}))]
     (when-not (:ok? lim-check)
       (throw (ex-info "Invalid datalog limits" lim-check)))
     {:phase :open
      :generation (long generation)
      :now-ms (long now-ms)
      :next-id 1
      :limits (:limits lim-check)
      :datalog {:in-flight {}
                :active-slots 0
                :anon-active-slots 0
                :principal-counts {}
                :cooldowns {}
                :used-proof-bytes 0
                :used-unsealed-bytes 0}
      :diagnostics {:dropped 0
                    :last-error nil
                    :causes {}}})))

(defn- conn-diag
  [conn code detail]
  (let [dropped' (inc (long (get-in conn [:diagnostics :dropped] 0)))
        conn' (-> conn
                  (assoc-in [:diagnostics :dropped] dropped')
                  (assoc-in [:diagnostics :last-error] code)
                  (update-in [:diagnostics :causes code] (fnil inc 0)))]
    [conn' [(merge {:fx/type :fx/diagnose
                    :code code
                    :phase (:phase conn)
                    :generation (:generation conn)
                    :last-error code
                    :dropped dropped'}
                   detail)]]))

(defn- prune-cooldowns
  [cooldowns now-ms max-entries]
  (let [active (into {} (filter (fn [[_ until-ms]] (> (long until-ms) (long now-ms)))) (or cooldowns {}))
        cap (max 1 (long (or max-entries 1024)))]
    (if (<= (count active) cap)
      active
      (into {} (take cap (reverse (sort-by val active)))))))

(defn- release-session
  [conn sid]
  (if-let [s (get-in conn [:datalog :in-flight sid])]
    (let [pkey (:principal-key s)
          pkind (:principal-kind s)
          prev-cnt (when pkey (long (get-in conn [:datalog :principal-counts pkey] 0)))
          conn1 (-> conn
                    (update-in [:datalog :in-flight] dissoc sid)
                    (update-in [:datalog :active-slots] #(max 0 (dec (long %))))
                    (update-in [:datalog :used-proof-bytes] #(max 0 (- (long %) (long (:proof-bytes s 0)))))
                    (update-in [:datalog :used-unsealed-bytes] #(max 0 (- (long %) (long (:unsealed-bytes s 0)))))
                    (cond-> (= :anon pkind)
                      (update-in [:datalog :anon-active-slots] #(max 0 (dec (long (or % 0)))))))]
      (if pkey
        (if (<= (long prev-cnt) 1)
          (update-in conn1 [:datalog :principal-counts] dissoc pkey)
          (assoc-in conn1 [:datalog :principal-counts pkey] (dec prev-cnt)))
        conn1))
    conn))

(defn transition
  "Pure single-authority generation-tagged lifecycle reducer (`(transition conn event) -> [conn' effects]`).
   - `:start-session`: enforces `:max-concurrent-sessions`, `:reserved-authenticated-sessions`,
     `:max-sessions-per-principal` (`2` auth / `1` anon), cooldowns, and byte limits (`W2.2`).
   - `:bump-generation`: increments `:generation`, transitions all `:running` sessions to `:reaping`,
     emits `:fx/exec` (`:op :cancel-datalog-session`), and keeps RAM/slot reservations pinned until `:datalog-worker-halted`.
   - `:logical-tick`: rejects mismatched `:generation != cur-gen` (`Axiom L3`) via
     `:stale-logical-tick-ignored`, and emits `:datalog-reaper-wedged` once per wedged session while keeping reservations pinned.
   - `:datalog-worker-halted` / `:datalog-settle` / `:eval-timeout`: releases slot & evicts ephemeral anon key."
  [conn {:keys [type session-id generation proof-bytes unsealed-bytes now-ms
                principal-key principal-kind verified-sender trusted-socket-addr hmac-salt]
         :as event}]
  (let [cur-gen (long (:generation conn))
        limits (:limits conn)
        eff-now (long (or now-ms (:now-ms conn) 0))]
    (case type
      :start-session
      (let [p-bytes (max 0 (long (or proof-bytes 0)))
            u-bytes (max 0 (long (or unsealed-bytes 0)))
            slots (long (get-in conn [:datalog :active-slots] 0))
            anon-slots (long (get-in conn [:datalog :anon-active-slots] 0))
            used-p (long (get-in conn [:datalog :used-proof-bytes] 0))
            used-u (long (get-in conn [:datalog :used-unsealed-bytes] 0))
            has-fairness? (or (some? principal-key)
                              (some? principal-kind)
                              (some? verified-sender)
                              (some? trusted-socket-addr))
            derived (when has-fairness?
                      (if (and principal-key principal-kind)
                        {:principal-key (str principal-key) :principal-kind principal-kind}
                        (derive-principal-key {:verified-sender verified-sender
                                               :trusted-socket-addr trusted-socket-addr
                                               :hmac-salt hmac-salt})))
            pkey (:principal-key derived)
            pkind (:principal-kind derived)
            pruned-cds (prune-cooldowns (get-in conn [:datalog :cooldowns]) eff-now (:max-tracked-cooldowns limits))
            cd-until (when pkey (get pruned-cds pkey))
            cooldown-active? (and (some? cd-until) (< eff-now (long cd-until)))
            max-conc (long (:max-concurrent-sessions limits))
            reserved-auth (long (min max-conc (long (or (:reserved-authenticated-sessions limits) 12))))
            anon-budget (max 0 (- max-conc reserved-auth))
            p-cnt (if pkey (long (get-in conn [:datalog :principal-counts pkey] 0)) 0)
            p-limit (if (= :anon pkind)
                      (long (or (:max-sessions-per-anon limits) 1))
                      (long (or (:max-sessions-per-principal limits) 2)))]
        (cond
          (or (not (schema/non-blank-string? session-id))
              (contains? (get-in conn [:datalog :in-flight]) session-id))
          (conn-diag conn :invalid-datalog-session-id {:session-id session-id})

          cooldown-active?
          (conn-diag (assoc-in conn [:datalog :cooldowns] pruned-cds)
                     :datalog-principal-cooldown
                     {:session-id session-id :principal-key pkey :cooldown-until-ms cd-until})

          (and (= :anon pkind) (>= anon-slots anon-budget))
          (conn-diag conn :datalog-anon-budget-exhausted
                     {:session-id session-id :anon-active-slots anon-slots :anon-budget anon-budget})

          (and has-fairness? (>= p-cnt p-limit))
          (conn-diag conn :datalog-principal-session-limit
                     {:session-id session-id :principal-key pkey :principal-kind pkind :principal-active p-cnt :limit p-limit})

          (or (>= slots max-conc)
              (> p-bytes (long (:max-proof-bytes limits)))
              (> (+ used-p p-bytes) (long (:global-max-proof-bytes limits)))
              (> u-bytes (long (:max-unsealed-bytes limits)))
              (> (+ used-u u-bytes) (long (:global-max-unsealed-bytes limits))))
          (conn-diag conn :datalog-session-cap-exceeded
                     {:session-id session-id :active-slots slots :used-proof-bytes used-p :used-unsealed-bytes used-u})

          :else
          [(-> conn
               (assoc :now-ms eff-now)
               (assoc-in [:datalog :cooldowns] pruned-cds)
               (update :next-id (fnil inc 1))
               (assoc-in [:datalog :in-flight session-id]
                         (cond-> {:session-id session-id
                                  :status :running
                                  :generation cur-gen
                                  :cancelled? false
                                  :started-ms eff-now
                                  :proof-bytes p-bytes
                                  :unsealed-bytes u-bytes}
                           pkey (assoc :principal-key pkey)
                           pkind (assoc :principal-kind pkind)))
               (update-in [:datalog :active-slots] (fnil inc 0))
               (update-in [:datalog :used-proof-bytes] (fnil + 0) p-bytes)
               (update-in [:datalog :used-unsealed-bytes] (fnil + 0) u-bytes)
               (cond-> (= :anon pkind)
                 (update-in [:datalog :anon-active-slots] (fnil inc 0)))
               (cond-> pkey
                 (update-in [:datalog :principal-counts pkey] (fnil inc 0))))
           []]))

      :bump-generation
      (let [next-gen (inc cur-gen)
            in-flight (get-in conn [:datalog :in-flight])
            [next-in-flight cancel-fx]
            (reduce-kv
             (fn [[m fx] sid s]
               (if (= :running (:status s))
                 [(assoc m sid (assoc s :status :reaping :cancelled? true :reap-started-ms eff-now :wedged-reported? false))
                  (conj fx {:fx/type :fx/exec
                            :op :cancel-datalog-session
                            :session-id sid
                            :generation next-gen})]
                 [(assoc m sid s) fx]))
             [{} []]
             in-flight)]
        [(-> conn
             (assoc :generation next-gen :now-ms eff-now)
             (assoc-in [:datalog :in-flight] next-in-flight))
         cancel-fx])

      :logical-tick
      (if (or (not (integer? generation)) (not= (long generation) cur-gen))
        (conn-diag conn :stale-logical-tick-ignored {:event-generation generation :expected-generation cur-gen})
        (let [max-reap (long (:max-reap-ms limits))
              conn1 (assoc conn :now-ms eff-now)
              wedged (keep (fn [[sid s]]
                             (when (and (= :reaping (:status s))
                                        (not (:wedged-reported? s))
                                        (>= (- eff-now (long (or (:reap-started-ms s) eff-now))) max-reap))
                               {:sid sid :elapsed-ms (- eff-now (long (or (:reap-started-ms s) eff-now)))}))
                           (get-in conn1 [:datalog :in-flight]))]
          (reduce
           (fn [[c fx] {:keys [sid elapsed-ms]}]
             (let [[c' fx'] (conn-diag (assoc-in c [:datalog :in-flight sid :wedged-reported?] true)
                                       :datalog-reaper-wedged
                                       {:session-id sid :elapsed-ms elapsed-ms})]
               [c' (into fx fx')]))
           [conn1 []]
           wedged)))

      :datalog-worker-halted
      (if (contains? (get-in conn [:datalog :in-flight]) session-id)
        [(release-session conn session-id) []]
        (conn-diag conn :stale-datalog-worker-callback-ignored {:session-id session-id}))

      :datalog-worker-callback
      (let [s (get-in conn [:datalog :in-flight session-id])]
        (if (or (nil? s)
                (not= :running (:status s))
                (not (integer? generation))
                (not= (long generation) (:generation s)))
          (conn-diag conn :stale-datalog-worker-callback-ignored {:session-id session-id :event-generation generation})
          [conn []]))

      :datalog-settle
      (let [s (get-in conn [:datalog :in-flight session-id])]
        (if (or (nil? s)
                (not= :running (:status s))
                (not (integer? generation))
                (not= (long generation) (:generation s)))
          (conn-diag conn :stale-datalog-settle-ignored {:session-id session-id :event-generation generation})
          [(release-session conn session-id) []]))

      :cancel-failed
      (conn-diag conn :datalog-cancel-failed {:session-id session-id :reason (:reason event)})

      :eval-timeout
      (let [s (get-in conn [:datalog :in-flight session-id])]
        (if (or (nil? s)
                (not= :running (:status s))
                (not (integer? generation))
                (not= (long generation) (:generation s)))
          (conn-diag conn :stale-datalog-worker-callback-ignored {:session-id session-id :event-generation generation})
          (let [pkey (:principal-key s)
                cd-ms (long (or (:eval-timeout-cooldown-ms event) (:eval-timeout-cooldown-ms limits 15000)))
                charged (long (or (:charged-ech event) 0))
                actual-fuel (:actual-fuel-used event)
                c-rel (release-session conn session-id)
                c-cd (if (and pkey (pos? cd-ms))
                       (let [pruned (prune-cooldowns (get-in c-rel [:datalog :cooldowns]) eff-now (:max-tracked-cooldowns limits))]
                         (assoc-in c-rel [:datalog :cooldowns] (assoc pruned pkey (+ eff-now cd-ms))))
                       c-rel)]
            (conn-diag c-cd
                       :rpc-eval-timeout
                       (cond-> {:session-id session-id :charged-ech charged}
                         (some? actual-fuel) (assoc :actual-fuel-used (long actual-fuel)))))))

      (conn-diag conn :unknown-datalog-event {:event-type type}))))

;; =============================================================================
;; 5. Shared Pure Mode B Server Admission, Scan, Metering, & Proof Bundler (`W2.2`)
;; =============================================================================

(defn run-mode-b-server-query
  "Pure shared server executor for live `:datalog-query` RPC endpoints (`W2.2`, `BIP-050`):
   1. Blocks validators cleanly (`:validator-forbidden-capability`, status `403`).
   2. Enforces `defense/evaluate-request` on verified pubkey or trusted socket addr (ignoring forwarded headers).
   3. Admits bounded session via `(transition conn :start-session)` (`2` auth / `1` anon hashed key, `>= 12/16` auth slots).
   4. Executes measured `init-scan-cursor` + `scan-step` (`abort-at-256` unpaid, metered fuel on paid `> 256`).
   5. Settles slot & evicts ephemeral anon key, packaging `{:tuples :basis :proofs :chain-state-qc :fuel-used :scanned}`."
  [conn-st defense-st {:keys [node-role verified-sender trusted-socket-addr query datoms
                              proofs-by-cid basis chain-state-qc paid? voucher-balance
                              now-ms now-ms-fn hmac-salt limits on-eval-timeout? ech-cost-opts
                              require-paid?]}]
  (let [eff-conn (if (and (map? conn-st) (map? (:datalog conn-st)) (map? (:limits conn-st)))
                   conn-st
                   (init-datalog-conn {:limits (or limits default-datalog-limits)}))
        eff-def (if (map? defense-st) defense-st (defense/init-defense-state))
        cur-now (long (or now-ms (:now-ms eff-conn) 0))
        role-chk (validate-capability-mount (or node-role :relay) :protocol/datalog)]
    (if-not (:ok? role-chk)
      {:ok? false
       :status 403
       :error :validator-forbidden-capability
       :conn-state eff-conn
       :defense-state eff-def
       :effects (:effects role-chk)
       :charged-ech 0}
      (let [{:keys [principal-kind principal-key]}
            (derive-principal-key {:verified-sender verified-sender
                                   :trusted-socket-addr trusted-socket-addr
                                   :hmac-salt hmac-salt})
            missing-ip? (and (= :anon principal-kind)
                             (not (schema/non-blank-string? trusted-socket-addr)))
            [def1 def-dec def-effs]
            (if missing-ip?
              [(update-in eff-def [:diagnostics :missing-trusted-socket-addr] (fnil inc 0)) nil nil]
              (defense/evaluate-request
               eff-def
               {:source-id (if (= :authenticated principal-kind)
                             verified-sender
                             (str/trim (str trusted-socket-addr)))
                :traffic-class (if (= :authenticated principal-kind)
                                 :authenticated-peer
                                 :unauthenticated-ingress)
                :authenticated? (= :authenticated principal-kind)
                :route "/rpc/datalog-query"
                :now-ms cur-now}))]
        (cond
          missing-ip?
          {:ok? false
           :status 400
           :error :missing-trusted-socket-addr
           :conn-state eff-conn
           :defense-state def1
           :effects [{:fx/type :fx/diagnose
                      :code :missing-trusted-socket-addr
                      :phase :mode-b-admission
                      :generation (long (:generation eff-conn 1))
                      :last-error :missing-trusted-socket-addr}]
           :charged-ech 0}

          (contains? #{:ban :drop :throttle} (:action def-dec))
          {:ok? false
           :status 429
           :error :rate-limited
           :conn-state eff-conn
           :defense-state def1
           :effects def-effs
           :charged-ech 0}

          (nil? query)
          {:ok? false
           :status 400
           :error :missing-datalog-query
           :conn-state eff-conn
           :defense-state def1
           :effects def-effs
           :charged-ech 0}

          (and (true? require-paid?) (not paid?))
          (let [[c-rej fx-rej] (conn-diag eff-conn
                                          :storage-voucher-insufficient
                                          {:phase :mode-b-admission
                                           :generation (long (:generation eff-conn 1))})]
            {:ok? false
             :status 402
             :error :storage-voucher-insufficient
             :conn-state c-rej
             :defense-state def1
             :effects (into (vec def-effs) fx-rej)
             :charged-ech 0})

          :else
          (let [sid (str "dl-" (long (:next-id eff-conn 1)) "-" cur-now)
                eff-gen (long (:generation eff-conn 1))
                [c-start fx-start] (transition eff-conn
                                               {:type :start-session
                                                :session-id sid
                                                :principal-key principal-key
                                                :principal-kind principal-kind
                                                :proof-bytes 0
                                                :unsealed-bytes 0
                                                :now-ms cur-now})]
            (if-let [rej (first (filter #(= :fx/diagnose (:fx/type %)) fx-start))]
              {:ok? false
               :status 429
               :error (:code rej)
               :conn-state c-start
               :defense-state def1
               :effects (into def-effs fx-start)
               :charged-ech 0}
              (let [cur0 (init-scan-cursor (or datoms [])
                                           (if (map? query) query {})
                                           (:limits c-start)
                                           {:paid? (boolean paid?)})]
                (if-not (:ok? cur0)
                  (let [[c-set fx-set] (transition c-start {:type :datalog-settle :session-id sid :generation eff-gen :now-ms cur-now})]
                    {:ok? false
                     :status 400
                     :error (:error cur0)
                     :conn-state c-set
                     :defense-state def1
                     :effects (into def-effs fx-set)
                     :charged-ech 0})
                  (let [max-eval-ms (long (or (get-in c-start [:limits :max-eval-ms]) 5000))
                        t0-ms (when (fn? now-ms-fn) (long (now-ms-fn)))
                        scan-out (loop [c cur0]
                                   (if (and t0-ms
                                            (> (- (long (now-ms-fn)) t0-ms) max-eval-ms))
                                     {:ok? false :timed-out? true :fuel-used (long (or (:fuel-used c) 0)) :scanned (long (or (:scanned c) 0))}
                                     (let [[tag payload] (scan-step c)]
                                       (if (= :more tag) (recur payload) payload))))
                        timed-out? (or (true? on-eval-timeout?)
                                       (true? (:timed-out? scan-out))
                                       (and t0-ms
                                            (> (- (long (now-ms-fn)) t0-ms) max-eval-ms)))
                        fuel-used (long (or (:fuel-used scan-out) 0))
                        scanned (long (or (:scanned scan-out) fuel-used))
                        cost (if (true? paid?)
                               (datalog-scan-ech-cost fuel-used ech-cost-opts)
                               0)]
                    (cond
                      timed-out?
                      (let [[c-to fx-to] (transition c-start {:type :eval-timeout
                                                              :session-id sid
                                                              :generation eff-gen
                                                              :now-ms cur-now
                                                              :actual-fuel-used fuel-used
                                                              :charged-ech cost})]
                        {:ok? false
                         :status 504
                         :error :rpc-eval-timeout
                         :fuel-used fuel-used
                         :scanned scanned
                         :charged-ech cost
                         :conn-state c-to
                         :defense-state def1
                         :effects (into def-effs fx-to)})

                      (not (:ok? scan-out))
                      (let [[c-set fx-set] (transition c-start {:type :datalog-settle :session-id sid :generation eff-gen :now-ms cur-now})]
                        {:ok? false
                         :status 402
                         :error (or (:error scan-out) :datalog-fuel-exceeded)
                         :fuel-used fuel-used
                         :scanned scanned
                         :charged-ech 0
                         :conn-state c-set
                         :defense-state def1
                         :effects (into def-effs fx-set)})

                      (and (true? paid?)
                           (pos? cost)
                           (some? voucher-balance)
                           (< (long voucher-balance) cost))
                      (let [[c-set fx-set] (transition c-start {:type :datalog-settle :session-id sid :generation eff-gen :now-ms cur-now})]
                        {:ok? false
                         :status 402
                         :error :storage-voucher-insufficient
                         :fuel-used fuel-used
                         :scanned scanned
                         :charged-ech 0
                         :conn-state c-set
                         :defense-state def1
                         :effects (into def-effs fx-set)})

                      :else
                      (let [[c-set fx-set] (transition c-start {:type :datalog-settle :session-id sid :generation eff-gen :now-ms cur-now})
                            matched (vec (or (:tuples scan-out) []))
                            used-cids (set (keep :source-cid matched))
                            sel-proofs (reduce-kv
                                        (fn [acc cid p]
                                          (if (contains? used-cids cid) (assoc acc cid p) acc))
                                        {}
                                        (or proofs-by-cid {}))]
                        {:ok? true
                         :status 200
                         :fuel-used fuel-used
                         :scanned scanned
                         :charged-ech cost
                         :data (cond-> {:tuples matched
                                        :fuel-used fuel-used
                                        :scanned scanned}
                                 basis (assoc :basis basis)
                                 (seq sel-proofs) (assoc :proofs sel-proofs)
                                 (map? chain-state-qc) (assoc :chain-state-qc chain-state-qc))
                         :conn-state c-set
                         :defense-state def1
                         :effects (into def-effs fx-set)}))))))))))))

(defn stamp-shell-trust-context
  "Pure Axiom 2673 L1 helper: merges `base-ctx` and unconditionally overwrites all
   security-sensitive trust inputs (`:devnet?`, `:policy`, `:chain-snapshot`, `:archival-keyboxes`,
   `:subnet-policy`, `:trusted-root-anchors`, `:validator-anchors`, `:max-entitlement-epoch-span`,
   `:chain-state-qc`) from authoritative `shell-derived` values."
  [base-ctx shell-derived]
  (let [trust-keys [:devnet? :policy :chain-snapshot :archival-keyboxes
                    :subnet-policy :trusted-root-anchors :validator-anchors
                    :max-entitlement-epoch-span :chain-state-qc]
        base (if (map? base-ctx) base-ctx {})
        sh (if (map? shell-derived) shell-derived {})]
    (reduce (fn [acc k]
              (if (contains? sh k)
                (assoc acc k (get sh k))
                acc))
            base
            trust-keys)))

(defn parse-datalog-rpc-query
  "Pure Sans-IO Mode B / legacy Datalog RPC query parser & shape validator.
   Rejects nil/blank strings (`:missing-datalog-query`), malformed EDN, trailing tokens
   after a single form (e.g. `\"NOT_A_VALID_QUERY(\"`), and any non-map/non-vector value
   (symbols, numbers, keywords, lists, booleans) with `{:ok? false :error :invalid-datalog-query}`
   so untrusted wire queries can never crash `dq/q` (`is not ISeqable`)."
  [raw-q]
  (cond
    (or (nil? raw-q) (and (string? raw-q) (str/blank? raw-q)))
    {:ok? false :error :missing-datalog-query}

    (string? raw-q)
    (try
      (let [forms (edn/read-string (str "[" raw-q "\n]"))]
        (if (and (vector? forms) (= 1 (count forms)))
          (let [q (first forms)]
            (if (or (map? q) (vector? q))
              {:ok? true :q q}
              {:ok? false :error :invalid-datalog-query}))
          {:ok? false :error :invalid-datalog-query}))
      (catch #?(:clj Exception :cljs :default) _
        {:ok? false :error :invalid-datalog-query}))

    (or (map? raw-q) (vector? raw-q))
    {:ok? true :q raw-q}

    :else
    {:ok? false :error :invalid-datalog-query}))
