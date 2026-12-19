(ns bitecho.cap.datalog
  "BIP-050 Wave 1a: Pure 0-atom Sans-IO `.cljc` Mode B Verifier, Snapshot-Pinned
   Cooperative Stepper, Deterministic Fuel Metering, and Single-Reducer Ephemeral
   Session Lifecycle (`SC-1`, `SC-3`, `SC-5`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Zero edits to `state_machine.cljc` or `streamlet/core.cljc` (`100% KEEP-NATIVE`).
   - All `:fx/diagnose` rejections carry `:phase`, `:generation`, `:last-error`, `:dropped`."
  (:require [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def default-datalog-limits
  "Canonical resource & anti-DoS bounds (`BIP-050 §3.1`).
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
   :max-rebootstrap-per-peer-window 4
   :rebootstrap-window-ms 60000
   :max-advisory-clock-skew-ms 600000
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
  "Validates a candidate `limits` map against `hard-limit-ceilings` fail-closed."
  [limits]
  (if-not (map? limits)
    {:ok? false :error :invalid-datalog-limits}
    (let [violated (reduce-kv
                    (fn [acc k ceil]
                      (let [v (get limits k)]
                        (cond
                          (not (and (integer? v) (pos? v)))
                          (conj acc {:key k :value v :ceiling ceil :reason :invalid-value})

                          (> v ceil)
                          (conj acc {:key k :value v :ceiling ceil :reason :exceeds-ceiling})

                          :else acc)))
                    []
                    hard-limit-ceilings)]
      (if (seq violated)
        {:ok? false :error :datalog-limit-ceiling-exceeded :violations violated}
        {:ok? true :limits limits}))))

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
  "Domain-separated signing tuple for validator `:chain-state-qc` freshness checks."
  [qc-epoch]
  ["bitecho-chain-state-qc-v1" (long qc-epoch)])

(defn- normalize-hex [s]
  (when (string? s) (str/lower-case (str/trim s))))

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
       (= (count committee) (count (set (map #(normalize-hex (:pubkey %)) committee))))
       (= (count committee) (count (set (map :operator committee))))))

(defn- count-valid-sigs
  [sigs allowed-pubkeys tuple]
  (let [allowed (set (keep normalize-hex allowed-pubkeys))]
    (count
     (reduce
      (fn [seen {:keys [pubkey sig]}]
        (let [pk (normalize-hex pubkey)]
          (if (and (contains? allowed pk)
                   (not (contains? seen pk))
                   (some? sig)
                   (crypto/verify-canonical pk tuple sig))
            (conj seen pk)
            seen)))
      #{}
      sigs))))

(defn- resolve-active-validator-committee
  "Starts from `C_0` (`:genesis-validator-committee`) and verifies any rotated
   `:committee-chain` descriptors via `circle/verify-validator-set-descriptor`."
  [anchors committee-chain root-ctx]
  (let [c0 (vec (keep normalize-hex (:genesis-validator-committee anchors)))]
    (if (empty? committee-chain)
      {:ok? true :committee c0}
      (reduce
       (fn [acc desc]
         (if-not (:ok? acc)
           (reduced acc)
           (let [res (circle/verify-validator-set-descriptor desc (or root-ctx {}))]
             (if (:ok? res)
               {:ok? true :committee (vec (keep normalize-hex (:committee res)))}
               {:ok? false :error :chain-state-quorum-epoch-missing :detail (:code res)}))))
       {:ok? true :committee c0}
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

(defn- tuples-match-query?
  [tuples query]
  (let [preds (or (:where query) [])]
    (and (sequential? tuples)
         (every? (fn [t] (every? #(match-predicate? t %) preds)) tuples))))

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
   1. Immutable `:trusted-root-anchors` digest & non-commercial 3-witness committee check
   2. Pinned `:trusted-witness-committee` (never proof-supplied signers -> `:untrusted-witness-committee`)
   3. Rolling-upgrade-safe `bitecho-subnet-merkle-witness-v1` `>= 2-of-3` witness signature
   4. Pointer `:pointer/subnet`, optional `:principal-proof` check, `SHA-256(blob) == target`, & `data/verify-merkle-proof`
   5. Validator-only `:chain-state-qc` `>= 2/3` quorum (chained via `circle/verify-validator-set-descriptor`)
   6. Two-sided `[qc-epoch - max-staleness, qc-epoch + max-future-drift]` witness epoch window
   7. Durable `(leader-term, seq, release-generation)` replay floor + equal-head matching-CID idempotency vs `:remote-pointer-equivocation`
   8. Local pure re-evaluation of query `:where` predicates (`:mode-b-proof-invalid`)."
  [query response {:keys [trusted-root-anchors expected-trust-root-digest chain-state-qc
                          committee-chain root-ctx mode-b-floors release-generation
                          generation local-clock-ms limits active-sessions used-proof-bytes
                          pointer-verify-fn]
                   :or {generation 1 limits default-datalog-limits active-sessions 0 used-proof-bytes 0}}]
  (let [eff-limits (merge default-datalog-limits limits)
        proofs (:proofs response)
        tuples (:tuples response)
        basis (:basis response)
        subnet-id (str (or (:subnet-id query) (:subnet-id basis)))
        proof-bytes (estimate-proofs-bytes proofs)
        floors (or mode-b-floors {:known-head-floors {} :pointer-floor 0 :release-generation (or release-generation 1)})
        persisted-gen (long (or (:release-generation floors) 0))
        active-gen (long (or release-generation (:release-generation trusted-root-anchors) 0))]
    (cond
      ;; Pre-parse DoS / session / proof-byte bounds
      (or (> proof-bytes (:max-proof-bytes eff-limits))
          (> (+ (long used-proof-bytes) proof-bytes) (:global-max-proof-bytes eff-limits))
          (>= (long active-sessions) (:max-concurrent-sessions eff-limits)))
      (mode-b-fail :datalog-session-cap-exceeded :mode-b-verify generation {:proof-bytes proof-bytes})

      ;; Invariant 1: Trust-root presence, digest match, and 3 independent non-commercial witnesses
      (or (not (map? trusted-root-anchors))
          (not (valid-witness-committee? (:trusted-witness-committee trusted-root-anchors)))
          (and (some? expected-trust-root-digest)
               (not= (normalize-hex expected-trust-root-digest)
                     (trust-root-digest trusted-root-anchors))))
      (mode-b-fail :trusted-root-manifest-unavailable :mode-b-verify generation {})

      ;; Invariant 7a: Release-generation floor monotonicity
      (> persisted-gen active-gen)
      (mode-b-fail :mode-b-floor-release-generation-mismatch :mode-b-verify generation
                   {:persisted-generation persisted-gen :active-generation active-gen})

      ;; Invariant 5: Validator-only :chain-state-qc >= 2/3 quorum
      (or (not (map? chain-state-qc))
          (not= :validator (:source chain-state-qc))
          (not (integer? (:epoch chain-state-qc))))
      (mode-b-fail :chain-state-quorum-epoch-missing :mode-b-verify generation {:source (:source chain-state-qc)})

      :else
      (let [comm-res (resolve-active-validator-committee trusted-root-anchors committee-chain root-ctx)]
        (if-not (:ok? comm-res)
          (mode-b-fail :chain-state-quorum-epoch-missing :mode-b-verify generation {:detail (:detail comm-res)})
          (let [val-comm (:committee comm-res)
                qc-epoch (long (:epoch chain-state-qc))
                req-qc (max 1 (long (Math/ceil (* (/ 2.0 3.0) (count val-comm)))))
                valid-qc (count-valid-sigs (:signatures chain-state-qc) val-comm (chain-state-qc-signing-tuple qc-epoch))]
            (if (< valid-qc req-qc)
              (mode-b-fail :chain-state-quorum-epoch-missing :mode-b-verify generation
                           {:valid-qc valid-qc :required-qc req-qc})
              ;; Verify every proof entry in :proofs
              (let [pinned-witnesses (mapv :pubkey (:trusted-witness-committee trusted-root-anchors))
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
                               w-root (normalize-hex (:merkle-root wb))
                               w-sigs (:signatures qp)
                               valid-w-sigs (when (and (integer? w-ep) (string? w-root))
                                              (count-valid-sigs w-sigs pinned-witnesses
                                                                (witness-signing-tuple subnet-id w-ep w-root)))
                               blob-sha (when (schema/byte-buffer-like? blob)
                                          (str/lower-case (crypto/sha256-hex blob)))
                               ptr-target (normalize-hex (:pointer/target ptr))
                               ptr-path (str (:pointer/path ptr))
                               ptr-key [subnet-id ptr-path]
                               prev-head (get-in acc [:floors :known-head-floors ptr-key])
                               cur-term (long (or (:pointer/leader-term ptr) 0))
                               cur-seq (long (or (:pointer/seq ptr) 0))
                               prev-term (long (or (:leader-term prev-head) 0))
                               prev-seq (long (or (:seq prev-head) 0))
                               prev-cid (normalize-hex (:pointer-cid prev-head))
                               in-cid (normalize-hex (or (:pointer/cid ptr) ptr-target (str source-cid)))
                               mp-res (when (and (map? mp) (string? w-root))
                                        (data/verify-merkle-proof mp w-root))
                               skew-ms (when (and (integer? local-clock-ms) (integer? (:pointer/timestamp ptr)))
                                         (abs (- (long local-clock-ms) (long (:pointer/timestamp ptr)))))]
                           (cond
                             ;; Invariant 2 & 3: Pinned witness committee >= 2-of-3 over rolling-upgrade-safe tuple
                             (or (not (integer? w-ep)) (not (string? w-root)) (< (long (or valid-w-sigs 0)) 2))
                             (mode-b-fail :untrusted-witness-committee :mode-b-verify generation
                                          {:valid-witness-sigs valid-w-sigs})

                             ;; Invariant 6: Two-sided witness epoch window
                             (> w-ep (+ qc-epoch max-future))
                             (mode-b-fail :mode-b-future-witness-epoch-rejected :mode-b-verify generation
                                          {:witness-epoch w-ep :qc-epoch qc-epoch :max-future-drift max-future})

                             (or (< w-ep (- qc-epoch max-stale))
                                 (< w-ep floor-ep))
                             (mode-b-fail :mode-b-stale-checkpoint :mode-b-verify generation
                                          {:witness-epoch w-ep :qc-epoch qc-epoch :floor-epoch floor-ep})

                             ;; Invariant 4: Pointer subnet, principal-proof, blob hash, and Merkle inclusion
                             (or (not (map? ptr))
                                 (not= (str (:pointer/subnet ptr)) subnet-id)
                                 (not= blob-sha ptr-target)
                                 (not (:ok? mp-res))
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
                                   info-fx (if (and skew-ms (> skew-ms max-skew))
                                             (conj (:info-fx acc)
                                                   {:fx/type :fx/diagnose
                                                    :severity :info
                                                    :code :local-clock-skew-detected
                                                    :skew-ms skew-ms})
                                             (:info-fx acc))]
                               {:ok? true :floors next-floors :info-fx info-fx})))))
                     {:ok? true :floors floors :info-fx []}
                     proofs)]
                (cond
                  (not (:ok? proof-check))
                  proof-check

                  (or (empty? proofs) (not (tuples-match-query? tuples query)))
                  (mode-b-fail :mode-b-proof-invalid :mode-b-verify generation {:reason :predicate-mismatch})

                  :else
                  {:ok? true
                   :tuples (vec tuples)
                   :mode-b-floors (:floors proof-check)
                   :effects (:info-fx proof-check)})))))))))

;; =============================================================================
;; 3. Snapshot-Pinned Cooperative Stepper & Deterministic Fuel Metering
;; =============================================================================

(defn init-scan-cursor
  "Pins an immutable snapshot of `datoms` at step `0` (`BIP-050 §3.1.3`).
   Rejects snapshots exceeding `:max-datoms` fail-closed with `:datalog-index-cap-exceeded`."
  [datoms query limits]
  (let [eff-limits (merge default-datalog-limits limits)
        snap (vec datoms)
        n (count snap)
        max-d (long (:max-datoms eff-limits))]
    (if (> n max-d)
      {:ok? false
       :error :datalog-index-cap-exceeded
       :datom-count n
       :max-datoms max-d}
      (let [budget (if (integer? (:fuel-budget query))
                     (max 0 (long (:fuel-budget query)))
                     (long (:max-public-scan-tuples eff-limits)))]
        {:ok? true
         :snapshot snap
         :offset 0
         :total n
         :chunk-size (max 1 (long (:scan-chunk-tuples eff-limits)))
         :query (or query {})
         :fuel-budget budget
         :fuel-used 0
         :matched []}))))

(defn scan-step
  "Pure cooperative scan stepper: evaluates up to `:chunk-size` tuples from the
   immutable `:snapshot`, returning `[:more next-cursor]` or `[:done result]`.
   Fuel (`:fuel-used`) is strictly deterministic (`tuples-scanned`) across JVM,
   Node `:fast`, and Node CLJS `:advanced`."
  [cursor]
  (if-not (:ok? cursor)
    [:done cursor]
    (let [{:keys [snapshot offset total chunk-size query fuel-budget fuel-used matched]} cursor
          end (min total (+ offset chunk-size))
          slice-count (- end offset)
          next-fuel (+ fuel-used slice-count)]
      (if (> next-fuel fuel-budget)
        [:done {:ok? false
                :error :datalog-fuel-exceeded
                :fuel-used fuel-used
                :fuel-budget fuel-budget}]
        (let [preds (or (:where query) [])
              new-matches (loop [i offset acc (transient matched)]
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

;; =============================================================================
;; 4. Single-Reducer Ephemeral Session Lifecycle (`(transition conn event)`)
;; =============================================================================

(defn init-datalog-conn
  "Initializes ephemeral generation-tagged Datalog session state (`<= 1` atom invariant).
   MUST NEVER be persisted to `state.fressian` or IndexedDB."
  ([] (init-datalog-conn {}))
  ([{:keys [generation now-ms limits]
     :or {generation 1 now-ms 0 limits default-datalog-limits}}]
   {:phase :open
    :generation (long generation)
    :now-ms (long now-ms)
    :next-id 1
    :limits (merge default-datalog-limits limits)
    :datalog {:in-flight {}
              :active-slots 0
              :used-proof-bytes 0
              :used-unsealed-bytes 0}
    :diagnostics {:dropped 0
                  :last-error nil
                  :causes {}}}))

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

(defn- release-session
  [conn sid]
  (if-let [s (get-in conn [:datalog :in-flight sid])]
    (-> conn
        (update-in [:datalog :in-flight] dissoc sid)
        (update-in [:datalog :active-slots] #(max 0 (dec (long %))))
        (update-in [:datalog :used-proof-bytes] #(max 0 (- (long %) (long (:proof-bytes s 0)))))
        (update-in [:datalog :used-unsealed-bytes] #(max 0 (- (long %) (long (:unsealed-bytes s 0))))))
    conn))

(defn transition
  "Pure single-authority generation-tagged lifecycle reducer (`(transition conn event) -> [conn' effects]`).
   - `:start-session`: enforces `:max-concurrent-sessions`, `:global-max-proof-bytes`, `:global-max-unsealed-bytes`.
   - `:bump-generation`: increments `:generation`, transitions all `:running` sessions to `:reaping`,
     emits `:fx/cancel-datalog-session`, and keeps RAM/slot reservations pinned until `:datalog-worker-halted`.
   - `:logical-tick`: rejects stale `:generation < cur-gen` (`:stale-logical-tick-ignored`), and emits
     `:datalog-reaper-wedged` for any `:reaping` session past `:max-reap-ms` while keeping reservations pinned.
   - `:datalog-worker-halted`: releases RAM & slot reservations for `sid`.
   - `:datalog-worker-callback` / `:datalog-settle`: rejects stale generation or non-running session.
   - `:eval-timeout`: releases session and emits `:rpc-eval-timeout` with `:charged-ech 0` (`0` voucher debit)."
  [conn {:keys [type session-id generation proof-bytes unsealed-bytes now-ms] :as event}]
  (let [cur-gen (long (:generation conn))
        limits (:limits conn)
        eff-now (long (or now-ms (:now-ms conn) 0))]
    (case type
      :start-session
      (let [p-bytes (max 0 (long (or proof-bytes 0)))
            u-bytes (max 0 (long (or unsealed-bytes 0)))
            slots (long (get-in conn [:datalog :active-slots] 0))
            used-p (long (get-in conn [:datalog :used-proof-bytes] 0))
            used-u (long (get-in conn [:datalog :used-unsealed-bytes] 0))]
        (cond
          (or (not (schema/non-blank-string? session-id))
              (contains? (get-in conn [:datalog :in-flight]) session-id))
          (conn-diag conn :invalid-datalog-session-id {:session-id session-id})

          (or (>= slots (long (:max-concurrent-sessions limits)))
              (> p-bytes (long (:max-proof-bytes limits)))
              (> (+ used-p p-bytes) (long (:global-max-proof-bytes limits)))
              (> u-bytes (long (:max-unsealed-bytes limits)))
              (> (+ used-u u-bytes) (long (:global-max-unsealed-bytes limits))))
          (conn-diag conn :datalog-session-cap-exceeded
                     {:session-id session-id :active-slots slots :used-proof-bytes used-p :used-unsealed-bytes used-u})

          :else
          [(-> conn
               (assoc :now-ms eff-now)
               (update :next-id (fnil inc 1))
               (assoc-in [:datalog :in-flight session-id]
                         {:session-id session-id
                          :status :running
                          :generation cur-gen
                          :cancelled? false
                          :started-ms eff-now
                          :proof-bytes p-bytes
                          :unsealed-bytes u-bytes})
               (update-in [:datalog :active-slots] (fnil inc 0))
               (update-in [:datalog :used-proof-bytes] (fnil + 0) p-bytes)
               (update-in [:datalog :used-unsealed-bytes] (fnil + 0) u-bytes))
           []]))

      :bump-generation
      (let [next-gen (inc cur-gen)
            in-flight (get-in conn [:datalog :in-flight])
            [next-in-flight cancel-fx]
            (reduce-kv
             (fn [[m fx] sid s]
               (if (= :running (:status s))
                 [(assoc m sid (assoc s :status :reaping :cancelled? true :reap-started-ms eff-now))
                  (conj fx {:fx/type :fx/cancel-datalog-session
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
      (if (or (not (integer? generation)) (< (long generation) cur-gen))
        (conn-diag conn :stale-logical-tick-ignored {:event-generation generation})
        (let [max-reap (long (:max-reap-ms limits))
              conn1 (assoc conn :now-ms eff-now)
              wedged (keep (fn [[sid s]]
                             (when (and (= :reaping (:status s))
                                        (>= (- eff-now (long (or (:reap-started-ms s) eff-now))) max-reap))
                               {:sid sid :elapsed-ms (- eff-now (long (or (:reap-started-ms s) eff-now)))}))
                           (get-in conn1 [:datalog :in-flight]))]
          (reduce
           (fn [[c fx] {:keys [sid elapsed-ms]}]
             (let [[c' fx'] (conn-diag c :datalog-reaper-wedged {:session-id sid :elapsed-ms elapsed-ms})]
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
        (if (or (nil? s) (not= :running (:status s)))
          (conn-diag conn :stale-datalog-worker-callback-ignored {:session-id session-id})
          (conn-diag (release-session conn session-id)
                     :rpc-eval-timeout
                     {:session-id session-id :charged-ech 0})))

      (conn-diag conn :unknown-datalog-event {:event-type type}))))
