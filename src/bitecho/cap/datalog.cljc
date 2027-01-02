(ns bitecho.cap.datalog
  "Unified Pure 0-Atom Sans-IO `.cljc` Mechanical `(Pointer, EDN Blob) -> EAV Datalog`
   Projector (`schema/entity-catalog`), Derived `clj-datalog` Read Index, Unified Entity
   Envelopes (`bitecho/entity-envelope-v1`), and Mode B Verifier / Cooperative Stepper
   (`BIP-034`, `BIP-050`, `BIP-082-W3a`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness, 0 `bitecho.plugin.*` requires.
   - Hard secrets boundary: never transacts private keys, session crypto secrets, or group keys.
   - All `:fx/diagnose` rejections carry counted diagnostic metadata."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.pointer :as core-record]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.set :as set]
            [clojure.string :as str]
            [datalog.btree :as btree]
            [datalog.compare :as cmp]
            [datalog.index :as idx]
            [datalog.query :as dq]))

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
                 ep-eff (when (:ok? res) (schema/long0 (:epoch-effective res)))
                 prev-eff (schema/long0 (:last-effective acc))]
             (cond
               (not (:ok? res))
               {:ok? false :error :chain-state-quorum-epoch-missing :detail (schema/kget res :error :code)}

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
                     :generation (schema/long0 generation)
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
          max-days (schema/long0 (:max-days sunset) 90)
          max-epochs (schema/long0 (:max-epochs sunset) 100000)]
      (cond
        (and (not (true? wave1b-descriptor-active?))
             (or (and (integer? elapsed-days-since-pin) (>= (long elapsed-days-since-pin) max-days))
                 (and (integer? elapsed-epochs-since-pin) (>= (long elapsed-epochs-since-pin) max-epochs))))
        {:ok? false :error :mode-b-witness-pin-sunset-expired}

        (canonical-anchors? anchors)
        (let [res (principal/verify-trusted-root-manifest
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
             :release-generation (schema/long0 (:release-generation anchors) 1)}))))))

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
            floor-res (principal/check-floor-release-generation floors active-gen {:lkg-recovery? false})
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
                    req-qc (max 1 (long (platform/ceil (* (/ 2.0 3.0) (count val-comm)))))
                    valid-qc (schema/long0 (:verified-count (principal/verify-threshold val-comm qc-tuple (:signatures chain-state-qc) req-qc
                                                                                        {:rotation-registry (:rotation-registry root-ctx)})))]
                (if (< valid-qc req-qc)
                  (mode-b-fail :chain-state-quorum-epoch-missing :mode-b-verify generation
                               {:valid-qc valid-qc :required-qc req-qc :network-uri net-uri})
                  (let [wchain-res (when has-w1b-chain?
                                     (principal/verify-committee-descriptor-chain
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
                            interval-epochs (schema/long0 (:witness-anchor-interval-epochs eff-limits) 64)
                            max-stale (long (:max-checkpoint-staleness-epochs eff-limits))
                            max-future (long (:max-future-drift-epochs eff-limits))
                            floor-ep (schema/long0 (:pointer-floor floors))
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
                                                       (let [cad (principal/check-witness-cadence (:buckets acc) subnet-id w-ep w-root interval-epochs)]
                                                         (if-not (:ok? cad)
                                                           cad
                                                           (let [vres (principal/verify-witness-batch-quorum
                                                                       subnet-id w-ep w-root w-sigs active-desc
                                                                       {:require-pqc-identity? require-pqc-identity?
                                                                        :dsa-provider dsa-provider})]
                                                             (if (:ok? vres)
                                                               (assoc vres :buckets (:buckets cad))
                                                               vres))))
                                                       (let [cnt (schema/long0 (:verified-count (principal/verify-threshold
                                                                                                 pinned-witnesses
                                                                                                 (witness-signing-tuple subnet-id w-ep w-root)
                                                                                                 w-sigs
                                                                                                 2
                                                                                                 {:rotation-registry (:rotation-registry root-ctx)})))]
                                                         (if (>= cnt 2)
                                                           {:ok? true :buckets (:buckets acc)}
                                                           {:ok? false :error :untrusted-witness-committee :valid-witness-sigs cnt}))))
                                       blob-sha (when (schema/byte-buffer-like? blob)
                                                  (str/lower-case (crypto/sha256-hex blob)))
                                       blob-decoded (when (schema/byte-buffer-like? blob)
                                                      (let [r (fressian/decode-wire-bounded blob :large)]
                                                        (if (:ok? r) (:value r) ::decode-failed)))
                                       ptr-target (schema/normalize-hex (:pointer/target ptr))
                                       ptr-path (str (:pointer/path ptr))
                                       ptr-key [subnet-id ptr-path]
                                       prev-head (get-in acc [:floors :known-head-floors ptr-key])
                                       cur-term (schema/long0 (:pointer/leader-term ptr))
                                       cur-seq (schema/long0 (:pointer/seq ptr))
                                       prev-term (schema/long0 (:leader-term prev-head))
                                       prev-seq (schema/long0 (:seq prev-head))
                                       prev-cid (schema/normalize-hex (:pointer-cid prev-head))
                                       in-cid (schema/normalize-hex (or (:pointer/cid ptr) ptr-target (str source-cid)))
                                       src-key (schema/normalize-hex (str source-cid))
                                       mp-res (when (and (map? mp) (string? w-root))
                                                (core-record/verify-merkle-proof mp w-root))
                                       mp-ptr-match? (and (:ok? mp-res)
                                                          (map? ptr)
                                                          (= (core-record/canonical-pointer-map ptr)
                                                             (core-record/canonical-pointer-map (:pointer mp))))
                                       ptr-proof (:pointer/proof ptr)
                                       ptr-proof-ok? (and (map? ptr-proof)
                                                          (some? (schema/kget ptr-proof :proof/type :type)))
                                       skew-ms (when (and (integer? local-clock-ms) (integer? (:pointer/timestamp ptr)))
                                                 (platform/abs (- (long local-clock-ms) (long (:pointer/timestamp ptr)))))]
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
   (let [used (max 0 (schema/long0 fuel-used))
         free (max 0 (long (if (some? free-public-tuples) free-public-tuples 256)))
         base (max 0 (schema/long0 ech-base-paid))
         per (max 0 (schema/long0 ech-per-tuple))]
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
                  (update-in [:diagnostics :causes code] schema/inc0))]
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
                      (update-in [:datalog :anon-active-slots] #(max 0 (dec (schema/long0 %))))))]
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
     emits `:fx/host` (`:op :kill :action :cancel-datalog-session`), and keeps RAM/slot reservations pinned until `:datalog-worker-halted`.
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
      (let [p-bytes (max 0 (schema/long0 proof-bytes))
            u-bytes (max 0 (schema/long0 unsealed-bytes))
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
            reserved-auth (long (min max-conc (schema/long0 (:reserved-authenticated-sessions limits) 12)))
            anon-budget (max 0 (- max-conc reserved-auth))
            p-cnt (if pkey (long (get-in conn [:datalog :principal-counts pkey] 0)) 0)
            p-limit (if (= :anon pkind)
                      (schema/long0 (:max-sessions-per-anon limits) 1)
                      (schema/long0 (:max-sessions-per-principal limits) 2))]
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
               (update-in [:datalog :active-slots] schema/inc0)
               (update-in [:datalog :used-proof-bytes] (fnil + 0) p-bytes)
               (update-in [:datalog :used-unsealed-bytes] (fnil + 0) u-bytes)
               (cond-> (= :anon pkind)
                 (update-in [:datalog :anon-active-slots] schema/inc0))
               (cond-> pkey
                 (update-in [:datalog :principal-counts pkey] schema/inc0)))
           []]))

      :bump-generation
      (let [next-gen (inc cur-gen)
            in-flight (get-in conn [:datalog :in-flight])
            [next-in-flight cancel-fx]
            (reduce-kv
             (fn [[m fx] sid s]
               (if (= :running (:status s))
                 [(assoc m sid (assoc s :status :reaping :cancelled? true :reap-started-ms eff-now :wedged-reported? false))
                  (conj fx {:fx/type :fx/host
                            :op :kill
                            :action :cancel-datalog-session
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
                                        (>= (- eff-now (schema/long0 (:reap-started-ms s) eff-now)) max-reap))
                               {:sid sid :elapsed-ms (- eff-now (schema/long0 (:reap-started-ms s) eff-now))}))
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
                charged (schema/long0 (:charged-ech event))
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
                              require-paid? evaluate-defense-fn]}]
  (let [eff-conn (if (and (map? conn-st) (map? (:datalog conn-st)) (map? (:limits conn-st)))
                   conn-st
                   (init-datalog-conn {:limits (or limits default-datalog-limits)}))
        eff-def (if (map? defense-st) defense-st {:diagnostics {}})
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
            (cond
              missing-ip?
              [(update-in eff-def [:diagnostics :missing-trusted-socket-addr] schema/inc0) nil nil]

              (fn? evaluate-defense-fn)
              (evaluate-defense-fn
               eff-def
               {:source-id (if (= :authenticated principal-kind)
                             verified-sender
                             (str/trim (str trusted-socket-addr)))
                :traffic-class (if (= :authenticated principal-kind)
                                 :authenticated-peer
                                 :unauthenticated-ingress)
                :authenticated? (= :authenticated principal-kind)
                :route "/rpc/datalog-query"
                :now-ms cur-now})

              :else
              [eff-def {:action :allow} []])]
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
                  (let [max-eval-ms (schema/long0 (get-in c-start [:limits :max-eval-ms]) 5000)
                        t0-ms (when (fn? now-ms-fn) (long (now-ms-fn)))
                        scan-out (loop [c cur0]
                                   (if (and t0-ms
                                            (> (- (long (now-ms-fn)) t0-ms) max-eval-ms))
                                     {:ok? false :timed-out? true :fuel-used (schema/long0 (:fuel-used c)) :scanned (schema/long0 (:scanned c))}
                                     (let [[tag payload] (scan-step c)]
                                       (if (= :more tag) (recur payload) payload))))
                        timed-out? (or (true? on-eval-timeout?)
                                       (true? (:timed-out? scan-out))
                                       (and t0-ms
                                            (> (- (long (now-ms-fn)) t0-ms) max-eval-ms)))
                        fuel-used (schema/long0 (:fuel-used scan-out))
                        scanned (schema/long0 (:scanned scan-out) fuel-used)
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
      (let [forms (fressian/read-edn-bounded (str "[" raw-q "\n]"))]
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

;; =============================================================================
;; 6. Derived `clj-datalog` Read Index & Mechanical `schema/entity-catalog` Projector
;; =============================================================================

(def entity-datalog-schema
  "Derived in-memory `clj-datalog` cardinality-many schema for `bitecho/entity-envelope-v1`."
  {:entity/tag {:db/cardinality :db.cardinality/many}
   :entity/ref {:db/cardinality :db.cardinality/many}
   :entity/ref-target {:db/cardinality :db.cardinality/many}})

(def ^:private catalog-many-attrs
  (into {}
        (for [[_ {:keys [attrs]}] schema/entity-catalog
              [k spec] attrs
              :when (and (vector? spec) (= :set (first spec)))]
          [k {:db/cardinality :db.cardinality/many}])))

(def read-index-schema
  "Normalized scalar + cardinality-many schema for derived `clj-datalog` read indexes
   and mechanical `schema/entity-catalog` entity projections."
  (-> (into {} (map (fn [k] [k {:db/cardinality :db.cardinality/one}]))
            [:pointer/key :pointer/subnet :pointer/path :pointer/kind :pointer/authority
             :pointer/target-cid :pointer/cid :pointer/seq :pointer/tombstoned? :pointer/mode
             :pointer/anchor-cid :pointer/chain-depth :schema/entity
             :capability/key :capability/id :capability/type :capability/provider
             :capability/subnet :capability/path :capability/price-echo :capability/burn-floor
             :capability/seq :capability/target-cid :capability/blob-cid :capability/verified?
             :subnet/id
             :contact/petname :contact/pubkey :contact/advisory-twin? :contact/tombstoned?
             :contact/notes :rolodex-subnet/id :rolodex-session/id
             :bounty/key :bounty/id :bounty/subnet :bounty/status :bounty/amount
             :bounty/creator :bounty/escrowed?
             :bip/key :bip/id :bip/subnet :bip/status :bip/author :bip/title
             :dir/uri :dir/domain :dir/nickname :dir/pubkey :dir/issued-epoch :dir/expires-epoch
             :session/id :session/peer :session/state :session/subnet
             :cap/key :cap/subnet-id :cap/kind :cap/scope :cap/price-ech :cap/revoked?
             :cap/expires-epoch :cap/expires-at-ms :agent/pubkey :agent/id
             :telemetry/key :telemetry/node-id :telemetry/subnet :telemetry/kind
             :telemetry/snapshot-cid :telemetry/epoch :telemetry/finalized-epoch
             :telemetry/head-epoch :telemetry/day-utc :telemetry/window :telemetry/cause
             :telemetry/started-ms :telemetry/ended-ms :telemetry/duration-ms
             :telemetry/first-sample-ms :telemetry/last-sample-ms :telemetry/observed-ms
             :telemetry/stall-ms :telemetry/deploy-ms :telemetry/crash-ms
             :telemetry/stall-count :telemetry/max-stall-ms :telemetry/uptime-ms
             :telemetry/lag-p99-ms :telemetry/rss-bytes :telemetry/version
             :telemetry/bundle-sha256])
      (merge entity-datalog-schema catalog-many-attrs)
      (assoc :contact/allowed-action {:db/cardinality :db.cardinality/many})))

(defn- norm-lower [x] (when-let [s (schema/norm-str x)] (schema/lower-trim s)))

(defn- norm-cap-type [raw-type]
  (when (some? raw-type)
    (if (keyword? raw-type) (subs (str raw-type) 1) (str/replace (str raw-type) #"^:+" ""))))

(defn- norm-kind [kind] (if (keyword? kind) kind :generic))

(defn- pair-eid [tag a b] [tag [(or (schema/norm-str a) "") (or (schema/norm-str b) "")]])

(defn- next-tx [ri]
  (let [n (inc (schema/long0 (:tx-counter ri)))]
    [(assoc ri :tx-counter n) [:read-index n]]))

(defn- entity->map [db e]
  (let [datoms (btree/range-slice (:eavt db)
                                  [e nil nil nil]
                                  [e cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                  idx/compare-eavt)]
    (when (seq datoms)
      (reduce (fn [m [_ a v _]] (assoc m a v)) {} datoms))))

(def ^:private source-ref-keys
  [:record-table :pointers :artifact-pointers :artifact-tombstones :storage-pointers
   :capabilities :capability-blobs :blobs :subscribed-subnets
   :petnames :petname-meta :directory-cache :governance :bounty-escrows :cells :sessions])

(defn source-refs-fresh?
  "Returns true iff `ri`'s recorded `:source-refs` match all canonical persistent map identities on `state`."
  [ri state]
  (boolean
   (when-let [refs (when (map? ri) (:source-refs ri))]
     (every? #(identical? (get refs %) (get state %)) source-ref-keys))))

(defn- pointer-tombstone? [ptr]
  (boolean (and (map? ptr)
                (or (:pointer/tombstone? ptr)
                    (and (nil? (:pointer/target ptr))
                         (nil? (:pointer/target-cid ptr)))))))

(defn init-read-index
  "Creates an empty derived BIP-034 / BIP-082 read index."
  []
  {:db (idx/init-db {:schema read-index-schema})
   :tx-counter 0
   :capability-meta {}
   :source-refs nil})

(defn with-source-refs
  "Associates canonical persistent map references from `state` onto `read-index` for O(1) freshness."
  [ri state]
  (assoc ri :source-refs (into {} (map (fn [k] [k (get state k)])) source-ref-keys)))

(defn- catalog-attr->datoms [eid blob-edn [attr _type]]
  (let [v (get blob-edn attr)]
    (cond
      (nil? v) []
      (set? v) (mapv (fn [item] [:db/add eid attr item]) (sort cmp/compare-values v))
      :else [[:db/add eid attr v]])))

(defn project-entity-datoms
  "Mechanical `(Pointer, EDN Blob) -> EAV Datalog` projector using `schema/entity-catalog` (Blueprint §3b).
   - `nil` `blob-edn` (Pointer tombstone) returns `[[:db/retractEntity eid]]`.
   - Returns `nil` when `:schema/entity` is absent from `schema/entity-catalog` or when
     `schema/find-forbidden-persist-keys` finds any forbidden secret key in `blob-edn`."
  [pointer blob-edn]
  (let [sub (or (schema/norm-str (schema/kget pointer :subnet :pointer/subnet)) "")
        path (or (schema/norm-str (schema/kget pointer :path :pointer/path)) "")
        auth (norm-lower (schema/kget pointer :authority :pointer/authority))
        seq-n (schema/long0 (schema/kget pointer :seq :pointer/seq))
        cid (schema/norm-str (schema/kget pointer :target-cid :pointer/target :pointer/target-cid :target))
        eid [:catalog/entity [sub path]]
        entity (when (map? blob-edn) (:schema/entity blob-edn))
        spec (when entity (get schema/entity-catalog entity))]
    (cond
      (nil? blob-edn)
      [[:db/retractEntity eid]]

      (or (nil? spec) (seq (schema/find-forbidden-persist-keys blob-edn)))
      nil

      :else
      (let [base (cond-> [[:db/add eid :pointer/subnet sub]
                          [:db/add eid :pointer/path path]
                          [:db/add eid :pointer/seq seq-n]
                          [:db/add eid :schema/entity entity]]
                   (some? auth) (conj [:db/add eid :pointer/authority auth])
                   (some? cid) (conj [:db/add eid :pointer/cid cid]))
            attr-specs (concat (:attrs spec) (map (fn [r] [r :ref]) (:refs spec)))]
        (into base (mapcat #(catalog-attr->datoms eid blob-edn %) attr-specs))))))

(defn upsert-catalog-entity
  "Monotonically applies `(project-entity-datoms pointer blob-edn)` into derived `read-index` `ri`
   with `:pointer/seq` rollback fencing (including across tombstones), symmetric retraction, and `0` secret leaks."
  [ri pointer blob-edn]
  (let [ri0 (or ri (init-read-index))
        sub (or (schema/norm-str (schema/kget pointer :subnet :pointer/subnet)) "")
        path (or (schema/norm-str (schema/kget pointer :path :pointer/path)) "")
        k [sub path]
        seq-n (schema/long0 (schema/kget pointer :seq :pointer/seq))
        eid [:catalog/entity k]
        prev-seq (or (get-in ri0 [:catalog-seqs k])
                     (when-let [existing (entity->map (:db ri0) eid)]
                       (schema/long0 (:pointer/seq existing))))
        datoms (project-entity-datoms pointer blob-edn)]
    (if (or (nil? datoms) (and (some? prev-seq) (< seq-n (long prev-seq))))
      ri0
      (let [[ri1 tx] (next-tx ri0)
            db1 (idx/retract-entity (:db ri1) eid)
            db2 (reduce (fn [d [op e a v]]
                          (if (= :db/add op) (:db (idx/assert-datom d e a v tx)) d))
                        db1
                        datoms)]
        (-> ri1
            (assoc :db db2)
            (assoc-in [:catalog-seqs k] seq-n))))))

(defn- pointer-attrs [subnet path kind ptr tombstoned?]
  (let [sub-s (or (schema/norm-str subnet) "")
        path-s (or (schema/norm-str path) "")
        auth-s (norm-lower (:pointer/authority ptr))
        cid-s (when-not tombstoned? (schema/norm-str (schema/kget ptr :pointer/target :pointer/target-cid)))
        mode (:pointer/mode ptr)
        anchor-cid (schema/norm-str (:pointer/anchor-cid ptr))
        chain-depth (:pointer/chain-depth ptr)]
    (cond-> {:pointer/key [sub-s path-s]
             :pointer/subnet sub-s
             :pointer/path path-s
             :pointer/kind (norm-kind kind)
             :pointer/seq (schema/long0 (:pointer/seq ptr))
             :pointer/tombstoned? (boolean tombstoned?)}
      (some? auth-s) (assoc :pointer/authority auth-s)
      (some? cid-s) (assoc :pointer/target-cid cid-s)
      (and (not tombstoned?) (or (keyword? mode) (string? mode))) (assoc :pointer/mode mode)
      (and (not tombstoned?) (some? anchor-cid)) (assoc :pointer/anchor-cid anchor-cid)
      (and (not tombstoned?) (number? chain-depth)) (assoc :pointer/chain-depth (long chain-depth)))))

(defn- retract-cross-subnet-cap-for-path [db ri sub-s path-s]
  (if-let [xeid (get-in ri [:capability-meta [sub-s path-s] :cross-eid])]
    (idx/retract-entity db xeid)
    db))

(defn tombstone-pointer
  "Atomically retracts any prior live datoms for `[subnet path]` and asserts a tombstoned pointer record,
   revoking any capability record (legacy and cross-subnet) at `[subnet path]`."
  [ri subnet path kind ptr]
  (let [ri0 (or ri (init-read-index))
        sub-s (or (schema/norm-str subnet) "")
        path-s (or (schema/norm-str path) "")
        p-eid (pair-eid :pointer/key sub-s path-s)
        c-eid (pair-eid :capability/key sub-s path-s)
        [ri1 tx] (next-tx ri0)
        db1 (-> (:db ri1)
                (idx/retract-entity p-eid)
                (idx/retract-entity c-eid)
                (retract-cross-subnet-cap-for-path ri0 sub-s path-s))
        db2 (:db (idx/transact-map db1 p-eid (pointer-attrs sub-s path-s kind ptr true) tx))]
    (-> ri1 (assoc :db db2) (update :capability-meta dissoc [sub-s path-s]))))

(defn upsert-pointer
  "Atomically retracts any prior datoms for `[subnet path]` and asserts normalized pointer datoms."
  [ri subnet path kind ptr]
  (if (pointer-tombstone? ptr)
    (tombstone-pointer ri subnet path kind ptr)
    (let [ri0 (or ri (init-read-index))
          eid (pair-eid :pointer/key subnet path)
          [ri1 tx] (next-tx ri0)
          db1 (idx/retract-entity (:db ri1) eid)
          db2 (:db (idx/transact-map db1 eid (pointer-attrs subnet path kind ptr false) tx))]
      (assoc ri1 :db db2))))

(defn revoke-capability
  "Atomically retracts all capability (legacy and cross-subnet) and pointer datoms for `[subnet path]`."
  [ri subnet path]
  (let [ri0 (or ri (init-read-index))
        sub-s (or (schema/norm-str subnet) "")
        path-s (or (schema/norm-str path) "")
        db1 (-> (:db ri0)
                (idx/retract-entity (pair-eid :capability/key sub-s path-s))
                (idx/retract-entity (pair-eid :pointer/key sub-s path-s))
                (retract-cross-subnet-cap-for-path ri0 sub-s path-s))]
    (-> ri0 (assoc :db db1) (update :capability-meta dissoc [sub-s path-s]))))

(declare project-cross-subnet-capability
         normalize-bounty-scope
         normalize-bounty-cap-type
         upsert-bounty-from-capability)

(defn upsert-capability
  "Verifies a capability descriptor ONCE on ingest via `storage/unpack-capability-descriptor`,
   atomically retracts prior datoms for `[subnet path]`, and asserts normalized scalar datoms."
  ([ri subnet path ptr blob]
   (upsert-capability ri subnet path ptr blob nil))
  ([ri subnet path ptr blob now-ms]
   (let [ri0 (or ri (init-read-index))
         sub-s (or (schema/norm-str subnet) "")
         path-s (or (schema/norm-str path) "")
         p-eid (pair-eid :pointer/key sub-s path-s)
         c-eid (pair-eid :capability/key sub-s path-s)
         blob-cid (schema/norm-str (schema/kget ptr :pointer/target :pointer/target-cid))
         verified (if (and (map? ptr) (map? blob))
                    (core-record/verify-capability-descriptor (cond-> {:blob blob :pointer ptr :min-expected-seq 0 :expected-path path-s}
                                                                (integer? now-ms) (assoc :now-ms now-ms)))
                    {:ok? false :error :missing-capability-blob})]
     (if-not (:ok? verified)
       (revoke-capability ri0 sub-s path-s)
       (let [desc (:capability verified)
             cap-sub (or (schema/norm-str (:capability/subnet desc)) sub-s)
             cap-id (or (schema/norm-str (:capability/id desc)) "")
             cap-type (or (norm-cap-type (:capability/type desc)) "")
             provider (or (norm-lower (:capability/provider desc)) (norm-lower (:pointer/authority ptr)) "")
             price (schema/long0 (:capability/price-echo desc))
             burn (schema/long0 (:capability/burn-floor desc))
             seq-n (long (or (:pointer/seq ptr) (:seq verified) 0))
             target-cid (schema/norm-str (:capability/target-cid desc))
             [ri1 tx] (next-tx ri0)
             db1 (-> (:db ri1) (idx/retract-entity c-eid) (idx/retract-entity p-eid))
             cap-attrs (cond-> {:capability/key [sub-s path-s] :capability/id cap-id :capability/type cap-type
                                :capability/provider provider :capability/subnet cap-sub :capability/path path-s
                                :capability/price-echo price :capability/burn-floor burn
                                :capability/seq seq-n :capability/verified? true}
                         (some? blob-cid) (assoc :capability/blob-cid blob-cid)
                         (some? target-cid) (assoc :capability/target-cid target-cid))
             db2 (:db (idx/transact-map db1 c-eid cap-attrs tx))
             db3 (:db (idx/transact-map db2 p-eid (pointer-attrs sub-s path-s :capability ptr false) tx))
             ri2 (-> ri1
                     (assoc :db db3)
                     (assoc-in [:capability-meta [sub-s path-s]]
                               {:metadata (:capability/metadata desc) :capability desc
                                :cid (or (:cid verified) blob-cid) :seq seq-n}))
             meta-map (when (map? (:capability/metadata desc)) (:capability/metadata desc))
             raw-scope (let [s (cond
                                 (and meta-map (contains? meta-map :cap/scope)) (:cap/scope meta-map)
                                 (and meta-map (contains? meta-map "cap/scope")) (get meta-map "cap/scope")
                                 (and meta-map (contains? meta-map :scope)) (:scope meta-map)
                                 (and meta-map (contains? meta-map "scope")) (get meta-map "scope")
                                 :else :subnet-only)]
                         (if (or (= s :global) (= s "global")) :public s))
             raw-exp-ep (when meta-map (schema/kget meta-map :cap/expires-epoch "cap/expires-epoch" :expires-epoch "expires-epoch"))
             raw-exp (when meta-map (schema/kget meta-map :cap/expires-at-ms "cap/expires-at-ms" :expires-at-ms "expires-at-ms"))
             raw-rev (boolean (when meta-map (schema/kget meta-map :cap/revoked? "cap/revoked?" :revoked? "revoked")))
             raw-agent-id (or (when meta-map (schema/kget meta-map :agent/id "agent/id" :agent-id "agent-id"))
                              (when-not (str/blank? cap-id) cap-id)
                              provider)
             proj-res (project-cross-subnet-capability
                       ri2
                       (cond-> {:cap/subnet-id cap-sub :agent/pubkey provider :agent/id raw-agent-id
                                :cap/kind (:capability/type desc) :cap/scope raw-scope
                                :cap/price-ech price :cap/seq seq-n :cap/revoked? raw-rev}
                         (some? blob-cid) (assoc :cap/blob-cid blob-cid)
                         (some? raw-exp-ep) (assoc :cap/expires-epoch raw-exp-ep)
                         (some? raw-exp) (assoc :cap/expires-at-ms raw-exp)))
             ri3 (if (:ok? proj-res)
                   (assoc-in (:ri proj-res) [:capability-meta [sub-s path-s] :cross-eid] (:eid proj-res))
                   (update ri2 :projection-diagnostics (fnil into []) (:diagnostics proj-res)))]
         (if (and (= :governance/bounty (:capability/type desc)) (not raw-rev) (map? meta-map))
           (upsert-bounty-from-capability ri3 cap-sub desc meta-map provider price seq-n)
           ri3))))))

(defn query-subscribed-subnets
  "Returns sorted vector of subscribed subnet IDs from the derived read index."
  [ri]
  (let [db (:db (or ri (init-read-index)))
        rows (btree/range-slice (:aevt db)
                                [:subnet/id nil nil nil]
                                [:subnet/id cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                idx/compare-aevt)]
    (->> rows (map #(nth % 2)) (sort cmp/compare-values) vec)))

(defn sync-subscribed-subnets
  "Monotonically synchronizes `:subnet/id` entities to match `subnets`."
  [ri subnets]
  (let [ri0 (or ri (init-read-index))
        desired (into #{} (keep schema/norm-str) (or subnets #{}))
        current (set (query-subscribed-subnets ri0))
        to-remove (set/difference current desired)
        to-add (set/difference desired current)]
    (if (and (empty? to-remove) (empty? to-add))
      ri0
      (let [[ri1 tx] (next-tx ri0)
            db1 (reduce (fn [d sub] (idx/retract-entity d [:subnet/id sub])) (:db ri1) to-remove)
            db2 (reduce (fn [d sub] (:db (idx/transact-map d [:subnet/id sub] {:subnet/id sub} tx))) db1 to-add)]
        (assoc ri1 :db db2)))))

(defn- infer-pointer-kind [path]
  (let [p (or (schema/norm-str path) "")]
    (cond
      (str/starts-with? p "storage/") :storage
      (or (str/starts-with? p "capability/") (str/includes? p "/capability/")) :capability
      (str/starts-with? p "dns/") :dns
      (str/starts-with? p "dir/") :dir
      :else :generic)))

(declare upsert-contact upsert-bounty upsert-bip upsert-directory-entry upsert-session-meta hydrate-telemetry-digests)

(defn hydrate-read-index
  "Hydrates a fresh derived `clj-datalog` read index from canonical light-node `state`."
  [state]
  (if-not (map? state)
    (init-read-index)
    (let [ri0 (init-read-index)
          cap-blobs (merge (or (:blobs state) {}) (or (:capability-blobs state) {}))
          ri1 (reduce (fn [ri [[sub path] ptr]]
                        (if (map? ptr) (upsert-pointer ri sub path (infer-pointer-kind path) ptr) ri))
                      ri0
                      (merge (or (get-in state [:data :pointers]) {}) (or (:pointers state) {})))
          art-tombs (core-record/state-all-tombstones state)
          stor-ptrs (or (:storage-pointers state) {})
          cap-ptrs (core-record/state-all-capabilities state)
          ri2 (reduce (fn [ri [[sub path] ptr]]
                        (if (and (map? ptr)
                                 (not (pointer-tombstone? ptr))
                                 (not (contains? art-tombs [sub path]))
                                 (not (contains? stor-ptrs [sub path]))
                                 (not (contains? cap-ptrs [sub path]))
                                 (not (#{:storage :capability} (infer-pointer-kind path))))
                          (upsert-pointer ri sub path :artifact ptr)
                          ri))
                      ri1
                      (or (:artifact-pointers state) {}))
          ri3 (reduce (fn [ri [[sub path] ptr]]
                        (if (map? ptr) (tombstone-pointer ri sub path :artifact ptr) ri))
                      ri2 art-tombs)
          ri4 (reduce (fn [ri [[sub path] ptr]]
                        (if (map? ptr) (upsert-pointer ri sub path :storage ptr) ri))
                      ri3 stor-ptrs)
          ri4b (reduce (fn [ri [[sub path] rec]]
                         (if (map? rec)
                           (let [ptr (core-record/record->pointer rec)
                                 ik (infer-pointer-kind path)
                                 k (if (= :generic ik) :artifact ik)]
                             (if (nil? (:target rec))
                               (tombstone-pointer ri sub path k ptr)
                               (upsert-pointer ri sub path k ptr)))
                           ri))
                       ri4
                       (merge (or (get-in state [:data :record-table :records]) {})
                              (or (:records (core-record/unified-record-table state)) {})))
          ri5 (reduce (fn [ri [[sub path] ptr]]
                        (if (map? ptr)
                          (let [cid (schema/kget ptr :pointer/target :pointer/target-cid)
                                blob (when cid (get cap-blobs cid))
                                ri' (upsert-pointer ri sub path :capability ptr)]
                            (if blob (upsert-capability ri' sub path ptr blob) ri'))
                          ri))
                      ri4b cap-ptrs)
          ri6 (sync-subscribed-subnets ri5 (:subscribed-subnets state))
          pmeta (or (:petname-meta state) {})
          ri7 (reduce (fn [ri [pname pk]]
                        (if (and (some? pname) (some? pk))
                          (let [m (get pmeta pname)]
                            (upsert-contact ri pname (if (map? m) (assoc m :pubkey pk) {:pubkey pk})))
                          ri))
                      ri6 (or (:petnames state) {}))
          reduce-m (fn [ri m f] (reduce (fn [r [k e]] (if (and (some? k) (map? e)) (f r k e) r)) ri (or m {})))
          split-k (fn [k e fk] (if (and (vector? k) (= 2 (count k))) k [(or (:subnet e) (:subnet-id e) (get e fk) "global") k]))
          ri8 (reduce-m ri7 (:directory-cache state) upsert-directory-entry)
          ri9 (reduce-m ri8 (get-in state [:governance :bounties])
                        (fn [ri k entry]
                          (let [[sub bid] (split-k k entry :bounty/subnet)
                                esc? (if (contains? entry :escrowed?)
                                       (boolean (:escrowed? entry))
                                       (boolean
                                        (or (get (:bounty-escrows state) [sub bid])
                                            (get (:bounty-escrows state) bid)
                                            (some #(and (= :bounty-escrow (:origin-kind %)) (= :live (:status %))
                                                        (#{(str [sub bid]) (str bid)} (:origin-id %)))
                                                  (vals (or (:cells state) (get-in state [:cell-shadow :cells])))))))]
                            (upsert-bounty ri sub bid (assoc entry :escrowed? esc?)))))
          ri10 (reduce-m ri9 (get-in state [:governance :bips])
                         (fn [ri k entry]
                           (let [[sub bid] (split-k k entry :bip/subnet)]
                             (upsert-bip ri sub bid entry))))
          ri11 (reduce-m ri10 (:sessions state) upsert-session-meta)]
      (with-source-refs ri11 state))))

(defn ensure-read-index
  "Returns a guaranteed-fresh derived `:read-index` for `state`."
  [state]
  (let [ri (:read-index state)]
    (if (and (map? ri) (source-refs-fresh? ri state))
      ri
      (let [rebuilt (hydrate-read-index state)
            prev-facts (when (map? ri) (vals (:telemetry-facts ri)))]
        (if (seq prev-facts)
          (-> rebuilt (hydrate-telemetry-digests prev-facts) (with-source-refs state))
          rebuilt)))))

(defn db->mode-b-datoms
  "Materializes live EAVT datoms from `db` into Mode B scan records `{:source-cid ... a v}`."
  ([db] (db->mode-b-datoms db nil))
  ([db max-datoms]
   (if-not (and (map? db) (some? (:eavt db)))
     []
     (let [entries (btree/range-slice (:eavt db)
                                      [nil nil nil nil]
                                      [cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                      idx/compare-eavt)
           bounded (if (and (integer? max-datoms) (pos? (long max-datoms))) (take (long max-datoms) entries) entries)]
       (mapv (fn [[e a v _]] {:source-cid (str e) a v}) bounded)))))

(defn- upsert-entity [ri eid attrs]
  (let [[ri1 tx] (next-tx (or ri (init-read-index)))]
    (assoc ri1 :db (:db (idx/transact-map (idx/retract-entity (:db ri1) eid) eid attrs tx)))))

(defn- query-eids [db avet-pairs fallback-attr]
  (if-let [[attr v] (some (fn [[a v]] (when (some? v) [a v])) avet-pairs)]
    (map #(nth % 2) (idx/avet-lookup db attr v))
    (map #(nth % 1)
         (btree/range-slice (:aevt db)
                            [fallback-attr nil nil nil]
                            [fallback-attr cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                            idx/compare-aevt))))

(defn- assoc-non-blank [m k v]
  (if (and (some? v) (not (str/blank? v))) (assoc m k v) m))

(defn query-pointers
  "Queries derived pointer records via AVET/AEVT indexes."
  [ri {:keys [kind subnet prefix authority include-tombstoned? tombstoned-only?]}]
  (let [db (:db (or ri (init-read-index)))
        sub-filter (when (some? subnet) (schema/norm-str subnet))
        auth-filter (when (some? authority) (norm-lower authority))
        clean-prefix (when (and (some? prefix) (not (str/blank? (str prefix))))
                       (str/replace (str/trim (str prefix)) #"^/+" ""))
        eids (query-eids db [[:pointer/kind (when (some? kind) (norm-kind kind))]
                             [:pointer/subnet sub-filter]
                             [:pointer/authority auth-filter]] :pointer/key)]
    (->> eids
         (keep #(entity->map db %))
         (filter (fn [row]
                   (let [tomb? (boolean (:pointer/tombstoned? row))]
                     (and (or (nil? kind) (= (:pointer/kind row) (norm-kind kind)))
                          (or (nil? sub-filter) (= (:pointer/subnet row) sub-filter))
                          (or (nil? auth-filter) (= (:pointer/authority row) auth-filter))
                          (or (nil? clean-prefix) (str/starts-with? (or (:pointer/path row) "") clean-prefix))
                          (cond tombstoned-only? tomb? include-tombstoned? true :else (not tomb?))))))
         (sort-by (fn [row] [(:pointer/path row) (:pointer/subnet row)]) cmp/compare-values)
         vec)))

(defn query-capabilities
  "Queries verified-once capability records via AVET/AEVT indexes."
  [ri {:keys [subnet capability-type provider max-price-echo max-burn-floor]}]
  (let [db (:db (or ri (init-read-index)))
        meta-map (or (:capability-meta ri) {})
        sub-filter (when (some? subnet) (schema/norm-str subnet))
        type-filter (when (some? capability-type) (norm-cap-type capability-type))
        prov-filter (when (some? provider) (norm-lower provider))
        eids (query-eids db [[:capability/type type-filter]
                             [:capability/provider prov-filter]
                             [:capability/subnet sub-filter]] :capability/key)]
    (->> eids
         (keep (fn [eid]
                 (when-let [row (entity->map db eid)]
                   (when (and (true? (:capability/verified? row))
                              (or (nil? sub-filter) (= (:capability/subnet row) sub-filter))
                              (or (nil? type-filter) (= (:capability/type row) type-filter))
                              (or (nil? prov-filter) (= (:capability/provider row) prov-filter))
                              (or (nil? max-price-echo) (<= (long (:capability/price-echo row)) (long max-price-echo)))
                              (or (nil? max-burn-floor) (<= (long (:capability/burn-floor row)) (long max-burn-floor))))
                     (let [m (get meta-map (:capability/key row))]
                       (assoc row :capability/metadata (:metadata m) :capability/raw (:capability m)))))))
         (sort-by (fn [row] [(:capability/path row) (:capability/subnet row)]) cmp/compare-values)
         vec)))

(defn resolve-capability
  "Resolves a single verified-once capability by exact `[subnet path]` or fallback `(subnet, capability-id)`."
  [ri {:keys [subnet path capability-id provider]}]
  (let [db (:db (or ri (init-read-index)))
        meta-map (or (:capability-meta ri) {})
        sub-s (or (schema/norm-str subnet) "global")
        prov-s (when (some? provider) (norm-lower provider))
        direct (when (and (some? path) (not (str/blank? (str path))))
                 (when-let [row (entity->map db (pair-eid :capability/key sub-s path))]
                   (when (true? (:capability/verified? row)) row)))
        matched (or direct
                    (when (some? capability-id)
                      (some (fn [[_ _ eid _]]
                              (when-let [row (entity->map db eid)]
                                (when (and (true? (:capability/verified? row))
                                           (= (:capability/subnet row) sub-s)
                                           (or (nil? prov-s) (= (:capability/provider row) prov-s)))
                                  row)))
                            (idx/avet-lookup db :capability/id (schema/norm-str capability-id)))))]
    (when matched
      (let [m (get meta-map (:capability/key matched))]
        (assoc matched
               :capability/metadata (:metadata m)
               :capability/raw (:capability m)
               :cid (or (:cid m) (:capability/blob-cid matched)))))))

(defn- contact-entity->map [db eid]
  (let [datoms (btree/range-slice (:eavt db)
                                  [eid nil nil nil]
                                  [eid cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                  idx/compare-eavt)]
    (when (seq datoms)
      (reduce (fn [m [_ a v _]]
                (if (= a :contact/allowed-action)
                  (update m :contact/allowed-actions (fnil conj #{}) v)
                  (assoc m a v)))
              {:contact/allowed-actions #{}}
              datoms))))

(defn retract-contact
  "Monotonically retracts all datoms for `petname`."
  [ri petname]
  (let [ri0 (or ri (init-read-index))
        pname (norm-lower petname)]
    (if (or (nil? pname) (str/blank? pname))
      ri0
      (update ri0 :db idx/retract-entity [:contact/petname pname]))))

(defn upsert-contact
  "Monotonically upserts a contact/petname into the derived AVET index (hard secrets boundary)."
  [ri petname contact-or-pubkey]
  (let [ri0 (or ri (init-read-index))
        pname (norm-lower petname)]
    (if (or (nil? pname) (str/blank? pname))
      ri0
      (let [entry (if (map? contact-or-pubkey) contact-or-pubkey {:pubkey contact-or-pubkey})
            pub (norm-lower (schema/kget entry :pubkey :contact/pubkey))
            twin? (boolean (schema/kget entry :advisory-twin? :contact/advisory-twin?))
            tomb? (boolean (schema/kget entry :tombstoned? :contact/tombstoned?))
            notes (schema/norm-str (schema/kget entry :notes :contact/notes))
            allowed (into #{} (keep #(when (some? %) (keyword %))) (or (:allowed-actions entry) (:contact/allowed-actions entry) #{}))
            revoked (into #{} (keep #(when (some? %) (keyword %))) (or (:revoked-actions entry) (:contact/revoked-actions entry) #{}))
            eff-allowed (if tomb? #{} (set/difference allowed revoked))
            eid [:contact/petname pname]
            [ri1 tx] (next-tx ri0)
            db1 (idx/retract-entity (:db ri1) eid)
            scalar-attrs (-> {:contact/petname pname :contact/advisory-twin? twin? :contact/tombstoned? tomb?}
                             (assoc-non-blank :contact/pubkey pub)
                             (assoc-non-blank :contact/notes notes))
            db2 (:db (idx/transact-map db1 eid scalar-attrs tx))
            db3 (reduce (fn [d act] (:db (idx/assert-datom d eid :contact/allowed-action act tx)))
                        db2 (sort cmp/compare-values eff-allowed))]
        (assoc ri1 :db db3)))))

(defn query-contact-by-petname
  "O(log N) EAVT lookup returning the normalized contact map for `petname`, or nil."
  [ri petname]
  (let [pname (norm-lower petname)]
    (when (and (some? pname) (not (str/blank? pname)))
      (contact-entity->map (:db (or ri (init-read-index))) [:contact/petname pname]))))

(defn revoke-contact-actions
  "Explicitly retracts `newly-revoked-actions` from `petname`."
  [ri petname newly-revoked-actions]
  (let [ri0 (or ri (init-read-index))]
    (if-let [existing (query-contact-by-petname ri0 petname)]
      (upsert-contact ri0 petname
                      {:pubkey (:contact/pubkey existing)
                       :advisory-twin? (:contact/advisory-twin? existing)
                       :tombstoned? (:contact/tombstoned? existing)
                       :notes (:contact/notes existing)
                       :allowed-actions (:contact/allowed-actions existing)
                       :revoked-actions (set newly-revoked-actions)})
      ri0)))

(defn query-petname-by-pubkey
  "O(log N) AVET reverse lookup returning the canonical petname bound to `pubkey`."
  [ri pubkey]
  (let [norm-pk (norm-lower pubkey)]
    (when (and (some? norm-pk) (not (str/blank? norm-pk)))
      (let [db (:db (or ri (init-read-index)))]
        (some (fn [[_ _ eid _]]
                (when-let [row (contact-entity->map db eid)]
                  (when (false? (:contact/tombstoned? row)) (:contact/petname row))))
              (idx/avet-lookup db :contact/pubkey norm-pk))))))

(defn query-contacts
  "Indexed contact query supporting optional `:pubkey`, `:advisory-twin?`, `:allowed-action`, and `:include-tombstoned?`."
  [ri {:keys [pubkey advisory-twin? allowed-action include-tombstoned?]}]
  (let [db (:db (or ri (init-read-index)))
        pub-f (when (some? pubkey) (norm-lower pubkey))
        act-f (when (some? allowed-action) (keyword allowed-action))
        eids (cond
               (some? pub-f) (map #(nth % 2) (idx/avet-lookup db :contact/pubkey pub-f))
               (some? act-f) (map #(nth % 2) (idx/avet-lookup db :contact/allowed-action act-f))
               :else (map #(nth % 1)
                          (btree/range-slice (:aevt db)
                                             [:contact/petname nil nil nil]
                                             [:contact/petname cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                             idx/compare-aevt)))]
    (->> eids distinct
         (keep (fn [eid]
                 (when-let [row (contact-entity->map db eid)]
                   (when (and (or include-tombstoned? (false? (:contact/tombstoned? row)))
                              (or (nil? pub-f) (= (:contact/pubkey row) pub-f))
                              (or (nil? advisory-twin?) (= (:contact/advisory-twin? row) (boolean advisory-twin?)))
                              (or (nil? act-f) (contains? (:contact/allowed-actions row) act-f)))
                     row))))
         (sort-by :contact/petname cmp/compare-values)
         vec)))

(defn retract-bounty
  "Monotonically retracts all datoms for bounty `[subnet bounty-id]`."
  [ri subnet bounty-id]
  (update (or ri (init-read-index)) :db idx/retract-entity (pair-eid :bounty/key subnet bounty-id)))

(defn normalize-bounty-scope
  "Normalizes a bounty discovery scope onto `{:subnet-only :global}`."
  [scope]
  (let [kw (cond
             (keyword? scope) scope
             (schema/non-blank-str? scope) (keyword (str/lower-case (str/replace (str/trim scope) #"^:+" "")))
             :else nil)]
    (case kw (:subnet-only :subnet) :subnet-only :global :global nil)))

(defn normalize-bounty-cap-type
  "Normalizes a capability/bounty type tag to a keyword (supporting namespaced strings)."
  [raw]
  (cond
    (keyword? raw) raw
    (schema/non-blank-str? raw)
    (let [clean (str/replace (str/trim raw) #"^:+" "")
          idx-slash (str/index-of clean "/")]
      (if (and idx-slash (pos? idx-slash) (< (inc idx-slash) (count clean)))
        (keyword (subs clean 0 idx-slash) (subs clean (inc idx-slash)))
        (keyword clean)))
    :else nil))

(defn- bounty-status-rank [st]
  (case st (:settled :released) 3 :locked 2 :open 1 0))

(defn- bounty-scope-allows? [b-scope b-subnet caller-sub subscribed-set]
  (case (or (normalize-bounty-scope b-scope) :subnet-only)
    :global true
    :subnet-only (or (and (some? caller-sub) (= caller-sub b-subnet))
                     (and (set? subscribed-set) (contains? subscribed-set b-subnet)))
    false))

(defn upsert-bounty
  "Atomically retracts prior datoms for `[subnet bounty-id]` and asserts normalized bounty datoms."
  [ri subnet bounty-id entry]
  (let [sub-s (or (schema/norm-str subnet) "global")
        bid-s (or (schema/norm-str bounty-id) "")
        e (or entry {})
        s (or (:status e) (:bounty/status e) :open)
        status (if (keyword? s) s (keyword (str s)))
        cap-type (normalize-bounty-cap-type (schema/kget e :capability-type :bounty/capability-type))
        cap-seq (or (:capability-seq e) (:bounty/capability-seq e) (get-in e [:capability-pointer :pointer/seq]))
        attrs (cond-> (-> {:bounty/key [sub-s bid-s] :bounty/id bid-s :bounty/subnet sub-s
                           :bounty/status status :bounty/amount (long (or (:amount e) (:gross-amount e) (:bounty/amount e) 0))
                           :bounty/escrowed? (boolean (schema/kget e :escrowed? :bounty/escrowed?))
                           :bounty/scope (or (normalize-bounty-scope (schema/kget e :scope :bounty/scope)) :subnet-only)}
                          (assoc-non-blank :bounty/creator (norm-lower (or (:creator e) (:requester e) (:bounty/creator e)))))
                (some? cap-type) (assoc :bounty/capability-type cap-type)
                (integer? cap-seq) (assoc :bounty/capability-seq (long cap-seq)))]
    (upsert-entity ri (pair-eid :bounty/key sub-s bid-s) attrs)))

(defn- upsert-bounty-from-capability [ri subnet desc meta-map provider price seq-n]
  (let [bid (or (schema/norm-str (:bounty-id meta-map))
                (schema/norm-str (get meta-map "bounty-id"))
                (schema/norm-str (:capability/id desc)))]
    (if (or (nil? bid) (str/blank? bid))
      ri
      (let [sub-s (or (schema/norm-str subnet) "global")
            existing (entity->map (:db ri) (pair-eid :bounty/key sub-s bid))
            existing-seq (schema/long0 (:bounty/capability-seq existing))
            new-status (let [s (or (:status meta-map) (get meta-map "status") :locked)]
                         (if (keyword? s) s (keyword (str s))))
            existing-status (:bounty/status existing)]
        (if (or (and (some? existing) (< (long seq-n) existing-seq))
                (and (some? existing-status) (< (bounty-status-rank new-status) (bounty-status-rank existing-status))))
          ri
          (let [eff-scope (or (normalize-bounty-scope (schema/kget meta-map :scope "scope" :bounty/scope "bounty/scope")) :subnet-only)
                cap-type (normalize-bounty-cap-type
                          (schema/kget meta-map :bounty-capability-type "bounty-capability-type" :capability-type "capability-type"))
                esc? (if (contains? meta-map :escrowed?)
                       (boolean (:escrowed? meta-map))
                       (boolean (or (:escrow-id meta-map) (:generalized? meta-map) true)))]
            (upsert-bounty ri sub-s bid
                           (cond-> {:bounty-id bid :subnet-id sub-s :status new-status
                                    :amount (schema/long0 price) :creator provider :escrowed? esc?
                                    :scope eff-scope :capability-seq (long seq-n)}
                             (some? cap-type) (assoc :capability-type cap-type)))))))))

(defn query-bounties
  "Indexed bounty query enforcing the fail-closed cross-subnet privacy lattice."
  [ri {:keys [subnet status creator escrowed? scope capability-type caller-subnet subscribed-subnets cross-subnet?]}]
  (let [db (:db (or ri (init-read-index)))
        sub-f (when (some? subnet) (schema/norm-str subnet))
        st-f (when (some? status) (if (keyword? status) status (keyword (str status))))
        cr-f (when (some? creator) (norm-lower creator))
        scope-f (when (some? scope) (normalize-bounty-scope scope))
        ctype-f (when (some? capability-type) (normalize-bounty-cap-type capability-type))
        caller-sub (some-> caller-subnet schema/norm-str str/trim not-empty)
        sub-set (when (coll? subscribed-subnets)
                  (into #{} (keep #(some-> % schema/norm-str str/trim not-empty)) subscribed-subnets))
        enforce-privacy? (or (true? cross-subnet?) (some? caller-sub) (some? sub-set))]
    (if (and (some? scope) (nil? scope-f))
      []
      (let [eids (query-eids db [[:bounty/status st-f] [:bounty/subnet sub-f] [:bounty/creator cr-f]] :bounty/key)]
        (->> eids distinct
             (keep (fn [eid]
                     (when-let [row (entity->map db eid)]
                       (let [row-scope (or (:bounty/scope row) :subnet-only)]
                         (when (and (or (nil? sub-f) (= (:bounty/subnet row) sub-f))
                                    (or (nil? st-f) (= (:bounty/status row) st-f))
                                    (or (nil? cr-f) (= (:bounty/creator row) cr-f))
                                    (or (nil? escrowed?) (= (:bounty/escrowed? row) (boolean escrowed?)))
                                    (or (nil? scope-f) (= row-scope scope-f))
                                    (or (nil? ctype-f) (= (:bounty/capability-type row) ctype-f))
                                    (or (not enforce-privacy?)
                                        (bounty-scope-allows? row-scope (:bounty/subnet row) caller-sub sub-set)))
                           row)))))
             (sort-by :bounty/key cmp/compare-values)
             vec)))))

(defn upsert-bip
  "Atomically retracts prior datoms for `[subnet bip-id]` and asserts normalized governance BIP attributes."
  [ri subnet bip-id entry]
  (let [sub-s (or (schema/norm-str subnet) "global")
        bid-s (or (schema/norm-str bip-id) "")
        e (or entry {})
        s (or (:status e) (:bip/status e) :draft)
        status (if (keyword? s) s (keyword (str s)))
        attrs (-> {:bip/key [sub-s bid-s] :bip/id bid-s :bip/subnet sub-s :bip/status status}
                  (assoc-non-blank :bip/author (norm-lower (schema/kget e :author :bip/author)))
                  (assoc-non-blank :bip/title (schema/norm-str (schema/kget e :title :bip/title))))]
    (upsert-entity ri (pair-eid :bip/key sub-s bid-s) attrs)))

(defn query-bips
  "Indexed governance BIP query supporting optional `:subnet`, `:status`, `:author`."
  [ri {:keys [subnet status author]}]
  (let [db (:db (or ri (init-read-index)))
        sub-f (when (some? subnet) (schema/norm-str subnet))
        st-f (when (some? status) (if (keyword? status) status (keyword (str status))))
        au-f (when (some? author) (norm-lower author))
        eids (query-eids db [[:bip/status st-f] [:bip/author au-f] [:bip/subnet sub-f]] :bip/key)]
    (->> eids distinct
         (keep (fn [eid]
                 (when-let [row (entity->map db eid)]
                   (when (and (or (nil? sub-f) (= (:bip/subnet row) sub-f))
                              (or (nil? st-f) (= (:bip/status row) st-f))
                              (or (nil? au-f) (= (:bip/author row) au-f)))
                     row))))
         (sort-by :bip/key cmp/compare-values)
         vec)))

(defn upsert-directory-entry
  "Atomically retracts prior datoms for `uri` and asserts normalized directory cache attributes."
  [ri uri entry]
  (let [ri0 (or ri (init-read-index))
        u (norm-lower uri)]
    (if (or (nil? u) (str/blank? u))
      ri0
      (let [e (or entry {})
            issued (schema/kget e :issued-epoch :dir/issued-epoch)
            expires (schema/kget e :expires-epoch :dir/expires-epoch)
            attrs (cond-> (-> {:dir/uri u}
                              (assoc-non-blank :dir/domain (norm-lower (schema/kget e :domain :dir/domain)))
                              (assoc-non-blank :dir/nickname (norm-lower (schema/kget e :nickname :dir/nickname)))
                              (assoc-non-blank :dir/pubkey (norm-lower (schema/kget e :pubkey :dir/pubkey))))
                    (number? issued) (assoc :dir/issued-epoch (long issued))
                    (number? expires) (assoc :dir/expires-epoch (long expires)))]
        (upsert-entity ri0 [:dir/uri u] attrs)))))

(defn query-directory
  "Indexed directory cache query supporting `:domain`, `:prefix`, `:pubkey`, and `:nickname`."
  [ri {:keys [domain prefix pubkey nickname]}]
  (let [db (:db (or ri (init-read-index)))
        dom-f (when (some? domain) (norm-lower domain))
        pub-f (when (some? pubkey) (norm-lower pubkey))
        nick-f (when (some? nickname) (norm-lower nickname))
        pref-f (when (and (some? prefix) (not (str/blank? (str prefix)))) (norm-lower prefix))
        eids (query-eids db [[:dir/pubkey pub-f] [:dir/nickname nick-f] [:dir/domain dom-f]] :dir/uri)]
    (->> eids distinct
         (keep (fn [eid]
                 (when-let [row (entity->map db eid)]
                   (when (and (or (nil? dom-f) (= (:dir/domain row) dom-f))
                              (or (nil? pub-f) (= (:dir/pubkey row) pub-f))
                              (or (nil? nick-f) (= (:dir/nickname row) nick-f))
                              (or (nil? pref-f) (str/starts-with? (or (:dir/nickname row) (:dir/uri row) "") pref-f)))
                     row))))
         (sort-by :dir/uri cmp/compare-values)
         vec)))

(defn upsert-session-meta
  "Metadata-only session projection with a hard secrets boundary."
  [ri session-id entry]
  (let [ri0 (or ri (init-read-index))
        sid (schema/norm-str session-id)]
    (if (or (nil? sid) (str/blank? sid))
      ri0
      (let [e (or entry {})
            st (when-let [raw-s (schema/kget e :state :session/state)]
                 (if (keyword? raw-s) raw-s (keyword (str raw-s))))
            attrs (cond-> (-> {:session/id sid}
                              (assoc-non-blank :session/peer (norm-lower (schema/kget e :peer :session/peer)))
                              (assoc-non-blank :session/subnet (schema/norm-str (or (:subnet-id e) (:subnet e) (:session/subnet e)))))
                    (some? st) (assoc :session/state st))]
        (upsert-entity ri0 [:session/id sid] attrs)))))

(defn query-sessions-meta
  "Indexed metadata-only session query supporting optional `:peer`, `:state`, `:subnet`."
  [ri {:keys [peer state subnet]}]
  (let [db (:db (or ri (init-read-index)))
        peer-f (when (some? peer) (norm-lower peer))
        st-f (when (some? state) (if (keyword? state) state (keyword (str state))))
        sub-f (when (some? subnet) (schema/norm-str subnet))
        eids (query-eids db [[:session/peer peer-f] [:session/state st-f] [:session/subnet sub-f]] :session/id)]
    (->> eids distinct
         (keep (fn [eid]
                 (when-let [row (entity->map db eid)]
                   (when (and (or (nil? peer-f) (= (:session/peer row) peer-f))
                              (or (nil? st-f) (= (:session/state row) st-f))
                              (or (nil? sub-f) (= (:session/subnet row) sub-f)))
                     row))))
         (sort-by :session/id cmp/compare-values)
         vec)))

;; =============================================================================
;; 7. Cross-Subnet Capability Projection, Telemetry SLA Index & Entity Envelopes
;; =============================================================================

(def capability-scope-lattice
  "Ordered privacy scope lattice for cross-subnet capabilities (`:public` > `:subnet-only` > `:scenario-only`)."
  {:scenario-only 1 :subnet-only 2 :public 3})

(defn normalize-capability-scope
  "Normalizes a capability privacy scope onto `{:public :subnet-only :scenario-only}`."
  [scope]
  (let [kw (cond
             (keyword? scope) scope
             (schema/non-blank-str? scope) (keyword (str/lower-case (str/replace (str/trim scope) #"^:+" "")))
             :else nil)]
    (case kw :public :public (:subnet-only :subnet) :subnet-only :scenario-only :scenario-only nil)))

(defn- extract-ri-and-db [ri-or-db]
  (cond
    (nil? ri-or-db) (let [ri (init-read-index)] [ri (:db ri)])
    (and (map? ri-or-db) (map? (:db ri-or-db)) (contains? (:db ri-or-db) :eavt)) [ri-or-db (:db ri-or-db)]
    (and (map? ri-or-db) (contains? ri-or-db :eavt)) [{:db ri-or-db :tx-counter 0 :capability-meta {} :source-refs nil} ri-or-db]
    :else nil))

(defn- tally-diagnostics [diags]
  (reduce (fn [acc d] (update acc (:code d) (fnil + 0) (schema/long0 (:count d) 1))) {} diags))

(defn project-cross-subnet-capability
  "Purely projects a single HIVE-BIP-004 capability record from any subnet into a `datalog.index` DB."
  [ri-or-db cap]
  (let [pair (extract-ri-and-db ri-or-db)]
    (if-not pair
      {:ok? false :error :invalid-db :db nil :ri nil :diagnostics [{:fx/type :fx/diagnose :code :invalid-db :count 1}]}
      (let [[ri0 db0] pair]
        (if-not (map? cap)
          {:ok? false :error :invalid-capability-record :db db0 :ri ri0
           :diagnostics [{:fx/type :fx/diagnose :code :invalid-capability-record :count 1}]}
          (let [raw-scope (if (contains? cap :cap/scope) (:cap/scope cap) (:scope cap))
                scope (normalize-capability-scope raw-scope)
                sub-s (some-> (or (:cap/subnet-id cap) (:subnet-id cap) (:subnet cap)) schema/norm-str str/trim)
                kind (normalize-bounty-cap-type (or (:cap/kind cap) (:kind cap) (:capability/type cap)))
                pub-s (norm-lower (or (:agent/pubkey cap) (:pubkey cap) (:provider cap)))
                agent-id (or (some-> (schema/kget cap :agent/id :id) schema/norm-str str/trim not-empty) pub-s)
                raw-price (if (contains? cap :cap/price-ech) (:cap/price-ech cap) (or (:price-ech cap) (:capability/price-echo cap) 0))
                revoked? (boolean (schema/kget cap :cap/revoked? :revoked?))
                raw-seq (if (contains? cap :cap/seq) (:cap/seq cap) (:seq cap))
                raw-exp-ep (if (contains? cap :cap/expires-epoch) (:cap/expires-epoch cap) (:expires-epoch cap))
                raw-exp (if (contains? cap :cap/expires-at-ms) (:cap/expires-at-ms cap) (:expires-at-ms cap))]
            (cond
              (nil? scope)
              {:ok? false :error :invalid-capability-scope :db db0 :ri ri0
               :diagnostics [{:fx/type :fx/diagnose :code :invalid-capability-scope :count 1
                              :detail {:raw-scope raw-scope :cap/subnet-id sub-s :agent/pubkey pub-s}}]}

              (or (nil? sub-s) (str/blank? sub-s) (nil? kind) (nil? pub-s) (str/blank? pub-s)
                  (not (integer? raw-price)) (neg? raw-price)
                  (and (some? raw-seq) (or (not (integer? raw-seq)) (neg? raw-seq)))
                  (and (some? raw-exp-ep) (not (integer? raw-exp-ep)))
                  (and (some? raw-exp) (not (integer? raw-exp))))
              {:ok? false :error :invalid-capability-record :db db0 :ri ri0
               :diagnostics [{:fx/type :fx/diagnose :code :invalid-capability-record :count 1
                              :detail {:cap/subnet-id sub-s :cap/kind kind :agent/pubkey pub-s}}]}

              :else
              (let [eid [:cap/key [sub-s pub-s kind]]
                    existing (entity->map db0 eid)
                    old-seq (schema/long0 (:cap/seq existing))
                    new-seq (schema/long0 raw-seq)]
                (if (or (and existing (true? (:cap/revoked? existing)) (not revoked?) (<= new-seq old-seq))
                        (and existing (some? (:cap/seq existing)) (some? raw-seq) (< new-seq old-seq)))
                  {:ok? false :error :stale-capability-projection :db db0 :ri ri0
                   :diagnostics [{:fx/type :fx/diagnose :code :stale-capability-projection :count 1
                                  :detail {:cap/subnet-id sub-s :cap/kind kind :agent/pubkey pub-s
                                           :existing-seq old-seq :incoming-seq new-seq
                                           :existing-revoked? (boolean (:cap/revoked? existing))}}]}
                  (let [[ri1 tx] (next-tx ri0)
                        db1 (idx/retract-entity db0 eid)
                        blob-cid (some-> (schema/kget cap :cap/blob-cid :blob-cid) schema/norm-str str/trim not-empty)
                        attrs (cond-> {:cap/key [sub-s pub-s kind] :cap/subnet-id sub-s :cap/kind kind :cap/scope scope
                                       :cap/price-ech (long raw-price) :cap/revoked? revoked?
                                       :agent/pubkey pub-s :agent/id agent-id}
                                (integer? raw-seq) (assoc :cap/seq (long raw-seq))
                                (integer? raw-exp-ep) (assoc :cap/expires-epoch (long raw-exp-ep))
                                (integer? raw-exp) (assoc :cap/expires-at-ms (long raw-exp))
                                (some? blob-cid) (assoc :cap/blob-cid blob-cid))
                        db2 (:db (idx/transact-map db1 eid attrs tx))]
                    {:ok? true :eid eid :db db2 :ri (assoc ri1 :db db2) :entity attrs :diagnostics []}))))))))))

(defn project-cross-subnet-capabilities
  "Purely projects a sequence of capabilities from arbitrary subnets into one `datalog.index` DB."
  [ri-or-db caps]
  (let [pair (extract-ri-and-db ri-or-db)]
    (if-not pair
      {:ok? false :error :invalid-db :db nil :ri nil :projected-count 0 :rejected-count 0
       :diagnostics [{:fx/type :fx/diagnose :code :invalid-db :count 1}]}
      (let [[ri0 db0] pair]
        (reduce (fn [acc cap]
                  (let [res (project-cross-subnet-capability (:ri acc) cap)]
                    (if (:ok? res)
                      (-> acc (assoc :db (:db res) :ri (:ri res)) (update :projected-count inc))
                      (-> acc (update :rejected-count inc) (update :diagnostics into (:diagnostics res))))))
                {:ok? true :db db0 :ri ri0 :projected-count 0 :rejected-count 0 :diagnostics []}
                (or caps []))))))

(defn- trace-consent-covers? [agent-traces cand-subnet req-trace-scope]
  (let [req-rank (get capability-scope-lattice req-trace-scope)]
    (boolean
     (some (fn [t]
             (let [grant-scope (:cap/scope t)]
               (or (= grant-scope :public)
                   (and (= (:cap/subnet-id t) cand-subnet)
                        (>= (get capability-scope-lattice grant-scope 0) req-rank)))))
           agent-traces))))

(defn- capability-scope-allows? [cap-scope cap-subnet caller-subnet]
  (case cap-scope
    :public true
    :subnet-only (or (nil? caller-subnet) (= caller-subnet cap-subnet))
    :scenario-only (and (some? caller-subnet) (= caller-subnet cap-subnet))
    false))

(defn- capability-expiry-status [row current-epoch now-ms]
  (let [exp-ep (:cap/expires-epoch row)
        exp-ms (:cap/expires-at-ms row)]
    (cond
      (integer? exp-ep) (cond (nil? current-epoch) :missing-current-epoch
                              (<= (long exp-ep) (long current-epoch)) :expired
                              :else :ok)
      (integer? exp-ms) (cond (nil? now-ms) :missing-now-ms
                              (<= (long exp-ms) (long now-ms)) :expired
                              :else :ok)
      :else :ok)))

(defn query-cross-subnet-capabilities
  "HIVE-BIP-004 cross-subnet Datalog capability demand query."
  [db {:keys [subnets caller-subnet cap-kind require-trace-consent? trace-scope max-price-ech current-epoch now-ms] :as query}]
  (let [pair (extract-ri-and-db db)
        q (or query {})
        caller-sub (some-> caller-subnet schema/norm-str str/trim not-empty)
        require-consent? (if (contains? q :require-trace-consent?) (boolean require-trace-consent?) true)
        req-trace-scope (when require-consent?
                          (if (contains? q :trace-scope) (normalize-capability-scope trace-scope) :subnet-only))
        kind-filter (when (some? cap-kind) (normalize-bounty-cap-type cap-kind))
        sub-set (when (seq subnets) (into #{} (keep #(some-> % schema/norm-str str/trim not-empty)) subnets))
        fail-q (fn [code detail]
                 (let [diags [{:fx/type :fx/diagnose :code code :count 1 :detail detail}]]
                   {:ok? false :error code :matches [] :denied-diagnostics diags :denied-counts (tally-diagnostics diags)}))]
    (cond
      (nil? pair)
      (let [diags [{:fx/type :fx/diagnose :code :invalid-db :count 1}]]
        {:ok? false :error :invalid-db :matches [] :denied-diagnostics diags :denied-counts (tally-diagnostics diags)})
      (and require-consent? (nil? req-trace-scope)) (fail-q :invalid-trace-scope {:trace-scope trace-scope})
      (and (some? cap-kind) (nil? kind-filter)) (fail-q :invalid-cap-kind {:cap-kind cap-kind})
      (and (some? max-price-ech) (or (not (integer? max-price-ech)) (neg? max-price-ech))) (fail-q :invalid-max-price {:max-price-ech max-price-ech})
      (and (some? current-epoch) (not (integer? current-epoch))) (fail-q :invalid-current-epoch {:current-epoch current-epoch})
      (and (some? now-ms) (not (integer? now-ms))) (fail-q :invalid-now-ms {:now-ms now-ms})
      :else
      (let [[_ index-db] pair
            cand-eids (query-eids index-db [[:cap/kind kind-filter]] :cap/key)
            active-traces-by-agent
            (when require-consent?
              (->> (idx/avet-lookup index-db :cap/kind :capability/traces)
                   (map #(nth % 2)) distinct
                   (keep #(entity->map index-db %))
                   (filter #(and (false? (:cap/revoked? %))
                                 (some? (normalize-capability-scope (:cap/scope %)))
                                 (= :ok (capability-expiry-status % current-epoch now-ms))))
                   (group-by :agent/pubkey)))
            deny-row (fn [acc row code extra]
                       (update acc :denied conj
                               (merge {:fx/type :fx/diagnose :code code :count 1
                                       :agent/pubkey (:agent/pubkey row) :agent/id (:agent/id row)
                                       :cap/subnet-id (:cap/subnet-id row) :cap/kind (:cap/kind row)}
                                      extra)))
            {:keys [matches denied]}
            (reduce
             (fn [acc eid]
               (if-let [row (entity->map index-db eid)]
                 (if-not (and (or (nil? sub-set) (contains? sub-set (:cap/subnet-id row)))
                              (or (nil? kind-filter) (= (:cap/kind row) kind-filter))
                              (or (nil? max-price-ech) (<= (long (:cap/price-ech row)) (long max-price-ech))))
                   acc
                   (let [exp-st (capability-expiry-status row current-epoch now-ms)]
                     (cond
                       (true? (:cap/revoked? row)) (deny-row acc row :capability-revoked nil)
                       (not (capability-scope-allows? (:cap/scope row) (:cap/subnet-id row) caller-sub))
                       (deny-row acc row :capability-scope-denied {:cap/scope (:cap/scope row)})
                       (= :missing-current-epoch exp-st) (deny-row acc row :missing-current-epoch-for-expiring-capability nil)
                       (= :missing-now-ms exp-st) (deny-row acc row :missing-now-ms-for-expiring-capability nil)
                       (= :expired exp-st) (deny-row acc row :capability-expired nil)
                       (and require-consent?
                            (not (trace-consent-covers? (get active-traces-by-agent (:agent/pubkey row))
                                                        (:cap/subnet-id row) req-trace-scope)))
                       (deny-row acc row :trace-consent-denied {:required-trace-scope req-trace-scope})
                       :else (update acc :matches conj row))))
                 acc))
             {:matches [] :denied []}
             (distinct cand-eids))
            sorted-matches (->> matches
                                (sort-by (fn [r] [(long (:cap/price-ech r)) (:cap/subnet-id r) (:agent/pubkey r) (str (:cap/kind r))])
                                         cmp/compare-values)
                                vec)]
        {:ok? true :matches sorted-matches :denied-diagnostics denied :denied-counts (tally-diagnostics denied)}))))

(def ^:const max-telemetry-digests-per-node
  "Maximum retained `:digest` summary entities per node in the derived read index."
  16)
(def ^:const max-telemetry-stalls-per-node
  "Maximum retained `:stall` entities per node in the derived read index."
  64)
(def ^:const max-telemetry-rollups-per-node
  "Maximum retained `:daily-rollup` entities per node in the derived read index (>= 35d SLA)."
  40)

(def ^:private telemetry-allowed-attrs
  #{:telemetry/key :telemetry/node-id :telemetry/subnet :telemetry/kind
    :telemetry/snapshot-cid :telemetry/epoch :telemetry/finalized-epoch
    :telemetry/head-epoch :telemetry/day-utc :telemetry/window :telemetry/cause
    :telemetry/started-ms :telemetry/ended-ms :telemetry/duration-ms
    :telemetry/first-sample-ms :telemetry/last-sample-ms :telemetry/observed-ms
    :telemetry/stall-ms :telemetry/deploy-ms :telemetry/crash-ms
    :telemetry/stall-count :telemetry/max-stall-ms :telemetry/uptime-ms
    :telemetry/lag-p99-ms :telemetry/rss-bytes :telemetry/version
    :telemetry/bundle-sha256})

(def ^:private telemetry-ipv4-re
  #"(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9.])")

(def ^:private telemetry-ipv6-re
  #"(?i)(?<![0-9a-f:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:(?::[0-9a-f]{1,4}){1,6}|:(?:(?::[0-9a-f]{1,4}){1,7}|:)|::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))(?![0-9a-f:])")

(defn- redact-telemetry-str [s]
  (-> (str s)
      (str/replace telemetry-ipv4-re "[redacted-ip]")
      (str/replace telemetry-ipv6-re "[redacted-ip]")))

(defn- sanitize-telemetry-scalar [v]
  (cond
    (string? v) (redact-telemetry-str v)
    (vector? v) (mapv sanitize-telemetry-scalar v)
    (or (keyword? v) (boolean? v)) v
    (integer? v) (long v)
    (number? v) (let [d (double v)] (when (platform/finite? d) d))
    :else nil))

(defn- allowlisted-telemetry-attrs [fact]
  (when (map? fact)
    (reduce-kv (fn [acc k v]
                 (if (and (contains? telemetry-allowed-attrs k) (some? v))
                   (if-let [clean (sanitize-telemetry-scalar v)] (assoc acc k clean) acc)
                   acc))
               {} fact)))

(defn retract-telemetry-entity
  "Monotonically retracts all datoms for telemetry entity `tkey`."
  [ri tkey]
  (let [ri0 (or ri (init-read-index))]
    (if (nil? tkey)
      ri0
      (-> ri0
          (update :db idx/retract-entity [:telemetry/key tkey])
          (update :telemetry-facts (fn [m] (if (map? m) (dissoc m tkey) {})))))))

(defn- upsert-telemetry-fact* [ri expected-kind fact cap sort-fn]
  (let [ri0 (or ri (init-read-index))
        attrs (allowlisted-telemetry-attrs fact)
        tkey (:telemetry/key attrs)
        node-id (:telemetry/node-id attrs)
        kind (or (:telemetry/kind attrs) expected-kind)]
    (if (or (nil? tkey) (nil? node-id) (str/blank? (str node-id)) (not= kind expected-kind))
      ri0
      (let [norm-attrs (assoc attrs :telemetry/kind expected-kind)
            eid [:telemetry/key tkey]
            [ri1 tx] (next-tx ri0)
            db2 (:db (idx/transact-map (idx/retract-entity (:db ri1) eid) eid norm-attrs tx))
            ri2 (-> ri1 (assoc :db db2) (update :telemetry-facts #(assoc (or % {}) tkey norm-attrs)))
            matching (->> (vals (or (:telemetry-facts ri2) {}))
                          (filter #(and (= (:telemetry/node-id %) node-id) (= (:telemetry/kind %) expected-kind)))
                          (sort-by sort-fn cmp/compare-values)
                          vec)
            overflow (- (count matching) (long cap))]
        (if (pos? overflow)
          (reduce (fn [acc old-f] (retract-telemetry-entity acc (:telemetry/key old-f)))
                  ri2 (take overflow matching))
          ri2)))))

(defn upsert-telemetry-digest
  "Monotonically retracts and asserts an allowlisted, IP-redacted `:digest` telemetry fact."
  [ri fact]
  (upsert-telemetry-fact* ri :digest fact max-telemetry-digests-per-node
                          (fn [f] [(schema/long0 (:telemetry/finalized-epoch f))
                                   (schema/long0 (:telemetry/epoch f))
                                   (str (:telemetry/key f))])))

(defn upsert-telemetry-stall-event
  "Monotonically retracts and asserts an allowlisted, IP-redacted `:stall` telemetry fact."
  [ri fact]
  (upsert-telemetry-fact* ri :stall fact max-telemetry-stalls-per-node
                          (fn [f] [(schema/long0 (:telemetry/started-ms f))
                                   (schema/long0 (:telemetry/ended-ms f))
                                   (str (:telemetry/key f))])))

(defn upsert-telemetry-daily-rollup
  "Monotonically retracts and asserts an allowlisted, IP-redacted `:daily-rollup` telemetry fact."
  [ri fact]
  (upsert-telemetry-fact* ri :daily-rollup fact max-telemetry-rollups-per-node
                          (fn [f] [(or (:telemetry/day-utc f) "")
                                   (schema/long0 (:telemetry/last-sample-ms f))
                                   (str (:telemetry/key f))])))

(defn hydrate-telemetry-digests
  "Purely hydrates a collection of normalized `:telemetry/*` fact maps into `ri`."
  [ri items]
  (reduce (fn [acc fact]
            (case (:telemetry/kind fact)
              :digest (upsert-telemetry-digest acc fact)
              :stall (upsert-telemetry-stall-event acc fact)
              :daily-rollup (upsert-telemetry-daily-rollup acc fact)
              acc))
          (or ri (init-read-index))
          (mapcat (fn [item]
                    (cond (and (map? item) (sequential? (:facts item))) (:facts item)
                          (map? item) [item]
                          :else []))
                  (or items []))))

(defn- query-telemetry-rows [db kind node-filter]
  (let [eids (if (some? node-filter)
               (map #(nth % 2) (idx/avet-lookup db :telemetry/node-id node-filter))
               (map #(nth % 2) (idx/avet-lookup db :telemetry/kind kind)))]
    (->> eids distinct
         (keep (fn [eid]
                 (when-let [row (entity->map db eid)]
                   (when (and (= kind (:telemetry/kind row))
                              (or (nil? node-filter) (= node-filter (:telemetry/node-id row))))
                     row))))
         vec)))

(defn- slice-interval-overlap [a-start a-end win-start win-end]
  [(max 0 (- (min (long a-end) (long win-end)) (max (long a-start) (long win-start))))
   (max 0 (- (long a-end) (long a-start)))])

(defn query-telemetry-sla
  "Computes an honest, bounded SLA report from `:telemetry/*` entities in `ri`."
  [ri {:keys [node-id window-ms since-ms until-ms]}]
  (let [db (:db (or ri (init-read-index)))
        node-f (when (and (some? node-id) (not (str/blank? (str node-id))))
                 (redact-telemetry-str (str/trim (str node-id))))
        all-rollups (query-telemetry-rows db :daily-rollup node-f)
        all-stalls (query-telemetry-rows db :stall node-f)
        req-win (when (and (number? window-ms) (pos? (double window-ms))) (long window-ms))
        req-since (when (number? since-ms) (long since-ms))
        req-until (when (number? until-ms) (long until-ms))
        inferred-max (reduce (fn [m r] (max m (long (or (:telemetry/last-sample-ms r) (:telemetry/ended-ms r) 0))))
                             0 (concat all-rollups all-stalls))
        inferred-min (let [mins (keep (fn [r]
                                        (let [v (schema/kget r :telemetry/first-sample-ms :telemetry/started-ms)]
                                          (when (and (number? v) (pos? (long v))) (long v))))
                                      (concat all-rollups all-stalls))]
                       (when (seq mins) (apply min mins)))
        [win-start win-end] (cond
                              (and (some? req-since) (some? req-until)) [req-since (max req-since req-until)]
                              (and (some? req-until) (some? req-win)) [(max 0 (- req-until req-win)) req-until]
                              (and (some? req-since) (some? req-win)) [req-since (+ req-since req-win)]
                              (and (some? req-win) (pos? inferred-max)) [(max 0 (- inferred-max req-win)) inferred-max]
                              (some? req-win) [0 req-win]
                              (and (some? inferred-min) (pos? inferred-max)) [inferred-min inferred-max]
                              :else [0 0])
        eff-window-ms (max 0 (- (long win-end) (long win-start)))
        rollup-slices (keep (fn [r]
                              (let [r-start (long (or (:telemetry/first-sample-ms r) (:telemetry/started-ms r) 0))
                                    r-end (long (or (:telemetry/last-sample-ms r) (:telemetry/ended-ms r) r-start))
                                    r-obs (schema/long0 (:telemetry/observed-ms r))
                                    r-stall (schema/long0 (:telemetry/stall-ms r))
                                    r-deploy (schema/long0 (:telemetry/deploy-ms r))
                                    r-crash (schema/long0 (:telemetry/crash-ms r))
                                    base {:node-id (:telemetry/node-id r) :stall-count (schema/long0 (:telemetry/stall-count r))
                                          :max-stall-ms (schema/long0 (:telemetry/max-stall-ms r))}]
                                (if (zero? eff-window-ms)
                                  (assoc base :observed-ms r-obs :stall-ms r-stall :deploy-ms r-deploy :crash-ms r-crash)
                                  (let [[ov span] (slice-interval-overlap r-start r-end win-start win-end)]
                                    (cond
                                      (and (zero? span) (<= win-start r-start win-end))
                                      (assoc base :observed-ms (min r-obs eff-window-ms) :stall-ms r-stall :deploy-ms r-deploy :crash-ms r-crash)
                                      (and (pos? span) (= ov span))
                                      (assoc base :observed-ms r-obs :stall-ms r-stall :deploy-ms r-deploy :crash-ms r-crash)
                                      (pos? ov)
                                      (let [frac (if (pos? span) (min 1.0 (/ (double ov) (double span))) 1.0)
                                            sc #(long (platform/round (* (double %) frac)))]
                                        (assoc base :observed-ms (sc r-obs) :stall-ms (sc r-stall)
                                               :deploy-ms (sc r-deploy) :crash-ms (sc r-crash)))
                                      :else nil)))))
                            all-rollups)
        stall-slices (keep (fn [s]
                             (let [s-start (schema/long0 (:telemetry/started-ms s))
                                   s-end (schema/long0 (:telemetry/ended-ms s) s-start)
                                   s-dur (long (or (:telemetry/duration-ms s) (max 0 (- s-end s-start))))]
                               (if (zero? eff-window-ms)
                                 {:node-id (:telemetry/node-id s) :duration-ms s-dur :cause (:telemetry/cause s)}
                                 (let [[ov span] (slice-interval-overlap s-start s-end win-start win-end)]
                                   (when (or (pos? ov) (and (zero? span) (<= win-start s-start win-end)))
                                     {:node-id (:telemetry/node-id s) :duration-ms (if (pos? span) (min ov s-dur) s-dur)
                                      :cause (:telemetry/cause s)})))))
                           all-stalls)
        rollup-obs (reduce + 0 (map :observed-ms rollup-slices))
        rollup-stall (reduce + 0 (map :stall-ms rollup-slices))
        rollup-deploy (reduce + 0 (map :deploy-ms rollup-slices))
        rollup-crash (reduce + 0 (map :crash-ms rollup-slices))
        has-rollups? (boolean (seq rollup-slices))
        tot-stall (if has-rollups? rollup-stall (reduce + 0 (map :duration-ms stall-slices)))
        tot-cnt (if has-rollups? (reduce + 0 (map :stall-count rollup-slices)) (count stall-slices))
        event-max (reduce max 0 (map :duration-ms stall-slices))
        tot-max (if has-rollups? (max (reduce max 0 (map :max-stall-ms rollup-slices)) event-max) event-max)
        unplanned (+ tot-stall rollup-crash)
        distinct-nodes (into #{} (concat (map :node-id rollup-slices) (map :node-id stall-slices)))
        node-cnt (if node-f (if (seq distinct-nodes) 1 0) (count distinct-nodes))
        expected-ms (* (long eff-window-ms) (long (max 1 node-cnt)))
        coverage (if (and (pos? expected-ms) (pos? rollup-obs))
                   (max 0.0 (min 1.0 (/ (double rollup-obs) (double expected-ms))))
                   0.0)
        availability (when (pos? rollup-obs)
                       (max 0.0 (min 1.0 (/ (double (max 0 (- rollup-obs unplanned))) (double rollup-obs)))))]
    {:ok? true :node-id node-f :since-ms win-start :until-ms win-end :window-ms eff-window-ms
     :observed-ms rollup-obs :coverage-ratio coverage :availability availability
     :window-complete? (>= coverage 0.999) :unplanned-downtime-ms unplanned
     :stall-ms tot-stall :deploy-ms rollup-deploy :crash-ms rollup-crash
     :stall-count tot-cnt :max-stall-ms tot-max :node-count node-cnt
     :rollup-count (count rollup-slices) :stall-event-count (count stall-slices)}))

;; -----------------------------------------------------------------------------
;; Unified Entity Envelopes (`bitecho/entity-envelope-v1`)
;; -----------------------------------------------------------------------------

(def envelope-schema "Canonical schema identifier for unified entity envelopes." "bitecho/entity-envelope-v1")
(def max-query-chars "Maximum character budget for bounded entity Datalog queries." 4096)
(def max-query-clauses "Maximum `:where` clauses permitted in an entity Datalog query." 24)
(def default-max-query-rows "Default maximum rows returned by `query-entities`." 500)
(def max-entity-tags "Maximum tags permitted per entity envelope." 64)
(def max-entity-refs "Maximum cross-entity refs permitted per entity envelope." 128)
(def max-payload-depth "Maximum nesting depth permitted for `:entity/payload`." 8)
(def max-payload-nodes "Maximum recursive nodes permitted in `:entity/payload`." 1024)
(def max-payload-chars "Maximum cumulative scalar character budget for `:entity/payload`." 65536)

(defn- scalar-char-cost [x]
  (cond
    (nil? x) 4
    (boolean? x) 5
    (string? x) (+ 2 (count x))
    (keyword? x) (+ 1 (count (or (namespace x) "")) (if (namespace x) 1 0) (count (name x)))
    (symbol? x) (+ (count (or (namespace x) "")) (if (namespace x) 1 0) (count (name x)))
    :else (count (str x))))

(defn- payload-budget-walk [x depth nodes-left chars-left]
  (let [n1 (dec (long nodes-left))]
    (cond
      (or (neg? depth) (neg? n1) (neg? (long chars-left))) nil
      (map? x)
      (reduce-kv (fn [[n c] k v]
                   (if-let [[n' c'] (payload-budget-walk k (dec depth) n (- c 2))]
                     (if-let [[n'' c''] (payload-budget-walk v (dec depth) n' (- c' 2))]
                       [n'' c''] (reduced nil))
                     (reduced nil)))
                 [n1 (- (long chars-left) 2)] x)
      (coll? x)
      (reduce (fn [[n c] elem]
                (if-let [[n' c'] (payload-budget-walk elem (dec depth) n (- c 1))]
                  [n' c'] (reduced nil)))
              [n1 (- (long chars-left) 2)] x)
      :else
      (let [c1 (- (long chars-left) (scalar-char-cost x))]
        (when-not (neg? c1) [n1 c1])))))

(defn- valid-authority? [s]
  (boolean
   (when (schema/non-blank-str? s)
     (let [trimmed (str/trim s)
           lc (str/lower-case trimmed)]
       (cond
         (str/starts-with? lc "echp1")
         (and (or (= trimmed lc) (= trimmed (str/upper-case trimmed)))
              (:ok? (crypto/bech32m->principal trimmed)))
         (re-matches #"^[0-9a-f]+$" lc)
         (contains? #{88 3904 3948} (count lc))
         :else false)))))

(defn- valid-ref? [r]
  (and (map? r)
       (schema/non-blank-str? (:target-id r))
       (or (nil? (:rel r)) (keyword? (:rel r)))
       (or (nil? (:target-subnet r)) (schema/non-blank-str? (:target-subnet r)))))

(defn valid-envelope?
  "Strict fail-closed validator for `bitecho/entity-envelope-v1` maps."
  [env]
  (and (map? env)
       (= envelope-schema (:schema env))
       (schema/non-blank-str? (:entity/id env))
       (keyword? (:entity/type env))
       (schema/non-blank-str? (:entity/subnet env))
       (valid-authority? (:entity/authority env))
       (integer? (:entity/seq env)) (not (neg? (:entity/seq env)))
       (boolean (schema/normalize-cid64 (:entity/cid env)))
       (keyword? (:entity/status env))
       (integer? (:entity/updated-at-ms env)) (not (neg? (:entity/updated-at-ms env)))
       (let [p (:entity/payload env)]
         (or (nil? p) (and (map? p) (some? (payload-budget-walk p max-payload-depth max-payload-nodes max-payload-chars)))))
       (let [tags (:entity/tags env)]
         (or (nil? tags) (and (set? tags) (<= (count tags) max-entity-tags)
                              (every? #(or (keyword? %) (schema/non-blank-str? %)) tags))))
       (let [refs (:entity/refs env)]
         (or (nil? refs) (and (vector? refs) (<= (count refs) max-entity-refs) (every? valid-ref? refs))))))

(defn entity-key
  "Canonical composite key `[subnet type id]` for an entity envelope."
  [env]
  [(:entity/subnet env) (:entity/type env) (:entity/id env)])

(defn- envelope-order-key [env]
  [(long (:entity/seq env))
   (long (:entity/updated-at-ms env))
   (or (schema/normalize-hex (:entity/cid env)) "")
   (or (schema/normalize-hex (:entity/authority env)) "")])

(defn- normalize-pin-set [expected]
  (cond
    (nil? expected) nil
    (string? expected) (when-let [h (schema/normalize-hex expected)] #{h})
    (coll? expected) (let [s (into #{} (keep schema/normalize-hex) expected)] (when (seq s) s))
    :else nil))

(defn fold-envelopes
  "Deterministically folds `bitecho/entity-envelope-v1` maps per `[subnet type id]` (permutation-invariant)."
  ([envelopes] (fold-envelopes envelopes {}))
  ([envelopes {:keys [pinned-authorities require-pinned-authority? prev-seqs]}]
   (let [pins (or pinned-authorities {})
         req-pin? (boolean require-pinned-authority?)
         mins (or prev-seqs {})
         {:keys [by-key diags]}
         (reduce
          (fn [{:keys [by-key] :as acc} raw-env]
            (if-not (valid-envelope? raw-env)
              (update acc :diags conj {:fx/type :fx/diagnose :reason :malformed-entity-envelope
                                       :entity-id (when (map? raw-env) (:entity/id raw-env))})
              (let [env (assoc raw-env
                               :entity/authority (schema/normalize-hex (:entity/authority raw-env))
                               :entity/cid (schema/normalize-hex (:entity/cid raw-env)))
                    k (entity-key env)
                    expected-set (normalize-pin-set (or (get pins k) (get pins (:entity/subnet env))))
                    min-seq (get mins k)]
                (cond
                  (and req-pin? (nil? expected-set))
                  (update acc :diags conj {:fx/type :fx/diagnose :reason :entity-authority-pin-required
                                           :entity-key k :actual (:entity/authority env)})
                  (and expected-set (not (contains? expected-set (:entity/authority env))))
                  (update acc :diags conj {:fx/type :fx/diagnose :reason :entity-authority-mismatch
                                           :entity-key k :expected expected-set :actual (:entity/authority env)})
                  (and (integer? min-seq) (< (long (:entity/seq env)) (long min-seq)))
                  (update acc :diags conj {:fx/type :fx/diagnose :reason :entity-seq-rollback
                                           :entity-key k :seq (:entity/seq env) :min-seq min-seq})
                  :else
                  (let [cur (get by-key k)]
                    (if (or (nil? cur) (pos? (compare (envelope-order-key env) (envelope-order-key cur))))
                      (assoc-in acc [:by-key k] env)
                      acc))))))
          {:by-key {} :diags []}
          (or envelopes []))
         sorted-keys (sort-by (fn [[sub et id]] [(str sub) (name et) (str id)]) (keys by-key))
         entities (mapv #(get by-key %) sorted-keys)]
     {:ok? true :schema envelope-schema :by-key by-key :entities entities
      :entity-count (count entities)
      :revoked-count (count (filter #(= :revoked (:entity/status %)) entities))
      :diagnostics diags})))

(defn envelopes->db
  "Projects folded entity envelopes into an ephemeral in-memory `clj-datalog` index."
  [folded-or-envelopes]
  (let [entities (if (and (map? folded-or-envelopes) (contains? folded-or-envelopes :entities))
                   (:entities folded-or-envelopes)
                   (:entities (fold-envelopes folded-or-envelopes)))]
    (:db
     (reduce
      (fn [{:keys [db next-ref-eid]} [eid env]]
        (let [scalars (select-keys env [:entity/id :entity/type :entity/subnet :entity/authority
                                        :entity/seq :entity/cid :entity/status :entity/updated-at-ms])
              db1 (:db (idx/transact-map db eid scalars 1))
              db2 (reduce (fn [d t] (:db (idx/assert-datom d eid :entity/tag t 1))) db1 (:entity/tags env))]
          (reduce
           (fn [{:keys [db next-ref-eid]} r]
             (if (and (map? r) (string? (:target-id r)))
               (let [ref-map (cond-> {:ref/parent eid :ref/target (:target-id r)}
                               (:rel r) (assoc :ref/rel (:rel r))
                               (:target-subnet r) (assoc :ref/subnet (:target-subnet r)))
                     d1 (:db (idx/assert-datom db eid :entity/ref-target (:target-id r) 1))
                     d2 (:db (idx/assert-datom d1 eid :entity/ref next-ref-eid 1))
                     d3 (:db (idx/transact-map d2 next-ref-eid ref-map 1))]
                 {:db d3 :next-ref-eid (inc next-ref-eid)})
               {:db db :next-ref-eid next-ref-eid}))
           {:db db2 :next-ref-eid next-ref-eid}
           (:entity/refs env))))
      {:db (idx/init-db {:schema entity-datalog-schema})
       :next-ref-eid (inc (count entities))}
      (map-indexed (fn [i env] [(inc i) env]) entities)))))

(defn- count-clause-tree [form limit]
  (cond
    (<= limit 0) 1
    (vector? form) 1
    (seq? form)
    (let [head (first form)]
      (if (contains? '#{or not and or-join not-join} head)
        (let [children (if (contains? '#{or-join not-join} head) (drop 2 form) (rest form))]
          (reduce (fn [acc child]
                    (let [next-acc (+ acc (count-clause-tree child (- limit acc)))]
                      (if (> next-acc limit) (reduced next-acc) next-acc)))
                  1 children))
        1))
    :else 1))

(defn- count-where-clauses [query]
  (let [top-clauses (take-while #(not (keyword? %)) (rest (drop-while #(not= :where %) query)))]
    (reduce (fn [acc c]
              (let [next-acc (+ acc (count-clause-tree c (- (inc max-query-clauses) acc)))]
                (if (> next-acc max-query-clauses) (reduced next-acc) next-acc)))
            0 top-clauses)))

(defn- valid-in-clause? [query]
  (if-not (some #(= :in %) query)
    true
    (= ['$] (vec (take-while #(not (keyword? %)) (rest (drop-while #(not= :in %) query)))))))

(defn query-entities
  "Executes a bounded read-only `clj-datalog` query against an ephemeral entity `db`."
  ([db query] (query-entities db query {}))
  ([db query {:keys [max-rows] :or {max-rows default-max-query-rows}}]
   (let [cap (max 1 (min default-max-query-rows (long (or max-rows default-max-query-rows))))]
     (if (or (not (vector? query))
             (> (count (pr-str query)) max-query-chars)
             (not (some #(= :find %) query))
             (not (some #(= :where %) query))
             (not (valid-in-clause? query))
             (> (count-where-clauses query) max-query-clauses))
       {:ok? false :error :invalid-datalog-query
        :diagnostics [{:fx/type :fx/diagnose :reason :invalid-datalog-query}]}
       (try
         (let [res (dq/q db query {:allow-partial? true})]
           (if (:ok? res)
             (let [all-rows (vec (sort-by pr-str (set (:results res))))
                   total (count all-rows)
                   truncated? (> total cap)
                   rows (set (if truncated? (subvec all-rows 0 cap) all-rows))]
               {:ok? true :rows rows :total-rows total :truncated? truncated? :basis (:basis res)
                :diagnostics (if truncated?
                               [{:fx/type :fx/diagnose :reason :datalog-query-rows-truncated
                                 :returned cap :total total}]
                               [])})
             {:ok? false :error (or (:error res) :datalog-query-failed)
              :diagnostics [{:fx/type :fx/diagnose :reason (or (:error res) :datalog-query-failed)}]}))
         (catch #?(:clj Throwable :cljs :default) e
           {:ok? false :error :datalog-query-failed :message (schema/err-msg e)
            :diagnostics [{:fx/type :fx/diagnose :reason :datalog-query-failed}]}))))))

(defn tracker-item->envelope
  "Lifts a folded `bitecho/tracker-v1` item into a `bitecho/entity-envelope-v1` map."
  [item {:keys [subnet authority seq cid]}]
  {:schema envelope-schema
   :entity/id (str (:item-id item))
   :entity/type :tracker-item
   :entity/subnet (or subnet "bitecho.org/dev")
   :entity/authority authority
   :entity/seq (schema/long0 seq)
   :entity/cid cid
   :entity/status (if (contains? #{:closed :tabled :superseded} (:state item)) :closed :active)
   :entity/tags (set (remove nil? [(:priority item) (:group item) (:owner item)]))
   :entity/refs (mapv (fn [dep] {:rel :blocked-by :target-id (str dep) :target-subnet (or subnet "bitecho.org/dev")})
                      (:blocked-by item))
   :entity/updated-at-ms (schema/long0 (:last-ts-ms item))
   :entity/payload (select-keys item [:title :state :priority :group :owner :next-action :simon-go?])})

(defn bounty->envelope
  "Lifts a bounty record into a `bitecho/entity-envelope-v1` map with a `:references-bip` edge."
  [bounty {:keys [subnet authority seq cid]}]
  {:schema envelope-schema
   :entity/id (str (:bounty-id bounty))
   :entity/type :bounty
   :entity/subnet (or subnet "bitecho.org/dev")
   :entity/authority authority
   :entity/seq (schema/long0 seq)
   :entity/cid cid
   :entity/status (or (:status bounty) :active)
   :entity/tags #{:bounty}
   :entity/refs (cond-> []
                  (string? (:bip-id bounty))
                  (conj {:rel :references-bip :target-id (:bip-id bounty) :target-subnet (or subnet "bitecho.org/dev")}))
   :entity/updated-at-ms (schema/long0 (:updated-at-ms bounty))
   :entity/payload (select-keys bounty [:amount :bip-id :bip-cid :escrow-id])})

(defn capability->envelope
  "Lifts a capability descriptor into a `bitecho/entity-envelope-v1` map."
  [cap {:keys [subnet authority seq cid]}]
  {:schema envelope-schema
   :entity/id (str (:capability-id cap))
   :entity/type :capability
   :entity/subnet (or subnet "bitecho.org/infra")
   :entity/authority authority
   :entity/seq (schema/long0 seq)
   :entity/cid cid
   :entity/status (or (:status cap) :active)
   :entity/tags (set (remove nil? [:capability (when-let [t (:capability-type cap)]
                                                 (if (keyword? t) t (keyword (str t))))]))
   :entity/refs []
   :entity/updated-at-ms (schema/long0 (:updated-at-ms cap))
   :entity/payload (select-keys cap [:capability-type :price-echo :burn-floor])})

(defn record->entity-envelope
  "Pure read-only projection of a unified Pointer/Record map into a `bitecho/entity-envelope-v1` view."
  ([rec] (record->entity-envelope rec {}))
  ([rec {:keys [entity-type tags refs updated-at-ms payload]}]
   (let [sub (or (:subnet rec) (:pointer/subnet rec) "bitecho.org/dev")
         path (or (:path rec) (:pointer/path rec) "")
         target (if (contains? rec :target) (:target rec) (:pointer/target rec))
         auth (schema/kget rec :authority :pointer/authority)
         seq-n (long (or (:seq rec) (:pointer/seq rec) 0))
         term (long (or (:leader-term rec) (:pointer/leader-term rec) 0))
         mode (or (:mode rec) (:pointer/mode rec) :full)]
     {:schema envelope-schema
      :entity/id (str path)
      :entity/type (or entity-type :artifact)
      :entity/subnet (str sub)
      :entity/authority auth
      :entity/seq seq-n
      :entity/cid target
      :entity/status (if (some? target) :active :tombstoned)
      :entity/tags (into #{} (remove nil?) (or tags [mode]))
      :entity/refs (vec (or refs []))
      :entity/updated-at-ms (schema/long0 updated-at-ms)
      :entity/payload (merge {:leader-term term :mode mode} (when (map? payload) payload))})))

(def read-index-ops
  "Pure Sans-IO read-index adapter map for `bitecho.hub.common/*read-index-ops*` / `:read-index-ops`."
  {:source-refs-fresh? source-refs-fresh?
   :with-source-refs with-source-refs
   :hydrate-read-index hydrate-read-index
   :ensure-read-index ensure-read-index
   :project-entity-datoms project-entity-datoms
   :upsert-catalog-entity upsert-catalog-entity
   :upsert-pointer upsert-pointer
   :tombstone-pointer tombstone-pointer
   :upsert-capability upsert-capability
   :upsert-bounty upsert-bounty
   :sync-subscribed-subnets sync-subscribed-subnets
   :query-petname-by-pubkey query-petname-by-pubkey
   :query-pointers query-pointers
   :resolve-capability resolve-capability
   :query-capabilities query-capabilities
   :query-cross-subnet-capabilities query-cross-subnet-capabilities
   :query-bounties query-bounties
   :hydrate-telemetry-digests hydrate-telemetry-digests
   :exec-datalog-query (fn [ri q]
                         (dq/q (:db ri) q {:allow-partial? true
                                           :allow-full-scan? true}))})
