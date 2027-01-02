(ns bitecho.core.record
  "BIP-059 Phase A Wave S3-internal (`P5 Record`): Unified Leaf Pure Sans-IO Record Table,
   Ordering/Equivocation Fence, BIP-035 Delta Chain, Chain-Atomic Archival Retention & Pin Closure.
   - 0 atoms, 0 crypto, 0 I/O, 0 wall-clock, 0 SCI/Edamame, 0 direct `:diagnostics` updates.
   - Canonicalizes omitted `:leader-term` to `0` everywhere (`S3-D1`).
   - Derives `:principal-type` strictly from verified caller `opts` — never from incoming record
     payloads (`Axiom M1`).
   - Enforces `[term seq]` precedence strictly for `:leader` ACL (or equal term); non-`:leader`
     paths enforce strict monotonic `new-seq > cur-seq` (`S3-D1`).
   - Rejects equal `(term, seq)` (or equal `seq` on non-`:leader`) with divergent `:target`
     (including `nil` tombstone vs live CID) fail-closed as `:remote-pointer-equivocation`.
   - Emits strictly canonical `bitecho.schema` (`:fx/type :fx/diagnose`) effects."
  (:require [bitecho.schema :as schema]
            [clojure.string :as str]))

(def max-delta-depth
  "Maximum BIP-035 `:delta` chain depth before a `:full` anchor rewrite is required."
  16)

(def valid-storage-modes
  "Permitted record write modes."
  #{:full :delta :chunk-manifest})

(def valid-retention-policies
  "Permitted record retention policies."
  #{:retention/latest :retention/archive})

(def default-max-archive-entries
  "Default maximum atomic archive chain units retained per `[subnet path]` under `:retention/archive`."
  64)

(def default-max-archive-bytes
  "Default maximum archive byte ceiling retained per `[subnet path]` (`16 MiB`)."
  (* 16 1024 1024))

(def default-min-grace-epochs
  "Default BIP-017a minimum grace epochs before unreferenced CIDs are eligible for GC."
  4)

(def default-prefix-policies
  "BIP-081 W5 (CC-5.1): Default per-prefix retention policies on the unified `[:durable :records]` table."
  {"grant/" :retention/latest
   "circle/" :retention/latest
   "data/" :retention/latest
   "faucet/" :retention/latest
   "governance/" :retention/latest
   "physics/" :retention/latest})

(def ^:private runtime-ephemeral-keys
  "Runtime-only keys that MUST never survive durable boot normalization or rollback."
  #{:connected? :connection-error :kernel :rt-slots :read-index})

(def ^:private sub-table-domain-keys
  "Legacy per-domain sub-table keys consolidated onto `[:durable :records]`."
  [:circle :data :faucet :governance :physics])

(defn resolve-prefix-retention
  "Resolves the effective retention policy for `path` using longest matching prefix in
   `(:prefix-policies table)`, falling back to `(:retention-policy table)` or `:retention/latest`."
  [table path]
  (let [p (str path)
        policies (when (map? (:prefix-policies table)) (:prefix-policies table))
        matched (when (seq policies)
                  (->> policies
                       (filter (fn [[pre _]] (and (string? pre) (str/starts-with? p pre))))
                       (sort-by (comp count key))
                       last))]
    (or (when matched (val matched)) (:retention-policy table) :retention/latest)))

(defn canonical-record-path
  "Validates that `path` is already in canonical relative form (non-blank string, no leading/trailing
   whitespace, no leading `/`, no `.` or `..` traversal segment, no `//`, no `\\`, no ASCII control
   characters). Returns `path` if valid, or `nil` fail-closed (`:invalid-pointer-path`)."
  [path]
  (when (and (string? path)
             (not (str/blank? path))
             (= path (str/trim path))
             (not (str/starts-with? path "/"))
             (not (str/includes? path "//"))
             (not (str/includes? path "\\"))
             (not (re-find #"[\x00-\x1f\x7f]" path))
             (not (some #{"." ".."} (str/split path #"/"))))
    path))

(defn init-record-table
  "Initializes a pure unified Record table with explicit retention policy, quota, and grace settings."
  ([] (init-record-table {}))
  ([{:keys [retention-policy max-archive-entries max-archive-bytes min-grace-epochs prefix-policies]
     :or {retention-policy :retention/latest
          max-archive-entries default-max-archive-entries
          max-archive-bytes default-max-archive-bytes
          min-grace-epochs default-min-grace-epochs}}]
   (cond-> {:retention-policy retention-policy
            :max-archive-entries (max 1 (long max-archive-entries))
            :max-archive-bytes (max 1 (long max-archive-bytes))
            :min-grace-epochs (max 0 (long min-grace-epochs))
            :records {}
            :by-target {}
            :chains {}
            :archives {}
            :pinned-checkpoints #{}
            :grace-queue {}}
     (map? prefix-policies) (assoc :prefix-policies prefix-policies))))

(defn mount-record-table
  "BIP-081 W5 (CC-5.1): Mounts onto an existing unified `[:durable :records]` / `:record-table`
   or constructs a prefix-scoped table view with per-prefix retention without creating an
   independent `init-record-table` call site in domain modules."
  ([] (init-record-table {}))
  ([opts-or-state]
   (cond
     (and (map? opts-or-state) (map? (get-in opts-or-state [:durable :records])))
     (get-in opts-or-state [:durable :records])

     (and (map? opts-or-state) (map? (:record-table opts-or-state)))
     (:record-table opts-or-state)

     (map? opts-or-state)
     (init-record-table opts-or-state)

     :else (init-record-table {})))
  ([state opts]
   (or (when (map? state)
         (or (get-in state [:durable :records]) (:record-table state)))
       (init-record-table (if (map? opts) opts {})))))

(defn normalize-record
  "Purely validates and normalizes an incoming record or `:pointer/*` map.
   - Strips/ignores any untrusted `:principal-type` on incoming data (`Axiom M1`).
   - Canonicalizes omitted `:leader-term` / `:pointer/leader-term` to `0` (`S3-D1`).
   - Validates integer fields with `schema/safe-long-int?` (0 casts on non-numeric values).
   Returns `{:ok? true :record norm-rec}` or `{:ok? false :error kw}`."
  [rec]
  (if-not (map? rec)
    {:ok? false :error :malformed-pointer}
    (let [subnet (schema/kget rec :subnet :pointer/subnet)
          raw-path (schema/kget rec :path :pointer/path)
          path (canonical-record-path raw-path)
          raw-seq (if (contains? rec :seq) (:seq rec) (:pointer/seq rec))
          raw-term (cond
                     (contains? rec :leader-term) (:leader-term rec)
                     (contains? rec :pointer/leader-term) (:pointer/leader-term rec)
                     :else nil)
          has-target? (or (contains? rec :target) (contains? rec :pointer/target) (contains? rec :cid))
          raw-target (cond
                       (contains? rec :target) (:target rec)
                       (contains? rec :pointer/target) (:pointer/target rec)
                       (contains? rec :cid) (:cid rec)
                       :else nil)
          target (when (some? raw-target) (schema/normalize-cid64 raw-target))
          raw-mode (or (:mode rec) (:pointer/mode rec) :full)
          mode (cond
                 (keyword? raw-mode) raw-mode
                 (= "delta" (str raw-mode)) :delta
                 (= "chunk-manifest" (str raw-mode)) :chunk-manifest
                 (= "full" (str raw-mode)) :full
                 :else raw-mode)
          raw-depth (if (contains? rec :chain-depth) (:chain-depth rec) (:pointer/chain-depth rec))
          raw-zone (if (contains? rec :zone-serial)
                     (:zone-serial rec)
                     (when (= :zone (get-in rec [:pointer/proof :proof/type]))
                       (get-in rec [:pointer/proof :serial])))
          raw-size (or (:size-bytes rec) 0)]
      (cond
        (not (schema/non-blank-string? subnet))
        {:ok? false :error :invalid-pointer-key}

        (nil? path)
        {:ok? false :error :invalid-pointer-path}

        (not (contains? valid-storage-modes mode))
        {:ok? false :error :invalid-storage-mode}

        (not (and (schema/safe-long-int? raw-seq) (not (neg? (long raw-seq)))))
        {:ok? false :error :malformed-pointer}

        (and (some? raw-term) (not (and (schema/safe-long-int? raw-term) (not (neg? (long raw-term))))))
        {:ok? false :error :malformed-pointer}

        (and (some? raw-depth) (not (and (schema/safe-long-int? raw-depth) (not (neg? (long raw-depth))))))
        {:ok? false :error :malformed-pointer}

        (and (some? raw-zone) (not (schema/safe-long-int? raw-zone)))
        {:ok? false :error :malformed-pointer}

        (and (some? raw-target) (nil? target))
        {:ok? false :error :invalid-cid}

        (not has-target?)
        {:ok? false :error :malformed-pointer}

        :else
        {:ok? true
         :record
         (cond-> {:subnet (str subnet)
                  :path path
                  :target target
                  :cid target
                  :seq (long raw-seq)
                  :leader-term (if (some? raw-term) (long raw-term) 0)
                  :mode mode
                  :size-bytes (if (schema/safe-long-int? raw-size) (max 0 (long raw-size)) 0)
                  :authority (schema/kget rec :authority :pointer/authority)
                  :prev-cid (schema/normalize-cid64 (schema/kget rec :prev-cid :pointer/prev-cid))
                  :anchor-cid (schema/normalize-cid64 (schema/kget rec :anchor-cid :pointer/anchor-cid))
                  :chain-depth (when (some? raw-depth) (long raw-depth))
                  :zone-serial (when (some? raw-zone) (long raw-zone))}
           (:raw-pointer rec) (assoc :raw-pointer (:raw-pointer rec))
           (true? (:capability? rec)) (assoc :capability? true))}))))

(defn- extract-term-seq-target
  [m]
  (when (map? m)
    (let [t (cond
              (contains? m :leader-term) (:leader-term m)
              (contains? m :pointer/leader-term) (:pointer/leader-term m)
              :else 0)
          s (if (contains? m :seq) (:seq m) (:pointer/seq m))
          tgt (cond
                (contains? m :target) (:target m)
                (contains? m :pointer/target) (:pointer/target m)
                (contains? m :cid) (:cid m)
                :else nil)
          z (if (contains? m :zone-serial)
              (:zone-serial m)
              (when (= :zone (get-in m [:pointer/proof :proof/type]))
                (get-in m [:pointer/proof :serial])))]
      {:term (if (schema/safe-long-int? t) (long t) 0)
       :seq (if (schema/safe-long-int? s) (long s) 0)
       :target (when (some? tgt) (schema/lower-trim (str tgt)))
       :zone-serial (when (schema/safe-long-int? z) (long z))})))

(defn compare-record-order
  "Pure ordering & equivocation classifier (`S3-D1`, `Axiom M1`, `lumen-0196`):
   - Returns `:advance`, `:idempotent`, `:stale`, or `:equivocation`.
   - Reads `:principal-type` strictly from verified caller `opts` (NEVER from incoming record).
   - Enforces `[term seq]` precedence ONLY when `(= :leader (:principal-type opts))` or equal term;
     for non-`:leader` paths, enforces strict `inc-seq > cur-seq` regardless of term bump.
   - Compares `(= cur-target inc-target)` directly (catching `nil` tombstone vs live CID divergence!).
   - Enforces `:min-floor` (integer seq or `[floor-term floor-seq]`) even when `existing` is `nil`."
  ([existing incoming]
   (compare-record-order existing incoming {}))
  ([existing incoming opts]
   (let [leader? (= :leader (:principal-type opts))
         inc-info (extract-term-seq-target incoming)
         cur-info (extract-term-seq-target existing)
         inc-term (:term inc-info)
         inc-seq (:seq inc-info)
         inc-target (:target inc-info)
         min-floor (:min-floor opts)
         floor-term (if (vector? min-floor) (schema/long0 (first min-floor)) 0)
         floor-seq (if (vector? min-floor)
                     (schema/long0 (second min-floor))
                     (if (schema/safe-long-int? min-floor) (long min-floor) 0))
         below-floor? (and (pos? floor-seq)
                           (if leader?
                             (or (< inc-term floor-term)
                                 (and (= inc-term floor-term) (< inc-seq floor-seq)))
                             (< inc-seq floor-seq)))
         zone-stale? (and cur-info
                          (some? (:zone-serial cur-info))
                          (some? (:zone-serial inc-info))
                          (<= (long (:zone-serial inc-info)) (long (:zone-serial cur-info))))]
     (cond
       below-floor? :stale
       (nil? cur-info) :advance
       :else
       (let [cur-term (:term cur-info)
             cur-seq (:seq cur-info)
             cur-target (:target cur-info)
             base-ord (if (or leader? (= inc-term cur-term))
                        (cond
                          (or (< inc-term cur-term)
                              (and (= inc-term cur-term) (< inc-seq cur-seq)))
                          :stale

                          (and (= inc-term cur-term) (= inc-seq cur-seq))
                          (if (= cur-target inc-target) :idempotent :equivocation)

                          :else
                          :advance)
                        (cond
                          (< inc-seq cur-seq) :stale
                          (= inc-seq cur-seq) (if (= cur-target inc-target) :idempotent :equivocation)
                          :else :advance))]
         ;; Lumen S3 seam note #2: equal-(term, seq) divergent-target equivocation MUST win
         ;; before zone-serial staleness!
         (if (and (= :advance base-ord) zone-stale?)
           :stale
           base-ord))))))

(defn- enforce-archive-unit-bounds
  "Evicts oldest **atomic chain units** (never splitting anchor `B_0` from deltas `D_1..D_k`)
   until both unit count & total archived entries `<= max-entries` and `total-bytes <= max-bytes`
   (retaining at least 1 unit for byte ceiling when count == 1)."
  [units max-entries max-bytes]
  (loop [rem-units (vec units)
         evicted []]
    (let [total-entries (reduce + 0 (map #(count (:entries %)) rem-units))
          total-bytes (reduce + 0 (map #(schema/long0 (:total-bytes %)) rem-units))
          over-count? (or (> (count rem-units) max-entries)
                          (> total-entries max-entries))
          over-bytes? (and (> (count rem-units) 1) (> total-bytes max-bytes))]
      (if (and (seq rem-units) (or over-count? over-bytes?))
        (recur (subvec rem-units 1) (conj evicted (first rem-units)))
        {:units rem-units :evicted evicted}))))

(defn- unit-cids
  [unit]
  (keep :target (:entries unit)))

(defn- key-cids
  [rec chain units]
  (into #{} (concat (keep :target (cons rec chain)) (mapcat unit-cids units))))

(defn- build-by-target
  [records]
  (reduce-kv (fn [acc k rec]
               (if-let [t (:target rec)]
                 (update acc t (fnil conj #{}) k)
                 acc))
             {}
             (or records {})))

(defn- update-by-target
  [by-target k old-target new-target]
  (if (and (= old-target new-target)
           (or (nil? new-target)
               (contains? (get by-target new-target) k)))
    by-target
    (let [bt1 (if (some? old-target)
                (let [s (disj (get by-target old-target #{}) k)]
                  (if (empty? s)
                    (dissoc by-target old-target)
                    (assoc by-target old-target s)))
                by-target)]
      (if (some? new-target)
        (update bt1 new-target (fnil conj #{}) k)
        bt1))))

(defn- direct-table-cids
  [table]
  (let [acc (transient #{})
        bt (:by-target table)
        acc (if (map? bt)
              (reduce-kv (fn [a cid _] (conj! a cid)) acc bt)
              (reduce-kv (fn [a _ rec] (if-let [t (:target rec)] (conj! a t) a)) acc (or (:records table) {})))
        chains (:chains table)
        acc (if (seq chains)
              (reduce-kv (fn [a _ ch]
                           (reduce (fn [a2 rec] (if-let [t (:target rec)] (conj! a2 t) a2)) a ch))
                         acc
                         chains)
              acc)
        archives (:archives table)
        acc (if (seq archives)
              (reduce-kv (fn [a _ units]
                           (reduce (fn [a2 u]
                                     (reduce (fn [a3 rec] (if-let [t (:target rec)] (conj! a3 t) a3))
                                             a2
                                             (:entries u)))
                                   a
                                   units))
                         acc
                         archives)
              acc)
        ckpts (:pinned-checkpoints table)
        acc (if (seq ckpts)
              (reduce conj! acc ckpts)
              acc)]
    (persistent! acc)))

(defn- prune-grace-queue
  [grace-queue active-cids current-epoch min-grace-epochs]
  (let [base (apply dissoc (or grace-queue {}) active-cids)]
    (if (and (schema/safe-long-int? current-epoch) (pos? (long min-grace-epochs)))
      (let [cur-ep (long current-epoch)
            grace (long min-grace-epochs)]
        (into {}
              (filter (fn [[_cid unpinned-ep]]
                        (< (- cur-ep (long unpinned-ep)) grace)))
              base))
      base)))

(defn- validate-strict-delta
  [existing prev-chain rec]
  (let [depth (schema/long0 (:chain-depth rec))
        prev-cid (:prev-cid rec)
        anchor-cid (:anchor-cid rec)
        old-target (:target existing)
        new-target (:target rec)
        prev-mode (when existing (if (= :delta (:mode existing)) :delta :full))
        prev-cids (into #{} (keep :target) prev-chain)]
    (cond
      (or (nil? existing) (nil? old-target))
      :delta-prev-mismatch

      (and (some? (:authority existing))
           (not= (:authority rec) (:authority existing)))
      :delta-authority-mismatch

      (not= prev-cid old-target)
      :delta-prev-mismatch

      (and new-target (contains? prev-cids new-target))
      :delta-cycle-detected

      (> depth (long max-delta-depth))
      :delta-depth-exceeded

      (== depth 1)
      (cond
        (= :delta prev-mode) :delta-anchor-not-full
        (not= prev-cid anchor-cid) :delta-anchor-mismatch
        :else nil)

      :else
      (cond
        (not= :delta prev-mode) :delta-depth-mismatch
        (not= depth (inc (schema/long0 (:chain-depth existing)))) :delta-depth-mismatch
        (not= anchor-cid (:anchor-cid existing)) :delta-anchor-mismatch
        :else nil))))

(defn apply-record
  "Single-authority pure Sans-IO reducer for `P5 Record`.
   `opts` (trusted caller context):
   - `:principal-type` — verified ACL principal type (`:leader`, `:self-path-owner`, `:pubkey`, `:quorum`, etc.)
   - `:retention-policy` — durable policy (`:retention/latest` or `:retention/archive`)
   - `:strict-delta?` — default `true`; enforces full BIP-035 delta chain invariants
   - `:min-floor` — optional monotonic floor (seq or `[term seq]`)
   - `:current-epoch` — optional consensus epoch for BIP-017a `min-grace-epochs` deferral
   Returns `{:ok? bool :applied? bool :idempotent? bool :stale? bool :equivocation? bool
             :error kw :table table' :record rec :unpinned-cids #{...} :effects [canonical-fx...]}`."
  ([table incoming]
   (apply-record table incoming {}))
  ([table incoming opts]
   (let [raw-path (when (map? incoming) (schema/kget incoming :path :pointer/path))
         eff-policy (or (:retention-policy opts)
                        (when raw-path (resolve-prefix-retention table raw-path))
                        (:retention-policy table)
                        :retention/latest)
         strict-delta? (if (contains? opts :strict-delta?) (boolean (:strict-delta? opts)) true)]
     (if-not (contains? valid-retention-policies eff-policy)
       {:ok? false :applied? false :error :invalid-retention-policy :table table :unpinned-cids #{}
        :effects [{:fx/type :fx/diagnose :code :invalid-retention-policy :retention-policy eff-policy}]}
       (let [norm-res (normalize-record incoming)]
         (if-not (:ok? norm-res)
           (let [err (:error norm-res)]
             {:ok? false :applied? false :error err :table table :unpinned-cids #{}
              :effects [{:fx/type :fx/diagnose :code err}]})
           (let [rec (:record norm-res)
                 k [(:subnet rec) (:path rec)]
                 existing (get-in table [:records k])
                 ord (compare-record-order existing rec opts)]
             (case ord
               :equivocation
               {:ok? false
                :applied? false
                :equivocation? true
                :error :remote-pointer-equivocation
                :table table
                :unpinned-cids #{}
                :effects [{:fx/type :fx/diagnose
                           :code :remote-pointer-equivocation
                           :subnet (:subnet rec)
                           :path (:path rec)
                           :leader-term (:leader-term rec)
                           :seq (:seq rec)
                           :existing-cid (:target existing)
                           :incoming-cid (:target rec)}]}

               :stale
               {:ok? false
                :applied? false
                :stale? true
                :error :stale-pointer-seq
                :table table
                :unpinned-cids #{}
                :effects [{:fx/type :fx/diagnose
                           :code :stale-pointer-seq
                           :subnet (:subnet rec)
                           :path (:path rec)
                           :leader-term (:leader-term rec)
                           :seq (:seq rec)}]}

               :idempotent
               {:ok? true
                :applied? false
                :idempotent? true
                :table table
                :record existing
                :unpinned-cids #{}
                :effects []}

               :advance
               (let [prev-chain (vec (or (get-in table [:chains k])
                                         (when existing [existing])
                                         []))
                     delta-err (when (and (= :delta (:mode rec)) strict-delta?)
                                 (validate-strict-delta existing prev-chain rec))]
                 (if delta-err
                   {:ok? false
                    :applied? false
                    :error delta-err
                    :table table
                    :unpinned-cids #{}
                    :effects [{:fx/type :fx/diagnose
                               :code delta-err
                               :subnet (:subnet rec)
                               :path (:path rec)}]}
                   (let [prev-units (vec (get-in table [:archives k] []))
                         ;; :full AND :chunk-manifest reset active chain; :delta appends
                         reset-chain? (not= :delta (:mode rec))
                         new-chain (if reset-chain?
                                     (if (some? (:target rec)) [rec] [])
                                     (conj prev-chain rec))
                         {:keys [units evicted]}
                         (cond
                           (and reset-chain? (= :retention/archive eff-policy) (seq prev-chain))
                           (let [new-unit {:anchor-cid (:target (first prev-chain))
                                           :entries prev-chain
                                           :total-bytes (reduce + 0 (map #(schema/long0 (:size-bytes %)) prev-chain))}]
                             (enforce-archive-unit-bounds (conj prev-units new-unit)
                                                          (:max-archive-entries table)
                                                          (:max-archive-bytes table)))

                           (= :retention/archive eff-policy)
                           {:units prev-units :evicted []}

                           ;; Downgrading :retention/archive -> :retention/latest MUST emit counted eviction diagnostics!
                           :else
                           {:units [] :evicted prev-units})
                         cand-unpinned (if (or existing (seq prev-chain) (seq prev-units))
                                         (into #{} (remove (key-cids rec new-chain units))
                                               (key-cids existing prev-chain prev-units))
                                         #{})
                         bt0 (if (map? (:by-target table))
                               (:by-target table)
                               (build-by-target (:records table)))
                         bt1 (update-by-target bt0 k (:target existing) (:target rec))
                         t1 (-> table
                                (assoc-in [:records k] rec)
                                (assoc :by-target bt1)
                                (assoc-in [:chains k] new-chain)
                                (assoc-in [:archives k] units))
                         gq-raw (or (:grace-queue table) {})
                         still-pinned (when (or (seq cand-unpinned) (seq gq-raw))
                                        (direct-table-cids t1))
                         newly-unpinned (if (seq cand-unpinned)
                                          (into #{} (remove still-pinned) cand-unpinned)
                                          #{})
                         cur-ep (:current-epoch opts)
                         min-grace (schema/long0 (:min-grace-epochs table) default-min-grace-epochs)
                         gq0 (if (seq gq-raw)
                               (prune-grace-queue gq-raw still-pinned cur-ep min-grace)
                               {})
                         gq1 (if (and (schema/safe-long-int? cur-ep) (pos? min-grace) (seq newly-unpinned))
                               (reduce (fn [q c] (assoc q c (long cur-ep))) gq0 newly-unpinned)
                               gq0)
                         t2 (assoc t1 :grace-queue gq1)
                         evict-fx (mapv (fn [u]
                                          {:fx/type :fx/diagnose
                                           :code :archive-entry-evicted
                                           :subnet (:subnet rec)
                                           :path (:path rec)
                                           :evicted-cid (:anchor-cid u)
                                           :evicted-cids (vec (unit-cids u))})
                                        evicted)]
                     {:ok? true
                      :applied? true
                      :table t2
                      :record rec
                      :unpinned-cids newly-unpinned
                      :effects evict-fx})))))))))))

(defn fold-records
  "Deterministic pure left-fold of `records` over `apply-record`.
   Returns `{:table table' :applied-count n :effects [...]}`."
  ([table records]
   (fold-records table records {}))
  ([table records opts]
   (reduce
    (fn [{:keys [table applied-count effects]} rec]
      (let [res (apply-record table rec opts)]
        {:table (:table res)
         :applied-count (if (:applied? res) (inc applied-count) applied-count)
         :effects (into effects (:effects res))}))
    {:table table :applied-count 0 :effects []}
    (or records []))))

(defn resolve-record
  "Returns the active non-tombstoned record at `[subnet path]`, or `nil` if absent/tombstoned."
  [table subnet path]
  (let [rec (get-in table [:records [(str subnet) (str path)]])]
    (when (and rec (some? (:target rec)))
      rec)))

(defn pinned-cids
  "Returns the complete set of protected CIDs in `table`: direct heads + active delta chains +
   archived chain units + `:pinned-checkpoints` + `:grace-queue` entries within `min-grace-epochs`
   of `:current-epoch` + `:external-pinned-cids`."
  ([table] (pinned-cids table {}))
  ([table {:keys [external-pinned-cids current-epoch]}]
   (let [direct (direct-table-cids table)
         min-grace (schema/long0 (:min-grace-epochs table) default-min-grace-epochs)
         grace-active (keys (prune-grace-queue (:grace-queue table) direct current-epoch min-grace))
         ext (keep schema/normalize-cid64 (or external-pinned-cids []))]
     (into direct (concat grace-active ext)))))

(defn- extract-release-asset-cids
  [rel]
  (when (map? rel)
    (let [assets (vals (or (:assets rel) {}))
          top-cids (keep schema/normalize-cid64 [(:release-cid rel) (:headers-config-cid rel)])
          asset-cids (keep #(schema/normalize-cid64 (or (:cid %) (get % "cid"))) assets)]
      (concat top-cids asset-cids))))

(defn- conj-cid! [acc raw] (if-let [c (schema/normalize-cid64 raw)] (conj! acc c) acc))
(defn- conj-cids! [acc xs] (reduce conj-cid! acc xs))
(defn- conj-entry-cid! [acc e] (conj-cid! acc (if (string? e) e (schema/kget e :target :cid))))

(defn- conj-ptr-map-cids!
  [acc m]
  (reduce-kv (fn [a _ v]
               (let [p (if (and (map? v) (:pointer v)) (:pointer v) v)]
                 (conj-cid! a (or (:pointer/target p) (:target p) (:cid p)))))
             acc m))

(defn- conj-chain-map-cids!
  [acc m]
  (reduce-kv (fn [a _ c] (if (sequential? c) (reduce conj-entry-cid! a c) a)) acc m))

(defn- conj-archive-map-cids!
  [acc m]
  (reduce-kv (fn [a _ us] (if (sequential? us) (reduce #(reduce conj-entry-cid! %1 (or (:entries %2) [%2])) a us) a)) acc m))

(defn- conj-release-cids! [acc rel] (if (map? rel) (reduce conj! acc (extract-release-asset-cids rel)) acc))

(defn unified-record-table
  "Returns the unified Record table from `state-or-table` (`[:durable :records]`, `:record-table`,
   or bare table map), or `nil` if absent."
  [s]
  (when (map? s)
    (some #(when (map? %) %) [(get-in s [:durable :records]) (:record-table s) (when (map? (:records s)) s)])))

(defn matching-pointer-keys-for-target
  "BIP-066 Wave 1: O(1) reverse lookup of active pointer keys `[subnet path]` in `state` whose
   normalized target equals `ncid`, using `[:by-target]` of the unified record table with legacy map fallback
   only when legacy maps are non-empty or `:by-target` is absent."
  [state ncid]
  (if-not (and (map? state) (some? ncid))
    #{}
    (let [rt (unified-record-table state)
          recs (:records rt)
          bt (:by-target rt)
          rt-keys (cond
                    (map? bt) (get bt ncid #{})
                    (seq recs) (reduce-kv (fn [acc k rec]
                                            (if (= (:target rec) ncid) (conj acc k) acc))
                                          #{}
                                          recs)
                    :else #{})
          leg-p (:pointers state)
          leg-a (:artifact-pointers state)
          leg-s (:storage-pointers state)]
      (if-not (or (seq leg-p) (seq leg-a) (seq leg-s))
        rt-keys
        (let [leg-merged (merge leg-p leg-a leg-s)]
          (reduce-kv
           (fn [acc k ptr]
             (if (and (not (and (map? recs) (contains? recs k)))
                      (= (schema/normalize-cid64 (:pointer/target ptr)) ncid))
               (conj acc k)
               acc))
           rt-keys
           leg-merged))))))

(defn collect-state-pinned-cids
  "Shared pure pin-closure collector (`Axiom L2`) for production GC & cache eviction shells
   (`node_main.cljs`, `shell/light_node.clj`, `shell/browser.cljc`, `shell/light_node_shared.cljc`).
   Collects all active protected CIDs across `:record-table`, `:pinned-cids`, `:pinned-checkpoint-cids`,
   `:pointers`, `:artifact-pointers`, `:storage-pointers`, `:capabilities`, `:pointer-chains`,
   `:pointer-archives`, `:active-release`/`:lkg-release` assets, and caller-supplied `external-cids`
   (BIP-017a chunk children + `config/*` deploy assets)."
  ([state] (collect-state-pinned-cids state nil))
  ([state external-cids]
   (let [acc (reduce #(if-let [rt %2] (reduce conj! %1 (pinned-cids rt)) %1)
                     (transient #{})
                     [(get-in state [:durable :records]) (:record-table state) (get-in state [:data :record-table]) (get-in state [:governance :record-table])])
         acc (reduce conj-cids! acc [(:pinned-cids state) (:pinned-checkpoint-cids state)
                                     (get-in state [:data :pinned-checkpoint-cids]) external-cids])
         acc (reduce conj-ptr-map-cids! acc [(:pointers state) (get-in state [:data :pointers])
                                             (:artifact-pointers state) (:storage-pointers state)
                                             (:capabilities state) (get-in state [:governance :pointers])])
         acc (-> acc
                 (conj-chain-map-cids! (:pointer-chains state))
                 (conj-chain-map-cids! (get-in state [:data :pointer-chains]))
                 (conj-archive-map-cids! (:pointer-archives state))
                 (conj-release-cids! (:active-release state))
                 (conj-release-cids! (:lkg-release state)))]
     (persistent! acc))))

;; =============================================================================
;; BIP-064 Wave 1 (`P5`): Canonical `:record-table` State Projection & Apply Helpers
;; =============================================================================

(defn record->pointer
  "Returns the signed `:pointer/*` map for `rec` (`:raw-pointer` if attached, else synthesized)."
  [rec]
  (when (map? rec)
    (or (:raw-pointer rec)
        (cond-> {:pointer/subnet (:subnet rec) :pointer/path (:path rec)
                 :pointer/authority (:authority rec) :pointer/seq (:seq rec)
                 :pointer/leader-term (schema/long0 (:leader-term rec))
                 :pointer/target (:target rec) :pointer/mode (or (:mode rec) :full)}
          (:prev-cid rec) (assoc :pointer/prev-cid (:prev-cid rec))
          (:anchor-cid rec) (assoc :pointer/anchor-cid (:anchor-cid rec))
          (some? (:chain-depth rec)) (assoc :pointer/chain-depth (:chain-depth rec))))))

(defn- unwrap-cap-entry [v] (when (map? v) (if (map? (:pointer v)) (:pointer v) v)))
(defn- records-of [state] (or (:records (unified-record-table state)) {}))

(defn- resolve-rec
  [state subnet path live? leg-fn]
  (when (and (map? state) subnet path)
    (let [k [(str subnet) (str path)]
          rt (:records (unified-record-table state))]
      (if (and (map? rt) (contains? rt k))
        (let [rec (get rt k)] (when (= live? (some? (:target rec))) (record->pointer rec)))
        (leg-fn k)))))

(defn state-resolve-pointer
  "Canonical read of active non-tombstoned `:pointer/*` at `[subnet path]` from `:record-table`."
  [state subnet path]
  (resolve-rec state subnet path true
               #(when-let [p (some (fn [ks] (get-in state [ks %])) [:storage-pointers :artifact-pointers :pointers])]
                  (when (:pointer/target p) p))))

(defn capability-path?
  "Returns true if `path` matches a canonical capability or bounty capability path."
  [path]
  (boolean (re-find #"(?:^(?:capability|bounty)/|/capability/)" (str path))))

(defn state-resolve-tombstone
  "Canonical read of tombstoned `:pointer/*` at `[subnet path]` from `:record-table`
   with restart-safe legacy fallback across `:artifact-tombstones` and nil-target `:pointers`."
  [state subnet path]
  (resolve-rec state subnet path false
               #(or (get-in state [:artifact-tombstones %])
                    (when-let [p (some (fn [ks] (get-in state [ks %])) [:storage-pointers :artifact-pointers :pointers])]
                      (when (and (map? p) (nil? (:pointer/target p))) p)))))

(defn state-all-tombstones
  "Returns `{[subnet path] ptr}` of all active tombstones from `:record-table` over legacy maps."
  [state]
  (if-not (map? state)
    {}
    (let [leg (reduce-kv #(if (and (map? %3) (nil? (:pointer/target %3))) (assoc %1 %2 %3) %1)
                         (or (:artifact-tombstones state) {})
                         (merge (:pointers state) (:artifact-pointers state) (:storage-pointers state)))]
      (reduce-kv #(if (nil? (:target %3)) (assoc %1 %2 (record->pointer %3)) (dissoc %1 %2)) leg (records-of state)))))

(defn state-resolve-capability
  "Canonical read of active capability `:pointer/*` at `[subnet path]` from `:record-table`
   with restart-safe fallback to legacy `:capabilities`."
  [state subnet path]
  (resolve-rec state subnet path true
               #(when-let [p (unwrap-cap-entry (get-in state [:capabilities %]))]
                  (when (:pointer/target p) p))))

(defn state-all-capabilities
  "Returns `{[subnet path] ptr}` of all active capability pointers from `:record-table` over legacy `:capabilities`."
  [state]
  (if-not (map? state)
    {}
    (let [leg (reduce-kv #(let [p (unwrap-cap-entry %3)] (if (:pointer/target p) (assoc %1 %2 p) %1))
                         {} (or (:capabilities state) {}))]
      (reduce-kv #(if (and (map? %3) (or (:capability? %3) (capability-path? (second %2)) (contains? leg %2)))
                    (if (:target %3) (assoc %1 %2 (record->pointer %3)) (dissoc %1 %2))
                    %1)
                 leg (records-of state)))))

(defn attach-read-index
  "Single-authority helper attaching derived `:read-index` `ri` onto `state` when changed."
  [state ri]
  (if (and (map? state) (some? ri) (not (identical? ri (:read-index state)))) (assoc state :read-index ri) state))

(defn strip-read-index
  "Single-authority helper stripping ephemeral `:read-index` from `state` before persistence."
  [state]
  (if (map? state) (dissoc state :read-index) state))

(defn set-record-table
  "Single-authority helper attaching an updated `:record-table` onto `state`."
  [state rt]
  (if (map? state) (assoc state :record-table rt) state))

(defn put-unified-record-table
  "BIP-081 W5 (CC-5.1): Single-authority helper storing updated unified Record table `rt`
   into `state-or-table` (preferring `[:durable :records]`, or updating `:record-table`
   when mounted on a sub-domain map)."
  [s rt]
  (if-not (map? s)
    rt
    (cond
      (map? (:durable s)) (assoc-in s [:durable :records] rt)
      (contains? s :record-table) (assoc s :record-table rt)
      (map? (:records s)) rt
      :else (assoc-in s [:durable :records] rt))))

(defn state-min-seq
  "Canonical monotonic sequence floor at `[subnet path]` from `:record-table` and legacy maps."
  [state subnet path]
  (if-not (and (map? state) subnet path)
    0
    (let [k [(str subnet) (str path)]]
      (reduce (fn [acc p]
                (let [v (get-in state p)]
                  (if (schema/safe-long-int? v) (max acc (long v)) acc)))
              0
              [[:durable :records :records k :seq] [:record-table :records k :seq] [:storage-min-seqs k] [:artifact-min-seqs k]
               [:storage-pointers k :pointer/seq] [:artifact-pointers k :pointer/seq]
               [:artifact-tombstones k :pointer/seq] [:pointers k :pointer/seq]]))))

(defn state-chain-info
  "Canonical delta-chain metadata at `[subnet path]` derived from unified record table `:chains`."
  [state subnet path]
  (when (and (map? state) subnet path)
    (let [k [(str subnet) (str path)]
          ch (get-in (unified-record-table state) [:chains k])]
      (if (seq ch)
        (let [cids (into [] (keep :target) ch)]
          {:anchor-cid (first cids) :chain-cids cids
           :chain-bytes (reduce + 0 (map #(schema/long0 (:size-bytes %)) ch))
           :base-bytes (schema/long0 (:size-bytes (first ch)))})
        (get-in state [:storage-chains k])))))

(defn state-all-pointers
  "Returns `{[subnet path] ptr}` of all active pointers from `:record-table` over legacy maps."
  [state]
  (if-not (map? state)
    {}
    (reduce-kv #(if (:target %3) (assoc %1 %2 (record->pointer %3)) (dissoc %1 %2))
               (merge (:pointers state) (:artifact-pointers state) (:storage-pointers state))
               (records-of state))))

(defn extract-legacy-state-pointers
  "Extracts legacy pointer maps from `state` with `:raw-pointer` attached and `[sub path]` keys preserved."
  [state]
  (when (map? state)
    (let [as-rec (fn [cap? [k v]]
                   (when-let [p (unwrap-cap-entry v)]
                     (cond-> (assoc p :raw-pointer p)
                       cap? (assoc :capability? true)
                       (and (:pointer/tombstone? p) (not (contains? p :pointer/target))) (assoc :pointer/target nil)
                       (and (vector? k) (= 2 (count k)))
                       (assoc :pointer/subnet (or (:pointer/subnet p) (:subnet p) (first k))
                              :pointer/path (or (:pointer/path p) (:path p) (second k))))))]
      (concat
       (keep #(as-rec true %) (:capabilities state))
       (mapcat #(keep (partial as-rec false) %)
               [(get-in state [:governance :pointers]) (:storage-pointers state)
                (:artifact-tombstones state) (:artifact-pointers state) (:pointers state)])))))

(defn fold-pointer-records
  "Folds `ptrs` into unified record table (`[:durable :records]` / `:record-table`) via `fold-records` (`apply-record`)."
  ([state ptrs] (fold-pointer-records state ptrs {:strict-delta? false}))
  ([state ptrs opts]
   (let [res (fold-records (or (unified-record-table state) (init-record-table))
                           (keep #(when (map? %) (if (:raw-pointer %) % (assoc % :raw-pointer %))) ptrs)
                           opts)]
     (assoc res :state (if (pos? (:applied-count res)) (put-unified-record-table state (:table res)) state)))))

(defn fold-tombstones
  "Folds a `{[subnet path] tomb-entry}` map into `(:record-table state)` as canonical `nil`-target tombstones."
  [state tombs-map]
  (fold-pointer-records
   state
   (for [[k v] (or tombs-map {}) :when (and (vector? k) (= 2 (count k)) (map? v))
         :let [p (assoc v :pointer/subnet (str (first k)) :pointer/path (str (second k)) :pointer/target nil
                        :pointer/seq (if (contains? v :pointer/seq) (:pointer/seq v) (or (:seq v) 0))
                        :pointer/leader-term (long (or (:pointer/leader-term v) (:leader-term v) 0)))]]
     (assoc p :raw-pointer p))
   {:strict-delta? false}))

(defn lift-legacy-pointers-to-record-table
  "One-time read-boundary lift (`BIP-064 Wave 1–2`): folds legacy pointer maps into `:record-table`."
  [state]
  (if (map? state) (:state (fold-pointer-records state (extract-legacy-state-pointers state) {:strict-delta? false})) state))

(defn lift-and-strip-legacy-pointers
  "Persistence-boundary helper (`BIP-064 Wave 2`): lifts legacy pointers into `:record-table` and drops legacy keys."
  [state]
  (if (map? state) (dissoc (lift-legacy-pointers-to-record-table state) :pointers :artifact-pointers :storage-pointers) state))

(defn apply-pointer-record
  "Applies a signed `:pointer/*` map into unified record table strictly via `apply-record`."
  ([state ptr] (apply-pointer-record state ptr {}))
  ([state ptr opts]
   (let [rt0 (or (unified-record-table state) (init-record-table))
         k [(str (or (:pointer/subnet ptr) (:subnet ptr) "")) (str (or (:pointer/path ptr) (:path ptr) ""))]
         rt1 (if (contains? (:records rt0) k)
               rt0
               (if-let [leg (or (unwrap-cap-entry (get-in state [:capabilities k]))
                                (some #(get-in state [% k]) [:storage-pointers :artifact-pointers :artifact-tombstones :pointers]))]
                 (let [ex (:record (normalize-record (assoc leg :raw-pointer leg)))
                       ch (some->> (get-in state [:storage-chains k :chain-cids]) seq (mapv #(hash-map :target % :cid %)))]
                   (cond-> rt0 ex (assoc-in [:records k] ex) ch (assoc-in [:chains k] ch)))
                 rt0))
         in-rec (cond-> (assoc ptr :raw-pointer ptr)
                  (:size-bytes opts) (assoc :size-bytes (long (:size-bytes opts)))
                  (:capability? opts) (assoc :capability? true))
         res (apply-record rt1 in-rec opts)]
     (assoc res :state (if (:applied? res) (put-unified-record-table state (:table res)) state)))))

;; =============================================================================
;; BIP-081 W5 (CC-5.1): Mounted Prefix Views, Idempotent Boot Normalizer & Rollback
;; =============================================================================

(defn- filter-prefix-map
  [m pre]
  (if (map? m)
    (reduce-kv (fn [a k v] (if (and (vector? k) (str/starts-with? (str (second k)) pre)) (assoc a k v) a)) {} m)
    {}))

(defn prefix-records
  "Pure view returning `{[subnet path] rec}` for all records under `prefix` in `state-or-table`."
  [state-or-table prefix]
  (filter-prefix-map (:records (unified-record-table state-or-table)) (str prefix)))

(defn mount-prefix-view
  "BIP-081 W5 (CC-5.1): Projects a pure prefix-scoped view over the unified Record table
   with per-prefix retention policy and filtered `:records`, `:chains`, and `:archives`."
  [state-or-table prefix]
  (let [rt (or (unified-record-table state-or-table) (init-record-table))
        pre (str prefix)]
    {:prefix pre
     :retention-policy (resolve-prefix-retention rt pre)
     :records (filter-prefix-map (:records rt) pre)
     :chains (filter-prefix-map (:chains rt) pre)
     :archives (filter-prefix-map (:archives rt) pre)}))

(defn- strip-runtime-keys
  [state]
  (if-not (map? state)
    state
    (let [s1 (apply dissoc state runtime-ephemeral-keys)]
      (if (map? (:durable s1)) (update s1 :durable #(apply dissoc % runtime-ephemeral-keys)) s1))))

(defn normalize-durable-records-on-boot
  "BIP-081 W5 (CC-5.1): Pure, strictly idempotent local boot normalizer lifting legacy
   `:record-table`, 5 domain sub-tables (`:circle`, `:data`, `:faucet`, `:governance`, `:physics`),
   and legacy pointer maps into the single unified `[:durable :records]` table, while stripping
   all runtime ephemeral keys (`:connected?`, `:connection-error`, `:kernel`, `:rt-slots`, `:read-index`).
   Non-destructive by default (`:prune-legacy? false`, §6 Human Anchor gate)."
  ([state] (normalize-durable-records-on-boot state {}))
  ([state {:keys [prune-legacy?]}]
   (if-not (map? state)
     state
     (let [clean (strip-runtime-keys state)
           base-rt (or (unified-record-table clean) (init-record-table))
           seed-rt (init-record-table (select-keys base-rt [:retention-policy :max-archive-entries :max-archive-bytes :min-grace-epochs :prefix-policies]))
           all-tables (keep #(when (map? %) %) (concat [(get-in clean [:durable :records]) (:record-table clean)]
                                                       (map #(get-in clean [% :record-table]) sub-table-domain-keys)))
           all-recs (->> (concat (mapcat #(vals (:records %)) all-tables) (extract-legacy-state-pointers clean))
                         (filter map?)
                         (sort-by (fn [r] [(str (schema/kget r :subnet :pointer/subnet))
                                           (str (schema/kget r :path :pointer/path))
                                           (schema/long0 (schema/kget r :leader-term :pointer/leader-term))
                                           (schema/long0 (schema/kget r :seq :pointer/seq))
                                           (str (schema/kget r :target :pointer/target))])))
           mg #(apply merge {} (keep % all-tables))
           unified (assoc (:table (fold-records seed-rt all-recs {:strict-delta? false}))
                          :chains (mg :chains)
                          :archives (mg :archives)
                          :pinned-checkpoints (reduce into #{} (keep :pinned-checkpoints all-tables))
                          :grace-queue (mg :grace-queue))
           s1 (assoc-in clean [:durable :records] unified)]
       (if prune-legacy?
         (reduce #(if (map? (get %1 %2)) (update %1 %2 dissoc :record-table) %1)
                 (dissoc s1 :record-table :pointers :artifact-pointers :storage-pointers)
                 sub-table-domain-keys)
         (cond-> s1 (contains? clean :record-table) (assoc :record-table unified)))))))

(defn apply-revocation-tombstone
  "BIP-081 W5 (CC-5.2): Writes a canonical `nil`-target Record tombstone at `path` into the
   unified Record table (`[:durable :records]` / `:record-table`)."
  [state-or-table {:keys [subnet path domain id issuer record seq leader-term]}]
  (let [rt0 (or (unified-record-table state-or-table) (mount-record-table))
        sub (if (schema/non-blank-str? subnet) subnet "global")
        cur-seq (schema/long0 (get-in rt0 [:records [sub path] :seq]))
        nxt-seq (if (and (integer? seq) (>= seq 0)) (max (long seq) (inc cur-seq)) (inc cur-seq))
        raw-ptr (cond-> {:pointer/subnet sub :pointer/path path :pointer/target nil :pointer/seq nxt-seq
                         :revocation/domain domain :revocation/id id}
                  issuer (assoc :revocation/issuer issuer)
                  record (assoc :revocation/record record))
        res (apply-record rt0 {:subnet sub :path path :target nil :seq nxt-seq
                               :leader-term (if (and (integer? leader-term) (>= leader-term 0)) (long leader-term) 0)
                               :mode :full :raw-pointer raw-ptr}
                          {:strict-delta? false})]
    (if-not (:ok? res)
      res
      (let [rt' (:table res)]
        {:ok? true :state (put-unified-record-table state-or-table rt') :table rt' :path path :effects (:effects res)}))))

(defn revocation-tombstone-entries
  "BIP-081 W5 (CC-5.2): Pure view returning `[domain raw-id]` pairs from `nil`-target tombstones
   under `\"grant/\"` in the unified Record table."
  [state-or-table]
  (reduce-kv
   (fn [acc [_ path] rec]
     (if (and (map? rec) (nil? (:target rec)))
       (let [segs (str/split (str path) #"/")
             rp (:raw-pointer rec)
             dom (or (:revocation/domain rp)
                     (get {"principal" :principals "deploy-authority" :deploy-authorities "lease" :leases} (second segs) :grants))
             rid (or (:revocation/id rp) (last segs))]
         (if rid (conj acc [dom rid]) acc))
       acc))
   []
   (prefix-records state-or-table "grant/")))

(defn denormalize-durable-records-for-rollback
  "BIP-081 W5 (CC-5.1): Tested non-destructive rollback down-path projecting unified
   `[:durable :records]` back into legacy `:record-table` and present domain sub-tables
   so canary rollback to an `N-1` binary preserves every record without data loss."
  ([state] (denormalize-durable-records-for-rollback state {}))
  ([state _opts]
   (if-not (map? state)
     state
     (let [clean (strip-runtime-keys state)
           rt (or (unified-record-table clean) (init-record-table))
           d (dissoc (or (:durable clean) {}) :records)
           s2 (assoc (if (seq d) (assoc clean :durable d) (dissoc clean :durable)) :record-table rt)]
       (reduce #(if (map? (get %1 %2))
                  (assoc-in %1 [%2 :record-table] (:table (fold-records (init-record-table) (vals (prefix-records rt (str (name %2) "/"))) {:strict-delta? false})))
                  %1)
               s2
               sub-table-domain-keys)))))
