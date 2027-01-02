(ns bitecho.primitive.pointer
  "Layer-2 Frozen Protocol Primitive: Unified Record Table, Authority-Signed Pointers,
   BIP-035 Delta/Archive Chain Fencing, RFC 6962 Merkle Proofs, and `:record/put` Codec (`BIP-082-W2a`).
   - Consolidates `core.record`, `core.record-codec`, and the Pointer/Merkle/DAC half of `core.data`.
   - Enforces `[leader-term seq]` fencing, equal-seq equivocation rejection, path-prefix ACLs,
     typed proof verifiers (`:self`, `:pop`, `:quorum`, `:acme-key-auth`, `:cert`, `:zone`, `:dac`,
     `:home-set`, `:anchor`), and chain-atomic archival retention.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 upward or `blob` dependencies."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.grant :as grant]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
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

(def ^:private data-norm-pk
  #(or (principal/canonical-raw32-hex %)
       (schema/normalize-hex %)))

(defn canonical-pointer-map
  "Produces the canonical Pointer map (without `:pointer/sig`) used for deterministic Fressian signing.
   BIP-035: Keeps `:full` (`reset!`) maps byte-identical to v1 (`0` extra keys);
   `:delta` (`swap!`) pointers include `:pointer/mode :delta`, `:pointer/prev-cid`,
   `:pointer/anchor-cid`, and `:pointer/chain-depth`."
  [pointer]
  (let [auth (schema/normalize-hex (:pointer/authority pointer))
        sub (str (:pointer/subnet pointer))
        path (str (:pointer/path pointer))
        seq-num (long (:pointer/seq pointer 0))
        target (when-let [t (:pointer/target pointer)] (schema/normalize-hex t))
        proof (or (:pointer/proof pointer) {:proof/type :self})
        raw-mode (:pointer/mode pointer)
        delta? (or (= raw-mode :delta) (= (str raw-mode) "delta"))]
    (cond-> {:pointer/authority auth
             :pointer/subnet sub
             :pointer/path path
             :pointer/seq seq-num
             :pointer/target target
             :pointer/proof proof}
      delta?
      (assoc :pointer/mode :delta
             :pointer/prev-cid (schema/normalize-hex (:pointer/prev-cid pointer))
             :pointer/anchor-cid (schema/normalize-hex (:pointer/anchor-cid pointer))
             :pointer/chain-depth (schema/long0 (:pointer/chain-depth pointer)))
      (some? (:pointer/leader-term pointer))
      (assoc :pointer/leader-term (long (:pointer/leader-term pointer)))
      (some? (:pointer/expires pointer))
      (assoc :pointer/expires (long (:pointer/expires pointer)))
      (some? (:pointer/issued-epoch pointer))
      (assoc :pointer/issued-epoch (long (:pointer/issued-epoch pointer)))
      (some? (:pointer/expires-epoch pointer))
      (assoc :pointer/expires-epoch (long (:pointer/expires-epoch pointer))))))

(defn canonical-pointer-signing-payload
  "Returns the domain-separated canonical structure signed by `:pointer/authority`.
   Uses `\"bitecho-pointer-v1\"` for standard `:full` moves and `\"bitecho-pointer-v2\"`
   for BIP-035 `:delta` (`swap!`) moves so legacy v1 validators fail closed."
  [pointer]
  (let [canon (canonical-pointer-map pointer)
        tag (if (= :delta (:pointer/mode canon))
              "bitecho-pointer-v2"
              "bitecho-pointer-v1")]
    [tag canon]))

(defn sign-pointer
  "Signs `pointer` with `authority-privkey` over its canonical Fressian payload."
  [authority-privkey pointer]
  (let [canon (canonical-pointer-map pointer)
        payload (canonical-pointer-signing-payload canon)
        sig-hex (:sig (principal/prove authority-privkey payload))]
    (assoc canon :pointer/sig (str/lower-case sig-hex))))

(defn create-pop-proof
  "Constructs an agent Proof-of-Possession (`:pop`) map for a directory Pointer,
   supporting optional `:prev-privkey` / `:prev-pubkey` key-rotation continuity."
  ([agent-privkey agent-pubkey authority-pubkey subnet path target-cid]
   (create-pop-proof agent-privkey agent-pubkey authority-pubkey subnet path target-cid nil))
  ([agent-privkey agent-pubkey authority-pubkey subnet path target-cid opts]
   (let [norm-agent (schema/normalize-hex agent-pubkey)
         norm-auth (schema/normalize-hex authority-pubkey)
         norm-prev (schema/normalize-hex (:prev-pubkey opts))
         norm-target (schema/normalize-hex target-cid)
         tuple ["bitecho-pointer-pop-v1"
                norm-auth
                (str subnet)
                (str path)
                norm-target
                norm-agent
                (or norm-prev "")]
         pop-sig (:sig (principal/prove agent-privkey tuple))
         rot-sig (when (and (:prev-privkey opts) norm-prev)
                   (:sig (principal/prove (:prev-privkey opts) tuple)))]
     (cond-> {:proof/type :pop
              :agent-pubkey norm-agent
              :pop-sig (str/lower-case pop-sig)}
       (and norm-prev rot-sig)
       (assoc :prev-pubkey norm-prev
              :rotation-sig (str/lower-case rot-sig))))))

(defn valid-principal-or-spki?
  "Returns true iff `s` is a checksum-verified v1 `echp1...` Principal ID or a legacy v0 64/88-hex Ed25519 key."
  [s]
  (boolean
   (when-let [h (schema/normalize-hex s)]
     (cond
       (str/starts-with? h "echp1") (:ok? (crypto/bech32m->principal h))
       (and (= 88 (count h)) (str/starts-with? h principal/ed25519-spki-prefix-hex)) (re-matches #"[0-9a-f]{88}" h)
       (= 64 (count h)) (re-matches #"[0-9a-f]{64}" h)
       :else false))))

(defn- normalize-spki-hex
  "Canonicalizes checksum-verified v1 `echp1...` Principal IDs, 64-char raw, or 88-char SPKI DER Ed25519 hex."
  [s]
  (principal/canonical-principal-id s {:allow-v0? true}))

(defn create-directory-entity-proof
  "Constructs a BIP-024 `:directory-entity` quorum proof (`threshold >= 1`, supporting 1-of-1
   sovereign individuals and k-of-n circles) with canonical 88-char SPKI DER pubkeys and
   optional `:incoming-pop-signatures` for key rotation."
  ([signer-maps subnet path seq-num target-cid owner-threshold owner-pubkeys]
   (create-directory-entity-proof signer-maps subnet path seq-num target-cid owner-threshold owner-pubkeys nil))
  ([signer-maps subnet path seq-num target-cid owner-threshold owner-pubkeys opts]
   (let [norm-target (schema/normalize-hex target-cid)
         canon-owners (->> owner-pubkeys (keep normalize-spki-hex) distinct sort vec)
         tuple ["bitecho-pointer-directory-entity-v2"
                (str subnet)
                (str path)
                (long seq-num)
                (or norm-target "tombstone")]
         sigs (into (sorted-map)
                    (keep (fn [{:keys [pubkey privkey]}]
                            (when-let [pk (normalize-spki-hex pubkey)]
                              [pk (:sig (principal/prove privkey tuple))])))
                    signer-maps)
         incoming-pops (when (seq (:incoming-signers opts))
                         (into (sorted-map)
                               (keep (fn [{:keys [pubkey privkey]}]
                                       (when-let [pk (normalize-spki-hex pubkey)]
                                         (let [pt ["bitecho-pointer-incoming-pop-v2" (str subnet) (str path) (long seq-num) pk]]
                                           [pk (:sig (principal/prove privkey pt))]))))
                               (:incoming-signers opts)))]
     (cond-> {:proof/type :directory-entity
              :owner-threshold (long owner-threshold)
              :owner-pubkeys canon-owners
              :signatures sigs}
       incoming-pops (assoc :incoming-pop-signatures incoming-pops)))))

(defn create-quorum-proof
  "Constructs a threshold `:quorum` proof signed by a collection of `{:pubkey :privkey}` signers."
  [signer-maps subnet path seq-num target-cid]
  (let [norm-target (schema/normalize-hex target-cid)
        tuple ["bitecho-pointer-quorum-v1" (str subnet) (str path) (long seq-num) (or norm-target "tombstone")]
        sigs (into {}
                   (map (fn [{:keys [pubkey privkey]}]
                          (let [pk (normalize-spki-hex pubkey)
                                s (:sig (principal/prove privkey tuple))]
                            [pk (str/lower-case s)])))
                   signer-maps)]
    {:proof/type :quorum
     :signatures sigs}))

(defn- norm-signer-id
  [pk]
  (if (and (string? pk) (str/starts-with? (schema/lower-trim pk) "echp1"))
    (let [r (principal/normalize-id pk {:allow-v0? false})]
      (when (:ok? r) (:principal-id r)))
    (normalize-spki-hex pk)))

(defn canonical-dac-string
  "Canonical ID preimage string for a `bitecho-dac-v1` delegation/anchor DAC."
  [dac]
  (when (map? dac)
    (let [anchor-pk (schema/normalize-hex (or (:anchor-pubkey dac) (get dac "anchor_pubkey") (get dac "anchor-pubkey")))
          agent-pk (schema/normalize-hex (or (:agent-pubkey dac) (get dac "agent_pubkey") (get dac "agent-pubkey")))
          iss-ep (long (or (:issued-epoch dac) (get dac "issued_epoch") 0))
          exp-ep (long (or (:expires-epoch dac) (get dac "expires_epoch") 0))
          max-spend (long (or (:max-spend-per-epoch dac) (get dac "max_spend_per_epoch") 0))
          raw-scopes (schema/kget dac :scopes "scopes")
          sorted-scopes (when (sequential? raw-scopes)
                          (vec (sort (distinct (map #(str/lower-case (name %)) raw-scopes)))))]
      (when (and anchor-pk agent-pk (seq sorted-scopes))
        (grant/format-dac-v1-signing-str anchor-pk agent-pk iss-ep exp-ep max-spend sorted-scopes)))))

(defn canonical-dac-id
  "Canonical `dac_id` for a `bitecho-dac-v1` DAC: lowercase hex SHA-256 of `(canonical-dac-string dac)`."
  [dac]
  (when-let [s (canonical-dac-string dac)]
    (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes s)))))

(defn verify-dac
  "BIP-040 Wave A1 / Slice P2-B: Single canonical pure `.cljc` verifier for Delegated Agent
   Certificates (DACs). Delegates directly to `bitecho.core.grant/verify-dac-v1`, preserving
   exact legacy error strings & return map shape."
  ([dac] (grant/verify-dac-v1 dac {}))
  ([dac opts] (grant/verify-dac-v1 dac opts)))

(defn verify-anchor-dac
  "Pure Sans-IO Lock 1 (#15) verifier for a parent-issued `bitecho-dac-v1` DAC
   authorizing `expected-agent-hex` to publish `anchor/*` pointers.
   Delegates directly to the canonical `verify-dac` (BIP-040 Wave A1)."
  [dac expected-agent-hex trust-anchor-set current-epoch revoked-dac-ids]
  (boolean
   (:ok? (verify-dac dac {:expected-agent-pubkey expected-agent-hex
                          :trust-anchors trust-anchor-set
                          :current-epoch current-epoch
                          :revocation-ids revoked-dac-ids
                          :required-scope "anchor"}))))

(defn- authorize-path-acl
  "Checks whether `:pointer/authority` (and proof) is authorized for `:pointer/path` under `ctx`."
  [pointer ctx]
  (let [path (:pointer/path pointer)
        auth (schema/normalize-hex (:pointer/authority pointer))
        proof (:pointer/proof pointer)
        path-acl (:path-acl ctx)]
    (if (empty? path-acl)
      {:ok? false :error :missing-path-acl}
      (let [fail-diag (fn [err] {:ok? false :error err :diagnose {:fx/type :fx/diagnose :reason err :path path}})
            matched-entry (some (fn [rule]
                                  (let [m (grant/match-path-pattern (:pattern rule) path)]
                                    (when (:matched? m) (assoc rule :match m))))
                                path-acl)]
        (if-not matched-entry
          {:ok? false :error :unauthorized-pointer-path}
          (let [p-entry (:principal matched-entry)
                ptype (:type p-entry)
                match-info (:match matched-entry)
                rot-reg (:rotation-registry ctx)
                match-id? #(or (= %1 %2) (principal/principal-equal? %1 %2 rot-reg))]
            (case ptype
              :pubkey
              (if (match-id? auth (schema/normalize-hex (:pubkey p-entry)))
                {:ok? true :principal-type :pubkey}
                {:ok? false :error :unauthorized-pointer-authority})

              :self-path-owner
              (let [owner (data-norm-pk (:owner match-info))
                    norm-auth (data-norm-pk auth)
                    admitted (:admitted-members ctx)]
                (if (and owner norm-auth
                         (match-id? norm-auth owner)
                         (or (nil? admitted)
                             (some #(match-id? norm-auth (data-norm-pk %)) admitted)))
                  {:ok? true :principal-type :self-path-owner}
                  {:ok? false :error :unauthorized-pointer-authority}))

              :leader
              (let [leaders (set (map schema/normalize-hex (or (:leader-pubkeys ctx) #{})))
                    curr-leader (schema/normalize-hex (:current-leader ctx))
                    term (:pointer/leader-term pointer)]
                (cond
                  (empty? leaders) (fail-diag :missing-leader-pubkeys)
                  (not (integer? term)) {:ok? false :error :missing-leader-term}
                  (and (:min-leader-term ctx) (< (long term) (long (:min-leader-term ctx)))) {:ok? false :error :stale-leader-term}
                  (not (contains? leaders auth)) {:ok? false :error :unauthorized-pointer-authority}
                  (and curr-leader (= (long term) (schema/long0 (:min-leader-term ctx) term)) (not= auth curr-leader))
                  {:ok? false :error :not-active-leader}
                  :else {:ok? true :principal-type :leader}))

              :allowlist
              (let [allowed (set (map schema/normalize-hex (or (schema/kget p-entry :signers :pubkeys) #{})))
                    allowed-spki (set (keep normalize-spki-hex allowed))
                    norm-auth-spki (normalize-spki-hex auth)]
                (cond
                  (empty? allowed) (fail-diag :missing-allowlist-signers)
                  (or (contains? allowed auth)
                      (and norm-auth-spki (contains? allowed-spki norm-auth-spki))
                      (some #(match-id? auth %) allowed))
                  {:ok? true :principal-type :allowlist :signers allowed-spki
                   :threshold (max 1 (schema/long0 (:threshold p-entry) 1))}
                  :else {:ok? false :error :unauthorized-pointer-authority}))

              :anchor-authority-or-dac
              (let [anchors (set (map schema/normalize-hex
                                      (into (set (or (:trust-anchors ctx) #{})) (or (:signers p-entry) #{}))))
                    anchors-spki (set (keep normalize-spki-hex anchors))
                    norm-auth-spki (normalize-spki-hex auth)
                    direct? (or (contains? anchors auth)
                                (and norm-auth-spki (contains? anchors-spki norm-auth-spki))
                                (some #(match-id? auth %) anchors))]
                (if (or direct? (verify-anchor-dac (or (:dac ctx) (:dac proof)) auth anchors (:current-epoch ctx) (:revocation-ids ctx)))
                  {:ok? true :principal-type :anchor-authority-or-dac}
                  {:ok? false :error :unauthorized-pointer-authority}))

              :quorum
              (let [circle-entry (when-let [spath (:signers-path p-entry)] (get (:circle-signers ctx) spath))
                    signers (set (keep norm-signer-id (or (:signers circle-entry) (:signers p-entry) #{})))
                    threshold (long (or (:threshold circle-entry) (:threshold p-entry) 2))]
                (cond
                  (empty? signers) (fail-diag :missing-quorum-signers)
                  (and (= :quorum (:proof/type proof)) (contains? signers (norm-signer-id auth)))
                  {:ok? true :principal-type :quorum :signers signers :threshold threshold}
                  :else (fail-diag :quorum-proof-required)))

              :directory-entity
              (let [expected-auth (when (:authority p-entry) (norm-signer-id (:authority p-entry)))
                    ms (or (:owner-multisig p-entry) (:owner-multisig ctx))
                    owners (when (map? ms) (set (keep norm-signer-id (:pubkeys ms))))
                    threshold (when (map? ms) (schema/long0 (:threshold ms)))]
                (cond
                  (and expected-auth (not= (norm-signer-id auth) expected-auth)) {:ok? false :error :unauthorized-pointer-authority}
                  (not= :directory-entity (:proof/type proof)) {:ok? false :error :directory-entity-proof-required}
                  (or (not (map? ms)) (empty? owners)) {:ok? false :error :missing-prior-owner-multisig}
                  (or (< threshold 1) (> threshold (count owners))) {:ok? false :error :invalid-owner-multisig}
                  :else {:ok? true :principal-type :directory-entity :signers owners :threshold threshold
                         :incoming-pubkeys (set (keep norm-signer-id (or (:incoming-pubkeys ctx) [])))}))

              :governance
              (let [gov (or (:governance p-entry) (:governance ctx) {})
                    cold-pk (schema/normalize-hex (:cold-pubkey gov))
                    anchors (set (map schema/normalize-hex (or (:signers gov) (:signers p-entry) #{})))
                    threshold (schema/long0 (:threshold gov) 2)
                    cold-ok? (and cold-pk (= auth cold-pk))
                    quorum-ok? (and (= :quorum (:proof/type proof)) (contains? anchors auth))]
                (case (:governance/type gov)
                  :cold-key (if cold-ok? {:ok? true :principal-type :cold-key} {:ok? false :error :unauthorized-governance-authority})
                  :quorum (cond (empty? anchors) (fail-diag :missing-governance-signers)
                                quorum-ok? {:ok? true :principal-type :quorum :signers anchors :threshold threshold}
                                :else {:ok? false :error :unauthorized-governance-authority})
                  :cold-key-or-quorum (cond cold-ok? {:ok? true :principal-type :cold-key}
                                            quorum-ok? {:ok? true :principal-type :quorum :signers anchors :threshold threshold}
                                            :else {:ok? false :error :unauthorized-governance-authority})
                  {:ok? false :error :invalid-governance-policy}))

              {:ok? false :error :unknown-principal-type})))))))

(defn- cid64-hex?
  [s]
  (boolean (and (string? s) (= 64 (count s)) (re-matches #"[0-9a-f]{64}" (str/lower-case s)))))

(defn- verify-pointer-proof
  "Verifies `:pointer/proof` according to `:proof/type` and ACL context."
  [pointer acl-res ctx]
  (let [proof (or (:pointer/proof pointer) {})
        ptype (:proof/type proof)
        target (schema/normalize-hex (:pointer/target pointer))
        path (str (:pointer/path pointer))
        subnet (str (:pointer/subnet pointer))
        pseq (long (:pointer/seq pointer 0))
        dir-path? (str/starts-with? path "dir/")
        quorum-or-dir-acl? (contains? #{:quorum :directory-entity} (:principal-type acl-res))
        legacy-flat-dir? (and dir-path? (some? target) (= :pubkey (:principal-type acl-res))
                              (not= path "dir/root") (not (str/starts-with? path "dir/root/"))
                              (= 2 (count (str/split path #"/"))))
        ok-or (fn [ok? err] (if ok? {:ok? true} {:ok? false :error err}))
        blob-entry (when (and target (:blobs ctx)) (get-in (:blobs ctx) [:entries target]))
        blob-bs (or (when blob-entry (schema/kget blob-entry :bytes :blob/bytes))
                    (get-in ctx [:blob :blob/bytes])
                    (get-in ctx [:blob :bytes]))]
    (cond
      (and dir-path? (= ptype :self) (not legacy-flat-dir?))
      {:ok? false :error :directory-self-proof-forbidden}

      (and (nil? target) (= ptype :self) (not quorum-or-dir-acl?))
      {:ok? true}

      :else
      (case ptype
        :self (ok-or (not quorum-or-dir-acl?) :quorum-proof-required)

        :directory-entity
        (let [allow-v0? (not (boolean (:require-pqc-identity? ctx)))
              verify-entry (fn [sid t s]
                             (cond
                               (map? s)
                               (let [ver (principal/verify sid t s {:context :pointer :allow-v0? allow-v0? :dsa-provider (pqc/default-mldsa65-provider)})]
                                 (and (true? (:ok? ver)) (or allow-v0? (principal/pqc-signer-alg? (:signer-alg ver)))))
                               (and allow-v0? (string? s) (not (str/starts-with? sid "echp1")))
                               (boolean (:ok? (principal/verify sid t s)))
                               :else false))
              allowed (set (keep norm-signer-id (:signers acl-res)))
              threshold (schema/long0 (:threshold acl-res))
              tuple ["bitecho-pointer-directory-entity-v2" subnet path pseq (or target "tombstone")]
              valid-signers (keep (fn [[pk sig]]
                                    (let [sid (norm-signer-id pk)]
                                      (when (and sid (contains? allowed sid) (verify-entry sid tuple sig)) sid)))
                                  (:signatures proof))
              pop-sigs (or (:incoming-pop-signatures proof) {})
              incoming-ok? (every? (fn [pk]
                                     (let [sid (norm-signer-id pk)]
                                       (and sid (verify-entry sid ["bitecho-pointer-incoming-pop-v2" subnet path pseq sid]
                                                              (schema/kget pop-sigs sid pk)))))
                                   (or (:incoming-pubkeys acl-res) #{}))]
          (cond
            (< threshold 1) {:ok? false :error :invalid-owner-multisig}
            (< (count (distinct valid-signers)) threshold) {:ok? false :error :insufficient-directory-entity-signatures}
            :else (ok-or incoming-ok? :missing-or-invalid-incoming-pop)))

        :pop
        (let [agent-pub (schema/normalize-hex (:agent-pubkey proof))
              pop-sig (:pop-sig proof)
              prev-pub (schema/normalize-hex (:prev-pubkey proof))
              rot-sig (:rotation-sig proof)
              tuple ["bitecho-pointer-pop-v1" (schema/normalize-hex (:pointer/authority pointer))
                     subnet path target agent-pub (or prev-pub "")]]
          (cond
            (or (nil? agent-pub) (str/blank? (str pop-sig)) (nil? target)) {:ok? false :error :malformed-pop-proof}
            (not (:ok? (principal/verify agent-pub tuple pop-sig))) {:ok? false :error :invalid-pop-signature}
            (and prev-pub (not (and (string? rot-sig) (:ok? (principal/verify prev-pub tuple rot-sig))))) {:ok? false :error :invalid-rotation-signature}
            :else {:ok? true}))

        :quorum
        (let [allow-v0? (not (boolean (:require-pqc-identity? ctx)))]
          (ok-or (:ok? (principal/verify-threshold
                        (:signers acl-res)
                        ["bitecho-pointer-quorum-v1" subnet path pseq (or target "tombstone")]
                        (:signatures proof)
                        (schema/long0 (:threshold acl-res) 2)
                        {:context :pointer :allow-v0? allow-v0? :pqc-only? (not allow-v0?)
                         :dsa-provider (pqc/default-mldsa65-provider) :skip-context-wrap? true}))
                 :insufficient-quorum-signatures))

        :acme-key-auth
        (let [tok (:token proof)
              ka (:key-auth proof)
              expected-tok (when (str/starts-with? path "acme/challenge/") (subs path 15))
              expected-thumb (:acme-thumbprint ctx)
              eb (:bytes blob-entry)
              blob-ka (when (fressian/bytes? eb)
                        (if (= "application/fressian" (:media-type blob-entry))
                          (let [d (:value (fressian/decode-wire-bounded eb))] (when (map? d) (:key-auth d)))
                          (str/trim (fressian/bytes->utf8 eb))))]
          (ok-or (and (schema/non-blank-str? tok)
                      (or (nil? expected-tok) (= tok expected-tok))
                      (string? ka) (str/starts-with? ka (str tok ".")) (> (count ka) (inc (count tok)))
                      (or (nil? expected-thumb) (= ka (str tok "." expected-thumb)))
                      (or (nil? blob-ka) (= ka blob-ka)))
                 :invalid-acme-proof))

        :cert
        (let [norm-fp (when (string? (:fingerprint proof))
                        (-> (:fingerprint proof) str/trim str/lower-case (str/replace #"^sha-?256:" "") (str/replace ":" "") str/trim))]
          (cond
            (not (and norm-fp (re-matches #"[0-9a-f]{64}" norm-fp))) {:ok? false :error :invalid-cert-proof}
            (not (fressian/bytes? blob-bs)) {:ok? false :error :missing-cert-blob}
            :else
            (let [decoded (when (and blob-entry (= "application/fressian" (:media-type blob-entry)))
                            (:value (fressian/decode-wire-bounded blob-bs)))
                  cert-der (cond
                             (and (map? decoded) (fressian/bytes? (:cert-der decoded))) (:cert-der decoded)
                             (and (map? decoded) (string? (:cert-pem decoded))) (fressian/extract-pem-cert-der (:cert-pem decoded))
                             (map? decoded) nil
                             :else (or (fressian/extract-pem-cert-der (fressian/bytes->utf8 blob-bs)) blob-bs))]
              (ok-or (and (fressian/bytes? cert-der) (= norm-fp (fressian/bytes->hex (crypto/sha256 cert-der))))
                     :cert-fingerprint-mismatch))))

        :zone (ok-or (and (integer? (:serial proof)) (not (neg? (long (:serial proof))))) :invalid-zone-proof)

        :dac
        (let [agent-pub (normalize-spki-hex (:agent-pubkey proof))
              caps (:capabilities proof)
              path-owner (when (str/starts-with? path "dac/") (let [s (subs path 4)] (when (>= (count s) 64) (normalize-spki-hex s))))
              norm-cap #(schema/lower-trim (if (keyword? %) (name %) (str %)))
              proof-caps (when (and (sequential? caps) (seq caps)) (set (map norm-cap caps)))
              ctx-allowed (when (seq (:allowed-dac-capabilities ctx)) (set (map norm-cap (:allowed-dac-capabilities ctx))))
              eb (:bytes blob-entry)
              decoded (when (and (fressian/bytes? eb) (= "application/fressian" (:media-type blob-entry)))
                        (:value (fressian/decode-wire-bounded eb)))
              blob-scopes (when (and (map? decoded) (seq (:scopes decoded))) (set (map norm-cap (:scopes decoded))))
              blob-agent (when (and (map? decoded) (string? (:agent-pubkey decoded))) (normalize-spki-hex (:agent-pubkey decoded)))
              full-dac? (and (map? decoded) (or (contains? decoded :dac-id) (contains? decoded :signature)))
              dac-ver (when full-dac?
                        (verify-dac decoded {:expected-agent-pubkey agent-pub :trust-anchors #{(:pointer/authority pointer)}
                                             :current-epoch (:current-epoch ctx) :revocation-ids (:revocation-ids ctx)}))]
          (cond
            (or (nil? agent-pub) (nil? proof-caps)
                (and path-owner (not (principal/principal-equal? path-owner agent-pub)))
                (and blob-agent (not (principal/principal-equal? blob-agent agent-pub))))
            {:ok? false :error :invalid-dac-proof}
            (and full-dac? (not (:ok? dac-ver))) {:ok? false :error :invalid-dac-proof :detail (:error dac-ver)}
            :else (ok-or (not (or (and ctx-allowed (not (every? ctx-allowed proof-caps)))
                                  (and blob-scopes (not (every? blob-scopes proof-caps)))))
                         :dac-capability-escalation)))

        :home-set (ok-or (and (sequential? (:candidates proof)) (seq (:candidates proof))) :invalid-home-set-proof)

        :anchor
        (let [child-sid (:child-subnet proof)
              m-root (schema/normalize-hex (:merkle-root proof))
              child-ep (:child-epoch proof)]
          (cond
            (or (not (str/starts-with? path "anchor/")) (nil? child-sid) (not= path (str "anchor/" child-sid)))
            {:ok? false :error :invalid-anchor-path}
            (or (not (cid64-hex? m-root)) (not (integer? child-ep)) (neg? (long child-ep)))
            {:ok? false :error :malformed-anchor-proof}
            (not (fressian/bytes? blob-bs))
            {:ok? false :error :missing-anchor-blob}
            :else
            (let [d (:value (fressian/decode-wire-bounded blob-bs))]
              (ok-or (and (map? d) (= :subnet-state-root (:bitecho/type d))
                          (= (str child-sid) (str (:child-subnet d))) (= subnet (str (:parent-subnet d)))
                          (= m-root (schema/normalize-hex (:merkle-root d)))
                          (= (long child-ep) (long (:child-epoch d -1))) (= pseq (long (:anchor-seq d -1)))
                          (= (schema/normalize-hex (:prev-anchor-cid proof)) (schema/normalize-hex (:prev-anchor-cid d))))
                     :anchor-blob-mismatch))))

        {:ok? false :error :unknown-proof-type}))))

(defn- verify-pointer-mldsa65-pk-binding
  [auth norm-auth64 dsa-pk-hex pk-sig-hex]
  (and norm-auth64 (string? dsa-pk-hex) (string? pk-sig-hex)
       (= (* 2 pqc/mldsa65-pk-bytes) (count dsa-pk-hex))
       (= 128 (count pk-sig-hex))
       (boolean (:ok? (principal/verify auth (pqc/mldsa65-pk-binding-bytes norm-auth64 dsa-pk-hex) pk-sig-hex)))))

(defn verify-pointer
  "Purely verifies a Pointer's structure, subnet match, path-prefix ACL, Ed25519 authority signature,
   expiry window (with per-type skew tolerance), BIP-035 `:delta` invariants, and typed proof.
   Returns `{:ok? true :pointer canon-ptr}` or `{:ok? false :error <kw>}`."
  ([pointer] (verify-pointer pointer nil))
  ([pointer ctx]
   (let [raw-mode (:pointer/mode pointer)
         delta? (and (some? raw-mode) (or (= raw-mode :delta) (= (str raw-mode) "delta")))
         depth (when delta? (:pointer/chain-depth pointer))
         pfail (fn [err & [extra]]
                 (merge {:ok? false :error err :diagnose (merge {:fx/type :fx/diagnose :reason err} (select-keys extra [:sig-alg]))}
                        extra))]
     (cond
       (not (and (map? pointer)
                 (every? schema/non-blank-str? [(:pointer/authority pointer) (:pointer/subnet pointer) (:pointer/path pointer)])
                 (schema/safe-long-int? (:pointer/seq pointer))
                 (pos? (long (:pointer/seq pointer)))
                 (every? #(or (nil? %) (schema/safe-long-int? %))
                         [(:pointer/leader-term pointer) (:pointer/expires pointer)
                          (:pointer/issued-epoch pointer) (:pointer/expires-epoch pointer)])
                 (or (schema/non-blank-str? (:pointer/sig pointer))
                     (map? (:pointer/principal-proof pointer))
                     (map? (:principal-proof pointer)))))
       {:ok? false :error :malformed-pointer}

       (nil? (canonical-record-path (:pointer/path pointer)))
       {:ok? false :error :invalid-pointer-path}

       (and delta? (schema/safe-long-int? depth) (> (long depth) (long max-delta-depth)))
       {:ok? false :error :delta-depth-exceeded}

       (and delta?
            (not (and (every? cid64-hex? [(:pointer/target pointer) (:pointer/prev-cid pointer) (:pointer/anchor-cid pointer)])
                      (schema/safe-long-int? depth)
                      (<= 1 (long depth) (long max-delta-depth)))))
       {:ok? false :error :malformed-pointer}

       :else
       (let [expected-subnet (:subnet ctx)
             hosted-subnets (:hosted-subnets ctx)
             ptr-subnet (str (:pointer/subnet pointer))
             expires-epoch (:pointer/expires-epoch pointer)
             current-epoch (:current-epoch ctx)
             prev-ptr (:prev-pointer ctx)]
         (cond
           (not (or (nil? expected-subnet) (= (str expected-subnet) ptr-subnet)
                    (and (set? hosted-subnets) (contains? hosted-subnets ptr-subnet))))
           {:ok? false :error :pointer-subnet-mismatch}

           (and (some? expires-epoch) (some? current-epoch)
                (>= (long current-epoch) (+ (long expires-epoch) (max 0 (schema/long0 (:skew-epochs ctx))))))
           {:ok? false :error :pointer-expired}

           (and (map? prev-ptr) (<= (long (:pointer/seq pointer)) (long (:pointer/seq prev-ptr 0))))
           {:ok? false :error :non-monotonic-pointer-seq}

           :else
           (let [dir-path? (str/starts-with? (str (:pointer/path pointer)) "dir/")
                 acl-res (cond
                           (and (not dir-path?) (or (nil? ctx) (and (empty? (:path-acl ctx)) (true? (:replication-pin-only? ctx)))))
                           {:ok? true :principal-type :self-path-owner}
                           (or (nil? ctx) (empty? (:path-acl ctx))) {:ok? false :error :missing-path-acl}
                           :else (authorize-path-acl pointer ctx))]
             (if-not (:ok? acl-res)
               acl-res
               (let [canon (canonical-pointer-map pointer)
                     payload (canonical-pointer-signing-payload canon)
                     auth (:pointer/authority canon)
                     norm-auth64 (kp/normalize-pubkey-hex auth)
                     sig (:pointer/sig pointer)
                     sig-alg (:pointer/sig-alg pointer)
                     pinned-dsa (when (some? norm-auth64)
                                  (some (fn [[k v]]
                                          (when (and (= norm-auth64 (kp/normalize-pubkey-hex k)) (schema/non-blank-str? v))
                                            (schema/lower-trim v)))
                                        (:trusted-mldsa65-pubkeys ctx)))
                     principal-proof (schema/kget pointer :pointer/principal-proof :principal-proof)
                     pqc-sig-alg? (or (= :mldsa65 sig-alg) (= :multisig-mldsa65 sig-alg))]
                 (cond
                   (not (or (nil? sig-alg) (= :ed25519 sig-alg) (= :hybrid-ed25519-mldsa65 sig-alg) pqc-sig-alg?))
                   (pfail :unsupported-pointer-sig-alg {:sig-alg sig-alg})

                   (and pqc-sig-alg? (map? principal-proof))
                   (let [ver (principal/verify auth payload principal-proof
                                               {:context :pointer :allow-v0? false
                                                :dsa-provider (or (:dsa-provider ctx) (pqc/default-mldsa65-provider))})
                         proof-pk-hex (when (and (= :mldsa65 sig-alg) (some? (:signer-pk principal-proof)))
                                        (let [pk (:signer-pk principal-proof)]
                                          (if (string? pk) (schema/lower-trim pk) (fressian/bytes->hex pk))))]
                     (cond
                       (and pinned-dsa (= :mldsa65 sig-alg) (not= pinned-dsa proof-pk-hex))
                       (pfail :pqc-downgrade-rejected)

                       (not (and (:ok? ver) (= sig-alg (:signer-alg ver)) (principal/pqc-signer-alg? (:signer-alg ver))))
                       (pfail :invalid-pointer-pqc-signature {:detail (or (:error ver) :sig-alg-mismatch)})

                       :else
                       (let [proof-res (verify-pointer-proof canon acl-res ctx)]
                         (if-not (:ok? proof-res)
                           proof-res
                           {:ok? true :principal-type (:principal-type acl-res)
                            :pointer (assoc canon :pointer/sig-alg sig-alg :pointer/principal-proof principal-proof)}))))

                   pqc-sig-alg? (pfail :invalid-pointer-pqc-signature)
                   (and (:require-pqc-identity? ctx) (not= :hybrid-ed25519-mldsa65 sig-alg)) (pfail :pqc-identity-required)
                   (and pinned-dsa (not= :hybrid-ed25519-mldsa65 sig-alg)) (pfail :pqc-downgrade-rejected)
                   (not (:ok? (principal/verify auth payload sig))) {:ok? false :error :invalid-pointer-signature}

                   :else
                   (let [hyb? (= :hybrid-ed25519-mldsa65 sig-alg)
                         dsa-pk-hex (when (and hyb? (string? (:pointer/mldsa65-pk pointer)))
                                      (schema/lower-trim (:pointer/mldsa65-pk pointer)))]
                     (if (and pinned-dsa (not= pinned-dsa dsa-pk-hex))
                       (pfail :pqc-mldsa65-pk-mismatch)
                       (let [pqc-ok? (or (not hyb?)
                                         (let [dsa-sig-hex (:pointer/mldsa65-sig pointer)
                                               bind-ok? (verify-pointer-mldsa65-pk-binding auth norm-auth64 dsa-pk-hex (:pointer/mldsa65-pk-sig pointer))
                                               dsa-pk-b (when bind-ok? (platform/safe-try #(fressian/hex->bytes dsa-pk-hex)))
                                               dsa-sig-b (when (and bind-ok? (string? dsa-sig-hex) (= (* 2 pqc/mldsa65-sig-bytes) (count dsa-sig-hex)))
                                                           (platform/safe-try #(fressian/hex->bytes dsa-sig-hex)))]
                                           (boolean (and dsa-pk-b dsa-sig-b
                                                         (:ok? (pqc/mldsa65-verify (pqc/default-mldsa65-provider) dsa-pk-b
                                                                                   (fressian/encode-canonical (fressian/strip-untrusted-crypto-tags payload))
                                                                                   dsa-sig-b))))))]
                         (if-not pqc-ok?
                           (pfail :invalid-pointer-pqc-signature)
                           (let [proof-res (verify-pointer-proof canon acl-res ctx)]
                             (if-not (:ok? proof-res)
                               proof-res
                               (let [ipk (when-not hyb? (schema/normalize-hex (:pointer/mldsa65-pk pointer)))
                                     isig (when ipk (schema/normalize-hex (:pointer/mldsa65-pk-sig pointer)))
                                     ibind? (verify-pointer-mldsa65-pk-binding auth norm-auth64 ipk isig)]
                                 {:ok? true
                                  :principal-type (:principal-type acl-res)
                                  :pointer (cond-> (assoc canon :pointer/sig (schema/normalize-hex sig))
                                             hyb? (assoc :pointer/sig-alg :hybrid-ed25519-mldsa65
                                                         :pointer/mldsa65-sig (schema/normalize-hex (:pointer/mldsa65-sig pointer))
                                                         :pointer/mldsa65-pk (schema/normalize-hex (:pointer/mldsa65-pk pointer))
                                                         :pointer/mldsa65-pk-sig (schema/normalize-hex (:pointer/mldsa65-pk-sig pointer)))
                                             ibind? (assoc :pointer/mldsa65-pk ipk :pointer/mldsa65-pk-sig isig))})))))))))))))))))

(defn pointer-inline-mldsa65-binding-valid?
  "Bug B4: Fail-closed verifier proving an unrotated single-authority Ed25519 pointer's inline
   `:pointer/mldsa65-pk` + `:pointer/mldsa65-pk-sig` binds `:pointer/authority` to `verified-sender`."
  ([pointer verified-sender]
   (pointer-inline-mldsa65-binding-valid? pointer verified-sender nil))
  ([pointer verified-sender rot-reg]
   (boolean
    (when (and (map? pointer) (string? verified-sender) (not (str/blank? verified-sender)))
      (let [auth (schema/normalize-hex (:pointer/authority pointer))
            ptype (get-in pointer [:pointer/proof :proof/type])
            norm64 (when (and auth (not (str/starts-with? auth "echp1")))
                     (principal/canonical-raw32-hex auth))
            p2n (:prev->new rot-reg)
            rotated? (and (map? p2n) (seq p2n)
                          (or (not (:ok? (principal/check-authoritative-write rot-reg auth)))
                              (contains? p2n auth) (contains? p2n norm64)
                              (some #(let [k (schema/normalize-hex (key %))]
                                       (or (= k auth) (= k norm64) (= (kp/normalize-pubkey-hex k) norm64)))
                                    p2n)))
            dsa-pk (schema/normalize-hex (:pointer/mldsa65-pk pointer))
            pk-sig (schema/normalize-hex (:pointer/mldsa65-pk-sig pointer))]
        (when (and norm64 (not rotated?)
                   (not (contains? #{:quorum :directory-entity} ptype))
                   (not (map? (:pointer/principal-proof pointer)))
                   (verify-pointer-mldsa65-pk-binding (or (kp/pubkey-hex->spki-hex norm64) auth) norm64 dsa-pk pk-sig))
          (platform/safe-try #(let [d (principal/derive-principal-id :mldsa65 (fressian/hex->bytes dsa-pk))]
                                (and (:ok? d) (principal/principal-equal? verified-sender (:principal-id d) rot-reg))) false)))))))

(defn sign-pointer-hybrid
  "BIP-047 Phase 2B: Signs a Pointer with BOTH Ed25519 (`:pointer/sig`, N+1 compatible with v1
   verifiers) and ML-DSA-65 (`:pointer/sig-alg :hybrid-ed25519-mldsa65`, `:pointer/mldsa65-sig`,
   `:pointer/mldsa65-pk`, `:pointer/mldsa65-pk-sig`) using an `IHybridKeyProvider`."
  [pointer hybrid-provider]
  (let [auth-raw64 (kp/normalize-pubkey-hex (kp/public-key hybrid-provider))
        auth-spki (kp/pubkey-hex->spki-hex auth-raw64)
        canon (canonical-pointer-map (assoc pointer :pointer/authority auth-spki))
        payload (canonical-pointer-signing-payload canon)
        payload-bytes (fressian/encode-canonical (fressian/strip-untrusted-crypto-tags payload))
        hyb-sig (kp/sign-hybrid hybrid-provider payload-bytes)
        hyb-pk (kp/hybrid-public-key hybrid-provider)
        _ (when-not (:ok? hyb-sig)
            (throw (ex-info "Hybrid pointer signing failed" hyb-sig)))
        dsa-pk-hex (fressian/bytes->hex (:mldsa65-pk hyb-pk))
        bind-sig-hex (fressian/bytes->hex (kp/sign hybrid-provider
                                                   (pqc/mldsa65-pk-binding-bytes auth-raw64 dsa-pk-hex)))]
    (assoc canon
           :pointer/sig (fressian/bytes->hex (:ed25519-sig hyb-sig))
           :pointer/sig-alg :hybrid-ed25519-mldsa65
           :pointer/mldsa65-sig (fressian/bytes->hex (:mldsa65-sig hyb-sig))
           :pointer/mldsa65-pk dsa-pk-hex
           :pointer/mldsa65-pk-sig bind-sig-hex)))

;; =============================================================================

(defn resolve-pointer
  "Resolves the active Pointer at `(subnet, path)` from canonical `:record-table`.
   Returns `nil` if absent, tombstoned, or expired by consensus epoch."
  ([state subnet path]
   (resolve-pointer state subnet path nil))
  ([state subnet path time-or-opts]
   (let [data-st (or (:data state) state)
         ptr (state-resolve-pointer data-st subnet path)]
     (when (and ptr (some? (:pointer/target ptr)))
       (let [anchor-epoch (when (map? time-or-opts) (schema/kget time-or-opts :anchor-epoch :current-epoch))
             issued-ep (schema/kget ptr :pointer/issued-epoch :pointer/epoch)
             exp-ep (:pointer/expires-epoch ptr)
             ep-expired? (and (some? exp-ep) (some? anchor-epoch) (>= (long anchor-epoch) (long exp-ep)))
             ep-future? (and (some? issued-ep) (some? anchor-epoch) (> (long issued-ep) (long anchor-epoch)))]
         (if (or ep-expired? ep-future?)
           nil
           ptr))))))

;; =============================================================================
;; 3. Binary Merkle Tree & Inclusion Proofs (Milestone 12 / RFC 6962)
;; =============================================================================

(defn- prefix-bytes
  "Prepends a single byte `b` to byte sequence `bs` portably across JVM and JS."
  [b bs]
  (fressian/concat-bytes (fressian/to-byte-array [b]) bs))

(defn list-pointers
  "Returns active Pointers in `state` filtered by optional `:subnet`/`:prefix`/`:now-ms`/`:anchor-epoch`,
   reading cleanly via `state-all-pointers`."
  ([state] (list-pointers state nil))
  ([state {:keys [subnet prefix] :as opts}]
   (let [inst (or (:instance state) state)
         data-st (or (:data inst) inst)
         sid (when (some? subnet) (str subnet))
         pfx (when (and (some? prefix) (not (str/blank? (str prefix)))) (str prefix))]
     (->> (keys (state-all-pointers data-st))
          (keep (fn [[s p]]
                  (let [s' (str s) p' (str p)]
                    (when (and (or (nil? sid) (= s' sid)) (or (nil? pfx) (str/starts-with? p' pfx)))
                      (resolve-pointer data-st s' p' opts)))))
          (sort-by #(vector (str (:pointer/subnet %)) (str (:pointer/path %)) (str (:pointer/target %))))
          vec))))

(defn active-subnet-pointers
  "Returns all active (non-tombstoned, non-expired at `now-ms`) Pointers for `subnet-id`
   in `state`, sorted deterministically by `[(str (:pointer/subnet ptr)) (str (:pointer/path ptr)) (str (:pointer/target ptr))]`."
  ([state subnet-id]
   (active-subnet-pointers state subnet-id nil))
  ([state subnet-id now-ms]
   (list-pointers state {:subnet subnet-id :now-ms now-ms})))

(defn merkle-leaf-hash
  "Computes RFC 6962 leaf hash (0x00 prefix) for a Pointer:
   `sha256(0x00 || fressian([\"bitecho-merkle-leaf-v1\" (canonical-pointer-map ptr) sig]))`."
  [pointer]
  (let [canon (canonical-pointer-map pointer)
        sig (schema/normalize-hex (:pointer/sig pointer))
        encoded (fressian/encode-canonical ["bitecho-merkle-leaf-v1" canon sig])
        prefixed (prefix-bytes 0 encoded)]
    (crypto/sha256-hex prefixed)))

(defn merkle-branch-hash
  "Computes RFC 6962 branch hash (0x01 prefix) for two sibling hashes:
   `sha256(0x01 || fressian([\"bitecho-merkle-branch-v1\" left right]))`."
  [left-hash right-hash]
  (let [l (schema/normalize-hex left-hash)
        r (schema/normalize-hex right-hash)
        encoded (fressian/encode-canonical ["bitecho-merkle-branch-v1" l r])
        prefixed (prefix-bytes 1 encoded)]
    (crypto/sha256-hex prefixed)))

(defn merkle-empty-root
  "Computes deterministic empty-tree root hash for a subnet."
  [subnet-id]
  (crypto/sha256-hex (fressian/encode-canonical ["bitecho-merkle-empty-v1" (str subnet-id)])))

(defn compute-merkle-root
  "Computes the deterministic binary Merkle root hash over active Pointers for `subnet-id`."
  ([state subnet-id]
   (compute-merkle-root state subnet-id nil))
  ([state subnet-id now-ms]
   (let [leaves (mapv merkle-leaf-hash (active-subnet-pointers state subnet-id now-ms))]
     (if (empty? leaves)
       (merkle-empty-root subnet-id)
       (loop [level leaves]
         (if (= 1 (count level))
           (first level)
           (recur (mapv (fn [pair]
                          (if (= 2 (count pair))
                            (merkle-branch-hash (first pair) (second pair))
                            (first pair)))
                        (partition-all 2 level)))))))))

(defn- raw-rfc6962-leaf-hash
  "Computes RFC 6962 domain-separated leaf hash (`0x00 || leaf-bytes`) for a raw (non-Pointer) leaf."
  [leaf]
  (let [leaf-bytes (cond
                     (fressian/bytes? leaf) leaf
                     (string? leaf) (fressian/utf8->bytes leaf)
                     :else (fressian/encode-canonical leaf))]
    (crypto/sha256 (prefix-bytes 0 leaf-bytes))))

(defn- raw-rfc6962-node-hash
  "Computes RFC 6962 domain-separated internal node hash (`0x01 || left || right`) for raw byte hashes."
  [left-bytes right-bytes]
  (crypto/sha256 (fressian/concat-bytes (prefix-bytes 1 left-bytes) right-bytes)))

(defn compute-rfc6962-merkle-root
  "Unified RFC 6962 domain-separated binary Merkle root (64-char lowercase hex) over `leaves`:
   - When `leaves` are Pointer maps (`:pointer/path`), uses `merkle-leaf-hash` and `merkle-branch-hash`
     (matching `compute-merkle-root`, `generate-merkle-proof`, and `verify-merkle-proof`).
   - When `leaves` are raw byte/string/EDN values, uses `0x00` leaf and `0x01` internal node prefixes."
  [leaves]
  (cond
    (empty? leaves)
    (crypto/sha256-hex (fressian/utf8->bytes ""))

    (every? #(and (map? %) (contains? % :pointer/path)) leaves)
    (loop [level (mapv merkle-leaf-hash leaves)]
      (if (= 1 (count level))
        (first level)
        (recur (mapv (fn [pair]
                       (if (= 2 (count pair))
                         (merkle-branch-hash (first pair) (second pair))
                         (first pair)))
                     (partition-all 2 level)))))

    :else
    (loop [level (mapv raw-rfc6962-leaf-hash leaves)]
      (if (= 1 (count level))
        (fressian/bytes->hex (first level))
        (recur (mapv (fn [pair]
                       (if (= 2 (count pair))
                         (raw-rfc6962-node-hash (first pair) (second pair))
                         (first pair)))
                     (partition-all 2 level)))))))

(defn generate-merkle-proof
  "Generates an RFC 6962 Merkle inclusion proof for the active Pointer at `(subnet-id, path)`."
  ([state subnet-id path]
   (generate-merkle-proof state subnet-id path nil))
  ([state subnet-id path now-ms]
   (let [active (active-subnet-pointers state subnet-id now-ms)
         target-path (str path)
         target-idx (first (keep-indexed (fn [i ptr]
                                           (when (= (str (:pointer/path ptr)) target-path)
                                             i))
                                         active))]
     (when (some? target-idx)
       (let [ptr (nth active target-idx)
             leaves (mapv merkle-leaf-hash active)
             root (compute-merkle-root state subnet-id now-ms)]
         (loop [level leaves
                idx target-idx
                steps []]
           (if (= 1 (count level))
             {:proof/version "bitecho-merkle-proof-v1"
              :subnet-id (str subnet-id)
              :path target-path
              :pointer ptr
              :leaf-hash (merkle-leaf-hash ptr)
              :leaf-index target-idx
              :leaf-count (count active)
              :steps steps
              :root root}
             (let [next-step (if (even? idx)
                               (when (< (inc idx) (count level))
                                 {:position :right :hash (nth level (inc idx))})
                               {:position :left :hash (nth level (dec idx))})
                   next-level (mapv (fn [pair]
                                      (if (= 2 (count pair))
                                        (merkle-branch-hash (first pair) (second pair))
                                        (first pair)))
                                    (partition-all 2 level))
                   next-idx (quot idx 2)
                   new-steps (cond-> steps next-step (conj next-step))]
               (recur next-level next-idx new-steps)))))))))

(defn verify-merkle-proof
  "Purely verifies an RFC 6962 binary Merkle inclusion proof against optional `expected-root`."
  ([proof]
   (verify-merkle-proof proof nil))
  ([proof expected-root]
   (if-not (and (map? proof)
                (= "bitecho-merkle-proof-v1" (:proof/version proof))
                (map? (:pointer proof))
                (string? (:subnet-id proof))
                (string? (:path proof))
                (= (str (:pointer/subnet (:pointer proof))) (:subnet-id proof))
                (= (str (:pointer/path (:pointer proof))) (:path proof))
                (integer? (:leaf-index proof))
                (integer? (:leaf-count proof))
                (<= 0 (:leaf-index proof))
                (< (:leaf-index proof) (:leaf-count proof))
                (string? (:root proof))
                (re-matches #"[0-9a-f]{64}" (schema/normalize-hex (:root proof)))
                (sequential? (:steps proof)))
     {:ok? false :error :malformed-merkle-proof}
     (let [ptr (:pointer proof)
           auth (:pointer/authority ptr)
           sig (:pointer/sig ptr)
           canon (canonical-pointer-map ptr)
           payload (canonical-pointer-signing-payload canon)]
       (if-not (and (string? auth) (string? sig) (:ok? (principal/verify auth payload sig)))
         {:ok? false :error :invalid-pointer-signature}
         (let [actual-leaf (merkle-leaf-hash ptr)
               proof-leaf (schema/normalize-hex (:leaf-hash proof))]
           (if-not (= actual-leaf proof-leaf)
             {:ok? false :error :leaf-hash-mismatch}
             (let [fold-res
                   (reduce (fn [acc step]
                             (if-not (:ok? acc)
                               (reduced acc)
                               (let [h (schema/normalize-hex (:hash step))
                                     pos (:position step)]
                                 (if-not (and h (re-matches #"[0-9a-f]{64}" h) (contains? #{:left :right} pos))
                                   (reduced {:ok? false :error :invalid-merkle-step})
                                   (let [curr (:hash acc)
                                         nxt (if (= pos :left)
                                               (merkle-branch-hash h curr)
                                               (merkle-branch-hash curr h))]
                                     {:ok? true :hash nxt})))))
                           {:ok? true :hash actual-leaf}
                           (:steps proof))]
               (if-not (:ok? fold-res)
                 fold-res
                 (let [computed-root (:hash fold-res)
                       proof-root (schema/normalize-hex (:root proof))]
                   (cond
                     (not= computed-root proof-root)
                     {:ok? false :error :root-mismatch :computed-root computed-root}

                     (and (some? expected-root)
                          (not= computed-root (schema/normalize-hex expected-root)))
                     {:ok? false :error :expected-root-mismatch :computed-root computed-root}

                     :else
                     {:ok? true :root computed-root :pointer ptr})))))))))))

;; =============================================================================
;; `:pointer/*` <-> `:record/put` Codec & Signed Record Writer
;; =============================================================================

(defn- fail-record
  ([code] (fail-record code {}))
  ([code detail]
   {:ok? false :error code :effects [(schema/diag-fx code (assoc detail :reason code))]}))

(defn- parse-optional-cid64
  "Validates an optional 64-hex CID string without collapsing malformed non-nil values to nil (L3)."
  [x]
  (if (nil? x)
    {:ok? true :value nil}
    (if (string? x)
      (let [s (schema/lower-trim x)]
        (if (schema/valid-cid64? s)
          {:ok? true :value s}
          {:ok? false :value x}))
      {:ok? false :value x})))

(defn- parse-optional-authority
  "Validates an optional authority principal without collapsing malformed non-nil values to nil (L3)."
  [x]
  (if (nil? x)
    {:ok? true :value nil}
    (if (schema/non-blank-str? x)
      (if-let [canon (principal/canonical-principal-id x {:allow-v0? true})]
        {:ok? true :value canon}
        {:ok? false :value x})
      {:ok? false :value x})))

(defn- parse-optional-safe-int
  "Validates an optional safe integer field before `(long ...)` casting (L1)."
  [x]
  (if (nil? x)
    {:ok? true :value nil}
    (if (schema/safe-long-int? x)
      {:ok? true :value (long x)}
      {:ok? false :value x})))

(defn effective-retention-policy
  "Returns authoritative retention policy for a record: durable subnet policy strictly
   governs; wire/event `:retention-policy` is subordinate and can never override or
   downgrade `durable-policy` (`BIP-059-S5b r2` §2.2.4)."
  [durable-policy wire-policy]
  (cond
    (contains? valid-retention-policies durable-policy) durable-policy
    (contains? valid-retention-policies wire-policy) wire-policy
    :else :retention/latest))

(defn- fold-opt-fields
  "Validates and associates optional `[out-key raw-val parser err-code err-detail]` rows onto `base`."
  [base rows]
  (loop [rem rows acc base]
    (if (empty? rem)
      {:ok? true :map acc}
      (let [[out-k raw-v parser err-code err-detail] (first rem)
            r (parser raw-v)]
        (if-not (:ok? r)
          (fail-record err-code err-detail)
          (recur (rest rem) (if (some? (:value r)) (assoc acc out-k (:value r)) acc)))))))

(defn pointer->record-put
  "Converts a `:pointer/*` map into the canonical unnamespaced Envelope v2 `:record/put` body shape."
  ([ptr] (pointer->record-put ptr {}))
  ([ptr opts]
   (if-not (map? ptr)
     (fail-record :malformed-pointer)
     (let [norm-res (normalize-record ptr)]
       (if-not (:ok? norm-res)
         (fail-record (:error norm-res))
         (let [nrec (:record norm-res)
               seq-res (parse-optional-safe-int (:seq nrec))
               term-res (parse-optional-safe-int (or (:leader-term nrec) 0))
               ret-opt (:retention-policy opts)
               opt-res (fold-opt-fields
                        (cond-> {:subnet (:subnet nrec) :path (:path nrec) :target-cid (:target nrec)
                                 :mode (or (:mode nrec) :full)}
                          (some? (:prev-cid nrec)) (assoc :prev-cid (:prev-cid nrec))
                          (some? (:anchor-cid nrec)) (assoc :anchor-cid (:anchor-cid nrec))
                          (some? (:pointer/proof ptr)) (assoc :proof (:pointer/proof ptr))
                          (some? ret-opt) (assoc :retention-policy ret-opt))
                        [[:authority (:pointer/authority ptr) parse-optional-authority :invalid-pointer-authority {:authority (:pointer/authority ptr)}]
                         [:size-bytes (:size-bytes ptr) parse-optional-safe-int :invalid-pointer-numeric-field {:field :size-bytes}]
                         [:expires (:pointer/expires ptr) parse-optional-safe-int :invalid-pointer-numeric-field {:field :expires}]
                         [:issued-epoch (:pointer/issued-epoch ptr) parse-optional-safe-int :invalid-pointer-numeric-field {:field :issued-epoch}]
                         [:expires-epoch (:pointer/expires-epoch ptr) parse-optional-safe-int :invalid-pointer-numeric-field {:field :expires-epoch}]
                         [:chain-depth (:chain-depth nrec) parse-optional-safe-int :invalid-pointer-numeric-field {:field :chain-depth}]
                         [:zone-serial (:zone-serial nrec) parse-optional-safe-int :invalid-pointer-numeric-field {:field :zone-serial}]])]
           (cond
             (not (:ok? opt-res)) opt-res
             (not (and (:ok? seq-res) (some? (:value seq-res)) (>= (:value seq-res) 1)))
             (fail-record :invalid-pointer-numeric-field {:field :seq})
             (not (and (:ok? term-res) (some? (:value term-res)) (>= (:value term-res) 0)))
             (fail-record :invalid-leader-term {:leader-term (:leader-term nrec)})
             (and (some? ret-opt) (not (contains? valid-retention-policies ret-opt)))
             (fail-record :invalid-retention-policy {:retention-policy ret-opt})
             :else
             {:ok? true
              :record-put (assoc (:map opt-res) :seq (:value seq-res) :leader-term (:value term-res))
              :effects []})))))))

(defn record-put->pointer
  "Converts an unnamespaced Envelope v2 `:record/put` body map back into a canonical `:pointer/*` map."
  [rec-put]
  (if-not (map? rec-put)
    (fail-record :malformed-pointer)
    (let [mode (or (:mode rec-put) :full)
          raw-term (:leader-term rec-put)
          term-res (parse-optional-safe-int (if (nil? raw-term) 0 raw-term))
          target-res (parse-optional-cid64 (:target-cid rec-put))]
      (cond
        (not (contains? valid-storage-modes mode)) (fail-record :invalid-record-mode {:mode mode})
        (not (and (:ok? term-res) (some? (:value term-res)) (>= (:value term-res) 0)))
        (fail-record :invalid-leader-term {:leader-term raw-term})
        (and (some? (:retention-policy rec-put)) (not (contains? valid-retention-policies (:retention-policy rec-put))))
        (fail-record :invalid-retention-policy {:retention-policy (:retention-policy rec-put)})
        :else
        (let [opt-res (fold-opt-fields
                       (cond-> {:pointer/subnet (:subnet rec-put) :pointer/path (:path rec-put)
                                :pointer/seq (:seq rec-put) :pointer/mode mode
                                :pointer/leader-term (:value term-res)}
                         (some? (:proof rec-put)) (assoc :pointer/proof (:proof rec-put)))
                       [[:pointer/authority (:authority rec-put) parse-optional-authority :invalid-pointer-authority {:authority (:authority rec-put)}]
                        [:pointer/prev-cid (:prev-cid rec-put) parse-optional-cid64 :invalid-pointer-prev-cid {:prev-cid (:prev-cid rec-put)}]
                        [:pointer/anchor-cid (:anchor-cid rec-put) parse-optional-cid64 :invalid-pointer-anchor-cid {:anchor-cid (:anchor-cid rec-put)}]
                        [:pointer/chain-depth (:chain-depth rec-put) parse-optional-safe-int :invalid-pointer-numeric-field {:field :chain-depth}]
                        [:pointer/expires (:expires rec-put) parse-optional-safe-int :invalid-pointer-numeric-field {:field :expires}]
                        [:pointer/issued-epoch (:issued-epoch rec-put) parse-optional-safe-int :invalid-pointer-numeric-field {:field :issued-epoch}]
                        [:pointer/expires-epoch (:expires-epoch rec-put) parse-optional-safe-int :invalid-pointer-numeric-field {:field :expires-epoch}]])]
          (cond
            (not (:ok? opt-res)) opt-res
            (not (:ok? target-res)) (fail-record :invalid-pointer-target {:target-cid (:target-cid rec-put)})
            :else
            (let [ptr (assoc (:map opt-res) :pointer/target (:value target-res))
                  norm-res (normalize-record ptr)]
              (if (:ok? norm-res)
                {:ok? true :pointer ptr :effects []}
                (fail-record (:error norm-res))))))))))

(defn prepare-record-pointer-unsigned
  "Wave 40 M1: Pure unsigned Record pointer preparation returning `{:ok? true :canon ... :signing-bytes ...}`
   or fail-closed `{:ok? false :error ... :effects [...]}` for sync & async signers."
  ([ptr] (prepare-record-pointer-unsigned ptr {}))
  ([ptr opts]
   (if-not (map? ptr)
     (fail-record :malformed-pointer)
     (let [raw-term (cond
                      (contains? opts :leader-term) (:leader-term opts)
                      (contains? ptr :pointer/leader-term) (:pointer/leader-term ptr)
                      (contains? ptr :leader-term) (:leader-term ptr)
                      :else 0)
           term-res (parse-optional-safe-int raw-term)]
       (if-not (and (:ok? term-res) (some? (:value term-res)) (>= (:value term-res) 0))
         (fail-record :invalid-leader-term {:leader-term raw-term})
         (let [sanitized (-> ptr
                             (dissoc :pointer/retention-policy :retention-policy :leader-term)
                             (assoc :pointer/leader-term (:value term-res)))
               norm-res (normalize-record sanitized)]
           (if-not (:ok? norm-res)
             (fail-record (:error norm-res))
             (let [canon (canonical-pointer-map sanitized)
                   payload (canonical-pointer-signing-payload canon)]
               {:ok? true
                :canon canon
                :sanitized sanitized
                :signing-bytes (principal/encode-signing-payload payload)
                :effects []}))))))))

(defn finalize-record-pointer-with-sig
  "Wave 40 M1: Attaches hex/bytes signature `sig` to `prepare-record-pointer-unsigned`."
  [prep sig]
  (let [sig-hex (if (string? sig) sig (fressian/bytes->hex sig))]
    {:ok? true
     :pointer (assoc (:canon prep) :pointer/sig (str/lower-case sig-hex))
     :effects []}))

(defn sign-record-pointer
  "Canonical Phase-1 signed Record writer helper (`BIP-059-S5b r2` §2.3.1 / BIP-081 W3).
   When `authority-privkey` is `:defer-crypto` or `nil`, attaches a deferred `:fx/crypto`
   `:sign-and-emit` intent on the canonical unsigned pointer."
  ([authority-privkey ptr] (sign-record-pointer authority-privkey ptr {}))
  ([authority-privkey ptr opts]
   (let [prep (prepare-record-pointer-unsigned ptr opts)]
     (if-not (:ok? prep)
       prep
       (if (or (nil? authority-privkey) (= :defer-crypto authority-privkey))
         {:ok? true
          :pointer (assoc (:canon prep)
                          :crypto-effect {:fx/type :fx/crypto
                                          :op :sign
                                          :mode :sign-and-emit
                                          :sender (:pointer/authority (:canon prep))
                                          :signature-field :pointer/sig
                                          :envelope (:canon prep)
                                          :signing-payload (:signing-bytes prep)})
          :effects []}
         {:ok? true
          :pointer (sign-pointer authority-privkey (:sanitized prep))
          :effects []})))))

;; =============================================================================
;; Capability Descriptor Verification on Blob + Pointer (BIP-082-W4a)
;; =============================================================================

(def supported-capability-types
  "Set of supported network capability type identifiers."
  #{:storage/blob-pinning :compute/uop-kernel :compute/gpu-access :model/weights
    :network/turn-relay :network/gateway :network/transport :governance/bounty
    :capability/traces :capability/code-review :capability/inference
    :capability/research :capability/rpc-service})

(def max-capability-descriptor-bytes "Hard 192 KiB cap on encoded capability descriptor blobs." 196608)

(def default-transport-skew-epochs
  "Default consensus-epoch skew tolerance for `:network/transport` capability expiry."
  (:storage/transport-skew-epochs crypto/protocol-skew-policy))

(defn transport-entry-expired?
  "Pure Sans-IO consensus-epoch transport entry expiry check."
  ([t current-epoch skew-epochs]
   (let [exp-ep (:expires-epoch t)]
     (boolean
      (and (integer? exp-ep) (integer? current-epoch) (pos? (long current-epoch))
           (> (long current-epoch) (+ (long exp-ep) (max 0 (long (or skew-epochs default-transport-skew-epochs)))))))))
  ([t current-epoch skew-epochs _now-ms _skew-tolerance-ms]
   (transport-entry-expired? t current-epoch skew-epochs)))

(defn- extract-capability-path-pk [path]
  (when (string? path)
    (let [parts (str/split path #"/")
          n (count parts)]
      (cond
        (and (>= n 3) (= "capability" (first parts))) (second parts)
        (and (>= n 5) (= "subnet" (first parts)))
        (when-let [cap-idx (some #(when (= "capability" (nth parts %)) %) (range 2 (- n 2)))]
          (nth parts (inc cap-idx)))
        :else nil))))

(defn verify-capability-descriptor
  "Verifies Blob + Pointer capability descriptor (`<= 192 KiB`, anti-rollback, 3-way authority binding, epoch expiry)."
  [{:keys [blob pointer min-expected-seq expected-path hwm-entry current-epoch skew-epochs]
    :or {skew-epochs default-transport-skew-epochs}}]
  (let [fail (fn ([err] {:ok? false :error err :diagnose {:fx/type :fx/diagnose :reason err}})
               ([err extra] {:ok? false :error err :diagnose (merge {:fx/type :fx/diagnose :reason err} extra)}))
        bs (when (map? blob) (:blob/bytes blob))
        bcid (when (map? blob) (:blob/cid blob))
        blob-ok? (and (string? bcid) (fressian/bytes? bs)
                      (= (str/lower-case bcid) (crypto/sha256-hex bs)))]
    (cond
      (and (some? bs) (> (fressian/count-bytes bs) max-capability-descriptor-bytes))
      (fail :capability-descriptor-too-large {:size-bytes (fressian/count-bytes bs) :max-bytes max-capability-descriptor-bytes})

      (not blob-ok?) (fail :invalid-blob-cid)
      (not (:ok? (verify-pointer pointer))) (fail :invalid-pointer-signature)
      (not= (:pointer/target pointer) bcid) (fail :pointer-target-mismatch)
      (< (long (:pointer/seq pointer 0)) (long (or min-expected-seq 0)))
      (fail :stale-pointer-rollback {:seq (:pointer/seq pointer) :min-expected-seq min-expected-seq})

      (and (map? hwm-entry) (integer? (:seq hwm-entry))
           (= (long (:pointer/seq pointer 0)) (long (:seq hwm-entry)))
           (some? (:cid hwm-entry)) (not= bcid (:cid hwm-entry)))
      (fail :capability-equivocation {:seq (:pointer/seq pointer) :expected-cid (:cid hwm-entry) :incoming-cid bcid})

      :else
      (let [decoded (:value (fressian/decode-wire-bounded bs :large))
            cap-type (:capability/type decoded)
            ptr-path (:pointer/path pointer)
            norm-id #(principal/canonical-principal-id % {:allow-v0? true})
            norm-auth (norm-id (:pointer/authority pointer))
            norm-path-pk (norm-id (extract-capability-path-pk (or expected-path ptr-path)))
            norm-prov (norm-id (:capability/provider decoded))
            transports (get-in decoded [:capability/metadata :transports])
            expired-transport? (and (= :network/transport cap-type) (seq transports)
                                    (every? #(transport-entry-expired? % current-epoch skew-epochs) transports))]
        (cond
          (not (contains? supported-capability-types cap-type))
          (fail :unsupported-capability-type {:capability-type cap-type})

          (and (some? expected-path) (not= expected-path ptr-path))
          (fail :capability-authority-mismatch {:expected-path expected-path :pointer-path ptr-path})

          (or (nil? norm-auth) (nil? norm-prov) (not= norm-auth norm-prov)
              (and (some? norm-path-pk) (not= norm-auth norm-path-pk)))
          (fail :capability-authority-mismatch {:authority norm-auth :path-pk norm-path-pk :provider norm-prov})

          (and (some? expected-path) (nil? norm-path-pk)
               (not (and (= :governance/bounty cap-type) (string? ptr-path) (str/starts-with? ptr-path "bounty/")
                         (let [bid (subs ptr-path 7)]
                           (and (pos? (count bid)) (not (re-find #"[/|\s\r\n\x00-\x1f]" bid)))))))
          (fail :capability-authority-mismatch {:expected-path expected-path :pointer-path ptr-path})

          expired-transport?
          (fail :expired-transport-descriptor {:path ptr-path :current-epoch current-epoch :skew-epochs skew-epochs})

          :else
          {:ok? true :capability decoded :cid bcid :seq (:pointer/seq pointer)})))))
