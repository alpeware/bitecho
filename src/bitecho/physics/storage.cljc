(ns bitecho.physics.storage
  "BIP-049 §3.2: Unified CAS Chunk, Pointer & Opt-In Archival Retention Engine (`SC-1`, `SC-5`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Enforces uniform `1 <= len <= 196,608` B (`192 KiB`) chunk bounds and `SHA-256 == :cid`.
   - Enforces `lumen-0196` equal-`(leader-term, seq)` CID-divergence equivocation rejection
     (`:remote-pointer-equivocation`).
   - Replaces unconditional `:full` unpinning with explicit `:retention/latest` vs
     `:retention/archive` policy dispatch and loud `:archive-entry-evicted` diagnostics (`Vector F-1`)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def max-chunk-bytes
  "Maximum single CAS chunk payload size (`192 KiB` = `196,608` bytes)."
  196608)

(def max-envelope-bytes
  "Maximum Fressian outer envelope size (`256 KiB` = `262,144` bytes)."
  262144)

(def default-max-archive-entries
  "Default bounded archive history entries retained per `[subnet path]` under `:retention/archive`."
  64)

(def default-max-archive-bytes
  "Default bounded archive byte ceiling retained per `[subnet path]` under `:retention/archive` (`16 MiB`)."
  (* 16 1024 1024))

(defn init-storage-state
  "Initializes pure physics storage state with explicit retention policy & quota bounds."
  ([] (init-storage-state {}))
  ([{:keys [retention-policy max-archive-entries max-archive-bytes]
     :or {retention-policy :retention/latest
          max-archive-entries default-max-archive-entries
          max-archive-bytes default-max-archive-bytes}}]
   {:retention-policy retention-policy
    :max-archive-entries (max 1 (long max-archive-entries))
    :max-archive-bytes (max 1 (long max-archive-bytes))
    :blobs {}
    :pointers {}
    :pointer-chains {}
    :pointer-archives {}
    :pinned-cids #{}
    :diagnostics {:remote-pointer-equivocation 0
                  :archive-entry-evicted 0
                  :chunk-bounds-rejected 0
                  :cid-mismatch-rejected 0}}))

(defn- recompute-pinned-cids
  [state]
  (let [head-cids (keep :cid (vals (:pointers state)))
        chain-cids (mapcat #(map :cid %) (vals (:pointer-chains state)))
        arch-cids (mapcat #(map :cid %) (vals (:pointer-archives state)))]
    (into #{} (concat head-cids chain-cids arch-cids))))

(defn- enforce-archive-bounds
  [archive max-entries max-bytes]
  (loop [entries (vec archive)
         evicted []]
    (let [total-bytes (reduce + 0 (map #(long (or (:size-bytes %) 0)) entries))
          over-count? (> (count entries) max-entries)
          over-bytes? (and (> (count entries) 1) (> total-bytes max-bytes))]
      (if (and (seq entries) (or over-count? over-bytes?))
        (recur (subvec entries 1) (conj evicted (first entries)))
        {:archive entries :evicted evicted}))))

(defn validate-chunk
  "Validates raw chunk `bs` against `[1, 196608]` byte bounds and expected lowercase SHA-256 `cid`."
  [cid bs]
  (let [n (when (schema/byte-buffer-like? bs) (fressian/count-bytes bs))]
    (cond
      (not (schema/valid-cid64? cid))
      {:ok? false :error :invalid-cid}

      (or (nil? n) (< n 1) (> n max-chunk-bytes))
      {:ok? false :error :chunk-bounds-rejected}

      (not= (str/lower-case cid) (str/lower-case (crypto/sha256-hex bs)))
      {:ok? false :error :cid-mismatch-rejected}

      :else
      {:ok? true :cid (str/lower-case cid) :size-bytes n})))

(def valid-storage-modes
  "Permitted `:storage/put` write modes (`Axiom 1B L3`)."
  #{:full :delta :chunk-manifest})

(def valid-retention-policies
  "Permitted `:storage/put` retention policies (`Axiom 1B L3`)."
  #{:retention/latest :retention/archive})

(defn apply-put
  "Pure reducer for `:storage/put` (`:full`, `:delta`, or `:chunk-manifest`):
   Validates chunk bounds + SHA-256 + `lumen-0196` equivocation + mode/retention enums,
   handles idempotent `:delta` retries without duplicating chains (`Lumen 1B L2`),
   updates `:pointers`, `:pointer-chains`, `:pointer-archives`, `:pinned-cids`, and GCs
   unpinned `:blobs` (`Axiom 1B L1`), returning `{:ok? bool :state new-state :effects [...] :error kw}`."
  [state {:keys [subnet path mode leader-term cid prev-cid bytes retention-policy envelope-bytes]
          :or {mode :full leader-term 1}
          :as ev}]
  (let [eff-policy (or retention-policy (:retention-policy state) :retention/latest)
        ptr-seq (:seq ev)
        k [subnet path]
        chunk-check (validate-chunk cid bytes)]
    (cond
      (not (contains? valid-storage-modes mode))
      {:ok? false
       :error :invalid-storage-mode
       :state state
       :effects [{:effect :fx/diagnose :reason :invalid-storage-mode :mode mode}]}

      (not (contains? valid-retention-policies eff-policy))
      {:ok? false
       :error :invalid-retention-policy
       :state state
       :effects [{:effect :fx/diagnose :reason :invalid-retention-policy :retention-policy eff-policy}]}

      (or (not (schema/non-blank-string? subnet))
          (not (schema/non-blank-string? path)))
      {:ok? false
       :error :invalid-pointer-key
       :state state
       :effects [{:effect :fx/diagnose :reason :invalid-pointer-key}]}

      (and (some? envelope-bytes) (> (long envelope-bytes) max-envelope-bytes))
      {:ok? false
       :error :envelope-too-large
       :state state
       :effects [{:effect :fx/diagnose :reason :envelope-too-large}]}

      (not (:ok? chunk-check))
      (let [err (:error chunk-check)
            st' (update-in state [:diagnostics err] (fnil inc 0))]
        {:ok? false
         :error err
         :state st'
         :effects [{:effect :fx/diagnose :reason err :cid cid}]})

      :else
      (let [norm-cid (:cid chunk-check)
            sz (:size-bytes chunk-check)
            cur-head (get-in state [:pointers k])
            cur-term (long (or (:leader-term cur-head) 0))
            cur-seq (long (or (:seq cur-head) 0))
            new-term (long leader-term)
            new-seq (long (or ptr-seq 0))
            idempotent? (and cur-head
                             (= cur-term new-term)
                             (= cur-seq new-seq)
                             (= (:cid cur-head) norm-cid))
            equivocation? (and cur-head
                               (= cur-term new-term)
                               (= cur-seq new-seq)
                               (not= (:cid cur-head) norm-cid))
            stale? (and cur-head
                        (or (< new-term cur-term)
                            (and (= new-term cur-term) (< new-seq cur-seq))))]
        (cond
          equivocation?
          (let [st' (update-in state [:diagnostics :remote-pointer-equivocation] (fnil inc 0))]
            {:ok? false
             :error :remote-pointer-equivocation
             :state st'
             :effects [{:effect :fx/diagnose
                        :reason :remote-pointer-equivocation
                        :subnet subnet
                        :path path
                        :leader-term new-term
                        :seq new-seq
                        :existing-cid (:cid cur-head)
                        :incoming-cid norm-cid}]})

          stale?
          {:ok? false
           :error :stale-pointer-seq
           :state state
           :effects [{:effect :fx/diagnose :reason :stale-pointer-seq :subnet subnet :path path :seq new-seq}]}

          idempotent?
          {:ok? true
           :cid norm-cid
           :idempotent? true
           :state state
           :effects []}

          :else
          (let [entry {:cid norm-cid
                       :prev-cid prev-cid
                       :mode mode
                       :leader-term new-term
                       :seq new-seq
                       :size-bytes sz}
                prev-chain (vec (get-in state [:pointer-chains k] []))
                prev-archive (vec (get-in state [:pointer-archives k] []))
                new-chain (if (= :full mode) [entry] (conj prev-chain entry))
                {:keys [archive evicted]}
                (if (and (= :full mode) (= :retention/archive eff-policy) (seq prev-chain))
                  (enforce-archive-bounds (into prev-archive prev-chain)
                                          (:max-archive-entries state)
                                          (:max-archive-bytes state))
                  {:archive (if (= :retention/archive eff-policy) prev-archive [])
                   :evicted []})
                evict-count (count evicted)
                st1 (-> state
                        (assoc-in [:blobs norm-cid] {:cid norm-cid :bytes bytes :size-bytes sz})
                        (assoc-in [:pointers k] entry)
                        (assoc-in [:pointer-chains k] new-chain)
                        (assoc-in [:pointer-archives k] archive)
                        (cond-> (pos? evict-count)
                          (update-in [:diagnostics :archive-entry-evicted] (fnil + 0) evict-count)))
                pinned (recompute-pinned-cids st1)
                st2 (-> st1
                        (assoc :pinned-cids pinned)
                        (update :blobs select-keys pinned))
                evict-fx (mapv (fn [e]
                                 {:effect :fx/diagnose
                                  :reason :archive-entry-evicted
                                  :subnet subnet
                                  :path path
                                  :evicted-cid (:cid e)})
                               evicted)
                base-fx [{:effect :fx/cas :op :put :cid norm-cid :size-bytes sz}
                         {:effect :fx/persist :op :pointer-put :subnet subnet :path path :cid norm-cid}]]
            {:ok? true
             :cid norm-cid
             :state st2
             :effects (into base-fx evict-fx)}))))))
