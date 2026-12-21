(ns bitecho.physics.storage
  "BIP-049 §3.2 + BIP-059 S3-internal: Unified CAS Chunk, Pointer & Opt-In Archival Retention Engine.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Enforces uniform `1 <= len <= 196,608` B (`192 KiB`) chunk bounds and `SHA-256 == :cid`.
   - Delegates pointer ordering, `lumen-0196` equivocation rejection, chain-atomic archival
     retention, bounded `:chunk-manifest` chains, and BIP-017a `min-grace-epochs` pin closure
     to `bitecho.core.record/apply-record` (single authority).
   - Preserves thin legacy `{:effect :fx/diagnose :reason ...}` compat projection on `apply-put`
     while `bitecho.core.record` emits strictly canonical `bitecho.fx` effects."
  (:require [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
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
  record/default-max-archive-entries)

(def default-max-archive-bytes
  "Default bounded archive byte ceiling retained per `[subnet path]` under `:retention/archive` (`16 MiB`)."
  record/default-max-archive-bytes)

(defn init-storage-state
  "Initializes pure physics storage state backed by `bitecho.core.record/init-record-table`."
  ([] (init-storage-state {}))
  ([{:keys [retention-policy max-archive-entries max-archive-bytes min-grace-epochs]
     :or {retention-policy :retention/latest
          max-archive-entries default-max-archive-entries
          max-archive-bytes default-max-archive-bytes
          min-grace-epochs record/default-min-grace-epochs}}]
   (let [rt (record/init-record-table {:retention-policy retention-policy
                                       :max-archive-entries max-archive-entries
                                       :max-archive-bytes max-archive-bytes
                                       :min-grace-epochs min-grace-epochs})]
     {:retention-policy (:retention-policy rt)
      :max-archive-entries (:max-archive-entries rt)
      :max-archive-bytes (:max-archive-bytes rt)
      :min-grace-epochs (:min-grace-epochs rt)
      :record-table rt
      :blobs {}
      :pointers {}
      :pointer-chains {}
      :pointer-archives {}
      :pinned-cids #{}
      :diagnostics {:remote-pointer-equivocation 0
                    :archive-entry-evicted 0
                    :chunk-bounds-rejected 0
                    :cid-mismatch-rejected 0}})))

(defn- inc-local-diag
  [state k n]
  (assoc state :diagnostics (update (or (:diagnostics state) {}) k (fnil + 0) n)))

(defn- canonical-fx->compat
  [fx]
  (if (= :fx/diagnose (:fx/type fx))
    (-> fx
        (dissoc :fx/type :code)
        (assoc :effect :fx/diagnose
               :reason (:code fx)))
    fx))

(defn- ensure-record-table
  [state]
  (or (:record-table state)
      (record/init-record-table {:retention-policy (or (:retention-policy state) :retention/latest)
                                 :max-archive-entries (or (:max-archive-entries state) default-max-archive-entries)
                                 :max-archive-bytes (or (:max-archive-bytes state) default-max-archive-bytes)
                                 :min-grace-epochs (or (:min-grace-epochs state) record/default-min-grace-epochs)})))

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
  record/valid-storage-modes)

(def valid-retention-policies
  "Permitted `:storage/put` retention policies (`Axiom 1B L3`)."
  record/valid-retention-policies)

(defn apply-put
  "Pure reducer for `:storage/put` (`:full`, `:delta`, or `:chunk-manifest`):
   Validates chunk bounds + SHA-256 + mode/retention enums, delegates ordering, equivocation,
   chain-atomic archival retention, and BIP-017a grace/external pin closure to
   `bitecho.core.record/apply-record`, and GCs unpinned `:blobs`."
  [state {:keys [subnet path mode leader-term cid prev-cid anchor-cid chain-depth authority
                 bytes retention-policy envelope-bytes principal-type current-epoch
                 external-pinned-cids strict-delta?]
          :or {mode :full}
          :as ev}]
  (let [eff-policy (or retention-policy (:retention-policy state) :retention/latest)
        ptr-seq (:seq ev)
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

      (and (some? envelope-bytes)
           (or (not (schema/safe-long-int? envelope-bytes))
               (> (long envelope-bytes) max-envelope-bytes)))
      {:ok? false
       :error :envelope-too-large
       :state state
       :effects [{:effect :fx/diagnose :reason :envelope-too-large}]}

      (not (:ok? chunk-check))
      (let [err (:error chunk-check)
            st' (inc-local-diag state err 1)]
        {:ok? false
         :error err
         :state st'
         :effects [{:effect :fx/diagnose :reason err :cid cid}]})

      :else
      (let [norm-cid (:cid chunk-check)
            sz (:size-bytes chunk-check)
            rt0 (ensure-record-table state)
            rec-in (cond-> {:subnet subnet
                            :path path
                            :target norm-cid
                            :cid norm-cid
                            :prev-cid prev-cid
                            :mode mode
                            :leader-term (if (some? leader-term) leader-term 0)
                            :seq (if (some? ptr-seq) ptr-seq 0)
                            :size-bytes sz}
                     (some? anchor-cid) (assoc :anchor-cid anchor-cid)
                     (some? chain-depth) (assoc :chain-depth chain-depth)
                     (some? authority) (assoc :authority authority))
            strict? (if (some? strict-delta?)
                      (boolean strict-delta?)
                      (boolean (or anchor-cid chain-depth)))
            rec-res (record/apply-record
                     rt0
                     rec-in
                     (cond-> {:retention-policy eff-policy
                              :strict-delta? strict?}
                       (some? principal-type) (assoc :principal-type principal-type)
                       (some? current-epoch) (assoc :current-epoch current-epoch)))
            compat-fx (mapv canonical-fx->compat (:effects rec-res))]
        (cond
          (not (:ok? rec-res))
          (let [err (:error rec-res)
                st' (if (= :remote-pointer-equivocation err)
                      (inc-local-diag state :remote-pointer-equivocation 1)
                      state)]
            {:ok? false
             :error err
             :state st'
             :effects compat-fx})

          (:idempotent? rec-res)
          {:ok? true
           :cid norm-cid
           :idempotent? true
           :state state
           :effects []}

          :else
          (let [rt1 (:table rec-res)
                flat-archives (into {}
                                    (map (fn [[ak units]]
                                           [ak (vec (mapcat :entries units))]))
                                    (:archives rt1))
                evict-count (count (filter #(= :archive-entry-evicted (:reason %)) compat-fx))
                pinned (record/pinned-cids rt1 {:external-pinned-cids external-pinned-cids
                                                :current-epoch current-epoch})
                st1 (-> state
                        (assoc :record-table rt1
                               :pointers (:records rt1)
                               :pointer-chains (:chains rt1)
                               :pointer-archives flat-archives
                               :pinned-cids pinned)
                        (assoc-in [:blobs norm-cid] {:cid norm-cid :bytes bytes :size-bytes sz})
                        (update :blobs select-keys pinned))
                st2 (if (pos? evict-count)
                      (inc-local-diag st1 :archive-entry-evicted evict-count)
                      st1)
                base-fx [{:effect :fx/cas :op :put :cid norm-cid :size-bytes sz}
                         {:effect :fx/persist :op :pointer-put :subnet subnet :path path :cid norm-cid}]]
            {:ok? true
             :cid norm-cid
             :state st2
             :effects (into base-fx compat-fx)}))))))
