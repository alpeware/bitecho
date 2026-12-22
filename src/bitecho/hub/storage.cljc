(ns bitecho.hub.storage
  "BIP-059-S6-1: Pure Sans-IO Storage, Artifact, Capability & Readthrough Hub (`.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - Collapses all inline diagnostic map mutations into `common/bump-diag` (`DIAG_UPDATE_IN` ratchet).
   - Mounts into `bitecho.kernel` via `bitecho.fx/mount` (`step-storage-hub`, `mount-storage-hub`)
     and wires `seed-kernel-policies-from-state` (`Axiom 2885 L2`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.delta :as delta]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.record :as record]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.storage :as storage]
            [bitecho.core.subnet :as core-subnet]
            [bitecho.crypto :as crypto]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.governance.core :as gov]
            [bitecho.hub.common :as common]
            [bitecho.index.datalog :as read-index]
            [bitecho.storage.chunk-constants :as chunk-const]
            [clojure.string :as str]))

(defn- resolve-now-ms
  "Pure timestamp extraction helper (0 wall-clock calls; callers inject `:now-ms` / `now_ms`)."
  [m]
  (if (map? m)
    (long (or (get m "now_ms") (:now-ms m) (get m "timestamp") (:timestamp m) 0))
    0))

(defn hydrate-bip-from-artifacts
  "Batch 2 (#14): Hydrates a local `[:governance :bips]` entry from replicated/local
   `:artifact-pointers` matching `bip/<id>` or `web/bip/<id>` (with optional `.md`)."
  [state gov-st subnet bip-id]
  (when-not (str/blank? bip-id)
    (let [art-ptrs (or (:artifact-pointers state) {})
          id-low (str/lower-case bip-id)
          candidate-subs (distinct [subnet gov/dev-subnet-id "bitecho.org/infra"])
          candidate-paths (distinct [(str "bip/" bip-id)
                                     (str "bip/" bip-id ".md")
                                     (str "bip/" id-low)
                                     (str "bip/" id-low ".md")
                                     (str "web/bip/" bip-id)
                                     (str "web/bip/" bip-id ".md")
                                     (str "web/bip/" id-low)
                                     (str "web/bip/" id-low ".md")])
          found (some (fn [s]
                        (some (fn [p]
                                (when-let [ptr (get art-ptrs [s p])]
                                  {:subnet s :path p :pointer ptr}))
                              candidate-paths))
                      candidate-subs)]
      (when found
        (let [ptr (:pointer found)
              cid (:pointer/target ptr)
              bip {:bip-id bip-id
                   :cid cid
                   :title bip-id
                   :status :proposed
                   :path (:path found)
                   :hydrated-from-artifact? true}
              gov-st' (-> gov-st
                          (assoc-in [:bips [subnet bip-id]] bip)
                          (assoc-in [:bips bip-id] bip))]
          {:gov-st gov-st' :bip bip})))))

(defn prepare-storage-put
  "Pure two-phase `storage-put` preparation (BIP-022 Stage A, Row 7; Rules 2 & 5).
   - Packs encrypted `Blob` + signed monotonic `Pointer` via `bitecho.core.storage`.
   - When `--local-only` (`local_only` / `:local-only`) is explicitly set, writes locally,
     emits a counted `:storage-put-local-only` `:diagnose` effect, and returns
     `{\"ok\" true \"replicated\" false \"local_only\" true ...}`.
   - Otherwise, does NOT advance `:storage-pointers` or `:storage-min-seqs` yet; returns
     `{:ok? true :pending-publish? true :publish-intent {...} :state state ...}` so the shell
     must confirm network publication via `commit-storage-put-outcome`."
  [state effective-map privkey-bytes _sub-id]
  (let [burn-amt (max 0 (long (or (common/parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
        burn-chk (common/check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      (let [err (errors/canonical-error (:error burn-chk) {:burn burn-amt})
            st-err (errors/record-error-diagnostic state err)]
        {:ok? false
         :state st-err
         :response (errors/canonical-error->wire err)
         :effects [(errors/diagnose-effect err)]
         :net-envelopes []
         :stdout-events []})
      (let [st-after-burn (:state burn-chk)
            raw-data (or (get effective-map "data")
                         (get effective-map "payload")
                         (get effective-map "text")
                         (:data effective-map)
                         (:payload effective-map)
                         (:text effective-map))
            raw-hex (or (get effective-map "data_hex") (get effective-map "data-hex")
                        (:data_hex effective-map) (:data-hex effective-map))
            data (cond
                   (some? raw-data) raw-data
                   (and (string? raw-hex) (not (str/blank? raw-hex))) (fressian/hex->bytes raw-hex)
                   :else nil)]
        (if (nil? data)
          (let [err (errors/canonical-error :missing-storage-data {:failure-type :missing-payload})
                st-err (-> state
                           (common/bump-diag :storage-put-missing-payload)
                           (errors/record-error-diagnostic err))]
            {:ok? false
             :state st-err
             :response (assoc (errors/canonical-error->wire err)
                              "error" "missing-storage-data"
                              "failure_type" "missing-payload")
             :effects [(errors/diagnose-effect err)]
             :net-envelopes []
             :stdout-events []})
          (let [slot (str (or (get effective-map "slot_id") (get effective-map "slot-id")
                              (:slot_id effective-map) (:slot-id effective-map)
                              (get effective-map "slot") (:slot effective-map)
                              "default"))
                subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) _sub-id "global"))
                path (str "storage/" (:pubkey state) "/" slot)
                min-seq (long (get-in state [:storage-min-seqs [subnet path]] 0))
                seq-num (long (or (get effective-map "seq") (:seq effective-map) (inc min-seq)))
                context (or (get effective-map "context") (:context effective-map))
                nonce (or (get effective-map "nonce") (:nonce effective-map))
                local-only? (boolean (or (get effective-map "local_only")
                                         (get effective-map "local-only")
                                         (:local-only effective-map)
                                         (:local_only effective-map)))
                raw-mode (or (get effective-map "mode") (:mode effective-map))
                req-mode (if (some? raw-mode)
                           (delta/normalize-write-mode raw-mode)
                           :full)
                prev-ptr (or (get-in state [:storage-pointers [subnet path]])
                             (get-in state [:pointers [subnet path]]))
                chain-info (get-in state [:storage-chains [subnet path]])
                cached (get-in state [:storage-read-cache [subnet path]])
                prev-res (when (and (contains? #{:delta :auto} req-mode) (some? prev-ptr))
                           (if (and (map? cached)
                                    (contains? cached :data)
                                    (= (:pointer/target prev-ptr) (:cid cached)))
                             {:ok? true :data (:data cached)}
                             (storage/unpack-delta-chain {:privkey privkey-bytes
                                                          :pubkey (:pubkey state)
                                                          :pointer prev-ptr
                                                          :blobs-by-cid (merge (:blobs state) (:storage-blobs state))
                                                          :cached-entry cached
                                                          :context context})))
                pack-opts (cond-> {:privkey privkey-bytes
                                   :pubkey (:pubkey state)
                                   :subnet-id subnet
                                   :slot slot
                                   :seq seq-num
                                   :mode (or req-mode raw-mode :full)
                                   :state-data data
                                   :context context
                                   :nonce-bytes nonce}
                            prev-ptr (assoc :prev-pointer prev-ptr)
                            (:ok? prev-res) (assoc :prev-state (:data prev-res))
                            chain-info (assoc :chain-bytes (:chain-bytes chain-info)
                                              :base-bytes (:base-bytes chain-info)))
                pack-res (if (and (= req-mode :delta) prev-res (not (:ok? prev-res)))
                           {:ok? false :error (or (:error prev-res) :missing-delta-base)}
                           (storage/pack-encrypted-state pack-opts))]
            (if-not (:ok? pack-res)
              (let [reason (:error pack-res)
                    diag {:effect :diagnose
                          :type :diagnose
                          :reason reason
                          :path path
                          :subnet-id subnet}]
                {:ok? false
                 :state (common/bump-diag state :storage-put-failed)
                 :response {"ok" false "error" (name reason)}
                 :effects [diag]
                 :net-envelopes []
                 :stdout-events []})
              (let [cid (:cid pack-res)
                    blob (:blob pack-res)
                    ptr (:pointer pack-res)
                    eff-mode (or (:mode pack-res) :full)
                    size-bytes (if blob (fressian/count-bytes (:blob/bytes blob)) 0)
                    prev-cids (vec (or (:chain-cids chain-info)
                                       (when prev-ptr [(:pointer/target prev-ptr)])
                                       []))
                    next-chain (if (= :delta eff-mode)
                                 {:anchor-cid (or (:pointer/anchor-cid ptr) (:anchor-cid chain-info))
                                  :chain-cids (conj prev-cids cid)
                                  :chain-bytes (:chain-bytes pack-res)
                                  :base-bytes (:base-bytes pack-res)}
                                 {:anchor-cid cid
                                  :chain-cids [cid]
                                  :chain-bytes size-bytes
                                  :base-bytes size-bytes})
                    obsolete-cids (if (= :full eff-mode)
                                    (vec (remove #{cid} prev-cids))
                                    [])
                    rep-payload {:protocol-version common/current-wire-version
                                 :wire-format common/current-wire-format
                                 :bitecho/type :storage-replicate
                                 :subnet-id subnet
                                 :path path
                                 :blob blob
                                 :pointer ptr
                                 :sender (:pubkey state)
                                 :epoch (or (:epoch state) 0)
                                 :timestamp (resolve-now-ms effective-map)}
                    outer-sub (if (pos? burn-amt) "*" subnet)
                    rep-envelope (when privkey-bytes
                                   (let [gossip-env (common/build-gossip-envelope
                                                     (common/normalize-pubkey-hex (:pubkey state))
                                                     privkey-bytes
                                                     (common/freeze-payload rep-payload)
                                                     burn-amt
                                                     outer-sub)]
                                     (merge rep-payload gossip-env {:p2p-broadcast? true})))
                    cache-eff (when blob
                                {:effect :cache-put
                                 :cid cid
                                 :blob blob
                                 :size-bytes size-bytes
                                 :media-type (:blob/media-type blob)
                                 :tier :active-pointer})]
                (if local-only?
                  (let [diag {:effect :diagnose
                              :type :diagnose
                              :reason :storage-put-local-only
                              :cid cid
                              :path path
                              :seq seq-num}
                        st-base (if (seq obsolete-cids)
                                  (-> st-after-burn
                                      (update :blobs #(apply dissoc (or % {}) obsolete-cids))
                                      (update :storage-blobs #(apply dissoc (or % {}) obsolete-cids)))
                                  st-after-burn)
                        st-local (-> st-base
                                     (assoc-in [:blobs cid] blob)
                                     (assoc-in [:pointers [subnet path]] ptr)
                                     (assoc-in [:storage-blobs cid] blob)
                                     (assoc-in [:storage-pointers [subnet path]] ptr)
                                     (assoc-in [:storage-min-seqs [subnet path]] seq-num)
                                     (assoc-in [:storage-chains [subnet path]] next-chain)
                                     (assoc-in [:storage-read-cache [subnet path]] {:cid cid :data data})
                                     (common/bump-diag :storage-put-local-only)
                                     (common/sync-read-index-pointer st-after-burn subnet path :storage ptr))]
                    {:ok? true
                     :local-only? true
                     :pending-publish? false
                     :state st-local
                     :response {"ok" true
                                "cid" cid
                                "path" path
                                "seq" seq-num
                                "slot" slot
                                "slot_id" slot
                                "subnet_id" subnet
                                "mode" (name eff-mode)
                                "size_bytes" size-bytes
                                "burn" burn-amt
                                "replicated" false
                                "local_only" true
                                "blob" blob
                                "pointer" ptr}
                     :effects [diag]
                     :cache-effects (if cache-eff [cache-eff] [])
                     :net-envelopes (if rep-envelope [rep-envelope] [])
                     :stdout-events []})
                  {:ok? true
                   :local-only? false
                   :pending-publish? true
                   :state state
                   :publish-intent {:cid cid
                                    :path path
                                    :subnet subnet
                                    :slot slot
                                    :seq seq-num
                                    :mode eff-mode
                                    :chain-info next-chain
                                    :obsolete-cids obsolete-cids
                                    :plain-data data
                                    :size-bytes size-bytes
                                    :burn burn-amt
                                    :blob blob
                                    :pointer ptr
                                    :state-after-burn st-after-burn}
                   :response {"ok" false
                              "pending" true
                              "cid" cid
                              "path" path
                              "seq" seq-num
                              "slot" slot
                              "slot_id" slot
                              "subnet_id" subnet
                              "mode" (name eff-mode)
                              "size_bytes" size-bytes
                              "burn" burn-amt
                              "replicated" false
                              "blob" blob
                              "pointer" ptr}
                   :effects []
                   :net-envelopes (if rep-envelope [rep-envelope] [])
                   :stdout-events []})))))))))

(defn commit-storage-put-outcome
  "Pure shell-confirmation reducer for `storage-put` (BIP-022 Stage A, Row 7; Rules 2 & 5).
   - Commits local blob/pointer/min-seq and returns `{\"ok\" true \"replicated\" true \"endpoints\" [...]}`
     ONLY when `(:ok? outcome)` is true AND `(seq (:endpoints outcome))` is non-empty.
   - Otherwise fails closed with zero partial pointer advance, canonical `:storage-publish-failed`
     error envelope, and counted Rule 5 `:diagnose`."
  [state publish-intent outcome]
  (let [endpoints (->> (or (:endpoints outcome) (get outcome "endpoints") [])
                       (filter #(and (string? %) (not (str/blank? %))))
                       vec)
        confirmed? (and (true? (or (:ok? outcome) (get outcome "ok")))
                        (seq endpoints))
        {:keys [cid path subnet slot mode chain-info obsolete-cids plain-data
                size-bytes burn blob pointer state-after-burn]} publish-intent
        seq-num (:seq publish-intent)]
    (if confirmed?
      (let [base-st (or state-after-burn state)
            pruned-st (if (seq obsolete-cids)
                        (-> base-st
                            (update :blobs #(apply dissoc (or % {}) obsolete-cids))
                            (update :storage-blobs #(apply dissoc (or % {}) obsolete-cids)))
                        base-st)
            st-committed (-> (cond-> (-> pruned-st
                                         (assoc-in [:blobs cid] blob)
                                         (assoc-in [:pointers [subnet path]] pointer)
                                         (assoc-in [:storage-blobs cid] blob)
                                         (assoc-in [:storage-pointers [subnet path]] pointer)
                                         (assoc-in [:storage-min-seqs [subnet path]] seq-num))
                               chain-info (assoc-in [:storage-chains [subnet path]] chain-info)
                               (contains? publish-intent :plain-data)
                               (assoc-in [:storage-read-cache [subnet path]] {:cid cid :data plain-data}))
                             (common/sync-read-index-pointer base-st subnet path :storage pointer))
            eff-mode (or mode (:pointer/mode pointer) :full)
            cache-eff (when blob
                        {:effect :cache-put
                         :cid cid
                         :blob blob
                         :size-bytes (or size-bytes (fressian/count-bytes (:blob/bytes blob)))
                         :media-type (:blob/media-type blob)
                         :tier :active-pointer})]
        {:ok? true
         :state st-committed
         :response {"ok" true
                    "cid" cid
                    "path" path
                    "seq" seq-num
                    "slot" slot
                    "slot_id" slot
                    "subnet_id" subnet
                    "mode" (name eff-mode)
                    "size_bytes" size-bytes
                    "burn" burn
                    "replicated" true
                    "endpoints" endpoints
                    "blob" blob
                    "pointer" pointer}
         :effects []
         :cache-effects (if cache-eff [cache-eff] [])
         :net-envelopes []
         :stdout-events []})
      (let [detail (cond-> {:cid cid
                            :path path
                            :subnet-id subnet
                            :seq seq-num}
                     (:status outcome) (assoc :status (:status outcome))
                     (:error outcome) (assoc :cause (str (:error outcome)))
                     (:detail outcome) (assoc :detail (:detail outcome))
                     (empty? endpoints) (assoc :reason "network-replication-unconfirmed"))
            err (errors/canonical-error :storage-publish-failed detail)
            st-err (errors/record-error-diagnostic state err)]
        {:ok? false
         :state st-err
         :response (errors/canonical-error->wire err {"cid" cid
                                                      "path" path
                                                      "seq" seq-num
                                                      "replicated" false})
         :effects [(errors/diagnose-effect err)]
         :net-envelopes []
         :stdout-events []}))))

(defn exec-storage-put
  "Executes `storage-put` command (pack + commit) purely within the storage hub."
  [state effective-map privkey-bytes _sub-id]
  (let [prep (prepare-storage-put state effective-map privkey-bytes _sub-id)]
    (cond
      (not (:ok? prep))
      (dissoc prep :ok?)

      (:local-only? prep)
      (dissoc prep :ok? :local-only? :pending-publish?)

      :else
      (let [receipt (or (get effective-map "network_receipt")
                        (:network-receipt effective-map)
                        {:ok? false :detail "network-replication-unconfirmed"})
            committed (commit-storage-put-outcome state (:publish-intent prep) receipt)]
        (-> committed
            (dissoc :ok?)
            (assoc :net-envelopes (:net-envelopes prep)))))))

(defn exec-storage-get
  "Executes `storage-get` command purely within the storage hub."
  [state effective-map privkey-bytes _sub-id]
  (let [slot (str (or (get effective-map "slot_id") (get effective-map "slot-id")
                      (:slot_id effective-map) (:slot-id effective-map)
                      (get effective-map "slot") (:slot effective-map)
                      "default"))
        subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) _sub-id "global"))
        path (str (or (get effective-map "path") (:path effective-map) (str "storage/" (:pubkey state) "/" slot)))
        ptr (or (get effective-map "pointer") (:pointer effective-map) (get-in state [:storage-pointers [subnet path]]))
        target-cid (when ptr (:pointer/target ptr))
        explicit-blob (or (get effective-map "blob") (:blob effective-map))
        blobs-by-cid (cond-> (merge (:blobs state) (:storage-blobs state))
                       (and explicit-blob (:blob/cid explicit-blob))
                       (assoc (:blob/cid explicit-blob) explicit-blob))
        blob (or explicit-blob (when target-cid (get blobs-by-cid target-cid)))
        cached-entry (get-in state [:storage-read-cache [subnet path]])
        warm-hit? (and (map? cached-entry)
                       (contains? cached-entry :data)
                       (some? target-cid)
                       (= target-cid (:cid cached-entry)))
        min-expected (long (or (get effective-map "min_seq") (get effective-map "min-seq") (:min-seq effective-map)
                               (get effective-map "min_expected_seq") (get effective-map "min-expected-seq") (:min-expected-seq effective-map)
                               (get-in state [:storage-min-seqs [subnet path]] 0)))
        context (or (get effective-map "context") (:context effective-map))]
    (if (or (nil? ptr) (and (nil? blob) (not warm-hit?)))
      {:state state
       :response {"ok" false "error" "missing-storage-entry"}
       :net-envelopes []
       :stdout-events []}
      (let [res (storage/unpack-delta-chain {:privkey privkey-bytes
                                             :pubkey (:pubkey state)
                                             :blob blob
                                             :pointer ptr
                                             :blobs-by-cid blobs-by-cid
                                             :cached-entry cached-entry
                                             :min-expected-seq min-expected
                                             :context context})]
        (if (:ok? res)
          {:state (-> state
                      (assoc-in [:storage-min-seqs [subnet path]] (:seq res))
                      (assoc-in [:storage-read-cache [subnet path]] {:cid (:cid res) :data (:data res)}))
           :response {"ok" true
                      "data" (:data res)
                      "seq" (:seq res)
                      "cid" (:cid res)
                      "path" (:path res)
                      "slot" slot
                      "slot_id" slot
                      "subnet_id" subnet
                      "mode" (name (or (:mode res) :full))
                      "hops" (long (or (:hops res) 0))}
           :net-envelopes []
           :stdout-events []}
          {:state state
           :response {"ok" false "error" (name (:error res))}
           :net-envelopes []
           :stdout-events []})))))

(defn exec-storage-list
  "Executes `storage-list` command purely within the storage hub."
  [state effective-map]
  (let [target-subnet (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map))
        ri (read-index/ensure-read-index state)
        rows (read-index/query-pointers ri {:kind :storage :subnet target-subnet})
        slots (->> rows
                   (map (fn [row]
                          (let [sub (:pointer/subnet row)
                                path (:pointer/path row)
                                cid (:pointer/target-cid row)
                                blob (or (get-in state [:storage-blobs cid])
                                         (get-in state [:blobs cid]))
                                sz (if blob (fressian/count-bytes (:blob/bytes blob)) 0)
                                after-storage (if (str/starts-with? (str path) "storage/")
                                                (subs (str path) (count "storage/"))
                                                (str path))
                                parts (str/split after-storage #"/")
                                slot-id (if (> (count parts) 1)
                                          (str/join "/" (rest parts))
                                          (first parts))]
                            {"subnet_id" sub
                             "path" (str path)
                             "slot_id" slot-id
                             "cid" cid
                             "authority" (:pointer/authority row)
                             "seq" (:pointer/seq row)
                             "size_bytes" sz})))
                   (sort-by #(get % "path"))
                   vec)]
    {:state (if (identical? ri (:read-index state)) state (assoc state :read-index ri))
     :response {"ok" true
                "count" (count slots)
                "slots" slots}
     :net-envelopes []
     :stdout-events []}))

(defn- extract-artifact-bytes
  [effective-map]
  (let [raw-bytes (or (get effective-map "bytes") (:bytes effective-map))
        raw-hex (or (get effective-map "hex")
                    (get effective-map "data_hex")
                    (get effective-map "data-hex")
                    (:hex effective-map)
                    (:data-hex effective-map)
                    (:data_hex effective-map))
        raw-text (or (get effective-map "text")
                     (get effective-map "data")
                     (get effective-map "file_content")
                     (get effective-map "file-content")
                     (:text effective-map)
                     (:data effective-map)
                     (:file-content effective-map)
                     (:file_content effective-map))]
    (cond
      (fressian/bytes? raw-bytes)
      raw-bytes

      (and (string? raw-hex) (not (str/blank? raw-hex)))
      (let [clean (str/trim raw-hex)]
        (when (and (even? (count clean)) (re-matches #"[0-9a-fA-F]*" clean))
          (fressian/hex->bytes clean)))

      (some? raw-text)
      (fressian/utf8->bytes (str raw-text))

      :else
      nil)))

(defn artifact-put-pointer-proof
  "Constructs the `:pointer/proof` map for `artifact-put` (both 2-phase `prepare-artifact-put`
   and local `exec-artifact-put`). When publishing an `anchor/*` path and a verified `:dac`
   is attached to `state`, embeds `:dac` in `:pointer/proof` (Lock 1 / #15 Gap 2)."
  [state path]
  (let [norm-path (str/replace (str/trim path) #"^/+" "")
        anchor-dac (when (and (str/starts-with? norm-path "anchor/")
                              (map? (:dac state)))
                     (:dac state))]
    (cond-> {:proof/type :self}
      anchor-dac (assoc :dac anchor-dac))))

(defn infer-artifact-media-type
  "Resolves artifact media type from signed `path` extension or `explicit-mt` (Lumen M1/seq 277, Axiom H1).
   When `path` has a known extension, the signed path's base MIME type always takes precedence
   over unsigned blob `explicit-mt` (preventing `.md` -> `text/html` escalation)."
  [path explicit-mt]
  (let [mt (when (and (string? explicit-mt) (not (str/blank? explicit-mt)))
             (str/trim explicit-mt))
        lc-mt (when mt (str/lower-case (first (str/split mt #";"))))
        lc-path (str/lower-case (str (or path "")))
        inferred (cond
                   (or (str/ends-with? lc-path ".html") (str/ends-with? lc-path ".htm")) "text/html; charset=utf-8"
                   (str/ends-with? lc-path ".md") "text/markdown"
                   (str/ends-with? lc-path ".json") "application/json"
                   (str/ends-with? lc-path ".edn") "application/edn"
                   (or (str/ends-with? lc-path ".txt")
                       (str/ends-with? lc-path ".diff")
                       (str/ends-with? lc-path ".patch")) "text/plain"
                   (str/ends-with? lc-path ".png") "image/png"
                   (or (str/ends-with? lc-path ".jpg") (str/ends-with? lc-path ".jpeg")) "image/jpeg"
                   (str/ends-with? lc-path ".webp") "image/webp"
                   (str/ends-with? lc-path ".gif") "image/gif"
                   :else nil)
        inferred-base (when inferred (str/lower-case (first (str/split inferred #";"))))]
    (cond
      (and inferred mt (= inferred-base lc-mt)) mt
      inferred inferred
      mt mt
      :else "application/octet-stream")))

(defn prepare-artifact-put
  "BIP-026 S4.2 (B10): Phase 1 of 2-phase fail-closed `artifact-put`.
   Validates path, payload, sequence monotonicity, and burn sufficiency WITHOUT mutating
   committed local pointer state or deducting burn until replica confirmation succeeds.
   Batch 2 (#8): HTTP artifact uploads emit no consensus burn tx, so default burn is 0."
  [state effective-map privkey-bytes sub-id]
  (let [raw-burn (if (contains? effective-map "burn")
                   (get effective-map "burn")
                   (:burn effective-map))
        default-burn 0
        burn-amt (max 0 (long (if (some? raw-burn)
                                (or (common/parse-long-safe raw-burn default-burn) default-burn)
                                default-burn)))
        burn-chk (common/check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:ok? false :state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [subnet (str (or (get effective-map "subnet_id")
                            (get effective-map "subnet-id")
                            (:subnet-id effective-map)
                            sub-id
                            (:subnet-id state)
                            "global"))
            raw-path (str (or (get effective-map "path") (:path effective-map) ""))
            path (str/replace (str/trim raw-path) #"^/+" "")
            bs (extract-artifact-bytes effective-map)]
        (cond
          (or (str/blank? path) (str/includes? path ".."))
          {:ok? false
           :state (common/bump-diag state :artifact-put-rejected)
           :response {"ok" false "error" "invalid-artifact-path" "path" path}
           :net-envelopes []
           :stdout-events []}

          (nil? bs)
          {:ok? false
           :state (common/bump-diag state :artifact-put-rejected)
           :response {"ok" false "error" "missing-artifact-payload" "path" path}
           :net-envelopes []
           :stdout-events []}

          :else
          (let [explicit-mt (or (get effective-map "media_type")
                                (get effective-map "media-type")
                                (:media-type effective-map))
                media-type (infer-artifact-media-type path explicit-mt)
                blob (data/make-blob bs media-type)
                cid (:blob/cid blob)
                local-prev-seq (max 0
                                    (long (or (common/parse-long-safe (get-in state [:artifact-min-seqs [subnet path]]) 0) 0))
                                    (long (or (common/parse-long-safe (get-in state [:artifact-pointers [subnet path] :pointer/seq]) 0) 0))
                                    (long (or (common/parse-long-safe (get-in state [:artifact-tombstones [subnet path] :pointer/seq]) 0) 0)))
                remote-seq (long (or (common/parse-long-safe (or (get effective-map "min_remote_seq") (:min-remote-seq effective-map)) 0) 0))
                prev-seq (max local-prev-seq remote-seq)
                explicit-seq (common/parse-long-safe (or (get effective-map "seq") (:seq effective-map)) nil)
                seq-num (long (if (some? explicit-seq) explicit-seq (inc prev-seq)))]
            (if (<= seq-num prev-seq)
              {:ok? false
               :state (common/bump-diag state :stale-pointer-seq)
               :response {"ok" false "error" "stale-pointer-seq" "seq" seq-num "current_seq" prev-seq "path" path}
               :net-envelopes []
               :stdout-events []}
              (let [my-pub (common/normalize-pubkey-hex (:pubkey state))
                    fallback-kp (when-not privkey-bytes
                                  (crypto/generate-keypair (str "artifact-authority-" my-pub)))
                    eff-priv (or privkey-bytes (:private fallback-kp))
                    eff-pub (if privkey-bytes my-pub (basalt/bytes->hex (:public fallback-kp)))
                    ts (resolve-now-ms effective-map)
                    raw-replicas (or (get effective-map "replicas") (:replicas effective-map) (:artifact-replicas state))
                    replicas (when (sequential? raw-replicas) (vec (map str raw-replicas)))
                    unsigned-ptr (cond-> {:pointer/subnet subnet
                                          :pointer/path path
                                          :pointer/authority eff-pub
                                          :pointer/seq seq-num
                                          :pointer/leader-term 1
                                          :pointer/target cid
                                          :pointer/proof (artifact-put-pointer-proof state path)
                                          :pointer/timestamp ts}
                                   (seq replicas) (assoc :pointer/replicas replicas))
                    ptr-res (rc/sign-record-pointer eff-priv unsigned-ptr)]
                (if-not (:ok? ptr-res)
                  {:ok? false
                   :state (common/bump-diag state :artifact-pointer-upload-rejected)
                   :response {"ok" false "error" (name (:error ptr-res)) "path" path}
                   :net-envelopes []
                   :stdout-events []}
                  (let [ptr (cond-> (assoc (:pointer ptr-res) :pointer/timestamp ts)
                              (seq replicas) (assoc :pointer/replicas replicas))
                        rep-payload {:protocol-version common/current-wire-version
                                     :type :artifact-replicate
                                     :subnet-id subnet
                                     :blob blob
                                     :pointer ptr}
                        gossip-env (when (not (boolean (or (get effective-map "local_only")
                                                           (get effective-map "local-only")
                                                           (:local-only effective-map))))
                                     (common/build-gossip-envelope eff-pub eff-priv (common/freeze-payload rep-payload) burn-amt subnet))
                        committed-burn (if gossip-env burn-amt 0)]
                    {:ok? true
                     :state state
                     :publish-intent {:subnet subnet
                                      :path path
                                      :cid cid
                                      :seq seq-num
                                      :burn committed-burn
                                      :blob blob
                                      :pointer ptr
                                      "cid" cid
                                      "blob" blob
                                      "pointer" ptr}
                     :net-envelopes (if gossip-env [gossip-env] [])
                     :stdout-events []}))))))))))

(defn- auth-rejected-artifact-upload?
  "Pure predicate: returns true when all failed replica attempts in `net-receipt`
   were rejected with HTTP 401 or 403 (auth/ACL rejection, not a network/quorum outage)."
  [net-receipt]
  (let [auth-status? (fn [s] (contains? #{401 403} (common/parse-long-safe s nil)))
        failures (or (:replica-errors net-receipt) (:failures net-receipt))]
    (if (and (sequential? failures) (seq failures))
      (every? #(auth-status? (or (:status %) (get % "status"))) failures)
      (auth-status? (or (:status net-receipt) (get net-receipt "status"))))))

(defn commit-artifact-put-outcome
  "BIP-026 S4.2 (B10) & MATRIX-V3-08 (#8): Phase 2 of 2-phase fail-closed `artifact-put`.
   Commits pointer, blob, and committed burn ONLY when `net-receipt` confirms `>= 1` replica
   (or `:ok? true` with confirmed endpoints). On 0 confirmed replicas / upload failure,
   surfaces `artifact-pointer-upload-rejected` when all replica failures are HTTP 401/403
   auth/ACL rejections, or `artifact-replica-quorum-unmet` for network/quorum failures,
   with ZERO local pointer advance and ZERO burn.
   Updates `:spendable` and `:local-accounting :burned-ech` when `burn > 0` without mutating
   authoritative finalized `:balance` (avoiding double-deduction on validator sync)."
  [state publish-intent net-receipt]
  (let [{:keys [subnet path cid seq blob pointer]} publish-intent
        burn-amt (long (max 0 (long (or (:burn publish-intent) 0))))
        confirmed (vec (or (:confirmed-replicas net-receipt)
                           (:endpoints net-receipt)
                           (when (:ok? net-receipt) ["relay"])
                           []))
        ok? (and (true? (:ok? net-receipt)) (pos? (count confirmed)))]
    (if-not ok?
      (if (auth-rejected-artifact-upload? net-receipt)
        (let [status-code (or (common/parse-long-safe (or (:status net-receipt) (get net-receipt "status")) nil)
                              (some #(common/parse-long-safe (or (:status %) (get % "status")) nil)
                                    (or (:replica-errors net-receipt) (:failures net-receipt))))
              path-str (str (or path ""))
              detail-str (str (or (:detail net-receipt) ""))
              self-storage-path? (boolean
                                  (and (= 403 status-code)
                                       (not= "unauthorized-pointer-authority" detail-str)
                                       (when-let [[_ path-owner] (re-find #"(?i)^storage/([0-9a-f]{64,})(?:/|$)" path-str)]
                                         (let [my-norm (common/normalize-pubkey-hex (:pubkey state))
                                               owner-norm (common/normalize-pubkey-hex path-owner)]
                                           (or (str/blank? my-norm)
                                               (= my-norm owner-norm))))))
              hint (cond
                     (= 401 status-code)
                     "Relay rejected artifact pointer upload (HTTP 401 Unauthorized). Check principal credentials or relay auth configuration."

                     self-storage-path?
                     (str "Relay rejected plaintext 'put' on self-storage path '" path-str
                          "' (HTTP 403): allowlist subnets only admit encrypted self-storage blobs "
                          "(media-type application/x-bitecho-e2ee-fressian) on :self-path-owner paths. "
                          "Use encrypted 'storage-put' instead (e.g. ctl --state-dir <dir> storage-put --subnet-id "
                          subnet " --slot <name> --file <f> | --text <str>).")

                     :else
                     "Relay rejected artifact pointer upload (HTTP 403 Forbidden: subnet/path ACL or unauthorized authority). Publish to a subnet/path you own or have write authorization for.")
              diag (cond-> {"reason" "artifact-pointer-upload-rejected"
                            "confirmed_replicas" confirmed
                            "upload_error" (or (:error net-receipt) "artifact-pointer-upload-rejected")
                            "status" status-code
                            "hint" hint}
                     (:detail net-receipt) (assoc "detail" (:detail net-receipt)))]
          {:ok? false
           :state (common/bump-diag state :artifact-pointer-upload-rejected)
           :response (cond-> {"ok" false
                              "error" "artifact-pointer-upload-rejected"
                              "status" status-code
                              "subnet_id" subnet
                              "path" path
                              "cid" cid
                              "confirmed_replicas" confirmed
                              "diagnose" diag}
                       self-storage-path? (assoc "hint" hint))
           :net-envelopes []
           :stdout-events []})
        (let [diag (cond-> {"reason" "artifact-replica-quorum-unmet"
                            "confirmed_replicas" confirmed
                            "upload_error" (or (:error net-receipt) "upload-failed")
                            "status" (:status net-receipt)}
                     (:detail net-receipt) (assoc "detail" (:detail net-receipt)))]
          {:ok? false
           :state (common/bump-diag state :artifact-replica-quorum-unmet)
           :response {"ok" false
                      "error" "artifact-replica-quorum-unmet"
                      "subnet_id" subnet
                      "path" path
                      "cid" cid
                      "confirmed_replicas" confirmed
                      "diagnose" diag}
           :net-envelopes []
           :stdout-events []}))
      (let [chunked? (boolean (and (true? (:chunked? net-receipt))
                                   (map? (:manifest-blob net-receipt))
                                   (map? (:pointer net-receipt))))
            eff-pointer (if chunked? (:pointer net-receipt) pointer)
            manifest-blob (when chunked? (:manifest-blob net-receipt))
            manifest-blob-cid (when chunked? (or (:cid net-receipt) (:blob/cid manifest-blob)))
            eff-cid (if chunked? manifest-blob-cid cid)
            next-state (cond-> (-> state
                                   (assoc-in [:artifact-blobs cid] blob)
                                   (assoc-in [:artifact-pointers [subnet path]] eff-pointer)
                                   (assoc-in [:artifact-min-seqs [subnet path]] seq))
                         (and chunked? manifest-blob-cid manifest-blob)
                         (assoc-in [:artifact-blobs manifest-blob-cid] manifest-blob)
                         (pos? burn-amt)
                         (update-in [:local-accounting :burned-ech] (fnil + 0) burn-amt)
                         (and (pos? burn-amt) (some? (get-in state [:account :spendable])))
                         (update-in [:account :spendable] #(max 0 (- (long %) burn-amt))))
            cache-effs (cond-> [{:effect :put-cache-blob :cid cid :bytes (:blob/bytes blob)}]
                         (and chunked? manifest-blob-cid manifest-blob)
                         (conj {:effect :put-cache-blob :cid manifest-blob-cid :bytes (:blob/bytes manifest-blob)}))]
        {:ok? true
         :state next-state
         :response (cond-> {"ok" true
                            "subnet_id" subnet
                            "path" path
                            "cid" eff-cid
                            "seq" seq
                            "size_bytes" (fressian/count-bytes (:blob/bytes blob))
                            "confirmed_replicas" confirmed
                            "burn" burn-amt
                            "blob" blob
                            "pointer" eff-pointer}
                     chunked? (assoc "chunked" true
                                     "total_sha256" cid
                                     "manifest_cid" (:manifest-cid net-receipt)
                                     "chunks_count" (:chunks-count net-receipt)))
         :cache-effects cache-effs
         :net-envelopes []
         :stdout-events []}))))

(defn exec-artifact-put
  "Executes `artifact-put` command purely within the storage hub."
  [state effective-map privkey-bytes sub-id]
  (let [raw-burn (if (contains? effective-map "burn")
                   (get effective-map "burn")
                   (:burn effective-map))
        default-burn (if (get state :economy-enabled? true)
                       (max 100 (common/effective-signaling-burn-floor state))
                       0)
        burn-amt (max 0 (long (if (some? raw-burn)
                                (or (common/parse-long-safe raw-burn default-burn) default-burn)
                                default-burn)))
        burn-chk (common/check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [st-after-burn (:state burn-chk)
            subnet (str (or (get effective-map "subnet_id")
                            (get effective-map "subnet-id")
                            (:subnet-id effective-map)
                            sub-id
                            (:subnet-id state)
                            "global"))
            raw-path (str (or (get effective-map "path") (:path effective-map) ""))
            path (str/replace (str/trim raw-path) #"^/+" "")
            bs (extract-artifact-bytes effective-map)]
        (cond
          (or (str/blank? path) (str/includes? path ".."))
          {:state (common/bump-diag state :artifact-put-rejected)
           :response {"ok" false "error" "invalid-artifact-path" "path" path}
           :net-envelopes []
           :stdout-events []}

          (nil? bs)
          {:state (common/bump-diag state :artifact-put-rejected)
           :response {"ok" false "error" "missing-artifact-payload" "path" path}
           :net-envelopes []
           :stdout-events []}

          :else
          (let [explicit-mt (or (get effective-map "media_type")
                                (get effective-map "media-type")
                                (:media-type effective-map))
                media-type (infer-artifact-media-type path explicit-mt)
                blob (data/make-blob bs media-type)
                cid (:blob/cid blob)
                local-prev-seq (long (or (get-in st-after-burn [:artifact-min-seqs [subnet path]])
                                         (when-let [p (get-in st-after-burn [:artifact-pointers [subnet path]])]
                                           (:pointer/seq p))
                                         (when-let [t (get-in st-after-burn [:artifact-tombstones [subnet path]])]
                                           (:pointer/seq t))
                                         0))
                remote-seq (long (or (common/parse-long-safe (or (get effective-map "min_remote_seq") (:min-remote-seq effective-map)) 0) 0))
                prev-seq (max local-prev-seq remote-seq)
                explicit-seq (common/parse-long-safe (or (get effective-map "seq") (:seq effective-map)) nil)
                seq-num (long (if (some? explicit-seq) explicit-seq (inc prev-seq)))]
            (if (<= seq-num prev-seq)
              {:state (common/bump-diag state :stale-pointer-seq)
               :response {"ok" false "error" "stale-pointer-seq" "seq" seq-num "current_seq" prev-seq "path" path}
               :net-envelopes []
               :stdout-events []}
              (let [my-pub (common/normalize-pubkey-hex (:pubkey st-after-burn))
                    fallback-kp (when-not privkey-bytes
                                  (crypto/generate-keypair (str "artifact-authority-" my-pub)))
                    eff-priv (or privkey-bytes (:private fallback-kp))
                    eff-pub (if privkey-bytes my-pub (basalt/bytes->hex (:public fallback-kp)))
                    ts (resolve-now-ms effective-map)
                    raw-replicas (or (get effective-map "replicas") (:replicas effective-map) (:artifact-replicas st-after-burn))
                    replicas (when (sequential? raw-replicas) (vec (map str raw-replicas)))
                    raw-confirmed (or (get effective-map "confirmed_replicas") (:confirmed-replicas effective-map))
                    confirmed-replicas (when (sequential? raw-confirmed) (vec (map str raw-confirmed)))
                    req-quorum (common/parse-long-safe (or (get effective-map "replica_quorum") (:replica-quorum effective-map)) nil)
                    quorum-unmet? (and (some? req-quorum)
                                       (some? confirmed-replicas)
                                       (< (count confirmed-replicas) (long req-quorum)))]
                (if quorum-unmet?
                  (let [missing-reps (vec (remove (set confirmed-replicas) (or replicas [])))
                        diag {"reason" "artifact-replica-quorum-unmet"
                              "required_quorum" (long req-quorum)
                              "confirmed_replicas" confirmed-replicas
                              "missing_replicas" missing-reps}]
                    {:state (common/bump-diag state :artifact-replica-quorum-unmet)
                     :response {"ok" false
                                "error" "artifact-replica-quorum-unmet"
                                "subnet_id" subnet
                                "path" path
                                "cid" cid
                                "required_quorum" (long req-quorum)
                                "confirmed_replicas" confirmed-replicas
                                "missing_replicas" missing-reps
                                "diagnose" diag}
                     :net-envelopes []
                     :stdout-events []})
                  (let [unsigned-ptr (cond-> {:pointer/subnet subnet
                                              :pointer/path path
                                              :pointer/authority eff-pub
                                              :pointer/seq seq-num
                                              :pointer/leader-term 1
                                              :pointer/target cid
                                              :pointer/proof (artifact-put-pointer-proof st-after-burn path)
                                              :pointer/timestamp ts}
                                       (seq replicas) (assoc :pointer/replicas replicas))
                        ptr-res (rc/sign-record-pointer eff-priv unsigned-ptr)]
                    (if-not (:ok? ptr-res)
                      {:state (common/bump-diag state :artifact-pointer-upload-rejected)
                       :response {"ok" false "error" (name (:error ptr-res)) "path" path}
                       :net-envelopes []
                       :stdout-events []}
                      (let [ptr (cond-> (assoc (:pointer ptr-res) :pointer/timestamp ts)
                                  (seq replicas) (assoc :pointer/replicas replicas))
                            rep-payload {:protocol-version common/current-wire-version
                                         :wire-format common/current-wire-format
                                         :bitecho/type :artifact-replicate
                                         :type :artifact-replicate
                                         :subnet-id subnet
                                         :path path
                                         :cid cid
                                         :seq seq-num
                                         :blob blob
                                         :pointer ptr
                                         :replicas replicas
                                         :sender eff-pub
                                         :epoch (long (or (:epoch st-after-burn) 0))
                                         :timestamp ts}
                            outer-sub (if (pos? burn-amt) "*" subnet)
                            rep-envelope (when eff-priv
                                           (let [gossip-env (common/build-gossip-envelope
                                                             eff-pub
                                                             eff-priv
                                                             (common/freeze-payload rep-payload)
                                                             burn-amt
                                                             outer-sub)]
                                             (merge rep-payload gossip-env {:p2p-broadcast? true})))]
                        {:state (-> st-after-burn
                                    (assoc-in [:blobs cid] blob)
                                    (assoc-in [:pointers [subnet path]] ptr)
                                    (assoc-in [:artifact-pointers [subnet path]] ptr)
                                    (update :artifact-tombstones dissoc [subnet path])
                                    (assoc-in [:artifact-min-seqs [subnet path]] seq-num)
                                    (common/sync-read-index-pointer st-after-burn subnet path :artifact ptr))
                         :cache-effects [{:effect :cache-put
                                          :cid cid
                                          :blob blob
                                          :size-bytes (fressian/count-bytes bs)
                                          :media-type (:blob/media-type blob)
                                          :tier :active-pointer}]
                         :response (cond-> {"ok" true
                                            "subnet_id" subnet
                                            "path" path
                                            "cid" cid
                                            "seq" seq-num
                                            "authority" eff-pub
                                            "size_bytes" (fressian/count-bytes bs)
                                            "burn" burn-amt
                                            "blob" blob
                                            "pointer" ptr}
                                     (seq replicas) (assoc "replicas" replicas)
                                     (some? req-quorum) (assoc "replica_quorum" (long req-quorum)
                                                               "quorum_confirmed" true))
                         :net-envelopes (if rep-envelope [rep-envelope] [])
                         :stdout-events []}))))))))))))

(defn exec-artifact-revoke
  "Executes `artifact-revoke` tombstone command purely within the storage hub."
  [state effective-map privkey-bytes sub-id]
  (let [raw-burn (if (contains? effective-map "burn")
                   (get effective-map "burn")
                   (:burn effective-map))
        default-burn (if (get state :economy-enabled? true)
                       (max 100 (common/effective-signaling-burn-floor state))
                       0)
        burn-amt (max 0 (long (if (some? raw-burn)
                                (or (common/parse-long-safe raw-burn default-burn) default-burn)
                                default-burn)))
        burn-chk (common/check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [st-after-burn (:state burn-chk)
            subnet (str (or (get effective-map "subnet_id")
                            (get effective-map "subnet-id")
                            (:subnet-id effective-map)
                            sub-id
                            (:subnet-id state)
                            "global"))
            raw-path (str (or (get effective-map "path") (:path effective-map) ""))
            path (str/replace (str/trim raw-path) #"^/+" "")]
        (if (or (str/blank? path) (str/includes? path ".."))
          {:state (common/bump-diag state :artifact-revoke-rejected)
           :response {"ok" false "error" "invalid-artifact-path" "path" path}
           :net-envelopes []
           :stdout-events []}
          (let [local-prev-seq (long (or (get-in st-after-burn [:artifact-min-seqs [subnet path]])
                                         (when-let [p (get-in st-after-burn [:artifact-pointers [subnet path]])]
                                           (:pointer/seq p))
                                         (when-let [t (get-in st-after-burn [:artifact-tombstones [subnet path]])]
                                           (:pointer/seq t))
                                         0))
                remote-seq (long (or (common/parse-long-safe (or (get effective-map "min_remote_seq") (:min-remote-seq effective-map)) 0) 0))
                prev-seq (max local-prev-seq remote-seq)
                explicit-seq (common/parse-long-safe (or (get effective-map "seq") (:seq effective-map)) nil)
                seq-num (long (if (some? explicit-seq) explicit-seq (inc prev-seq)))]
            (if (<= seq-num prev-seq)
              {:state (common/bump-diag state :stale-pointer-seq)
               :response {"ok" false "error" "stale-pointer-seq" "seq" seq-num "current_seq" prev-seq "path" path}
               :net-envelopes []
               :stdout-events []}
              (let [my-pub (common/normalize-pubkey-hex (:pubkey st-after-burn))
                    fallback-kp (when-not privkey-bytes
                                  (crypto/generate-keypair (str "artifact-authority-" my-pub)))
                    eff-priv (or privkey-bytes (:private fallback-kp))
                    eff-pub (if privkey-bytes my-pub (basalt/bytes->hex (:public fallback-kp)))
                    ts (resolve-now-ms effective-map)
                    unsigned-ptr {:pointer/subnet subnet
                                  :pointer/path path
                                  :pointer/authority eff-pub
                                  :pointer/seq seq-num
                                  :pointer/leader-term 1
                                  :pointer/target nil
                                  :pointer/proof (artifact-put-pointer-proof st-after-burn path)
                                  :pointer/timestamp ts}
                    ptr-res (rc/sign-record-pointer eff-priv unsigned-ptr)]
                (if-not (:ok? ptr-res)
                  {:state (common/bump-diag state :artifact-pointer-upload-rejected)
                   :response {"ok" false "error" (name (:error ptr-res)) "path" path}
                   :net-envelopes []
                   :stdout-events []}
                  (let [ptr (assoc (:pointer ptr-res) :pointer/timestamp ts)
                        rep-payload {:protocol-version common/current-wire-version
                                     :wire-format common/current-wire-format
                                     :bitecho/type :artifact-replicate
                                     :type :artifact-replicate
                                     :subnet-id subnet
                                     :path path
                                     :cid nil
                                     :tombstoned true
                                     :seq seq-num
                                     :blob nil
                                     :pointer ptr
                                     :sender eff-pub
                                     :epoch (long (or (:epoch st-after-burn) 0))
                                     :timestamp ts}
                        outer-sub (if (pos? burn-amt) "*" subnet)
                        rep-envelope (when eff-priv
                                       (let [gossip-env (common/build-gossip-envelope
                                                         eff-pub
                                                         eff-priv
                                                         (common/freeze-payload rep-payload)
                                                         burn-amt
                                                         outer-sub)]
                                         (merge rep-payload gossip-env {:p2p-broadcast? true})))]
                    {:state (-> st-after-burn
                                (assoc-in [:pointers [subnet path]] ptr)
                                (update :artifact-pointers dissoc [subnet path])
                                (assoc-in [:artifact-tombstones [subnet path]] ptr)
                                (assoc-in [:artifact-min-seqs [subnet path]] seq-num)
                                (common/sync-read-index-tombstone st-after-burn subnet path :artifact ptr))
                     :response {"ok" true
                                "subnet_id" subnet
                                "path" path
                                "cid" nil
                                "tombstoned" true
                                "seq" seq-num
                                "authority" eff-pub
                                "burn" burn-amt
                                "pointer" ptr}
                     :net-envelopes (if rep-envelope [rep-envelope] [])
                     :stdout-events []}))))))))))

(defn- resolve-artifact-get-blob-payload
  "If `blob` is a canonical BIP-017a v1 chunk manifest and its verified reassembled payload
   (`total_sha256`) is present in `state`, transparently returns the reassembled bytes and
   chunked metadata; otherwise returns `blob` verbatim."
  [state blob cid path]
  (let [mval (chunk-const/try-parse-chunk-manifest-bytes (:blob/bytes blob))
        total-sha (when mval (get-in mval [:manifest "total_sha256"]))
        assembled-blob (when total-sha
                         (or (get-in state [:artifact-blobs total-sha])
                             (get-in state [:blobs total-sha])))]
    (if (and mval assembled-blob (data/verify-blob assembled-blob))
      (let [bs (:blob/bytes assembled-blob)
            mt (or (get-in mval [:manifest "content_type"])
                   (infer-artifact-media-type path (:blob/media-type assembled-blob)))]
        {:bs bs
         :cid total-sha
         :media-type mt
         :chunked? true
         :total-sha256 total-sha
         :manifest-blob-cid cid
         :manifest-cid (:manifest-cid mval)})
      {:bs (:blob/bytes blob)
       :cid cid
       :media-type (infer-artifact-media-type path (:blob/media-type blob))
       :chunked? false})))

(defn exec-artifact-get
  "Executes `artifact-get` command purely within the storage hub."
  [state effective-map sub-id]
  (let [subnet (str (or (get effective-map "subnet_id")
                        (get effective-map "subnet-id")
                        (:subnet-id effective-map)
                        sub-id
                        (:subnet-id state)
                        "global"))
        raw-path (str (or (get effective-map "path") (:path effective-map) ""))
        path (str/replace (str/trim raw-path) #"^/+" "")
        raw-cid (or (get effective-map "cid") (:cid effective-map))
        explicit-cid (when (and (some? raw-cid) (not (str/blank? (str raw-cid))))
                       (str/lower-case (str/trim (str raw-cid))))]
    (cond
      (and (not (str/blank? path)) explicit-cid)
      {:state (common/bump-diag state :artifact-get-conflicting-targets)
       :response {"ok" false
                  "error" "conflicting-artifact-targets"
                  "subnet_id" subnet
                  "path" path
                  "cid" explicit-cid
                  "hint" "Pass either --cid <cid> or --path <path>, not both."}
       :effects [{:effect :diagnose
                  :reason :artifact-get-conflicting-targets
                  :subnet subnet
                  :path path
                  :cid explicit-cid}]
       :net-envelopes []
       :stdout-events []}

      (and (str/blank? path) explicit-cid)
      (let [blob (or (get-in state [:artifact-blobs explicit-cid])
                     (get-in state [:blobs explicit-cid]))
            ptr (some (fn [[_ p]] (when (= (:pointer/target p) explicit-cid) p))
                      (or (:artifact-pointers state) (:pointers state)))]
        (if-not (and blob (data/verify-blob blob))
          {:state (common/bump-diag state :artifact-get-missing)
           :response {"ok" false
                      "error" "missing-artifact"
                      "subnet_id" subnet
                      "cid" explicit-cid}
           :net-envelopes []
           :stdout-events []}
          (let [resolved (resolve-artifact-get-blob-payload state blob explicit-cid (when ptr (:pointer/path ptr)))
                bs (:bs resolved)
                hex (basalt/bytes->hex bs)
                text (try (fressian/bytes->utf8 bs) (catch #?(:clj Exception :cljs :default) _ nil))
                ptr-ok? (boolean (and ptr (:ok? (data/verify-pointer ptr))))
                mt (:media-type resolved)]
            {:state state
             :response (cond-> {"ok" true
                                "subnet_id" (or (when ptr (:pointer/subnet ptr)) subnet)
                                "path" (or (when ptr (:pointer/path ptr)) "")
                                "cid" (:cid resolved)
                                "seq" (long (or (when ptr (:pointer/seq ptr)) 1))
                                "authority" (or (when ptr (:pointer/authority ptr)) "")
                                "signature_verified" ptr-ok?
                                "media_type" mt
                                "size_bytes" (fressian/count-bytes bs)
                                "hex" hex
                                "data_hex" hex
                                "text" text
                                "data" text
                                "pointer" ptr}
                         (:chunked? resolved)
                         (assoc "chunked" true
                                "total_sha256" (:total-sha256 resolved)
                                "manifest_blob_cid" (:manifest-blob-cid resolved)
                                "manifest_cid" (:manifest-cid resolved)))
             :net-envelopes []
             :stdout-events []})))

      :else
      (let [tomb (or (get-in state [:artifact-tombstones [subnet path]])
                     (some (fn [[[_ p] t]] (when (= p path) t)) (:artifact-tombstones state)))
            ptr (or (get-in state [:artifact-pointers [subnet path]])
                    (some (fn [[[_ p] candidate-ptr]] (when (= p path) candidate-ptr)) (:artifact-pointers state)))
            cid (or (when ptr (:pointer/target ptr)) explicit-cid)
            local-blob (when cid (or (get-in state [:artifact-blobs cid])
                                     (get-in state [:blobs cid])))
            replicas (let [r (or (get effective-map "replicas")
                                 (:replicas effective-map)
                                 (when ptr (:pointer/replicas ptr))
                                 (:artifact-replicas state))]
                       (when (sequential? r) (vec (map str r))))
            replica-hit (when (and (nil? local-blob) cid (seq replicas))
                          (some (fn [rep]
                                  (when-let [rb (get-in state [:replica-blobs rep cid])]
                                    (when (data/verify-blob rb)
                                      {:replica rep :blob rb})))
                                replicas))
            blob (or local-blob (:blob replica-hit))
            served-by (:replica replica-hit)]
        (cond
          (and tomb (nil? ptr))
          {:state (common/bump-diag state :artifact-get-tombstoned)
           :response {"ok" false
                      "error" "artifact-tombstoned"
                      "subnet_id" subnet
                      "path" path
                      "tombstoned" true
                      "seq" (:pointer/seq tomb)}
           :net-envelopes []
           :stdout-events []}

          (let [ptr-v (when ptr (data/verify-pointer ptr))]
            (and ptr (not (:ok? ptr-v))))
          (let [ptr-v (data/verify-pointer ptr)
                v-err (name (or (:error ptr-v) :invalid-pointer))
                diag {"reason" "pointer-verify-failed"
                      "verify_error" v-err
                      "subnet_id" subnet
                      "path" path
                      "cid" cid}]
            {:state (-> state
                        (common/bump-diag :rejected-pointers)
                        (common/bump-diag :artifact-get-pointer-invalid))
             :response (cond-> {"ok" false
                                "error" "invalid-pointer"
                                "verify_error" v-err
                                "subnet_id" subnet
                                "path" path
                                "diagnose" diag}
                         cid (assoc "cid" cid))
             :effects [{:effect :diagnose
                        :reason :pointer-verify-failed
                        :verify-error (:error ptr-v)
                        :subnet subnet
                        :path path}]
             :net-envelopes []
             :stdout-events []})

          (not (and ptr blob (data/verify-blob blob) (:ok? (data/verify-pointer ptr))))
          (let [missing-reps (vec (or replicas []))
                diag {"reason" "artifact-missing-on-replicas"
                      "subnet_id" subnet
                      "path" path
                      "cid" cid
                      "missing_replicas" missing-reps}]
            {:state (-> state
                        (common/bump-diag :artifact-get-missing)
                        (common/bump-diag :artifact-missing-on-replicas))
             :response (cond-> {"ok" false
                                "error" "missing-artifact"
                                "subnet_id" subnet
                                "path" path
                                "missing_replicas" missing-reps
                                "diagnose" diag}
                         cid (assoc "cid" cid))
             :net-envelopes []
             :stdout-events []})

          :else
          (let [resolved (resolve-artifact-get-blob-payload state blob cid path)
                bs (:bs resolved)
                hex (basalt/bytes->hex bs)
                text (try (fressian/bytes->utf8 bs) (catch #?(:clj Exception :cljs :default) _ nil))
                ptr-ok? (boolean (and ptr (:ok? (data/verify-pointer ptr))))
                mt (:media-type resolved)]
            {:state state
             :response (cond-> {"ok" true
                                "subnet_id" (:pointer/subnet ptr subnet)
                                "path" path
                                "cid" (:cid resolved)
                                "seq" (:pointer/seq ptr)
                                "authority" (:pointer/authority ptr)
                                "signature_verified" ptr-ok?
                                "media_type" mt
                                "size_bytes" (fressian/count-bytes bs)
                                "hex" hex
                                "data_hex" hex
                                "text" text
                                "data" text
                                "pointer" ptr}
                         served-by (assoc "served_by_replica" served-by)
                         (:chunked? resolved)
                         (assoc "chunked" true
                                "total_sha256" (:total-sha256 resolved)
                                "manifest_blob_cid" (:manifest-blob-cid resolved)
                                "manifest_cid" (:manifest-cid resolved)))
             :net-envelopes []
             :stdout-events []}))))))

(defn exec-artifact-list
  "Executes `artifact-list` command purely within the storage hub."
  [state effective-map]
  (let [target-subnet (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map))
        prefix (str (or (get effective-map "prefix") (:prefix effective-map) (get effective-map "path") (:path effective-map) ""))
        raw-auth (or (get effective-map "authority") (get effective-map "provider") (get effective-map "pubkey")
                     (:authority effective-map) (:provider effective-map) (:pubkey effective-map))
        ri (read-index/ensure-read-index state)
        items (->> (read-index/query-pointers ri {:kind :artifact
                                                  :subnet target-subnet
                                                  :prefix prefix
                                                  :authority raw-auth})
                   (map (fn [row]
                          (let [cid (:pointer/target-cid row)
                                blob (or (get-in state [:artifact-blobs cid])
                                         (get-in state [:blobs cid]))
                                sz (if blob (fressian/count-bytes (:blob/bytes blob)) 0)]
                            {"subnet_id" (:pointer/subnet row)
                             "path" (:pointer/path row)
                             "cid" cid
                             "seq" (:pointer/seq row)
                             "authority" (:pointer/authority row)
                             "size_bytes" sz})))
                   (sort-by #(get % "path"))
                   vec)
        tombs (->> (read-index/query-pointers ri {:kind :artifact
                                                  :subnet target-subnet
                                                  :prefix prefix
                                                  :tombstoned-only? true})
                   (map (fn [row]
                          {"subnet_id" (:pointer/subnet row)
                           "path" (:pointer/path row)
                           "seq" (:pointer/seq row)
                           "authority" (:pointer/authority row)
                           "tombstoned" true}))
                   (sort-by #(get % "path"))
                   vec)]
    {:state (if (identical? ri (:read-index state)) state (assoc state :read-index ri))
     :response {"ok" true
                "count" (count items)
                "artifacts" items
                "pointers" items
                "tombstones" tombs}
     :net-envelopes []
     :stdout-events []}))

(defn exec-capability-publish
  "Executes `capability-publish` command purely within the storage hub."
  [state effective-map privkey-bytes sub-id]
  (let [raw-type (or (get effective-map "capability_type") (get effective-map "capability-type") (:capability-type effective-map) :storage/blob-pinning)
        cap-type (cond
                   (keyword? raw-type) raw-type
                   (string? raw-type) (keyword (str/replace raw-type #"^:+" ""))
                   :else :storage/blob-pinning)]
    (if-not (contains? storage/supported-capability-types cap-type)
      {:state (common/bump-diag state :unsupported-capability-type)
       :response {"ok" false "error" "unsupported-capability-type"}
       :net-envelopes []
       :stdout-events [{:event "diagnose" :reason "unsupported-capability-type" :capability_type (str cap-type)}]}
      (let [raw-scope (cond
                        (contains? effective-map "scope") (get effective-map "scope")
                        (contains? effective-map :scope) (:scope effective-map)
                        :else nil)
            norm-scope (when (some? raw-scope)
                         (read-index/normalize-capability-scope raw-scope))
            has-exp-ep? (or (contains? effective-map "expires_epoch")
                            (contains? effective-map "expires-epoch")
                            (contains? effective-map :expires-epoch))
            raw-exp-ep (when has-exp-ep?
                         (or (get effective-map "expires_epoch")
                             (get effective-map "expires-epoch")
                             (:expires-epoch effective-map)))
            exp-ep (when (some? raw-exp-ep) (common/parse-long-safe raw-exp-ep nil))
            has-exp? (or (contains? effective-map "expires_at_ms")
                         (contains? effective-map "expires-at-ms")
                         (contains? effective-map :expires-at-ms))
            raw-exp (when has-exp?
                      (or (get effective-map "expires_at_ms")
                          (get effective-map "expires-at-ms")
                          (:expires-at-ms effective-map)))
            exp-ms (when (some? raw-exp) (common/parse-long-safe raw-exp nil))
            has-revoked? (or (contains? effective-map "revoked")
                             (contains? effective-map "revoked?")
                             (contains? effective-map :revoked?)
                             (contains? effective-map :revoked))
            raw-revoked (when has-revoked?
                          (cond
                            (contains? effective-map "revoked") (get effective-map "revoked")
                            (contains? effective-map "revoked?") (get effective-map "revoked?")
                            (contains? effective-map :revoked?) (:revoked? effective-map)
                            :else (:revoked effective-map)))]
        (cond
          (and (some? raw-scope) (nil? norm-scope))
          {:state (common/bump-diag state :invalid-capability-scope)
           :response {"ok" false "error" "invalid-capability-scope"}
           :net-envelopes []
           :stdout-events [{:event "diagnose" :reason "invalid-capability-scope" :scope (str raw-scope)}]}

          (and has-exp-ep? (some? raw-exp-ep) (nil? exp-ep))
          {:state (common/bump-diag state :invalid-expires-epoch)
           :response {"ok" false "error" "invalid-expires-epoch"}
           :net-envelopes []
           :stdout-events [{:event "diagnose" :reason "invalid-expires-epoch" :expires_epoch (str raw-exp-ep)}]}

          (and has-exp? (some? raw-exp) (nil? exp-ms))
          {:state (common/bump-diag state :invalid-expires-at-ms)
           :response {"ok" false "error" "invalid-expires-at-ms"}
           :net-envelopes []
           :stdout-events [{:event "diagnose" :reason "invalid-expires-at-ms" :expires_at_ms (str raw-exp)}]}

          (and has-revoked? (some? raw-revoked) (not (boolean? raw-revoked)))
          {:state (common/bump-diag state :invalid-revoked-flag)
           :response {"ok" false "error" "invalid-revoked-flag"}
           :net-envelopes []
           :stdout-events [{:event "diagnose" :reason "invalid-revoked-flag" :revoked (str raw-revoked)}]}

          :else
          (let [burn-amt (max 0 (long (or (common/parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
                burn-chk (common/check-and-deduct-burn state burn-amt)]
            (if-not (:ok? burn-chk)
              {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
              (let [st-after-burn (:state burn-chk)
                    subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id "global"))
                    cap-id (str (or (get effective-map "capability_id") (get effective-map "capability-id") (:capability-id effective-map) "default"))
                    price (long (or (get effective-map "price_echo") (get effective-map "price-echo") (:price-echo effective-map) 0))
                    burn (long (or (get effective-map "burn_floor") (get effective-map "burn-floor") (:burn-floor effective-map) 0))
                    meta-raw (or (get effective-map "metadata") (:metadata effective-map) {})
                    base-meta (let [m (if (some? meta-raw) (common/parse-structured-arg meta-raw) {})]
                                (if (map? m) m {}))
                    revoked? (true? raw-revoked)
                    agent-id (or (get effective-map "agent_id") (get effective-map "agent-id") (:agent-id effective-map))
                    eff-scope (or norm-scope :subnet-only)
                    meta (cond-> base-meta
                           (some? norm-scope) (assoc :cap/scope norm-scope)
                           (some? exp-ep) (assoc :cap/expires-epoch exp-ep)
                           (some? exp-ms) (assoc :cap/expires-at-ms exp-ms)
                           revoked? (assoc :cap/revoked? true)
                           (and (some? agent-id) (not (str/blank? (str agent-id)))) (assoc :agent/id (str agent-id)))
                    target (or (get effective-map "target_cid") (get effective-map "target-cid") (:target-cid effective-map))
                    seq-num (long (or (get effective-map "seq") (:seq effective-map) 1))
                    pack-res (storage/pack-capability-descriptor {:privkey privkey-bytes
                                                                  :pubkey (:pubkey state)
                                                                  :subnet-id subnet
                                                                  :capability-id cap-id
                                                                  :capability-type cap-type
                                                                  :price-echo price
                                                                  :burn-floor burn
                                                                  :metadata meta
                                                                  :seq seq-num
                                                                  :target-cid target})]
                (if-not (:ok? pack-res)
                  {:state (common/bump-diag state (or (:error pack-res) :capability-pack-failed))
                   :response {"ok" false "error" (name (or (:error pack-res) :capability-pack-failed))}
                   :net-envelopes []
                   :stdout-events []}
                  (let [cid (:cid pack-res)
                        path (:path pack-res)
                        blob (:blob pack-res)
                        ptr (:pointer pack-res)
                        rep-payload {:protocol-version common/current-wire-version
                                     :wire-format common/current-wire-format
                                     :bitecho/type :capability-replicate
                                     :subnet-id subnet
                                     :path path
                                     :blob blob
                                     :pointer ptr
                                     :sender (:pubkey state)
                                     :epoch (or (:epoch state) 0)
                                     :timestamp (resolve-now-ms effective-map)}
                        outer-sub (if (pos? burn-amt) "*" subnet)
                        rep-envelope (when privkey-bytes
                                       (let [gossip-env (common/build-gossip-envelope
                                                         (common/normalize-pubkey-hex (:pubkey state))
                                                         privkey-bytes
                                                         (common/freeze-payload rep-payload)
                                                         burn-amt
                                                         outer-sub)]
                                         (merge rep-payload gossip-env {:p2p-broadcast? true})))]
                    {:state (-> st-after-burn
                                (assoc-in [:pointers [subnet path]] ptr)
                                (assoc-in [:blobs cid] blob)
                                (assoc-in [:capabilities [subnet path]] ptr)
                                (assoc-in [:capability-blobs cid] blob)
                                (common/sync-read-index-capability st-after-burn subnet path ptr blob))
                     :response (cond-> {"ok" true
                                        "capability_id" cap-id
                                        "capability_type" (if (keyword? cap-type) (subs (str cap-type) 1) (str cap-type))
                                        "price_echo" price
                                        "burn_floor" burn
                                        "burn" burn-amt
                                        "subnet_id" subnet
                                        "scope" (name eff-scope)
                                        "path" path
                                        "cid" cid
                                        "seq" seq-num
                                        "blob" blob
                                        "pointer" ptr}
                                 (some? exp-ep) (assoc "expires_epoch" exp-ep)
                                 (some? exp-ms) (assoc "expires_at_ms" exp-ms)
                                 revoked? (assoc "revoked" true))
                     :effects (cond-> [{:effect :http/replicate-pointer
                                        :verb "capability-publish"
                                        :subnet-id subnet
                                        :path path
                                        :cid cid}]
                                rep-envelope (conj {:effect :net/send-envelopes
                                                    :envelopes [rep-envelope]}))
                     :net-envelopes (if rep-envelope [rep-envelope] [])
                     :stdout-events []}))))))))))

(defn exec-capability-resolve
  "Executes `capability-resolve` command purely within the storage hub."
  [state effective-map _privkey-bytes sub-id]
  (let [subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id "global"))
        cap-id (or (get effective-map "capability_id") (get effective-map "capability-id") (:capability-id effective-map))
        raw-auth (or (get effective-map "authority") (get effective-map "provider") (get effective-map "pubkey")
                     (:authority effective-map) (:provider effective-map) (:pubkey effective-map))
        resolved-auth (when raw-auth
                        (let [r (common/resolve-counterparty state raw-auth)]
                          (if (:ok? r) (:pubkey r) raw-auth)))
        provider (or resolved-auth (:pubkey state))
        canonical-path (if cap-id
                         (if (and subnet (not= subnet "global"))
                           (str "subnet/" subnet "/capability/" provider "/" cap-id)
                           (str "capability/" provider "/" cap-id))
                         nil)
        path (str (or (get effective-map "path") (:path effective-map) canonical-path))
        explicit-ptr (or (get effective-map "pointer") (:pointer effective-map))
        explicit-blob (or (get effective-map "blob") (:blob effective-map))
        min-expected (long (or (get effective-map "min_seq") (get effective-map "min-seq") (:min-seq effective-map)
                               (get effective-map "min_expected_seq") (get effective-map "min-expected-seq") (:min-expected-seq effective-map)
                               0))
        ri (when (and (nil? explicit-ptr) (nil? explicit-blob))
             (read-index/ensure-read-index state))
        state' (if (and ri (not (identical? ri (:read-index state))))
                 (assoc state :read-index ri)
                 state)]
    ;; Fast verified-once path via derived `clj-datalog` read index when no explicit
    ;; caller-supplied blob/pointer override is provided.
    (if-let [indexed (when ri
                       (read-index/resolve-capability ri {:subnet subnet
                                                          :path (when-not (str/blank? path) path)
                                                          :capability-id cap-id
                                                          :provider (when raw-auth provider)}))]
      (if (< (long (:capability/seq indexed)) min-expected)
        {:state state'
         :response {"ok" false "error" "stale-pointer-rollback"}
         :net-envelopes []
         :stdout-events []}
        (let [desc (or (:capability/raw indexed)
                       {:capability/id (:capability/id indexed)
                        :capability/type (:capability/type indexed)
                        :capability/provider (:capability/provider indexed)
                        :capability/subnet (:capability/subnet indexed)
                        :capability/price-echo (:capability/price-echo indexed)
                        :capability/burn-floor (:capability/burn-floor indexed)
                        :capability/target-cid (:capability/target-cid indexed)
                        :capability/metadata (:capability/metadata indexed)})
              desc-map {"capability_id" (:capability/id indexed)
                        "capability_type" (:capability/type indexed)
                        "provider" (:capability/provider indexed)
                        "subnet_id" (:capability/subnet indexed)
                        "price_echo" (:capability/price-echo indexed)
                        "burn_floor" (:capability/burn-floor indexed)
                        "target_cid" (:capability/target-cid indexed)
                        "metadata" (:capability/metadata indexed)}]
          {:state state'
           :response {"ok" true
                      "descriptor" desc-map
                      "capability" desc
                      "cid" (:cid indexed)
                      "seq" (:capability/seq indexed)
                      "path" (:capability/path indexed)}
           :net-envelopes []
           :stdout-events []}))
      (let [ptr (or explicit-ptr
                    (get-in state [:capabilities [subnet path]])
                    (when (and resolved-auth cap-id)
                      (get-in state [:capabilities [subnet (str "capability/" resolved-auth "/" cap-id)]]))
                    (when (and cap-id (nil? raw-auth))
                      (some (fn [[[s p] p-ptr]]
                              (when (and (= s subnet)
                                         (or (= p cap-id)
                                             (str/ends-with? p (str "/" cap-id))))
                                p-ptr))
                            (:capabilities state))))
            target-cid (when ptr (:pointer/target ptr))
            blob (or explicit-blob
                     (when target-cid (or (get-in state [:capability-blobs target-cid])
                                          (get-in state [:blobs target-cid]))))]
        (if-not (and blob ptr)
          {:state state'
           :response {"ok" false "error" "missing-capability"}
           :net-envelopes []
           :stdout-events []}
          (let [res (storage/unpack-capability-descriptor {:blob blob
                                                           :pointer ptr
                                                           :min-expected-seq min-expected
                                                           :expected-path (or (:pointer/path ptr) path)
                                                           :now-ms (resolve-now-ms effective-map)})]
            (if (:ok? res)
              (let [desc (:capability res)
                    desc-map {"capability_id" (:capability/id desc)
                              "capability_type" (if (keyword? (:capability/type desc))
                                                  (subs (str (:capability/type desc)) 1)
                                                  (str (:capability/type desc)))
                              "provider" (:capability/provider desc)
                              "subnet_id" (:capability/subnet desc)
                              "price_echo" (:capability/price-echo desc)
                              "burn_floor" (:capability/burn-floor desc)
                              "target_cid" (:capability/target-cid desc)
                              "metadata" (:capability/metadata desc)}]
                {:state state'
                 :response {"ok" true
                            "descriptor" desc-map
                            "capability" desc
                            "cid" (:cid res)
                            "seq" (:seq res)
                            "path" (or (:pointer/path ptr) path)}
                 :net-envelopes []
                 :stdout-events []})
              {:state state'
               :response {"ok" false "error" (name (:error res))}
               :net-envelopes []
               :stdout-events []})))))))

(defn exec-capability-list
  "Executes `capability-list` command purely within the storage hub."
  [state effective-map]
  (let [cross-subnet? (boolean (or (true? (get effective-map "cross_subnet"))
                                   (true? (get effective-map "cross-subnet"))
                                   (true? (:cross-subnet effective-map))
                                   (contains? effective-map "subnets")
                                   (contains? effective-map :subnets)
                                   (contains? effective-map "caller_subnet")
                                   (contains? effective-map :caller-subnet)
                                   (contains? effective-map "trace_scope")
                                   (contains? effective-map :trace-scope)
                                   (contains? effective-map "require_trace_consent")
                                   (contains? effective-map :require-trace-consent?)))
        ri (read-index/ensure-read-index state)]
    (if cross-subnet?
      (let [raw-subnets (or (get effective-map "subnets") (:subnets effective-map))
            subnets (cond
                      (sequential? raw-subnets) (vec raw-subnets)
                      (set? raw-subnets) (vec raw-subnets)
                      (and (string? raw-subnets) (not (str/blank? raw-subnets)))
                      (->> (str/split raw-subnets #",") (map str/trim) (remove str/blank?) vec)
                      :else (when-let [ts (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map))]
                              [ts]))
            caller-sub (or (get effective-map "caller_subnet") (get effective-map "caller-subnet")
                           (:caller-subnet effective-map) (:subnet-id state))
            raw-type (or (get effective-map "capability_type") (get effective-map "capability-type")
                         (:capability-type effective-map) (get effective-map "cap_kind") (:cap-kind effective-map))
            raw-max-price (or (get effective-map "max_price_echo") (get effective-map "max-price-echo")
                              (:max-price-echo effective-map) (get effective-map "max_price_ech") (:max-price-ech effective-map))
            max-price (when (some? raw-max-price) (common/parse-long-safe raw-max-price nil))
            raw-cur-ep (or (get effective-map "current_epoch") (get effective-map "current-epoch") (:current-epoch effective-map))
            cur-ep (if (some? raw-cur-ep)
                     (common/parse-long-safe raw-cur-ep nil)
                     (when (and (integer? (:epoch state)) (pos? (long (:epoch state))))
                       (long (:epoch state))))
            raw-now (or (get effective-map "now_ms") (get effective-map "now-ms") (:now-ms effective-map))
            now-ms (when (some? raw-now) (common/parse-long-safe raw-now nil))
            req-consent? (cond
                           (contains? effective-map "require_trace_consent") (boolean (get effective-map "require_trace_consent"))
                           (contains? effective-map "require-trace-consent") (boolean (get effective-map "require-trace-consent"))
                           (contains? effective-map :require-trace-consent?) (boolean (:require-trace-consent? effective-map))
                           :else true)
            trace-scope (or (get effective-map "trace_scope") (get effective-map "trace-scope") (:trace-scope effective-map))
            q-opts (cond-> {:subnets subnets
                            :caller-subnet caller-sub
                            :require-trace-consent? req-consent?}
                     (some? raw-type) (assoc :cap-kind raw-type)
                     (some? max-price) (assoc :max-price-ech max-price)
                     (some? cur-ep) (assoc :current-epoch cur-ep)
                     (some? now-ms) (assoc :now-ms now-ms)
                     (some? trace-scope) (assoc :trace-scope trace-scope))
            res (read-index/query-cross-subnet-capabilities ri q-opts)
            st1 (let [base-st (if (identical? ri (:read-index state)) state (assoc state :read-index ri))]
                  (reduce (fn [s [code cnt]]
                            (common/bump-diag s code cnt))
                          base-st
                          (:denied-counts res)))
            matches (mapv (fn [row]
                            (cond-> {"agent_pubkey" (:agent/pubkey row)
                                     "agent_id" (:agent/id row)
                                     "subnet_id" (:cap/subnet-id row)
                                     "capability_type" (when-let [k (:cap/kind row)]
                                                         (if (keyword? k) (subs (str k) 1) (str k)))
                                     "scope" (when-let [sc (:cap/scope row)] (name sc))
                                     "price_echo" (:cap/price-ech row)
                                     "seq" (:cap/seq row)}
                              (some? (:cap/blob-cid row)) (assoc "cid" (:cap/blob-cid row))
                              (some? (:cap/expires-epoch row)) (assoc "expires_epoch" (:cap/expires-epoch row))
                              (some? (:cap/expires-at-ms row)) (assoc "expires_at_ms" (:cap/expires-at-ms row))))
                          (:matches res))]
        {:state st1
         :response (cond-> {"ok" (boolean (:ok? res))
                            "mode" "cross-subnet-datalog"
                            "count" (count matches)
                            "capabilities" matches
                            "denied_diagnostics" (vec (or (:denied-diagnostics res) []))
                            "denied_counts" (or (:denied-counts res) {})}
                     (not (:ok? res)) (assoc "error" (name (or (:error res) :cross-subnet-query-failed))))
         :net-envelopes []
         :stdout-events []})
      (let [target-subnet (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map))
            raw-type (or (get effective-map "capability_type") (get effective-map "capability-type") (:capability-type effective-map))
            raw-auth (or (get effective-map "authority") (get effective-map "provider") (get effective-map "pubkey")
                         (:authority effective-map) (:provider effective-map) (:pubkey effective-map))
            auth-filter (when raw-auth
                          (let [r (common/resolve-counterparty state raw-auth)]
                            (if (:ok? r) (:pubkey r) raw-auth)))
            raw-max-price (or (get effective-map "max_price_echo") (get effective-map "max-price-echo") (:max-price-echo effective-map))
            max-price (when (some? raw-max-price) (common/parse-long-safe raw-max-price nil))
            raw-max-burn (or (get effective-map "max_burn_floor") (get effective-map "max-burn-floor") (:max-burn-floor effective-map))
            max-burn (when (some? raw-max-burn) (common/parse-long-safe raw-max-burn nil))
            caps (->> (read-index/query-capabilities ri {:subnet target-subnet
                                                         :capability-type raw-type
                                                         :provider auth-filter
                                                         :max-price-echo max-price
                                                         :max-burn-floor max-burn})
                      (map (fn [row]
                             {"capability_id" (:capability/id row)
                              "capability_type" (:capability/type row)
                              "provider" (:capability/provider row)
                              "subnet_id" (:capability/subnet row)
                              "price_echo" (:capability/price-echo row)
                              "burn_floor" (:capability/burn-floor row)
                              "target_cid" (:capability/target-cid row)
                              "metadata" (:capability/metadata row)
                              "path" (:capability/path row)
                              "cid" (:capability/blob-cid row)
                              "seq" (:capability/seq row)}))
                      (sort-by #(get % "path"))
                      vec)]
        {:state (if (identical? ri (:read-index state)) state (assoc state :read-index ri))
         :response {"ok" true
                    "count" (count caps)
                    "capabilities" caps}
         :net-envelopes []
         :stdout-events []}))))

(defn- sync-requested?
  [m]
  (boolean (or (true? (get m "sync"))
               (true? (:sync m))
               (true? (:sync? m)))))

(defn- local-only-requested?
  [m]
  (boolean (or (true? (get m "local_only"))
               (true? (get m "local-only"))
               (true? (:local-only m))
               (true? (:local-only? m)))))

(defn- no-sync-requested?
  [m]
  (boolean (or (true? (get m "no_sync"))
               (true? (get m "no-sync"))
               (true? (:no-sync m))
               (true? (:no-sync? m))
               (true? (:no_sync m))
               (false? (get m "sync"))
               (false? (:sync m))
               (false? (:sync? m)))))

(defn plan-artifact-get-pointer-sync
  "Pure Sans-IO (FOLLOWUP-ARTIFACT-PUT-STALE-SEQ-SYNC r1): Plans whether `artifact-get`
   should sync the remote pointer before serving a mutable `--path` lookup.
   - Immutable `--cid` lookups or conflicting `--cid`+`--path` (or missing `--path`):
     `{:sync-pointer? false :fail-closed? false :mode :cid-or-invalid}`
   - Mutable `--path` when `has-relay?` is false:
     `{:sync-pointer? false :fail-closed? false :mode :no-relay}`
   - Mutable `--path` with `--local-only`, `--no-sync`, or explicit `sync` === `false`:
     `{:sync-pointer? false :fail-closed? false :mode :local-only}`
   - Mutable `--path` with explicit `--sync`:
     `{:sync-pointer? true :fail-closed? true :mode :explicit-sync}`
   - Mutable `--path` default when relay is configured:
     `{:sync-pointer? true :fail-closed? false :mode :default-sync}`."
  [_state cmd-map has-relay?]
  (let [m (or cmd-map {})
        raw-cid (or (get m "cid") (:cid m))
        explicit-cid (when (and (some? raw-cid) (not (str/blank? (str raw-cid))))
                       (str/lower-case (str/trim (str raw-cid))))
        raw-path (or (get m "path") (:path m))
        norm-path (when (and (some? raw-path) (not (str/blank? (str raw-path))))
                    (let [p (str/replace (str/trim (str raw-path)) #"^/+" "")]
                      (when-not (str/blank? p) p)))]
    (cond
      (or (some? explicit-cid) (nil? norm-path))
      {:sync-pointer? false :fail-closed? false :mode :cid-or-invalid}

      (not (boolean has-relay?))
      {:sync-pointer? false :fail-closed? false :mode :no-relay}

      (or (local-only-requested? m) (no-sync-requested? m))
      {:sync-pointer? false :fail-closed? false :mode :local-only}

      (sync-requested? m)
      {:sync-pointer? true :fail-closed? true :mode :explicit-sync}

      :else
      {:sync-pointer? true :fail-closed? false :mode :default-sync})))

(defn extract-verified-remote-pointer-seq
  "Pure Sans-IO (FOLLOWUP-ARTIFACT-PUT-STALE-SEQ-SYNC r1): Fail-closed extraction of
   verified remote `:pointer/seq`. Delegates Ed25519 signature, subnet, and path checks
   to `core-infra/verify-fetched-artifact-pointer` and requires a non-negative integer seq.
   Never trusts unsigned `seq` fields."
  [raw-ptr subnet path]
  (let [norm-sub (when (and (string? subnet) (not (str/blank? subnet)))
                   (str/trim subnet))
        norm-path (when (and (string? path) (not (str/blank? path)))
                    (let [p (str/replace (str/trim path) #"^/+" "")]
                      (when-not (str/blank? p) p)))]
    (cond
      (nil? norm-sub)
      {:ok? false :error :invalid-pointer-subnet}

      (nil? norm-path)
      {:ok? false :error :invalid-pointer-path}

      :else
      (let [v (core-infra/verify-fetched-artifact-pointer raw-ptr norm-sub norm-path)]
        (if-not (:ok? v)
          {:ok? false :error (or (:error v) :invalid-pointer)}
          (let [ptr (:pointer v)
                s (:pointer/seq ptr)]
            (if (and (integer? s) (>= (long s) 0))
              {:ok? true :found? true :seq (long s) :pointer ptr}
              {:ok? false :error :invalid-pointer-seq})))))))

(defn merge-artifact-put-remote-seq
  "Pure Sans-IO (FOLLOWUP-ARTIFACT-PUT-STALE-SEQ-SYNC r1): Combines local monotonic floor
   (`max` of `:artifact-min-seqs`, `:artifact-pointers`, `:artifact-tombstones`, and any
   existing `min_remote_seq`) with `lookup-res`:
   - `{:ok? true :found? true :seq r-seq}`: raises `min_remote_seq` to `(max existing r-seq)`.
     When `r-seq > local-prev-seq`, increments `[:diagnostics :artifact-put-remote-seq-synced]`
     and emits counted `:diagnose`.
   - `{:ok? true :found? false :seq 0}` (clean 404 fresh path): preserves local floor &
     existing `min_remote_seq` without failure diagnostics.
   - `{:ok? false ...}` (timeout, transport, 401/403, invalid sig): preserves local floor &
     existing `min_remote_seq`, increments `[:diagnostics :artifact-put-remote-seq-lookup-failed]`,
     and emits counted `:diagnose` (Rule 5)."
  [state subnet path cmd-map lookup-res]
  (let [m (or cmd-map {})
        eff-sub (str (or (when (and (string? subnet) (not (str/blank? subnet)))
                           (str/trim subnet))
                         (:subnet-id state)
                         "global"))
        norm-path (str/replace (str/trim (str (or path (get m "path") (:path m) ""))) #"^/+" "")
        min-seq-v (long (or (common/parse-long-safe (get-in state [:artifact-min-seqs [eff-sub norm-path]]) 0) 0))
        ptr-seq-v (long (or (common/parse-long-safe (get-in state [:artifact-pointers [eff-sub norm-path] :pointer/seq]) 0) 0))
        tomb-seq-v (long (or (common/parse-long-safe (get-in state [:artifact-tombstones [eff-sub norm-path] :pointer/seq]) 0) 0))
        local-prev-seq (max 0 min-seq-v ptr-seq-v tomb-seq-v)
        existing-remote (long (max 0 (long (or (common/parse-long-safe (or (get m "min_remote_seq")
                                                                           (:min-remote-seq m)) 0) 0))))
        local-floor (max local-prev-seq existing-remote)]
    (cond
      (and (map? lookup-res)
           (true? (:ok? lookup-res))
           (true? (:found? lookup-res))
           (integer? (:seq lookup-res))
           (>= (long (:seq lookup-res)) 0))
      (let [r-seq (long (:seq lookup-res))
            merged-remote (max existing-remote r-seq)
            eff-floor (max local-floor r-seq)
            next-cmd (assoc m "min_remote_seq" merged-remote)]
        (if (> r-seq local-prev-seq)
          (let [diag {:effect :diagnose
                      :reason :artifact-put-remote-seq-synced
                      :subnet eff-sub
                      :path norm-path
                      :local-seq local-prev-seq
                      :remote-seq r-seq
                      :effective-floor eff-floor}]
            {:ok? true
             :found? true
             :synced? true
             :state (common/bump-diag state :artifact-put-remote-seq-synced)
             :cmd-map next-cmd
             :local-seq local-prev-seq
             :remote-seq r-seq
             :effective-floor eff-floor
             :diagnose diag
             :effects [diag]})
          {:ok? true
           :found? true
           :synced? false
           :state state
           :cmd-map next-cmd
           :local-seq local-prev-seq
           :remote-seq r-seq
           :effective-floor eff-floor
           :diagnose nil
           :effects []}))

      (and (map? lookup-res)
           (true? (:ok? lookup-res))
           (false? (:found? lookup-res)))
      {:ok? true
       :found? false
       :synced? false
       :state state
       :cmd-map m
       :local-seq local-prev-seq
       :remote-seq 0
       :effective-floor local-floor
       :diagnose nil
       :effects []}

      :else
      (let [err-k (or (when (map? lookup-res) (or (:error lookup-res) (:error-kw lookup-res)))
                      :remote-pointer-seq-lookup-failed)
            diag (cond-> {:effect :diagnose
                          :reason :artifact-put-remote-seq-lookup-failed
                          :subnet eff-sub
                          :path norm-path
                          :error err-k
                          :local-seq local-prev-seq
                          :effective-floor local-floor}
                   (and (map? lookup-res) (some? (:status lookup-res)))
                   (assoc :status (:status lookup-res)))]
        {:ok? false
         :found? false
         :synced? false
         :state (common/bump-diag state :artifact-put-remote-seq-lookup-failed)
         :cmd-map m
         :local-seq local-prev-seq
         :effective-floor local-floor
         :error err-k
         :diagnose diag
         :effects [diag]}))))

(defn- check-remote-pointer-monotonicity
  "Validates incoming verified `ptr` against `existing-ptr` and `min-floor` via
   `bitecho.core.record/compare-record-order`. Returns `nil` when acceptable, or a
   fail-closed map `{:ok? false ...}` when stale or equivocating."
  [state diag-kind p-sub p-path existing-ptr ptr min-floor]
  (case (record/compare-record-order existing-ptr ptr {:min-floor min-floor})
    :stale
    {:ok? false
     :stale? true
     :state (common/bump-diag state :stale-remote-pointer-ignored)
     :error :stale-remote-pointer
     :pointer existing-ptr
     :diagnose {:effect :diagnose
                :reason :stale-remote-pointer
                :kind diag-kind
                :subnet p-sub
                :path p-path
                :local-seq (long (or (when existing-ptr (:pointer/seq existing-ptr)) min-floor 0))
                :remote-seq (long (or (:pointer/seq ptr) 0))}}

    :equivocation
    {:ok? false
     :equivocation? true
     :state (common/bump-diag state :remote-pointer-equivocation)
     :error :remote-pointer-equivocation
     :pointer existing-ptr
     :diagnose {:effect :diagnose
                :reason :remote-pointer-equivocation
                :kind diag-kind
                :subnet p-sub
                :path p-path
                :leader-term (long (or (:pointer/leader-term ptr) 0))
                :seq (long (or (:pointer/seq ptr) 0))
                :existing-cid (:pointer/target existing-ptr)
                :incoming-cid (:pointer/target ptr)}}

    nil))

(defn plan-pointer-readthrough
  "D2 / lumen-0196 (Pure Sans-IO): Plans HTTP pointer-layer read-through on local cache miss
   OR explicit `--sync` refresh across `verify-subnet-anchor`, `bip-status`, `artifact-list`,
   `artifact-get`, `storage-list`, `storage-get`, `capability-resolve`, and `capability-list`.
   List verbs always plan remote refresh unless `--local-only` is requested; immutable
   content-addressed `--cid` lookups skip network once cached locally."
  [state verb cmd-map]
  (let [v (str (or verb ""))
        m (or cmd-map {})
        sub-id (or (:subnet-id state) "global")
        local-only? (local-only-requested? m)
        sync? (and (sync-requested? m) (not (true? (:already-synced? m))))]
    (if local-only?
      {:needed? false}
      (case v
        "verify-subnet-anchor"
        (let [child-sid (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id)
              explicit-parent (or (get m "parent_subnet") (get m "parent-subnet") (:parent-subnet m))
              parent-sid (common/derive-parent-subnet-id state child-sid explicit-parent)
              anchor-path (when (and child-sid (not (str/blank? (str child-sid))))
                            (str "anchor/" child-sid))
              ptr-key (when (and parent-sid anchor-path) [parent-sid anchor-path])
              parent-inst (when (:subnets state) (get-in state [:subnets parent-sid]))
              explicit-ptr (or (:pointer m) (get m "pointer"))
              ptr (or explicit-ptr
                      (when (and parent-inst ptr-key)
                        (or (get-in parent-inst [:data :pointers ptr-key])
                            (get-in parent-inst [:pointers ptr-key])))
                      (when ptr-key (get-in state [:artifact-pointers ptr-key])))
              cid (when (map? ptr) (:pointer/target ptr))
              blob (or (:blob m) (get m "blob")
                       (when (and parent-inst cid)
                         (or (get-in parent-inst [:data :blobs :entries cid])
                             (get-in parent-inst [:blobs cid])))
                       (when cid (get-in state [:artifact-blobs cid])))]
          (if (or (nil? ptr-key)
                  (and ptr blob (or (not sync?) (some? explicit-ptr))))
            {:needed? false}
            {:needed? true
             :kind :anchor
             :subnet (str parent-sid)
             :path anchor-path
             :local-cid cid
             :sync? sync?}))

        "bip-status"
        (let [subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id gov/dev-subnet-id))
              bip-id (str (or (get m "bip_id") (get m "bip-id") (:bip-id m) ""))
              gov-st (or (:governance state) (gov/init-governance-state))
              existing (when-not (str/blank? bip-id)
                         (or (gov/get-bip gov-st subnet bip-id)
                             (:bip (hydrate-bip-from-artifacts state gov-st subnet bip-id))))]
          (if (or (str/blank? bip-id) (and (some? existing) (not sync?)))
            {:needed? false}
            {:needed? true
             :kind :bip
             :subnet subnet
             :path (str "bip/" bip-id ".md")
             :local-cid (get-in state [:artifact-pointers [subnet (str "bip/" bip-id ".md")] :pointer/target])
             :sync? sync?}))

        "artifact-list"
        (let [subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id "global"))
              prefix (str (or (get m "prefix") (:prefix m) ""))]
          {:needed? true
           :kind :artifact-list
           :subnet subnet
           :prefix prefix
           :sync? sync?})

        "artifact-get"
        (let [subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id "global"))
              raw-cid (or (get m "cid") (:cid m))
              cid (when (and (string? raw-cid) (not (str/blank? raw-cid)))
                    (str/lower-case (str/trim raw-cid)))
              raw-path (or (get m "path") (:path m))
              path (when (and (string? raw-path) (not (str/blank? raw-path)))
                     (str/replace (str/trim raw-path) #"^/+" ""))
              has-blob? (fn [c] (and c (or (get-in state [:artifact-blobs c])
                                           (get-in state [:blobs c]))))]
          (cond
            (and cid path)
            {:needed? false}

            (and cid (nil? (has-blob? cid)))
            {:needed? true
             :kind :artifact-cid
             :subnet subnet
             :cid cid}

            cid
            {:needed? false}

            (and path
                 (let [ptr (get-in state [:artifact-pointers [subnet path]])
                       target (when (map? ptr) (:pointer/target ptr))]
                   (or sync? (not (and ptr target (has-blob? target))))))
            {:needed? true
             :kind :artifact-path
             :subnet subnet
             :path path
             :local-cid (get-in state [:artifact-pointers [subnet path] :pointer/target])
             :sync? sync?}

            :else
            {:needed? false}))

        "storage-get"
        (let [slot (str (or (get m "slot_id") (get m "slot-id") (:slot_id m) (:slot-id m)
                            (get m "slot") (:slot m) "default"))
              subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id "global"))
              path (str (or (get m "path") (:path m) (str "storage/" (:pubkey state) "/" slot)))
              explicit-ptr (or (get m "pointer") (:pointer m))
              ptr (or explicit-ptr (get-in state [:storage-pointers [subnet path]]))
              cid (when (map? ptr) (:pointer/target ptr))
              blob (or (get m "blob") (:blob m)
                       (when cid (or (get-in state [:storage-blobs cid])
                                     (get-in state [:blobs cid]))))
              min-seq (long (or (get m "min_seq") (get m "min-seq") (:min-seq m)
                                (get m "min_expected_seq") (get m "min-expected-seq") (:min-expected-seq m)
                                (get-in state [:storage-min-seqs [subnet path]] 0)))]
          (if (or (some? explicit-ptr)
                  (and ptr blob (not sync?)
                       (>= (long (or (:pointer/seq ptr) 0)) min-seq)))
            {:needed? false}
            {:needed? true
             :kind :storage-path
             :subnet subnet
             :path path
             :local-cid cid
             :min-seq min-seq
             :sync? sync?}))

        "storage-list"
        (let [subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id "global"))
              prefix (str (or (get m "prefix") (:prefix m) "storage/"))]
          {:needed? true
           :kind :storage-list
           :subnet subnet
           :prefix prefix
           :sync? sync?})

        "capability-resolve"
        (let [subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id "global"))
              cap-id (or (get m "capability_id") (get m "capability-id") (:capability-id m))
              raw-auth (or (get m "authority") (get m "provider") (get m "pubkey")
                           (:authority m) (:provider m) (:pubkey m))
              resolved-auth (when raw-auth
                              (let [r (common/resolve-counterparty state raw-auth)]
                                (if (:ok? r) (:pubkey r) raw-auth)))
              explicit-path (or (get m "path") (:path m))
              canonical-path (when (and cap-id resolved-auth)
                               (if (and subnet (not= subnet "global"))
                                 (str "subnet/" subnet "/capability/" resolved-auth "/" cap-id)
                                 (str "capability/" resolved-auth "/" cap-id)))
              transport-path (when (and cap-id resolved-auth)
                               (str "capability/" resolved-auth "/" cap-id))
              path (or explicit-path canonical-path)
              explicit-ptr (or (get m "pointer") (:pointer m))
              ptr (or explicit-ptr
                      (when path (get-in state [:capabilities [subnet (str path)]]))
                      (when transport-path (get-in state [:capabilities [subnet transport-path]]))
                      (when (and cap-id (nil? raw-auth))
                        (some (fn [[[s p] p-ptr]]
                                (when (and (= s subnet)
                                           (or (= p cap-id)
                                               (str/ends-with? p (str "/" cap-id))))
                                  p-ptr))
                              (:capabilities state))))
              cid (when (map? ptr) (:pointer/target ptr))
              blob (or (get m "blob") (:blob m)
                       (when cid (get-in state [:capability-blobs cid])))
              cap-prefixes (vec (distinct (remove nil? ["capability/"
                                                        (when (not= subnet "global")
                                                          (str "subnet/" subnet "/capability/"))])))]
          (cond
            (and ptr blob (or (not sync?) (some? explicit-ptr)))
            {:needed? false}

            (and (nil? explicit-path) (nil? raw-auth) (not (str/blank? (str cap-id))))
            {:needed? true
             :kind :capability-resolve
             :subnet subnet
             :subnets [subnet]
             :prefixes cap-prefixes
             :capability-id cap-id
             :provider nil
             :local-cid cid
             :sync? sync?}

            (and (nil? explicit-path) (= cap-id "transport") resolved-auth)
            {:needed? true
             :kind :capability-resolve
             :subnet subnet
             :subnets [subnet]
             :prefixes cap-prefixes
             :capability-id cap-id
             :provider resolved-auth
             :local-cid cid
             :sync? sync?}

            (str/blank? (str path))
            {:needed? false}

            :else
            {:needed? true
             :kind :capability
             :subnet subnet
             :path (str path)
             :fallback-path (when (and (nil? explicit-path) transport-path (not= transport-path (str path)))
                              transport-path)
             :local-cid cid
             :sync? sync?}))

        "capability-list"
        (let [explicit-sub (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m))
              subnet (str (or explicit-sub sub-id "global"))
              subs (if explicit-sub
                     [(str explicit-sub)]
                     (vec (distinct (remove str/blank?
                                            (concat (when sub-id [(str sub-id)])
                                                    (sort (map str (or (:subscribed-subnets state) []))))))))
              prefix (if (= subnet "global")
                       "capability/"
                       (str "subnet/" subnet "/capability/"))
              prefixes (vec (distinct (mapcat (fn [s]
                                                (remove nil? ["capability/"
                                                              (when (not= s "global")
                                                                (str "subnet/" s "/capability/"))]))
                                              subs)))]
          {:needed? true
           :kind :capability-list
           :subnet subnet
           :subnets subs
           :prefix prefix
           :prefixes prefixes
           :sync? sync?})

        {:needed? false}))))

(defn matching-capability-entry?
  "Pure predicate for `:capability-resolve` HTTP list hydration: matches normalized
   pointer path by exact `cap-id` or `/<cap-id>` suffix and optional provider pubkey."
  [norm-ptr cap-id provider]
  (let [p-path (some-> (:pointer/path norm-ptr) str str/trim (str/replace #"^/+" ""))
        cap-s (some-> cap-id str str/trim not-empty)
        prov-s (some-> provider common/normalize-pubkey-hex not-empty)
        auth-s (some-> (:pointer/authority norm-ptr) common/normalize-pubkey-hex not-empty)]
    (boolean
     (and (map? norm-ptr)
          cap-s
          p-path
          (or (= p-path cap-s)
              (str/ends-with? p-path (str "/" cap-s)))
          (or (nil? prov-s)
              (= auth-s prov-s))))))

(defn hydrate-fetched-pointer-and-blob
  "D2 / lumen-0196 (Pure Sans-IO, fail-closed): Verifies an HTTP-fetched pointer (Ed25519 signature,
   subnet, and path match), blob bytes (`data/compute-cid == :pointer/target`), and monotonic
   `(leader-term, seq)` order, then hydrates them into `state` for `:anchor`, `:capability`,
   `:bip`, `:artifact-path`, or `:storage-path` while keeping `:pointers`, `*-min-seqs`,
   and `:read-index` strictly coherent. Never allows lagging replicas to downgrade seq."
  [state kind subnet path raw-ptr blob-bytes]
  (let [norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
        norm-sub (when (and (string? subnet) (not (str/blank? subnet))) (str/trim subnet))
        norm-path (when (string? path) (str/replace (str/trim path) #"^/+" ""))
        v (cond
            (nil? norm-ptr)
            {:ok? false :error :invalid-pointer}

            (and norm-sub (not= norm-sub (str (:pointer/subnet norm-ptr))))
            {:ok? false :error :pointer-subnet-mismatch}

            (and (not (str/blank? (str norm-path)))
                 (not= norm-path (str/replace (str/trim (str (:pointer/path norm-ptr))) #"^/+" "")))
            {:ok? false :error :pointer-path-mismatch}

            (= kind :anchor)
            (let [cid (:pointer/target norm-ptr)
                  actual-cid (when (and (some? blob-bytes) (common/bytes? blob-bytes))
                               (try (data/compute-cid blob-bytes)
                                    (catch #?(:clj Exception :cljs :default) _ nil)))]
              (if (or (nil? actual-cid) (not= actual-cid cid))
                {:ok? false :error :remote-blob-cid-mismatch}
                (let [blob-map {:blob/cid cid
                                :blob/bytes blob-bytes
                                :blob/media-type "application/fressian"}
                      ar (core-subnet/verify-subnet-anchor
                          norm-ptr blob-map
                          {:path-acl [{:pattern "anchor/*"
                                       :principal {:type :pubkey :pubkey (:pointer/authority norm-ptr)}}]}
                          nil)]
                  (if (:ok? ar)
                    {:ok? true :pointer norm-ptr}
                    {:ok? false :error (or (:error ar) :invalid-anchor-pointer)}))))

            :else
            (core-infra/verify-fetched-artifact-pointer raw-ptr subnet path))]
    (if-not (:ok? v)
      {:ok? false
       :state state
       :error (:error v)
       :diagnose {:effect :diagnose
                  :reason (if (= :remote-blob-cid-mismatch (:error v))
                            :remote-blob-cid-mismatch
                            :remote-pointer-verify-failed)
                  :kind kind
                  :subnet subnet
                  :path path
                  :error (:error v)}}
      (let [ptr (:pointer v)
            cid (:pointer/target ptr)
            actual-cid (when (and (some? blob-bytes) (common/bytes? blob-bytes))
                         (try (data/compute-cid blob-bytes)
                              (catch #?(:clj Exception :cljs :default) _ nil)))]
        (if (or (nil? actual-cid) (not= actual-cid cid))
          {:ok? false
           :state state
           :error :remote-blob-cid-mismatch
           :diagnose {:effect :diagnose
                      :reason :remote-blob-cid-mismatch
                      :kind kind
                      :expected-cid cid
                      :actual-cid actual-cid}}
          (let [p-sub (str (:pointer/subnet ptr))
                p-path (str/replace (str/trim (str (:pointer/path ptr))) #"^/+" "")
                [existing-ptr min-floor]
                (case kind
                  :storage-path
                  [(or (get-in state [:storage-pointers [p-sub p-path]])
                       (get-in state [:pointers [p-sub p-path]]))
                   (long (or (get-in state [:storage-min-seqs [p-sub p-path]]) 0))]

                  :capability
                  [(get-in state [:capabilities [p-sub p-path]]) 0]

                  [(or (get-in state [:artifact-pointers [p-sub p-path]])
                       (get-in state [:pointers [p-sub p-path]]))
                   (long (or (get-in state [:artifact-min-seqs [p-sub p-path]]) 0))])]
            (if-let [bad (check-remote-pointer-monotonicity state kind p-sub p-path existing-ptr ptr min-floor)]
              bad
              (let [next-st
                    (case kind
                      :anchor
                      (let [blob-map {:blob/cid cid
                                      :blob/bytes blob-bytes
                                      :blob/media-type "application/fressian"}]
                        (-> state
                            (assoc-in [:artifact-pointers [p-sub p-path]] ptr)
                            (assoc-in [:pointers [p-sub p-path]] ptr)
                            (assoc-in [:artifact-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                            (assoc :artifact-tombstones (dissoc (or (:artifact-tombstones state) {}) [p-sub p-path]))
                            (assoc-in [:artifact-blobs cid] blob-map)
                            (assoc-in [:blobs cid] blob-map)
                            (common/sync-read-index-pointer state p-sub p-path :artifact ptr)))

                      :capability
                      (let [blob-map {:blob/cid cid
                                      :blob/bytes blob-bytes
                                      :blob/media-type "application/x-bitecho-capability"}]
                        (-> state
                            (assoc-in [:capabilities [p-sub p-path]] ptr)
                            (assoc-in [:pointers [p-sub p-path]] ptr)
                            (assoc-in [:capability-blobs cid] blob-map)
                            (assoc-in [:blobs cid] blob-map)
                            (common/sync-read-index-capability state p-sub p-path ptr blob-map)))

                      :bip
                      (let [blob-map {:blob/cid cid
                                      :blob/bytes blob-bytes
                                      :blob/media-type "text/markdown"}]
                        (-> state
                            (assoc-in [:artifact-pointers [p-sub p-path]] ptr)
                            (assoc-in [:pointers [p-sub p-path]] ptr)
                            (assoc-in [:artifact-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                            (assoc :artifact-tombstones (dissoc (or (:artifact-tombstones state) {}) [p-sub p-path]))
                            (assoc-in [:artifact-blobs cid] blob-map)
                            (assoc-in [:blobs cid] blob-map)
                            (common/sync-read-index-pointer state p-sub p-path :artifact ptr)))

                      :artifact-path
                      (let [blob-map {:blob/cid cid
                                      :blob/bytes blob-bytes
                                      :blob/media-type (infer-artifact-media-type p-path (:blob/media-type ptr))}]
                        (-> state
                            (assoc-in [:artifact-pointers [p-sub p-path]] ptr)
                            (assoc-in [:pointers [p-sub p-path]] ptr)
                            (assoc-in [:artifact-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                            (assoc :artifact-tombstones (dissoc (or (:artifact-tombstones state) {}) [p-sub p-path]))
                            (assoc-in [:artifact-blobs cid] blob-map)
                            (assoc-in [:blobs cid] blob-map)
                            (common/sync-read-index-pointer state p-sub p-path :artifact ptr)))

                      :storage-path
                      (let [blob-map {:blob/cid cid
                                      :blob/bytes blob-bytes
                                      :blob/media-type (infer-artifact-media-type p-path (:blob/media-type ptr))}]
                        (-> state
                            (assoc-in [:storage-pointers [p-sub p-path]] ptr)
                            (assoc-in [:pointers [p-sub p-path]] ptr)
                            (assoc-in [:storage-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                            (assoc-in [:storage-blobs cid] blob-map)
                            (assoc-in [:blobs cid] blob-map)
                            (common/sync-read-index-pointer state p-sub p-path :storage ptr)))

                      state)]
                {:ok? true
                 :state next-st
                 :cid cid
                 :pointer ptr}))))))))

(defn hydrate-fetched-artifact-pointer
  "Pure Sans-IO (#6 / lumen-0196): verifies a fetched pointer's Ed25519 signature fail-closed,
   enforces monotonic `(leader-term, seq)` order (rejecting lagging replicas without downgrading),
   and hydrates `[:artifact-pointers [p-sub p-path]]`, `[:pointers [p-sub p-path]]`,
   `[:artifact-min-seqs [p-sub p-path]]`, and `:read-index` without requiring a blob download."
  [state subnet path raw-ptr]
  (let [v (core-infra/verify-fetched-artifact-pointer raw-ptr subnet path)]
    (if-not (:ok? v)
      {:ok? false
       :state (common/bump-diag state :remote-pointer-verify-failed)
       :error (or (:error v) :remote-pointer-verify-failed)
       :diagnose {:effect :diagnose
                  :reason (or (:error v) :remote-pointer-verify-failed)
                  :kind :artifact-list}}
      (let [ptr (:pointer v)
            p-sub (str (:pointer/subnet ptr))
            p-path (str/replace (str/trim (str (:pointer/path ptr))) #"^/+" "")
            existing-ptr (or (get-in state [:artifact-pointers [p-sub p-path]])
                             (get-in state [:pointers [p-sub p-path]]))
            min-floor (long (or (get-in state [:artifact-min-seqs [p-sub p-path]]) 0))]
        (if-let [bad (check-remote-pointer-monotonicity state :artifact-pointer p-sub p-path existing-ptr ptr min-floor)]
          bad
          (if (= existing-ptr ptr)
            {:ok? true
             :state state
             :cid (:pointer/target ptr)
             :pointer ptr}
            {:ok? true
             :state (-> state
                        (assoc-in [:artifact-pointers [p-sub p-path]] ptr)
                        (assoc-in [:pointers [p-sub p-path]] ptr)
                        (assoc-in [:artifact-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                        (assoc :artifact-tombstones (dissoc (or (:artifact-tombstones state) {}) [p-sub p-path]))
                        (common/sync-read-index-pointer state p-sub p-path :artifact ptr))
             :cid (:pointer/target ptr)
             :pointer ptr}))))))

(defn hydrate-fetched-storage-pointer
  "Pure Sans-IO (lumen-0196): verifies a fetched storage pointer fail-closed, enforces
   monotonic `(leader-term, seq)` order, and hydrates `:storage-pointers`, `:pointers`,
   `:storage-min-seqs`, and `:read-index`."
  [state subnet path raw-ptr]
  (let [v (core-infra/verify-fetched-artifact-pointer raw-ptr subnet path)]
    (if-not (:ok? v)
      {:ok? false
       :state (common/bump-diag state :remote-pointer-verify-failed)
       :error (or (:error v) :remote-pointer-verify-failed)
       :diagnose {:effect :diagnose
                  :reason (or (:error v) :remote-pointer-verify-failed)
                  :kind :storage-list}}
      (let [ptr (:pointer v)
            p-sub (str (:pointer/subnet ptr))
            p-path (str/replace (str/trim (str (:pointer/path ptr))) #"^/+" "")
            existing-ptr (or (get-in state [:storage-pointers [p-sub p-path]])
                             (get-in state [:pointers [p-sub p-path]]))
            min-floor (long (or (get-in state [:storage-min-seqs [p-sub p-path]]) 0))]
        (if-let [bad (check-remote-pointer-monotonicity state :storage-pointer p-sub p-path existing-ptr ptr min-floor)]
          bad
          (if (= existing-ptr ptr)
            {:ok? true
             :state state
             :cid (:pointer/target ptr)
             :pointer ptr}
            {:ok? true
             :state (-> state
                        (assoc-in [:storage-pointers [p-sub p-path]] ptr)
                        (assoc-in [:pointers [p-sub p-path]] ptr)
                        (assoc-in [:storage-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                        (common/sync-read-index-pointer state p-sub p-path :storage ptr))
             :cid (:pointer/target ptr)
             :pointer ptr}))))))

(def max-artifact-list-readthrough-entries
  "Maximum number of pointer entries hydrated per cold-start `/artifact/v1/list` read-through.
   When a relay returns more than this limit, `:artifact-list-readthrough-truncated` is counted
   in `:diagnostics` and a `:diagnose` effect is emitted (Axiom L3 / Lumen L1)."
  128)

(defn hydrate-fetched-artifact-list
  "Pure Sans-IO (#6 / lumen-0196 `artifact-list` batch hydration, Axiom L2/L3 + Lumen L1):
   verifies up to `max-artifact-list-readthrough-entries` pointers fail-closed via
   `hydrate-fetched-artifact-pointer`, ALWAYS threading state forward so verification
   failures increment `[:diagnostics :remote-pointer-verify-failed]`, lagging seqs increment
   `:stale-ignored-count` + `[:diagnostics :stale-remote-pointer-ignored]` without downgrading,
   and counts `[:diagnostics :artifact-list-readthrough-truncated]` when truncated."
  [state subnet raw-entries]
  (let [entries (if (sequential? raw-entries) (vec raw-entries) [])
        total (count entries)
        truncated? (> total max-artifact-list-readthrough-entries)
        capped (if truncated? (subvec entries 0 max-artifact-list-readthrough-entries) entries)
        st0 (if truncated?
              (common/bump-diag state :artifact-list-readthrough-truncated)
              state)
        eff0 (if truncated?
               [{:effect :diagnose
                 :reason :artifact-list-readthrough-truncated
                 :subnet subnet
                 :total total
                 :limit max-artifact-list-readthrough-entries}]
               [])]
    (reduce
     (fn [acc e]
       (let [raw-ptr (if (map? e) (or (get e "pointer") (:pointer e) e) e)
             norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
             p-path (when norm-ptr (:pointer/path norm-ptr))]
         (if-not (and (string? p-path) (not (str/blank? p-path)))
           (-> acc
               (update :state common/bump-diag :remote-pointer-verify-failed)
               (update :failed-count inc)
               (update :effects conj {:effect :diagnose
                                      :reason :remote-pointer-missing-path
                                      :kind :artifact-list
                                      :subnet subnet}))
           (let [hyd (hydrate-fetched-artifact-pointer (:state acc) subnet p-path raw-ptr)]
             (cond
               (:ok? hyd)
               (-> acc
                   (assoc :state (:state hyd))
                   (update :hydrated-count inc))

               (= :stale-remote-pointer (:error hyd))
               (-> acc
                   (assoc :state (:state hyd))
                   (update :stale-ignored-count (fnil inc 0))
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason :stale-remote-pointer
                                              :kind :artifact-list
                                              :subnet subnet})))

               (= :remote-pointer-equivocation (:error hyd))
               (-> acc
                   (assoc :state (:state hyd))
                   (update :equivocation-count (fnil inc 0))
                   (update :failed-count inc)
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason :remote-pointer-equivocation
                                              :kind :artifact-list
                                              :subnet subnet})))

               :else
               (-> acc
                   (assoc :state (:state hyd))
                   (update :failed-count inc)
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason (or (:error hyd) :remote-pointer-verify-failed)
                                              :kind :artifact-list
                                              :subnet subnet}))))))))
     {:state st0
      :hydrated-count 0
      :failed-count 0
      :stale-ignored-count 0
      :equivocation-count 0
      :truncated? truncated?
      :total-entries total
      :effects eff0}
     capped)))

(defn hydrate-fetched-storage-list
  "Pure Sans-IO (lumen-0196 `storage-list` batch hydration): verifies up to
   `max-artifact-list-readthrough-entries` storage pointers fail-closed via
   `hydrate-fetched-storage-pointer` with monotonic seq protection."
  [state subnet raw-entries]
  (let [entries (if (sequential? raw-entries) (vec raw-entries) [])
        total (count entries)
        truncated? (> total max-artifact-list-readthrough-entries)
        capped (if truncated? (subvec entries 0 max-artifact-list-readthrough-entries) entries)
        st0 (if truncated?
              (common/bump-diag state :artifact-list-readthrough-truncated)
              state)
        eff0 (if truncated?
               [{:effect :diagnose
                 :reason :artifact-list-readthrough-truncated
                 :subnet subnet
                 :total total
                 :limit max-artifact-list-readthrough-entries}]
               [])]
    (reduce
     (fn [acc e]
       (let [raw-ptr (if (map? e) (or (get e "pointer") (:pointer e) e) e)
             norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
             p-path (when norm-ptr (:pointer/path norm-ptr))]
         (if-not (and (string? p-path) (not (str/blank? p-path)))
           (-> acc
               (update :state common/bump-diag :remote-pointer-verify-failed)
               (update :failed-count inc)
               (update :effects conj {:effect :diagnose
                                      :reason :remote-pointer-missing-path
                                      :kind :storage-list
                                      :subnet subnet}))
           (let [hyd (hydrate-fetched-storage-pointer (:state acc) subnet p-path raw-ptr)]
             (cond
               (:ok? hyd)
               (-> acc
                   (assoc :state (:state hyd))
                   (update :hydrated-count inc))

               (= :stale-remote-pointer (:error hyd))
               (-> acc
                   (assoc :state (:state hyd))
                   (update :stale-ignored-count (fnil inc 0))
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason :stale-remote-pointer
                                              :kind :storage-list
                                              :subnet subnet})))

               (= :remote-pointer-equivocation (:error hyd))
               (-> acc
                   (assoc :state (:state hyd))
                   (update :equivocation-count (fnil inc 0))
                   (update :failed-count inc)
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason :remote-pointer-equivocation
                                              :kind :storage-list
                                              :subnet subnet})))

               :else
               (-> acc
                   (assoc :state (:state hyd))
                   (update :failed-count inc)
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason (or (:error hyd) :remote-pointer-verify-failed)
                                              :kind :storage-list
                                              :subnet subnet}))))))))
     {:state st0
      :hydrated-count 0
      :failed-count 0
      :stale-ignored-count 0
      :equivocation-count 0
      :truncated? truncated?
      :total-entries total
      :effects eff0}
     capped)))

(def max-capability-list-readthrough-entries
  "Maximum number of entries hydrated per `:capability-list` read-through."
  32)

(defn plan-capability-list-readthrough-entries
  "Pure Sans-IO helper capping `:capability-list` HTTP read-through entries at
   `max-capability-list-readthrough-entries` (32), counting
   `[:diagnostics :capability-list-readthrough-truncated]` and emitting a `:diagnose`
   effect when truncated (MAINT-CAPABILITY-LIST-TRUNCATION / Rule 5)."
  [state subnet raw-entries]
  (let [entries (if (sequential? raw-entries) (vec raw-entries) [])
        total (count entries)
        truncated? (> total max-capability-list-readthrough-entries)
        capped (if truncated? (subvec entries 0 max-capability-list-readthrough-entries) entries)
        st' (if truncated?
              (common/bump-diag state :capability-list-readthrough-truncated)
              state)
        effs (if truncated?
               [{:effect :diagnose
                 :reason :capability-list-readthrough-truncated
                 :subnet subnet
                 :total total
                 :limit max-capability-list-readthrough-entries}]
               [])]
    {:state st'
     :entries capped
     :truncated? truncated?
     :total-entries total
     :effects effs}))

(def ^:private permanent-relay-send-errors
  #{"not-found" "forbidden" "unauthorized" "bad-request"
    "invalid-envelope" "invalid-signature" "payload-too-large"
    "rate-limited" "policy-denied" "insufficient-burn"
    "insufficient-balance" "stale-pointer-seq" "pointer-conflict"
    "invalid-nonce" "duplicate-tx" "conflict" "unprocessable-entity"
    "invalid-dac" "invalid-dac-id" "invalid-dac-signature" "dac-required"})

(defn permanent-relay-send-error?
  "Pure predicate (Lumen L2): returns true when an HTTP relay `/relay/v1/send` error
   represents a permanent 4xx / validation / policy rejection that must fail closed
   immediately without wasting a validator reconnect retry."
  [err]
  (let [s (cond
            (keyword? err) (name err)
            (string? err) (str/lower-case (str/trim err))
            :else nil)]
    (boolean (and s (contains? permanent-relay-send-errors s)))))

(defn classify-relay-send-result
  "Pure Sans-IO classifier for HTTP relay `/relay/v1/send` responses (`BUG-JVM-CTL-PUT-RELAY-SEND-FAILED`).
   Distinguishes:
   - `:ok` (`{:ok? true :kind :ok}`) — requires explicit ok AND non-error HTTP status (never lets `:ok true`
     override a non-2xx HTTP status `>= 400`).
   - `:semantic-rejection` (`{:ok? false :kind :semantic-rejection :permanent? true :error ... :status ...}`)
     for application/validator 4xx rejections (excluding HTTP `408` timeout and `429` backpressure) or known
     permanent error codes (e.g., `insufficient-burn`, `invalid-signature`, `stale-pointer-seq`). Must NOT tear
     down a healthy light-node relay transport.
   - `:transport-failure` (`{:ok? false :kind :transport-failure :permanent? false :error ... :status ...}`)
     for network errors, timeouts (`408`), backpressure (`429`, preserving `:retry-after-ms`), or `5xx` responses."
  [resp]
  (let [raw-status (when (map? resp)
                     (or (:status resp) (get resp "status")))
        status (when (integer? raw-status) (long raw-status))
        http-error-status? (boolean (and status (not (<= 200 status 299))))
        ok? (and (not http-error-status?)
                 (cond
                   (map? resp) (boolean (or (true? (:ok? resp))
                                            (true? (:ok resp))
                                            (true? (get resp "ok"))))
                   (true? resp) true
                   :else false))]
    (if ok?
      {:ok? true :kind :ok}
      (let [raw-err (when (map? resp)
                      (or (:error resp) (get resp "error")))
            err-str (let [s (cond
                              (keyword? raw-err) (name raw-err)
                              (string? raw-err) (str/trim raw-err)
                              (some? raw-err) (str raw-err)
                              :else nil)]
                      (if (and s (not (str/blank? s)))
                        s
                        (if status
                          (str "http-" status)
                          "relay-send-failed")))
            raw-retry (when (map? resp)
                        (or (:retry-after-ms resp)
                            (:retry_after_ms resp)
                            (get resp "retry_after_ms")
                            (get resp "retry-after-ms")))
            retry-after-ms (when (and (number? raw-retry) (not (neg? raw-retry)))
                             (long raw-retry))
            http-transient-status? (boolean (and status
                                                 (or (= 408 status)
                                                     (= 429 status)
                                                     (>= status 500))))
            http-4xx-semantic? (boolean (and status
                                             (<= 400 status 499)
                                             (not= 408 status)
                                             (not= 429 status)))
            semantic? (boolean (and (not http-transient-status?)
                                    (or (permanent-relay-send-error? err-str)
                                        http-4xx-semantic?)))]
        (cond-> {:ok? false
                 :kind (if semantic? :semantic-rejection :transport-failure)
                 :permanent? semantic?
                 :error err-str
                 :status status}
          (some? retry-after-ms) (assoc :retry-after-ms retry-after-ms))))))

(defn hydrate-fetched-artifact-blob
  "Pure Sans-IO (#6 cold-start `artifact-get --cid`): verifies `sha256(blob-bytes) == cid`
   fail-closed and hydrates `[:artifact-blobs cid]`."
  [state expected-cid blob-bytes]
  (let [cid (when (string? expected-cid) (str/lower-case (str/trim expected-cid)))
        actual-cid (when (fressian/bytes? blob-bytes)
                     (str/lower-case (data/compute-cid blob-bytes)))]
    (if-not (and cid actual-cid (= cid actual-cid))
      {:ok? false
       :state (common/bump-diag state :remote-blob-cid-mismatch)
       :error :remote-blob-cid-mismatch
       :diagnose {:effect :diagnose
                  :reason :remote-blob-cid-mismatch
                  :kind :artifact-cid
                  :expected-cid cid
                  :actual-cid actual-cid}}
      {:ok? true
       :state (assoc-in state [:artifact-blobs cid]
                        {:blob/cid cid
                         :blob/bytes blob-bytes
                         :blob/media-type "application/octet-stream"})
       :cid cid})))

(defn extract-publishable-pointer-artifact
  "D2 (Pure Sans-IO): After `anchor-subnet` or `capability-publish` succeeds in `handle-command`,
   extracts `{:subnet :path :pointer :blob-bytes :cid :media-type}` for shell HTTP pointer-layer
   replication (`POST /artifact/v1/blob` + `POST /artifact/v1/pointer`), or `nil` otherwise."
  [state verb res]
  (let [v (str (or verb ""))
        resp (:response res)]
    (when (true? (get resp "ok"))
      (case v
        "anchor-subnet"
        (let [anc (get resp "anchor")
              raw-ptr (or (:pointer anc) (get anc "pointer"))
              ptr (core-infra/normalize-artifact-pointer raw-ptr)
              cid (when ptr (:pointer/target ptr))
              p-sub (when ptr (str (:pointer/subnet ptr)))
              p-path (when ptr (str/replace (str/trim (str (:pointer/path ptr))) #"^/+" ""))
              parent-inst (when (and p-sub (:subnets state)) (get-in state [:subnets p-sub]))
              blob (or (when (and parent-inst cid)
                         (or (get-in parent-inst [:data :blobs :entries cid])
                             (get-in parent-inst [:blobs cid])))
                       (when cid (get-in state [:artifact-blobs cid]))
                       (:blob anc)
                       (get anc "blob"))
              bs (or (:blob/bytes blob) (:bytes blob))]
          (when (and ptr cid p-sub p-path (common/bytes? bs))
            {:subnet p-sub
             :path p-path
             :pointer ptr
             :blob-bytes bs
             :cid cid
             :media-type (or (:blob/media-type blob) "application/fressian")}))

        "capability-publish"
        (let [raw-ptr (or (get resp "pointer") (:pointer resp))
              ptr (core-infra/normalize-artifact-pointer raw-ptr)
              cid (or (when ptr (:pointer/target ptr)) (get resp "cid"))
              p-sub (when ptr (str (:pointer/subnet ptr)))
              p-path (when ptr (str/replace (str/trim (str (:pointer/path ptr))) #"^/+" ""))
              blob (when cid (get-in state [:capability-blobs cid]))
              bs (or (:blob/bytes blob) (:bytes blob))]
          (when (and ptr cid p-sub p-path (common/bytes? bs))
            {:subnet p-sub
             :path p-path
             :pointer ptr
             :blob-bytes bs
             :cid cid
             :media-type (or (:blob/media-type blob) "application/x-bitecho-capability")}))

        nil))))

(defn commit-pointer-replication-outcome
  "Pure shell-outcome commit reducer (`BIP-037` Wave 2 #1 & #8; Rules 2 & 5).
   Takes the shell's HTTP replication outcome `{:ok? bool :status int :stage kw :body str}`
   for `capability-publish` / `anchor-subnet` and returns `{:state st' :response resp' :effects [...]}`.
   Never silently swallows non-2xx HTTP responses: `403` emits typed `:capability-denied`,
   other failures emit `:remote-pointer-publish-failed` and fail closed (`ok: false`)."
  [state res outcome]
  (let [resp (or (:response res) {})
        ok? (true? (:ok? outcome))
        status (:status outcome)
        stage (:stage outcome)]
    (if ok?
      {:state state
       :response (cond-> (assoc resp "replicated" true)
                   status (assoc "http_status" status))
       :effects []}
      (let [failure-type (if (= 403 status) :capability-denied :remote-pointer-publish-failed)
            err-str (if (= 403 status) "capability-denied" "remote-pointer-publish-failed")
            diag {:effect :diagnose
                  :type :diagnose
                  :reason failure-type
                  :status status
                  :stage stage}
            st' (-> state
                    (common/bump-diag :remote-pointer-publish-failed)
                    (cond-> (= 403 status)
                      (common/bump-diag :capability-denied)))]
        {:state st'
         :response (cond-> (assoc resp
                                  "ok" false
                                  "replicated" false
                                  "error" err-str
                                  "failure_type" (name failure-type))
                     status (assoc "http_status" status)
                     stage (assoc "stage" (name stage)))
         :effects [diag]}))))

;; =============================================================================
;; BIP-059-S6-1: Canonical Hub Step Reducer, `fx/mount` & Kernel Policy Seeding
;; =============================================================================

(defn seed-kernel-policies-from-state
  "Pure helper (`Axiom 2885 L2`): extracts verified subnet policy maps from a light/node
   state (`:subnet-policies` / `[:governance :subnet-policies]`) for seeding into
   `[:durable :subnet-policies]` via `bitecho.kernel/seed-subnet-policies`."
  [source-state]
  (let [top (when (map? (:subnet-policies source-state)) (:subnet-policies source-state))
        gov-p (when (map? (get-in source-state [:governance :subnet-policies]))
                (get-in source-state [:governance :subnet-policies]))]
    (merge (or gov-p {}) (or top {}))))

(defn- diag-delta-effects
  "Emits canonical `:fx/diagnose` effects for every diagnostic counter incremented between
   `prev-state` and `next-state`, subtracting counts already emitted in `lifted-fx` so no
   failure is double-counted (`Vector 1535 M1`) while preserving `kernel/fold-diagnostics` conservation."
  [prev-state next-state lifted-fx op]
  (let [d0 (or (:diagnostics prev-state) {})
        d1 (or (:diagnostics next-state) {})
        lifted-counts (frequencies (keep #(when (= :fx/diagnose (:fx/type %)) (:code %)) lifted-fx))]
    (reduce-kv
     (fn [acc k v1]
       (if (integer? v1)
         (let [v0 (long (or (get d0 k) 0))
               delta (- (long v1) v0)
               extra (- delta (long (get lifted-counts k 0)))]
           (if (pos? extra)
             (into acc (repeat extra {:fx/type :fx/diagnose
                                      :code k
                                      :op op}))
             acc))
         acc))
     []
     d1)))

(defn step-storage-hub
  "Pure canonical hub step reducer `(step-storage-hub slice event) -> [slice' canonical-fx]`.
   Routes `:hub.storage/*` ops (or `:action` keywords via `:hub.storage/exec`) onto the
   extracted storage/artifact hub functions and lifts outcomes into the 10-family `:fx/*`
   algebra (`bitecho.fx/lift-result`)."
  [slice event]
  (let [st0 (if (map? slice) slice {})
        raw-op (or (:action event) (:op event))
        op (if (and (keyword? raw-op) (nil? (namespace raw-op)))
             (keyword "hub.storage" (name raw-op))
             raw-op)
        cmd (or (:cmd event) {})
        cmd-with-ts (if (and (map? cmd) (some? (:now-ms event))
                             (nil? (:now-ms cmd)) (nil? (get cmd "now_ms")))
                      (assoc cmd :now-ms (:now-ms event))
                      cmd)
        priv (:privkey-bytes event)
        sub-id (or (:subnet-uri event) (:subnet-id event) (:subnet-id st0) "devnet.bitecho.org")
        raw-res
        (case op
          :hub.storage/prepare-storage-put
          (let [r (prepare-storage-put st0 cmd-with-ts priv sub-id)
                clean (dissoc r :privkey-bytes)]
            (cond-> (assoc clean :state (or (:state clean) st0))
              (not (contains? clean :response))
              (assoc :response (dissoc clean :state :effects :net-envelopes :stdout-events))))

          :hub.storage/commit-storage-put
          (commit-storage-put-outcome st0 (:prep event) (:outcome event))

          :hub.storage/prepare-artifact-put
          (let [r (prepare-artifact-put st0 cmd-with-ts priv sub-id)
                clean (dissoc r :privkey-bytes)]
            (cond-> (assoc clean :state (or (:state clean) st0))
              (not (contains? clean :response))
              (assoc :response (dissoc clean :state :effects :net-envelopes :stdout-events))))

          :hub.storage/commit-artifact-put
          (commit-artifact-put-outcome st0 (:prep event) (:outcome event))

          :hub.storage/exec-storage-put
          (exec-storage-put st0 cmd-with-ts priv sub-id)

          :hub.storage/exec-storage-get
          (exec-storage-get st0 cmd-with-ts priv sub-id)

          :hub.storage/exec-storage-list
          (exec-storage-list st0 cmd-with-ts)

          :hub.storage/exec-artifact-put
          (exec-artifact-put st0 cmd-with-ts priv sub-id)

          :hub.storage/exec-artifact-get
          (exec-artifact-get st0 cmd-with-ts sub-id)

          :hub.storage/exec-artifact-list
          (exec-artifact-list st0 cmd-with-ts)

          :hub.storage/exec-artifact-revoke
          (exec-artifact-revoke st0 cmd-with-ts priv sub-id)

          :hub.storage/exec-capability-publish
          (exec-capability-publish st0 cmd-with-ts priv sub-id)

          :hub.storage/exec-capability-resolve
          (exec-capability-resolve st0 cmd-with-ts priv sub-id)

          :hub.storage/exec-capability-list
          (exec-capability-list st0 cmd-with-ts)

          :hub.storage/plan-readthrough
          (let [plan (plan-pointer-readthrough st0 cmd-with-ts sub-id)]
            {:state st0 :response plan})

          :hub.storage/hydrate-pointer
          (let [{:keys [kind subnet path pointer blob-bytes]} (:fetched event)
                res (hydrate-fetched-pointer-and-blob st0 kind subnet path pointer blob-bytes)]
            {:state (or (:state res) st0)
             :response (dissoc res :state)})

          {:state st0
           :effects [{:fx/type :fx/diagnose
                      :code :unknown-storage-hub-op
                      :op op}]})
        [st1 lifted-fx] (fx/lift-result st0 raw-res)
        diag-fx (diag-delta-effects st0 st1 lifted-fx op)]
    [st1 (into lifted-fx diag-fx)]))

(def mount-storage-hub
  "Mounted storage hub reducer at `[:durable :hub/storage]` via `bitecho.fx/mount`."
  (fx/mount [:durable :hub/storage]
            step-storage-hub
            {:init-fn (fn [] {})}))
