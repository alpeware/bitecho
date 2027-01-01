(ns bitecho.hub.common
  "BIP-059-S6 Shared Pure Hub Primitives (Sans-IO `.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - Reused across S6-1 (`hub/storage`), S6-2 (`hub/messaging`), and S6-3 (`hub/sync`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.core.record :as core-record]
            [bitecho.core.storage :as core-storage]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.burn :as burn]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rpc.correlate :as rpc-correlate]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]))

(def current-wire-version
  "Current Bitecho wire protocol envelope version."
  1)

(def min-supported-wire-version
  "Minimum supported Bitecho wire protocol version."
  1)

(def max-supported-wire-version
  "Maximum supported Bitecho wire protocol version."
  2)

(def current-wire-format
  "Current default wire encoding format."
  "fressian-v1")

(def secret-key-names
  "BIP-059-S6-5d / BIP-081 W3 (CC-7.1): Single-source canonical set of secret/private
   key names derived from `schema/forbidden-secret-key-names`."
  (into #{} schema/forbidden-secret-key-names))

(defn strip-secret-keys
  "Single-source recursive secret scrubber shared by `kernel`, `hub/economy`, `hub/identity`,
   `hub/airgap`, and `hub/ops`. Strips all keys in `secret-key-names` and (in 2-arg form)
   any value `identical?` to `secret-val`. CLJS string-keyed `sorted-map`-safe."
  ([x]
   (strip-secret-keys x nil))
  ([x secret-val]
   (cond
     (and (some? secret-val) (identical? x secret-val))
     nil

     (map? x)
     (reduce-kv
      (fn [acc k v]
        (if (or (contains? secret-key-names k)
                (and (some? secret-val) (identical? v secret-val)))
          acc
          (assoc acc k (strip-secret-keys v secret-val))))
      (if (sorted? x) (empty x) {})
      x)

     (vector? x)
     (mapv #(strip-secret-keys % secret-val) x)

     (set? x)
     (into (empty x) (map #(strip-secret-keys % secret-val)) x)

     (sequential? x)
     (doall (map #(strip-secret-keys % secret-val) x))

     :else x)))

(defn dac-summary
  "Returns a concise JSON-friendly summary map for an attached DAC."
  [dac]
  (when (map? dac)
    (let [d (into {} (for [[k v] dac]
                       [(if (keyword? k) k (keyword (str/replace (name k) #"_" "-"))) v]))]
      {"dac_id" (:dac-id d)
       "anchor_pubkey" (:anchor-pubkey d)
       "expires_epoch" (:expires-epoch d)})))

(defn bump-diag
  "Single canonical diagnostic counter helper for pure S6 hubs (`DIAG_UPDATE_IN` ratchet).
   Delegates to `bitecho.fx/record-diag`."
  ([state k]
   (fx/record-diag state k 1))
  ([state k delta]
   (fx/record-diag state k delta)))

(defn effective-chain-epoch
  "Returns the best-known on-chain epoch from `:epoch` and `[:account :finalized-epoch]`."
  [state]
  (max (schema/long0 (:epoch state))
       (schema/long0 (get-in state [:account :finalized-epoch]))))

(def parse-long-safe "Re-export of `schema/parse-long-safe`." schema/parse-long-safe)

(defn parse-json-str
  "Pure JSON parser across JVM and CLJS returning nil on malformed input."
  ([s] (parse-json-str s false))
  ([s keywordize?]
   (platform/safe-try #(if keywordize? (platform/json-parse-kw s) (platform/json-parse s)))))

(defn keywordize-structured-arg
  "Recursively converts string map keys to keywords into fresh hash-maps
   (CLJS `sorted-map`-safe) while preserving vectors and scalars."
  [x]
  (cond
    (map? x)
    (reduce-kv (fn [acc k v]
                 (assoc acc
                        (if (string? k) (keyword k) k)
                        (keywordize-structured-arg v)))
               {}
               x)
    (vector? x)
    (mapv keywordize-structured-arg x)
    :else x))

(defn parse-structured-arg
  "Parses a JSON/EDN string or keywordizes an already-structured map/vector argument."
  [val]
  (if (string? val)
    (let [trimmed (str/trim val)]
      (if (or (str/starts-with? trimmed "{") (str/starts-with? trimmed "["))
        (try
          (let [parsed (parse-json-str trimmed true)]
            (if (or (map? parsed) (vector? parsed))
              parsed
              (fressian/read-edn-bounded trimmed)))
          (catch #?(:clj Exception :cljs :default) _
            (try
              (fressian/read-edn-bounded trimmed)
              (catch #?(:clj Exception :cljs :default) _ val))))
        val))
    (keywordize-structured-arg val)))

(defn freeze-payload
  "Encodes a wire payload using deterministic canonical Fressian (`fressian/encode`, zero backrefs)."
  [payload]
  (fressian/encode payload))

(defn thaw-payload-detailed
  "Wave 31B (Risk 10) + BIP-060 W3-B: Bounded Fressian wire decode returning `{:ok? true :value v}`
   or `{:ok? false :error err-kw :diagnose {...}}` so light/browser ingress counts bounds
   violations (`:wire-bounds-exceeded`) and never drops frames silently.
   Uses strict canonical v2 bounds (`fressian/default-bounded-decode-opts`) by default."
  ([payload-bytes] (thaw-payload-detailed payload-bytes nil))
  ([payload-bytes opts]
   (if-not (fressian/bytes? payload-bytes)
     {:ok? false
      :error :wire-malformed
      :diagnose {:fx/type :fx/diagnose :reason :wire-malformed}}
     (let [decode-opts (merge fressian/default-bounded-decode-opts opts)
           res (try (fressian/decode-wire-bounded payload-bytes decode-opts)
                    (catch #?(:clj Exception :cljs :default) e
                      {:ok? false :error :wire-malformed :detail (str e)}))]
       (if (:ok? res)
         res
         (let [err (or (:error res) :wire-malformed)]
           {:ok? false
            :error err
            :diagnose {:fx/type :fx/diagnose :reason err}}))))))

(defn thaw-payload
  "Decodes a wire payload using bounded Fressian wire codec (`decode-wire-bounded`, Wave 31B Risk 10).
   Throws `ex-info` with `:error` and `:diagnose` on bounds violation or malformed wire bytes."
  [payload-bytes]
  (let [res (thaw-payload-detailed payload-bytes)]
    (if (:ok? res)
      (:value res)
      (throw (ex-info (str "thaw-payload failed: " (name (or (:error res) :wire-malformed)))
                      {:error (:error res) :diagnose (:diagnose res)})))))

(def ^:dynamic *read-index-ops*
  "Optional pure read-index adapter map (e.g. `bitecho.index.datalog/read-index-ops`)."
  nil)

(defn resolve-read-index-ops
  "Returns active pure read-index adapter map from `(:read-index-ops state)` or `*read-index-ops*`, or nil."
  [state]
  (or (when (map? state) (:read-index-ops state)) *read-index-ops*))

(defn- norm-kw-lower [v]
  (cond
    (keyword? v) v
    (schema/non-blank-str? v)
    (keyword (str/lower-case (str/replace (str/trim v) #"^:+" "")))))

(defn normalize-capability-scope
  "Normalizes a capability privacy scope onto `{:public :subnet-only :scenario-only}` (`:subnet` -> `:subnet-only`)."
  [scope]
  (case (norm-kw-lower scope)
    :public :public
    (:subnet-only :subnet) :subnet-only
    :scenario-only :scenario-only
    nil))

(defn normalize-bounty-scope
  "Normalizes a bounty discovery scope onto `{:subnet-only :global}` (`:subnet` -> `:subnet-only`)."
  [scope]
  (case (norm-kw-lower scope)
    (:subnet-only :subnet) :subnet-only
    :global :global
    nil))

(defn normalize-bounty-cap-type
  "Normalizes an optional `:bounty/capability-type` tag to a keyword (supporting namespaced strings)."
  [raw]
  (cond
    (keyword? raw) raw
    (schema/non-blank-str? raw)
    (let [c (str/replace (str/trim raw) #"^:+" "")
          i (str/index-of c "/")]
      (if (and i (pos? i) (< (inc i) (count c)))
        (keyword (subs c 0 i) (subs c (inc i)))
        (keyword c)))))

(defn sync-read-index-with
  "Incrementally updates `:read-index` via mounted `:read-index-ops` or rehydrates if stale; no-op when unmounted."
  [state prev-state update-fn]
  (if-let [ops (resolve-read-index-ops state)]
    (let [prev-ri (:read-index prev-state)]
      (core-record/attach-read-index
       state
       (if ((:source-refs-fresh? ops) prev-ri prev-state)
         ((:with-source-refs ops) (update-fn ops prev-ri) state)
         ((:hydrate-read-index ops) state))))
    state))

(defn hydrate-read-index-into-state
  "Hydrates `:read-index` into `state` when a read-index adapter is mounted; no-op otherwise."
  [state]
  (if-let [ops (resolve-read-index-ops state)]
    (core-record/attach-read-index state ((:hydrate-read-index ops) state))
    state))

(defn sync-read-index-pointer
  "Incrementally updates `:read-index` with a verified pointer or rehydrates if stale."
  [state prev-state subnet path kind ptr]
  (sync-read-index-with state prev-state #((:upsert-pointer %1) %2 subnet path kind ptr)))

(defn sync-read-index-tombstone
  "Incrementally tombstones a pointer in `:read-index` or rehydrates if stale."
  [state prev-state subnet path kind ptr]
  (sync-read-index-with state prev-state #((:tombstone-pointer %1) %2 subnet path kind ptr)))

(defn sync-read-index-capability
  "Incrementally updates `:read-index` with a verified capability pointer+blob or rehydrates if stale."
  [state prev-state subnet path ptr blob]
  (sync-read-index-with state prev-state #((:upsert-capability %1) %2 subnet path ptr blob)))

(defn- infer-ptr-kind [path]
  (let [p (str path)]
    (cond (str/starts-with? p "storage/") :storage
          (core-record/capability-path? p) :capability
          (str/starts-with? p "dir/") :dir
          (str/starts-with? p "dns/") :dns
          :else :artifact)))

(defn- infer-rec-kind [rec path]
  (if (:capability? rec) :capability (infer-ptr-kind path)))

(defn- ptr-tombstone? [ptr]
  (boolean (and (map? ptr) (or (true? (:pointer/tombstone? ptr)) (= :tombstone (:pointer/mode ptr))))))

(defn- norm-cap-type-str [raw]
  (when (some? raw)
    (if (keyword? raw) (subs (str raw) 1) (str/replace (str raw) #"^:+" ""))))

(defn- run-ri-query [state k opts fallback-fn]
  (if-let [ops (resolve-read-index-ops state)]
    (let [ri ((:ensure-read-index ops) state)]
      {:ri ri :out ((get ops k) ri opts)})
    {:ri (:read-index state) :out (fallback-fn)}))

(defn query-pointers-for
  "Queries pointers via mounted `:read-index-ops` or pure native in-memory map scan."
  [state {:keys [kind subnet prefix authority include-tombstoned? tombstoned-only?] :as opts}]
  (let [{:keys [ri out]}
        (run-ri-query
         state :query-pointers opts
         #(let [sub-f (some-> subnet str)
                auth-f (some-> authority str str/lower-case)
                pfx (when (and prefix (not (str/blank? (str prefix))))
                      (str/replace (str/trim (str prefix)) #"^/+" ""))
                tombs (core-record/state-all-tombstones state)
                stors (or (:storage-pointers state) {})
                caps (core-record/state-all-capabilities state)
                put-all (fn [m src k-fn t-fn]
                          (reduce-kv (fn [a [s p] ptr]
                                       (if (map? ptr) (assoc a [(str s) (str p)] {:kind (k-fn p) :ptr ptr :tomb? (t-fn ptr)}) a))
                                     m (or src {})))
                merged (reduce-kv
                        (fn [a [s p] rec]
                          (if (map? rec)
                            (assoc a [(str s) (str p)] {:kind (infer-rec-kind rec p) :ptr (core-record/record->pointer rec) :tomb? (nil? (:target rec))})
                            a))
                        (-> {}
                            (put-all (:pointers state) infer-ptr-kind ptr-tombstone?)
                            (put-all (into {} (filter (fn [[[s p] ptr]]
                                                        (and (map? ptr) (not (ptr-tombstone? ptr)) (not (tombs [s p])) (not (stors [s p]))
                                                             (not (caps [s p])) (not (#{:storage :capability} (infer-ptr-kind p))))))
                                           (:artifact-pointers state))
                                     (constantly :artifact) (constantly false))
                            (put-all tombs (constantly :artifact) (constantly true))
                            (put-all stors (constantly :storage) (constantly false))
                            (put-all caps (constantly :capability) (constantly false)))
                        (or (get-in state [:durable :records :records]) (get-in state [:record-table :records]) {}))]
            (->> merged
                 (keep (fn [[[s p] {k :kind ptr :ptr t? :tomb?}]]
                         (let [a (some-> (:pointer/authority ptr) str str/lower-case)]
                           (when (and (or (nil? kind) (= k kind))
                                      (or (nil? sub-f) (= s sub-f))
                                      (or (nil? auth-f) (= a auth-f))
                                      (or (nil? pfx) (str/starts-with? p pfx))
                                      (cond tombstoned-only? t? include-tombstoned? true :else (not t?)))
                             {:pointer/key [s p] :pointer/subnet s :pointer/path p :pointer/kind k
                              :pointer/authority a :pointer/tombstoned? t?
                              :pointer/target-cid (some-> (schema/kget ptr :pointer/target :pointer/target-cid) str)
                              :pointer/seq (schema/long0 (:pointer/seq ptr))}))))
                 (sort-by (juxt :pointer/path :pointer/subnet))
                 vec)))]
    {:ri ri :rows out}))

(defn query-capabilities-for
  "Queries verified capabilities via mounted `:read-index-ops` or pure native in-memory map scan."
  [state {:keys [subnet capability-type provider max-price-echo max-burn-floor] :as opts}]
  (let [{:keys [ri out]}
        (run-ri-query
         state :query-capabilities opts
         #(let [sub-f (some-> subnet str)
                type-f (norm-cap-type-str capability-type)
                prov-f (some-> provider str str/lower-case)
                blobs (merge (:blobs state) (:capability-blobs state))]
            (->> (core-record/state-all-capabilities state)
                 (keep (fn [[[s p] ptr]]
                         (when-let [cid (and (map? ptr) (some-> (schema/kget ptr :pointer/target :pointer/target-cid) str))]
                           (let [b (get blobs cid)
                                 v (when (map? b)
                                     (core-storage/unpack-capability-descriptor
                                      {:blob b :pointer ptr :min-expected-seq 0 :expected-path (str p)}))]
                             (when (:ok? v)
                               (let [d (:capability v)
                                     cs (or (some-> (:capability/subnet d) str) (str s))
                                     ct (or (norm-cap-type-str (:capability/type d)) "")
                                     pr (or (some-> (or (:capability/provider d) (:pointer/authority ptr)) str str/lower-case) "")
                                     pe (schema/long0 (:capability/price-echo d))
                                     bf (schema/long0 (:capability/burn-floor d))]
                                 (when (and (or (nil? sub-f) (= cs sub-f))
                                            (or (nil? type-f) (= ct type-f))
                                            (or (nil? prov-f) (= pr prov-f))
                                            (or (nil? max-price-echo) (<= pe (long max-price-echo)))
                                            (or (nil? max-burn-floor) (<= bf (long max-burn-floor))))
                                   {:capability/key [(str s) (str p)] :capability/id (or (some-> (:capability/id d) str) "")
                                    :capability/type ct :capability/provider pr :capability/subnet cs :capability/path (str p)
                                    :capability/price-echo pe :capability/burn-floor bf
                                    :capability/seq (long (or (:pointer/seq ptr) (:seq v) 0))
                                    :capability/target-cid (some-> (:capability/target-cid d) str)
                                    :capability/blob-cid cid :capability/metadata (:capability/metadata d) :capability/raw d})))))))
                 (sort-by (juxt :capability/path :capability/subnet))
                 vec)))]
    {:ri ri :rows out}))

(defn resolve-capability-for
  "Resolves a cached capability via mounted `:read-index-ops` or returns `{:ri nil :row nil}` for native fallback."
  [state opts]
  (if-let [ops (resolve-read-index-ops state)]
    (let [ri ((:ensure-read-index ops) state)]
      {:ri ri :row ((:resolve-capability ops) ri opts)})
    {:ri nil :row nil}))

(defn query-cross-subnet-capabilities-for
  "Queries cross-subnet capabilities via mounted `:read-index-ops` or fails visibly with `:datalog-index-unmounted`."
  [state opts]
  (let [{:keys [ri out]}
        (run-ri-query
         state :query-cross-subnet-capabilities opts
         #(do {:ok? false :error :datalog-index-unmounted :matches []
               :denied-diagnostics [{:code :datalog-index-unmounted :reason :datalog-index-unmounted}]
               :denied-counts {:datalog-index-unmounted 1}}))]
    {:ri ri :res out}))

(defn query-bounties-for
  "Queries bounties via mounted `:read-index-ops` or pure native in-memory map scan."
  [state {:keys [subnet status creator escrowed? scope capability-type caller-subnet subscribed-subnets cross-subnet?] :as opts}]
  (let [{:keys [ri out]}
        (run-ri-query
         state :query-bounties opts
         (fn []
           (let [sub-f (some-> subnet str)
                 st-f (when (some? status) (if (keyword? status) status (keyword (str status))))
                 cr-f (some-> creator str str/lower-case)
                 sc-f (when (some? scope) (normalize-bounty-scope scope))
                 ct-f (normalize-bounty-cap-type capability-type)
                 csub (some-> caller-subnet str str/trim not-empty)
                 sset (when (coll? subscribed-subnets) (into #{} (keep #(some-> % str str/trim not-empty)) subscribed-subnets))
                 priv? (or (true? cross-subnet?) csub sset)]
             (if (and (some? scope) (nil? sc-f))
               []
               (->> (get-in state [:governance :bounties])
                    (keep (fn [[k e]]
                            (when (map? e)
                              (let [[s bid] (if (and (vector? k) (= 2 (count k)))
                                              [(str (first k)) (str (second k))]
                                              [(str (or (:subnet e) (:subnet-id e) (:bounty/subnet e) "global")) (str k)])
                                    rs (or (normalize-bounty-scope (schema/kget e :bounty/scope :scope)) :subnet-only)
                                    st (or (:bounty/status e) (:status e) :open)
                                    cr (some-> (schema/kget e :bounty/creator :creator) str str/lower-case)
                                    ct (normalize-bounty-cap-type (schema/kget e :bounty/capability-type :capability-type))
                                    esc? (boolean (if (contains? e :escrowed?) (:escrowed? e)
                                                      (or (get (:bounty-escrows state) [s bid]) (get (:bounty-escrows state) bid))))]
                                (when (and (or (nil? sub-f) (= s sub-f)) (or (nil? st-f) (= st st-f))
                                           (or (nil? cr-f) (= cr cr-f)) (or (nil? escrowed?) (= esc? (boolean escrowed?)))
                                           (or (nil? sc-f) (= rs sc-f)) (or (nil? ct-f) (= ct ct-f))
                                           (or (not priv?) (= :global rs) (= s csub) (and sset (sset s))))
                                  (cond-> {:bounty/key [s bid] :bounty/id bid :bounty/subnet s :bounty/status st
                                           :bounty/amount (long (or (:bounty/amount e) (:amount e) 0))
                                           :bounty/escrowed? esc? :bounty/scope rs}
                                    cr (assoc :bounty/creator cr)
                                    ct (assoc :bounty/capability-type ct)
                                    (integer? (:bounty/capability-seq e)) (assoc :bounty/capability-seq (long (:bounty/capability-seq e)))))))))
                    (sort-by :bounty/key)
                    vec)))))]
    {:ri ri :rows out}))

(defn exec-datalog-query-for
  "Runs a local Datalog query via mounted `:read-index-ops` or fails visibly with `:datalog-index-unmounted`."
  [state q]
  (let [{:keys [ri out]}
        (run-ri-query
         state :exec-datalog-query q
         #(do {:ok? false :error :datalog-index-unmounted
               :detail "Local Datalog read-index adapter is not mounted"}))]
    {:ri ri :res out}))

(defn hydrate-telemetry-digests-for
  "Projects telemetry digest bundles into `:read-index` via mounted `:read-index-ops`; no-op when unmounted."
  [state bundles]
  (if-let [ops (resolve-read-index-ops state)]
    (core-record/attach-read-index
     state
     (-> ((:ensure-read-index ops) state)
         ((:hydrate-telemetry-digests ops) bundles)
         ((:with-source-refs ops) state)))
    state))

(defn effective-signaling-burn-floor
  "Computes the effective signaling burn floor for P2P signaling envelopes."
  [state]
  (burn/effective-signaling-burn-floor state))

(defn check-and-deduct-burn
  "Validates spendable balance against `burn-amt` and updates local accounting."
  [state burn-amt]
  (let [burn (max 0 (schema/long0 burn-amt))
        acct (:account state)
        has-bal? (and (map? acct) (or (some? (:spendable acct)) (some? (:balance acct))))
        spendable (when has-bal? (long (parse-long-safe (schema/kget acct :spendable :balance) 0)))]
    (if (and (pos? burn) has-bal? (< spendable burn))
      {:ok? false :error "insufficient-funds" :state state}
      {:ok? true
       :burn burn
       :state (cond-> (update-in state [:local-accounting :burned-ech] (fnil + 0) burn)
                (and (pos? burn) (some? (:spendable acct)))
                (update-in [:account :spendable] - burn)
                (and (pos? burn) (some? (:balance acct)))
                (update-in [:account :balance] - burn))})))

(def ^:private pubkey-88-pattern (re-pattern (str "^" principal/ed25519-spki-prefix-hex "[0-9a-f]{64}$")))
(def ^:private pubkey-64-pattern #"^[0-9a-f]{64}$")
(def ^:private petname-pattern #"^[a-zA-Z0-9._-]{1,64}$")

(defn valid-pubkey-hex?
  "Returns true iff `s` is a checksum-verified v1 `echp1...` Principal ID,
   an 88-char DER SPKI hex string, or a 64-char raw Ed25519 hex string."
  [s]
  (boolean
   (when (schema/non-blank-str? s)
     (let [t (str/trim s)
           tl (str/lower-case t)]
       (cond
         (str/starts-with? tl "echp1")
         (true? (:ok? (bech32m/bech32m->principal tl)))

         (re-matches pubkey-88-pattern tl)
         (platform/safe-try #(let [b (basalt/hex->bytes tl)]
                               (and (some? b) (= 44 (fressian/count-bytes b)))) false)

         (re-matches pubkey-64-pattern tl)
         (platform/safe-try #(let [b (basalt/hex->bytes tl)]
                               (and (some? b) (= 32 (fressian/count-bytes b)))) false)

         :else false)))))

(defn normalize-pubkey-hex
  "Returns canonical lowercase v1 `echp1...` Principal ID or 88-char DER SPKI pubkey hex string
   when `valid-pubkey-hex?`, else nil."
  [s]
  (when (valid-pubkey-hex? s)
    (let [t (schema/lower-trim s)]
      (cond
        (str/starts-with? t "echp1") t
        (= (count t) 64) (str principal/ed25519-spki-prefix-hex t)
        :else t))))

(defn valid-petname?
  "Returns true iff `s` is a valid petname (non-pubkey, non-Bech32m, matching `^[a-zA-Z0-9._-]{1,64}$`)."
  [s]
  (boolean
   (when (schema/non-blank-str? s)
     (let [t (str/trim s)
           stripped (if (str/starts-with? t "@") (subs t 1) t)]
       (and (not (str/blank? stripped))
            (not (valid-pubkey-hex? t))
            (not (valid-pubkey-hex? stripped))
            (not (and (str/starts-with? (str/lower-case t) "ech1")
                      (some? (bech32m/bech32m->pubkey t))))
            (boolean (re-matches petname-pattern stripped)))))))

(defn normalize-petname
  "Trims `s`, strips a single leading `@`, and lowercases when `valid-petname?`, else nil."
  [s]
  (when (valid-petname? s)
    (let [t (str/trim s)
          stripped (if (str/starts-with? t "@") (subs t 1) t)]
      (str/lower-case stripped))))

(defn pubkey->petname
  "Reverse lookup returning canonical petname bound to `(normalize-pubkey-hex pubkey)`, or nil."
  [state pubkey]
  (when-let [norm-pub (normalize-pubkey-hex pubkey)]
    (let [ri (:read-index state)
          ops (resolve-read-index-ops state)]
      (if (and ops (map? ri) ((:source-refs-fresh? ops) ri state))
        ((:query-petname-by-pubkey ops) ri norm-pub)
        (some (fn [[p k]] (when (= (normalize-pubkey-hex k) norm-pub) p)) (:petnames state))))))

(defn petname->pubkey
  "Forward lookup in `(:petnames state)` returning pubkey bound to `(normalize-petname petname)`, or nil."
  [state petname]
  (when-let [norm-pname (normalize-petname petname)]
    (get-in state [:petnames norm-pname])))

(defn resolve-counterparty
  "Resolves a counterparty identifier (petname, Bech32m address, or 64/88-hex pubkey)."
  [state target]
  (if (or (nil? target) (and (string? target) (str/blank? target)))
    {:ok? false :error "missing-counterparty"}
    (let [norm-pname (normalize-petname target)]
      (cond
        (and norm-pname (contains? (:petnames state) norm-pname))
        (let [pk (get-in state [:petnames norm-pname])]
          {:ok? true :pubkey (normalize-pubkey-hex pk) :petname norm-pname})

        (and (string? target)
             (str/starts-with? (schema/lower-trim target) "ech1")
             (bech32m/bech32m->pubkey (str/trim target)))
        (let [pk (bech32m/bech32m->pubkey (str/trim target))
              norm-pub (normalize-pubkey-hex (schema/kget pk :spki-hex :hex))]
          {:ok? true :pubkey norm-pub :petname (pubkey->petname state norm-pub)})

        (valid-pubkey-hex? target)
        (let [norm-pub (normalize-pubkey-hex target)]
          {:ok? true :pubkey norm-pub :petname (pubkey->petname state norm-pub)})

        :else
        {:ok? false :error "unknown-petname"}))))

(defn derive-parent-subnet-id
  "BIP-026 S4.1: Derives parent subnet ID from explicit parent, hierarchical prefix, state subnet, or \"global\"."
  [state sub-id explicit-parent]
  (cond
    (schema/non-blank-str? explicit-parent)
    explicit-parent

    (and (string? sub-id) (str/includes? sub-id "/"))
    (let [idx (.lastIndexOf ^String sub-id "/")]
      (if (pos? idx) (subs sub-id 0 idx) (or (:subnet-id state) "global")))

    (and (string? (:subnet-id state))
         (not (str/blank? (:subnet-id state)))
         (not= (:subnet-id state) sub-id))
    (:subnet-id state)

    :else
    "global"))

(defn sign-or-defer-envelope
  "BIP-081 W3 (CC-7.1): Pure deferred `:fx/crypto` signing helper for hub envelopes/records.
   Attaches `:crypto-effect {:fx/type :fx/crypto :op :sign-and-emit ...}` for `IShell`
   `IKeyProvider` execution. When a non-deferred `signer` (`IKeyProvider`) is explicitly
   passed by an outer boundary caller, fulfills the `:fx/crypto` effect via `env2/fulfill-deferred-value`."
  ([envelope signer pubkey signing-payload]
   (sign-or-defer-envelope envelope signer pubkey signing-payload :signature nil))
  ([envelope signer pubkey signing-payload sig-field]
   (sign-or-defer-envelope envelope signer pubkey signing-payload sig-field nil))
  ([envelope signer pubkey signing-payload sig-field domain]
   (let [deferred (assoc envelope
                         :crypto-effect (cond-> {:fx/type :fx/crypto :op :sign :mode :sign-and-emit
                                                 :sender pubkey :signature-field sig-field
                                                 :envelope envelope :signing-payload signing-payload}
                                          (string? domain) (assoc :domain domain)))]
     (if (and (some? signer) (not= :defer-crypto signer))
       (env2/fulfill-deferred-value signer deferred)
       deferred))))

(defn wrap-agent-event
  "BIP-081 W3 (CC-7.1): Pure portable `.cljc` agent envelope wrapper emitting deferred `:fx/crypto`
   (or fulfilling via `env2/fulfill-deferred-value` when an outer boundary `IKeyProvider` is supplied)."
  ([event pubkey]
   (wrap-agent-event event pubkey nil nil nil))
  ([event pubkey signer]
   (wrap-agent-event event pubkey signer nil nil))
  ([event pubkey signer dac]
   (wrap-agent-event event pubkey signer dac nil))
  ([event pubkey signer dac opts]
   (let [sub-id (str (or (:subnet-id event) "global"))
         clean (dissoc event :sender :sender-pubkey-bytes :rng)
         effective-dac (or dac (:dac event))
         v2-emit? (and (map? opts) (true? (:envelope-v2-emit? opts)))
         v2-missing-pqc? (and v2-emit?
                              (not= :defer-crypto signer)
                              (not (true? (:defer-crypto? opts)))
                              (nil? (or (:mldsa65-signer opts) (:env2-signer opts) (:pqc-signer opts))))]
     (if v2-missing-pqc?
       {:ok? false :v2-failed? true :v2-error :env2-pqc-signer-required :error :env2-pqc-signer-required}
       (let [base (cond-> {:protocol-version current-wire-version :wire-format current-wire-format
                           :subnet-id sub-id :agent-pubkey pubkey :event clean}
                    effective-dac (assoc :dac effective-dac))
             signing-payload [(or pubkey "") (crypto/canonicalize-agent-event clean)]
             deferred (if (and v2-emit? (not= :defer-crypto signer))
                        (assoc base
                               :crypto-effect {:fx/type :fx/crypto
                                               :op :sign
                                               :mode :envelope-v2
                                               :sender pubkey
                                               :event clean
                                               :opts (select-keys opts [:net :net-uri :network-uri :subnet-id :epoch :to :allow-v0?])})
                        (sign-or-defer-envelope base :defer-crypto pubkey signing-payload))]
         (if (and (some? signer) (not= :defer-crypto signer) (not (true? (:defer-crypto? opts))))
           (env2/fulfill-deferred-value signer deferred opts)
           deferred))))))

(defn has-mldsa-signer?
  "Returns true when `opts` indicates an ML-DSA-65 signer is available at the shell boundary."
  [opts]
  (boolean (and (map? opts)
                (or (true? (:has-mldsa65-signer? opts))
                    (some? (:mldsa65-crypto-mode opts))))))

(defn rotated-mldsa-ctx
  "Returns `{:principal-id :rotated? :has-mldsa?}` for rotated PQC principal checks."
  [state opts]
  (let [pid (or (:principal-id state) (:principal-id opts))]
    {:principal-id pid
     :rotated? (and (string? pid) (str/starts-with? pid "echp1"))
     :has-mldsa? (and (has-mldsa-signer? opts) (some? (:mldsa65-pk-hex opts)))}))

(defn- contains-crypto-effect?
  [x]
  (cond
    (map? x) (or (and (not (sorted? x)) (= :fx/crypto (get-in x [:crypto-effect :fx/type])))
                 (boolean (some (fn [[k v]] (and (not= k :crypto-effect) (contains-crypto-effect? v))) x)))
    (sequential? x) (boolean (some contains-crypto-effect? x))
    :else false))

(defn build-gossip-envelope
  "BIP-081 W3 (CC-7.1): Builds a deferred-crypto `:receive-gossip` agent envelope purely across JVM and CLJS."
  ([sender-pub-hex signer payload-or-bytes burn-amount]
   (build-gossip-envelope sender-pub-hex signer payload-or-bytes burn-amount "global" nil))
  ([sender-pub-hex signer payload-or-bytes burn-amount subnet-id]
   (build-gossip-envelope sender-pub-hex signer payload-or-bytes burn-amount subnet-id nil))
  ([sender-pub-hex signer payload-or-bytes burn-amount subnet-id opts]
   (let [pub-hex (if (string? sender-pub-hex) sender-pub-hex (basalt/bytes->hex sender-pub-hex))
         deferred-inner (when (and (map? payload-or-bytes) (contains-crypto-effect? payload-or-bytes))
                          payload-or-bytes)
         payload-bytes (if (map? payload-or-bytes)
                         (fressian/encode (dissoc payload-or-bytes :crypto-effect))
                         payload-or-bytes)
         sieve-msg {:payload payload-bytes :sender pub-hex :burn-amount burn-amount}
         message-id (basalt/bytes->hex (crypto/sha256 payload-bytes))
         agent-event {:type :receive-gossip
                      :subnet-id (str (or subnet-id "global"))
                      :message (assoc sieve-msg :message-id message-id)}
         env (wrap-agent-event agent-event pub-hex :defer-crypto nil opts)
         env-with-inner (if (and deferred-inner (map? (:crypto-effect env)))
                          (assoc-in env [:crypto-effect :deferred-inner-payload] deferred-inner)
                          env)]
     (if (and (some? signer) (not= :defer-crypto signer))
       (env2/fulfill-deferred-value signer env-with-inner opts)
       env-with-inner))))

(def stale-chain-cache-dissoc-keys
  "Chain/consensus cache keys cleared on Option B genesis CID or network-generation reset."
  [:validator-set-mirror :chain-state-qc :last-verified-chain-state-qc
   :latest-checkpoint :auto-sync-stall-tracker :auto-sync-last-error
   :pending-transfer-seq :pending-transfer-epoch :latest-finalized-block-hash :state-root
   :checkpoints :snapshots :headers :block-headers :sync-cursor
   :verified-snapshots :chain-state])

(defn evict-future-vouchers
  "Pure helper (Option B OB-2 / L1): drops cached `:spend-dacs` / `:faucet-spend-dacs`
   entries whose `:issued-epoch` (numeric or numeric string) exceeds `max-epoch`."
  [m max-epoch]
  (when (map? m)
    (let [cap (long max-epoch)]
      (into {}
            (remove (fn [[_ v]]
                      (let [d (or (:spend-dac v) v)
                            ie (when (map? d)
                                 (or (:issued-epoch d) (get d "issued_epoch") (get d "issued-epoch")))
                            ep (parse-long-safe ie nil)]
                        (and ep (> ep cap)))))
            m))))

(defn clear-stale-chain-cache-fields
  "Pure shared helper (Option B M2): clears all stale chain/consensus cache fields and
   evicts cached `:spend-dacs`/`:faucet-spend-dacs` with `:issued-epoch > (+ fin-epoch 15)`.
   When stale Spend-DACs are evicted, increments `[:diagnostics :spend-dacs-cleared-on-generation-reset]`.
   Strictly preserves identity, keystores, ML-DSA-65/KEM keys, petnames, E2EE keyboxes,
   subscriptions, sessions, inbox/outbox, pins, pointers, env2-state, and Mode-B floors."
  [state fin-epoch]
  (let [ep (schema/long0 fin-epoch)
        voucher-cap (+ ep 15)
        old-sd (:spend-dacs state)
        new-sd (when (map? old-sd) (evict-future-vouchers old-sd voucher-cap))
        old-fsd (:faucet-spend-dacs state)
        new-fsd (when (map? old-fsd) (evict-future-vouchers old-fsd voucher-cap))
        evicted (+ (if (map? old-sd) (- (count old-sd) (count new-sd)) 0)
                   (if (map? old-fsd) (- (count old-fsd) (count new-fsd)) 0))]
    (-> (apply dissoc state stale-chain-cache-dissoc-keys)
        (assoc :epoch ep :finalized-epoch ep :epoch-initialized? false
               :account nil :escrows {} :chain-state-snapshots {}
               :validator-set-history {} :transfer-seq 0 :last-transfer-hash nil)
        (cond-> (map? old-sd) (assoc :spend-dacs new-sd)
                (map? old-fsd) (assoc :faucet-spend-dacs new-fsd)
                (pos? evicted) (bump-diag :spend-dacs-cleared-on-generation-reset evicted)))))

(def initial-delivery-telemetry
  "Initial pure Sans-IO Pillar 1-3 delivery telemetry structure."
  {:ring-buffer []
   :sent 0
   :acked 0
   :evicted-by-reason {:retries-exhausted 0 :epoch-skew 0 :session-not-open 0
                       :mesh-disconnected 0 :capacity-overflow 0 :expired 0 :rollback-collision 0}
   :received-but-not-emitted {:cursor-skip 0 :subnet-mismatch 0 :session-mismatch 0
                              :event-type-mismatch 0 :min-seq-filter 0 :min-broadcast-seq-filter 0
                              :after-ts-filter 0 :duplicate-replay 0 :queue-overflow 0
                              :foreign-unicast 0 :watcher-closed 0 :admission-drop 0
                              :broadcast-malformed 0 :broadcast-sig-invalid 0
                              :dac-required-missing 0 :broadcast-dac-invalid 0}
   :fanout {:mesh-submitted 0 :p2p-direct 0 :peers-targeted 0 :mesh-submit-failed 0}})

(defn sanitize-hub-result
  "Dissocs secret key fields and recursively scrubs `:response`/`:effects`/`:net-envelopes`/`:stdout-events`."
  [raw-res secret-val]
  (if (map? raw-res)
    (reduce (fn [m k] (if (contains? m k) (update m k #(strip-secret-keys % secret-val)) m))
            (apply dissoc raw-res secret-key-names)
            [:response :effects :net-envelopes :stdout-events])
    raw-res))

(defn diag-delta-effects
  "Emits canonical `:fx/diagnose` effects for diagnostic counters incremented between
   `prev-state` and `next-state`, subtracting already-lifted `:fx/diagnose` frequencies
   (`S6-1 r2 M1`) so failure paths never double-count."
  [prev-state next-state lifted-fx op-or-opts]
  (let [m-opts (if (map? op-or-opts) op-or-opts {:op op-or-opts})
        d0 (or (:diagnostics prev-state) {})
        d1 (or (:diagnostics next-state) {})
        excl (:exclude-keys m-opts)
        extra-kv (select-keys m-opts [:op :source])
        lifted-counts (frequencies (keep #(when (= :fx/diagnose (:fx/type %)) (or (:code %) (:reason %))) lifted-fx))]
    (reduce-kv
     (fn [acc k v1]
       (if (and (number? v1) (not (and excl (contains? excl k))))
         (let [extra (- (- (long v1) (schema/long0 (get d0 k))) (long (get lifted-counts k 0)))]
           (if (pos? extra)
             (into acc (repeat extra (assoc extra-kv :fx/type :fx/diagnose :code k)))
             acc))
         acc))
     []
     d1)))

;; =============================================================================
;; BIP-061 Wave 3B: Canonical Native `:fx/*` Constructors & Shell Projections
;; =============================================================================

(defn reply-fx
  "Builds a canonical `:fx/emit` reply effect."
  [payload]
  {:fx/type :fx/emit
   :channel :reply
   :topic :reply
   :op :reply
   :payload payload})

(defn send-fx
  "Builds a canonical `:fx/send` outbound envelope effect."
  [envelope]
  {:fx/type :fx/send
   :op :envelope
   :envelope envelope})

(defn stdout-fx
  "Builds a canonical `:fx/emit` stdout-event effect."
  [event]
  {:fx/type :fx/emit
   :channel :stdout
   :topic :stdout
   :op :event
   :event event})

(defn cas-fx
  "Builds a canonical `:fx/cas` effect."
  [m]
  (assoc m :fx/type :fx/cas :op (or (:op m) :put)))

(defn stream-dial-fx
  "Builds a canonical `:fx/stream` P2P dial effect."
  [dial-info]
  {:fx/type :fx/stream
   :op :open
   :mode :p2p
   :dial dial-info})

(defn stream-close-fx
  "Builds a canonical `:fx/stream` P2P peer close effect."
  [{:keys [peer session-id generation reason]}]
  (cond-> {:fx/type :fx/stream
           :op :close
           :stream-id peer
           :session-id session-id}
    reason (assoc :reason reason)
    generation (assoc :generation generation)))

(defn fanout-intent-fx
  "Builds a canonical `:fx/send` fanout-intent effect."
  [intent]
  {:fx/type :fx/send
   :op :envelope
   :action :fanout-intent
   :intent intent})

(defn hub-ok
  "Builds a native `[state fx]` tuple with a canonical reply effect and optional extra effects."
  ([state payload]
   [state [(reply-fx payload)]])
  ([state payload extra-fx]
   [state (into [(reply-fx payload)] (remove nil?) extra-fx)]))

(defn hub-fx
  "Builds a native `[state fx]` tuple from optional `:reply`, `:envelopes`, `:stdout`, and `:extra`."
  ([state] [state []])
  ([state {:keys [reply envelopes stdout extra]}]
   [state (cond-> []
            (some? reply) (conj (reply-fx reply))
            (seq envelopes) (into (map send-fx envelopes))
            (seq stdout) (into (map stdout-fx stdout))
            (seq extra) (into (remove nil? extra)))]))

(defn- ->fx
  [x]
  (cond
    (map? x) (or (:effects x) [])
    (and (vector? x) (= 2 (count x)) (map? (first x)) (sequential? (second x))) (second x)
    (sequential? x) x
    :else []))

(defn fx-reply
  "Extracts the reply payload from canonical `:fx/emit` (`:channel :reply`) effects
   (accepts a canonical `{:state :effects}` map, `[state fx]` tuple, or `fx` seq)."
  ([fx]
   (or (some #(when (and (= :fx/emit (:fx/type %)) (= :reply (:channel %))) (:payload %)) (->fx fx))
       (when (map? fx) (:response fx))))
  ([fx k]
   (get (fx-reply fx) k)))

(defn- send-env-fx? [e]
  (and (= :fx/send (:fx/type e)) (= :envelope (:op e)) (:envelope e)))

(defn fx-envelopes
  "Extracts outbound envelopes from canonical `:fx/send` (`:op :envelope`) effects
   (accepts a canonical `{:state :effects}` map, `[state fx]` tuple, or `fx` seq)."
  [fx]
  (let [envs (vec (keep #(when (send-env-fx? %) (:envelope %)) (->fx fx)))]
    (if (and (empty? envs) (map? fx) (contains? fx :net-envelopes)) (vec (:net-envelopes fx)) envs)))

(defn fx-stdout-events
  "Extracts stdout event maps from canonical `:fx/emit` (`:channel :stdout`, `:op :event`) effects
   (accepts a canonical `{:state :effects}` map, `[state fx]` tuple, or `fx` seq)."
  [fx]
  (let [evts (vec (keep #(when (and (= :fx/emit (:fx/type %)) (= :stdout (:channel %)) (= :event (:op %))) (:event %)) (->fx fx)))]
    (if (and (empty? evts) (map? fx) (contains? fx :stdout-events)) (vec (:stdout-events fx)) evts)))

(defn fx-cas-effects
  "Extracts canonical `:fx/cas` effects from `fx`."
  [fx]
  (filterv #(= :fx/cas (:fx/type %)) (->fx fx)))

(defn fx-p2p-dials
  "Extracts P2P dial payloads from canonical `{:fx/type :fx/stream :op :open :mode :p2p}` effects."
  [fx]
  (vec (keep #(when (and (= :fx/stream (:fx/type %)) (= :open (:op %)) (= :p2p (:mode %))) (:dial %)) (->fx fx))))

(defn fx-p2p-close-peer
  "Extracts a P2P peer-close map from canonical `{:fx/type :fx/stream :op :close}` effects."
  [fx]
  (some (fn [f]
          (when (and (= :fx/stream (:fx/type f))
                     (= :close (:op f))
                     (some? (:stream-id f))
                     (some? (:session-id f)))
            (cond-> {:peer (:stream-id f)
                     :session-id (:session-id f)
                     :reason (or (:reason f) "closed")}
              (:generation f) (assoc :generation (:generation f)))))
        (->fx fx)))

(defn fx-fanout-intent
  "Extracts a fanout intent from canonical `{:fx/type :fx/send :op :envelope :action :fanout-intent}` effects."
  [fx]
  (some #(when (and (= :fx/send (:fx/type %)) (= :fanout-intent (:action %))) (:intent %)) (->fx fx)))

(defn defense-fx
  "Builds a canonical `:fx/emit` defense-decision metadata effect."
  [decision defense-effects]
  {:fx/type :fx/emit
   :channel :defense
   :topic :defense
   :op :sink
   :decision decision
   :defense-effects (vec (or defense-effects []))})

(defn publish-intent-fx
  "Builds a canonical `:fx/emit` publish-intent metadata effect for two-phase prepare reducers."
  [publish-intent extra]
  (merge {:fx/type :fx/emit
          :channel :publish-intent
          :topic :publish-intent
          :op :event
          :publish-intent publish-intent}
         extra))

(defn project-canonical-fx-extras
  "Projects canonical `:fx/cas`, `:fx/stream` (`:p2p-dial`/`:close`), `:fx/send`
   (`:fanout-intent`), and `:fx/emit` (`:channel :defense`/`:publish-intent`) effects onto
   legacy shell compat keys for pre-Wave-4 shells."
  [res fx]
  (let [cas (fx-cas-effects fx)
        dials (fx-p2p-dials fx)
        close-peer (fx-p2p-close-peer fx)
        intent (fx-fanout-intent fx)
        def-meta (some #(when (and (= :fx/emit (:fx/type %)) (= :defense (:channel %))) %) (or fx []))
        pub-meta (some #(when (and (= :fx/emit (:fx/type %)) (= :publish-intent (:channel %))) %) (or fx []))]
    (cond-> res
      (and (seq cas) (not (seq (:cache-effects res))))
      (assoc :cache-effects cas)

      (and (seq dials) (nil? (:p2p-dial res)))
      (assoc :p2p-dial (last dials)
             :p2p-dials dials)

      (and close-peer (nil? (:p2p-close-peer res)))
      (assoc :p2p-close-peer close-peer)

      (and intent (nil? (:fanout-intent res)))
      (assoc :fanout-intent intent)

      (and def-meta (nil? (:defense-decision res)))
      (assoc :defense-decision (:decision def-meta)
             :defense-effects (:defense-effects def-meta))

      (and pub-meta (nil? (:publish-intent res)))
      (merge (dissoc pub-meta :fx/type :channel :op)))))

(defn fx-extras
  "Extracts non-reply/stdout/envelope effects from a canonical result or `fx` seq."
  [fx]
  (filterv #(not (or (and (= :fx/emit (:fx/type %)) (#{:reply :stdout} (:channel %))) (send-env-fx? %))) (->fx fx)))

(defn fx-res
  "Normalizes a native `[state fx]` tuple (or `st` + `hub-fx` opts) into a canonical
   `{:state st :effects fx}` map (preserving canonical non-legacy metadata projections)."
  ([res]
   (if (and (vector? res) (= 2 (count res)))
     (let [[st fx] res
           fx-vec (vec (or fx []))]
       (project-canonical-fx-extras {:state st :effects fx-vec} fx-vec))
     res))
  ([st opts]
   (fx-res (hub-fx st opts))))

(defn fx-ok
  "Normalizes a native `[state fx]` tuple into `{:state :effects :ok?}`."
  [res]
  (let [c (fx-res res)]
    (assoc c :ok? (boolean (get (fx-reply c) "ok")))))

(defn fx-pending
  "Normalizes a native `[state fx]` prepare tuple into `{:state :effects :ok?}`."
  [res]
  (let [c (fx-res res)]
    (assoc c :ok? (or (true? (:ok? c)) (true? (get (fx-reply c) "pending"))))))

(defn update-fx-res
  "Updates a canonical `{:state :effects}` result with `st` and optional `:reply`/`:envelopes`/`:stdout`/`:extra`."
  [res st {:keys [reply envelopes stdout extra]}]
  (let [fx0 (vec (or (:effects res) []))
        fx1 (if (some? reply) (conj (filterv #(not (and (= :fx/emit (:fx/type %)) (= :reply (:channel %)))) fx0) (reply-fx reply)) fx0)
        fx2 (if (some? envelopes) (into (filterv #(not (send-env-fx? %)) fx1) (map send-fx envelopes)) fx1)
        fx3 (if (some? stdout)
              (into (filterv #(not (and (= :fx/emit (:fx/type %)) (= :stdout (:channel %)) (= :event (:op %)))) fx2) (map stdout-fx stdout))
              fx2)
        fx4 (if (seq extra) (into fx3 (remove nil? extra)) fx3)]
    (project-canonical-fx-extras (assoc res :state st :effects fx4) fx4)))

(defn finalize-native-hub-step
  "Finalizes a native `[st1 fx]` hub step: normalizes `:fx/diagnose` `:code`, appends
   diagnostic delta effects, and recursively scrubs secret keys from all emitted effects."
  [st0 [st1 raw-fx] priv op-or-opts]
  (let [fx-vec (mapv (fn [e]
                       (if (and (map? e) (= :fx/diagnose (:fx/type e)) (nil? (:code e)) (:reason e))
                         (assoc e :code (:reason e))
                         e))
                     (or raw-fx []))
        delta-fx (diag-delta-effects st0 st1 fx-vec op-or-opts)]
    [st1 (mapv #(strip-secret-keys % priv) (into fx-vec delta-fx))]))

;; =============================================================================
;; Remote RPC Service Discovery & Dry-Run Quote Helpers
;; (Extracted from `bitecho.rpc.service-gateway` in BIP-060 Wave 1B)
;; =============================================================================

(def max-quote-ttl-epochs
  "BIP-057 Phase 2 (`Axiom L2`, `Lumen L1`): Canonical upper bound for dry-run quote TTL (epochs)."
  120)

(defn svc-norm-str
  "Trims `v` to a non-blank string, or returns nil."
  [v]
  (when (some? v)
    (let [s (str/trim (str v))]
      (when-not (str/blank? s) s))))

(defn svc-norm-enum-kw
  "Coerces keyword or string token `v` into a keyword."
  [v]
  (cond
    (keyword? v) v
    (string? v) (let [s (str/replace (str/trim v) #"^:+" "")]
                  (when-not (str/blank? s)
                    (apply keyword (str/split s #"/" 2))))))

(defn svc-canonical-principal
  "Normalizes 88-hex Ed25519 SPKI, 64-hex raw Ed25519, ech1, and echp1 principals to canonical lowercase."
  [v]
  (when-let [s (svc-norm-str v)]
    (or (principal/canonical-raw32-hex s)
        (principal/canonical-principal-id s {:allow-v0? true})
        (str/lower-case s))))

(defn compute-local-service-spec-hash
  "BIP-057 §4.2 (`Axiom L1`): Canonical Phase 1 `local-service-spec-hash`."
  [{:keys [service-id version manifest-cid ops settlement-mode recipient-principal]}]
  (crypto/sha256-hex
   (fressian/encode-canonical
    ["bitecho-rpc-local-spec-v1"
     {:service-id (str service-id)
      :version (long (or version 1))
      :manifest-cid (schema/normalize-cid64 manifest-cid)
      :ops (vec (sort (map str (or ops []))))
      :settlement-mode settlement-mode
      :recipient-principal (svc-canonical-principal recipient-principal)}])))

(defn make-quote
  "Constructs a canonical `bitecho.rpc.quote/v1` map."
  [{:keys [service-id op manifest-cid descriptor-hash pricing-model max-price-ech
           settlement-mode recipient-principal quoted-epoch quote-expires-epoch]}]
  {:schema :bitecho.rpc.quote/v1
   :service-id (str service-id)
   :op op
   :manifest-cid (schema/normalize-cid64 manifest-cid)
   :descriptor-hash (schema/normalize-cid64 descriptor-hash)
   :pricing-model (or pricing-model :flat)
   :max-price-ech (schema/long0 max-price-ech)
   :settlement-mode settlement-mode
   :recipient-principal (when recipient-principal (svc-canonical-principal recipient-principal))
   :quoted-epoch (schema/long0 quoted-epoch)
   :quote-expires-epoch (schema/long0 quote-expires-epoch)})

(defn compute-quote-hash
  "Canonical SHA-256 hex digest of a `bitecho.rpc.quote/v1` map."
  [quote-map]
  (crypto/sha256-hex
   (fressian/encode-canonical
    ["bitecho-rpc-quote-v1" (make-quote quote-map)])))

(defn resolve-remote-rpc-services
  "BIP-057 Phase 2 (`Lumen H2/H_r2_1`, `Axiom L2`): Purely resolves verified `:capability/rpc-service`
   descriptors from `core-st` (`:capabilities` + `:capability-blobs`/`:blobs`), verifying each
   descriptor fail-closed via `core-storage/unpack-capability-descriptor` (including `<= 192 KiB`
   cap & 3-way authority binding)."
  ([core-st]
   (resolve-remote-rpc-services core-st nil))
  ([core-st {:keys [peer subnet-id]}]
   (let [peer-canon (svc-canonical-principal peer)
         sub-filter (svc-norm-str subnet-id)
         caps-map (core-record/state-all-capabilities core-st)
         blobs-map (merge (or (:blobs core-st) {}) (or (:capability-blobs core-st) {}))
         raw-entries
         (->> caps-map
              (keep (fn [[k ptr]]
                      (let [ptr-map (if (and (map? ptr) (:pointer ptr)) (:pointer ptr) ptr)
                            sub-k (if (vector? k) (first k) (:pointer/subnet ptr-map))
                            path-k (if (vector? k) (second k) (:pointer/path ptr-map))
                            cid (:pointer/target ptr-map)
                            blob (when cid (get blobs-map cid))]
                        (when (and (map? ptr-map) (map? blob)
                                   (or (nil? sub-filter) (= sub-filter (str sub-k))))
                          (let [unp (core-storage/unpack-capability-descriptor
                                     {:blob blob :pointer ptr-map :expected-path path-k})]
                            (when (and (:ok? unp)
                                       (= :capability/rpc-service (get-in unp [:capability :capability/type])))
                              (let [prov (:capability/provider (:capability unp))
                                    prov-canon (svc-canonical-principal prov)
                                    seq-num (long (or (:seq unp) (:pointer/seq ptr-map) 0))]
                                (when (or (nil? peer-canon) (= peer-canon prov-canon))
                                  (let [svcs (get-in unp [:capability :capability/metadata :rpc-services])]
                                    (keep (fn [s]
                                            (let [ops-raw (:ops s)
                                                  ops-norm (when (and (sequential? ops-raw) (seq ops-raw))
                                                             (let [ks (mapv svc-norm-enum-kw ops-raw)]
                                                               (when (every? keyword? ks) ks)))
                                                  ver (:version s)
                                                  ver-ok? (and (integer? ver) (pos? (long ver)))
                                                  raw-dh (:descriptor-hash s)
                                                  dh-ok? (or (nil? raw-dh)
                                                             (and (string? raw-dh)
                                                                  (boolean (re-matches #"[0-9a-fA-F]{64}" raw-dh))))]
                                              (when (and (map? s)
                                                         (string? (:service-id s))
                                                         (not (str/blank? (:service-id s)))
                                                         ver-ok?
                                                         ops-norm
                                                         dh-ok?
                                                         (receipt/safe-nat-int? (or (:price-ech s) 0)))
                                                (let [s-norm (assoc s :ops ops-norm :version (long ver))
                                                      dhash (or raw-dh
                                                                (compute-local-service-spec-hash s-norm))]
                                                  (assoc s-norm
                                                         :provider prov
                                                         :provider-canon prov-canon
                                                         :subnet-id (str sub-k)
                                                         :descriptor-hash dhash
                                                         :capability-cid (:cid unp)
                                                         :descriptor-seq seq-num
                                                         :advertise? true)))))
                                          (or svcs [])))))))))))
              (apply concat))
         deduped (reduce (fn [acc item]
                           (let [dk [(:provider-canon item) (:service-id item)]
                                 prev (get acc dk)]
                             (if (or (nil? prev)
                                     (> (long (:descriptor-seq item)) (long (:descriptor-seq prev))))
                               (assoc acc dk item)
                               acc)))
                         {}
                         raw-entries)]
     (->> (vals deduped)
          (mapv #(dissoc % :provider-canon))
          (sort-by #(vector (str (:provider %)) (str (:service-id %))))
          vec))))

(defn dry-run-quote-remote-service
  "BIP-057 Phase 2 (`Lumen H2`): Purely computes a canonical `:bitecho.rpc.quote/v1` dry-run quote
   from a peer's verified `:capability/rpc-service` descriptor in `core-st`. NEVER falls back to
   local `:service-gateway`."
  [core-st {:keys [peer service-id op subnet-id current-epoch ttl-epochs]}]
  (let [sid (svc-norm-str service-id)
        op-kw (svc-norm-enum-kw op)
        cur-ep (schema/long0 current-epoch)
        ttl (max 1 (min max-quote-ttl-epochs (long (or ttl-epochs max-quote-ttl-epochs))))
        remote-svcs (resolve-remote-rpc-services core-st {:peer peer :subnet-id subnet-id})
        svc (first (filter #(= sid (:service-id %)) remote-svcs))]
    (cond
      (nil? svc)
      {:ok? false :error :rpc-service-not-registered :service-id sid :peer peer}

      (not (some #(= % op-kw) (:ops svc)))
      {:ok? false :error :rpc-op-not-registered :service-id sid :op op-kw :peer peer}

      :else
      (let [q (make-quote {:service-id sid
                           :op op-kw
                           :manifest-cid (:manifest-cid svc)
                           :descriptor-hash (:descriptor-hash svc)
                           :pricing-model (or (:pricing-model svc) :flat)
                           :max-price-ech (schema/long0 (:price-ech svc))
                           :settlement-mode (or (:settlement-mode svc) :burn)
                           :recipient-principal (:recipient-principal svc)
                           :quoted-epoch cur-ep
                           :quote-expires-epoch (+ cur-ep ttl)})]
        {:ok? true
         :peer (:provider svc)
         :subnet-id (:subnet-id svc)
         :quote q
         :quote-hash (compute-quote-hash q)}))))

(defn- svc-kw-str [x] (if (keyword? x) (subs (str x) 1) (str x)))

(defn- svc-pick-wire-keys
  [m ks]
  (reduce #(assoc %1 (str/replace (name %2) "-" "_") (get m %2)) {} ks))

(defn format-service-wire
  "Formats a service descriptor map into canonical JSON/wire string-keyed map."
  ([s] (format-service-wire s nil))
  ([s {:keys [advertise-override]}]
   (cond-> (merge (svc-pick-wire-keys s [:service-id :version :manifest-cid :price-ech :recipient-principal :descriptor-hash])
                  {"ops" (mapv svc-kw-str (:ops s))
                   "pricing_model" (name (or (:pricing-model s) :flat))
                   "settlement_mode" (name (or (:settlement-mode s) :burn))
                   "advertise" (if (some? advertise-override) advertise-override (boolean (:advertise? s)))})
     (:provider s) (assoc "provider" (:provider s))
     (:subnet-id s) (assoc "subnet_id" (:subnet-id s)))))

(defn format-quote-response-wire
  "Formats a `dry-run-quote-*` result into canonical JSON/wire response map."
  [q-res sid]
  (if (:ok? q-res)
    (let [q (:quote q-res)]
      (cond-> {"ok" true
               "quote_hash" (:quote-hash q-res)
               "quote" (merge (svc-pick-wire-keys q [:service-id :manifest-cid :descriptor-hash :max-price-ech
                                                     :recipient-principal :quoted-epoch :quote-expires-epoch])
                              {"schema" (svc-kw-str (:schema q))
                               "op" (svc-kw-str (:op q))
                               "pricing_model" (name (:pricing-model q))
                               "settlement_mode" (name (:settlement-mode q))})}
        (:peer q-res) (assoc "peer" (:peer q-res))
        (:subnet-id q-res) (assoc "subnet_id" (:subnet-id q-res))))
    {"ok" false "error" (name (or (:error q-res) :rpc-quote-failed)) "service_id" sid}))

;; =============================================================================
;; BIP-061 Wave 2A: Shared Pure Subnet, Event-Queue & Peer-RPC Correlation Helpers
;; =============================================================================

(defn effective-subscribed-subnets
  "Returns the set of subnets a light node accepts broadcasts for."
  [state]
  (let [expected-subnet (str (or (:subnet-id state) "global"))
        active-net-uri (or (:network-uri state)
                           (config/resolve-network-uri (:bootstrap state))
                           "devnet.bitecho.org")
        explicit (into #{} (map str (or (:subscribed-subnets state) #{})))]
    (cond-> explicit
      expected-subnet (conj expected-subnet)
      (config/equivalent-subnet-id? "global" expected-subnet active-net-uri) (conj "global"))))

(defn state-default-now-ms
  "Returns a monotonic logical timestamp fallback derived purely from `state`."
  [state]
  (inc (long (max 0 (or (:now-ms state)
                        (get (peek (:event-history state)) "timestamp_ms")
                        0)))))

(def actionable-event-types
  "Taxonomy of actionable events enqueued into :event-queue."
  #{"message-received"
    "offer-received"
    "channel-opened"
    "channel-closed"
    "rendezvous-session-established"
    "p2p-connected"
    "p2p-disconnected"
    "p2p-offer-received"
    "p2p-answer-received"
    "p2p-offer-answered-while-open"
    "diagnostic"
    "outbox-evicted"
    "storage-replicated"
    "artifact-replicated"
    "artifact-revoked"
    "governance-replicated"
    "broadcast-received"
    "broadcast-rejected"
    "subnet-id-reconciled"
    "session-replay-detected"
    "session-seq-mismatch"
    "transfer-received"
    "capability-published"})

(defn- actionable-event? [ev]
  (when (map? ev)
    (contains? actionable-event-types (schema/kget ev "event" :event))))

(defn- unauthenticated-sig-invalid-event? [ev]
  (and (map? ev)
       (= "broadcast-rejected" (schema/kget ev "event" :event))
       (= "broadcast-sig-invalid" (schema/kget ev "reason" :reason))))

(defn- tag-and-enqueue-event
  [state ev fallback-ts-ms]
  (if (actionable-event? ev)
    (let [cur-q (vec (or (:event-queue state) []))
          sig-flood-suppressed? (and (unauthenticated-sig-invalid-event? ev)
                                     (>= (count (filter unauthenticated-sig-invalid-event? cur-q)) 16))]
      (if sig-flood-suppressed?
        (bump-diag state :broadcast-sig-invalid-queue-throttled)
        (let [next-id (inc (schema/long0 (:last-event-id state)))
              existing-ts (when (map? ev)
                            (parse-long-safe (or (schema/safe-map-get ev "timestamp_ms")
                                                 (schema/safe-map-get ev :timestamp-ms)
                                                 (schema/safe-map-get ev :timestamp_ms))
                                             nil))
              ts-ms (or existing-ts
                        (when (some? fallback-ts-ms) (long fallback-ts-ms))
                        (state-default-now-ms state))
              tagged (cond-> ev
                       (map? ev) (assoc "event_id" next-id
                                        :event-id next-id
                                        "timestamp_ms" ts-ms
                                        :timestamp-ms ts-ms))
              max-q (schema/long0 (:max-event-queue-size state) 256)
              q (conj cur-q tagged)
              overflow? (> (count q) max-q)
              dropped (if overflow? (- (count q) max-q) 0)
              trimmed-q (if overflow? (subvec q dropped) q)
              hist0 (conj (vec (or (:event-history state) [])) tagged)
              trimmed-hist (if (> (count hist0) max-q)
                             (subvec hist0 (- (count hist0) max-q))
                             hist0)]
          (-> state
              (assoc :last-event-id next-id
                     :event-queue trimmed-q
                     :event-history trimmed-hist)
              (cond-> overflow?
                (-> (update-in [:delivery-telemetry :received-but-not-emitted :queue-overflow] (fnil + 0) dropped)
                    (#(reduce (fn [s k] (bump-diag s k dropped))
                              %
                              [:event-queue-overflow :dropped :received-but-not-emitted]))))))))
    state))

(defn enqueue-actionable-events
  "Enqueues actionable events into state's persistent `:event-queue` tagged with monotonic `event-id`
   and `timestamp_ms` (preserving explicit event timestamps, or stamping `ts-ms` / `(state-default-now-ms state)`)."
  ([state events]
   (enqueue-actionable-events state events nil))
  ([state events ts-ms]
   (let [eff-ts (or ts-ms (state-default-now-ms state))]
     (reduce (fn [st ev] (tag-and-enqueue-event st ev eff-ts)) state events))))

(defn ensure-peer-rpc-correlate
  "Hydrates the single-authority `bitecho.rpc.correlate` client table from `:peer-rpc-correlate`
   (or seamlessly from legacy `:peer-rpc-pending`/`:peer-rpc-generation`/`:peer-rpc-session-generation`)."
  [state]
  (if (map? (:peer-rpc-correlate state))
    (:peer-rpc-correlate state)
    (let [g (schema/long0 (:peer-rpc-generation state) 1)
          pgs (into {}
                    (map (fn [[k v]] [k (long (or v 1))]))
                    (or (:peer-rpc-session-generation state) {}))
          pend (reduce-kv
                (fn [acc req-id entry]
                  (let [sid (or (:session-id entry) "default")
                        sg (long (or (:session-generation entry) (get pgs sid 1)))
                        eg (schema/long0 (:generation entry) g)
                        dl (or (:deadline-ms entry)
                               (when (integer? (:ts-ms entry))
                                 (+ (long (:ts-ms entry))
                                    (schema/long0 (:timeout-ms entry) 30000)))
                               0)]
                    (assoc acc [sid req-id]
                           {:peer-key sid
                            :req-id req-id
                            :op (:op entry)
                            :gen-tuple [eg sg]
                            :sent-ms (schema/long0 (:ts-ms entry))
                            :deadline-ms (long dl)
                            :meta {:session-id sid
                                   :peer (:peer entry)
                                   :ts-ms (schema/long0 (:ts-ms entry))
                                   :timeout-ms (schema/long0 (:timeout-ms entry) 30000)}})))
                {}
                (or (:peer-rpc-pending state) {}))]
      (assoc (rpc-correlate/init-correlate-state {:max-pending 256 :default-timeout-ms 30000})
             :generation g
             :peer-generations pgs
             :peer-gen-order (vec (keys pgs))
             :pending pend))))

(defn sync-peer-rpc-correlate-view
  "Projects `bitecho.rpc.correlate` state back onto `:peer-rpc-correlate` and the legacy view keys."
  [state corr]
  (let [legacy-pend (reduce-kv
                     (fn [acc [sid req-id] entry]
                       (let [[eg sg] (:gen-tuple entry)
                             m (:meta entry)]
                         (assoc acc req-id
                                {:session-id (or (:session-id m) sid)
                                 :peer (:peer m)
                                 :op (:op entry)
                                 :ts-ms (or (:ts-ms m) (:sent-ms entry))
                                 :timeout-ms (or (:timeout-ms m) 30000)
                                 :deadline-ms (:deadline-ms entry)
                                 :generation eg
                                 :session-generation sg})))
                     {}
                     (:pending corr))]
    (assoc state
           :peer-rpc-correlate corr
           :peer-rpc-generation (:generation corr)
           :peer-rpc-session-generation (or (:peer-generations corr) {})
           :peer-rpc-pending legacy-pend)))

(def peer-rpc-correlate-ops
  "Canonical pure `bitecho.rpc.correlate` operations map shared across hubs."
  {:ensure-fn ensure-peer-rpc-correlate
   :sync-fn sync-peer-rpc-correlate-view
   :transition-fn rpc-correlate/transition
   :peer-gen-fn rpc-correlate/peer-generation})

(defn bump-peer-rpc-generation
  "BIP-059 S0/S4a-2 (Rule 4 / Axiom L1): Advances the peer-RPC client correlation generation fence
   via `bitecho.rpc.correlate/bump-generation`."
  ([state]
   (let [corr (ensure-peer-rpc-correlate state)
         [corr' _] (rpc-correlate/bump-generation corr)]
     (sync-peer-rpc-correlate-view state corr')))
  ([state session-id]
   (let [corr (ensure-peer-rpc-correlate state)
         [corr' fx] (rpc-correlate/bump-generation corr session-id)
         aborted-n (count (filter #(= :rpc-pending-aborted-by-reset (:code %)) fx))
         st1 (sync-peer-rpc-correlate-view state corr')]
     (if (pos? aborted-n)
       (bump-diag st1 :peer-rpc-session-closed aborted-n)
       st1))))

(defn check-dac-spend-authorization
  "Checks whether the current state's DAC permits spending `amount` in `required-scopes`."
  [state amount required-scopes]
  (if-let [dac (:dac state)]
    (let [curr-epoch (effective-chain-epoch state)
          dac-res (data/verify-dac dac {:expected-agent-pubkey (:pubkey state)
                                        :current-epoch curr-epoch
                                        :revocation-ids (grant/revocation-ids-for state :grants)
                                        :required-scope required-scopes})]
      (if-not (:ok? dac-res)
        (let [err (:error dac-res)]
          {:ok? false :error (if (= err "dac-scope-not-permitted") "dac-scope-denied" err)})
        (let [dac-id (:dac-id (:dac dac-res))
              max-spend (long (or (:max-spend-per-epoch (:dac dac-res)) (:max-spend-per-epoch dac) 0))
              dac-spend-map (if (map? (:dac-spend state)) (:dac-spend state) {})
              current-record (get dac-spend-map dac-id)
              current-spent (if (and (map? current-record) (= (:epoch current-record) curr-epoch))
                              (schema/long0 (:spent current-record)) 0)
              new-spent (+ current-spent (long amount))]
          (if (> new-spent max-spend)
            {:ok? false :error "dac-max-spend-exceeded"}
            {:ok? true :new-dac-spend (assoc dac-spend-map dac-id {:epoch curr-epoch :spent new-spent})}))))
    {:ok? true :new-dac-spend (:dac-spend state)}))

(defn keystore-locked-result
  "Fail-closed result with counted `:diagnose` effect when a signing verb is invoked with `nil` private key bytes."
  [state verb]
  (let [raw-tier (or (:keystore-security-tier state) :keystore-locked)
        tier (cond (keyword? raw-tier) raw-tier
                   (schema/non-blank-str? raw-tier) (keyword (str/trim raw-tier))
                   :else :keystore-locked)
        hint (case tier
               :ephemeral-readonly-orphaned
               "Read-only ephemeral browser identity after refresh: private key is not in memory. Call recoverFromWebCrypto() if a WebCrypto key was persisted, or create/unlock a hardware-backed identity before funding."
               :webcrypto-non-extractable
               "Non-extractable WebCrypto key is active for async auth/reads, but synchronous signing verbs require a wrapped WebCrypto keystore or hardware YubiKey unlock."
               :webauthn-locked
               "Hardware-backed keystore is locked. Tap your YubiKey/WebAuthn authenticator (recoverFromYubiKey) to unlock signing."
               "Private signing key is unavailable or locked. Unlock keystore before invoking signing verbs.")]
    (hub-ok (bump-diag state :keystore-locked-write-rejected)
            {"ok" false "error" "keystore-locked" "verb" (str verb)
             "keystore_security_tier" (name tier) "hint" hint}
            [{:fx/type :fx/diagnose :code :keystore-locked-write-rejected
              :reason :keystore-locked-write-rejected :keystore-security-tier tier :verb (str verb)}])))

(defn attach-event-principal-proof
  "BIP-081 W3 (CC-7.1): Attaches a deferred `:fx/crypto` `:sign-mldsa65` (`:context :tx`)
   intent to an unsigned event map — zero raw PQC private keys in `hub/*`."
  [event-map opts]
  (let [unsigned-ev (reduce-kv assoc (sorted-map)
                               (fressian/strip-untrusted-crypto-tags
                                (dissoc event-map :sender :sender-pubkey-bytes :rng
                                        :signature :principal-proof "principal_proof"
                                        :protocol-version :dac
                                        :envelope-version "envelope-version" "envelope_version")))
        deferred (assoc event-map
                        :crypto-effect (cond-> {:fx/type :fx/crypto
                                                :op :sign
                                                :alg :mldsa65
                                                :mode :mldsa65
                                                :context :tx
                                                :signature-field :principal-proof
                                                :envelope event-map
                                                :payload (fressian/encode-canonical unsigned-ev)}
                                         (:principal-id opts) (assoc :principal-id (:principal-id opts))
                                         (:mldsa65-pk-hex opts) (assoc :mldsa65-pk-hex (:mldsa65-pk-hex opts))))]
    (if (and (map? opts) (not (true? (:defer-crypto? opts))))
      (env2/fulfill-deferred-value nil deferred opts)
      deferred)))
