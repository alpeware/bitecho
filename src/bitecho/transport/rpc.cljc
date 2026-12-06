(ns bitecho.transport.rpc
  "BIP-039 Wave C (Pillar 1): Pure Sans-IO `.cljc` Transport-Agnostic RPC Framing,
   MTU Enforcement, Tier 2 Payment Parity & Generation-Tagged Correlation Reducer.

   Rules enforced:
   - Rule 2 (Pure Sans-IO): Zero network I/O, zero wall-clock reads, zero mutable state.
   - Rule 4 (Single Authority): Client in-flight correlation is a single generation-tagged
     map updated exclusively by `(reduce-rpc-client state event) -> [new-state effects]`.
   - Rule 5 (Zero Silent Failures): Every invalid frame, MTU violation, missing voucher,
     stale-generation response, unknown req-id, timeout, or transport reset emits a
     counted `:diagnose` effect."
  (:require [clojure.string :as str]))

;; =============================================================================
;; 1. Canonical RPC Operations, MTU Bound & Tier-2 Payment Policy
;; =============================================================================

(def supported-rpc-ops
  "Exact 13 canonical RPC ops per consented BIP-039 Draft 2 rev 2 §2 Pillar 1."
  #{:relay-send
    :relay-poll
    :relay-ack
    :chain-state
    :blob-put
    :blob-get-chunk
    :pointer-put
    :pointer-get
    :pointer-list
    :directory-register
    :directory-lookup
    :datalog-query
    :capability-invoke})

(def ^:const max-blob-chunk-bytes
  "BIP-022 WebRTC/UDP DataChannel MTU-safe chunk bound (192 KiB)."
  196608)

(def ^:const legacy-http-sunset-releases
  "Hard 1-release sunset for transitional legacy HTTP compatibility routes
   (`/relay/v1/*`, `/artifact/v1/*`, `/directory/v1/*`)."
  1)

(def paid-read-rpc-ops
  "RPC ops subject to Tier 2 `:voucher` / Spend-DAC verification once paid reads engage."
  #{:blob-get-chunk
    :datalog-query
    :capability-invoke})

(def tier-1-core-protocol-legacy-prefixes
  "Day-1 Tier 1 core-protocol allowlist for transitional legacy HTTP routes
   (never serves arbitrary Tier 2 blobs unauthenticated when paid reads engage)."
  ["/relay/v1/"
   "/directory/v1/"
   "/artifact/v1/pointer"
   "/artifact/v1/list"])

(defn- hex64?
  [s]
  (boolean (and (string? s)
                (= 64 (count s))
                (re-matches #"[0-9a-fA-F]{64}" s))))

;; =============================================================================
;; 2. Uniform `:rpc-req` / `:rpc-res` Frame Constructors & Validators
;; =============================================================================

(defn make-rpc-req
  "Constructs a canonical `:rpc-req` frame."
  ([req-id op payload]
   (make-rpc-req req-id op payload nil))
  ([req-id op payload voucher]
   (cond-> {:type :rpc-req
            :req-id (str req-id)
            :op op
            :payload (or payload {})}
     (some? voucher) (assoc :voucher voucher))))

(defn make-rpc-res
  "Constructs a canonical `:rpc-res` frame."
  ([req-id ok? data]
   (make-rpc-res req-id ok? data nil))
  ([req-id ok? data error]
   {:type :rpc-res
    :req-id (str req-id)
    :ok? (boolean ok?)
    :data (or data {})
    :error error}))

(defn- fail-diagnose
  [error extra]
  (let [diag (merge {:effect :diagnose :type :diagnose :reason error} extra)]
    {:ok? false
     :error error
     :diagnose diag}))

(defn validate-rpc-req
  "Validates a `:rpc-req` frame including op membership and BIP-022 192 KiB
   `:blob-get-chunk` MTU bounds. Fails closed with counted `:diagnose`."
  [req]
  (cond
    (not (map? req))
    (fail-diagnose :invalid-rpc-frame {:detail "not-a-map"})

    (not= :rpc-req (:type req))
    (fail-diagnose :invalid-rpc-frame {:detail "expected-type-rpc-req" :got (:type req)})

    (or (not (string? (:req-id req))) (str/blank? (:req-id req)))
    (fail-diagnose :missing-rpc-req-id {})

    (not (contains? supported-rpc-ops (:op req)))
    (fail-diagnose :unsupported-rpc-op {:op (:op req)})

    (not (map? (:payload req)))
    (fail-diagnose :invalid-rpc-payload {:op (:op req)})

    (= :blob-get-chunk (:op req))
    (let [{:keys [cid offset length]} (:payload req)]
      (cond
        (not (hex64? cid))
        (fail-diagnose :invalid-chunk-cid {:cid cid})

        (or (not (integer? offset)) (neg? (long offset)))
        (fail-diagnose :invalid-chunk-range {:offset offset :length length})

        (or (not (integer? length)) (<= (long length) 0))
        (fail-diagnose :invalid-chunk-range {:offset offset :length length})

        (> (long length) max-blob-chunk-bytes)
        (fail-diagnose :chunk-length-exceeds-mtu
                       {:length (long length) :max-bytes max-blob-chunk-bytes})

        :else
        {:ok? true :req req}))

    :else
    {:ok? true :req req}))

(defn validate-rpc-res
  "Validates a `:rpc-res` frame."
  [res]
  (cond
    (not (map? res))
    (fail-diagnose :invalid-rpc-response {:detail "not-a-map"})

    (not= :rpc-res (:type res))
    (fail-diagnose :invalid-rpc-response {:detail "expected-type-rpc-res" :got (:type res)})

    (or (not (string? (:req-id res))) (str/blank? (:req-id res)))
    (fail-diagnose :missing-rpc-req-id {})

    (not (boolean? (:ok? res)))
    (fail-diagnose :invalid-rpc-response {:detail "missing-ok-bool"})

    :else
    {:ok? true :res res}))

;; =============================================================================
;; 2b. Canonical JSON Wire Serialization / Deserialization (H2.3)
;; =============================================================================

(defn- kw->wire-key
  "Preserves keyword namespaces (e.g. `:pointer/seq` -> `\"pointer_seq\"`) and
   normalizes kebab-case to snake_case for cross-runtime JSON fidelity."
  [k]
  (let [raw (cond
              (keyword? k) (if-let [ns-s (namespace k)]
                             (str ns-s "_" (name k))
                             (name k))
              :else (str k))]
    (-> raw
        (str/replace #"-" "_")
        (str/replace #"\?$" ""))))

(defn- normalize-json-value
  [v]
  (cond
    (keyword? v) (if-let [ns-s (namespace v)]
                   (str ns-s "/" (name v))
                   (name v))
    (symbol? v) (str v)
    (map? v) (into {} (map (fn [[k val]] [(kw->wire-key k) (normalize-json-value val)]) v))
    (set? v) (mapv normalize-json-value v)
    (sequential? v) (mapv normalize-json-value v)
    :else v))

(defn rpc-res->json-map
  "Converts an internal `:rpc-res` frame to canonical snake_case JSON wire shape
   (`{\"type\" \"rpc-res\", \"req_id\" ..., \"ok\" bool, \"data\" ..., \"error\" ...}`),
   preserving namespaced keys like `:pointer/seq` -> `\"pointer_seq\"`."
  [res]
  (cond-> {"type" "rpc-res"
           "req_id" (str (or (:req-id res) ""))
           "ok" (boolean (:ok? res))
           "data" (normalize-json-value (or (:data res) {}))
           "error" (when-let [e (:error res)]
                     (if (keyword? e) (name e) (str e)))}
    (:diagnose res) (assoc "diagnose" (normalize-json-value (:diagnose res)))))

(defn- json-key->kw
  "Normalizes a JSON string or keyword key (snake_case or kebab-case) to a kebab-case keyword."
  [k]
  (cond
    (keyword? k) k
    (string? k) (keyword (str/replace k #"_" "-"))
    :else (keyword (str k))))

(defn- keywordize-json-keys
  "Recursively keywordizes string-keyed JSON maps into kebab-case keyword maps so
   `validate-rpc-req`, `enforce-rpc-voucher-policy`, and all 13 RPC handlers see
   identical keyword keys across `:wire` (Fressian) and `:http` (`JSON.parse`)."
  [v]
  (cond
    (map? v) (into {} (map (fn [[k val]] [(json-key->kw k) (keywordize-json-keys val)]) v))
    (sequential? v) (mapv keywordize-json-keys v)
    :else v))

(defn json-map->rpc-req
  "Normalizes a JSON-decoded map (string or keyword keys) into a canonical `:rpc-req` frame,
   recursively keywordizing `:payload` and `:voucher` maps (BIP-039 Wave C H1)."
  [raw]
  (when (map? raw)
    (let [get-any (fn [& ks] (some #(get raw %) ks))
          raw-op (get-any :op "op")
          op-kw (cond
                  (keyword? raw-op) raw-op
                  (and (string? raw-op) (not (str/blank? raw-op))) (keyword (str/replace raw-op #"_" "-"))
                  :else nil)
          req-id (get-any :req-id :req_id "req_id" "req-id")
          raw-payload (or (get-any :payload "payload") {})
          payload (if (map? raw-payload) (keywordize-json-keys raw-payload) raw-payload)
          raw-voucher (get-any :voucher "voucher")
          voucher (if (map? raw-voucher) (keywordize-json-keys raw-voucher) raw-voucher)]
      (cond-> {:type :rpc-req
               :req-id (if (some? req-id) (str req-id) "")
               :op op-kw
               :payload payload}
        (some? voucher) (assoc :voucher voucher)))))

(defn json-map->rpc-res
  "Normalizes a JSON-decoded map (string or keyword keys) into a canonical `:rpc-res` frame,
   recursively keywordizing `:data`, and validates it via `validate-rpc-res`."
  [raw]
  (if-not (map? raw)
    (fail-diagnose :invalid-rpc-response {:detail "not-a-map"})
    (let [get-any (fn [& ks]
                    (some (fn [k] (when (contains? raw k) (get raw k))) ks))
          req-id (get-any :req-id :req_id "req_id" "req-id")
          ok-val (get-any :ok? :ok "ok" "ok?")
          raw-data (or (get-any :data "data") {})
          data (if (map? raw-data) (keywordize-json-keys raw-data) raw-data)
          err-raw (get-any :error "error")
          err-kw (cond
                   (nil? err-raw) nil
                   (keyword? err-raw) err-raw
                   (and (string? err-raw) (not (str/blank? err-raw))) (keyword err-raw)
                   :else :rpc-error)
          res (make-rpc-res (or req-id "") (boolean ok-val) data err-kw)]
      (validate-rpc-res res))))

;; =============================================================================
;; 3. Tier 2 `:voucher` Payment Parity & Day-1 Tier 1 Legacy HTTP Allowlist
;; =============================================================================

(defn valid-rpc-voucher?
  "Pure validator for Tier 2 `:voucher` / Spend-DAC payment proofs attached to `:rpc-req`."
  [voucher]
  (boolean
   (and (map? voucher)
        (let [amt (or (:amount voucher) (get voucher "amount"))
              sig (or (:sig voucher) (get voucher "sig") (:signature voucher) (get voucher "signature"))]
          (and (integer? amt)
               (pos? (long amt))
               (string? sig)
               (not (str/blank? sig)))))))

(defn enforce-rpc-voucher-policy
  "Enforces identical Tier 2 `:voucher` payment verification across `:wire` (UDP/DataChannel)
   and `:http` (`POST /rpc/v1`). Output is transport-invariant by construction."
  [_transport req {:keys [paid-reads-enabled?]}]
  (let [op (:op req)]
    (if (and (true? paid-reads-enabled?)
             (contains? paid-read-rpc-ops op))
      (if (valid-rpc-voucher? (:voucher req))
        {:ok? true :charged? true :op op}
        (fail-diagnose :voucher-required {:op op}))
      {:ok? true :charged? false :op op})))

(defn tier-1-legacy-http-allowed?
  "Day-1 Tier 1 core-protocol allowlist check for transitional legacy HTTP routes.
   When `:paid-reads-enabled?` is true, `/artifact/v1/blob/*` (Tier 2 paid blobs) is
   rejected fail-closed so legacy HTTP can never bypass `POST /rpc/v1` `:voucher` checks."
  [path {:keys [paid-reads-enabled?]}]
  (let [p (str (or path ""))]
    (if (true? paid-reads-enabled?)
      (boolean (some #(str/starts-with? p %) tier-1-core-protocol-legacy-prefixes))
      true)))

;; =============================================================================
;; 4. Pluggable Transport Route Selector (Zero HTTP Sockets When Wire Open)
;; =============================================================================

(defn select-transport-route
  "Pure pluggable transport selector:
   - Prefers `:wire` (UDP/DataChannel) with `:http-sockets-opened 0` whenever `:wire-open?`
     is true and `:relay-only?` is false.
   - Falls back to `:http` (`POST /rpc/v1`) when wire is unavailable or `:relay-only?` is true.
   - Fails closed with `:no-transport-available` + `:diagnose` when neither is available."
  [{:keys [wire-open? http-url relay-only?]}]
  (cond
    (and (true? wire-open?) (not (true? relay-only?)))
    {:route :wire
     :http-sockets-opened 0}

    (and (string? http-url) (not (str/blank? http-url)))
    {:route :http
     :endpoint (str (str/replace http-url #"/+$" "") "/rpc/v1")
     :http-sockets-opened 1
     :legacy-sunset-releases legacy-http-sunset-releases}

    :else
    {:route :none
     :http-sockets-opened 0
     :error :no-transport-available
     :diagnose {:effect :diagnose
                :type :diagnose
                :reason :no-transport-available}}))

;; =============================================================================
;; 5. Single-Authority Generation-Tagged RPC Client Correlation Reducer (Rule 4)
;; =============================================================================

(defn init-rpc-client-state
  "Initializes the single-authority generation-tagged RPC client correlation state."
  []
  {:generation 1
   :pending {}
   :diagnostics {:sent 0
                 :completed 0
                 :timed-out 0
                 :reset-failed 0
                 :stale-ignored 0
                 :duplicate-req-id 0
                 :dropped 0
                 :wire-routed 0
                 :http-routed 0}})

(defn reduce-rpc-client
  "Pure `(reduce-rpc-client state event) -> [new-state effects]` reducer for in-flight RPC
   request correlation. Enforces generation monotonicity, duplicate req-id rejection,
   timeout eviction, transport-reset fail-loud cleanup, and zero silent drops (Rules 4 & 5)."
  [state event]
  (let [st (or state (init-rpc-client-state))
        cur-gen (long (or (:generation st) 1))]
    (case (:type event)
      :send-req
      (let [{:keys [req-id op route now-ms timeout-ms]} event
            rid (str req-id)]
        (if (contains? (:pending st) rid)
          [(update-in st [:diagnostics :duplicate-req-id] (fnil inc 0))
           [{:effect :diagnose
             :type :diagnose
             :reason :duplicate-rpc-req-id
             :req-id rid
             :op op}]]
          (let [now (long (or now-ms 0))
                tout (long (or timeout-ms 15000))
                route-key (if (= route :http) :http-routed :wire-routed)
                st' (-> st
                        (assoc-in [:pending rid] {:req-id rid
                                                  :op op
                                                  :route (or route :wire)
                                                  :gen cur-gen
                                                  :sent-ms now
                                                  :deadline-ms (+ now tout)})
                        (update-in [:diagnostics :sent] (fnil inc 0))
                        (update-in [:diagnostics route-key] (fnil inc 0)))]
            [st' [{:effect :transmit-rpc
                   :route (or route :wire)
                   :gen cur-gen
                   :req-id rid
                   :op op}]])))

      :recv-res
      (let [raw-gen (:gen event)
            res (:res event)
            rid (str (:req-id res))]
        (cond
          (nil? raw-gen)
          [(update-in st [:diagnostics :dropped] (fnil inc 0))
           [{:effect :diagnose
             :type :diagnose
             :reason :missing-rpc-gen
             :req-id rid}]]

          (< (long raw-gen) cur-gen)
          [(update-in st [:diagnostics :stale-ignored] (fnil inc 0))
           [{:effect :diagnose
             :type :diagnose
             :reason :stale-rpc-response
             :req-id rid
             :event-gen (long raw-gen)
             :current-gen cur-gen}]]

          (not (contains? (:pending st) rid))
          [(update-in st [:diagnostics :dropped] (fnil inc 0))
           [{:effect :diagnose
             :type :diagnose
             :reason :unknown-rpc-req-id
             :req-id rid
             :gen (long raw-gen)}]]

          :else
          (let [entry (get-in st [:pending rid])
                st' (-> st
                        (update :pending dissoc rid)
                        (update-in [:diagnostics :completed] (fnil inc 0)))]
            [st' [{:effect :complete-rpc
                   :req-id rid
                   :op (:op entry)
                   :gen cur-gen
                   :res res}]])))

      :tick-timeout
      (let [now (long (or (:now-ms event) 0))
            expired (filter (fn [[_ v]] (>= now (long (:deadline-ms v)))) (:pending st))]
        (if (empty? expired)
          [st []]
          (let [expired-ids (mapv first expired)
                st' (-> (reduce (fn [s rid] (update s :pending dissoc rid)) st expired-ids)
                        (update-in [:diagnostics :timed-out] (fnil + 0) (count expired-ids)))
                effs (vec (mapcat (fn [[rid entry]]
                                    [{:effect :complete-rpc
                                      :req-id rid
                                      :op (:op entry)
                                      :gen (:gen entry)
                                      :res (make-rpc-res rid false {} :rpc-timeout)}
                                     {:effect :diagnose
                                      :type :diagnose
                                      :reason :rpc-timeout
                                      :req-id rid
                                      :op (:op entry)}])
                                  expired))]
            [st' effs])))

      :transport-reset
      (let [reason (or (:reason event) :transport-reset)
            pending-entries (vec (:pending st))
            next-gen (inc cur-gen)
            st' (-> st
                    (assoc :generation next-gen :pending {})
                    (update-in [:diagnostics :reset-failed] (fnil + 0) (count pending-entries)))
            effs (vec (mapcat (fn [[rid entry]]
                                [{:effect :complete-rpc
                                  :req-id rid
                                  :op (:op entry)
                                  :gen cur-gen
                                  :res (make-rpc-res rid false {} reason)}
                                 {:effect :diagnose
                                  :type :diagnose
                                  :reason :rpc-transport-reset
                                  :req-id rid
                                  :op (:op entry)
                                  :old-gen cur-gen
                                  :new-gen next-gen}])
                              pending-entries))]
        [st' effs])

      [(update-in st [:diagnostics :dropped] (fnil inc 0))
       [{:effect :diagnose
         :type :diagnose
         :reason :unknown-rpc-client-event
         :event-type (:type event)}]])))

;; =============================================================================
;; 6. Unified Server-Side RPC Dispatcher (Identical Across `:wire` & `:http`)
;; =============================================================================

(defn dispatch-rpc-request
  "Pure unified server-side RPC dispatcher invoked identically by UDP/DataChannel wire
   listeners (`:wire`) and HTTP `POST /rpc/v1` (`:http`).
   Runs `validate-rpc-req`, `enforce-rpc-voucher-policy`, and dispatches to `(:handlers ctx)`."
  [transport req ctx]
  (let [v (validate-rpc-req req)]
    (if-not (:ok? v)
      (assoc (make-rpc-res (or (:req-id req) "") false {} (:error v))
             :diagnose (:diagnose v))
      (let [vp (enforce-rpc-voucher-policy transport req ctx)]
        (if-not (:ok? vp)
          (assoc (make-rpc-res (:req-id req) false {} (:error vp))
                 :diagnose (:diagnose vp))
          (let [op (:op req)
                handler (get-in ctx [:handlers op])]
            (if-not (fn? handler)
              (assoc (make-rpc-res (:req-id req) false {} :rpc-handler-not-configured)
                     :diagnose {:effect :diagnose
                                :type :diagnose
                                :reason :rpc-handler-not-configured
                                :op op})
              (let [hres (handler (:payload req))]
                (if (:ok? hres)
                  (make-rpc-res (:req-id req) true (:data hres) nil)
                  (make-rpc-res (:req-id req) false (or (:data hres) {}) (or (:error hres) :rpc-handler-failed)))))))))))
