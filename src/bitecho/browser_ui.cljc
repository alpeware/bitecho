(ns bitecho.browser-ui
  "BIP-081 W7: Pure Sans-IO browser UI projection, view-spec, and response formatting layer.
   Zero atoms, zero host interop (`js/*`), zero `bitecho.shell.*` requires — portable across
   JVM and ClojureScript for direct generative `clojure.test.check` verification."
  (:require [bitecho.crypto.key-provider :as kp]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.tracker :as tracker]
            [bitecho.index.tracker-dashboard :as tracker-dashboard]
            [bitecho.primitive.pointer :as data]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]))

(defn kw-or-str->name
  "Normalizes keyword/symbol/string to string name or `default-str`."
  [v default-str]
  (if (or (keyword? v) (symbol? v) (string? v)) (name v) default-str))

(defn- project-keys
  [src base pairs xform]
  (reduce (fn [m [sk dk]] (if-some [v (xform (get src sk))] (assoc m dk v) m)) base (partition 2 pairs)))

(defn format-recent-events
  "Projects normalized browser connection diagnostic events into camelCase UI view maps."
  [events]
  (mapv (fn [e]
          (project-keys e {:seq (:seq e) :peerId (:peer-id e) :kind (kw-or-str->name (:kind e) "unknown")
                           :generation (schema/long0 (:generation e)) :phase (kw-or-str->name (:phase e) "idle") :reason (:reason e)}
                        [:ice-state :iceState :connection-state :connectionState :event-gen :eventGen :timestamp-ms :timestampMs] identity))
        (or events [])))

(defn format-peer-diagnostics
  "Projects per-peer mesh diagnostic map into camelCase UI view maps."
  [peer-map]
  (into {}
        (map (fn [[pid p]]
               [pid (project-keys p {:peerId pid :phase (kw-or-str->name (:phase p) "idle") :lastError (:last-error p)
                                     :lastIceState (:last-ice-state p) :lastConnectionState (:last-connection-state p)
                                     :recentEvents (format-recent-events (:recent-events p))}
                                  [:generation :generation :dropped :dropped :ignored-stale :ignoredStale
                                   :unsupported-format-dropped :unsupportedFormatDropped
                                   :background-throttled-events :backgroundThrottledEvents
                                   :ice-disconnects :iceDisconnects :ice-reconnects :iceReconnects
                                   :close-count :closeCount :dial-failures :dialFailures] schema/long0)]))
        (or peer-map {})))

(defn project-peers-status-view
  "Pure `state -> view-spec` projection for `BitechoLightNode.getPeersStatus()`."
  [summary p2p-peers]
  (reduce (fn [m [sk dk]] (assoc m dk (get summary sk)))
          {:ok true :peers (format-peer-diagnostics (:peers summary))
           :p2pPeers p2p-peers :recentEvents (format-recent-events (:recent-events summary))}
          (partition 2 [:total-peers :totalPeers :open-peers :openPeers :dialing-peers :dialingPeers
                        :closed-peers :closedPeers :degraded? :degraded :last-error :lastError
                        :ice-disconnects :iceDisconnects :ice-reconnects :iceReconnects
                        :close-count :closeCount :dial-failures :dialFailures])))

(defn project-sign-async-result
  "Pure formatter projecting a `kp/sign-async` outcome or signature bytes into wire map."
  ([provider sig-or-err] (project-sign-async-result provider sig-or-err nil))
  ([provider sig-or-err extra]
   (if (and (map? sig-or-err) (false? (:ok? sig-or-err)))
     {"ok" false "error" (name (or (:error sig-or-err) :sign-failed))}
     (merge {"ok" true
             "pubkey" (kp/public-key provider)
             "keystore_security_tier" (name (kp/security-tier provider))
             "signature_hex" (fressian/bytes->hex sig-or-err)}
            extra))))

(defn redact-for-ui
  "Recursively redacts keys matching `forbidden-key?` before exposing state to browser UI/JS."
  [forbidden-key? x]
  (let [go #(redact-for-ui forbidden-key? %)]
    (cond
      (map? x) (into (empty x) (keep (fn [[k v]] (when-not (forbidden-key? k) [k (go v)]))) x)
      (or (vector? x) (seq? x)) (mapv go x)
      (set? x) (into #{} (map go) x)
      :else x)))

(defn normalize-ed25519-spki-hex
  "Normalizes an Ed25519 public key hex string to canonical lowercase 88-hex SPKI DER format."
  [pk]
  (when (schema/non-blank-str? pk)
    (let [s (schema/lower-trim pk)]
      (cond
        (and (= 64 (count s)) (re-matches #"[0-9a-f]{64}" s))
        (str principal/ed25519-spki-prefix-hex s)

        (and (= 88 (count s)) (str/starts-with? s principal/ed25519-spki-prefix-hex)
             (re-matches #"[0-9a-f]{88}" s))
        s

        :else nil))))

(defn resolve-best-open-session-id
  "Resolves the newest usable 'open' session-id (with `:tx-key` present) for `target-pub`."
  [sessions target-pub explicit-sid]
  (cond
    (and (string? explicit-sid) (contains? sessions explicit-sid)) explicit-sid
    (and (string? target-pub) (contains? sessions target-pub)) target-pub
    :else
    (->> sessions
         (filter (fn [[_sid s]]
                   (and (= (:peer s) target-pub)
                        (= (:state s) "open")
                        (some? (:tx-key s)))))
         (sort-by (fn [[sid s]]
                    [(schema/long0 (:epoch s))
                     (schema/long0 (:tx-seq s))
                     (str sid)]))
         last
         first)))

(defn safe-same-origin-script-src
  "Validates a relative same-origin script path, falling back to `/app/bitecho-sci.js`."
  [raw-src]
  (let [cand (or (some-> raw-src str str/trim not-empty) "/app/bitecho-sci.js")]
    (if (and (str/starts-with? cand "/")
             (not (str/starts-with? cand "//"))
             (not (re-find #"[\\\s\u0000-\u001f\u007f]" cand)))
      cand
      "/app/bitecho-sci.js")))

(defn parse-browser-kem-seq
  "Parses a positive integer KEM rotation sequence number or returns `:invalid`."
  [raw]
  (when (some? raw)
    (let [parsed (cond
                   (integer? raw) (long raw)
                   (and (string? raw) (re-matches #"[0-9]+" (str/trim raw)))
                   (platform/parse-long (str/trim raw))
                   :else nil)]
      (if (and (some? parsed) (pos? parsed)) parsed :invalid))))

(defn- statusz-cause->str
  [cause]
  (cond
    (keyword? cause) (name cause)
    (schema/non-blank-str? cause) (str/trim cause)
    :else "wire-rpc-failed"))

(defn format-statusz-result
  "Pure Sans-IO formatter for `query-statusz!` results across wire, explicit HTTP,
   and HTTP-fallback outcomes."
  [payload transport diag]
  (let [base (if (map? payload) payload {})
        ok-val (if (contains? base :ok) (boolean (:ok base)) true)
        tr-str (if (keyword? transport) (name transport) (str transport))]
    (if (map? diag)
      (cond-> (assoc base
                     :ok ok-val
                     :transport tr-str
                     :fallback true
                     :fallback_cause (statusz-cause->str (:cause diag)))
        (some? (:target-peer-id diag))
        (assoc :target_peer_id (str (:target-peer-id diag))))
      (assoc base :ok ok-val :transport tr-str :fallback false))))

(defn format-statusz-node-entry
  "Normalizes a raw CLJ/JS `query-statusz!` response map into a canonical CLI statusz entry."
  [peer rj]
  (let [ok? (true? (get rj "ok"))
        cause (get rj "fallback_cause")]
    (cond-> {:ok ok?
             :peer peer
             :transport (get rj "transport")
             :fallback (boolean (get rj "fallback"))}
      (some? cause) (assoc :fallback_cause cause)
      ok? (assoc :statusz rj)
      (not ok?) (assoc :error (or (get rj "error") "statusz-failed")))))

(defn storage-rpc-error->http-status
  "Canonical fail-closed HTTP status mapper for Storage RPC errors."
  [rpc-res]
  (let [eff-rpc-err (schema/kget rpc-res :rpc-error :error)]
    (or (:status rpc-res)
        (case eff-rpc-err
          :rate-limited 429
          :storage-rpc-async-sign-failed 401
          402))))

(defn format-backup-restore-payment-error
  "Builds canonical fail-closed wire payload for a `402`/rate-limit/async-sign-refused backup restore RPC."
  [rpc-res]
  (let [eff-rpc-err (schema/kget rpc-res :rpc-error :error)
        st-code (storage-rpc-error->http-status rpc-res)]
    {:status st-code
     :error-name (when eff-rpc-err (name eff-rpc-err))
     :wire (cond-> {"ok" false "error" "backup-blob-fetch-failed" "status" st-code}
             eff-rpc-err (assoc "rpc_error" (name eff-rpc-err)))}))

(defn format-backup-put-success
  "Builds canonical wire payload for a succeeded backup put."
  [next-seq packed transport]
  (cond-> {"ok" true "seq" next-seq "cid" (:cid packed) "path" (:path packed)}
    transport (assoc "transport" (name transport))))

(defn format-backup-restore-success
  "Builds canonical wire payload for a succeeded backup restore."
  [unpacked merged]
  {"ok" true "restored" true "seq" (:seq unpacked)
   "cid" (:cid unpacked) "path" (:path unpacked) "summary" (:summary merged)})

(defn format-backup-put-payment-error
  "Pure formatter for fail-closed browser backup PUT Storage-RPC payment/enforce errors."
  [rpc-res status]
  (let [stage (or (:stage rpc-res) :storage-rpc)
        eff-rpc-err (schema/kget rpc-res :rpc-error :error)
        err (errors/canonical-error :storage-publish-failed {:stage (name stage) :status status})]
    {:diag-detail {:stage stage :status status :error (when eff-rpc-err (name eff-rpc-err))}
     :wire (cond-> (errors/canonical-error->wire err)
             eff-rpc-err (assoc "rpc_error" (name eff-rpc-err)))}))

(defn format-app-grant-modal-body
  "Pure modal permission prompt text formatter."
  [{:keys [app-origin cid authority scope tool cmd op peer paid-summary]}]
  (str "App Origin: " app-origin "\nAuthor: " authority "\nVerified CID: " cid "\nScope: " (name scope)
       "\nTool: " tool (when (schema/non-blank-str? cmd) (str " / " cmd))
       (when (schema/non-blank-str? op) (str " (" op ")"))
       (when (schema/non-blank-str? peer) (str "\nTarget Peer: " peer))
       (when (and (= :paid-mutation scope) (map? paid-summary))
         (apply str (for [[lbl k d] [["\nService ID: " :service-id "unknown"] ["\nOp: " :op op]
                                     ["\nMax Price (ECH): " :max-price-ech "unspecified"]
                                     ["\nSettlement Mode: " :settlement-mode "unspecified"]
                                     ["\nRecipient Principal: " :recipient-principal "unspecified"]
                                     ["\nEscrow Cap (ECH): " :escrow-cap-ech "unspecified"]]]
                      (str lbl (or (get paid-summary k) d)))))))

(defn format-http-fallback-error
  "Formats a non-OK raw HTTP artifact fallback error preserving any parsed JSON `\"error\"` string."
  [status body-text]
  (let [base (str "http-" status)
        tok (when (schema/non-blank-str? body-text)
              (second (re-find #"\"error\"\s*:\s*\"([^\"\\]+)\"" body-text)))]
    (if (schema/non-blank-str? tok) (str base ":" (str/trim tok)) base)))

(defn format-chunked-artifact-emit-result
  "Pure formatter mapping `:chunked-artifact-complete` or `:chunked-artifact-failed` effects."
  [eff st pool assembled-bytes]
  (let [base {"manifestCid" (:manifest-cid st) "diagnostics" (:diagnostics st) "relayPoolDiagnostics" (:diagnostics pool)}]
    (case (:event eff)
      :chunked-artifact-complete (assoc base "ok" true "totalSha256" (:total-sha256 st) "totalBytes" (:total-bytes st) "bytes" assembled-bytes)
      :chunked-artifact-failed (assoc base "ok" false "error" (name (or (:reason eff) :chunked-artifact-failed)))
      nil)))

(defn format-remote-artifact-fallback-response
  "Pure formatter for verified remote artifact fallback responses."
  [{:keys [target-cid resolved-sub resolved-path ptr-meta blen txt b64 raw-ct
           res-cid chunked? manifest-cid total-sha256 transport]}]
  (let [sig-ok? (boolean (and (map? ptr-meta) (true? (:ok? (data/verify-pointer ptr-meta)))))]
    {:sig-verified? sig-ok?
     :eff-cid (str/lower-case (str (or res-cid target-cid "")))
     :response (reduce (fn [m [k v]] (if (some? v) (assoc m k v) m))
                       {"ok" true "cid" (or res-cid target-cid) "subnet_id" resolved-sub
                        "bytes_length" blen "media_type" (hub-storage/infer-artifact-media-type resolved-path raw-ct)
                        "signature_verified" sig-ok? "remote" true}
                       [["path" resolved-path] ["text" txt] ["bytes_base64" b64]
                        ["authority" (:pointer/authority ptr-meta)] ["seq" (:pointer/seq ptr-meta)]
                        ["chunked" (when (true? chunked?) true)] ["manifest_cid" manifest-cid]
                        ["total_sha256" total-sha256] ["transport" transport]])}))

(defn format-tracker-live-fold-response
  "Pure fold + freshness response formatter for browser `tracker-live-fold`."
  [entries {:keys [now-ms prev-seqs parsed-q]}]
  (let [req-actors (set (keep (fn [[a _]] (let [k (keyword a)] (when-not (tracker/optional-actor-tolerated? k now-ms (some? (get prev-seqs k))) k)))
                              tracker/canonical-actor-paths))
        fold-res (tracker-dashboard/live-fold-pinned-actor-logs
                  entries (cond-> {:now-ms now-ms :prev-seqs prev-seqs} (some? parsed-q) (assoc :query parsed-q)))
        af (:actor-freshness fold-res)
        next-seqs (tracker-dashboard/advance-actor-high-water-seqs prev-seqs af)
        freshness-out (into {}
                            (map (fn [[a f]]
                                   [(name a)
                                    (cond-> {"seq" (:seq f) "cid" (:cid f) "verified" (boolean (:verified? f)) "event_count" (:event-count f)}
                                      (:optional? f) (assoc "optional" true)
                                      (:missing? f) (assoc "missing" true)
                                      (:error f) (assoc "error" (name (:error f))))]))
                            af)]
    {:next-seqs next-seqs
     :changed? (not= next-seqs prev-seqs)
     :response (cond-> {"ok" (boolean (:ok? fold-res))
                        "partial" (< (count (filter (fn [[a f]] (and (contains? req-actors a) (:verified? f))) af)) (count req-actors))
                        "verified_actors" (count (filter :verified? (vals af)))
                        "actor_freshness" freshness-out
                        "diagnostics_count" (count (:diagnostics fold-res))}
                 (:snapshot fold-res) (assoc "text" (pr-str (:snapshot fold-res)))
                 (:query-rows fold-res) (assoc "query_rows" (:query-rows fold-res))
                 (:error fold-res) (assoc "error" (name (:error fold-res))))}))
