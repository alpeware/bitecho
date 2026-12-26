(ns bitecho.browser-cli
  "Pure Sans-IO Browser Light Node Console CLI dispatch, verb parity inventory,
   and parameter normalization core (Rules 1, 2, 5, 6).
   Derives its verb inventory directly from `bitecho.light-node.cli/all-recognized-cli-verbs-set`
   so every Node/JVM light-node CLI verb is available on `window.BitechoLightNode` by construction."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.browser :as browser]
            [clojure.string :as str]))

(def api-version
  "Headless Browser Light Node API contract version (D40.4 v1.0.0 + BIP-017a v1.1.0 additive facade)."
  "1.1.0")

;; =============================================================================
;; 1. Browser Verb Parity Inventory (Rule 6)
;; =============================================================================

(def browser-unsupported-verb-reasons
  "Explicit map of CLI verbs that are genuinely OS-impossible inside a browser tab
   (local TCP daemon socket, OS process/PID management, stdio pipe JSON-RPC).
   Every other verb in `cli/all-recognized-cli-verbs-set` is supported in-browser."
  {"serve"  "OS daemon mode (local TCP control socket & filesystem --state-dir) is not available in a browser tab; the browser light node runs live in-page."
   "mcp"    "MCP stdio JSON-RPC server requires OS stdin/stdout pipes unavailable in a browser tab."})

(def browser-unsupported-verbs
  "Set of CLI verbs explicitly unsupported in the browser runtime."
  (set (keys browser-unsupported-verb-reasons)))

(defn verb->js-method-name
  "Converts a kebab-case CLI verb (e.g. \"p2p-channel-state\") to its canonical
   camelCase JS method name (e.g. \"p2pChannelState\")."
  [verb]
  (let [s (str/lower-case (str/trim (if (keyword? verb) (name verb) (str verb))))
        parts (str/split s #"-")]
    (if (<= (count parts) 1)
      s
      (apply str
             (first parts)
             (map (fn [p]
                    (if (str/blank? p)
                      ""
                      (str (str/upper-case (subs p 0 1)) (subs p 1))))
                  (rest parts))))))

(defn js-method-name->verb
  "Converts a camelCase JS method name or kebab-case string (e.g. \"p2pChannelState\"
   or \"p2p-channel-state\") back to canonical lowercase kebab-case CLI verb."
  [s]
  (let [raw (str/trim (if (keyword? s) (name s) (str s)))]
    (-> raw
        (str/replace #"([a-z0-9])([A-Z])" "$1-$2")
        (str/replace #"([A-Z]+)([A-Z][a-z])" "$1-$2")
        (str/replace #"_" "-")
        str/lower-case)))

(def browser-cli-verb-inventory
  "Complete deterministic inventory of every recognized Node/JVM CLI verb mapped to its
   browser console JS method name, canonical verb, and browser support status (Rule 6)."
  (into (sorted-map)
        (map (fn [verb]
               (let [unsupported? (contains? browser-unsupported-verbs verb)
                     canonical (or (get-in cli/legacy-verb-desugar-table [verb :canonical])
                                   (get-in cli/runner-alias-desugar-table [verb :canonical])
                                   (get-in cli/memento-verb-desugar-table [verb :canonical])
                                   (get-in cli/chunked-artifact-verb-desugar-table [verb :canonical])
                                   (get-in cli/web-release-verb-desugar-table [verb :canonical])
                                   (get-in cli/backup-identity-verb-desugar-table [verb :canonical])
                                   (get-in cli/htlc-verb-desugar-table [verb :canonical])
                                   (when (contains? cli/canonical-cli-verbs-set verb) verb)
                                   verb)]
                 [verb (cond-> {:verb verb
                                :js-method (verb->js-method-name verb)
                                :canonical canonical
                                :support (if unsupported? :unsupported-in-browser :supported)}
                         unsupported?
                         (assoc :reason (get browser-unsupported-verb-reasons verb)))])))
        (sort cli/all-recognized-cli-verbs-set)))

;; =============================================================================
;; 2. Parameter & Invocation Normalization (Rule 2)
;; =============================================================================

(defn normalize-param-key
  "Normalizes camelCase, kebab-case, or snake_case keyword/string parameter keys
   into canonical lowercase snake_case string keys expected by `hub-dispatch/handle-command`."
  [k]
  (let [raw (if (keyword? k) (name k) (str k))
        stripped (if (str/starts-with? raw "--") (subs raw 2) raw)]
    (-> stripped
        (str/replace #"([a-z0-9])([A-Z])" "$1_$2")
        (str/replace #"([A-Z]+)([A-Z][a-z])" "$1_$2")
        (str/replace #"-" "_")
        str/lower-case)))

(defn normalize-params-map
  "Normalizes a flat parameter map so all keys are canonical snake_case strings."
  [params]
  (if (map? params)
    (reduce-kv (fn [acc k v]
                 (if (some? v)
                   (assoc acc (normalize-param-key k) v)
                   acc))
               {}
               params)
    {}))

(defn normalize-cli-invocation
  "Normalizes a browser console invocation `(verb-or-cmd params)` into a validated
   command descriptor.
   - Accepts kebab-case or camelCase verb names (e.g. \"p2p-channel-state\" or \"p2pChannelState\").
   - Rejects browser-unsupported OS daemon verbs with explicit `:unsupported-in-browser` + `:diagnose`.
   - Rejects unknown verbs fail-closed with `:invalid-verb` + `:diagnose`.
   - Desugars canonical verbs via `cli/desugar-cli-cmd-map` so all 12 canonical + 68 legacy + aliases work."
  [verb-or-cmd params]
  (let [raw-verb (cond
                   (keyword? verb-or-cmd) (name verb-or-cmd)
                   (string? verb-or-cmd) verb-or-cmd
                   :else "")
        norm-verb (js-method-name->verb raw-verb)]
    (cond
      (str/blank? norm-verb)
      {:ok? false
       :error :invalid-verb
       :verb norm-verb
       :response {"ok" false
                  "error" "invalid-verb"
                  "verb" norm-verb
                  "supported_verbs" cli/supported-cli-verbs}
       :diagnose {:type :diagnose
                  :kind :invalid-verb
                  :verb norm-verb
                  :reason "empty-verb"}}

      (contains? browser-unsupported-verbs norm-verb)
      (let [reason (get browser-unsupported-verb-reasons norm-verb)]
        {:ok? false
         :unsupported? true
         :error :unsupported-in-browser
         :verb norm-verb
         :response {"ok" false
                    "error" "unsupported-in-browser"
                    "verb" norm-verb
                    "reason" reason}
         :diagnose {:type :diagnose
                    :kind :unsupported-in-browser
                    :verb norm-verb
                    :reason reason}})

      (not (contains? cli/all-recognized-cli-verbs-set norm-verb))
      {:ok? false
       :error :invalid-verb
       :verb norm-verb
       :response {"ok" false
                  "error" "invalid-verb"
                  "verb" norm-verb
                  "supported_verbs" cli/supported-cli-verbs}
       :diagnose {:type :diagnose
                  :kind :invalid-verb
                  :verb norm-verb
                  :reason (str "unknown-verb:" norm-verb)}}

      :else
      (let [norm-params (normalize-params-map params)
            base-cmd (assoc norm-params "cmd" norm-verb)
            legacy? (and (contains? cli/legacy-verb-desugar-table norm-verb)
                         (not (contains? cli/canonical-cli-verbs-set norm-verb)))
            desugared (cond-> (cli/desugar-cli-cmd-map base-cmd)
                        legacy? (assoc "legacy_verb" norm-verb))]
        {:ok? true
         :verb norm-verb
         :js-method (verb->js-method-name norm-verb)
         :cmd-map desugared}))))

;; =============================================================================
;; 3. Pure Help & Verb Dispatch (Rule 2 & Rule 5)
;; =============================================================================

(defn build-browser-help
  "Builds structured help output for `BitechoLightNode.help([verb])`."
  ([] (build-browser-help nil))
  ([verb]
   (if (and (some? verb) (not (str/blank? (str verb))))
     (let [norm-verb (js-method-name->verb (str verb))
           entry (get browser-cli-verb-inventory norm-verb)]
       (if entry
         {"ok" true
          "help" true
          "verb" (:verb entry)
          "js_method" (:js-method entry)
          "canonical" (:canonical entry)
          "support" (name (:support entry))
          "reason" (:reason entry)
          "example" (str "await BitechoLightNode." (:js-method entry) "({})")}
         {"ok" false
          "error" "invalid-verb"
          "verb" norm-verb
          "supported_verbs" cli/supported-cli-verbs}))
     (let [supported (vec (sort (keep (fn [[v e]] (when (= :supported (:support e)) v))
                                      browser-cli-verb-inventory)))
           unsupported (into {} (map (fn [[v e]] [v (:reason e)])
                                     (filter (fn [[_ e]] (= :unsupported-in-browser (:support e)))
                                             browser-cli-verb-inventory)))
           methods (into {} (map (fn [[v e]] [v (:js-method e)]) browser-cli-verb-inventory))]
       {"ok" true
        "help" true
        "runtime" "browser"
        "api_version" api-version
        "usage" ["await BitechoLightNode.getStatus()"
                 "BitechoLightNode.onEvent(fn)"
                 "await BitechoLightNode.listPetnames()"
                 "await BitechoLightNode.setPetname(pubkey, {petname, voiceId, color})"
                 "await BitechoLightNode.listSessions()"
                 "await BitechoLightNode.listSubnets()"
                 "await BitechoLightNode.sendMessage(sessionId, text)"
                 "await BitechoLightNode.sendBroadcast(subnetId, text)"
                 "await BitechoLightNode.getArtifact({cid})"
                 "await BitechoLightNode.getChunkedArtifact(manifestCid, {concurrency, mirrors, onProgress})"
                 "await BitechoLightNode.openChannel(callee)"
                 "await BitechoLightNode.openSession(peer, opts)"
                 "await BitechoLightNode.acceptOffer(offer)"
                 "await BitechoLightNode.approveOffer(offerId, opts)"
                 "await BitechoLightNode.denyOffer(offerId, reason)"
                 "await BitechoLightNode.listPendingOffers()"
                 "await BitechoLightNode.registerYubiKey(opts)"
                 "await BitechoLightNode.recoverYubiKey(opts)"
                 "await BitechoLightNode.saveIdentity()"
                 "await BitechoLightNode.status()"
                 "await BitechoLightNode.p2pChannelState({sessionId, connected})"
                 "await BitechoLightNode.exec(\"petname-list\", {})"
                 "await BitechoLightNode.cli(\"inbox --peek\")"
                 "await BitechoLightNode.peers()"
                 "await BitechoLightNode.verbs()"]
        "verbs" cli/canonical-cli-verbs
        "canonical_verbs" cli/canonical-cli-verbs
        "browser_supported_verbs" supported
        "browser_unsupported_verbs" unsupported
        "js_methods" methods
        "flags" cli/known-command-flags}))))

(defn help-flag-truthy?
  "Returns true iff `v` represents a truthy `--help` flag value (`true`, `\"true\"`, or `\"1\"`, case-insensitive)."
  [v]
  (cli/help-flag-truthy? v))

(defn dispatch-browser-cli
  "Pure Sans-IO dispatcher for browser light-node CLI invocations.
   Accepts:
   - `state`: browser node state map (containing `:light-state` and optional `:mesh-conns`)
   - `verb-or-cmd`: CLI verb string/keyword (kebab-case or camelCase)
   - `params`: optional map of parameters (camelCase, kebab-case, or snake_case)
   - `privkey-bytes`: signing private key bytes (or nil if hardware-locked)
   Returns `{:ok? bool :verb str :response map :state updated-state :net-envelopes vec :p2p-dial map-or-nil :effects vec}`."
  [state verb-or-cmd params privkey-bytes]
  (let [norm (normalize-cli-invocation verb-or-cmd params)]
    (if-not (:ok? norm)
      {:ok? false
       :error (:error norm)
       :verb (:verb norm)
       :state state
       :response (:response norm)
       :net-envelopes []
       :stdout-events []
       :effects (if (:diagnose norm) [(:diagnose norm)] [])}
      (let [verb (:verb norm)
            cmd-map (:cmd-map norm)]
        (cond
          (or (cli/help-requested? cmd-map)
              (cli/help-requested? params))
          {:ok? true
           :verb verb
           :state state
           :response (build-browser-help verb)
           :net-envelopes []
           :stdout-events []
           :effects []}

          (= verb "help")
          (let [target-verb (or (get cmd-map "verb") (get cmd-map "topic"))]
            {:ok? true
             :verb "help"
             :state state
             :response (build-browser-help target-verb)
             :net-envelopes []
             :stdout-events []
             :effects []})

          :else
          (let [has-light? (map? (:light-state state))
                base-target (if has-light? (:light-state state) state)
                mesh-diag (when (map? (:mesh-conns state))
                            (browser/summarize-mesh-diagnostics (:mesh-conns state)))
                status-cmd? (= (get cmd-map "cmd") "status")
                target-state (if (and has-light? status-cmd?)
                               (let [open-peers (long (or (count (:open-peers mesh-diag))
                                                          (:mesh-open-peers state)
                                                          0))
                                     conn-err (or (:last-error mesh-diag)
                                                  (get-in state [:conn :last-error])
                                                  (:connection-error state))
                                     relay-active? (boolean (or (:relay-fallback-healthy? state)
                                                                (:relay-fallback-active? state)))]
                                 (browser/project-light-state-liveness
                                  base-target
                                  {:mesh-open-peers open-peers
                                   :relay-fallback-active? relay-active?
                                   :connection-error conn-err}))
                               base-target)
                res (hub-dispatch/handle-command target-state cmd-map privkey-bytes)
                raw-resp (:response res)
                enriched-resp (if (and status-cmd? mesh-diag)
                                (assoc raw-resp
                                       "mesh_diagnostics" mesh-diag
                                       "connected_nodes" (:open-peers mesh-diag)
                                       "closed_nodes" (:closed-peers mesh-diag)
                                       "degraded" (:degraded? mesh-diag))
                                raw-resp)
                ;; Rule 4: never persist projected liveness back into :light-state,
                ;; but preserve counted :legacy-verb-used diagnostics (BIP-039 Wave B M4).
                legacy-cnt (get-in res [:state :diagnostics :legacy-verb-used])
                next-light (if status-cmd?
                             (cond-> base-target
                               (some? legacy-cnt) (assoc-in [:diagnostics :legacy-verb-used] legacy-cnt))
                             (:state res))
                updated-state (if has-light?
                                (-> state
                                    (assoc :light-state next-light)
                                    (assoc :sessions (:sessions next-light)))
                                next-light)]
            {:ok? (boolean (get enriched-resp "ok" true))
             :verb verb
             :cmd (get cmd-map "cmd")
             :state updated-state
             :response enriched-resp
             :net-envelopes (vec (or (:net-envelopes res) []))
             :p2p-dial (:p2p-dial res)
             :stdout-events (vec (or (:stdout-events res) []))
             :effects (vec (or (:effects res) []))}))))))

;; =============================================================================
;; 4. Petname / Rolodex Metadata (D40.4, BIP-016 Aligned, Pure Sans-IO)
;; =============================================================================

(defn- merged-petname-meta-map
  [state]
  (let [base (or (get-in state [:light-state :petname-meta]) {})
        top (or (:petname-meta state) {})]
    (reduce-kv (fn [acc k v]
                 (let [k-str (if (keyword? k) (name k) (str k))
                       norm-k (or (hub-common/normalize-pubkey-hex k-str) k-str)]
                   (if (and (string? norm-k) (map? v))
                     (assoc acc norm-k
                            {:petname (or (:petname v) (get v "petname"))
                             :voice-id (or (:voice-id v) (:voiceId v) (get v "voice-id") (get v "voiceId"))
                             :color (or (:color v) (get v "color"))})
                     acc)))
               {}
               (merge base top))))

(defn- merged-petnames-map
  [state]
  (let [base (or (get-in state [:light-state :petnames]) {})
        top (or (:petnames state) {})
        from-meta (reduce-kv (fn [acc pk m]
                               (if-let [pn (:petname m)]
                                 (assoc acc pn pk)
                                 acc))
                             {}
                             (merged-petname-meta-map state))]
    (reduce-kv (fn [acc k v]
                 (let [k-str (if (keyword? k) (name k) (str k))
                       norm-v (or (hub-common/normalize-pubkey-hex v) v)]
                   (if (and (string? k-str) (not (str/blank? k-str)) (string? norm-v))
                     (assoc acc k-str norm-v)
                     acc)))
               {}
               (merge from-meta base top))))

(defn- normalize-optional-str
  [v]
  (when (and (string? v) (not (str/blank? v)))
    (str/trim v)))

(defn resolve-petname-entry
  "Resolves a peer pubkey against local `:petnames` and `:petname-meta` (Rolodex) state.
   Returns `{:pubkey norm-pub :petname str-or-nil :voice-id str-or-nil :color str-or-nil}`."
  [state pubkey]
  (let [raw-str (when (some? pubkey) (str/trim (str pubkey)))
        norm-pub (when (and raw-str (not (str/blank? raw-str)))
                   (or (hub-common/normalize-pubkey-hex raw-str) raw-str))
        pnames (merged-petnames-map state)
        pmeta (merged-petname-meta-map state)
        pname (when norm-pub
                (some (fn [[k v]]
                        (when (= v norm-pub) k))
                      pnames))
        meta-entry (when norm-pub (get pmeta norm-pub))]
    {:pubkey norm-pub
     :petname pname
     :voice-id (normalize-optional-str (:voice-id meta-entry))
     :color (normalize-optional-str (:color meta-entry))}))

(defn- opt-present?
  [m ks]
  (boolean (some #(contains? m %) ks)))

(defn- opt-first-val
  [m ks]
  (some (fn [k] (when (contains? m k) (get m k))) ks))

(defn merge-petname-entry
  "Purely updates a peer's Rolodex entry (`petname`, `voiceId`, `color`) in browser node state,
   preserving 100% compatibility with existing `:petnames` (`petname -> pubkey`) maps."
  [state pubkey opts]
  (let [raw-pub (when (some? pubkey) (str/trim (str pubkey)))
        norm-pub (when (and raw-pub (not (str/blank? raw-pub)))
                   (hub-common/normalize-pubkey-hex raw-pub))]
    (if-not norm-pub
      {:ok? false
       :error :invalid-pubkey
       :state state
       :diagnose {:type :diagnose
                  :kind :invalid-pubkey
                  :reason "invalid-or-empty-pubkey"}}
      (let [opts-map (cond
                       (map? opts) opts
                       (string? opts) {:petname opts}
                       :else {})
            has-pname? (opt-present? opts-map [:petname "petname" :name "name"])
            raw-pname (when has-pname? (opt-first-val opts-map [:petname "petname" :name "name"]))
            norm-pname (when (and (string? raw-pname) (not (str/blank? raw-pname)))
                         (hub-common/normalize-petname raw-pname))
            invalid-pname? (and has-pname?
                                (some? raw-pname)
                                (not (str/blank? (str raw-pname)))
                                (nil? norm-pname))]
        (if invalid-pname?
          {:ok? false
           :error :invalid-petname
           :state state
           :diagnose {:type :diagnose
                      :kind :invalid-petname
                      :reason (str "invalid-petname:" raw-pname)}}
          (let [existing-pnames (merged-petnames-map state)
                existing-meta (merged-petname-meta-map state)
                prev-meta (get existing-meta norm-pub {})
                has-voice? (opt-present? opts-map [:voice-id :voiceId "voice-id" "voiceId" "voice_id"])
                has-color? (opt-present? opts-map [:color "color"])
                eff-voice (if has-voice?
                            (normalize-optional-str (opt-first-val opts-map [:voice-id :voiceId "voice-id" "voiceId" "voice_id"]))
                            (normalize-optional-str (:voice-id prev-meta)))
                eff-color (if has-color?
                            (normalize-optional-str (opt-first-val opts-map [:color "color"]))
                            (normalize-optional-str (:color prev-meta)))
                updated-pnames (if has-pname?
                                 (let [cleaned (into {}
                                                     (remove (fn [[_k v]] (= v norm-pub)))
                                                     existing-pnames)]
                                   (if norm-pname
                                     (assoc cleaned norm-pname norm-pub)
                                     cleaned))
                                 existing-pnames)
                eff-pname (if has-pname?
                            norm-pname
                            (or (some (fn [[k v]] (when (= v norm-pub) k)) existing-pnames)
                                (:petname prev-meta)))
                cleaned-meta (if (and has-pname? norm-pname)
                               (reduce-kv (fn [acc k m]
                                            (if (and (not= k norm-pub) (= (:petname m) norm-pname))
                                              (assoc acc k (assoc m :petname nil))
                                              (assoc acc k m)))
                                          {}
                                          existing-meta)
                               existing-meta)
                updated-meta (assoc cleaned-meta norm-pub {:petname eff-pname
                                                           :voice-id eff-voice
                                                           :color eff-color})
                updated-state (cond-> (-> state
                                          (assoc :petnames updated-pnames)
                                          (assoc :petname-meta updated-meta))
                                (map? (:light-state state))
                                (-> (assoc-in [:light-state :petnames] updated-pnames)
                                    (assoc-in [:light-state :petname-meta] updated-meta)))
                entry (resolve-petname-entry updated-state norm-pub)]
            {:ok? true
             :state updated-state
             :entry entry}))))))

(defn list-petname-entries
  "Returns a sorted vector of Rolodex entries `[{:pubkey :petname :voice-id :color}]`
   covering all pubkeys present in `:petnames` and/or `:petname-meta`."
  [state]
  (let [pnames (merged-petnames-map state)
        pmeta (merged-petname-meta-map state)
        all-pks (into (set (vals pnames)) (keys pmeta))]
    (->> all-pks
         (map #(resolve-petname-entry state %))
         (sort-by (fn [e] [(or (:petname e) "") (or (:pubkey e) "")]))
         vec)))

;; =============================================================================
;; 5. Normalized Event Formatting (D40.4, Pure Sans-IO)
;; =============================================================================

(def ^:private max-safe-js-int
  "Maximum IEEE-754 safe integer (`2^53 - 1`, matching Wave 13C `parse-pos-int`)."
  9007199254740991)

(def ^:private nonneg-int-re
  #"^[0-9]{1,16}$")

(def max-browser-event-candidates
  "Maximum ICE candidate entries forwarded on a normalized browser event (Wave 14C)."
  32)

(def max-browser-event-candidate-str-len
  "Maximum length of a string ICE candidate entry."
  512)

(def max-browser-event-candidate-map-keys
  "Maximum keys allowed in a map ICE candidate entry."
  16)

(def max-browser-event-candidate-key-len
  "Maximum length of a key name in a map ICE candidate entry (Wave 15C)."
  64)

(def max-browser-event-id-len
  "Maximum length for bounded ID/peer/from/topic/hash string fields on browser events."
  256)

(def max-browser-event-petname-len
  "Maximum length for petname strings on browser events."
  128)

(def max-browser-event-transport-len
  "Maximum length for transport identifier strings on browser events."
  64)

(defn- parse-bounded-nonneg-int
  "Pure safe non-negative integer parser (Wave 14C, matches Wave 13C `parse-pos-int` bounds).
   Accepts only exact integers or canonical decimal strings in `[0, 9007199254740991]`.
   Returns `nil` (never throws) for negative, fractional, huge/BigInt, blank, or malformed inputs."
  [v]
  (try
    (cond
      (nil? v) nil
      (integer? v)
      (when (and (>= v 0) (<= v max-safe-js-int))
        (long v))
      (string? v)
      (let [s (str/trim v)]
        (when (re-matches nonneg-int-re s)
          (let [n #?(:clj (Long/parseLong s)
                     :cljs (js/Number s))]
            (when (and #?(:clj true :cljs (and (js/Number.isSafeInteger n) (not (js/Number.isNaN n))))
                       (>= n 0)
                       (<= n max-safe-js-int))
              (long n)))))
      :else nil)
    (catch #?(:clj Throwable :cljs :default) _
      nil)))

(defn- cap-str
  "Trims and bounds a string to `max-len` chars; returns `nil` for blank or nil."
  [v max-len]
  (when (some? v)
    (let [s (str/trim (str v))]
      (when-not (str/blank? s)
        (if (> (count s) max-len)
          (subs s 0 max-len)
          s)))))

(defn- cap-optional-str
  [v max-len]
  (when (and (string? v) (not (str/blank? v)))
    (cap-str v max-len)))

(defn- valid-candidate-map-key?
  [k]
  (cond
    (string? k) (and (pos? (count k)) (<= (count k) max-browser-event-candidate-key-len))
    (keyword? k) (<= (count (name k)) max-browser-event-candidate-key-len)
    :else false))

(defn- valid-candidate-map-val?
  [v]
  (cond
    (nil? v) true
    (boolean? v) true
    (number? v) true
    (string? v) (<= (count v) max-browser-event-candidate-str-len)
    (keyword? v) (<= (count (name v)) max-browser-event-candidate-key-len)
    :else false))

(defn- valid-candidate-entry?
  [entry]
  (cond
    (string? entry)
    (let [s (str/trim entry)]
      (and (not (str/blank? s))
           (<= (count s) max-browser-event-candidate-str-len)))
    (map? entry)
    (and (<= (count entry) max-browser-event-candidate-map-keys)
         (every? (fn [[k v]]
                   (and (valid-candidate-map-key? k)
                        (valid-candidate-map-val? v)))
                 entry))
    :else false))

(defn- bound-browser-event-candidates
  "Validates and caps browser event ICE candidates to `max-browser-event-candidates` entries."
  [c]
  (when (sequential? c)
    (->> c
         (filter valid-candidate-entry?)
         (take max-browser-event-candidates)
         vec)))

(def valid-browser-event-types
  "Canonical set of `BitechoLightNode.onEvent` event type strings."
  #{"message-received" "broadcast-received" "status" "diagnose"
    "offer-received" "session-updated"
    "p2p-offer-received" "p2p-connected" "p2p-disconnected"
    "rendezvous-header-received" "rendezvous-reveal-received"})

(defn normalize-browser-event
  "Pure Sans-IO event normalizer for `BitechoLightNode.onEvent`.
   Resolves `fromPetname`, `voiceId`, and `color` from local petname/Rolodex state if set,
   otherwise `nil` so callers (e.g. Hive UI) can apply deterministic fallbacks.
   Bounds integer fields (`[0, 2^53-1]`, never throwing), candidate lists (`<= 32` valid entries),
   and identifier/topic strings (Wave 14C)."
  [state raw-event]
  (let [ev (if (map? raw-event) raw-event {})
        raw-type (or (:type ev) (get ev "type") "status")
        type-str (let [s (if (keyword? raw-type) (name raw-type) (str raw-type))]
                   (if (contains? valid-browser-event-types s) s "diagnose"))
        session-id (cap-str (or (:session-id ev) (:session_id ev) (:sessionId ev)
                                (get ev "sessionId") (get ev "session_id"))
                            max-browser-event-id-len)
        subnet-id (cap-str (or (:subnet-id ev) (:subnet_id ev) (:subnetId ev)
                               (get ev "subnetId") (get ev "subnet_id"))
                           max-browser-event-id-len)
        raw-from (or (:from ev) (:sender ev) (:peer-id ev) (:peer ev)
                     (get ev "from") (get ev "sender"))
        norm-from (when (and (some? raw-from) (not (str/blank? (str raw-from))))
                    (cap-str (or (hub-common/normalize-pubkey-hex (str raw-from))
                                 (str/trim (str raw-from)))
                             max-browser-event-id-len))
        rolodex (when norm-from (resolve-petname-entry state norm-from))
        from-petname (or (cap-optional-str (:petname rolodex) max-browser-event-petname-len)
                         (cap-optional-str (or (:from-petname ev) (:from_petname ev)
                                               (:fromPetname ev) (get ev "fromPetname"))
                                           max-browser-event-petname-len))
        voice-id (:voice-id rolodex)
        color (:color rolodex)
        seq-num (parse-bounded-nonneg-int (or (:seq ev) (get ev "seq")))
        raw-text (cond
                   (contains? ev :text) (:text ev)
                   (contains? ev "text") (get ev "text")
                   (contains? ev :message) (:message ev)
                   (contains? ev "message") (get ev "message")
                   :else nil)
        text-str (when (some? raw-text) (str raw-text))
        ts-ms (or (parse-bounded-nonneg-int (or (:timestamp-ms ev) (:timestampMs ev) (get ev "timestampMs"))) 0)
        event-id (or (cap-optional-str (or (:event-id ev) (:eventId ev) (get ev "eventId") (:msg-id ev))
                                       max-browser-event-id-len)
                     (str type-str ":" (or session-id subnet-id "node") ":" (or seq-num 0) ":" ts-ms))
        kind-val (or (:kind ev) (get ev "kind"))
        reason-val (cap-str (or (:reason ev) (get ev "reason")) max-browser-event-id-len)
        phase-val (or (:phase ev) (get ev "phase"))
        gen-val (parse-bounded-nonneg-int (or (:generation ev) (get ev "generation")))
        has-enc? (or (contains? ev :encrypted)
                     (contains? ev :encrypted?)
                     (contains? ev "encrypted")
                     (contains? ev "encrypted?"))
        enc-val (when has-enc?
                  (boolean (or (true? (:encrypted ev))
                               (true? (:encrypted? ev))
                               (true? (get ev "encrypted"))
                               (true? (get ev "encrypted?")))))
        msg-id-val (cap-optional-str (or (:msg-id ev) (:msg_id ev) (:msgId ev) (get ev "msgId") (get ev "msg_id"))
                                     max-browser-event-id-len)
        bseq-val (parse-bounded-nonneg-int (or (:broadcast-seq ev) (:broadcast_seq ev) (:broadcastSeq ev)
                                               (get ev "broadcastSeq") (get ev "broadcast_seq")))
        kepoch-val (parse-bounded-nonneg-int (or (:key-epoch ev) (:key_epoch ev) (:keyEpoch ev)
                                                 (get ev "keyEpoch") (get ev "key_epoch")))
        suite-val (or (:suite-id ev) (:suite_id ev) (:suiteId ev) (get ev "suiteId") (get ev "suite_id"))
        peer-val (cap-str (or (:peer ev) (get ev "peer")) max-browser-event-id-len)
        peer-pet-val (cap-optional-str (or (:peer-petname ev) (:peer_petname ev) (:peerPetname ev)
                                           (get ev "peerPetname") (get ev "peer_petname"))
                                       max-browser-event-petname-len)
        transport-val (cap-optional-str (or (:transport ev) (get ev "transport"))
                                        max-browser-event-transport-len)
        candidates-val (bound-browser-event-candidates (or (:candidates ev) (get ev "candidates")))
        has-zero-burn? (or (contains? ev :zero-burn) (contains? ev :zero_burn)
                           (contains? ev "zeroBurn") (contains? ev "zero_burn"))
        zero-burn-val (when has-zero-burn?
                        (boolean (or (true? (:zero-burn ev)) (true? (:zero_burn ev))
                                     (true? (get ev "zeroBurn")) (true? (get ev "zero_burn")))))
        has-relay-fb? (or (contains? ev :relay-fallback) (contains? ev :relay_fallback)
                          (contains? ev "relayFallback") (contains? ev "relay_fallback"))
        relay-fb-val (when has-relay-fb?
                       (boolean (or (true? (:relay-fallback ev)) (true? (:relay_fallback ev))
                                    (true? (get ev "relayFallback")) (true? (get ev "relay_fallback")))))
        offer-hash-val (cap-optional-str (or (:offer-hash ev) (:offer_hash ev) (:offerHash ev)
                                             (get ev "offerHash") (get ev "offer_hash"))
                                         max-browser-event-id-len)
        burn-val (parse-bounded-nonneg-int (or (:burn ev) (get ev "burn")))
        topic-val (cap-optional-str (or (:topic ev) (get ev "topic")) max-browser-event-id-len)]
    (cond-> {:event-id event-id
             :type type-str
             :session-id session-id
             :subnet-id subnet-id
             :from norm-from
             :from-petname from-petname
             :voice-id voice-id
             :color color
             :seq seq-num
             :text text-str
             :timestamp-ms ts-ms}
      (some? kind-val) (assoc :kind (if (keyword? kind-val) (name kind-val) (cap-str kind-val max-browser-event-id-len)))
      (some? reason-val) (assoc :reason reason-val)
      (some? phase-val) (assoc :phase (if (keyword? phase-val) (name phase-val) (cap-str phase-val max-browser-event-transport-len)))
      (some? gen-val) (assoc :generation gen-val)
      (some? enc-val) (assoc :encrypted (boolean enc-val))
      (some? msg-id-val) (assoc :msg-id msg-id-val)
      (some? bseq-val) (assoc :broadcast-seq bseq-val)
      (some? kepoch-val) (assoc :key-epoch kepoch-val)
      (some? suite-val) (assoc :suite-id (if (keyword? suite-val) (name suite-val) (cap-str suite-val max-browser-event-transport-len)))
      (some? peer-val) (assoc :peer peer-val)
      (some? peer-pet-val) (assoc :peer-petname peer-pet-val)
      (some? transport-val) (assoc :transport transport-val)
      (some? candidates-val) (assoc :candidates candidates-val)
      (some? zero-burn-val) (assoc :zero-burn zero-burn-val)
      (some? relay-fb-val) (assoc :relay-fallback relay-fb-val)
      (some? offer-hash-val) (assoc :offer-hash offer-hash-val)
      (some? burn-val) (assoc :burn burn-val)
      (some? topic-val) (assoc :topic topic-val))))

(defn event->js-map
  "Converts a normalized browser event map into a Closure `:advanced`-safe string-keyed
   camelCase map for JS subscribers."
  [ev]
  (cond-> {"eventId" (:event-id ev)
           "type" (:type ev)
           "sessionId" (:session-id ev)
           "subnetId" (:subnet-id ev)
           "from" (:from ev)
           "fromPetname" (:from-petname ev)
           "voiceId" (:voice-id ev)
           "color" (:color ev)
           "seq" (:seq ev)
           "text" (:text ev)
           "timestampMs" (:timestamp-ms ev)}
    (some? (:kind ev)) (assoc "kind" (:kind ev))
    (some? (:reason ev)) (assoc "reason" (:reason ev))
    (some? (:phase ev)) (assoc "phase" (:phase ev))
    (some? (:generation ev)) (assoc "generation" (:generation ev))
    (some? (:encrypted ev)) (assoc "encrypted" (:encrypted ev))
    (some? (:msg-id ev)) (assoc "msgId" (:msg-id ev))
    (some? (:broadcast-seq ev)) (assoc "broadcastSeq" (:broadcast-seq ev))
    (some? (:key-epoch ev)) (assoc "keyEpoch" (:key-epoch ev))
    (some? (:suite-id ev)) (assoc "suiteId" (:suite-id ev))
    (some? (:peer ev)) (assoc "peer" (:peer ev))
    (some? (:peer-petname ev)) (assoc "peerPetname" (:peer-petname ev))
    (some? (:transport ev)) (assoc "transport" (:transport ev))
    (some? (:candidates ev)) (assoc "candidates" (:candidates ev))
    (some? (:zero-burn ev)) (assoc "zeroBurn" (:zero-burn ev))
    (some? (:relay-fallback ev)) (assoc "relayFallback" (:relay-fallback ev))
    (some? (:offer-hash ev)) (assoc "offerHash" (:offer-hash ev))
    (some? (:burn ev)) (assoc "burn" (:burn ev))
    (some? (:topic ev)) (assoc "topic" (:topic ev))))

;; =============================================================================
;; 6. Multi-Line UTF-8 Safe Messaging & Broadcast Arg Normalization (D40.4)
;; =============================================================================

(defn normalize-send-message-args
  "Normalizes `BitechoLightNode.sendMessage(sessionId, text)` or `sendMessage({sessionId, text})`.
   Preserves multi-line UTF-8 `text` verbatim without shell tokenization or trimming."
  [arg1 arg2]
  (let [obj? (map? arg1)
        raw-sid (if obj?
                  (or (:sessionId arg1) (:session-id arg1) (:session_id arg1)
                      (get arg1 "sessionId") (get arg1 "session_id") (get arg1 "session-id")
                      (:peer arg1) (get arg1 "peer"))
                  arg1)
        raw-text (if obj?
                   (cond
                     (contains? arg1 :text) (:text arg1)
                     (contains? arg1 "text") (get arg1 "text")
                     (contains? arg1 :message) (:message arg1)
                     (contains? arg1 "message") (get arg1 "message")
                     :else nil)
                   arg2)
        sid (when (and (string? raw-sid) (not (str/blank? raw-sid)))
              (str/trim raw-sid))]
    (cond
      (nil? sid)
      {:ok? false :error :invalid-session-id :reason "missing-or-blank-session-id"}

      (not (string? raw-text))
      {:ok? false :error :invalid-text :reason "message-text-must-be-string"}

      :else
      {:ok? true :session-id sid :text raw-text})))

(defn normalize-send-broadcast-args
  "Normalizes `BitechoLightNode.sendBroadcast(subnetId, text)` or `sendBroadcast({subnetId, text})`.
   Preserves multi-line UTF-8 `text` verbatim without shell tokenization or trimming."
  [arg1 arg2]
  (let [obj? (map? arg1)
        raw-sub (if obj?
                  (or (:subnetId arg1) (:subnet-id arg1) (:subnet_id arg1)
                      (get arg1 "subnetId") (get arg1 "subnet_id") (get arg1 "subnet-id")
                      (:subnet arg1) (get arg1 "subnet"))
                  arg1)
        raw-text (if obj?
                   (cond
                     (contains? arg1 :text) (:text arg1)
                     (contains? arg1 "text") (get arg1 "text")
                     (contains? arg1 :message) (:message arg1)
                     (contains? arg1 "message") (get arg1 "message")
                     :else nil)
                   arg2)
        sub (when (and (string? raw-sub) (not (str/blank? raw-sub)))
              (str/trim raw-sub))]
    (cond
      (nil? sub)
      {:ok? false :error :invalid-subnet-id :reason "missing-or-blank-subnet-id"}

      (not (string? raw-text))
      {:ok? false :error :invalid-text :reason "broadcast-text-must-be-string"}

      :else
      {:ok? true :subnet-id sub :text raw-text})))

;; =============================================================================
;; 7. Artifact Fetch Plan & SHA-256 CID Verification (D40.4, Rule 5)
;; =============================================================================

(def default-artifact-base-urls
  "Default HTTPS artifact gateway origins for `BitechoLightNode.getArtifact`."
  ["https://bitecho.org" "https://ns1.bitecho.org"])

(defn- normalize-base-url
  [u]
  (when (and (string? u) (not (str/blank? u)))
    (str/replace (str/trim u) #"/+$" "")))

(defn build-artifact-fetch-plan
  "Purely builds a validated HTTPS artifact fetch plan from `{cid}` or `{subnet, path}`
   plus optional `{baseUrl}`. Rejects invalid CIDs and path traversal (`..`) fail-closed."
  [opts]
  (let [m (if (map? opts) opts {})
        raw-base (or (:base-url m) (:baseUrl m) (get m "baseUrl") (get m "base_url"))
        norm-base (normalize-base-url raw-base)
        base-urls (if norm-base [norm-base] default-artifact-base-urls)
        raw-cid (or (:cid m) (get m "cid"))
        raw-subnet (or (:subnet m) (:subnet-id m) (:subnetId m) (get m "subnet") (get m "subnetId"))
        raw-path (or (:path m) (get m "path"))]
    (cond
      (some? raw-cid)
      (let [cid-str (str/lower-case (str/trim (str raw-cid)))]
        (if (re-matches #"^[0-9a-f]{64}$" cid-str)
          {:ok? true
           :mode :cid
           :cid cid-str
           :urls (mapv #(str % "/artifact/v1/blob/" cid-str) base-urls)}
          {:ok? false
           :error :invalid-cid
           :reason (str "invalid-cid:" cid-str)
           :diagnose {:type :diagnose
                      :kind :invalid-cid
                      :reason (str "invalid-cid:" cid-str)}}))

      (and (string? raw-path) (not (str/blank? raw-path)))
      (let [clean-path (str/replace (str/trim raw-path) #"^/+" "")
            clean-sub (when (and (string? raw-subnet) (not (str/blank? raw-subnet)))
                        (str/replace (str/trim raw-subnet) #"^/+|/+$" ""))]
        (if (or (str/blank? clean-path)
                (str/includes? clean-path "..")
                (and clean-sub (str/includes? clean-sub "..")))
          {:ok? false
           :error :invalid-artifact-path
           :reason "path-traversal-rejected"
           :diagnose {:type :diagnose
                      :kind :invalid-artifact-path
                      :reason "path-traversal-rejected"}}
          (let [rel-path (if (and clean-sub
                                  (not (contains? #{"bitecho.org" "ns1.bitecho.org" "global"} clean-sub))
                                  (not (str/starts-with? clean-path (str clean-sub "/"))))
                           (str clean-sub "/" clean-path)
                           clean-path)]
            {:ok? true
             :mode :path
             :subnet clean-sub
             :path clean-path
             :urls (mapv #(str % "/" rel-path) base-urls)})))

      :else
      {:ok? false
       :error :invalid-artifact-request
       :reason "missing-cid-or-path"
       :diagnose {:type :diagnose
                  :kind :invalid-artifact-request
                  :reason "missing-cid-or-path"}})))

(defn verify-artifact-bytes
  "Purely verifies SHA-256 of fetched artifact bytes against `expected-cid` (when provided).
   Fails closed with `{:ok? false :error \"cid-mismatch\" :diagnose ...}` on mismatch (Rule 5)."
  [expected-cid data-bytes]
  (if (nil? data-bytes)
    {:ok? false
     :error "empty-artifact-bytes"
     :diagnose {:type :diagnose
                :kind :empty-artifact-bytes
                :reason "empty-artifact-bytes"}}
    (let [actual-cid (str/lower-case (fressian/bytes->hex (crypto/sha256 data-bytes)))
          norm-expected (when (and (some? expected-cid) (not (str/blank? (str expected-cid))))
                          (str/lower-case (str/trim (str expected-cid))))]
      (if (and norm-expected (not= actual-cid norm-expected))
        {:ok? false
         :error "cid-mismatch"
         :expected-cid norm-expected
         :actual-cid actual-cid
         :diagnose {:type :diagnose
                    :kind :cid-mismatch
                    :expected-cid norm-expected
                    :actual-cid actual-cid
                    :reason (str "cid-mismatch:expected=" norm-expected ",actual=" actual-cid)}}
        {:ok? true
         :cid actual-cid
         :bytes data-bytes}))))

(defn resolve-manifest-media-type
  "Purely resolves the effective media type for a reassembled BIP-017a chunk manifest
   from manifest `media_type` / `content_type` / `artifact_name`, falling back cleanly
   to `fallback-ct` or `\"application/octet-stream\"`."
  [manifest fallback-ct]
  (let [m (if (map? manifest) manifest {})
        raw-mt (some-> (or (get m "media_type")
                           (:media_type m)
                           (get m "content_type")
                           (:content_type m))
                       str str/trim not-empty)
        art-name (some-> (or (get m "artifact_name")
                             (:artifact_name m))
                         str str/trim not-empty)
        inferred (when art-name
                   (hub-storage/infer-artifact-media-type art-name (or raw-mt fallback-ct)))]
    (or (when (and raw-mt (not= (str/lower-case raw-mt) "application/octet-stream"))
          raw-mt)
        inferred
        raw-mt
        (some-> fallback-ct str str/trim not-empty)
        "application/octet-stream")))

(defn format-reassembled-artifact-result
  "Purely maps the outcome of `storage-rpc-reassemble-chunk-manifest!` into the canonical
   browser artifact result map (Rules 2 & 5). Never returns raw manifest bytes on failure."
  [manifest-val reassembly-res fallback-ct]
  (let [manifest (or (:manifest manifest-val) (:manifest reassembly-res) {})
        manifest-cid (or (:manifest-cid reassembly-res) (:manifest-cid manifest-val))]
    (if (:ok? reassembly-res)
      (let [total-sha (str/lower-case (str (or (:cid reassembly-res) (get manifest "total_sha256") "")))
            total-bytes (long (or (:size-bytes reassembly-res) (get manifest "total_bytes") 0))
            mt (resolve-manifest-media-type manifest fallback-ct)]
        (cond-> {:ok? true
                 :cid total-sha
                 :total-sha256 total-sha
                 :bytes (:bytes reassembly-res)
                 :size-bytes total-bytes
                 :media-type mt
                 :content-type mt
                 :chunked? true
                 :manifest-cid manifest-cid
                 :error nil}
          (some? (:transport reassembly-res))
          (assoc :transport (if (keyword? (:transport reassembly-res))
                              (name (:transport reassembly-res))
                              (str (:transport reassembly-res))))))
      (let [err-kw (or (:error reassembly-res) :chunk-reassembly-failed)
            err-str (if (keyword? err-kw) (name err-kw) (str err-kw))]
        {:ok? false
         :cid nil
         :expected-cid (some-> (get manifest "total_sha256") str str/lower-case)
         :bytes nil
         :size-bytes 0
         :media-type nil
         :content-type nil
         :chunked? true
         :manifest-cid manifest-cid
         :error err-str
         :reason (or (:reason reassembly-res) err-str)
         :diagnose (or (:diagnose reassembly-res)
                       {:type :diagnose
                        :kind :chunk-reassembly-failed
                        :reason (keyword err-str)
                        :manifest-cid manifest-cid})}))))

(defn- kw-or-str->str
  [v]
  (cond
    (nil? v) nil
    (keyword? v) (name v)
    (string? v) (let [t (str/trim v)] (when (seq t) t))
    :else (str v)))

(defn session->list-item
  "Projects an internal light-state session map into the v1.0.0 `listSessions()` item map.
   Preserves truthful P2P leg state (`p2p`, `p2pConnected`, `p2pPhase`, `p2pStale`,
   `p2pTransport`) and `subnetId` so `chat.js/classifySessionP2pLeg` reflects live
   direct zero-burn WebRTC P2P connections instead of falling back to `mesh (relay)`."
  [sid raw-session safe-session rolodex]
  (let [s (if (map? raw-session) raw-session {})
        ss (if (map? safe-session) safe-session s)
        p2p (let [p (or (:p2p s) (:p2p ss))]
              (if (map? p) p {}))
        raw-conn (cond
                   (contains? p2p :connected?) (:connected? p2p)
                   (contains? p2p :connected) (:connected p2p)
                   (contains? p2p "connected") (get p2p "connected")
                   (contains? s :p2p-connected?) (:p2p-connected? s)
                   (contains? s :p2p_connected) (:p2p_connected s)
                   (contains? ss :p2p-connected?) (:p2p-connected? ss)
                   (contains? ss :p2p_connected) (:p2p_connected ss)
                   :else nil)
        raw-stale (cond
                    (contains? p2p :stale?) (:stale? p2p)
                    (contains? p2p :stale) (:stale p2p)
                    (contains? p2p "stale") (get p2p "stale")
                    (contains? s :p2p-stale?) (:p2p-stale? s)
                    (contains? s :p2p_stale) (:p2p_stale s)
                    :else nil)
        phase-str (kw-or-str->str (or (:phase p2p) (get p2p "phase")
                                      (:p2p-phase s) (:p2p_phase s)
                                      (:p2p-phase ss) (:p2p_phase ss)))
        tr-str (kw-or-str->str (or (:transport p2p) (get p2p "transport")
                                   (:p2p-transport s) (:p2p_transport s)))
        stale? (true? raw-stale)
        conn? (and (true? raw-conn) (not stale?))
        connecting-phase? (and (some? phase-str)
                               (contains? #{"offered" "answering" "connecting" "dialing"}
                                          (str/lower-case phase-str)))
        p2p-map (cond-> {"stale" stale?}
                  (or conn? (not connecting-phase?)) (assoc "connected" conn?)
                  phase-str (assoc "phase" phase-str)
                  tr-str (assoc "transport" tr-str))
        subnet-id (kw-or-str->str (or (:subnet-id ss) (:subnet_id ss)
                                      (:subnet-id s) (:subnet_id s)))]
    (cond-> {"sessionId" (str sid)
             "peer" (:peer s)
             "peerPetname" (:petname rolodex)
             "voiceId" (:voice-id rolodex)
             "color" (:color rolodex)
             "state" (or (:state ss) (when (:status ss) (name (:status ss))) "unknown")
             "epoch" (long (or (:epoch ss) 0))
             "txSeq" (long (or (:tx-seq ss) 0))
             "rxHighSeq" (long (or (:rx-high-seq ss) 0))
             "p2p" p2p-map
             "p2pStale" stale?}
      (or conn? (not connecting-phase?)) (assoc "p2pConnected" conn?)
      phase-str (assoc "p2pPhase" phase-str)
      tr-str (assoc "p2pTransport" tr-str)
      subnet-id (assoc "subnetId" subnet-id))))
