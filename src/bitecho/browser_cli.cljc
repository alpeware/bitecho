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
            [bitecho.net.relay-pool :as relay-pool]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            #?@(:cljs [[bitecho.backup.core :as backup]
                       [bitecho.basalt.core :as basalt]
                       [bitecho.bech32m :as bech32m]
                       [bitecho.config :as config]
                       [bitecho.core.infra :as core-infra]
                       [bitecho.core.protocol.relay :as relay]
                       [bitecho.crypto.key-provider :as kp]
                       [bitecho.crypto.pqc :as pqc]
                       [bitecho.crypto.principal :as principal]
                       [bitecho.crypto.sealed :as sealed]
                       [bitecho.economy.puzzle-ops :as puzzle-ops]
                       [bitecho.errors.core :as errors]
                       [bitecho.fx :as fx]
                       [bitecho.hub.economy :as hub-econ]
                       [bitecho.hub.federation :as hub-fed]
                       [bitecho.hub.messaging :as hub-msg]
                       [bitecho.hub.session :as hub-session]
                       [bitecho.index.artifact-browser :as artifact-browser]
                       [bitecho.kernel :as kernel]
                       [bitecho.light-node.conn :as conn-core]
                       [bitecho.light-node.runtime :as light-rt]
                       [bitecho.shell.browser :as browser]
                       [bitecho.shell.kernel-exec :as kernel-exec]
                       [bitecho.shell.runtime-adapter :as rt-adapter]
                       [bitecho.state.root :as state-root]
                       [bitecho.sync.core :as sync-core]
                       [bitecho.transport.rpc :as transport-rpc]
                       [bitecho.webauthn :as webauthn]
                       [cljs.reader :as edn]
                       [goog.object :as gobj]])))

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
                     canonical (or (get-in schema/cli-verb-catalog [verb :canonical]) verb)]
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
                  "supported_verbs" schema/supported-cli-verbs}
       :diagnose {:fx/type :fx/diagnose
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
         :diagnose {:fx/type :fx/diagnose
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
                  "supported_verbs" schema/supported-cli-verbs}
       :diagnose {:fx/type :fx/diagnose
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
          "supported_verbs" schema/supported-cli-verbs}))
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
        "flags" schema/known-command-flags}))))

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
  (let [norm (normalize-cli-invocation verb-or-cmd params)
        wrap (fn [st resp opts]
               (merge (hub-common/native->compat
                       (hub-common/hub-fx st {:reply resp
                                              :envelopes (:envelopes opts)
                                              :stdout (:stdout opts)
                                              :extra (:effects opts)}))
                      {:effects (vec (or (:effects opts) []))}
                      (dissoc opts :envelopes :stdout :effects)))]
    (if-not (:ok? norm)
      (wrap state (:response norm)
            {:ok? false :error (:error norm) :verb (:verb norm)
             :effects (if (:diagnose norm) [(:diagnose norm)] [])})
      (let [verb (:verb norm)
            cmd-map (:cmd-map norm)]
        (cond
          (or (cli/help-requested? cmd-map)
              (cli/help-requested? params))
          (wrap state (build-browser-help verb) {:ok? true :verb verb})

          (= verb "help")
          (wrap state (build-browser-help (or (get cmd-map "verb") (get cmd-map "topic")))
                {:ok? true :verb "help"})

          :else
          (let [has-light? (map? (:light-state state))
                base-target (if has-light? (:light-state state) state)
                mesh-diag (when (map? (:mesh-conns state))
                            (relay-pool/summarize-mesh-diagnostics (:mesh-conns state)))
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
                                 (relay-pool/project-light-state-liveness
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
            (wrap updated-state enriched-resp
                  {:ok? (boolean (get enriched-resp "ok" true))
                   :verb verb
                   :cmd (get cmd-map "cmd")
                   :envelopes (vec (or (:net-envelopes res) []))
                   :p2p-dial (:p2p-dial res)
                   :stdout (vec (or (:stdout-events res) []))
                   :effects (vec (or (:effects res) []))})))))))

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
  (when (schema/non-blank-str? v)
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
       :diagnose {:fx/type :fx/diagnose
                  :kind :invalid-pubkey
                  :reason "invalid-or-empty-pubkey"}}
      (let [opts-map (cond
                       (map? opts) opts
                       (string? opts) {:petname opts}
                       :else {})
            has-pname? (opt-present? opts-map [:petname "petname" :name "name"])
            raw-pname (when has-pname? (opt-first-val opts-map [:petname "petname" :name "name"]))
            norm-pname (when (schema/non-blank-str? raw-pname)
                         (hub-common/normalize-petname raw-pname))
            invalid-pname? (and has-pname?
                                (some? raw-pname)
                                (not (str/blank? (str raw-pname)))
                                (nil? norm-pname))]
        (if invalid-pname?
          {:ok? false
           :error :invalid-petname
           :state state
           :diagnose {:fx/type :fx/diagnose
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
  (when (schema/non-blank-str? v)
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
        sid (when (schema/non-blank-str? raw-sid)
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
        sub (when (schema/non-blank-str? raw-sub)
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
  (when (schema/non-blank-str? u)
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
           :diagnose {:fx/type :fx/diagnose
                      :kind :invalid-cid
                      :reason (str "invalid-cid:" cid-str)}}))

      (schema/non-blank-str? raw-path)
      (let [clean-path (str/replace (str/trim raw-path) #"^/+" "")
            clean-sub (when (schema/non-blank-str? raw-subnet)
                        (str/replace (str/trim raw-subnet) #"^/+|/+$" ""))]
        (if (or (str/blank? clean-path)
                (str/includes? clean-path "..")
                (and clean-sub (str/includes? clean-sub "..")))
          {:ok? false
           :error :invalid-artifact-path
           :reason "path-traversal-rejected"
           :diagnose {:fx/type :fx/diagnose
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
       :diagnose {:fx/type :fx/diagnose
                  :kind :invalid-artifact-request
                  :reason "missing-cid-or-path"}})))

(defn verify-artifact-bytes
  "Purely verifies SHA-256 of fetched artifact bytes against `expected-cid` (when provided).
   Fails closed with `{:ok? false :error \"cid-mismatch\" :diagnose ...}` on mismatch (Rule 5)."
  [expected-cid data-bytes]
  (if (nil? data-bytes)
    {:ok? false
     :error "empty-artifact-bytes"
     :diagnose {:fx/type :fx/diagnose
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
         :diagnose {:fx/type :fx/diagnose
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
                       {:fx/type :fx/diagnose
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

#?(:cljs
   (do
     (defonce
       ^{:doc "BIP-048 §5.2 Slice B2/B3: Single-authority browser shell runtime root atom consolidating
       all 14 former process-global atoms (`14 -> 1`)."}
       browser-runtime-atom
       (atom {:anchor-state nil
              :active-node nil
              :ui-listeners []
              :event-listeners {}
              :event-listener-next-id 0
              :event-seq 0
              :pending-wire-rpcs {:next-id 0 :pending {}}
              :keepalive-timers {}
              :redial-timer nil
              :auto-sync {:timer nil :abort-ctrl nil :online-fn nil :vis-fn nil}
              :tab-lock {:release-fn nil :channel nil :tab-id nil}
              :sci-load-promise nil
              :updater nil
              :broadcast-channel-bridge nil
              :artifact-fetches {}
              :artifact-fetch-seq 0
              :nodes {}
              :node-seq 0
              :mcp-bridge-stats {}}))

     (defn runtime-cursor-path "Internal helper." [path]
       (rt-adapter/make-atom-cursor browser-runtime-atom path))

     (defn- runtime-cursor [k]
       (runtime-cursor-path [k]))

     (def anchor-state-atom "Zero-atom cursor into `browser-runtime-atom` `:anchor-state`." (runtime-cursor :anchor-state))

     (def active-node-atom "Zero-atom cursor into `browser-runtime-atom` `:active-node`." (runtime-cursor :active-node))

     (def default-home-set-cmd
       "Internal helper."
       {"cmd" "register-home-set" "price" 10 "nodes" ["node1" "node2" "node3" "ns1" "ns2" "ns3"]})

     (defn handle-cmd
       "Internal helper."
       [st cmd priv & [opts]]
       (let [o (or opts {})]
         (hub-dispatch/handle-command
          st cmd priv
          (assoc o
                 :now-ms (.now js/Date)
                 :ingress (or (:ingress o) :cli)
                 :generation (or (:generation o) (:shell-generation st)
                                 (kernel/current-generation st))))))

     (defn persist-node-state!
       "Sanitizes `state` and persists it to browser storage."
       [state]
       (browser/persist-state! (browser/sanitize-state-for-persistence state)))

     (defn verify-browser-boot-trusted-root
       "Verifies the browser boot trusted-root manifest from `opts-map` or bundled wire data."
       [opts-map]
       (let [app-rel (schema/kget opts-map :appRelease :app-release)
             tr-m (schema/kget opts-map :trustedRootManifest :trusted-root-manifest)
             tr-dig (schema/kget opts-map :trustedRootDigest :trusted-root-digest :expected-trust-root-digest)
             allow-ovr? (boolean (schema/kget opts-map :allowUnpinnedTrustedRootOverride :allow-unpinned-override?))
             ext (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)]
         (if app-rel
           (state-root/verify-app-release-bound-trust-root
            nil app-rel (or tr-m (:manifest ext)) {:mode :boot :require-bound? true})
           (state-root/verify-boot-trusted-root
            (or tr-m (:manifest ext))
            (cond-> {:source (if tr-m :config :bundled)
                     :allow-unpinned-override? allow-ovr?}
              tr-dig (assoc :expected-digest tr-dig))))))

     (defn resolve-node-atom
       "Resolves the active browser node atom from `opts-clj`, falling back to `active-node-atom`."
       [opts-clj]
       (or (schema/kget opts-clj :node-atom "nodeAtom") @active-node-atom))

     (defn err-promise
       "Internal helper."
       ([err] (js/Promise.resolve #js {"ok" false "error" err}))
       ([err extra]
        (let [obj #js {"ok" false "error" err}]
          (doseq [[k v] extra]
            (gobj/set obj k v))
          (js/Promise.resolve obj))))

     (defn node-not-initialized-promise
       "Returns a resolved Promise with the canonical `node-not-initialized` JS payload,
        merging optional extra string-keyed fields from `extra`."
       ([] (err-promise "node-not-initialized"))
       ([extra] (err-promise "node-not-initialized" extra)))

     (def inc0 "Internal helper." (fnil inc 0))

     (defn- derefable-arg? [x] (and (some? x) (fn? (.-deref x))))

     (defn deref-ref? "Internal helper." [x] (or (satisfies? IAtom x) (satisfies? IDeref x) (derefable-arg? x)))

     (defn deref-safe "Internal helper." [a] (when a @a))

     (defn active-na "Internal helper." [a] (or a @active-node-atom))

     (defn persist-na! "Internal helper." [na] (persist-node-state! @na))

     (defn node-privkey "Internal helper." [n] (:private-key (:keypair n)))

     (defn app-grants-state "Internal helper." [] (or (:app-grants @browser-runtime-atom) (artifact-browser/init-app-grant-state)))

     (defn ls-of "Internal helper." [a] (:light-state @a))

     (defn ls-get "Internal helper." [a & ks] (get-in (:light-state @a) ks))

     (defn js-err "Internal helper." [msg] (clj->js {"ok" false "error" msg}))

     (defn p-js "Internal helper." [m] (js/Promise.resolve (clj->js m)))

     (defn res-js "Internal helper." [resolve m] (resolve (clj->js m)))

     (defn current-hostname "Internal helper." [] (if (exists? js/window) js/window.location.hostname "bitecho.org"))

     (defn js-opts->map "Internal helper." [opts] (when opts (if (map? opts) opts (js->clj opts :keywordize-keys true))))

     (defn random-domain-secret "Internal helper." [c]
       (when-let [grv (when c (gobj/get c "getRandomValues"))]
         (when (fn? grv) (let [buf (js/Uint8Array. 32)] (.call grv c buf) buf))))

     (defn pending-offer-entry "Internal helper." [sid offer]
       {:offer-id sid :session-id sid :peer-id (:caller offer) :caller-pubkey (:caller offer)
        :callee-pubkey (:callee offer) :price (or (:price offer) 10) :burn (or (:burn offer) 100) :epoch (or (:epoch offer) 0)})

     (defn active-privkey "Internal helper." [node]
       (or (get-in node [:keypair :private-key]) (when @anchor-state-atom (:privkey-bytes @anchor-state-atom))))

     (defn browser-self-origin "Internal helper." []
       (try
         (when (and (exists? js/window) (.-location js/window))
           (let [o (.-origin (.-location js/window))]
             (when (and (string? o) (re-matches #"^https?:.*" o)) o)))
         (catch :default _ nil)))

     (defn parse-pointer-text "Internal helper." [ptxt]
       (or (try (let [j (.parse js/JSON ptxt)] (when (and (object? j) (not (array? j))) (js->clj j :keywordize-keys true)))
                (catch :default _ nil))
           (try (let [e (edn/read-string ptxt)] (when (map? e) e))
                (catch :default _ nil))))

     (defn- attach-read-auth-headers! [base signer pk m-str path subnet ep nonce]
       (let [hdrs (core-infra/sign-http-read-auth
                   signer pk {:method m-str :path (str (or path "")) :subnet (str (or subnet ""))
                              :epoch ep :nonce nonce})]
         (when (seq hdrs)
           (gobj/set base "headers" (clj->js hdrs))))
       base)

     (defn resolve-direct-node-atom
       "Returns `node-atom` when it is a derefable atom-like ref, else `@active-node-atom`."
       [node-atom]
       (or (when (deref-ref? node-atom)
             node-atom)
           @active-node-atom))

     (defn send-error-promise
       "Returns a resolved Promise with the canonical failed send/broadcast JS payload."
       ([id-key id-val error-str]
        (send-error-promise id-key id-val error-str false))
       ([id-key id-val error-str delivery-fields?]
        (let [obj #js {"ok" false "seq" nil "burn" 0 "error" error-str}]
          (gobj/set obj id-key id-val)
          (when delivery-fields?
            (gobj/set obj "meshSubmitted" false)
            (gobj/set obj "p2pDirect" false)
            (gobj/set obj "peersTargeted" 0))
          (js/Promise.resolve obj))))

     (defn format-statusz-node-entry
       "Internal helper."
       [peer res-js]
       (relay-pool/format-statusz-node-entry peer (js->clj res-js :keywordize-keys false)))

     (defn global-crypto-subtle
       "Returns `globalThis.crypto.subtle` when available, else nil."
       []
       (when-let [gt js/globalThis]
         (when-let [c (gobj/get gt "crypto")]
           (gobj/get c "subtle"))))

     (defn opts-obj->clj
       "Converts a plain JS object or CLJ map to a keywordized CLJ map, else `{}`."
       [opts]
       (cond
         (map? opts) opts
         (and opts (object? opts)) (js->clj opts :keywordize-keys true)
         :else {}))

     (defn canonical-node-not-initialized-promise
       "Returns a resolved Promise containing the canonical wire `:invalid-request` `node-not-initialized` payload."
       []
       (p-js (errors/canonical-error->wire
              (errors/canonical-error :invalid-request {:reason "node-not-initialized"}))))

     (defn safe-local-storage-get
       "Returns `localStorage.getItem(k)` when available, else `nil` (swallowing storage errors)."
       [k]
       (when (and (exists? js/localStorage) js/localStorage)
         (try (.getItem js/localStorage k) (catch :default _ nil))))

     (defn safe-local-storage-set!
       "Sets `localStorage.setItem(k, v)` when available; returns `:ok`, `:unavailable`, or `:failed`."
       [k v]
       (if (and (exists? js/localStorage) js/localStorage)
         (try
           (.setItem js/localStorage k v)
           :ok
           (catch :default _ :failed))
         :unavailable))

     (defn simple-js-error
       "Internal helper."
       [error-str]
       #js {"ok" false "error" error-str})

     (defn inc-ls-diag!
       "Internal helper."
       [a k]
       (when a (swap! a update :light-state fx/record-diag k)))

     (def default-bootstrap-descriptor
       "Default devnet bootstrap descriptor pinned to `config/devnet-w4-pqc-deploy-authority-principal`."
       (relay-pool/make-default-bootstrap-descriptor))

     (defn emit-browser-event!
       "Emits a normalized v1.0.0 event to all `BitechoLightNode.onEvent` subscribers.
        If a subscriber callback throws, catches the error, increments the counted
        `:event-listener-errors` diagnostic, emits a `:diagnose` event (`:event-listener-error`),
        and continues delivering to all remaining subscribers (Rules 4 & 5)."
       [node-atom raw-event]
       (let [state (if (deref-safe node-atom) @node-atom {})
             ev-with-meta (cond-> (if (map? raw-event) raw-event {})
                            (nil? (schema/kget raw-event :timestamp-ms :timestampMs))
                            (assoc :timestamp-ms (.now js/Date))
                            (nil? (schema/kget raw-event :event-id :eventId))
                            (assoc :event-id (str "ev-" (:event-seq (swap! browser-runtime-atom update :event-seq inc)))))
             norm-ev (normalize-browser-event state ev-with-meta)
             js-ev (clj->js (event->js-map norm-ev))
             listeners (:event-listeners @browser-runtime-atom)
             listener-errors
             (reduce
              (fn [errs [_id cb]]
                (try
                  (cb js-ev)
                  errs
                  (catch :default err
                    (let [emsg (str (or (when err (.-message err)) err "listener-error"))]
                      (when (deref-safe node-atom)
                        (swap! node-atom
                               (fn [curr]
                                 (-> curr
                                     (update :conn fx/record-diag :event-listener-errors)
                                     (assoc-in [:conn :diagnostics :last-error] (str "event-listener-error:" emsg))))))
                      (conj errs emsg)))))
              []
              listeners)]
         (when (and (seq listener-errors) (not= "diagnose" (:type norm-ev)))
           (doseq [emsg listener-errors]
             (emit-browser-event! node-atom
                                  {:fx/type :fx/diagnose
                                   :type "diagnose"
                                   :kind :event-listener-error
                                   :reason (str "event-listener-error:" emsg)
                                   :timestamp-ms (.now js/Date)})))
         js-ev))

     (defn on-event
       "Subscribes `cb` to normalized `BitechoLightNode` v1.0.0 events.
        Returns an `unsubscribeFn` closure."
       [cb]
       (if-not (fn? cb)
         (fn [] nil)
         (let [id (:event-listener-next-id (swap! browser-runtime-atom update :event-listener-next-id inc))]
           (swap! browser-runtime-atom assoc-in [:event-listeners id] cb)
           (fn []
             (swap! browser-runtime-atom update :event-listeners dissoc id)
             nil))))

     (defn emit-diagnose-event!
       "Emits a timestamped `diagnose` event map on `node-atom`."
       ([node-atom diag]
        (emit-diagnose-event! node-atom diag (.now js/Date)))
       ([node-atom diag ts-ms]
        (emit-browser-event! node-atom (assoc diag :type "diagnose" :timestamp-ms ts-ms))))

     (defn redact-for-js
       "Recursively redacts private key material and credentials before converting to JS.
        Handles maps, vectors, sets, and sequences at any nesting depth."
       [x]
       (cond
         (map? x)
         (into (empty x)
               (keep (fn [[k v]]
                       (when-not (browser/forbidden-persistence-key? k)
                         [k (redact-for-js v)])))
               x)
         (vector? x) (mapv redact-for-js x)
         (set? x) (into #{} (map redact-for-js x))
         (seq? x) (mapv redact-for-js x)
         :else x))

     (defn init-anchor
       "Initializes or resets the global Human Anchor state atom."
       ([] (init-anchor nil))
       ([opts]
        (let [opts-map (or (js-opts->map opts) {})
              fallback-kp (or (when-let [na @active-node-atom] (:keypair @na))
                              (crypto/generate-keypair))
              pubkey-hex (or (schema/kget opts-map :pubkey :pubkey-hex) (when-let [na @active-node-atom] (ls-get na :pubkey)) (when fallback-kp (fressian/bytes->hex (:public-key fallback-kp))))
              privkey-bytes (or (schema/kget opts-map :privkey-bytes :cold-privkey) (when fallback-kp (:private-key fallback-kp)))
              st (hub-dispatch/init-anchor-state (assoc opts-map :pubkey pubkey-hex)
                                                 (cond-> opts-map
                                                   privkey-bytes (assoc :privkey-bytes privkey-bytes)))]
          (reset! anchor-state-atom st)
          (clj->js (redact-for-js (hub-fed/anchor-dashboard-view st))))))

     (defn register-yubikey
       "Configures YubiKey discoverable credential options and updates anchor key-mode."
       ([] (register-yubikey nil))
       ([opts]
        (let [opts-map (if (map? opts) opts (when opts (js->clj opts :keywordize-keys true)))
              reg-opts (webauthn/build-registration-options opts-map)]
          (when @anchor-state-atom
            (swap! anchor-state-atom assoc :key-mode :yubikey-discoverable))
          (clj->js (redact-for-js reg-opts)))))

     (defn generate-non-extractable-key
       "Generates and returns non-extractable WebCrypto key spec and metadata."
       ([] (generate-non-extractable-key nil))
       ([opts]
        (let [opts-map (if (map? opts) opts (when opts (js->clj opts :keywordize-keys true)))
              spec (webauthn/generate-non-extractable-keypair-spec opts-map)]
          (when @anchor-state-atom
            (swap! anchor-state-atom assoc :key-mode :webcrypto-non-extractable))
          (clj->js spec))))

     (defn current-anchor-state "Internal helper." []
       (or @anchor-state-atom (hub-dispatch/init-anchor-state)))

     (defn commit-anchor-res!
       "Internal helper."
       [new-state extra]
       (reset! anchor-state-atom new-state)
       (clj->js (assoc extra :ok true :dashboard (redact-for-js (hub-fed/anchor-dashboard-view new-state)))))

     (defn deny-offer-cmd
       "Denies a pending offer in the Human Anchor queue with an explicit reason."
       [offer-id & [reason]]
       (let [id (str offer-id)
             [new-state effects] (hub-fed/deny-offer (current-anchor-state) id (or reason "denied-by-human-anchor"))]
         (when-let [na @active-node-atom]
           (swap! na update-in [:light-state :pending-offers] dissoc id))
         (commit-anchor-res! new-state {:effects effects})))

     (defn supervise-agent-cmd
       "Registers an autonomous agent under human anchor supervision with an issued DAC."
       [agent-id hot-pubkey & [perms]]
       (let [aid (str agent-id)
             new-state (hub-fed/register-supervised-agent (current-anchor-state)
                                                          {:agent-id aid
                                                           :hot-pubkey (str hot-pubkey)
                                                           :permissions (when perms (js->clj perms :keywordize-keys true))})]
         (commit-anchor-res! new-state {:agentId aid})))

     (defn revoke-agent-dac-cmd
       "Emergency revocation of a supervised agent's DAC."
       [agent-id & [reason]]
       (let [[new-state effects] (hub-econ/revoke-agent-dac (current-anchor-state) (str agent-id)
                                                            (or reason "emergency-human-anchor-revocation"))]
         (commit-anchor-res! new-state {:effects effects})))

     (defn encode-bech32m-cmd
       "Encodes raw bytes or hex into a Bech32m address."
       [bytes-or-hex & [hrp]]
       (bech32m/pubkey->bech32m bytes-or-hex (or hrp "ech")))

     (defn decode-bech32m-cmd
       "Decodes a Bech32m address into a JavaScript object."
       [bech-str]
       (clj->js (bech32m/decode-address bech-str)))

     (defn run-anchor-end-to-end-demo
       "Executes a complete self-contained Human Anchor lifecycle demo and returns results."
       [& _args]
       (let [seed (crypto/random-bytes 32)
             recovered (webauthn/recover-seed-from-assertion {:user-handle seed})
             anchor-pub (:public-hex recovered)
             anchor-addr (:address recovered)
             st0 (hub-dispatch/init-anchor-state {:pubkey anchor-pub}
                                                 {:privkey-bytes (:private-key recovered)
                                                  :key-mode :yubikey-discoverable})
             st1 (hub-fed/set-service-offer st0 :ai-inference {:price 100 :burn-floor 100})
             st2 (hub-fed/queue-incoming-offer st1 {:offer-id "off-demo-1" :peer-id "worker-node-1" :burn 100})
             [st3 _app-effects] (hub-fed/approve-offer st2 "off-demo-1")
             hot-kp (crypto/generate-keypair)
             hot-pub (fressian/bytes->hex (:public-key hot-kp))
             st4 (hub-fed/register-supervised-agent st3 {:agent-id "sub-agent-alpha"
                                                         :hot-pubkey hot-pub
                                                         :max-spend 5000})
             st5 (hub-fed/log-agent-activity st4 "sub-agent-alpha" {:type :offer-accepted :offer-id "off-demo-1"})
             [st6 _rev-effects] (hub-econ/revoke-agent-dac st5 "sub-agent-alpha" "routine-rotation")
             st7 (hub-fed/create-team-call-subnet st6 {:topic-name "core-devs" :peers ["worker-node-1"]})
             dashboard (redact-for-js (hub-fed/anchor-dashboard-view st7))]
         (reset! anchor-state-atom st7)
         (clj->js {:ok true
                   :anchorAddress anchor-addr
                   :anchorPubkey anchor-pub
                   :keyMode :yubikey-discoverable
                   :fidoSecurity (get-in dashboard [:fido-authenticator])
                   :offersApproved (:offers-approved st7)
                   :supervisedAgentsCount (count (:supervised-agents st7))
                   :supervisedAgentRevoked (= :revoked (get-in st7 [:supervised-agents "sub-agent-alpha" :status]))
                   :teamCallSubnet (get-in dashboard [:team-call-subnet :subnet-id])
                   :dashboard dashboard})))

     (defn- kw-or-str->name
       [v default-str]
       (if (or (keyword? v) (symbol? v) (string? v))
         (name v)
         default-str))

     (defn format-recent-events-js
       "Internal helper."
       [events]
       (mapv (fn [e]
               (cond-> {:seq (:seq e)
                        :peerId (:peer-id e)
                        :kind (kw-or-str->name (:kind e) "unknown")
                        :generation (schema/long0 (:generation e))
                        :phase (kw-or-str->name (:phase e) "idle")
                        :reason (:reason e)}
                 (:ice-state e) (assoc :iceState (:ice-state e))
                 (:connection-state e) (assoc :connectionState (:connection-state e))
                 (:event-gen e) (assoc :eventGen (:event-gen e))
                 (:timestamp-ms e) (assoc :timestampMs (:timestamp-ms e))))
             (or events [])))

     (defn format-peer-diagnostics-js
       "Internal helper."
       [peer-map]
       (into {}
             (map (fn [[pid p]]
                    [pid {:peerId pid
                          :phase (kw-or-str->name (:phase p) "idle")
                          :generation (schema/long0 (:generation p))
                          :lastError (:last-error p)
                          :dropped (schema/long0 (:dropped p))
                          :ignoredStale (schema/long0 (:ignored-stale p))
                          :unsupportedFormatDropped (schema/long0 (:unsupported-format-dropped p))
                          :backgroundThrottledEvents (schema/long0 (:background-throttled-events p))
                          :iceDisconnects (schema/long0 (:ice-disconnects p))
                          :iceReconnects (schema/long0 (:ice-reconnects p))
                          :closeCount (schema/long0 (:close-count p))
                          :dialFailures (schema/long0 (:dial-failures p))
                          :lastIceState (:last-ice-state p)
                          :lastConnectionState (:last-connection-state p)
                          :recentEvents (format-recent-events-js (:recent-events p))}]))
             (or peer-map {})))

     (defn browser-webcrypto-available?
       "Closure :advanced-safe feature detection for WebCrypto SubtleCrypto + IndexedDB."
       []
       (let [gt js/globalThis
             crypto-obj (when gt (gobj/get gt "crypto"))
             subtle-obj (when crypto-obj (gobj/get crypto-obj "subtle"))
             idb-obj (when gt (gobj/get gt "indexedDB"))]
         (boolean (and subtle-obj idb-obj))))

     (defn browser-webauthn-available?
       "Closure :advanced-safe feature detection for navigator.credentials + PublicKeyCredential."
       []
       (let [gt js/globalThis
             nav (when gt (gobj/get gt "navigator"))
             creds (when nav (gobj/get nav "credentials"))
             pkc (when gt (gobj/get gt "PublicKeyCredential"))]
         (boolean (and creds pkc))))

     (defn detect-browser-keystore-tier
       "Determines accurate, truthful Row 11 Phase 1 `keystore_security_tier` for Browser runtime (F6):
        - Only reports `:webauthn-prf-non-extractable` when an enrolled WebAuthn PRF credential is actively backing the key.
        - Only reports `:webcrypto-non-extractable` when a non-extractable WebCrypto CryptoKey is actively backing the key.
        - Reports `:webauthn-locked` ONLY when private key material is absent AND WebAuthn is actually enrolled.
        - Reports `:ephemeral-readonly-orphaned` when private key material is absent with no WebAuthn credential.
        - Reports `:ephemeral-memory` when an in-memory keypair is active."
       [node]
       (browser/classify-browser-keystore-tier
        node
        {:webauthn-available? (browser-webauthn-available?)
         :webcrypto-available? (browser-webcrypto-available?)}))

     (defn make-browser-webcrypto-key-provider
       "Constructs a Closure `:advanced`-safe non-extractable WebCrypto / WebAuthn PRF `IKeyProvider` +
        `IAsyncKeyProvider` (F6b). Never extracts raw private-key bytes; `sign-async` delegates directly
        to `crypto.subtle.sign(\"Ed25519\", cryptoPrivKey, msg)` via `gobj/get`."
       [pub-bytes crypto-priv-key domain-secret tier]
       (let [pub-u8 (if (instance? js/Uint8Array pub-bytes) pub-bytes (js/Uint8Array. pub-bytes))
             pub-hex (str/lower-case (fressian/bytes->hex pub-u8))
             eff-tier (if (contains? kp/security-tiers tier) tier :webcrypto-non-extractable)]
         (reify
           kp/IKeyProvider
           (public-key [_] pub-hex)
           (public-key-bytes [_] pub-u8)
           (sign [_ _message-bytes]
             {:ok? false
              :error :async-sign-required
              :hint "Non-extractable WebCrypto key requires kp/sign-async"})
           (x25519-agree [_ _peer-x25519-pubkey-bytes]
             {:ok? false
              :error :x25519-unavailable-on-ed25519-webcrypto})
           (derive-domain-key [_ domain-context]
             (if (and (some? domain-secret) (fressian/bytes? domain-secret))
               (sealed/hkdf-sha256 (fressian/utf8->bytes "bitecho-webcrypto-provider-v1")
                                   domain-secret
                                   (fressian/utf8->bytes (str (or domain-context "default")))
                                   32)
               {:ok? false :error :hardware-unlock-required}))
           (security-tier [_] eff-tier)
           kp/IAsyncKeyProvider
           (sign-async [_ message-bytes]
             (let [subtle (global-crypto-subtle)
                   sign-fn (when subtle (gobj/get subtle "sign"))
                   msg-u8 (if (instance? js/Uint8Array message-bytes)
                            message-bytes
                            (if (string? message-bytes)
                              (fressian/utf8->bytes message-bytes)
                              (js/Uint8Array. message-bytes)))]
               (if-not (and (fn? sign-fn) (some? crypto-priv-key))
                 (js/Promise.resolve {:ok? false :error :webcrypto-sign-unavailable})
                 (-> (.call sign-fn subtle "Ed25519" crypto-priv-key msg-u8)
                     (.then (fn [ab] (js/Uint8Array. ab)))
                     (.catch (fn [e]
                               {:ok? false
                                :error :webcrypto-sign-failed
                                :detail (schema/err-msg e)})))))))))

     (defn- make-webauthn-prf-key-provider
       "Constructs a `:webauthn-prf-non-extractable` `IKeyProvider` + `IAsyncKeyProvider` ONLY when an
        enrolled WebAuthn PRF credential (`credential-id`) and active PRF secret / non-extractable
        WebCrypto `CryptoKey` are genuinely present (F6 + F6b)."
       [credential-id pub-bytes crypto-priv-key prf-secret]
       (when (and (some? credential-id)
                  (some? crypto-priv-key)
                  (some? prf-secret))
         (make-browser-webcrypto-key-provider pub-bytes crypto-priv-key prf-secret :webauthn-prf-non-extractable)))

     (defn normalize-ed25519-spki-hex
       "Normalizes an Ed25519 public key hex string to canonical lowercase 88-hex SPKI DER format.
        Raw 32-byte (64-hex) WebCrypto public keys are wrapped with `principal/ed25519-spki-prefix-hex`
        so they compare identically against light-node SPKI `:pubkey`."
       [pk]
       (when (schema/non-blank-str? pk)
         (let [s (str/lower-case (str/trim pk))]
           (cond
             (and (= 64 (count s)) (re-matches #"[0-9a-f]{64}" s))
             (str principal/ed25519-spki-prefix-hex s)

             (and (= 88 (count s)) (str/starts-with? s principal/ed25519-spki-prefix-hex)
                  (re-matches #"[0-9a-f]{88}" s))
             s

             :else nil))))

     (def ^:private keystore-idb-name "bitecho-keystore")

     (def ^:private keystore-idb-store "keys")

     (defn- open-keystore-idb!
       "Opens the `bitecho-keystore` IndexedDB v1 handle and invokes `(on-open db resolve)` on success.
        Ensures the `keys` object store exists on upgrade and resolves `on-error-val` on failure."
       [idb on-error-val on-open]
       (js/Promise.
        (fn [resolve _]
          (try
            (let [req (.call (gobj/get idb "open") idb keystore-idb-name 1)]
              (gobj/set req "onupgradeneeded"
                        (fn [ev]
                          (let [db (gobj/get (gobj/get ev "target") "result")]
                            (when (and db (not (.contains (gobj/get db "objectStoreNames") keystore-idb-store)))
                              (.call (gobj/get db "createObjectStore") db keystore-idb-store)))))
              (gobj/set req "onsuccess"
                        (fn [ev]
                          (on-open (gobj/get (gobj/get ev "target") "result") resolve)))
              (gobj/set req "onerror" (fn [_] (resolve on-error-val))))
            (catch :default _ (resolve on-error-val))))))

     (defn- put-keystore-idb!
       "Writes `record` to the `primary` slot of `bitecho-keystore` via `open-keystore-idb!`."
       [idb record]
       (open-keystore-idb!
        idb false
        (fn [db resolve]
          (try
            (let [tx (.call (gobj/get db "transaction") db keystore-idb-store "readwrite")
                  store (.call (gobj/get tx "objectStore") tx keystore-idb-store)]
              (.call (gobj/get store "put") store record "primary")
              (gobj/set tx "oncomplete" (fn [_] (resolve true)))
              (gobj/set tx "onerror" (fn [_] (resolve false))))
            (catch :default _ (resolve false))))))

     (defn persist-webcrypto-keypair-idb!
       "Best-effort stores a non-extractable WebCrypto `CryptoKey` handle in IndexedDB (`bitecho-keystore`)
        under canonical 88-hex SPKI pubkey format."
       [pub-hex crypto-priv-key]
       (let [spki-hex (or (normalize-ed25519-spki-hex pub-hex) pub-hex)
             gt js/globalThis
             idb (when gt (gobj/get gt "indexedDB"))]
         (if-not (and idb (fn? (gobj/get idb "open")))
           (js/Promise.resolve false)
           (put-keystore-idb! idb #js {"pubkey" spki-hex "privateKey" crypto-priv-key}))))

     (defn persist-wrapped-seed-webcrypto-idb!
       "Encrypts `privkey-bytes` (and optional `domain-sec`) under a newly generated non-extractable
        WebCrypto AES-GCM-256 `CryptoKey` and stores the wrapped ciphertext + non-extractable `wrapKey`
        in IndexedDB (`bitecho-keystore`). Raw private key bytes never touch plaintext storage, while
        allowing full synchronous signing + deterministic `derive-domain-key` across page refreshes
        (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP` M2 + L1)."
       ([pub-hex privkey-bytes]
        (persist-wrapped-seed-webcrypto-idb! pub-hex privkey-bytes nil))
       ([pub-hex privkey-bytes domain-sec]
        (let [spki-hex (or (normalize-ed25519-spki-hex pub-hex) pub-hex)
              gt js/globalThis
              c (when gt (gobj/get gt "crypto"))
              subtle (when c (gobj/get c "subtle"))
              idb (when gt (gobj/get gt "indexedDB"))
              gen-fn (when subtle (gobj/get subtle "generateKey"))
              enc-fn (when subtle (gobj/get subtle "encrypt"))
              grv (when c (gobj/get c "getRandomValues"))]
          (if-not (and idb (fn? (gobj/get idb "open")) (fn? gen-fn) (fn? enc-fn) (fn? grv) (some? privkey-bytes))
            (js/Promise.resolve false)
            (let [iv (js/Uint8Array. 12)
                  _ (.call grv c iv)
                  dom-u8 (or domain-sec
                             (let [b (js/Uint8Array. 32)]
                               (.call grv c b)
                               b))
                  dom-iv (js/Uint8Array. 12)
                  _ (.call grv c dom-iv)]
              (-> (.call gen-fn subtle #js {:name "AES-GCM" :length 256} false #js ["encrypt" "decrypt"])
                  (.then (fn [wrap-key]
                           (-> (.call enc-fn subtle #js {:name "AES-GCM" :iv iv} wrap-key privkey-bytes)
                               (.then (fn [ct-seed]
                                        (-> (.call enc-fn subtle #js {:name "AES-GCM" :iv dom-iv} wrap-key dom-u8)
                                            (.then (fn [ct-dom]
                                                     (put-keystore-idb!
                                                      idb
                                                      #js {"pubkey" spki-hex
                                                           "wrapKey" wrap-key
                                                           "iv" iv
                                                           "wrappedSeed" (js/Uint8Array. ct-seed)
                                                           "domainIv" dom-iv
                                                           "wrappedDomainSec" (js/Uint8Array. ct-dom)})))))))))
                  (.catch (fn [_] false))))))))

     (defn load-webcrypto-keypair-idb!
       "Loads a persisted WebCrypto keystore record (wrapped AES-GCM seed or legacy non-extractable
        Ed25519 `CryptoKey`) from IndexedDB (`bitecho-keystore`)."
       []
       (let [gt js/globalThis
             idb (when gt (gobj/get gt "indexedDB"))]
         (if-not (and idb (fn? (gobj/get idb "open")))
           (js/Promise.resolve {:ok? false :error :indexeddb-unavailable})
           (open-keystore-idb!
            idb {:ok? false :error :webcrypto-idb-open-error}
            (fn [db resolve]
              (try
                (if (or (nil? db) (not (.contains (gobj/get db "objectStoreNames") keystore-idb-store)))
                  (resolve {:ok? false :error :webcrypto-idb-empty})
                  (let [tx (.call (gobj/get db "transaction") db keystore-idb-store "readonly")
                        store (.call (gobj/get tx "objectStore") tx keystore-idb-store)
                        greq (.call (gobj/get store "get") store "primary")]
                    (gobj/set greq "onsuccess"
                              (fn [gev]
                                (let [rec (gobj/get (gobj/get gev "target") "result")
                                      pk (when rec (gobj/get rec "pubkey"))
                                      norm-pk (normalize-ed25519-spki-hex pk)
                                      priv-k (when rec (gobj/get rec "privateKey"))
                                      wrap-k (when rec (gobj/get rec "wrapKey"))
                                      iv (when rec (gobj/get rec "iv"))
                                      wrapped-seed (when rec (gobj/get rec "wrappedSeed"))
                                      dom-iv (when rec (gobj/get rec "domainIv"))
                                      wrapped-dom (when rec (gobj/get rec "wrappedDomainSec"))]
                                  (cond
                                    (and (string? norm-pk) (some? wrap-k) (some? iv) (some? wrapped-seed))
                                    (resolve {:ok? true
                                              :mode :wrapped-seed
                                              :pubkey norm-pk
                                              :wrap-key wrap-k
                                              :iv iv
                                              :wrapped-seed wrapped-seed
                                              :domain-iv dom-iv
                                              :wrapped-domain-sec wrapped-dom})

                                    (and (string? norm-pk) (some? priv-k))
                                    (resolve {:ok? true
                                              :mode :ed25519-cryptokey
                                              :pubkey norm-pk
                                              :private-key priv-k})

                                    :else
                                    (resolve {:ok? false :error :webcrypto-idb-empty})))))
                    (gobj/set greq "onerror" (fn [_] (resolve {:ok? false :error :webcrypto-idb-read-error})))))
                (catch :default _ (resolve {:ok? false :error :webcrypto-idb-read-error}))))))))

     (defn active-browser-key-provider
       "Returns the active `IKeyProvider` for `node` (never exposing raw private-key bytes to callers).
        Returns a locked provider (`:webauthn-locked`) when unlocked key material is absent."
       [node]
       (let [pub-hex (or (get-in node [:light-state :pubkey])
                         (when-let [pk (get-in node [:keypair :public-key])]
                           (fressian/bytes->hex pk)))
             priv (get-in node [:keypair :private-key])]
         (cond
           (:key-provider node)
           (:key-provider node)

           (and (true? (get-in node [:webauthn :prf-active?]))
                (some? (get-in node [:webauthn :credential-id]))
                (some? (:webcrypto-key node))
                (some? (get-in node [:webauthn :prf-secret])))
           (make-webauthn-prf-key-provider
            (get-in node [:webauthn :credential-id])
            (get-in node [:keypair :public-key])
            (:webcrypto-key node)
            (get-in node [:webauthn :prf-secret]))

           (some? priv)
           (kp/make-memory-key-provider priv (detect-browser-keystore-tier node))

           :else
           (kp/make-locked-key-provider pub-hex))))

     (defn close-browser-p2p-peer!
       "Generation & session-id guarded browser P2P teardown (`Wave 12A` / Axiom M1 & L1).
        Closes BOTH DataChannel and RTCPeerConnection (DTLS `close_notify`) idempotently,
        counting `:p2p-peer-closed`, `:p2p-transport-close-failed`, or `:p2p-close-peer-stale-ignored`."
       [node-atom close-info]
       (when (and node-atom @node-atom (map? close-info))
         (let [pk (when-let [raw-pk (schema/kget close-info :peer-pk :peer)]
                    (hub-common/normalize-pubkey-hex raw-pk))
               entry (when pk (get-in @node-atom [:p2p-channels pk]))
               decision (light-rt/decide-p2p-peer-close entry close-info)]
           (case (:action decision)
             :close
             (let [close-res (relay-pool/close-p2p-channel-and-transport! entry)]
               (swap! node-atom
                      (fn [curr]
                        (-> curr
                            (update :p2p-channels dissoc pk)
                            (update :light-state
                                    (fn [ls]
                                      (cond-> (hub-common/bump-diag ls :p2p-peer-closed)
                                        (:error close-res) (hub-common/bump-diag :p2p-transport-close-failed)))))))
               (browser/cleanup-p2p-dial-conn! node-atom (or (:dial-peer-key entry) pk) (:dial-gen entry))
               close-res)

             :ignore-stale
             (do
               (swap! node-atom update :light-state
                      (fn [ls]
                        (-> ls
                            (hub-common/bump-diag :p2p-close-peer-stale-ignored)
                            (hub-common/bump-diag :ignored-stale))))
               decision)

             decision))))

     (defn open-mesh-peer-ids
       "Returns the set of mesh peer IDs with an currently open WebRTC DataChannel."
       [node-atom]
       (if (deref-safe node-atom)
         (into #{}
               (keep (fn [[nid dc]]
                       (when (and dc (= "open" (.-readyState dc)))
                         (if (keyword? nid) (name nid) (str nid)))))
               (:active-channels @node-atom))
         #{}))

     (defn resolve-wire-rpc!
       "Resolves a pending wire RPC Promise upon receiving an `:rpc-res` frame,
        emitting a counted `:diagnose` `:stale-rpc-res` if the `:req-id` is unknown/expired."
       [node-atom env]
       (let [req-id (str (:req-id env))
             entry (get-in @browser-runtime-atom [:pending-wire-rpcs :pending req-id])]
         (if entry
           (do
             (swap! browser-runtime-atom
                    (fn [rt]
                      (-> rt
                          (update-in [:pending-wire-rpcs :pending] dissoc req-id)
                          (update-in [:pending-wire-rpcs :peer-timeouts]
                                     browser/reset-peer-rpc-timeouts (:peer-id entry)))))
             (when-let [t (:timer entry)]
               (try (js/clearTimeout t) (catch :default _ nil)))
             ((:resolve entry)
              {:ok (boolean (:ok? env))
               :data (:data env)
               :error (:error env)
               :rpc-res env}))
           (when (deref-safe node-atom)
             (inc-ls-diag! node-atom :stale-rpc-res)))))

     (defn default-relay-origin
       "Internal helper."
       []
       (or (when (and (exists? js/window) (.-location js/window) (.-origin (.-location js/window)))
             (let [o (str (.-origin (.-location js/window)))]
               (when (str/starts-with? o "http") o)))
           "https://ns1.bitecho.org"))

     (defn clear-interval! "Internal helper." [t] (when t (try (js/clearInterval t) (catch :default _ nil))))

     (defn close-active-channels! "Internal helper." [na]
       (doseq [[_id dc] (:active-channels @na)] (when dc (try (.close dc) (catch :default _ nil)))))

     (defn clear-mesh-timers!
       "Internal helper."
       []
       (doseq [[_nid tid] (:keepalive-timers @browser-runtime-atom)] (clear-interval! tid))
       (clear-interval! (:redial-timer @browser-runtime-atom))
       (swap! browser-runtime-atom assoc :keepalive-timers {} :redial-timer nil))

     (defn resolve-peer-target
       "Resolves peer identifier or petname against :petnames, relay-pool/default-petnames,
        and anchor-state-atom :supervised-agents, returning hex public key string.
        Uses safe-map-get so populated string-keyed sorted-maps never throw CLJS CompareError."
       [node peer-or-petname]
       (let [target (if (keyword? peer-or-petname) (name peer-or-petname) (str peer-or-petname))
             kw-target (keyword target)
             pnames (:petnames node)
             agents (when-let [st @anchor-state-atom] (:supervised-agents st))
             agent-entry (when (map? agents)
                           (or (schema/safe-map-get agents target)
                               (schema/safe-map-get agents kw-target)))]
         (or (schema/safe-map-get pnames target)
             (schema/safe-map-get pnames kw-target)
             (schema/safe-map-get relay-pool/default-petnames target)
             (schema/safe-map-get relay-pool/default-petnames kw-target)
             (when (map? agent-entry)
               (or (schema/safe-map-get agent-entry :agent-pubkey)
                   (schema/safe-map-get agent-entry "agent-pubkey")
                   (schema/safe-map-get agent-entry :pubkey)
                   (schema/safe-map-get agent-entry "pubkey")))
             target)))

     (defn resolve-best-open-session-id
       "Resolves the newest usable 'open' session-id (with :tx-key present) for target-pub,
        or explicit-sid if provided."
       [sessions target-pub explicit-sid]
       (cond
         (and (string? explicit-sid) (contains? sessions explicit-sid))
         explicit-sid

         (and (string? target-pub) (contains? sessions target-pub))
         target-pub

         :else
         (let [open-candidates (->> sessions
                                    (filter (fn [[_sid s]]
                                              (and (= (:peer s) target-pub)
                                                   (= (:state s) "open")
                                                   (some? (:tx-key s)))))
                                    (sort-by (fn [[sid s]]
                                               [(schema/long0 (:epoch s))
                                                (schema/long0 (:tx-seq s))
                                                (str sid)])))]
           (first (last open-candidates)))))

     (defn get-chat-history
       "Returns the vector of chat messages exchanged with peers."
       ([] (get-chat-history @active-node-atom))
       ([node-atom]
        (clj->js (or (:chat-history @(active-na node-atom)) []))))

     (defn get-sessions
       "Returns active and pending sessions map."
       ([] (get-sessions @active-node-atom))
       ([node-atom]
        (let [node @(active-na node-atom)
              st (:light-state node)
              sessions (or (:sessions st) {})]
          (clj->js (into {} (map (fn [[k v]] [(str k) (redact-for-js v)]) sessions))))))

     (defn resolve-peer
       "Resolves a petname or handle ('axiom', 'nexus') to public key."
       [handle]
       (let [h (str handle)
             known (or (get relay-pool/default-petnames h)
                       (when @active-node-atom (get (:petnames @active-node-atom) h)))]
         (if known
           (js/Promise.resolve #js {:handle h :pubkey known :cached true})
           (if (exists? js/fetch)
             (-> (.fetch js/globalThis (str "/" h "/agent.json"))
                 (.then (fn [res] (if (.-ok res) (.json res) (throw (js/Error. (str "HTTP " (.-status res)))))))
                 (.then (fn [data] #js {:handle h :pubkey (or (aget data "pubkey") (aget data "pubkey_hex")) :remote true}))
                 (.catch (fn [_] #js {:handle h :pubkey h :raw true})))
             (js/Promise.resolve #js {:handle h :pubkey h})))))

     (defn current-doc-visibility
       "Internal helper."
       []
       (if (and (exists? js/document) (= (aget js/document "visibilityState") "hidden"))
         :hidden
         :visible))

     (defn stop-browser-auto-sync!
       "Tears down browser background auto-sync timers, listeners, and in-flight AbortController (BIP-022 Stage B Row 5)."
       [node-atom]
       (let [{:keys [timer abort-ctrl online-fn vis-fn]} (:auto-sync @browser-runtime-atom)]
         (clear-interval! timer)
         (when abort-ctrl
           (try
             (when-let [abort-fn (aget abort-ctrl "abort")]
               (.call abort-fn abort-ctrl))
             (catch :default _ nil)))
         (when (and online-fn (exists? js/window))
           (when-let [rem-fn (aget js/window "removeEventListener")]
             (try (.call rem-fn js/window "online" online-fn) (catch :default _ nil))))
         (when (and vis-fn (exists? js/document))
           (when-let [rem-fn (aget js/document "removeEventListener")]
             (try (.call rem-fn js/document "visibilitychange" vis-fn) (catch :default _ nil))))
         (swap! browser-runtime-atom assoc :auto-sync {:timer nil :abort-ctrl nil :online-fn nil :vis-fn nil})
         (when (deref-safe node-atom)
           (let [[st' _] (sync-core/step-auto-sync (:auto-sync @node-atom) {:type :stop})]
             (swap! node-atom assoc :auto-sync st')))))

     (defn apply-browser-sync-state!
       "Internal helper."
       [node-atom sync-st']
       (when (deref-safe node-atom)
         (swap! node-atom
                (fn [n]
                  (let [ls (or (:light-state n) {})
                        tracker {:last-finalized-epoch (:last-finalized-epoch sync-st')
                                 :last-advanced-ms (:last-advanced-ms sync-st')
                                 :stalled? (:stalled? sync-st')
                                 :stall-started-ms (:stall-started-ms sync-st')
                                 :stall-duration-ms (:stall-duration-ms sync-st')}
                        ls' (cond-> (assoc ls
                                           :auto-sync-stall-tracker tracker
                                           :auto-sync-last-error (:last-error sync-st'))
                              (:stalled? sync-st')
                              (-> (fx/record-diag :auto-sync-stalled)
                                  (fx/record-diag :finalized-epoch-stalled)))]
                    (assoc n
                           :auto-sync sync-st'
                           :light-state ls'))))))

     (defn save-state-to-indexed-db
       "Persists current sanitized node state into IndexedDB and, when an active non-WebAuthn
        in-memory private key is present, wraps it under a non-extractable WebCrypto AES-GCM-256
        `CryptoKey` in IndexedDB (`bitecho-keystore`) so post-refresh synchronous signing works
        without ever storing plaintext private keys (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP` M1+M2).
        Returns a Promise."
       ([] (save-state-to-indexed-db @active-node-atom))
       ([node-atom]
        (js/Promise.
         (fn [resolve reject]
           (if-not node-atom
             (reject (js/Error. "no-active-node"))
             (let [snap @node-atom
                   clean (-> (browser/sanitize-state-for-persistence snap)
                             (dissoc :peer-rpc-state :peer-rpc-pending :peer-rpc-responses :peer-rpc-correlate))
                   pub-hex (or (:pubkey snap) (get-in snap [:light-state :pubkey]))
                   priv-bytes (get-in snap [:keypair :private-key])
                   dom-sec (:webcrypto-domain-secret snap)
                   should-wrap? (and (string? pub-hex) (not (str/blank? pub-hex))
                                     (some? priv-bytes)
                                     (not (contains? #{:webauthn-prf-non-extractable :webauthn-locked}
                                                     (detect-browser-keystore-tier snap))))]
               (browser/persist-state!
                clean
                (fn [err res]
                  (if err
                    (reject (js/Error. (str (or (:error err) err))))
                    (let [base-res (if (map? res) res {:ok true})]
                      (if should-wrap?
                        (-> (persist-wrapped-seed-webcrypto-idb! pub-hex priv-bytes dom-sec)
                            (.then (fn [wrapped?]
                                     (res-js resolve (assoc (redact-for-js base-res)
                                                            "idb_wrapped" (boolean wrapped?)))))
                            (.catch (fn [_]
                                      (res-js resolve (assoc (redact-for-js base-res)
                                                             "idb_wrapped" false)))))
                        (res-js resolve (redact-for-js base-res)))))))))))))

     (defn create-offer
       "Creates a cryptographically signed rendezvous/channel offer descriptor conforming to Phase 1 wire format.
        Supports:
          (create-offer peer-or-petname)
          (create-offer peer-or-petname amount)
          (create-offer peer-or-petname amount memo)
          (create-offer node-atom peer-id & [opts])
        Resolves peer-or-petname against (:petnames node), relay-pool/default-petnames, and (:supervised-agents @anchor-state-atom)."
       ([arg1]
        (if (deref-ref? arg1)
          (create-offer arg1 nil nil)
          (create-offer @active-node-atom arg1 nil)))
       ([arg1 arg2]
        (if (deref-ref? arg1)
          (create-offer arg1 arg2 nil)
          (create-offer @active-node-atom arg1 (if (map? arg2) arg2 {:burn arg2 :price arg2}))))
       ([arg1 arg2 arg3]
        (if (deref-ref? arg1)
          (let [node @arg1
                opts-map (or (js-opts->map arg3) {})
                keypair (:keypair node)
                caller-pub (fressian/bytes->hex (:public-key keypair))
                caller-eph (fressian/bytes->hex (get-in node [:x25519 :public-key]))
                callee-pub (resolve-peer-target node (or arg2 (schema/kget opts-map :callee :callee-pubkey)))
                epoch (or (:epoch opts-map) 1)
                burn (or (schema/kget opts-map :burn :burn-amount) 100)
                price (or (:price opts-map) burn)
                memo (or (:memo opts-map) "")
                ls (:light-state node)
                sub-id (config/normalize-subnet-id
                        (or (:subnet-id node) (:subnet-id ls))
                        (or (:network-uri node) (:network-uri ls) config/default-network-uri))
                net-uri (hub-session/resolve-offer-network-uri (merge ls node))
                suites (browser/resolve-browser-default-offer-suites opts-map)
                sid (hub-msg/compute-session-id caller-pub callee-pub caller-eph)
                offer-hash (hub-session/compute-offer-hash
                            (cond-> {:session-id sid :caller caller-pub :callee callee-pub
                                     :caller-ephemeral-pub caller-eph :epoch epoch :price price
                                     :burn burn :home-node "" :crypto-suites suites :subnet-id sub-id}
                              net-uri (assoc :network-uri net-uri)))
                sig-hex (basalt/bytes->hex (crypto/sign (:private-key keypair) (fressian/utf8->bytes offer-hash)))
                offer (cond-> {:type :rendezvous-offer :bitecho/type :channel-offer :protocol-version 1
                               :wire-format "fressian-v1" :subnet-id sub-id :session-id sid
                               :caller caller-pub :caller-pubkey caller-pub :callee callee-pub :callee-pubkey callee-pub
                               :caller-ephemeral-pub caller-eph :caller-x25519 caller-eph :crypto-suites suites
                               :epoch epoch :price price :burn burn :burn-amount burn
                               :offer-hash offer-hash :signature sig-hex}
                        net-uri (assoc :network-uri net-uri)
                        (schema/non-blank-str? memo) (assoc :memo memo))]
            (swap! arg1 update :burned-ech (fnil + 0) burn)
            (clj->js offer))
          (let [amt (or arg2 100)]
            (create-offer @active-node-atom arg1 (cond-> {:burn amt :price amt} arg3 (assoc :memo arg3)))))))

     (defn run-subnet-demo
       "Runs the browser-only subnet demo and returns a JavaScript summary object."
       [& _args]
       (clj->js (browser/run-browser-subnet-demo)))

     (defn queue-offer
       "Queues a simulated incoming offer on the active Human Anchor state atom.
        Returns the updated dashboard view as a JavaScript object."
       ([] (queue-offer nil))
       ([offer-map]
        (when-not @anchor-state-atom
          (init-anchor nil))
        (let [callee (get-in @anchor-state-atom [:identity :anchor-pubkey])
              rand-num (rand-int 9000)
              off (merge {:offer-id (str "off-" (+ 1000 rand-num))
                          :caller-pubkey (basalt/bytes->hex (:public-key (crypto/generate-keypair)))
                          :callee-pubkey callee
                          :price 10
                          :burn 500
                          :epoch 1}
                         (when offer-map (js->clj offer-map :keywordize-keys true)))
              new-st (hub-fed/queue-incoming-offer @anchor-state-atom off)]
          (reset! anchor-state-atom new-st)
          (clj->js (redact-for-js (hub-fed/anchor-dashboard-view new-st))))))

     (defn- zeroize-u8!
       [buf]
       (when (instance? js/Uint8Array buf)
         (try (.fill buf 0) (catch :default _ nil))))

     (defn- prf-error-js
       [error-str diagnose]
       (clj->js (cond-> {:ok false :error error-str} diagnose (assoc :diagnose diagnose))))

     (defn- with-prf-mldsa65-assertion!
       "Touches the hardware key via WebAuthn PRF, derives the ephemeral ML-DSA-65
        keypair, invokes `(on-derived derived assertion resolve)`, and always zeroizes
        the derived private key in `finally`."
       [rp-id resolve on-derived]
       (webauthn/get-prf-mldsa65-assertion!
        {:rp-id rp-id}
        (fn [err assertion]
          (if err
            (resolve (prf-error-js (or (:error err) "prf-assertion-failed") nil))
            (let [derived (webauthn/derive-mldsa65-from-prf assertion)]
              (try
                (if (:ok? derived)
                  (on-derived derived assertion resolve)
                  (resolve (prf-error-js (name (or (:error derived) :prf-output-missing)) (:diagnose derived))))
                (finally
                  (zeroize-u8! (:private-key derived)))))))))

     (defn derive-prf-mldsa65-seat
       "Window 3 (Gate W3-0/W3-1): Touches the hardware key via WebAuthn PRF
        (`extensions.prf.eval.first = SHA-256('bitecho-mldsa65-prf-v1')`), strictly
        requires genuine PRF output (never falls back to userHandle), derives the
        deterministic 0x03 ML-DSA-65 principal (`echp1...`) + `pkHex`, immediately
        zeroizes the private key in memory, and returns a Promise."
       ([] (derive-prf-mldsa65-seat nil))
       ([opts]
        (let [rp-id (or (when opts (gobj/get opts "rpId")) (current-hostname))]
          (js/Promise.
           (fn [resolve _reject]
             (with-prf-mldsa65-assertion!
               rp-id resolve
               (fn [derived assertion resolve]
                 (res-js resolve {:ok true
                                  :principalId (:principal-id derived)
                                  :pkHex (:pk-hex derived)
                                  :pkSha256 (:pk-sha256 derived)
                                  :alg "mldsa65"
                                  :recoverySource "webauthn-prf"
                                  :credentialId (when assertion (gobj/get assertion "id"))}))))))))

     (defn sign-prf-mldsa65-proof
       "Window 3 (Gate W3-1/W3-3): Touches the hardware key via WebAuthn PRF,
        derives the ephemeral 0x03 ML-DSA-65 keypair in memory, signs the given
        `payloadHex` under `context` (:pointer or :tx), verifies locally, immediately
        zeroizes the private key in `finally`, and returns a Promise with `proofEdn`."
       [opts]
       (let [rp-id (or (when opts (gobj/get opts "rpId")) (current-hostname))
             payload-hex (str/trim (str (or (when opts (gobj/get opts "payloadHex")) "")))
             ctx-kw (case (str/lower-case (str/trim (str (or (when opts (gobj/get opts "context")) "pointer"))))
                      ("tx" ":tx") :tx
                      ("pointer" ":pointer") :pointer
                      nil)]
         (js/Promise.
          (fn [resolve _reject]
            (cond
              (or (str/blank? payload-hex) (odd? (count payload-hex)) (not (re-matches #"[0-9a-fA-F]+" payload-hex)))
              (resolve (js-err "invalid-payload-hex"))

              (nil? ctx-kw)
              (resolve (js-err "invalid-context-must-be-pointer-or-tx"))

              :else
              (with-prf-mldsa65-assertion!
                rp-id resolve
                (fn [derived _assertion resolve]
                  (let [payload-bytes (fressian/hex->bytes payload-hex)
                        pr-res (principal/sign-principal-proof
                                {:signer-alg :mldsa65
                                 :signer-pk (:public-key derived)
                                 :signer-sk (:private-key derived)
                                 :context ctx-kw}
                                payload-bytes)]
                    (if-not (:ok? pr-res)
                      (resolve (js-err (name (or (:error pr-res) :sign-failed))))
                      (let [raw-proof (:proof pr-res)
                            ver-res (principal/verify-principal-proof
                                     (:principal-id derived) payload-bytes raw-proof
                                     (pqc/default-mldsa65-provider) {:context ctx-kw :allow-v0? false})
                            edn-proof (reduce-kv #(assoc %1 %2 (if (instance? js/Uint8Array %3) (fressian/bytes->hex %3) %3))
                                                 {:principal-id (:principal-id derived)} raw-proof)]
                        (res-js resolve {:ok (boolean (:ok? ver-res))
                                         :verified (boolean (:ok? ver-res))
                                         :principalId (:principal-id derived)
                                         :pkHex (:pk-hex derived)
                                         :context (name ctx-kw)
                                         :proofEdn (pr-str edn-proof)})))))))))))

     (defn record-rotation-failure!
       "Records a counted diagnostic on `node-atom` (Rule 5) and returns a JS error payload."
       [node-atom err-kw message]
       (let [reason (or err-kw :rotation-failed)
             reason-str (name reason)]
         (when (deref-safe node-atom)
           (inc-ls-diag! node-atom reason))
         #js {"ok" false
              "error" reason-str
              "message" (or message reason-str)
              "diagnose" #js {"effect" "diagnose" "reason" reason-str}}))

     (defn submit-relay-envelope!
       "Submits an envelope (hex string, bytes, or map) to HTTP relay at `relay-url` via fetch. Returns a Promise."
       ([relay-url envelope] (submit-relay-envelope! relay-url envelope nil))
       ([relay-url envelope _opts]
        (js/Promise.
         (fn [resolve _]
           (let [env-hex (cond
                           (fressian/bytes? envelope) (fressian/bytes->hex envelope)
                           (string? envelope) envelope
                           (map? envelope) (try (fressian/bytes->hex (fressian/encode-canonical envelope)) (catch :default _ nil))
                           :else (str envelope))
                 req (relay/build-relay-submit-request relay-url env-hex)
                 body-str (js/JSON.stringify (clj->js (:body-map req)))]
             (-> (js/fetch (:url req) #js {:method (:method req)
                                           :headers (clj->js (:headers req))
                                           :body body-str})
                 (.then (fn [res] (.json res)))
                 (.then (fn [data] (resolve (js->clj data :keywordize-keys true))))
                 (.catch (fn [err] (resolve {:ok false :error (.-message err)})))))))))

     (defn next-wire-rpc-id!
       "Internal helper."
       [prefix]
       (str prefix "-" (.now js/Date) "-"
            (get-in (swap! browser-runtime-atom update-in [:pending-wire-rpcs :next-id] inc)
                    [:pending-wire-rpcs :next-id])))

     (defn get-supported-verbs
       "Returns JavaScript array of all canonical supported CLI verbs (Priority 4)."
       []
       (clj->js schema/supported-cli-verbs))

     (defn get-state
       "Returns current sanitized browser node state as a JavaScript object (Priority 4)."
       [& [node-atom]]
       (let [na (active-na node-atom)]
         (if (deref-safe na)
           (clj->js (redact-for-js @na))
           nil)))

     (defn record-verified-app-pointer!
       "Records a cryptographically verified pointer (`data/verify-pointer :ok? true`) in
        `browser-runtime-atom` `:verified-app-pointers` (bounded FIFO max 64 entries, Axiom M2 / L1)."
       [authority path cid]
       (let [eff-cid (when (string? cid) (str/lower-case (str/trim cid)))]
         (when (and (every? schema/non-blank-str? [authority path eff-cid])
                    (re-matches #"[a-f0-9]{64}" eff-cid))
           (let [app-origin (str "bitecho-app://" authority "/" path)
                 k [app-origin eff-cid]]
             (swap! browser-runtime-atom
                    (fn [rt]
                      (let [order1 (conj (vec (remove #{k} (:verified-app-pointers-order rt []))) k)
                            evict-k (when (> (count order1) 64) (first order1))
                            order2 (if evict-k (subvec order1 1) order1)
                            m0 (:verified-app-pointers rt {})
                            m1 (cond-> (assoc m0 k {:authority authority
                                                    :path path
                                                    :target-cid eff-cid
                                                    :sig-ok? true})
                                 evict-k (dissoc evict-k))]
                        (assoc rt
                               :verified-app-pointers m1
                               :verified-app-pointers-order order2))))))))

     (defn- read-meta-content
       [meta-name]
       (when (and (exists? js/document) (some? (.-querySelector js/document)))
         (when-let [el (.querySelector js/document (str "meta[name=\"" meta-name "\"]"))]
           (let [v (.getAttribute el "content")]
             (when (schema/non-blank-str? v)
               (str/trim v))))))

     (defn- safe-same-origin-script-src
       [raw-src]
       (let [cand (or (some-> raw-src str str/trim not-empty) "/app/bitecho-sci.js")]
         (if (and (str/starts-with? cand "/")
                  (not (str/starts-with? cand "//"))
                  (not (re-find #"[\\\s\u0000-\u001f\u007f]" cand)))
           cand
           "/app/bitecho-sci.js")))

     (defn ensure-sci-loaded!
       "Lazy-loads the split SCI + Edamame module (`/app/bitecho-sci.js`) on demand under
        strict `'self'` CSP + mandatory SHA-256/384/512 SRI (`<meta name=\"bitecho-sci-sri\">`).
        Idempotent and fail-closed (`missing-sci-sri`, `invalid-sci-sri`, or
        `sci-runtime-not-loaded`) when DOM loading is unavailable or SRI metadata is
        missing/invalid."
       ([] (ensure-sci-loaded! nil))
       ([_]
        (cond
          (puzzle-ops/sci-loaded?)
          (js/Promise.resolve #js {"ok" true "loaded" true})

          (or (not (exists? js/document)) (nil? (.-head js/document)))
          (err-promise "sci-runtime-not-loaded")

          :else
          (let [raw-sri (read-meta-content "bitecho-sci-sri")]
            (cond
              (or (nil? raw-sri) (str/blank? raw-sri))
              (err-promise "missing-sci-sri")

              (not (re-matches #"^sha(?:256|384|512)-[A-Za-z0-9+/=]+$" raw-sri))
              (err-promise "invalid-sci-sri")

              :else
              (or (:sci-load-promise @browser-runtime-atom)
                  (let [src (safe-same-origin-script-src (read-meta-content "bitecho-sci-src"))
                        p (js/Promise.
                           (fn [resolve _]
                             (try
                               (let [script (.createElement js/document "script")]
                                 (set! (.-src script) src)
                                 (set! (.-crossOrigin script) "anonymous")
                                 (set! (.-integrity script) raw-sri)
                                 (set! (.-onload script)
                                       (fn []
                                         (if (puzzle-ops/sci-loaded?)
                                           (resolve #js {"ok" true "loaded" true})
                                           (do
                                             (swap! browser-runtime-atom assoc :sci-load-promise nil)
                                             (resolve #js {"ok" false "error" "sci-runtime-not-loaded"})))))
                                 (set! (.-onerror script)
                                       (fn [_]
                                         (swap! browser-runtime-atom assoc :sci-load-promise nil)
                                         (resolve #js {"ok" false "error" "sci-runtime-load-failed"})))
                                 (.appendChild (.-head js/document) script))
                               (catch :default _
                                 (swap! browser-runtime-atom assoc :sci-load-promise nil)
                                 (resolve #js {"ok" false "error" "sci-runtime-load-failed"})))))]
                    (swap! browser-runtime-atom assoc :sci-load-promise p)
                    p)))))))

     (def allowed-statusz-peers
       "Internal helper."
       #{"ns1" "ns2" "ns3" "node1" "node2" "node3"})

     (defn get-bip-status-cmd
       "Queries local Tri-Circle ratification status for a BIP in the browser light-node (BIP-006 Part 2)."
       ([bip-id]
        (get-bip-status-cmd bip-id nil))
       ([bip-id subnet-id]
        (let [na @active-node-atom]
          (if-not (deref-safe na)
            (simple-js-error "no-active-node")
            (let [node @na
                  privkey (get-in node [:keypair :private-key])
                  cmd-res (handle-cmd (:light-state node)
                                      {"cmd" "bip-status"
                                       "bip_id" (str (or bip-id "BIP-006"))
                                       "subnet_id" (relay-pool/effective-dev-subnet subnet-id)}
                                      privkey)]
              (clj->js (:response cmd-res)))))))

     (defn start-browser-auto-updater!
       "P-UPD-1 / D40.2: Starts a browser pointer-driven self-update watcher backed by pure
        `state-root/reduce-light-update-tick` (`:artifact-role :browser`). Verifies pointer authority,
        monotonic version, and SHA-256 == CID via async `js/fetch`, invoking `onUpdateReady` and
        optionally reloading the window when `autoReload` is true."
       [js-opts]
       (let [opts (opts-obj->clj js-opts)
             pointer-url (:pointerUrl opts)
             crl-url (:crlUrl opts)
             poll-ms (max 5000 (schema/long0 (:pollIntervalMs opts) 60000))
             on-ready (when (and js-opts (fn? (.-onUpdateReady js-opts))) (.-onUpdateReady js-opts))
             auto-reload? (boolean (:autoReload opts))
             policy-storage-key "bitecho:updater-policy:v1"
             persisted-pol (when-let [raw (safe-local-storage-get policy-storage-key)]
                             (try
                               (or (state-root/parse-persisted-updater-policy (edn/read-string raw))
                                   {:corrupt-fields [:unparseable]})
                               (catch :default _ {:corrupt-fields [:read-error]})))
             get-epoch-fn (when (and js-opts (fn? (.-getCurrentEpoch js-opts))) (.-getCurrentEpoch js-opts))
             read-cur-epoch (fn []
                              (let [ep (if get-epoch-fn
                                         (try (get-epoch-fn) (catch :default _ nil))
                                         (:currentEpoch opts))]
                                (when (and (integer? ep) (pos? ep)) ep)))
             opt (fn [k1 k2] (or (get opts k1) (get opts k2)))
             tr-app-rel (opt :appRelease :app-release)
             tr-manifest-opt (opt :trustedRootManifest :trusted-root-manifest)
             tr-digest-opt (opt :trustedRootDigest :trusted-root-digest)
             tr-gen-opt (opt :releaseGeneration :release-generation)
             tr-rel-cid (opt :appReleaseCid :app-release-cid)
             tr-comm-ops (opt :commercialOperators :commercial-operators)
             tr-lkg-cid (opt :lkgReleaseCid :lkg-release-cid)
             tr-allow-ovr? (boolean (opt :allowUnpinnedTrustedRootOverride :allow-unpinned-override?))
             bundled-manifest (or tr-manifest-opt
                                  (:manifest (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)))
             boot-tr (if (or tr-app-rel tr-digest-opt tr-gen-opt tr-rel-cid)
                       (state-root/verify-app-release-bound-trust-root
                        nil
                        (or tr-app-rel
                            (cond-> {}
                              tr-rel-cid (assoc :release-cid tr-rel-cid)
                              tr-digest-opt (assoc :trusted-root-digest tr-digest-opt)
                              (some? tr-gen-opt) (assoc :release-generation tr-gen-opt)))
                        bundled-manifest
                        {:mode :boot
                         :expected-release-cid tr-rel-cid
                         :commercial-operators tr-comm-ops
                         :require-bound? (boolean (or tr-digest-opt (some? tr-gen-opt)))})
                       (state-root/verify-boot-trusted-root
                        bundled-manifest
                        (cond-> {:source (if tr-manifest-opt :config :bundled)
                                 :has-lkg? (boolean (or tr-lkg-cid (:currentCid opts)))
                                 :allow-unpinned-override? tr-allow-ovr?}
                          tr-comm-ops (assoc :commercial-operators tr-comm-ops))))
             opt-cfg (reduce (fn [m [src-k dst-k xf]]
                               (if-some [v (get opts src-k)] (assoc m dst-k (xf v)) m))
                             (cond-> {:node-id "browser" :artifact-role :browser :current-version config/version
                                      :current-cid (:currentCid opts) :pointer-url pointer-url
                                      :pinned-version (:pinVersion opts) :trusted-deploy-authorities (:trustedAuthorities opts)
                                      :poll-interval-ms poll-ms}
                               (schema/non-blank-str? crl-url) (assoc :crl-url crl-url)
                               (seq (:revokedAuthorities opts)) (assoc :revoked-deploy-authorities (set (:revokedAuthorities opts)))
                               (some? persisted-pol) (assoc :persisted-policy persisted-pol))
                             [[:requirePqcIdentity :require-pqc-identity? boolean]
                              [:enforceDeployQuorum :enforce-deploy-quorum? boolean]
                              [:deployChannel :deploy-channel identity]
                              [:deployGraceUntilEpoch :deploy-grace-until-epoch identity]
                              [:maxConfigSeqFloorJump :max-config-seq-floor-jump identity]
                              [:minConfigSeqFloor :min-config-seq-floor identity]])
             upd! (fn [f & args] (apply swap! browser-runtime-atom update :updater f args))
             bump-upd-err! (fn [s ek dropped?]
                             (cond-> (-> s (assoc :last-error ek) (update-in [:diagnostics :causes ek] inc0))
                               dropped? (fx/record-diag :dropped)))
             st0 (cond-> (state-root/init-light-updater-state opt-cfg)
                   (:ok? boot-tr)
                   (assoc :active-trusted-root (:manifest boot-tr)
                          :verified-trust-root-digest (:digest boot-tr)
                          :verified-release-generation (:release-generation boot-tr)
                          :verified-app-release-cid (:app-release-cid boot-tr))
                   (not (:ok? boot-tr))
                   #(-> % (assoc :phase :blocked) (bump-upd-err! (or (:error boot-tr) :trusted-root-manifest-unavailable) true)))
             _ (swap! browser-runtime-atom assoc :updater st0)]
         (when (:ok? boot-tr)
           (let [updater-io
                 {:pointer-url pointer-url
                  :trusted-deploy-authorities (:trustedAuthorities opts)
                  :read-epoch read-cur-epoch
                  :fetch-http! (fn [url _ cb]
                                 (if (and url (exists? js/fetch))
                                   (-> (js/fetch url #js {:cache "no-store"})
                                       (.then (fn [resp]
                                                (if-not (.-ok resp)
                                                  (cb {:ok? false :status (.-status resp)})
                                                  (if (fn? (.-arrayBuffer resp))
                                                    (.then (.arrayBuffer resp) #(cb {:ok? true :status (.-status resp) :bytes (js/Uint8Array. %)}))
                                                    (.then (.text resp) #(cb {:ok? true :status (.-status resp) :bytes (fressian/utf8->bytes %)}))))))
                                       (.catch #(cb {:ok? false :status 0 :error (str %)})))
                                   (cb {:ok? false :status 0 :error "fetch-unavailable"})))
                  :persist-policy!
                  (fn [pol]
                    (let [res (safe-local-storage-set! policy-storage-key (pr-str pol))]
                      (when (not= :ok res)
                        (upd! bump-upd-err! (if (= :failed res) :persist-updater-policy-failed :persist-updater-policy-unavailable) false))))
                  :stage-bundle!
                  #(upd! assoc :staged-bundle (select-keys % [:cid :bytes :target-version]))
                  :restore-lkg!
                  (fn [_] (upd! dissoc :staged-bundle))
                  :atomic-swap!
                  (fn [eff dispatch!]
                    (let [gen (:generation eff)
                          cid (:cid eff)
                          u0 (:updater @browser-runtime-atom)
                          pending (:pending-update u0)
                          staged (:staged-bundle u0)
                          active-tr (or (:active-trusted-root u0) state-root/bundled-trusted-root-manifest)
                          ptr (:pointer pending)
                          inc-rel (or (schema/kget ptr :app-release :appRelease) (schema/kget opts :app-release :appRelease) ptr)
                          inc-carrier (or (:bytes staged) (schema/kget ptr :trusted-root-manifest :trusted-root-anchors))
                          exp-rel-cid (or (schema/kget ptr :app-release-cid :appReleaseCid) (schema/kget opts :app-release-cid :appReleaseCid))
                          bound? (or (schema/kget inc-rel :trusted-root-digest "trusted_root_digest" :release-generation "release_generation") exp-rel-cid)
                          pupd-res (if bound?
                                     (state-root/verify-app-release-bound-trust-root
                                      active-tr inc-rel inc-carrier
                                      (cond-> {:mode :pupd1} exp-rel-cid (assoc :expected-release-cid exp-rel-cid)))
                                     (state-root/plan-pupd1-pre-swap-trust-root-check active-tr inc-carrier {}))]
                      (if-not (:ok? pupd-res)
                        (do
                          (upd! #(-> % (dissoc :staged-bundle) (bump-upd-err! (or (:error pupd-res) :pupd1-trust-root-mismatch) true)))
                          (dispatch! {:type :health-check-result :healthy? false :generation gen}))
                        (do
                          (upd! (fn [u]
                                  (cond-> (assoc u :active-trusted-root (:manifest pupd-res))
                                    (:app-release-cid pupd-res) (assoc :verified-app-release-cid (:app-release-cid pupd-res))
                                    (:trusted-root-digest pupd-res) (assoc :verified-trust-root-digest (:trusted-root-digest pupd-res))
                                    (:release-generation pupd-res) (assoc :verified-release-generation (:release-generation pupd-res)))))
                          (when on-ready
                            (try (on-ready (clj->js {:version (:target-version pending) :cid cid
                                                     :releaseGeneration (:release-generation pupd-res)
                                                     :trustedRootDigest (:digest pupd-res)}))
                                 (catch :default _ nil)))
                          (when (and auto-reload? (exists? js/window) (.-location js/window))
                            (.reload (.-location js/window)))))))}
                 dispatch!
                 (fn dispatch! [ev]
                   (doseq [eff (rt-adapter/step-atom-in! browser-runtime-atom [:updater] #(state-root/reduce-light-update-tick % ev))]
                     (kernel-exec/dispatch-updater-effect! eff updater-io dispatch!)))
                 t0 (js/setTimeout #(dispatch! {:type :poll-tick}) 5000)
                 iv (js/setInterval #(dispatch! {:type :poll-tick}) poll-ms)]
             (fn []
               (js/clearTimeout t0)
               (js/clearInterval iv)))
           (fn [] nil))))

     (defn build-peer-rpc-cmd-map
       "Internal helper."
       [base-map m]
       (let [sid (schema/kget m :sessionId :session_id)
             rid (schema/kget m :reqId :req_id)]
         (cond-> (assoc base-map "now_ms" (.now js/Date))
           sid (assoc "session_id" sid) (:peer m) (assoc "peer" (:peer m)) rid (assoc "req_id" rid))))

     (defn set-js-pairs!
       "Internal helper."
       [obj pairs]
       (doseq [[k v] (partition 2 pairs)]
         (gobj/set obj k v))
       obj)

     (defn js-params->clj-map
       "Safely converts a JS object (including null-prototype or cross-realm objects) or CLJ map
        into a Clojure map for browser CLI verb dispatch."
       [params]
       (cond
         (nil? params) {}
         (map? params) params
         (string? params) {"topic" params "verb" params}
         (= "object" (js* "typeof ~{}" params))
         (let [ks (js/Object.keys params)]
           (reduce (fn [acc k]
                     (let [v (gobj/get params k)]
                       (assoc acc k (if (and (some? v) (= "object" (js* "typeof ~{}" v)))
                                      (if (js/Array.isArray v)
                                        (vec (map #(if (and (some? %) (= "object" (js* "typeof ~{}" %)))
                                                     (js-params->clj-map %)
                                                     %)
                                                  (array-seq v)))
                                        (js-params->clj-map v))
                                      v))))
                   {}
                   (array-seq ks)))
         :else {}))

     (defn get-peers-status
       "Returns a JS Promise resolving to the full validator mesh + P2P peer diagnostics object."
       ([] (get-peers-status @active-node-atom))
       ([node-atom]
        (let [na (active-na node-atom)]
          (if-not (deref-safe na)
            (node-not-initialized-promise)
            (let [node @na
                  summary (relay-pool/summarize-mesh-diagnostics (:mesh-conns node))
                  p2p-peers (into {}
                                  (map (fn [[pk entry]]
                                         [pk {:peerId pk
                                              :sessionId (:session-id entry)
                                              :generation (schema/long0 (:generation entry))
                                              :readyState (when-let [dc (:channel entry)]
                                                            (.-readyState dc))}]))
                                  (or (:p2p-channels node) {}))]
              (p-js {:ok true
                     :totalPeers (:total-peers summary)
                     :openPeers (:open-peers summary)
                     :dialingPeers (:dialing-peers summary)
                     :closedPeers (:closed-peers summary)
                     :degraded (:degraded? summary)
                     :lastError (:last-error summary)
                     :iceDisconnects (:ice-disconnects summary)
                     :iceReconnects (:ice-reconnects summary)
                     :closeCount (:close-count summary)
                     :dialFailures (:dial-failures summary)
                     :peers (format-peer-diagnostics-js (:peers summary))
                     :p2pPeers p2p-peers
                     :recentEvents (format-recent-events-js (:recent-events summary))}))))))

     (defn with-opts-node
       "Resolves the active browser node atom from `opts`, returning `node-not-initialized-promise`
        when uninitialized or invoking `(f na opts-clj)`."
       ([opts f] (with-opts-node opts nil f))
       ([opts uninit-extra f]
        (let [opts-clj (js-params->clj-map opts)
              na (resolve-node-atom opts-clj)]
          (if-not (deref-safe na)
            (if uninit-extra (node-not-initialized-promise uninit-extra) (node-not-initialized-promise))
            (f na opts-clj)))))

     (defn list-petnames-v1
       "D40.4 v1.0.0: Returns a Promise resolving to `{ ok: true, petnames: [{ pubkey, petname, voiceId, color }] }`."
       ([] (list-petnames-v1 nil))
       ([opts]
        (with-opts-node opts {"petnames" #js []}
          (fn [na _]
            (js/Promise.resolve
             #js {"ok" true
                  "petnames" (clj->js (mapv #(array-map "pubkey" (:pubkey %) "petname" (:petname %)
                                                        "voiceId" (:voice-id %) "color" (:color %))
                                            (list-petname-entries @na)))})))))

     (defn list-sessions-v1
       "D40.4 v1.0.0: Returns a Promise resolving to `{ ok: true, sessions: [...] }`."
       ([] (list-sessions-v1 nil))
       ([opts]
        (with-opts-node opts {"sessions" #js []}
          (fn [na _]
            (let [node @na
                  sessions (or (get-in node [:light-state :sessions]) (:sessions node) {})
                  items (mapv (fn [[sid s]]
                                (session->list-item sid s (redact-for-js s)
                                                    (resolve-petname-entry node (:peer s))))
                              (sort-by first sessions))]
              (js/Promise.resolve #js {"ok" true "sessions" (clj->js items) "sessionsMap" (get-sessions na)}))))))

     (defn list-subnets-v1
       "D40.4 v1.0.0: Returns a Promise resolving to `{ ok: true, subnets: [...] }`."
       ([] (list-subnets-v1 nil))
       ([opts]
        (with-opts-node opts {"subnets" #js []}
          (fn [na _]
            (let [node @na
                  light-st (:light-state node)
                  raw-subs (schema/kget light-st :subscribed-subnets :subnets)
                  eff-subs (vec (distinct (concat (when-let [s (:subnet-id node)] [s])
                                                  (when-let [s (:subnet-id light-st)] [s])
                                                  (map str (or raw-subs [])))))]
              (js/Promise.resolve #js {"ok" true
                                       "subnetId" (or (:subnet-id node) (:subnet-id light-st) config/default-network-uri)
                                       "subnets" (clj->js eff-subs)}))))))

     (defn normalize-js-arg1
       "Internal helper."
       [arg1]
       (if (and (some? arg1) (= "object" (js* "typeof ~{}" arg1)) (not (map? arg1))) (js-params->clj-map arg1) arg1))

     (defn ensure-browser-mldsa65-pk-sig!
       "Bug B4: Signs & caches `:mldsa65-pk-sig` on `[:live-mldsa65]` (sync or async WebCrypto)."
       [na]
       (let [node (deref-safe na)
             provider (when node (active-browser-key-provider node))
             req (when provider (relay-pool/browser-live-mldsa65-binding-request node (try (kp/public-key provider) (catch :default _ nil))))]
         (if-not req
           (js/Promise.resolve nil)
           (let [{:keys [dsa-pk-hex binding-bytes]} req
                 commit! #(when % (swap! na relay-pool/attach-browser-live-mldsa65-pk-sig dsa-pk-hex %))
                 s (try (kp/sign provider binding-bytes) (catch :default _ nil))]
             (if (and (fressian/bytes? s) (= 64 (fressian/count-bytes s)))
               (js/Promise.resolve (commit! s))
               (try (-> (js/Promise.resolve (kp/sign-async provider binding-bytes)) (.then commit!) (.catch (constantly nil)))
                    (catch :default _ (js/Promise.resolve nil))))))))

     (defn hydrate-browser-live-mldsa65!
       "Returns unlocked in-memory `:live-mldsa65` signing credentials for `na`, lazily deriving
        a deterministic ML-DSA-65 keypair from `(kp/derive-domain-key provider \"bitecho-bip047-mldsa65-seed-v2\")`
        when absent so Browser outbound `:p2p-encrypted-broadcast` messages sign with Hybrid
        Ed25519+ML-DSA-65. Validates both cached and derived `:live-mldsa65` keys against rotated
        on-chain `[:light-state :principal-id]`, failing closed (`nil` + counted `:diagnose`) on
        divergence instead of silently swapping a mismatched key. Also caches `:mldsa65-pk-sig`
        (Bug B4 inline Ed25519->ML-DSA-65 key-binding) in memory. Never persists `:live-mldsa65`
        to IndexedDB/localStorage."
       [na]
       (when (deref-safe na)
         (let [node @na
               guard-and-commit!
               (fn [candidate fallback-to-existing?]
                 (let [chk (kernel-exec/swap-transition!
                            na
                            (fn [curr]
                              (let [c (relay-pool/guard-browser-live-mldsa65-node
                                       curr (if fallback-to-existing? (or (:live-mldsa65 curr) candidate) candidate))]
                                [(:node c) c])))]
                   (when-let [d (and (not (:ok? chk)) (:diagnose chk))]
                     (try (emit-diagnose-event! na d) (catch :default _ nil)))
                   (:live chk)))
               live (if-let [existing (:live-mldsa65 node)]
                      (guard-and-commit! existing true)
                      (when-let [provider (active-browser-key-provider node)]
                        (when-let [candidate
                                   (try
                                     (when-let [dsa-seed (kp/derive-domain-key provider "bitecho-bip047-mldsa65-seed-v2")]
                                       (let [dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed)]
                                         (when (:ok? dsa-kp)
                                           {:mldsa65-pk-hex (str/lower-case (basalt/bytes->hex (:public-key dsa-kp)))
                                            :mldsa65-privkey-bytes (:private-key dsa-kp)})))
                                     (catch :default _ nil))]
                          (guard-and-commit! candidate false))))]
           (when live
             (ensure-browser-mldsa65-pk-sig! na)
             (:live-mldsa65 @na)))))

     (defn browser-http-rpc-sender!
       "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b: Browser `js/fetch` sender for signed binary
        Fressian storage RPC envelopes to `POST /relay/v1/send`, decoding via shared
        `conn-core/decode-http-rpc-response`."
       [relay-endpoint wire-bytes _rpc-req on-done]
       (if-not (exists? js/fetch)
         (on-done (conn-core/decode-http-rpc-response {:error "global-fetch-unavailable"}))
         (-> (js/fetch relay-endpoint
                       #js {"method" "POST"
                            "headers" #js {"Content-Type" "application/octet-stream"}
                            "body" wire-bytes})
             (.then (fn [resp]
                      (let [st (when resp (.-status resp))]
                        (-> (.text resp)
                            (.then (fn [txt]
                                     (let [body-map (when (schema/non-blank-str? txt)
                                                      (try (js->clj (js/JSON.parse txt)) (catch :default _ nil)))]
                                       (on-done (conn-core/decode-http-rpc-response {:status st :body-map body-map})))))
                            (.catch (fn [err]
                                      (on-done (conn-core/decode-http-rpc-response {:status st :error (str err)}))))))))
             (.catch (fn [err]
                       (on-done (conn-core/decode-http-rpc-response {:error (str err)})))))))

     (defn- resolve-browser-read-auth-context
       [na provider-override]
       (let [snap (when (deref-safe na) @na)
             id (:identity snap)
             kp-map (:keypair snap)
             provider (or provider-override
                          (when (map? snap)
                            (or (:key-provider id)
                                (:key-provider snap)
                                (try (active-browser-key-provider snap) (catch :default _ nil)))))
             locked? (boolean (and provider (= :webauthn-locked (try (kp/security-tier provider) (catch :default _ nil)))))
             pk (or (schema/kget id :pubkey-hex :pubkey) (get-in snap [:light-state :pubkey]) (schema/kget kp-map :pubkey-hex :pubkey) (when-let [pub-bytes (:public-key kp-map)]
                                                                                                                                         (try (fressian/bytes->hex pub-bytes) (catch :default _ nil))) (when provider (try (kp/public-key provider) (catch :default _ nil))))
             sk (or (:privkey-bytes id) (schema/kget kp-map :privkey-bytes :private-key))]
         {:pk pk :sk sk :provider provider :locked? locked?}))

     (defn browser-synced-epoch
       "Returns positive synced consensus epoch from browser node atom `na` if available, else nil."
       [na]
       (when na
         (browser/resolve-browser-synced-epoch (if (satisfies? IDeref na) @na na))))

     (defn browser-read-auth-fetch-opts
       "Builds `fetch` init options with signed BIP A Wave 2 (U5) / Wave 10B `X-Bitecho-Read-Sig`
        headers (v2 `X-Bitecho-Read-Epoch` when synced, else legacy v1 `X-Bitecho-Read-Ts`)
        when `na` has an unlocked synchronous browser identity/keypair (supporting live `create-browser-node`
        shape `:light-state` + `:keypair {:public-key :private-key}` and sync `IKeyProvider`);
        falls back to unsigned `{\"method\" method}` when locked, uninitialized, or async-only."
       [na method path subnet]
       (let [m-str (str (or method "GET"))
             base #js {"method" m-str}
             {:keys [pk sk provider locked?]} (resolve-browser-read-auth-context na nil)
             ep (browser-synced-epoch na)]
         (if (and (schema/non-blank-str? pk) (or sk (and provider (not locked?))))
           (try
             (let [signer (or sk
                              #(let [sig (kp/sign provider %)]
                                 (if (and (map? sig) (false? (:ok? sig)))
                                   (throw (ex-info "async-sign-required" sig))
                                   sig)))
                   ts (.now js/Date)]
               (attach-read-auth-headers! base signer pk m-str path subnet ep (str ts "-" (js/Math.random))))
             (catch :default _ base))
           base)))

     (defn browser-read-auth-fetch-opts-async
       "Async Promise variant of `browser-read-auth-fetch-opts` supporting non-extractable WebCrypto /
        WebAuthn PRF `IAsyncKeyProvider` via `kp/sign-async` as well as synchronous memory keys.
        Resolves to `fetch` init object with strict v2 `X-Bitecho-Read-Epoch` + `X-Bitecho-Read-Sig`
        headers when synced; unsigned when locked or unsynced."
       ([na method path subnet]
        (browser-read-auth-fetch-opts-async na method path subnet nil))
       ([na method path subnet provider-override]
        (let [m-str (str (or method "GET"))
              base #js {"method" m-str}
              {:keys [pk sk provider locked?]} (resolve-browser-read-auth-context na provider-override)
              ep (browser-synced-epoch na)]
          (if-not (and ep (schema/non-blank-str? pk) (or sk (and provider (not locked?))))
            (js/Promise.resolve base)
            (let [ts (.now js/Date)
                  nonce (str ts "-" (js/Math.random))]
              (if sk
                (try
                  (js/Promise.resolve (attach-read-auth-headers! base sk pk m-str path subnet ep nonce))
                  (catch :default _ (js/Promise.resolve base)))
                (let [p (str (or path ""))
                      s (str (or subnet ""))
                      msg-bytes (core-infra/http-read-auth-v2-signing-bytes m-str p s ep nonce)]
                  (-> (js/Promise.resolve (kp/sign-async provider msg-bytes))
                      (.then #(if-not (fressian/bytes? %)
                                base
                                (do
                                  (gobj/set base "headers"
                                            (clj->js (core-infra/format-http-read-auth-v2-headers pk ep nonce %)))
                                  base)))
                      (.catch (constantly base))))))))))

     (defn fetch-cold-browser-epoch-async!
       "Internal helper."
       [na relay-base]
       (let [base (relay/normalize-relay-base-url (or (not-empty relay-base) (when (deref-safe na) (:relay-url @na)) (default-relay-origin)))]
         (if-not (and base (exists? js/fetch))
           (js/Promise.resolve 0)
           (-> (js/fetch (str base "/statusz?format=json") #js {:method "GET" :cache "no-store" :headers #js {"Accept" "application/json"}})
               (.then #(when (and % (.-ok %)) (.json %)))
               (.then (fn [d]
                        (let [m (when d (js->clj d :keywordize-keys true))
                              ep (schema/long0 (schema/kget m :finalized_epoch :finalized-epoch :epoch))]
                          (when (and (pos? ep) (deref-safe na))
                            (swap! na #(-> %
                                           (assoc :session-synced-epoch ep :epoch-sync-pending? false)
                                           (assoc-in [:light-state :epoch] ep))))
                          ep)))
               (.catch (constantly 0))))))

     (defn- commit-browser-storage-voucher!
       [na ls eff-ep prov-res eff-holder]
       (let [did (:dac-id prov-res)
             dac (get-in prov-res [:state :spend-dacs did])
             updated (when (and (:provisioned? prov-res) na @na)
                       (let [entry (if (and (some? did) (map? dac)) {did dac} (or (get-in prov-res [:state :spend-dacs]) {}))
                             nn (swap! na update-in [:light-state :spend-dacs] #(relay-pool/merge-browser-storage-voucher-dacs % entry eff-holder))]
                         (persist-node-state! nn)
                         nn))
             eff-ls (or (:light-state updated) (when (:provisioned? prov-res) (:state prov-res)) ls)]
         (when-let [diag (:diagnose prov-res)]
           (emit-diagnose-event! na diag))
         {:state-snap (when (map? eff-ls)
                        (-> (select-keys eff-ls (into [:epoch :finalized-epoch :spend-dacs :faucet-spend-dacs]
                                                      conn-core/env2-snapshot-keys))
                            (assoc :epoch eff-ep)))
          :eff-ep eff-ep}))

     (defn ensure-browser-storage-voucher-snapshot!
       "BIP-059 Phase A Hygiene (T0-1) + Bug B1: Ensures an unlocked browser node has an eligible
        self-signed `:spend-dac` voucher bound to its effective `:holder-id` (`echp1...` when
        ML-DSA-65 is hydrated, else `rpc-pk`) for storage RPC `op`."
       [na op rpc-pk rpc-sk explicit-v explicit-did ep-override]
       (let [node-snap (when na @na)
             ls (let [x (or (:light-state node-snap) node-snap)] (when (map? x) x))
             eff-ep (long (max (schema/long0 ep-override) (relay-pool/best-known-browser-epoch node-snap)))
             eff-holder (or (:principal-id (relay-pool/resolve-browser-principal-summary node-snap rpc-pk)) rpc-pk)
             prov-res (when (and (nil? explicit-v) (nil? explicit-did) (not-empty rpc-pk) (some? rpc-sk))
                        (transport-rpc/ensure-self-signed-storage-voucher
                         (or ls {})
                         {:op op :pubkey-hex rpc-pk :holder-id eff-holder :privkey-bytes rpc-sk
                          :current-epoch eff-ep :dac-id-prefix "vdac-browser-storage"}))]
         (commit-browser-storage-voucher! na ls eff-ep prov-res eff-holder)))

     (defn fetch-with-timeout!
       "Bounded `fetch` wrapper using `AbortController` when available (Axiom L2)."
       [url init timeout-ms]
       (if (and (exists? js/AbortController) (pos? (schema/long0 timeout-ms)))
         (let [ctrl (js/AbortController.)
               timer (js/setTimeout #(.abort ctrl) (long timeout-ms))
               eff-init (js/Object.assign #js {} (or init #js {}) #js {:signal (.-signal ctrl)})]
           (-> (.fetch js/globalThis url eff-init)
               (.then (fn [res]
                        (js/clearTimeout timer)
                        res)
                      (fn [err]
                        (js/clearTimeout timer)
                        (js/Promise.reject err)))))
         (.fetch js/globalThis url init)))

     (defn list-pending-offers-v11
       "BIP-017a v1.1.0: Returns a Promise resolving to `{ ok: true, pendingOffers: [...] }`."
       ([] (list-pending-offers-v11 nil))
       ([opts]
        (with-opts-node opts {"pendingOffers" #js []}
          (fn [na _]
            (let [entries (mapv (fn [[k v]]
                                  (let [m (if (map? v) v {:offer v})]
                                    (assoc m :offerId (str (or (schema/kget m :offer-id :session-id) k)))))
                                (or (ls-get na :pending-offers) {}))]
              (js/Promise.resolve #js {"ok" true "pendingOffers" (clj->js (redact-for-js entries))}))))))

     (defn deny-offer-v11
       "BIP-017a v1.1.0: Denies a pending offer by `offerId` with optional `reason` and returns a Promise."
       ([offer-id] (deny-offer-v11 offer-id "user-denied"))
       ([offer-id reason]
        (js/Promise.resolve (deny-offer-cmd offer-id reason))))

     (defn register-yubikey-v11
       "BIP-017a v1.1.0: Registers a WebAuthn / YubiKey hardware anchor and returns a Promise."
       ([] (register-yubikey-v11 nil))
       ([opts]
        (js/Promise.resolve (register-yubikey opts))))

     (defn save-identity-v11
       "BIP-017a v1.1.0 + BROWSER-WEBCRYPTO-EPHEMERAL-GAP: Explicitly persists sanitized active node
        identity & state to IndexedDB and wraps any active non-WebAuthn private key under a
        non-extractable WebCrypto AES-GCM-256 `CryptoKey` via `save-state-to-indexed-db`."
       ([] (save-identity-v11 nil))
       ([opts]
        (with-opts-node opts
          (fn [na _]
            (let [pk (or (:pubkey @na) (ls-get na :pubkey))]
              (-> (save-state-to-indexed-db na)
                  (.then (fn [res] #js {"ok" true "pubkey" pk "idb_wrapped" (boolean (when res (gobj/get res "idb_wrapped")))}))
                  (.catch (fn [e] #js {"ok" false "pubkey" pk "error" (schema/err-msg e)}))))))))

     (defn concat-uint8-arrays
       "Concatenates a vector of Uint8Arrays into a single Uint8Array."
       [chunks-vec total-bytes]
       (let [out (js/Uint8Array. (long total-bytes))]
         (loop [idx 0
                offset 0]
           (if (< idx (count chunks-vec))
             (let [^js/Uint8Array arr (nth chunks-vec idx)]
               (.set out arr offset)
               (recur (inc idx) (+ offset (.-length arr))))
             out))))

     (defn record-browser-backup-diag!
       "Internal helper."
       [na reason detail]
       (when na
         (inc-ls-diag! na reason)
         (swap! na fx/record-diag reason))
       {:fx/type :fx/diagnose :reason reason :detail detail})

     (defn parse-browser-kem-seq
       "Internal helper."
       [raw]
       (when (some? raw)
         (let [parsed (cond
                        (integer? raw) (long raw)
                        (and (string? raw) (re-matches #"[0-9]+" (str/trim raw)))
                        (js/parseInt (str/trim raw) 10)
                        :else nil)]
           (if (and (some? parsed) (pos? parsed))
             parsed
             :invalid))))

     (defn hydrate-browser-kem-member-keys!
       "FOLLOWUP-BROWSER-KEM-PROVISIONING-AND-UNLOCK & FIX-PRE-UNLOCK-KEYBOX-HYDRATION:
        Deterministically re-hydrates in-memory `:kem-member-keys` (and public `[:light-state :kem-keys]`)
        on `na` from the unlocked browser `IKeyProvider` whenever the browser keypair is unlocked or
        persisted public `[:light-state :kem-keys]` exists. Auto-derives deterministic `kem_seq: 1`
        on fresh/upgraded YubiKey unlock without requiring manual `provisionKemKeys()`.
        Never persists private KEM keys to IndexedDB/localStorage."
       [na]
       (when (deref-safe na)
         (let [node @na
               existing-kem (get-in node [:light-state :kem-keys])
               provider (active-browser-key-provider node)
               unlocked? (not= :webauthn-locked (kp/security-tier provider))]
           (when (or unlocked? (map? existing-kem))
             (let [pub-hex (or (get-in node [:light-state :pubkey])
                               (when-let [pk (kp/public-key provider)]
                                 (kp/pubkey-hex->spki-hex pk)))
                   res (kp/derive-deterministic-kem-keys-from-provider
                        {:key-provider provider
                         :member-id pub-hex
                         :existing-kem-keys (when (map? existing-kem) existing-kem)
                         :rotate? false})]
               (if (:ok? res)
                 (do
                   (swap! na (fn [curr]
                               (cond-> (assoc curr :kem-member-keys (:member-keys res))
                                 (map? (:kem-keys res))
                                 (assoc-in [:light-state :kem-keys] (:kem-keys res)))))
                   res)
                 (do
                   (when-let [diag (:diagnose res)]
                     (inc-ls-diag! na (or (:reason diag) :kem-hydrate-failed)))
                   ;; Self-heal stale ephemeral/mismatched [:light-state :kem-keys] on an unlocked provider
                   ;; while preserving the counted :kem-keys-mismatch diagnostic (Rule 5).
                   (if (and unlocked? (= :kem-keys-mismatch (:error res)))
                     (let [target-seq (let [s (when (map? existing-kem)
                                                (schema/kget existing-kem :kem/seq :kem-seq :kem_seq))]
                                        (if (and (integer? s) (pos? (long s))) (long s) 1))
                           healed (kp/derive-deterministic-kem-keys-from-provider
                                   {:key-provider provider
                                    :member-id pub-hex
                                    :existing-kem-keys nil
                                    :kem-seq target-seq
                                    :rotate? false})]
                       (if (:ok? healed)
                         (do
                           (swap! na (fn [curr]
                                       (cond-> (assoc curr :kem-member-keys (:member-keys healed))
                                         (map? (:kem-keys healed))
                                         (assoc-in [:light-state :kem-keys] (:kem-keys healed)))))
                           (persist-na! na)
                           healed)
                         res))
                     res))))))))

     (defn browser-backup-status-v1
       "Internal helper."
       []
       (let [na @active-node-atom
             node (when na @na)
             st (or (:light-state node) {})
             tier (detect-browser-keystore-tier node)
             pk (kp/normalize-pubkey-hex (:pubkey st))
             q-ids (vec (sort (keep (fn [[sid s]] (when (:quarantined? s) (str sid))) (:sessions st))))]
         (p-js {"ok" (some? node)
                "schema" backup/backup-schema-version
                "path" (when pk (backup/backup-pointer-path pk))
                "backup_seq" (schema/long0 (:backup-seq st))
                "last_cid" (:backup-last-cid st)
                "petnames" (count (or (:petnames st) {}))
                "petname_tombstones" (count (or (:petname-tombstones st) {}))
                "quarantined_sessions" (count q-ids)
                "quarantined_session_ids" q-ids
                "keystore_security_tier" (name tier)})))

     (defn make-browser-async-signer!
       "Internal helper."
       [provider]
       (when provider
         (fn [sb cb]
           (let [done? (volatile! false)
                 finish! (fn [r] (when-not @done? (vreset! done? true) (cb r)))]
             (-> (js/Promise.resolve (kp/sign-async provider sb))
                 (.then (fn [sig]
                          (if (and (some? sig) (fressian/bytes? sig))
                            (finish! {:ok? true :sig sig})
                            (finish! {:ok? false :error (or (when (map? sig) (:error sig)) :invalid-signature-bytes)}))))
                 (.catch (fn [e]
                           (finish! {:ok? false :error (or (when e (.-message e)) :sign-rejected)}))))))))

     (defn ensure-browser-storage-voucher-snapshot-async!
       "Wave 40 D1 + Lumen 710 #2 + Bug B1: Awaits async Spend-DAC voucher provisioning bound to
        `:holder-id` for non-extractable providers when `rpc-sk` is nil, caching in `:spend-dacs`."
       [na provider op rpc-pk rpc-sk explicit-v explicit-did]
       (if (or rpc-sk explicit-v explicit-did (nil? provider))
         (js/Promise.resolve (ensure-browser-storage-voucher-snapshot! na op rpc-pk rpc-sk explicit-v explicit-did nil))
         (let [node-snap (when na @na)
               ls (let [x (or (:light-state node-snap) node-snap)] (when (map? x) x))
               eff-ep (relay-pool/best-known-browser-epoch node-snap)
               eff-holder (or (:principal-id (relay-pool/resolve-browser-principal-summary node-snap rpc-pk)) rpc-pk)
               prep (transport-rpc/prepare-self-signed-storage-voucher-unsigned
                     (or ls {})
                     {:op op :pubkey-hex rpc-pk :holder-id eff-holder :current-epoch eff-ep
                      :dac-id-prefix "vdac-browser-storage"})
               fail-snap #(do (record-browser-backup-diag! na :storage-voucher-async-sign-failed {:op op})
                              (commit-browser-storage-voucher! na ls eff-ep nil eff-holder))]
           (if-not (and (:ok? prep) (:needs-sign? prep))
             (js/Promise.resolve (commit-browser-storage-voucher! na ls eff-ep prep eff-holder))
             (-> (try (js/Promise.resolve (kp/sign-async provider (:signing-bytes prep))) (catch :default _ (js/Promise.resolve nil)))
                 (.then #(if (and % (fressian/bytes? %) (= 64 (fressian/count-bytes %)))
                           (commit-browser-storage-voucher! na ls eff-ep (transport-rpc/finalize-self-signed-storage-voucher (or ls {}) prep % nil) eff-holder)
                           (fail-snap)))
                 (.catch (fn [_] (fail-snap))))))))

     (defn resolve-backup-rpc-creds
       "Internal helper."
       [na provider fallback-pk]
       (let [auth-ctx (resolve-browser-read-auth-context na provider)
             pk (or (:pk auth-ctx) fallback-pk)
             sk (:sk auth-ctx)]
         {:pk pk :sk sk
          :can-rpc? (boolean (and (schema/non-blank-str? pk) (or sk provider)))}))

     (defn apply-browser-backup-restore!
       "Internal helper."
       [na provider st blob ptr opts]
       (let [unpacked (backup/unpack-encrypted-backup {:key-provider provider
                                                       :blob blob
                                                       :pointer ptr
                                                       :slot (:slot opts)
                                                       :min-expected-seq (schema/kget opts :min-expected-seq :min_expected_seq :minExpectedSeq)})]
         (if-not (:ok? unpacked)
           (do
             (record-browser-backup-diag! na (:error unpacked) {:stage :backup-restore})
             (js-err (name (:error unpacked))))
           (let [obs-hwm (schema/kget opts :observed-hwm :observed_hwm :observedHwm)
                 merged (backup/merge-restored-state st (:payload unpacked) obs-hwm)
                 next-node (swap! na assoc :light-state (:state merged))]
             (persist-node-state! next-node)
             (doseq [e (:effects merged) :when (fx/diagnose? e)]
               (record-browser-backup-diag! na (:reason e) e))
             (clj->js (relay-pool/format-backup-restore-success unpacked merged))))))

     (defn format-sign-async-result-js
       "Formats a `kp/sign-async` outcome map or signature bytes into the canonical JS payload."
       ([provider sig-or-err] (format-sign-async-result-js provider sig-or-err nil))
       ([provider sig-or-err extra]
        (if (and (map? sig-or-err) (false? (:ok? sig-or-err)))
          (js-err (name (or (:error sig-or-err) :sign-failed)))
          (clj->js (merge {"ok" true
                           "pubkey" (kp/public-key provider)
                           "keystore_security_tier" (name (kp/security-tier provider))
                           "signature_hex" (fressian/bytes->hex sig-or-err)}
                          extra)))))))
