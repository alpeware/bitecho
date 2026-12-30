(ns bitecho.shell.browser-shell
  "BIP-048 Wave 2: `BrowserShell` implementing `bitecho.fx/IShell` across all 6
   canonical `:fx/*` effect families (`SC-1`, `SC-4`, `SC-4a`).
   - `<= 1` root atom per `BrowserShell` instance.
   - Zero wall-clock calls, zero unseeded randomness.
   - Synchronous persistence contract: `:persist-adapter` `:save!` MUST be synchronous
     (e.g. Worker OPFS `FileSystemSyncAccessHandle` or `localStorage` hex fallback).
     Returning a Promise/thenable fails closed with `:async-adapter-unsupported` so an
     async adapter can never emit `:persist/saved` before durable commit (`SC-4`).
   - Monotonic 1024-bounded `:voted-epochs-floor` union prevents shrunk durable snapshots
     from regressing the `SC-4` voted-epoch floor.
   - Hook exceptions (`:on-stream-send` / `:on-telemetry`) and unknown `:fx/type` are
     isolated and recorded as counted `:diagnose` telemetry entries (Zero Silent Failures)."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.browser-cli :as browser-cli]
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.index.statusz-dashboard :as statusz-dashboard]
            [bitecho.index.tracker :as tracker]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.net.relay-pool :as relay-pool]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.storage.chunk-fetch :as chunk-fetch]
            [bitecho.webauthn :as webauthn]
            [cljs.reader :as edn]
            [clojure.string :as str]
            [goog.object :as gobj]))

(def ^:private max-cas-entries 256)
(def ^:private max-voted-epochs-floor 1024)

(defn- thenable?
  [v]
  (and (some? v)
       (or (instance? js/Promise v)
           (fn? (.-then ^js v)))))

(defn- merge-and-prune-voted-epochs
  "Monotonically unions `floor-set` and `incoming-set` (integers only) and caps at
   the newest `max-voted-epochs-floor` epochs so the `SC-4` floor never regresses
   and never grows unbounded."
  [floor-set incoming-set]
  (let [merged (into (set (filter integer? floor-set))
                     (filter integer? incoming-set))]
    (if (> (count merged) max-voted-epochs-floor)
      (set (take max-voted-epochs-floor (sort > merged)))
      merged)))

(defn principal-storage-key
  "Derives a per-principal namespaced browser storage key for durable `SC-4` state.
   Validates safe charset `[A-Za-z0-9._:-]+` and returns nil fail-closed otherwise."
  [principal-id]
  (when (schema/non-blank-str? principal-id)
    (let [trimmed (str/trim principal-id)]
      (when (re-matches #"^[A-Za-z0-9._:-]+$" trimmed)
        (str "bitecho.sc4.durable." trimmed)))))

(defn- record-diagnose!
  [browser-atom cause detail]
  (let [diag {:fx/type :fx/diagnose
              :level :diagnose
              :cause cause
              :detail detail}]
    (swap! browser-atom update :telemetry schema/conj-bounded diag)
    (when-let [f (:on-telemetry @browser-atom)]
      (try
        (f diag)
        (catch :default _
          nil)))))

(defn- put-cas-bounded
  [st cid payload]
  (let [cas (or (:cas st) {})
        order (or (:cas-order st) [])
        already? (contains? cas cid)
        order' (if already? order (conj order cid))]
    (if (and (not already?) (> (count order') max-cas-entries))
      (let [evict-cid (first order')]
        (-> st
            (assoc :cas (assoc (dissoc cas evict-cid) cid payload))
            (assoc :cas-order (subvec order' 1))
            (update :telemetry schema/conj-bounded {:fx/type :fx/diagnose
                                                    :level :diagnose
                                                    :cause :browser-shell-cas-evicted
                                                    :detail evict-cid})))
      (-> st
          (assoc :cas (assoc cas cid payload))
          (assoc :cas-order order')))))

(defn- default-browser-storage-adapter
  "Default Browser `localStorage` hex-encoded synchronous byte adapter (returns nil when unavailable)."
  []
  (when (and (exists? js/globalThis) (some? (.-localStorage js/globalThis)))
    (let [ls (.-localStorage js/globalThis)]
      {:save! (fn [k u8]
                (.setItem ls (str k) (fressian/bytes->hex u8))
                nil)
       :load (fn [k]
               (when-let [hex (.getItem ls (str k))]
                 (fressian/hex->bytes hex)))})))

(defn load-durable-state
  "Loads, decodes, and sanitizes durable state from `browser-shell`'s configured
   `:persist-adapter` (or default browser `localStorage`) under `:storage-key`.
   Seeds `:voted-epochs-floor` from any loaded `:voted-epochs`.
   Returns nil when key/adapter is absent or no record exists; records a `:diagnose`
   entry and throws if decode fails or forbidden secret keys are present."
  [browser-shell]
  (let [browser-atom (:state-atom browser-shell)
        st @browser-atom
        storage-key (:storage-key st)
        adapter (or (:persist-adapter st) (default-browser-storage-adapter))]
    (when (and adapter
               (fn? (:load adapter))
               (string? storage-key)
               (not (str/blank? storage-key)))
      (try
        (when-let [raw-bytes ((:load adapter) storage-key)]
          (let [decoded (fressian/decode-canonical raw-bytes)
                san (runtime/sanitize-persist-durable decoded)]
            (if (:ok? san)
              (let [durable (:durable san)]
                (when (seq (:voted-epochs durable))
                  (swap! browser-atom update :voted-epochs-floor
                         merge-and-prune-voted-epochs (:voted-epochs durable)))
                durable)
              (throw (ex-info "Forbidden keys found in durable browser state"
                              (assoc san :browser-shell-forbidden-keys? true))))))
        (catch :default ex
          (let [data (ex-data ex)
                detail (if (:browser-shell-forbidden-keys? data)
                         (:code data)
                         (ex-message ex))]
            (record-diagnose! browser-atom :browser-shell-load-durable-failed detail))
          (throw ex))))))

(defn- execute-browser-effect!
  [browser-atom fx enqueue-events!]
  (case (:fx/type fx)
    :fx/stream
    (do
      (when-let [f (:on-stream-send @browser-atom)]
        (try
          (f fx)
          (catch :default ex
            (record-diagnose! browser-atom :on-stream-send-hook-failed (ex-message ex)))))
      (swap! browser-atom update :sent-stream-frames schema/conj-bounded fx))

    :fx/cas
    (if-let [f (:on-cas @browser-atom)]
      (try
        (f fx)
        (catch :default ex
          (record-diagnose! browser-atom :on-cas-hook-failed (ex-message ex))
          nil))
      (do
        (case (:op fx)
          :put-chunk
          (swap! browser-atom put-cas-bounded (:cid fx) (:bytes fx))
          :delete-chunk
          (swap! browser-atom
                 (fn [st]
                   (-> st
                       (update :cas dissoc (:cid fx))
                       (update :cas-order (fn [ord] (vec (remove #(= % (:cid fx)) (or ord []))))))))
          (swap! browser-atom update :cas-ops schema/conj-bounded fx))
        nil))

    :fx/persist
    (let [st @browser-atom
          storage-key (:storage-key st)
          allow-mem? (boolean (:allow-memory-only? st))
          has-key? (schema/non-blank-str? storage-key)
          adapter (or (:persist-adapter st) (default-browser-storage-adapter))
          san (runtime/sanitize-persist-durable (:durable fx))
          fail! #(enqueue-events! [{:op :persist/failed :ingress :shell :generation (:gen fx) :seq (:seq fx) :error %}])]
      (cond
        (not (:ok? san)) (fail! (:code san))
        (and (not has-key?) (not allow-mem?)) (fail! :missing-storage-key)
        (and has-key? (not (and adapter (fn? (:save! adapter))))) (fail! :storage-adapter-unavailable)
        :else
        (try
          (let [d (:durable san)
                merged-floor (merge-and-prune-voted-epochs (:voted-epochs-floor st) (:voted-epochs d))
                durable-to-save (if (or (contains? d :voted-epochs) (seq merged-floor))
                                  (assoc d :voted-epochs merged-floor)
                                  d)
                encoded (fressian/encode-canonical durable-to-save)
                save-ret (when has-key? ((:save! adapter) storage-key encoded))]
            (if (thenable? save-ret)
              (do
                (record-diagnose! browser-atom
                                  :browser-shell-async-adapter-rejected
                                  "BrowserShell :save! must be synchronous; Promise/thenable rejected fail-closed")
                (fail! :async-adapter-unsupported))
              (do
                (when-let [f (:on-persist @browser-atom)]
                  (try (f fx)
                       (catch :default ex (record-diagnose! browser-atom :on-persist-hook-failed (ex-message ex)))))
                (swap! browser-atom assoc
                       :voted-epochs-floor merged-floor
                       :last-persist-meta {:gen (:gen fx) :seq (:seq fx) :bytes (.-length encoded)})
                (enqueue-events! [{:op :persist/saved :ingress :shell :generation (:gen fx) :seq (:seq fx)}]))))
          (catch :default _ (fail! :persist-io-failed)))))

    :fx/crypto
    (do
      (swap! browser-atom update :crypto-requests schema/conj-bounded fx)
      (let [st @browser-atom
            ev (env2/execute-crypto-effect (:key-provider st) fx {:dsa-provider (:dsa-provider st)})]
        (when (fn? enqueue-events!)
          (enqueue-events! [ev]))))

    :fx/timer
    (do
      (when-let [f (:on-timer @browser-atom)]
        (try
          (f fx)
          (catch :default ex
            (record-diagnose! browser-atom :on-timer-hook-failed (ex-message ex)))))
      (swap! browser-atom update :timers schema/conj-bounded fx))

    (:fx/emit :fx/diagnose)
    (do
      (swap! browser-atom update :telemetry schema/conj-bounded fx)
      (when-let [f (:on-telemetry @browser-atom)]
        (try
          (f fx)
          (catch :default ex
            (swap! browser-atom update :telemetry schema/conj-bounded
                   {:fx/type :fx/diagnose
                    :level :diagnose
                    :cause :on-telemetry-hook-failed
                    :detail (ex-message ex)})))))

    (record-diagnose! browser-atom :unknown-fx-type (pr-str (:fx/type fx)))))

(defrecord ^{:doc "Browser `IShell` implementation with synchronous pluggable storage persistence."}
 BrowserShell [state-atom]
  fx/IShell
  (exec-effects! [_ effects enqueue-events!]
    (doseq [fx effects]
      (execute-browser-effect! state-atom fx enqueue-events!))))

(defn create-browser-shell
  "Creates a `BrowserShell` instance with a single root atom (`SC-1`).
   Options:
   - `:storage-key` — persistence key for durable browser state (required unless `:principal-id` or `:allow-memory-only? true`)
   - `:principal-id` — optional principal ID to derive namespaced `:storage-key` (`bitecho.sc4.durable.<principal-id>`)
   - `:initial-voted-epochs` — optional initial integer set to seed monotonic `:voted-epochs-floor`
   - `:persist-adapter` — optional synchronous `{:save! (fn [k u8]) :load (fn [k])}` adapter (defaults to `localStorage`)
   - `:allow-memory-only?` — explicit opt-in for in-memory test runs without `:storage-key`
   - `:key-provider` — `IKeyProvider` / `IHybridKeyProvider` for `:fx/crypto` (never raw `:signer-sk`)
   - `:on-cas` — optional `(fn [fx])` hook for `:fx/cas` IDB/cache integration
   - `:on-persist` — optional `(fn [fx])` hook for `:fx/persist` integration
   - `:on-timer` — optional `(fn [fx])` hook for `:fx/timer` scheduling integration
   - `:on-stream-send` — optional `(fn [fx])` hook for live WebRTC/fetch transport integration
   - `:on-telemetry` — optional `(fn [fx])` hook for `onEvent`/`BroadcastChannel` telemetry"
  ([]
   (create-browser-shell {}))
  ([opts]
   (let [explicit-key (when (and (string? (:storage-key opts))
                                 (not (str/blank? (:storage-key opts))))
                        (str/trim (:storage-key opts)))
         resolved-key (or explicit-key
                          (principal-storage-key (:principal-id opts)))
         init-floor (merge-and-prune-voted-epochs #{} (:initial-voted-epochs opts))]
     (->BrowserShell
      (atom {:storage-key resolved-key
             :persist-adapter (:persist-adapter opts)
             :allow-memory-only? (boolean (:allow-memory-only? opts))
             :key-provider (:key-provider opts)
             :dsa-provider (:dsa-provider opts)
             :voted-epochs-floor init-floor
             :on-cas (:on-cas opts)
             :on-persist (:on-persist opts)
             :on-timer (:on-timer opts)
             :on-stream-send (:on-stream-send opts)
             :on-telemetry (:on-telemetry opts)
             :last-persist-meta nil
             :sent-stream-frames []
             :cas {}
             :cas-order []
             :cas-ops []
             :crypto-requests []
             :timers []
             :telemetry []})))))

(defn exec-browser-cas!
  "BIP-061 Wave 4C: Executes a single `:fx/cas` effect through `browser-shell`
   and returns the `:on-cas` result directly (no shared-atom read race)."
  [browser-shell cas-fx]
  (execute-browser-effect! (:state-atom browser-shell) (assoc cas-fx :fx/type :fx/cas) (fn [_] nil)))

(defn sent-stream-frames
  "Returns the bounded vector of outbound `:fx/stream` effects emitted through `BrowserShell`."
  [browser-shell]
  (:sent-stream-frames @(:state-atom browser-shell)))

;; =============================================================================
;; Extracted from `bitecho.browser-main` (BIP-069 Wave 2)
;; =============================================================================

(declare get-status browser-read-auth-fetch-async! execute-http-post-directory! fetch-remote-directory-fallback! fetch-remote-artifact-fallback!)

(defn exec-browser-cache!
  "Internal helper."
  [effs na]
  (when (seq effs)
    (let [bsh (when (browser-cli/deref-safe na) (:browser-shell @na))]
      (browser/execute-browser-cache-effects!
       effs na
       (when bsh
         {:put-blob! (fn [cid bs meta cb]
                       (exec-browser-cas!
                        bsh {:op :put-chunk :cid cid :bytes bs :meta meta :cb cb}))
          :delete-blob! (fn [cid]
                          (exec-browser-cas!
                           bsh {:op :delete-chunk :cid cid}))})))))

(defn browser-hardware-locked?
  "Returns true iff `node` has no unlocked signing capability according to `kp/security-tier`
   (recognizing both raw `:private-key` and non-extractable WebAuthn PRF / WebCrypto providers)."
  [node]
  (if-not (map? node)
    true
    (= :webauthn-locked (kp/security-tier (browser-cli/active-browser-key-provider node)))))

(defn notify-ui-listeners! "Internal helper." []
  (when-let [na @browser-cli/active-node-atom]
    (let [st (get-status na)]
      (doseq [cb (:ui-listeners @browser-cli/browser-runtime-atom)]
        (try (cb st) (catch :default _ nil))))))

(defn- commit-light-state! [na st]
  (when st (swap! na assoc :light-state st) (browser-cli/persist-na! na) (notify-ui-listeners!)))

(defn on-state-change
  "Registers a UI listener callback called whenever node connection, session, or chat state updates."
  [cb]
  (when (fn? cb)
    (swap! browser-cli/browser-runtime-atom update :ui-listeners conj cb)
    (when @browser-cli/active-node-atom
      (cb (get-status @browser-cli/active-node-atom)))))

(defn get-anchor-dashboard
  "Returns the Human Anchor dashboard view as a JavaScript object, syncing live balance, burn metrics, and pending offers from active-node-atom."
  []
  (when-not @browser-cli/anchor-state-atom
    (browser-cli/init-anchor nil))
  (when-let [na @browser-cli/active-node-atom]
    (let [node @na
          light-st (:light-state node)
          pub (or (:anchor-pubkey @browser-cli/anchor-state-atom) (:pubkey light-st))
          light-bal (or (get-in light-st [:account :balance]) (:balance light-st))
          light-burned (or (get-in light-st [:local-accounting :burned-ech]) (:burned-ech node))
          pending-offers (or (:pending-offers light-st) {})
          open-sessions (or (:sessions light-st) {})]
      (swap! browser-cli/anchor-state-atom
             (fn [st]
               (let [existing-ids (set (keep #(or (:offer-id %) (:session-id %)) (:pending-offers st)))
                     st1 (cond-> st
                           (and pub (number? light-bal))
                           (assoc-in [:accounts pub :balance] light-bal)
                           (number? light-burned)
                           (assoc-in [:local-accounting :burned-ech] light-burned))]
                 (reduce-kv
                  (fn [acc sid offer]
                    (if (or (contains? existing-ids sid)
                            (contains? open-sessions sid))
                      acc
                      (hub-fed/queue-incoming-offer
                       acc
                       (browser-cli/pending-offer-entry sid offer))))
                  st1
                  pending-offers))))))
  (let [hw-locked? (if-let [na @browser-cli/active-node-atom]
                     (browser-hardware-locked? @na)
                     (nil? (:privkey-bytes @browser-cli/anchor-state-atom)))
        view (-> (hub-fed/anchor-dashboard-view (assoc @browser-cli/anchor-state-atom :hardware-locked? hw-locked?))
                 (assoc :hardware-locked hw-locked?
                        :hardware-locked? hw-locked?
                        :unlocked? (not hw-locked?))
                 (update :identity merge {:hardware-locked hw-locked?
                                          :hardware-locked? hw-locked?
                                          :unlocked? (not hw-locked?)}))]
    (clj->js (browser-cli/redact-for-js view))))

(defn- apply-webcrypto-restored-identity!
  "Applies a restored non-extractable WebCrypto identity onto `node-atom` and notifies UI."
  [node-atom stored-pk provider extra-attrs]
  (when node-atom
    (swap! node-atom
           (fn [n]
             (-> (merge n
                        {:pubkey stored-pk
                         :key-provider provider
                         :webcrypto-non-extractable? true
                         :keystore-security-tier :webcrypto-non-extractable}
                        extra-attrs)
                 (assoc-in [:light-state :pubkey] stored-pk)
                 (assoc-in [:light-state :keystore-security-tier] :webcrypto-non-extractable)))))
  (notify-ui-listeners!))

(defn restore-webcrypto-key-provider-from-idb!
  "Restores a persisted WebCrypto keystore record from IndexedDB (`bitecho-keystore`) onto
   `node-atom` when its canonical SPKI pubkey matches the node's restored `:pubkey` (or when
   the node has no pubkey yet).
   - For `:wrapped-seed` records: decrypts with the non-extractable AES-GCM `wrapKey`, restoring
     both synchronous `[:keypair :private-key]` (unblocking post-refresh transfers/offers/broadcasts)
     and deterministic `domain-sec` across reloads.
   - For legacy `:ed25519-cryptokey` records: restores `make-browser-webcrypto-key-provider`.
   Fails closed with a counted `:webcrypto-idb-pubkey-mismatch` diagnostic on mismatch and
   notifies UI listeners after restoring."
  [node-atom]
  (-> (browser-cli/load-webcrypto-keypair-idb!)
      (.then (fn [res]
               (if-not (:ok? res)
                 res
                 (let [stored-pk (:pubkey res)
                       cur-node (when node-atom @node-atom)
                       expected-pk (browser-cli/normalize-ed25519-spki-hex
                                    (or (:pubkey cur-node)
                                        (get-in cur-node [:light-state :pubkey])))]
                   (if (and (string? expected-pk)
                            (not= expected-pk stored-pk))
                     (do
                       (when node-atom
                         (browser-cli/inc-ls-diag! node-atom :webcrypto-idb-pubkey-mismatch))
                       {:ok? false
                        :error :webcrypto-idb-pubkey-mismatch
                        :expected-pubkey expected-pk
                        :stored-pubkey stored-pk})
                     (if (= :wrapped-seed (:mode res))
                       (let [subtle (browser-cli/global-crypto-subtle)
                             dec-fn (when subtle (gobj/get subtle "decrypt"))]
                         (if-not (fn? dec-fn)
                           (js/Promise.resolve {:ok? false :error :webcrypto-decrypt-unavailable})
                           (-> (.call dec-fn subtle #js {:name "AES-GCM" :iv (:iv res)} (:wrap-key res) (:wrapped-seed res))
                               (.then (fn [seed-ab]
                                        (let [seed-u8 (js/Uint8Array. seed-ab)
                                              pub-u8 (fressian/hex->bytes stored-pk)
                                              dom-prom (if (and (:domain-iv res) (:wrapped-domain-sec res))
                                                         (-> (.call dec-fn subtle #js {:name "AES-GCM" :iv (:domain-iv res)}
                                                                    (:wrap-key res) (:wrapped-domain-sec res))
                                                             (.then #(js/Uint8Array. %))
                                                             (.catch (fn [_]
                                                                       (when node-atom
                                                                         (browser-cli/inc-ls-diag! node-atom :webcrypto-domain-sec-unwrap-failed))
                                                                       nil)))
                                                         (js/Promise.resolve nil))]
                                          (.then dom-prom
                                                 (fn [dom-u8]
                                                   (let [provider (kp/make-memory-key-provider seed-u8 :webcrypto-non-extractable)
                                                         kp-map {:public-key pub-u8 :private-key seed-u8}]
                                                     (apply-webcrypto-restored-identity!
                                                      node-atom stored-pk provider
                                                      {:keypair kp-map :webcrypto-domain-secret dom-u8})
                                                     {:ok? true
                                                      :mode :wrapped-seed
                                                      :provider provider
                                                      :pubkey stored-pk
                                                      :domain-secret dom-u8
                                                      :tier :webcrypto-non-extractable}))))))
                               (.catch (fn [_]
                                         {:ok? false :error :webcrypto-unwrap-failed})))))
                       (let [priv-k (:private-key res)
                             pub-u8 (fressian/hex->bytes stored-pk)
                             gt js/globalThis
                             c (when gt (gobj/get gt "crypto"))
                             domain-sec (browser-cli/random-domain-secret c)
                             provider (browser-cli/make-browser-webcrypto-key-provider pub-u8 priv-k domain-sec :webcrypto-non-extractable)]
                         (apply-webcrypto-restored-identity!
                          node-atom stored-pk provider
                          {:webcrypto-key priv-k})
                         {:ok? true
                          :mode :ed25519-cryptokey
                          :provider provider
                          :pubkey stored-pk
                          :tier :webcrypto-non-extractable})))))))))

(defn recover-from-webcrypto
  "Public JS/CLJS helper to recover a persisted non-extractable WebCrypto key handle from IndexedDB
   after page refresh (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP`). Returns a Promise resolving to a JS object."
  ([] (recover-from-webcrypto @browser-cli/active-node-atom))
  ([node-atom]
   (-> (restore-webcrypto-key-provider-from-idb! (browser-cli/active-na node-atom))
       (.then (fn [res]
                (clj->js (cond-> {"ok" (boolean (:ok? res))}
                           (:pubkey res) (assoc "pubkey" (:pubkey res))
                           (:tier res) (assoc "keystore_security_tier" (name (:tier res)))
                           (:error res) (assoc "error" (name (:error res))))))))))

(defn create-browser-webcrypto-key-provider!
  "Asynchronously creates a non-extractable Ed25519 WebCrypto `BrowserWebCryptoKeyProvider`
   (persisted to IndexedDB when available). Falls back cleanly to `make-memory-key-provider`
   (`:ephemeral-memory`) with a `:webcrypto-ed25519-unavailable` diagnostic when unsupported."
  [node-atom]
  (let [c (when js/globalThis (gobj/get js/globalThis "crypto"))
        subtle (when c (gobj/get c "subtle"))
        gen-fn (when subtle (gobj/get subtle "generateKey"))
        exp-fn (when subtle (gobj/get subtle "exportKey"))]
    (if-not (and (fn? gen-fn) (fn? exp-fn))
      (do
        (when node-atom
          (browser-cli/inc-ls-diag! node-atom :webcrypto-ed25519-unavailable))
        (js/Promise.resolve {:ok? false :error :webcrypto-ed25519-unavailable :tier :ephemeral-memory}))
      (-> (.call gen-fn subtle #js {:name "Ed25519"} false #js ["sign" "verify"])
          (.then (fn [kp-js]
                   (let [pub-k (gobj/get kp-js "publicKey")
                         priv-k (gobj/get kp-js "privateKey")]
                     (-> (.call exp-fn subtle "raw" pub-k)
                         (.then (fn [pub-ab]
                                  (let [pub-u8 (js/Uint8Array. pub-ab)
                                        raw-hex (str/lower-case (fressian/bytes->hex pub-u8))
                                        spki-hex (browser-cli/normalize-ed25519-spki-hex raw-hex)
                                        spki-u8 (fressian/hex->bytes spki-hex)
                                        domain-sec (browser-cli/random-domain-secret c)
                                        provider (browser-cli/make-browser-webcrypto-key-provider spki-u8 priv-k domain-sec :webcrypto-non-extractable)]
                                    (-> (browser-cli/persist-webcrypto-keypair-idb! spki-hex priv-k)
                                        (.then (fn [persisted?]
                                                 (when node-atom
                                                   (swap! node-atom
                                                          (fn [n]
                                                            (-> n
                                                                (assoc :pubkey spki-hex
                                                                       :key-provider provider
                                                                       :webcrypto-non-extractable? true
                                                                       :webcrypto-key priv-k
                                                                       :keystore-security-tier :webcrypto-non-extractable)
                                                                (assoc-in [:keypair :public-key] spki-u8)
                                                                (assoc-in [:light-state :pubkey] spki-hex)
                                                                (assoc-in [:light-state :keystore-security-tier] :webcrypto-non-extractable)))))
                                                 (notify-ui-listeners!)
                                                 {:ok? true
                                                  :provider provider
                                                  :pubkey spki-hex
                                                  :tier :webcrypto-non-extractable
                                                  :persisted-idb? persisted?}))))))))))
          (.catch (fn [e]
                    (when node-atom
                      (browser-cli/inc-ls-diag! node-atom :webcrypto-ed25519-unavailable))
                    {:ok? false
                     :error :webcrypto-ed25519-unavailable
                     :detail (schema/err-msg e)
                     :tier :ephemeral-memory}))))))

(defn get-status
  "Returns canonical `bitecho.status/v1` status via `bitecho.status.core/render-status`
   projected with backwards-compatible browser camelCase aliases (BIP-022 Stage B Row 4; Rules 4 & 5)."
  ([] (get-status @browser-cli/active-node-atom))
  ([node-atom]
   (when node-atom
     (let [node @node-atom
           now-ms (.now js/Date)
           mesh-conns (:mesh-conns node)
           light-st (:light-state node)
           channels (:active-channels node)
           open-channels (into [] (keep (fn [[k dc]]
                                          (let [pid (if (or (keyword? k) (symbol? k)) (name k) (str k))
                                                peer-phase (get-in mesh-conns [:peers pid :phase])]
                                            (when (and dc
                                                       (= (.-readyState dc) "open")
                                                       (or (nil? peer-phase) (= :open peer-phase)))
                                              pid)))
                                        channels))
           pubkey-hex (or (get-in light-st [:pubkey])
                          (when-let [kp (:keypair node)]
                            (when (:public-key kp)
                              (fressian/bytes->hex (:public-key kp)))))]
       (clj->js
        (relay-pool/assemble-browser-status
         node
         {:now-ms now-ms
          :open-channels open-channels
          :pubkey-hex pubkey-hex
          :keystore-security-tier (browser-cli/detect-browser-keystore-tier node)
          :hardware-locked? (browser-hardware-locked? node)
          :default-petnames relay-pool/default-petnames
          :cache-storage (merge (cache/cache-storage-summary @relay-pool/*browser-cache-index*)
                                {:cache-budget-bytes cache/default-browser-max-cache-bytes})
          :format-recent-events-fn browser-cli/format-recent-events-js
          :format-peers-fn browser-cli/format-peer-diagnostics-js
          :redact-fn browser-cli/redact-for-js}))))))

(defn dispatch-mesh-peer-event!
  "Single-authority Rule 4/5 dispatcher updating `[:mesh-conns]` inside `node-atom` via pure
   `browser/transition-mesh-peer`, syncing `[:conn]` to the primary/aggregate peer view,
   executing effects outside `swap!`, and notifying UI listeners on lifecycle/diagnostic changes."
  [node-atom peer-id event effect-handler-fn]
  (when node-atom
    (let [effs (kernel-exec/swap-transition!
                node-atom
                (fn [curr]
                  (let [mesh0 (or (:mesh-conns curr) (relay-pool/initial-mesh-conns-state))
                        [mesh1 fx] (browser/transition-mesh-peer mesh0 peer-id event)
                        primary-conn (or (get-in mesh1 [:peers "node1"])
                                         (get-in mesh1 [:peers (str peer-id)])
                                         (:conn curr))]
                    [(cond-> (assoc curr :mesh-conns mesh1)
                       primary-conn (assoc :conn primary-conn))
                     fx])))]
      (when effect-handler-fn
        (doseq [eff effs]
          (effect-handler-fn eff)))
      (doseq [eff effs]
        (when (fx/diagnose? eff)
          (browser-cli/emit-browser-event! node-atom
                                           {:type "diagnose"
                                            :kind (:kind eff)
                                            :reason (schema/kget eff :reason :error)
                                            :from (or (:peer-id eff) peer-id)
                                            :generation (:generation eff)
                                            :timestamp-ms (or (:timestamp-ms event) (.now js/Date))})))
      (when (contains? #{:open :close :dial-failed :ice-state-change :connection-state-change} (:type event))
        (let [peer-st (get-in @node-atom [:mesh-conns :peers peer-id])]
          (browser-cli/emit-browser-event! node-atom
                                           {:type "status"
                                            :phase (:phase peer-st)
                                            :generation (:generation peer-st)
                                            :from peer-id
                                            :text (name (:type event))
                                            :timestamp-ms (or (:timestamp-ms event) (.now js/Date))})))
      (when (or (contains? #{:open :close :dial-failed :ice-state-change :connection-state-change} (:type event))
                (some fx/diagnose? effs))
        (notify-ui-listeners!))
      effs)))

(defn encode-browser-wire-envelope!
  "Single-authority browser outbound Envelope v2 wire encoder (Gate G-A / Wave 49b).
   Unconditionally wraps outbound agent envelopes as `:v 2` using unlocked `:mldsa65-signer`.
   Fails closed (emits counted `:diagnose` and returns `nil`) when PQC signer is missing/fails."
  ([node-atom env] (encode-browser-wire-envelope! node-atom env nil))
  ([node-atom env peer-id]
   (when (and node-atom (not (:live-mldsa65 @node-atom)))
     (browser-cli/hydrate-browser-live-mldsa65! node-atom))
   (let [node (when node-atom @node-atom)
         res (relay-pool/upgrade-browser-outbound-envelope
              node env (when peer-id {:peer-id peer-id}) env2/wrap-agent-event-detailed)]
     (when (and node-atom (:counter-k res))
       (swap! node-atom relay-pool/bump-browser-env2-counter (:counter-k res)))
     (if-let [out-env (:envelope res)]
       (env2/encode-agent-envelope-wire out-env)
       (do
         (when (and node-atom (:diagnose res))
           (browser-cli/emit-browser-event! node-atom (assoc (:diagnose res) :timestamp-ms (.now js/Date))))
         nil)))))

(defn send-to-all-channels!
  "Sends wire envelope to all healthy open validator DataChannels or falls back to HTTPS relay.
   For `:p2p-broadcast?` envelopes (BIP-020 Catch 2), ALSO unconditionally fans out to HTTPS
   `/relay/v1/send` when `:relay-url` is configured even if validator DataChannels are open.
   Returns `{:mesh-submitted? bool :mesh-peers-targeted int :error str-or-nil}` (BIP-020 Catch 1/2)."
  [node-atom env]
  (let [node @node-atom
        channels (:active-channels node)
        mesh-peers (get-in node [:mesh-conns :peers] {})
        relay-url (:relay-url node)
        dual-relay? (boolean (and (hub-dispatch/env-routing-hint env :p2p-broadcast?)
                                  (string? relay-url)
                                  (not (str/blank? relay-url))))
        wire-bytes (encode-browser-wire-envelope! node-atom env nil)
        open-dcs (filter (fn [[nid dc]]
                           (let [pid (if (or (keyword? nid) (symbol? nid)) (name nid) (str nid))
                                 p-phase (get-in mesh-peers [pid :phase])]
                             (and dc
                                  (= (.-readyState dc) "open")
                                  (or (nil? p-phase) (= :open p-phase)))))
                         channels)]
    (if (seq open-dcs)
      (let [sent-cnt (reduce
                      (fn [acc [nid dc]]
                        (try
                          (.send dc wire-bytes)
                          (inc acc)
                          (catch :default err
                            (let [cur-gen (schema/long0 (get-in @node-atom [:mesh-conns :peers nid :generation]))]
                              (dispatch-mesh-peer-event!
                               node-atom
                               nid
                               {:type :dial-failed
                                :generation cur-gen
                                :error (str "send-failed:" err)
                                :timestamp-ms (.now js/Date)}
                               nil))
                            acc)))
                      0
                      open-dcs)
            _ (when dual-relay?
                (browser-cli/submit-relay-envelope! relay-url env nil))]
        (cond
          (pos? sent-cnt)
          {:mesh-submitted? true
           :mesh-peers-targeted (if dual-relay? (inc sent-cnt) sent-cnt)
           :relay-dual-fanout? dual-relay?
           :error nil}

          dual-relay?
          {:mesh-submitted? true
           :mesh-peers-targeted 1
           :relay-dual-fanout? true
           :error nil}

          :else
          {:mesh-submitted? false :mesh-peers-targeted 0 :error "all-mesh-channel-sends-failed"}))
      (if (schema/non-blank-str? relay-url)
        (do
          (browser-cli/submit-relay-envelope! relay-url env nil)
          {:mesh-submitted? true :mesh-peers-targeted 1 :relay-dual-fanout? false :error nil})
        ;; Rule 5: Never drop outbound envelopes silently when no channels or relay are open
        (let [target-pid (if (contains? (get-in @node-atom [:mesh-conns :peers]) "node1") "node1" "mesh")
              cur-gen (schema/long0 (get-in @node-atom [:mesh-conns :peers target-pid :generation]))]
          (dispatch-mesh-peer-event!
           node-atom
           target-pid
           {:type :send
            :generation cur-gen
            :envelope env
            :timestamp-ms (.now js/Date)}
           nil)
          {:mesh-submitted? false :mesh-peers-targeted 0 :error "no-open-mesh-channels"})))))

(defn- send-wire-rpc-bytes!
  "Sends pre-encoded `wire-bytes` for `rpc-req` over open WebRTC DataChannel `peer-id`."
  [node-atom peer-id wire-bytes rpc-req timeout-ms]
  (js/Promise.
   (fn [resolve _]
     (let [node (when node-atom @node-atom)
           dc (or (get-in node [:active-channels peer-id])
                  (get-in node [:active-channels (keyword peer-id)]))
           req-id (str (:req-id rpc-req))]
       (if-not (and dc (= "open" (.-readyState dc)))
         (resolve {:ok false :error :wire-channel-not-open})
         (let [tid (js/setTimeout
                    (fn []
                      (when (get-in @browser-cli/browser-runtime-atom [:pending-wire-rpcs :pending req-id])
                        (swap! browser-cli/browser-runtime-atom update-in [:pending-wire-rpcs :pending] dissoc req-id)
                        (when (browser-cli/deref-safe node-atom)
                          (browser-cli/inc-ls-diag! node-atom :wire-rpc-timeout)
                          (let [redial? (kernel-exec/swap-transition!
                                         browser-cli/browser-runtime-atom
                                         (fn [rt]
                                           (let [res (browser/record-peer-rpc-timeout
                                                      (get-in rt [:pending-wire-rpcs :peer-timeouts])
                                                      peer-id)]
                                             [(assoc-in rt [:pending-wire-rpcs :peer-timeouts] (:counts res))
                                              (true? (:redial? res))])))]
                            (when (and redial?
                                       (not (:user-disconnected? @node-atom))
                                       (= :open (get-in @node-atom [:mesh-conns :peers peer-id :phase])))
                              (browser-cli/inc-ls-diag! node-atom :rpc-timeout-redial-triggered)
                              (let [cur-gen (schema/long0 (get-in @node-atom [:mesh-conns :peers peer-id :generation]))]
                                (dispatch-mesh-peer-event!
                                 node-atom
                                 peer-id
                                 {:type :close
                                  :peer-id peer-id
                                  :generation (inc cur-gen)
                                  :cause "consecutive-wire-rpc-timeout"
                                  :timestamp-ms (.now js/Date)}
                                 (fn [eff]
                                   (when (#{:close-node :close-transport} (:type eff))
                                     (browser/close-webrtc-handles! (:channel eff) (:transport eff)))))))))
                        (resolve {:ok false :error :rpc-timeout})))
                    (schema/long0 timeout-ms 4000))]
           (swap! browser-cli/browser-runtime-atom assoc-in [:pending-wire-rpcs :pending req-id] {:resolve resolve :timer tid :peer-id peer-id})
           (try
             (.send dc wire-bytes)
             (catch :default e
               (swap! browser-cli/browser-runtime-atom update-in [:pending-wire-rpcs :pending] dissoc req-id)
               (try (js/clearTimeout tid) (catch :default _ nil))
               (resolve {:ok false :error (str "wire-rpc-send-failed:" (.-message e))})))))))))

(defn- send-wire-rpc!
  "Signs and sends a canonical `:rpc-req` frame over the open WebRTC DataChannel for `peer-id`."
  [node-atom peer-id rpc-req timeout-ms]
  (let [node (when node-atom @node-atom)
        pubkey (or (get-in node [:light-state :pubkey])
                   (when-let [kp (:keypair node)]
                     (fressian/bytes->hex (:public-key kp))))
        privkey (get-in node [:keypair :private-key])
        signed-env (browser/sign-wire-rpc-envelope rpc-req pubkey privkey)]
    (if (nil? signed-env)
      (js/Promise.resolve {:ok false :error :missing-signing-key})
      (send-wire-rpc-bytes! node-atom peer-id (encode-browser-wire-envelope! node-atom signed-env peer-id) rpc-req timeout-ms))))

(defn execute-browser-wire-keybox-effects!
  "Bounded runtime executor for `:http/fetch-keybox-bundle` on Browser.
   Lazily hydrates `:kem-member-keys` from the unlocked key provider when persisted
   `[:light-state :kem-keys]` exists, resolves artifact base URL from `:relay-url`,
   `[:light-state :relay-url]`, `first (:relay-urls)`, `window.location.origin`, or
   `https://bitecho.org`, and emits a counted Rule 5 `:diagnose`
   `:keybox-fetch-skipped-no-member-keys` when unlocked KEM member keys remain absent."
  [node-atom effs]
  (let [keybox-effs (filterv #(= :http/fetch-keybox-bundle (:op %)) effs)]
    (when (and node-atom @node-atom (seq keybox-effs))
      (let [_ (when-not (map? (:kem-member-keys @node-atom))
                (browser-cli/hydrate-browser-kem-member-keys! node-atom))
            snap @node-atom
            mkeys (:kem-member-keys snap)
            base (relay-pool/resolve-keybox-artifact-base-url snap (browser-cli/browser-self-origin) relay-pool/browser-artifact-base-url)]
        (cond
          (not (map? mkeys))
          (do
            (browser-cli/inc-ls-diag! node-atom :keybox-fetch-skipped-no-member-keys)
            (browser-cli/emit-diagnose-event! node-atom {:fx/type :fx/diagnose
                                                         :kind :keybox-fetch-skipped-no-member-keys
                                                         :reason "keybox-fetch-skipped-no-member-keys"
                                                         :subnet-id (:subnet-id (first keybox-effs))})
            (notify-ui-listeners!)
            (js/Promise.resolve nil))

          (and base (exists? js/fetch))
          (let [run-fetches!
                (fn []
                  (let [exec-res
                        (kernel-exec/exec-effects!
                         keybox-effs
                         {:http/fetch-keybox-bundle
                          (fn [eff]
                            (let [sub (:subnet-id eff)
                                  enc-sub (js/encodeURIComponent (str sub))
                                  path (:path eff)
                                  commit!
                                  (fn [outcome]
                                    (let [iso-ts (.toISOString (js/Date.))
                                          now-ms (.now js/Date)
                                          proj (kernel-exec/swap-transition!
                                                node-atom
                                                #(let [p (relay-pool/project-keybox-commit-outcome % eff outcome sub iso-ts now-ms relay-pool/default-petnames)]
                                                   [(:node p) p]))]
                                      (when proj
                                        (doseq [ev (:browser-events proj)] (browser-cli/emit-browser-event! node-atom ev))
                                        (when-let [diag (:diagnose-event proj)] (browser-cli/emit-diagnose-event! node-atom diag))
                                        (browser-cli/persist-node-state! @node-atom)
                                        (notify-ui-listeners!))))
                                  fail! #(commit! {:ok? false :error %})]
                              {:follow-up-events
                               [(-> (browser-read-auth-fetch-async!
                                     node-atom
                                     (str base "/artifact/v1/pointer?subnet=" enc-sub "&path=" (js/encodeURIComponent (str path)))
                                     "GET" "/artifact/v1/pointer" sub)
                                    (.then (fn [pr]
                                             (if-not (and pr (.-ok pr))
                                               (fail! :keybox-bundle-pointer-failed)
                                               (-> (.text pr)
                                                   (.then (fn [ptxt]
                                                            (let [v (relay-pool/verify-keybox-pointer-payload (browser-cli/parse-pointer-text ptxt) sub path)]
                                                              (if-not (:ok? v)
                                                                (fail! (:error v))
                                                                (let [{:keys [cid blob-path]} v]
                                                                  (-> (browser-read-auth-fetch-async!
                                                                       node-atom (str base blob-path "?subnet=" enc-sub) "GET" blob-path sub)
                                                                      (.then (fn [br]
                                                                               (if-not (and br (.-ok br))
                                                                                 (fail! :keybox-bundle-fetch-failed)
                                                                                 (-> (.arrayBuffer br)
                                                                                     (.then #(let [u8 (js/Uint8Array. %)]
                                                                                               (if (:ok? (browser-cli/verify-artifact-bytes cid u8))
                                                                                                 (commit! {:ok? true :body-bytes u8 :member-keys mkeys :verify-opts {:subnet-id sub}})
                                                                                                 (fail! :keybox-bundle-cid-mismatch))))))))
                                                                      (.catch #(fail! :keybox-bundle-fetch-failed))))))))
                                                   (.catch #(fail! :keybox-bundle-pointer-failed))))))
                                    (.catch #(fail! :keybox-bundle-pointer-failed)))]}))})]
                    (js/Promise.all (clj->js (:follow-up-events exec-res)))))]
            (if (browser-cli/browser-synced-epoch node-atom)
              (run-fetches!)
              (-> (browser-cli/fetch-cold-browser-epoch-async! node-atom base)
                  (.then #(if (pos? %)
                            (run-fetches!)
                            (do (browser-cli/inc-ls-diag! node-atom :keybox-fetch-deferred-epoch-unsynced) nil)))))))))))

(defn send-chain-state-query!
  "Sends a signed :query-chain-state envelope on the given DataChannel."
  [node-atom dc]
  (when (and node-atom dc (= (.-readyState dc) "open"))
    (let [node @node-atom
          pubkey (get-in node [:light-state :pubkey])
          privkey (browser-cli/node-privkey node)]
      (when (and pubkey privkey)
        (when-not (:live-mldsa65 @node-atom)
          (browser-cli/hydrate-browser-live-mldsa65! node-atom))
        (let [nonce (str "csq-" (fressian/bytes->hex (crypto/random-bytes 4)))
              env2-opts (relay-pool/build-browser-env2-opts @node-atom nil)
              q-env (hub-sync/build-chain-state-query-envelope pubkey privkey (assoc env2-opts :nonce nonce))]
          (when q-env
            (when-let [wire-bytes (encode-browser-wire-envelope! node-atom q-env nil)]
              (try (.send dc wire-bytes) (catch :default _ nil)))))))))

(defn close-all-mesh-peer-transports!
  "Wave 13A single-authority mesh teardown: bumps generation and closes BOTH DataChannels
   and RTCPeerConnections for every peer tracked in `[:mesh-conns :peers]` plus `:active-channels`."
  [na cause]
  (when (browser-cli/deref-safe na)
    (let [now-ms (.now js/Date)
          plan (browser/plan-mesh-disconnect-events (:mesh-conns @na) cause now-ms)]
      (doseq [{:keys [peer-id event]} plan]
        (dispatch-mesh-peer-event!
         na
         peer-id
         event
         (fn [eff]
           (case (:type eff)
             :close-node (browser/close-webrtc-handles! (:channel eff) nil)
             :close-transport (browser/close-webrtc-handles! (:channel eff) (:transport eff))
             nil))))
      (browser-cli/close-active-channels! na))))

(defn dispatch-redial-event!
  "Internal helper."
  [node-atom ev dial-validator-fn]
  (let [vis-str (if (and (exists? js/document) (= (.-visibilityState js/document) "hidden")) "hidden" "visible")
        effs (kernel-exec/swap-transition!
              node-atom
              (fn [st]
                (let [r0 (or (:redial-state st)
                             (browser/initial-redial-state
                              {:peers ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
                               :visibility-state vis-str
                               :dial-timeout-ms browser/default-redial-dial-timeout-ms
                               :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms}))
                      [r1 fx] (browser/transition-redial r0 ev)]
                  [(assoc st :redial-state r1) fx])))]
    (doseq [eff effs]
      (if (fx/diagnose? eff)
        (browser-cli/emit-diagnose-event! node-atom eff)
        (case (:type eff)
          :start-dial
          (when-let [ncfg (or (browser-cli/ls-get node-atom :bootstrap :nodes (keyword (:peer-id eff)))
                              (get relay-pool/default-bootstrap-nodes (keyword (:peer-id eff))))]
            (when dial-validator-fn
              (dial-validator-fn (:peer-id eff) ncfg)))

          :close-peer-transport
          (let [pid (:peer-id eff)
                cur-gen (schema/long0 (get-in @node-atom [:mesh-conns :peers pid :generation]))]
            (dispatch-mesh-peer-event!
             node-atom
             pid
             {:type :close
              :peer-id pid
              :generation (inc cur-gen)
              :cause (or (:cause eff) "redial-dial-timeout")
              :timestamp-ms (.now js/Date)}
             (fn [ceff]
               (case (:type ceff)
                 :close-node (browser/close-webrtc-handles! (:channel ceff) nil)
                 :close-transport (browser/close-webrtc-handles! (:channel ceff) (:transport ceff))
                 nil))))

          nil)))))

(defn- apply-http-relay-cooldown!
  "Wave 15A: When an HTTP relay response returns 429/503 (with optional Retry-After header),
   propagates a bounded `:peer-cooldown` event into single-authority `:redial-state`."
  [node-atom status res relay-url]
  (when (and node-atom @node-atom (contains? #{429 503} status))
    (let [ra-hdr (try
                   (when-let [hdrs (and res (.-headers res))]
                     (when (fn? (.-get hdrs))
                       (.get hdrs "Retry-After")))
                   (catch :default _ nil))
          peer-id (or (when relay-url (relay-pool/relay-url->peer-id relay-url)) :all)
          cd-ev (browser/extract-http-cooldown-event status ra-hdr peer-id (.now js/Date))]
      (when cd-ev
        (dispatch-redial-event! node-atom cd-ev nil)))))

(defn fail-connect-mesh!
  "Internal helper."
  [err-diag cause]
  (let [cause-str (cond (keyword? cause) (name cause) (some? cause) (str cause) :else (name err-diag))]
    (when-let [na @browser-cli/active-node-atom]
      (swap! na #(-> %
                     (update :light-state fx/record-diag err-diag)
                     (assoc-in [:light-state :diagnostics :last-error]
                               (if (= err-diag :untrusted-bootstrap-descriptor)
                                 (str "untrusted-bootstrap-descriptor:" cause-str)
                                 cause-str))))
      (notify-ui-listeners!))
    (clj->js {:ok false :error (name err-diag) :cause cause-str})))

(defn close-session
  "Removes or closes a session by session-id from the browser light-node state."
  ([session-id] (close-session @browser-cli/active-node-atom session-id))
  ([node-atom session-id]
   (let [na (browser-cli/active-na node-atom)
         sid (str session-id)]
     (when na
       (swap! na (fn [curr]
                   (-> curr
                       (update-in [:light-state :sessions] dissoc sid)
                       (update :sessions dissoc sid))))
       (browser-cli/persist-na! na)
       (notify-ui-listeners!))
     (clj->js {:ok true :closedSessionId sid}))))

(defn- reject-browser-broadcast-if-pqc-missing!
  "Returns a fail-closed error map (recording diagnostics & persisting) when the node has a
   rotated `echp1...` or invalid non-string `:principal-id` while `pqc-opts` is `nil`, or
   `nil` when unrotated legacy or verified PQC broadcast may proceed."
  [na pqc-opts]
  (let [cur-node @na
        pid (get-in cur-node [:light-state :principal-id])
        pqc-req? (and (some? pid)
                      (or (not (string? pid))
                          (and (not (str/blank? pid))
                               (str/starts-with? (str/lower-case (str/trim pid)) "echp1"))))]
    (when (and pqc-req? (nil? pqc-opts))
      (let [err-str (or (get-in cur-node [:light-state :last-live-mldsa65-error])
                        "missing-mldsa65-keypair")
            updated-st (swap! na (fn [n]
                                   (cond-> (update n :light-state fx/record-diag :broadcast-missing-mldsa65-keypair)
                                     (not (get-in n [:light-state :last-live-mldsa65-error]))
                                     (assoc-in [:light-state :last-live-mldsa65-error] err-str))))]
        (browser-cli/persist-node-state! updated-st)
        (notify-ui-listeners!)
        {:error err-str}))))

(defn pqc-broadcast-ctx "Internal helper." [na privkey] (when privkey (let [opts (browser-cli/hydrate-browser-live-mldsa65! na)] {:pqc-opts opts :pqc-fail (reject-browser-broadcast-if-pqc-missing! na opts)})))

(defn rotate-principal!
  "Upgrades the active browser YubiKey Ed25519 identity to FIPS 204 ML-DSA-65 (`echp1...`)
   in 1 YubiKey tap via WebAuthn PRF (`SHA-256('bitecho-mldsa65-prf-v1')`).
   Supports BOTH raw Ed25519 privkey bytes and async `IAsyncKeyProvider` signing, fails closed
   with counted `:diagnose` on locked / non-YubiKey / unsynced-epoch states (never throwing
   raw `null.length`), submits `:principal-rotate` over the active browser mesh/relay transport,
   and updates live in-memory ML-DSA-65 signer state without ever persisting raw ML-DSA-65
   private keys to localStorage or IndexedDB."
  ([] (rotate-principal! nil))
  ([opts]
   (let [opt-get (fn [k js-k]
                   (when opts
                     (if (map? opts) (get opts k) (gobj/get opts js-k))))
         na (or (opt-get :node-atom "nodeAtom") @browser-cli/active-node-atom)
         rp-id (or (opt-get :rp-id "rpId")
                   (browser-cli/current-hostname))
         override-epoch (opt-get :epoch "epoch")
         prf-assertion-opt (opt-get :prf-assertion "prfAssertion")]
     (if-not (browser-cli/deref-safe na)
       (js/Promise.resolve
        (browser-cli/record-rotation-failure! nil :node-not-initialized "Browser light node is not initialized yet."))
       (let [node @na
             light-st (:light-state node)
             ed-pub (or (:pubkey light-st)
                        (when-let [pk (get-in node [:keypair :public-key])]
                          (fressian/bytes->hex pk)))
             ed-priv (get-in node [:keypair :private-key])
             provider (browser-cli/active-browser-key-provider node)
             tier (kp/security-tier provider)
             async-signer? (boolean (and (nil? ed-priv)
                                         (satisfies? kp/IAsyncKeyProvider provider)
                                         (contains? #{:webauthn-prf-non-extractable :webcrypto-non-extractable} tier)))
             yubikey-unlocked? (boolean (or (= :webauthn-prf-non-extractable tier)
                                            (true? (get-in node [:webauthn :hardware-unlocked?]))
                                            (true? (get-in node [:webauthn :prf-active?]))
                                            (and @browser-cli/anchor-state-atom
                                                 (= :yubikey-discoverable (:key-mode @browser-cli/anchor-state-atom))
                                                 (some? ed-priv))))
             eff-epoch (let [e (or override-epoch
                                   (let [candidates (keep #(when (and (number? %) (pos? %)) (long %))
                                                          [(:finalized-epoch light-st)
                                                           (:epoch light-st)
                                                           (get-in light-st [:account :finalized-epoch])
                                                           (get-in light-st [:account :epoch])
                                                           (:current-epoch light-st)])]
                                     (when (seq candidates)
                                       (apply max candidates))))]
                         (when (number? e) (long e)))
             pre (kp/validate-browser-mldsa65-rotation-preconditions
                  {:ed25519-pubkey-hex ed-pub
                   :ed25519-privkey-bytes ed-priv
                   :async-signer? async-signer?
                   :keystore-tier tier
                   :yubikey-unlocked? yubikey-unlocked?
                   :epoch eff-epoch})]
         (if-not (:ok? pre)
           (js/Promise.resolve (browser-cli/record-rotation-failure! na (:error pre) (:message pre)))
           (let [subnet-id (or (:subnet-id light-st) (:subnet-id node) config/default-network-uri)
                 finish-bundle! (fn [bundle rot-res]
                                  (if-not (:ok? rot-res)
                                    (browser-cli/record-rotation-failure! na (or (:error rot-res) :env2-sign-failed)
                                                                          "Failed to sign Envelope v2 rotation frame.")
                                    (let [send-res (send-to-all-channels! na (:envelope rot-res))
                                          mesh-submitted? (boolean (:mesh-submitted? send-res))]
                                      (swap! na
                                             (fn [st]
                                               (-> st
                                                   (assoc-in [:light-state :principal-id] (:principal-id bundle))
                                                   (assoc-in [:light-state :sig-alg] "mldsa65")
                                                   (update :light-state fx/record-diag :principal-rotated)
                                                   (assoc :live-mldsa65 {:principal-id (:principal-id bundle)
                                                                         :sig-alg "mldsa65"
                                                                         :mldsa65-pk-hex (:mldsa65-pk-hex bundle)
                                                                         :mldsa65-privkey-bytes (:private-key bundle)}))))
                                      ;; Persist sanitized public state ONLY (:principal-id + :sig-alg);
                                      ;; sanitize-state-for-persistence strips :live-mldsa65 & :keypair.
                                      (browser-cli/persist-na! na)
                                      (notify-ui-listeners!)
                                      #js {"ok" true
                                           "principal_id" (:principal-id bundle)
                                           "prev_principal_id" (:prev-principal-id bundle)
                                           "sig_alg" "mldsa65"
                                           "epoch" (:epoch bundle)
                                           "mesh_submitted" mesh-submitted?})))
                 process-assertion! (fn [assertion]
                                      (let [prf-derived (webauthn/derive-mldsa65-from-prf assertion)]
                                        (if-not (:ok? prf-derived)
                                          (js/Promise.resolve
                                           (browser-cli/record-rotation-failure!
                                            na
                                            (or (:error prf-derived) :prf-output-missing)
                                            "YubiKey did not return WebAuthn PRF output; ensure your YubiKey supports PRF (FIDO2/CTAP2 hmac-secret)."))
                                          (let [make-bundle (fn [extra]
                                                              (kp/build-prf-mldsa65-rotation-bundle
                                                               (merge {:ed25519-pubkey-hex (:prev-principal-id pre)
                                                                       :prf-derived prf-derived :keystore-tier tier
                                                                       :yubikey-unlocked? yubikey-unlocked? :epoch (:epoch pre)}
                                                                      extra)))
                                                submit-bundle!
                                                (fn [bundle priv-arg]
                                                  (if-not (:ok? bundle)
                                                    (browser-cli/record-rotation-failure! na (:error bundle) (:message bundle))
                                                    (finish-bundle!
                                                     bundle
                                                     (hub-dispatch/build-principal-rotate-envelope
                                                      (:prev-principal-id pre) priv-arg subnet-id (:record bundle)
                                                      {:mldsa65-signer {:signer-alg :mldsa65
                                                                        :signer-pk (or (:public-key bundle) (basalt/hex->bytes (:mldsa65-pk-hex bundle)))
                                                                        :signer-sk (:private-key bundle)
                                                                        :principal-id (:principal-id bundle)}}))))
                                                async-fail! (fn [s msg]
                                                              (browser-cli/record-rotation-failure! na (or (when (map? s) (:error s)) :async-sign-failed) msg))
                                                bad-sig? #(or (nil? %) (and (map? %) (false? (:ok? %))))]
                                            (if (= :raw-ed25519 (:signing-mode pre))
                                              (js/Promise.resolve (submit-bundle! (make-bundle {:ed25519-privkey-bytes ed-priv}) ed-priv))
                                              ;; Async IAsyncKeyProvider path (non-extractable WebAuthn PRF WebCrypto key)
                                              (-> (kp/sign-async provider (principal/rotation-signing-bytes
                                                                           (:prev-principal-id pre) (:principal-id prf-derived) (:epoch pre)))
                                                  (.then (fn [sig-or-err]
                                                           (if (bad-sig? sig-or-err)
                                                             (async-fail! sig-or-err "Failed to sign rotation record with active async key provider.")
                                                             (submit-bundle! (make-bundle {:prev-sig-bytes sig-or-err}) :defer-crypto))))))))))]
             (if (some? prf-assertion-opt)
               (process-assertion! prf-assertion-opt)
               (js/Promise.
                (fn [resolve _reject]
                  (webauthn/get-prf-mldsa65-assertion!
                   {:rp-id rp-id}
                   (fn [err assertion]
                     (if err
                       (resolve (browser-cli/record-rotation-failure!
                                 na
                                 :prf-assertion-failed
                                 (str "YubiKey WebAuthn PRF tap failed: " (or (:error err) "prf-assertion-failed"))))
                       (-> (process-assertion! assertion)
                           (.then resolve)
                           (.catch (fn [e]
                                     (resolve (browser-cli/record-rotation-failure!
                                               na
                                               :rotation-failed
                                               (schema/err-msg e)))))))))))))))))))

(defn- run-relay-poll-v2!
  "Shared HTTP relay runner for strict v2 epoch-bound `poll-v2` requests (cold-boot epoch fetch)."
  [relay-url pubkey opts build-req-fn]
  (js/Promise.
   (fn [resolve _]
     (let [pk-hex (if (fressian/bytes? pubkey) (fressian/bytes->hex pubkey) (str pubkey))
           na (:node-atom opts)
           poll-ep (or (schema/kget opts :poll-epoch :poll_epoch) (when na (browser-cli/browser-synced-epoch na)))
           exec-with-ep!
           (fn [eff-ep]
             (let [now-ms (.now js/Date)
                   nonce (or (:nonce opts) (fressian/bytes->hex (crypto/random-bytes 16)))
                   req (build-req-fn
                        pk-hex
                        (cond-> (assoc opts :timestamp-ms now-ms :nonce nonce)
                          eff-ep (assoc :poll-epoch eff-ep)))
                   fetch-opts (cond-> {:method (:method req)
                                       :headers (clj->js (:headers req))}
                                (:body-map req) (assoc :body (js/JSON.stringify (clj->js (:body-map req)))))]
               (-> (js/fetch (:url req) (clj->js fetch-opts))
                   (.then #(let [st (gobj/get % "status")]
                             (apply-http-relay-cooldown! na st % relay-url)
                             (-> (.json %)
                                 (.then (fn [data] (resolve (js->clj data :keywordize-keys true)))))))
                   (.catch #(resolve {:ok false :error (.-message %)})))))]
       (if (nil? poll-ep)
         (-> (browser-cli/fetch-cold-browser-epoch-async! na relay-url)
             (.then #(exec-with-ep! (when (pos? %) %))))
         (exec-with-ep! poll-ep))))))

(defn poll-relay-envelopes!
  "Polls HTTP relay at `relay-url` for envelopes addressed to `pubkey`. Returns a Promise.
   Strictly signs epoch-bound `poll-v2` (`X-Bitecho-Poll-Epoch`)."
  ([relay-url pubkey privkey] (poll-relay-envelopes! relay-url pubkey privkey nil))
  ([relay-url pubkey privkey opts]
   (run-relay-poll-v2!
    relay-url pubkey opts
    #(relay/build-relay-poll-request relay-url %1 privkey %2))))

(defn ack-relay-envelopes!
  "Acknowledges envelopes processed up to `up-to-seq` at `relay-url`. Returns a Promise.
   Strictly signs epoch-bound `poll-v2` (`poll_epoch` / `X-Bitecho-Poll-Epoch`)."
  ([relay-url pubkey privkey up-to-seq] (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil))
  ([relay-url pubkey privkey up-to-seq opts]
   (run-relay-poll-v2!
    relay-url pubkey opts
    #(relay/build-relay-ack-request relay-url %1 privkey up-to-seq %2))))

(defn- run-wire-first-or-http!
  "Unified WebRTC-first + counted-fallback HTTP runner shared by `fetch-relay-chain-state!`
   and `query-statusz!`."
  [{:keys [node-atom opts-map choose-fn choose-args build-rpc-req on-wire-data do-http!]}]
  (js/Promise.
   (fn [resolve _]
     (let [open-peers (browser-cli/open-mesh-peer-ids node-atom)
           base-args (assoc choose-args :open-peers open-peers)
           decision (choose-fn base-args)]
       (if (= :wire (:transport decision))
         (let [peer-id (:peer-id decision)
               rpc-req (build-rpc-req)
               fallback! (fn [cause]
                           (do-http! (:diagnose (choose-fn (assoc base-args :relay-only? false :wire-failed? true :cause cause)))
                                     resolve))]
           (-> (send-wire-rpc! node-atom peer-id rpc-req (or (schema/kget opts-map :timeout-ms :timeoutMs) 4000))
               (.then (fn [wres]
                        (if (and (:ok wres) (map? (:data wres)))
                          (on-wire-data peer-id (:data wres) resolve fallback!)
                          (fallback! (or (:error wres) :wire-rpc-failed)))))))
         (do-http! (:diagnose decision) resolve))))))

(defn fetch-relay-chain-state!
  "Queries 2f+1 signed chain-state snapshots respecting transport preference:
   1. When a WebRTC DataChannel is open and `:relay-only?` is not set, sends
      `:rpc-req :chain-state` over the open WebRTC channel (1 RTT aggregated
      signed snapshots, zero HTTP calls).
   2. Only when WebRTC is closed/unavailable or wire RPC fails, emits a counted
      `:diagnose` `:chain-state-http-fallback` and falls back to HTTPS
      `GET <relay-url>/relay/v1/chain-state`.
   3. Always verifies 2f+1 validator quorum signatures fail-closed via
      `hub-sync/verify-chain-state-quorum` before updating `node-atom`."
  ([relay-url] (fetch-relay-chain-state! relay-url nil))
  ([relay-url opts]
   (let [opts-map (browser-cli/opts-obj->clj opts)
         node-atom (or (:node-atom opts-map) (when (and opts (not (map? opts)) (not (object? opts))) opts) @browser-cli/active-node-atom)
         pk (when (browser-cli/deref-safe node-atom)
              (or (browser-cli/ls-get node-atom :pubkey)
                  (when-let [kp (:keypair @node-atom)]
                    (fressian/bytes->hex (:public-key kp)))))
         nonce (or (:nonce opts-map) (str (.now js/Date) "-" (fressian/bytes->hex (crypto/random-bytes 8))))
         cs-req (relay/build-relay-chain-state-request relay-url {:pubkey pk :nonce nonce})
         clean (:clean-base-url cs-req)
         url (:url cs-req)
         relay-only? (boolean (schema/kget opts-map :relay-only? :relayOnly))
         verify-and-apply!
         (fn [resp transport-kw]
           (let [outcome (relay-pool/verify-and-apply-chain-state-response
                          {:node (browser-cli/deref-safe node-atom)
                           :pk pk
                           :nonce nonce
                           :resp resp
                           :transport-kw transport-kw
                           :default-bootstrap browser-cli/default-bootstrap-descriptor
                           :opts-map opts-map})]
             (when (:updated? outcome)
               (swap! node-atom assoc :light-state (:light-state outcome))
               (notify-ui-listeners!))
             (:result outcome)))]
     (run-wire-first-or-http!
      {:node-atom node-atom
       :opts-map opts-map
       :choose-fn browser/choose-chain-state-transport
       :choose-args {:relay-only? relay-only?
                     :preferred-peer-id (relay-pool/relay-url->peer-id clean)}
       :build-rpc-req #(browser/build-chain-state-rpc-req (browser-cli/next-wire-rpc-id! "cs") pk nonce)
       :on-wire-data (fn [_peer-id data resolve fallback!]
                       (let [applied (verify-and-apply! data :wire)]
                         (if (:ok applied)
                           (resolve applied)
                           (fallback! (or (:error applied) :wire-quorum-failed)))))
       :do-http! (fn [diag resolve]
                   (when (and diag node-atom @node-atom)
                     (browser-cli/inc-ls-diag! node-atom (:reason diag)))
                   (-> (js/fetch url #js {:method "GET"})
                       (.then (fn [res]
                                (apply-http-relay-cooldown! node-atom (gobj/get res "status") res clean)
                                (.json res)))
                       (.then (fn [data]
                                (resolve (verify-and-apply! (js->clj data :keywordize-keys true) :http))))
                       (.catch (fn [err] (resolve {:ok false :transport :http :error (.-message err)})))))}))))

(defn query-statusz!
  "Queries `/statusz` for a relay/validator URL or peer ID respecting transport preference:
   1. When a WebRTC DataChannel to the target peer is open (and `:relay-only?` is not set),
      sends `:rpc-req :statusz` over WebRTC (zero HTTP calls).
   2. Otherwise emits a counted `:diagnose` `:statusz-http-fallback` and falls back to
      HTTPS `GET <relay-url>/statusz`. Returns a Promise resolving to a JS object."
  ([relay-url-or-peer] (query-statusz! relay-url-or-peer nil))
  ([relay-url-or-peer opts]
   (let [opts-map (browser-cli/opts-obj->clj opts)
         node-atom (or (:node-atom opts-map) @browser-cli/active-node-atom)
         relay-only? (boolean (schema/kget opts-map :relay-only? :relayOnly))
         target-peer (relay-pool/relay-url->peer-id relay-url-or-peer)
         base-url (relay-pool/resolve-statusz-base-url relay-url-or-peer target-peer)]
     (run-wire-first-or-http!
      {:node-atom node-atom
       :opts-map opts-map
       :choose-fn browser/choose-statusz-transport
       :choose-args {:target-peer-id target-peer :relay-only? relay-only?}
       :build-rpc-req #(browser/build-statusz-rpc-req (browser-cli/next-wire-rpc-id! "stz"))
       :on-wire-data (fn [peer-id data resolve _fallback!]
                       (when (browser-cli/deref-safe node-atom)
                         (swap! node-atom relay-pool/record-browser-peer-env2-cap-from-statusz peer-id data))
                       (browser-cli/res-js resolve (browser/format-statusz-result data "wire" nil)))
       :do-http! (fn [diag resolve]
                   (when (and diag node-atom @node-atom)
                     (swap! node-atom update-in [:light-state :diagnostics]
                            browser/record-statusz-fallback-diagnostic diag))
                   (-> (js/fetch (str base-url "/statusz") #js {:method "GET" :cache "no-store"})
                       (.then (fn [res]
                                (if (.-ok res)
                                  (.json res)
                                  (js/Promise.reject (js/Error. (str "HTTP " (.-status res)))))))
                       (.then (fn [data]
                                (let [m (js->clj data :keywordize-keys true)]
                                  (when (browser-cli/deref-safe node-atom)
                                    (swap! node-atom relay-pool/record-browser-peer-env2-cap-from-statusz (or target-peer base-url) m))
                                  (browser-cli/res-js resolve (browser/format-statusz-result m "http" diag)))))
                       (.catch (fn [err]
                                 (browser-cli/res-js resolve (browser/format-statusz-result
                                                              {:ok false :error (.-message err)}
                                                              "http"
                                                              diag))))))}))))

(defn execute-ctl-statusz!
  "Internal helper."
  [input-clj resolve]
  (let [parsed-cli (cli/parse-cli-command input-clj)
        cm (cond
             (map? input-clj) input-clj
             (:ok? parsed-cli) (:cmd-map parsed-cli)
             :else {})
        bad-url-val (some (fn [k]
                            (let [v (or (get cm k) (get cm (keyword k)))]
                              (when (not (str/blank? (str v)))
                                (str v))))
                          ["url" "relay_url" "relay-url" "relay"])
        peer-arg (or (schema/kget cm "peer" :peer) "ns1")
        peer-norm (str/lower-case (str/trim (str peer-arg)))
        raw-tms (schema/kget cm "timeout_ms" :timeout_ms :timeout-ms)
        clamped-tms (statusz-dashboard/clamp-statusz-timeout-ms raw-tms)
        q-opts (cond-> {:timeout-ms clamped-tms}
                 (or (true? (get cm "relay_only"))
                     (true? (:relay_only cm))
                     (true? (:relay-only cm)))
                 (assoc :relay-only? true))]
    (cond
      (or (some? bad-url-val)
          (not (or (contains? browser-cli/allowed-statusz-peers peer-norm)
                   (contains? #{"all" "fleet"} peer-norm))))
      (browser-cli/res-js resolve {:ok false
                                   :cmd "statusz"
                                   :peer (or bad-url-val (str peer-arg))
                                   :error "invalid-statusz-peer"})

      (contains? #{"all" "fleet"} peer-norm)
      (let [targets ["ns1" "ns2" "ns3"]]
        (-> (js/Promise.all
             (clj->js (mapv #(query-statusz! % q-opts) targets)))
            (.then (fn [arr]
                     (let [nodes (mapv (fn [idx r] (browser-cli/format-statusz-node-entry (nth targets idx) r))
                                       (range (count targets))
                                       (array-seq arr))
                           fleet-sum (statusz-dashboard/summarize-fleet-telemetry
                                      (mapv (fn [n] [(:peer n) n]) nodes))]
                       (browser-cli/res-js resolve {:ok true
                                                    :cmd "statusz"
                                                    :fleet true
                                                    :nodes nodes
                                                    :summary (:summary fleet-sum)
                                                    :alerts (:alerts fleet-sum)}))))))

      :else
      (-> (query-statusz! peer-norm q-opts)
          (.then (fn [r]
                   (browser-cli/res-js resolve (assoc (browser-cli/format-statusz-node-entry peer-norm r)
                                                      :cmd "statusz"))))))))

(defn handle-cli-http-result!
  "Internal helper."
  [node-atom exec-res resp cmd-map verb resolve {:keys [local-only? check-conflicting? record-ptr?]}]
  (let [dir-eff (first (:follow-up-events
                        (kernel-exec/exec-effects!
                         (:effects exec-res)
                         {:http/post-directory (fn [e] {:follow-up-events [e]})})))
        handled? (some? dir-eff)]
    (when dir-eff
      (execute-http-post-directory! node-atom dir-eff exec-res cmd-map resolve))
    (when-not handled?
      (cond
        (and (= "directory-lookup" (:cmd exec-res))
             (not (true? (get resp "ok")))
             (exists? js/fetch)
             (not local-only?))
        (fetch-remote-directory-fallback! node-atom cmd-map resp resolve)

        (and (= "artifact-get" verb)
             (not (true? (get resp "ok")))
             (or (not check-conflicting?) (not= "conflicting-artifact-targets" (get resp "error")))
             (exists? js/fetch)
             (not (get cmd-map "local_only")))
        (fetch-remote-artifact-fallback! node-atom cmd-map resp resolve)

        :else
        (do
          (when (and record-ptr?
                     (= "artifact-get" verb)
                     (true? (get resp "ok"))
                     (true? (get resp "signature_verified")))
            (browser-cli/record-verified-app-pointer! (get resp "authority") (get resp "path") (get resp "cid")))
          (browser-cli/res-js resolve resp))))))

(defn claim-hardware-key-faucet!
  "Requests a WebAuthn challenge from `/faucet/v1/challenge` and submits a Hardware-Key Sponsored
   Faucet claim (`1,000,000 ECH` drip) to `/faucet/v1/claim` (BIP-006 Part 2 & Part 3).
   Returns a Promise resolving to the claim response object."
  ([] (claim-hardware-key-faucet! nil))
  ([opts]
   (js/Promise.
    (fn [resolve _reject]
      (let [na @browser-cli/active-node-atom
            plan (relay-pool/plan-hardware-faucet-claim
                  (or (browser-cli/js-opts->map opts) {})
                  (when na (browser-cli/ls-of na))
                  (when @browser-cli/anchor-state-atom (:anchor-pubkey @browser-cli/anchor-state-atom))
                  relay-pool/default-petnames)]
        (if-not (:ok? plan)
          (resolve #js {:ok false :error (:error plan)})
          (let [{:keys [local-pk claimant-pk cred-seed net-uri base-url]} plan]
            (-> (js/fetch (str base-url "/faucet/v1/challenge?network_uri=" (js/encodeURIComponent net-uri))
                          #js {:method "GET"})
                (.then #(.json %))
                (.then (fn [ch-data]
                         (let [ch-map (js->clj ch-data :keywordize-keys true)
                               nonce (get-in ch-map [:challenge :nonce])]
                           (if-not (schema/non-blank-str? nonce)
                             (browser-cli/res-js resolve {:ok false :error "challenge-fetch-failed" :response ch-map})
                             (-> (js/fetch (str base-url "/faucet/v1/claim")
                                           #js {:method "POST"
                                                :headers #js {"Content-Type" "application/json"}
                                                :body (js/JSON.stringify
                                                       #js {:nonce nonce :credential_id_hash cred-seed
                                                            :claimant_pubkey claimant-pk :network_uri net-uri
                                                            :authenticator_verified true})})
                                 (.then #(.json %))
                                 (.then (fn [claim-data]
                                          (let [c-map (js->clj claim-data :keywordize-keys true)
                                                amt (schema/long0 (get-in c-map [:transfer_intent :amount]) 1000000)]
                                            (when (and (:ok c-map) na (= claimant-pk local-pk))
                                              (swap! na #(-> %
                                                             (update-in [:light-state :account :balance] (fn [b] (+ (schema/long0 b) amt)))
                                                             (update-in [:light-state :account :spendable] (fn [s] (+ (schema/long0 s) amt)))))
                                              (browser-cli/persist-na! na)
                                              (notify-ui-listeners!))
                                            (browser-cli/res-js resolve c-map)))))))))
                (.catch #(resolve #js {:ok false :error (or (.-message %) "faucet-request-failed")}))))))))))

(defn get-light-node-status
  "D40.4 v1.0.0: Returns a Promise resolving to `{ ok, apiVersion, phase, generation, pubkey,
   finalizedEpoch, balance, spendable, lastError, dropped, diagnostics, ... }`."
  ([] (get-light-node-status @browser-cli/active-node-atom))
  ([node-atom]
   (let [na (browser-cli/resolve-direct-node-atom node-atom)]
     (if-not (browser-cli/deref-safe na)
       (js/Promise.resolve #js {"ok" false
                                "apiVersion" browser-cli/api-version
                                "error" "node-not-initialized"})
       (let [st-js (get-status na)
             node @na
             light-st (:light-state node)
             diag-js (gobj/get st-js "diagnostics")
             fin-epoch (schema/long0 (schema/kget light-st :finalized-epoch :epoch))]
         (gobj/set st-js "ok" true)
         (gobj/set st-js "apiVersion" browser-cli/api-version)
         (gobj/set st-js "finalizedEpoch" fin-epoch)
         (gobj/set st-js "lastError" (when diag-js (gobj/get diag-js "lastError")))
         (gobj/set st-js "dropped" (if diag-js (gobj/get diag-js "dropped") 0))
         (gobj/set st-js "pendingOffers" (clj->js (browser-cli/redact-for-js (or (:pending-offers light-st) {}))))
         (js/Promise.resolve st-js))))))

(defn set-petname-v1
  "D40.4 v1.0.0: Sets `{ petname, voiceId, color }` for `pubkey` in local Rolodex state,
   preserving 100% compatibility with existing `:petnames` and persisting to IndexedDB."
  ([pubkey meta-opts] (set-petname-v1 pubkey meta-opts nil))
  ([pubkey meta-opts opts]
   (browser-cli/with-opts-node opts
     (fn [na _]
       (let [meta-clj (if (string? meta-opts) {:petname meta-opts} (browser-cli/js-params->clj-map meta-opts))
             res (browser-cli/merge-petname-entry @na pubkey meta-clj)]
         (if-not (:ok? res)
           (do (when-let [diag (:diagnose res)] (browser-cli/emit-diagnose-event! na diag))
               (browser-cli/err-promise (name (:error res))))
           (let [entry (:entry res)]
             (reset! na (:state res))
             (browser-cli/persist-na! na)
             (notify-ui-listeners!)
             (js/Promise.resolve #js {"ok" true "pubkey" (:pubkey entry) "petname" (:petname entry)
                                      "voiceId" (:voice-id entry) "color" (:color entry)}))))))))

(defn subscribe-subnets-v1
  "BIP-027 S6.7: Subscribes the browser light-node to `subnets` (comma-separated string or array)
   and persists the updated `:subscribed-subnets` set. Returns a Promise resolving to `{ ok, subnets }`."
  ([subnets] (subscribe-subnets-v1 subnets nil))
  ([subnets opts]
   (browser-cli/with-opts-node opts
     (fn [na _]
       (let [node @na
             raw-subs (if (and (some? subnets) (not (string? subnets)) (not (coll? subnets)) (not (array? subnets)))
                        (let [m (browser-cli/js-params->clj-map subnets)]
                          (schema/kget m "subnets" :subnets "subnet_id" "subnet-id"))
                        subnets)
             sub-vec (cond
                       (string? raw-subs) (vec (remove str/blank? (map str/trim (str/split raw-subs #","))))
                       (coll? raw-subs) (vec (remove str/blank? (map (comp str/trim str) raw-subs)))
                       (array? raw-subs) (vec (remove str/blank? (map (comp str/trim str) (array-seq raw-subs))))
                       :else [])
             cmd-res (browser-cli/handle-cmd (:light-state node)
                                             {"cmd" "subscribe-subnets" "subnets" sub-vec}
                                             (browser-cli/node-privkey node))
             new-st (:state cmd-res)]
         (swap! na assoc :light-state new-st)
         (browser-cli/persist-na! na)
         (notify-ui-listeners!)
         (js/Promise.resolve #js {"ok" (boolean (get (:response cmd-res) "ok" true))
                                  "subnets" (clj->js (vec (sort (hub-common/effective-subscribed-subnets new-st))))}))))))

(defn browser-read-auth-fetch-async!
  "Executes a signed browser `fetch` using strict v2 `X-Bitecho-Read-Epoch` auth (cold-boot
   fetches epoch from `/statusz?format=json` when unsynced)."
  ([na url method path subnet]
   (browser-read-auth-fetch-async! na url method path subnet nil nil))
  ([na url method path subnet provider-override]
   (browser-read-auth-fetch-async! na url method path subnet provider-override nil))
  ([na url method path subnet provider-override fetch-fn]
   (let [do-fetch! (or fetch-fn js/fetch)
         run! #(-> (browser-cli/browser-read-auth-fetch-opts-async na method path subnet provider-override)
                   (.then (fn [opts] (do-fetch! url opts))))]
     (if (browser-cli/browser-synced-epoch na)
       (run!)
       (-> (browser-cli/fetch-cold-browser-epoch-async! na nil)
           (.then (fn [_] (run!))))))))

(defn- fetch-artifact-raw-blob!
  "Fetches a single raw artifact blob (without BIP-017a chunk-manifest reassembly)
   preferring signed `:blob-get-chunk` Storage RPC when unlocked credentials are present,
   falling back to HTTP `GET` across `(:urls plan)` with fail-closed SHA-256 verification.
   Invokes `(on-done {:ok? true :cid ... :bytes Uint8Array :content-type ... :base-url ... :transport ...})`
   or `(on-done {:ok? false :cid ... :expected-cid ... :error ... :reason ...})`."
  [na opts-clj plan on-done]
  (let [urls (:urls plan)
        expected-cid (:cid plan)
        {:keys [rpc-pk rpc-sk rpc-base prefer-rpc?]}
        (relay-pool/resolve-artifact-rpc-context (browser-cli/deref-safe na) opts-clj plan)
        try-url!
        (fn try-url! [idx last-err]
          (if (>= idx (count urls))
            (do
              (browser-cli/emit-diagnose-event! na {:fx/type :fx/diagnose
                                                    :kind :artifact-fetch-failed
                                                    :reason (or last-err "artifact-fetch-failed")})
              (on-done {:ok? false
                        :cid expected-cid
                        :bytes nil
                        :content-type nil
                        :error "artifact-fetch-failed"
                        :reason (or last-err "artifact-fetch-failed")}))
            (let [u (nth urls idx)
                  u-path (or (try (.-pathname (js/URL. u)) (catch :default _ nil))
                             (str "/artifact/v1/blob/" expected-cid))
                  u-sub (or (try (.get (.-searchParams (js/URL. u)) "subnet") (catch :default _ nil))
                            "")
                  u-base (second (re-matches #"^(https?://[^/]+).*$" (str u)))]
              (-> (browser-read-auth-fetch-async! na u "GET" u-path u-sub)
                  (.then (fn [resp]
                           (if-not (and resp (.-ok resp))
                             (let [st-code (when resp (.-status resp))]
                               (if (and resp (fn? (.-text resp)))
                                 (-> (.text resp)
                                     (.then (fn [txt]
                                              (try-url! (inc idx) (relay-pool/format-http-fallback-error st-code txt))))
                                     (.catch (fn [_]
                                               (try-url! (inc idx) (relay-pool/format-http-fallback-error st-code nil)))))
                                 (try-url! (inc idx) (relay-pool/format-http-fallback-error st-code nil))))
                             (let [ct (or (when-let [hdrs (.-headers resp)]
                                            (.get hdrs "content-type"))
                                          "application/octet-stream")]
                               (-> (.arrayBuffer resp)
                                   (.then (fn [ab]
                                            (let [u8 (js/Uint8Array. ab)
                                                  vres (browser-cli/verify-artifact-bytes expected-cid u8)]
                                              (if (:ok? vres)
                                                (on-done {:ok? true
                                                          :cid (:cid vres)
                                                          :bytes u8
                                                          :content-type ct
                                                          :base-url u-base
                                                          :error nil})
                                                (do
                                                  (when (browser-cli/deref-safe na)
                                                    (swap! na
                                                           (fn [curr]
                                                             (-> curr
                                                                 (update-in [:conn :diagnostics :cid-mismatch] browser-cli/inc0)
                                                                 (assoc-in [:conn :diagnostics :last-error] (get-in vres [:diagnose :reason]))))))
                                                  (when-let [diag (:diagnose vres)]
                                                    (browser-cli/emit-diagnose-event! na diag))
                                                  (on-done {:ok? false
                                                            :cid (:actual-cid vres)
                                                            :expected-cid (:expected-cid vres)
                                                            :bytes nil
                                                            :content-type ct
                                                            :error (:error vres)
                                                            :reason (get-in vres [:diagnose :reason])})))))))))))
                  (.catch (fn [err]
                            (try-url! (inc idx) (str (or (when err (.-message err)) err "fetch-error")))))))))]
    (if prefer-rpc?
      (let [explicit-v (schema/kget opts-clj :voucher "voucher")
            explicit-did (schema/kget opts-clj :spend-dac-id "spendDacId" "spend_dac_id")
            _ (browser-cli/hydrate-browser-live-mldsa65! na)
            run-rpc!
            (fn [ep-override]
              (let [{:keys [state-snap eff-ep]} (browser-cli/ensure-browser-storage-voucher-snapshot!
                                                 na :blob-get-chunk rpc-pk rpc-sk explicit-v explicit-did ep-override)
                    rpc-opts (relay-pool/build-browser-storage-rpc-opts
                              (when (browser-cli/deref-safe na) @na)
                              {:pubkey-hex rpc-pk
                               :privkey-bytes rpc-sk
                               :relay-url rpc-base
                               :relay-only? true
                               :wire-available? false
                               :current-epoch eff-ep
                               :state-snapshot state-snap})]
                (conn-core/storage-rpc-get-blob!
                 nil
                 {:cid expected-cid
                  :subnet (schema/kget opts-clj :subnet "subnet")
                  :voucher explicit-v
                  :spend-dac-id explicit-did}
                 rpc-opts
                 {:send-http-rpc! browser-cli/browser-http-rpc-sender!
                  :emit-diagnose! #(browser-cli/emit-diagnose-event! na %)}
                 (fn [rpc-res]
                   (if (:ok? rpc-res)
                     (on-done {:ok? true
                               :cid (:cid rpc-res)
                               :bytes (:bytes rpc-res)
                               :content-type (or (:media-type rpc-res) "application/octet-stream")
                               :base-url rpc-base
                               :transport (name (or (:transport rpc-res) :http))
                               :error nil})
                     (try-url! 0 (name (or (:error rpc-res) :storage-rpc-failed))))))))]
        (if (or explicit-v explicit-did (pos? (relay-pool/best-known-browser-epoch (when (browser-cli/deref-safe na) @na))))
          (run-rpc! nil)
          (-> (browser-cli/fetch-cold-browser-epoch-async! na rpc-base) (.then run-rpc!))))
      (try-url! 0 nil))))

(defn get-artifact-v1
  "D40.4 v1.0.0 + BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b + FIX-BROWSER-MULTICHUNK-REASSEMBLY:
   Fetches an artifact by `{ cid }` or `{ subnet, path }` (plus optional `{ baseUrl }`),
   preferring signed `:blob-get-chunk` storage RPC when an unlocked browser identity is
   available (falling back transparently to public-web `GET /artifact/v1/blob/<cid>`),
   verifies SHA-256 == `cid` fail-closed with counted `:diagnose` on mismatch, and when
   the fetched blob is a canonical BIP-017a v1 chunk manifest transparently reassembles
   all chunks fail-closed via `conn-core/storage-rpc-reassemble-chunk-manifest!`.
   Returns `Promise<{ ok, cid, bytes: Uint8Array, contentType, error, ... }>`."
  [opts]
  (let [opts-clj (browser-cli/js-params->clj-map opts)
        na (browser-cli/resolve-node-atom opts-clj)
        plan (browser-cli/build-artifact-fetch-plan opts-clj)]
    (cond
      (not (:ok? plan))
      (do
        (when-let [diag (:diagnose plan)]
          (browser-cli/emit-diagnose-event! na diag))
        (browser-cli/err-promise (name (:error plan)) {"cid" nil "bytes" nil "contentType" nil "reason" (:reason plan)}))

      (not (exists? js/fetch))
      (do
        (browser-cli/emit-diagnose-event! na {:fx/type :fx/diagnose :kind :fetch-unavailable :reason "global-fetch-unavailable"})
        (browser-cli/err-promise "fetch-unavailable" {"cid" (:cid plan) "bytes" nil "contentType" nil}))

      :else
      (js/Promise.
       (fn [resolve _reject]
         (fetch-artifact-raw-blob!
          na opts-clj plan
          (fn [raw-res]
            (if-not (:ok? raw-res)
              (let [out #js {"ok" false
                             "cid" (:cid raw-res)
                             "bytes" nil
                             "contentType" (:content-type raw-res)
                             "error" (:error raw-res)}]
                (when-let [ecid (:expected-cid raw-res)]
                  (gobj/set out "expectedCid" ecid))
                (when-let [rsn (:reason raw-res)]
                  (gobj/set out "reason" rsn))
                (resolve out))
              (let [raw-bytes (:bytes raw-res)
                    u8 (when raw-bytes
                         (try (crypto/compact-u8 raw-bytes) (catch :default _ raw-bytes)))
                    mval (when u8 (chunk-const/try-parse-chunk-manifest-bytes u8))]
                (if-not mval
                  (let [out #js {"ok" true
                                 "cid" (:cid raw-res)
                                 "bytes" u8
                                 "contentType" (:content-type raw-res)
                                 "error" nil}]
                    (when-let [tr (:transport raw-res)]
                      (gobj/set out "transport" tr))
                    (resolve out))
                  (let [chunk-base (or (:base-url raw-res) (schema/kget opts-clj :base-url "baseUrl" :relay-url "relayUrl"))
                        fetch-chunk!
                        (fn [ch-cid cb]
                          (let [ch-opts (cond-> (-> opts-clj
                                                    (dissoc "cid" "path" :path "baseUrl" "base_url")
                                                    (assoc :cid ch-cid))
                                          chunk-base (assoc :base-url chunk-base))
                                ch-plan (browser-cli/build-artifact-fetch-plan ch-opts)]
                            (if-not (:ok? ch-plan)
                              (cb {:ok? false :error (or (:error ch-plan) :invalid-cid)})
                              (fetch-artifact-raw-blob!
                               na ch-opts ch-plan
                               (fn [ch-res]
                                 (if (:ok? ch-res)
                                   (cb {:ok? true
                                        :cid (:cid ch-res)
                                        :bytes (:bytes ch-res)
                                        :transport (:transport ch-res)})
                                   (cb {:ok? false
                                        :error (keyword (or (:error ch-res) "chunk-fetch-failed"))
                                        :reason (:reason ch-res)})))))))
                        emit-reassembly-diag!
                        (fn [diag]
                          (let [reason-kw (or (:reason diag) :chunk-reassembly-failed)]
                            (when (browser-cli/deref-safe na)
                              (swap! na
                                     (fn [curr]
                                       (-> curr
                                           (update-in [:conn :diagnostics reason-kw] browser-cli/inc0)
                                           (assoc-in [:conn :diagnostics :last-error]
                                                     (if (keyword? reason-kw) (name reason-kw) (str reason-kw)))))))
                            (browser-cli/emit-diagnose-event! na diag)))]
                    (browser-cli/hydrate-browser-live-mldsa65! na)
                    (conn-core/storage-rpc-reassemble-chunk-manifest!
                     nil
                     mval
                     {:subnet (schema/kget opts-clj :subnet "subnet")
                      :voucher (schema/kget opts-clj :voucher "voucher")
                      :spend-dac-id (schema/kget opts-clj :spend-dac-id "spendDacId" "spend_dac_id")}
                     (relay-pool/build-browser-storage-rpc-opts
                      (when (browser-cli/deref-safe na) @na)
                      {:relay-url chunk-base})
                     {:fetch-chunk! fetch-chunk!
                      :emit-diagnose! emit-reassembly-diag!}
                     (fn [rres]
                       (let [fmt (browser-cli/format-reassembled-artifact-result mval rres (:content-type raw-res))]
                         (if (:ok? fmt)
                           (let [out #js {"ok" true
                                          "cid" (:cid fmt)
                                          "totalSha256" (:total-sha256 fmt)
                                          "bytes" (:bytes fmt)
                                          "sizeBytes" (:size-bytes fmt)
                                          "contentType" (:content-type fmt)
                                          "mediaType" (:media-type fmt)
                                          "chunked" true
                                          "manifestCid" (:manifest-cid fmt)
                                          "error" nil}]
                             (when-let [tr (or (:transport fmt) (:transport raw-res))]
                               (gobj/set out "transport" tr))
                             (resolve out))
                           (let [out #js {"ok" false
                                          "cid" nil
                                          "expectedCid" (:expected-cid fmt)
                                          "bytes" nil
                                          "sizeBytes" 0
                                          "contentType" nil
                                          "mediaType" nil
                                          "chunked" true
                                          "manifestCid" (:manifest-cid fmt)
                                          "error" (:error fmt)
                                          "reason" (:reason fmt)}]
                             (resolve out)))))))))))))))))

(defn- fetch-remote-artifact-fallback!
  "Remote read-through fallback for Browser `artifact-get` (MCP `bitecho_storage` / `mcpBridge` / `ctl`):
   validates explicit `base_url` against trusted/loopback origins, resolves `cid` or
   `/artifact/v1/pointer?subnet=...&path=...` (EDN/JSON, fail-closed mandatory signed pointer
   verification), fetches verified blob bytes via `get-artifact-v1`, and returns UTF-8 `text`
   + `cid` matching Node/JVM `artifact-get` output."
  [node-atom cmd-map orig-resp resolve]
  (let [plan (relay-pool/plan-remote-artifact-fallback (browser-cli/deref-safe node-atom) cmd-map (browser-cli/browser-self-origin))
        fetch-blob-by-cid!
        (fn [target-cid resolved-sub resolved-path chosen-base ptr-meta]
          (-> (get-artifact-v1 {"cid" target-cid "subnet" resolved-sub
                                "baseUrl" chosen-base "nodeAtom" node-atom})
              (.then (fn [bres]
                       (if-not (and bres (true? (gobj/get bres "ok")))
                         (browser-cli/res-js resolve orig-resp)
                         (let [u8 (gobj/get bres "bytes")
                               blen (if u8 (.-length u8) 0)
                               txt (when u8 (try (fressian/bytes->utf8 u8) (catch :default _ nil)))
                               b64 (when (and u8 (pos? blen) (<= blen 2097152))
                                     (try
                                       (let [chunks (js/Array.)]
                                         (loop [i 0]
                                           (when (< i blen)
                                             (.push chunks (.apply js/String.fromCharCode nil (.subarray u8 i (min blen (+ i 8192)))))
                                             (recur (+ i 8192))))
                                         (js/btoa (.join chunks "")))
                                       (catch :default _ nil)))
                               fmt (relay-pool/format-remote-artifact-fallback-response
                                    {:target-cid target-cid :resolved-sub resolved-sub :resolved-path resolved-path
                                     :ptr-meta ptr-meta :blen blen :txt txt :b64 b64
                                     :raw-ct (gobj/get bres "contentType") :res-cid (gobj/get bres "cid")
                                     :chunked? (gobj/get bres "chunked") :manifest-cid (gobj/get bres "manifestCid")
                                     :total-sha256 (gobj/get bres "totalSha256") :transport (gobj/get bres "transport")})]
                           (when (:sig-verified? fmt)
                             (browser-cli/record-verified-app-pointer! (:pointer/authority ptr-meta) resolved-path (:eff-cid fmt)))
                           (browser-cli/res-js resolve (:response fmt))))))
              (.catch (fn [_] (browser-cli/res-js resolve orig-resp)))))
        try-pointer-base!
        (fn try-pointer-base! [bases sub clean-path idx saw-404? saw-non-404?]
          (if (>= idx (count bases))
            (browser-cli/res-js resolve (if (and saw-404? (not saw-non-404?))
                                          (assoc orig-resp "http_status" 404 "not_found" true)
                                          orig-resp))
            (let [b (nth bases idx)
                  next-non404! (fn [_] (try-pointer-base! bases sub clean-path (inc idx) saw-404? true))
                  ptr-url (str b "/artifact/v1/pointer?subnet=" (js/encodeURIComponent sub)
                               "&path=" (js/encodeURIComponent clean-path))]
              (-> (browser-read-auth-fetch-async! node-atom ptr-url "GET" "/artifact/v1/pointer" sub)
                  (.then (fn [pr]
                           (let [st (when pr (.-status pr))]
                             (if-not (and pr (.-ok pr))
                               (try-pointer-base! bases sub clean-path (inc idx)
                                                  (or saw-404? (= 404 st))
                                                  (or saw-non-404? (not= 404 st)))
                               (-> (.text pr)
                                   (.then (fn [ptxt]
                                            (let [raw-ptr (browser-cli/parse-pointer-text ptxt)
                                                  ptr-map (or (:pointer raw-ptr) raw-ptr)
                                                  vchk (when (map? ptr-map)
                                                         (core-infra/verify-fetched-artifact-pointer ptr-map sub clean-path))
                                                  verified-ptr (:pointer vchk)
                                                  target-cid (when (:ok? vchk)
                                                               (some-> (or (:pointer/target verified-ptr) (schema/kget ptr-map :pointer/target :target) (:cid raw-ptr) (:cid ptr-map))
                                                                       str str/trim not-empty))]
                                              (if target-cid
                                                (fetch-blob-by-cid! target-cid sub clean-path b verified-ptr)
                                                (next-non404! nil)))))
                                   (.catch next-non404!))))))
                  (.catch next-non404!)))))]
    (case (:action plan)
      :conflict (browser-cli/res-js resolve (:response plan))
      :untrusted-base (resolve (browser-cli/js-err "untrusted-artifact-base-url"))
      :by-cid (fetch-blob-by-cid! (:cid plan) (:sub plan) (:clean-path plan) (:base plan) nil)
      :by-pointer (try-pointer-base! (:bases plan) (:sub plan) (:clean-path plan) 0 false false)
      (browser-cli/res-js resolve orig-resp))))

(defn- execute-http-post-directory!
  "BUG-BROWSER-DIRECTORY-HTTP-PARITY: Executes `:http/post-directory` effect against
   `POST /directory/v1/<domain>/<nickname>`, committing the signed descriptor or error
   strictly via `hub-identity/commit-directory-register-outcome` (Rules 2 & 5)."
  [node-atom dir-eff exec-res cmd-map resolve]
  (let [node-snap (when node-atom @node-atom)
        explicit-base (some-> (schema/kget cmd-map "base_url" "baseUrl" "relay_url" "relay-url")
                              str str/trim not-empty)
        relay-raw (or explicit-base (:relay-url node-snap))
        plan (relay-pool/build-directory-http-post-request
              dir-eff relay-raw
              {:self-origin (browser-cli/browser-self-origin)
               :explicit-base? (some? explicit-base)})
        commit-outcome!
        (fn [outcome]
          (let [committed (hub-identity/commit-directory-register-outcome (browser-cli/ls-of node-atom) exec-res outcome)]
            (commit-light-state! node-atom (:state committed))
            (browser-cli/res-js resolve (:response committed))))]
    (cond
      (not (:ok? plan))
      (commit-outcome! {:ok? false
                        :error (name (or (:error plan) :missing-relay-url-or-pop))})

      (not (exists? js/fetch))
      (commit-outcome! {:ok? false
                        :error "fetch-unavailable"})

      :else
      (let [urls (:urls plan)
            body-str (.stringify js/JSON (clj->js (:body-map plan)))
            try-url!
            (fn try-url! [idx last-outcome]
              (if (>= idx (count urls))
                (commit-outcome! (or last-outcome {:ok? false :error "directory-register-failed"}))
                (let [url (nth urls idx)]
                  (-> (browser-cli/fetch-with-timeout! url #js {:method "POST"
                                                                :headers #js {"Content-Type" "application/json"}
                                                                :body body-str}
                                                       15000)
                      (.then (fn [res]
                               (let [status (.-status res)]
                                 (-> (.text res)
                                     (.then (fn [body-text]
                                              (let [parsed (when (schema/non-blank-str? body-text)
                                                             (try (js->clj (.parse js/JSON body-text)) (catch :default _ nil)))
                                                    cls (relay-pool/classify-directory-post-response status body-text parsed)]
                                                (if (= :commit (:action cls))
                                                  (commit-outcome! (:outcome cls))
                                                  (try-url! (inc idx) (:outcome cls))))))
                                     (.catch (fn [_]
                                               (try-url! (inc idx)
                                                         {:ok? false :status status :error "directory-register-failed"})))))))
                      (.catch (fn [err]
                                (try-url! (inc idx)
                                          {:ok? false
                                           :error (or (when err (gobj/get err "message"))
                                                      "directory-register-network-error")})))))))]
        (try-url! 0 nil)))))

(defn- fetch-remote-directory-fallback!
  "BUG-BROWSER-DIRECTORY-HTTP-PARITY: HTTP `GET /directory/v1/<domain>/<nickname>`
   read-through fallback for Browser `directory-lookup` / `get --name ...`.
   Verifies fetched descriptors strictly via `relay-pool/commit-directory-lookup-http-outcome`
   (never weakening `verify-directory-descriptor`) and caches verified entries."
  [node-atom cmd-map orig-resp resolve]
  (let [node-snap (when node-atom @node-atom)
        plan (relay-pool/build-directory-http-get-candidates
              cmd-map node-snap {:self-origin (browser-cli/browser-self-origin)})
        commit-outcome!
        (fn [outcome]
          (let [committed (relay-pool/commit-directory-lookup-http-outcome (browser-cli/ls-of node-atom) cmd-map outcome)]
            (commit-light-state! node-atom (:state committed))
            (browser-cli/res-js resolve (or (:response committed) orig-resp))))]
    (if-not (:ok? plan)
      (commit-outcome! {:ok? false :error (name (or (:error plan) :invalid-nickname))})
      (let [urls (:urls plan)
            try-url!
            (fn try-url! [idx last-outcome]
              (if (>= idx (count urls))
                (commit-outcome! (or last-outcome {:ok? false :error "directory-entry-not-found"}))
                (let [url (nth urls idx)]
                  (-> (browser-cli/fetch-with-timeout! url #js {:method "GET"} 8000)
                      (.then (fn [res]
                               (let [status (.-status res)]
                                 (if (and status (<= 200 status 299))
                                   (-> (.text res)
                                       (.then (fn [body-text]
                                                ;; Axiom/Lumen M1: verify 2xx descriptor before stopping; on bad/unverified
                                                ;; mirror response, record counted diagnostic and fail over to next mirror.
                                                (let [cur-light (browser-cli/ls-of node-atom)
                                                      candidate (relay-pool/commit-directory-lookup-http-outcome
                                                                 cur-light cmd-map
                                                                 {:ok? true
                                                                  :status status
                                                                  :body-text body-text
                                                                  :url url})]
                                                  (if (:ok? candidate)
                                                    (do
                                                      (commit-light-state! node-atom (:state candidate))
                                                      (browser-cli/res-js resolve (:response candidate)))
                                                    (do
                                                      (when (:state candidate)
                                                        (swap! node-atom assoc :light-state (:state candidate)))
                                                      (try-url! (inc idx)
                                                                {:ok? false
                                                                 :status status
                                                                 :error (or (get-in candidate [:response "error"])
                                                                            "directory-descriptor-invalid")}))))))
                                       (.catch (fn [_]
                                                 (try-url! (inc idx)
                                                           {:ok? false :status status :error "directory-lookup-read-failed"}))))
                                   (try-url! (inc idx)
                                             {:ok? false
                                              :status status
                                              :error (if (= 404 status)
                                                       "directory-entry-not-found"
                                                       "directory-lookup-http-failed")})))))
                      (.catch (fn [_]
                                (try-url! (inc idx)
                                          {:ok? false :error "directory-lookup-network-error"})))))))]
        (try-url! 0 nil)))))

(defn execute-tracker-live-fold!
  "ARTIFACT-DATALOG-QUERY live multi-actor tracker fold for Browser MCP bridge (`bitecho_ctl`
   `cmd: \"tracker-live-fold\"`): fetches all 4 signed actor-log pointers on `bitecho.org/dev`,
   verifies Ed25519 pointer signatures + `SHA-256 == cid` + pinned `{actor -> pubkey}` +
   persisted per-actor monotonic high-water `:prev-seqs`, folds via pure
   `bitecho.index.tracker/fold-actor-logs` + `clj-datalog`, and returns canonical EDN snapshot
   + per-actor freshness."
  [node-atom cmd-map resolve]
  (let [sub "bitecho.org/dev"
        parsed-q (relay-pool/parse-tracker-live-fold-query cmd-map edn/read-string)
        now-ms (.now js/Date)
        prev-seqs (get-in @node-atom [:light-state :tracker-actor-high-water-seqs] {})
        fetch-one
        (fn [[actor-str path]]
          (let [optional? (contains? tracker/optional-actor-paths actor-str)]
            (js/Promise.
             (fn [res _rej]
               (fetch-remote-artifact-fallback!
                node-atom {"subnet_id" sub "path" path} {"ok" false "error" "actor-log-fetch-failed"}
                (fn [js-out]
                  (let [m (js->clj js-out)]
                    (res (if (and (true? (get m "ok")) (string? (get m "text")))
                           {:actor (keyword actor-str) :optional? optional?
                            :authority (get m "authority") :seq (get m "seq") :cid (get m "cid")
                            :log (try (edn/read-string (get m "text")) (catch :default _ nil))}
                           {:actor (keyword actor-str) :optional? optional?
                            :missing? (and optional? (true? (get m "not_found")))
                            :authority nil :seq nil :cid nil :log nil})))))))))]
    (-> (js/Promise.all (clj->js (mapv fetch-one (vec tracker/canonical-actor-paths))))
        (.then (fn [results-js]
                 (let [{:keys [next-seqs changed? response]}
                       (relay-pool/format-tracker-live-fold-response
                        (vec (array-seq results-js))
                        {:now-ms now-ms :prev-seqs prev-seqs :parsed-q parsed-q})]
                   (when (and changed? node-atom @node-atom)
                     (swap! node-atom assoc-in [:light-state :tracker-actor-high-water-seqs] next-seqs)
                     (browser-cli/persist-node-state! @node-atom))
                   (browser-cli/res-js resolve response))))
        (.catch #(resolve (browser-cli/js-err (schema/err-msg %)))))))

(defn get-chunked-artifact-v11
  "BIP-017a v1.1.0: Fetches, verifies per-chunk SHA-256, and streams incremental SHA-256
   for a chunked large artifact identified by `manifestCid` using the pure Sans-IO
   `bitecho.storage.chunk-fetch` state machine.
   Supports `opts`:
   - `mirrors` / `baseUrls` (default `browser-cli/default-artifact-base-urls`)
   - `concurrency` (clamped to `chunk-const/max-fetch-concurrency-940mb`)
   - `maxBytes` (optional hard total-bytes cap)
   - `manifest` (optional pre-fetched manifest map/object)
   - `envelope` (optional detached owner envelope for signature verification)
   - `fetchFn` (optional custom `(fn [url] -> Promise<Response>)` for testing)."
  ([manifest-cid] (get-chunked-artifact-v11 manifest-cid nil))
  ([manifest-cid opts]
   (let [opts-clj (browser-cli/js-params->clj-map opts)
         na (browser-cli/resolve-node-atom opts-clj)
         {:keys [raw-cid valid-cid? mirrors concurrency max-bytes pre-manifest envelope]}
         (relay-pool/parse-chunked-artifact-opts manifest-cid opts-clj browser-cli/default-artifact-base-urls)
         fetch-fn (or (schema/kget opts-clj :fetch-fn "fetchFn") (when (exists? js/fetch) js/fetch))
         emit-diag! (fn [d]
                      (when (browser-cli/deref-safe na)
                        (browser-cli/emit-diagnose-event! na d)))]
     (if-not valid-cid?
       (do
         (emit-diag! {:fx/type :fx/diagnose :kind :invalid-cid :reason (str "invalid-manifest-cid:" raw-cid)})
         (browser-cli/err-promise "invalid-cid" {"manifestCid" raw-cid}))
       (let [load-manifest-promise
             (if (some? pre-manifest)
               (js/Promise.resolve {:ok? true :manifest (if (map? pre-manifest) pre-manifest (js->clj pre-manifest))})
               (if-not fetch-fn
                 (js/Promise.resolve {:ok? false :error "fetch-unavailable"})
                 (js/Promise.
                  (fn [resolve _reject]
                    (letfn [(try-m [idx last-err]
                              (if (>= idx (count mirrors))
                                (resolve {:ok? false :error (or last-err "manifest-fetch-failed")})
                                (let [m-path (str "/artifact/v1/blob/" raw-cid)
                                      url (str (str/replace (nth mirrors idx) #"/+$" "") m-path)]
                                  (-> (browser-read-auth-fetch-async! na url "GET" m-path "" nil fetch-fn)
                                      (.then (fn [resp]
                                               (if (and resp (.-ok resp))
                                                 (-> (.json resp)
                                                     (.then (fn [j] (resolve {:ok? true :manifest (js->clj j)})))
                                                     (.catch (fn [e] (try-m (inc idx) (str e)))))
                                                 (try-m (inc idx) (str "http-" (when resp (.-status resp)))))))
                                      (.catch (fn [e] (try-m (inc idx) (str e))))))))]
                      (try-m 0 nil))))))]
         (.then
          load-manifest-promise
          (fn [mres]
            (if-not (:ok? mres)
              (browser-cli/err-promise (str (:error mres)) {"manifestCid" raw-cid})
              (let [v-res (relay-pool/validate-chunked-artifact-manifest
                           {:raw-cid raw-cid
                            :manifest (:manifest mres)
                            :max-bytes max-bytes
                            :envelope-clj (when (some? envelope) (browser-cli/opts-obj->clj envelope))
                            :mirrors mirrors
                            :concurrency concurrency
                            :has-fetch? (some? fetch-fn)})]
                (if-not (:ok? v-res)
                  (do
                    (doseq [e (:diagnostics v-res)] (emit-diag! e))
                    (browser-cli/p-js (merge {"ok" false "error" (:error v-res) "manifestCid" raw-cid} (:extra v-res))))
                  (let [init-res (:init-res v-res)]
                    (js/Promise.
                     (fn [resolve _reject]
                       (let [fetch-id (:artifact-fetch-seq (swap! browser-cli/browser-runtime-atom update :artifact-fetch-seq inc))
                             fetch-path [:artifact-fetches fetch-id]
                             get-fetch #(get-in @browser-cli/browser-runtime-atom fetch-path)
                             _ (swap! browser-cli/browser-runtime-atom assoc-in fetch-path
                                      {:st (:state init-res)
                                       :pool (relay-pool/init-relay-pool mirrors {:generation 1})
                                       :staged-bytes {}
                                       :ordered-chunks []
                                       :done? false})]
                         (letfn [(finish! [res-obj]
                                   (let [was-done?
                                         (kernel-exec/swap-transition!
                                          browser-cli/browser-runtime-atom
                                          (fn [rt]
                                            (let [cur (get-in rt fetch-path)]
                                              [(update rt :artifact-fetches dissoc fetch-id)
                                               (or (nil? cur) (true? (:done? cur)))])))]
                                     (when-not was-done?
                                       (resolve res-obj))))
                                 (record-pool-event! [ev]
                                   (let [effs
                                         (kernel-exec/swap-transition!
                                          browser-cli/browser-runtime-atom
                                          (fn [rt]
                                            (if-let [cur (get-in rt fetch-path)]
                                              (let [[p' fx] (relay-pool/transition (:pool cur) ev)]
                                                [(assoc-in rt (conj fetch-path :pool) p') fx])
                                              [rt []])))]
                                     (doseq [d effs] (emit-diag! d))))
                                 (dispatch-ev! [ev]
                                   (let [[ns next-effs] (chunk-fetch/transition (:st (get-fetch)) ev)]
                                     (swap! browser-cli/browser-runtime-atom assoc-in (conj fetch-path :st) ns)
                                     (run-effects! next-effs)))
                                 (record-http-error! [mirror pool-gen gen idx status reason]
                                   (record-pool-event! {:type :request-failed :url mirror :status status
                                                        :error reason :chunk-idx idx :generation pool-gen
                                                        :now-ms (.now js/Date)})
                                   (dispatch-ev! {:type :chunk-http-error :generation gen :index idx
                                                  :mirror mirror :status status :reason reason}))
                                 (run-effects! [effs]
                                   (doseq [eff effs]
                                     (when-let [cur (get-fetch)]
                                       (when-not (:done? cur)
                                         (if (fx/diagnose? eff)
                                           (emit-diag! eff)
                                           (case (:type eff)

                                             :emit
                                             (let [{:keys [st pool ordered-chunks]} cur
                                                   assembled (when (= :chunked-artifact-complete (:event eff))
                                                               (browser-cli/concat-uint8-arrays ordered-chunks (:total-bytes st)))
                                                   res-map (relay-pool/format-chunked-artifact-emit-result eff st pool nil)]
                                               (when res-map
                                                 (let [js-obj (clj->js (dissoc res-map "bytes"))]
                                                   (when assembled (gobj/set js-obj "bytes" assembled))
                                                   (finish! js-obj))))

                                             :fetch-chunk
                                             (let [{:keys [index cid generation]} eff
                                                   now-ms (.now js/Date)
                                                   cur-pool (:pool cur)
                                                   mirror (or (relay-pool/select-healthy-relay cur-pool now-ms #{}) (:mirror eff))
                                                   pool-gen (:generation cur-pool)
                                                   c-path (str "/artifact/v1/blob/" cid)
                                                   url (str (str/replace mirror #"/+$" "") c-path)]
                                               (-> (browser-read-auth-fetch-async! na url "GET" c-path "" nil fetch-fn)
                                                   (.then (fn [resp]
                                                            (if (and resp (.-ok resp))
                                                              (-> (.arrayBuffer resp)
                                                                  (.then (fn [ab]
                                                                           (let [u8 (js/Uint8Array. ab)
                                                                                 actual-cid (crypto/sha256-hex u8)
                                                                                 done-ms (.now js/Date)]
                                                                             (record-pool-event! {:type :request-ok :url mirror
                                                                                                  :rtt-ms (max 0 (- done-ms now-ms))
                                                                                                  :generation pool-gen :now-ms done-ms})
                                                                             (swap! browser-cli/browser-runtime-atom assoc-in (conj fetch-path :staged-bytes index) u8)
                                                                             (dispatch-ev! {:type :chunk-fetched :generation generation :index index
                                                                                            :mirror mirror :cid actual-cid :size (.-length u8)})))))
                                                              (let [status (if resp (.-status resp) 0)]
                                                                (record-http-error! mirror pool-gen generation index status (str "http-" status))))))
                                                   (.catch (fn [err]
                                                             (record-http-error! mirror pool-gen generation index 0 (str (or (when err (.-message err)) err "fetch-error")))))))

                                             :digest-chunk
                                             (let [{:keys [index generation cid]} eff
                                                   u8 (get-in cur [:staged-bytes index])]
                                               (if (and u8 (= (crypto/sha256-hex u8) cid))
                                                 (do
                                                   (swap! browser-cli/browser-runtime-atom update-in fetch-path
                                                          #(-> % (update :ordered-chunks conj u8) (update :staged-bytes dissoc index)))
                                                   (dispatch-ev! {:type :digest-result :generation generation :index index :ok? true}))
                                                 (dispatch-ev! {:type :digest-result :generation generation :index index :ok? false :reason "staged-chunk-missing-or-corrupt"})))

                                             :digest-final
                                             (let [{:keys [st ordered-chunks]} cur
                                                   assembled (browser-cli/concat-uint8-arrays ordered-chunks (:total-bytes st))]
                                               (dispatch-ev! {:type :digest-final :generation (:generation eff) :sha256 (crypto/sha256-hex assembled)}))

                                             nil))))))]
                           (let [[st1 start-effs] (chunk-fetch/transition (:st (get-fetch)) {:type :start :generation 1})]
                             (swap! browser-cli/browser-runtime-atom assoc-in (conj fetch-path :st) st1)
                             (run-effects! (into (:effects init-res) start-effs))))))))))))))))))

(defn- browser-provision-kem-keys-impl!
  [verb default-rotate? opts-js]
  (let [opts (browser-cli/opts-obj->clj opts-js)
        na (or (schema/kget opts :node-atom :nodeAtom) @browser-cli/active-node-atom)]
    (if-not (browser-cli/deref-safe na)
      (browser-cli/node-not-initialized-promise {"cmd" verb})
      (let [node @na
            provider (browser-cli/active-browser-key-provider node)
            rotate? (boolean (or default-rotate?
                                 (true? (:rotate opts))
                                 (true? (get opts "rotate"))))
            raw-seq (schema/kget opts :kem-seq :kem_seq :kemSeq "kem_seq" "kem-seq")
            parsed-seq (browser-cli/parse-browser-kem-seq raw-seq)
            pub-hex (or (get-in node [:light-state :pubkey])
                        (when-let [pk (kp/public-key provider)]
                          (kp/pubkey-hex->spki-hex pk)))
            existing-kem (get-in node [:light-state :kem-keys])
            res (if (= :invalid parsed-seq)
                  {:ok? false
                   :error :invalid-kem-seq
                   :diagnose {:fx/type :fx/diagnose :reason :invalid-kem-seq}}
                  (kp/derive-deterministic-kem-keys-from-provider
                   (cond-> {:key-provider provider
                            :member-id pub-hex
                            :existing-kem-keys existing-kem
                            :rotate? rotate?}
                     (some? parsed-seq) (assoc :kem-seq parsed-seq))))]
        (if-not (:ok? res)
          (let [reason (or (get-in res [:diagnose :reason]) (:error res) :kem-provision-failed)]
            (browser-cli/inc-ls-diag! na reason)
            (browser-cli/p-js {"ok" false
                               "cmd" verb
                               "error" (name (or (:error res) :kem-provision-failed))
                               "diagnose" {"effect" "diagnose" "reason" (name reason)}}))
          (let [kem-pub (:kem-keys res)
                wire-kem (sb/kem-keys->wire-map kem-pub)]
            (swap! na
                   (fn [curr]
                     (-> curr
                         (assoc-in [:light-state :kem-keys] kem-pub)
                         (assoc :kem-member-keys (:member-keys res)))))
            (browser-cli/persist-na! na)
            (notify-ui-listeners!)
            (browser-cli/p-js {"ok" true
                               "cmd" verb
                               "provisioned" true
                               "modified" (boolean (:modified? res))
                               "already_provisioned" (boolean (:already-provisioned? res))
                               "rotated" (boolean (:rotated? res))
                               "keystore_security_tier" (name (kp/security-tier provider))
                               "kem_keys" wire-kem})))))))

(defn provision-kem-keys!
  "Provisions static hybrid X25519 + ML-KEM-768 keys deterministically from the unlocked
   browser key provider (YubiKey WebAuthn PRF, WebCrypto, or memory keystore). Idempotent
   when already provisioned unless `{:rotate true}` is passed. Returns a JS Promise."
  [& [opts-js]]
  (browser-provision-kem-keys-impl! "provision-kem-keys" false opts-js))

(defn rotate-kem-keys!
  "Rotates static hybrid X25519 + ML-KEM-768 keys to the next monotonic `:kem/seq` (or
   explicit strictly greater `:kemSeq` / `:kem_seq`) from the unlocked browser key provider.
   Returns a JS Promise."
  [& [opts-js]]
  (browser-provision-kem-keys-impl! "rotate-kem-keys" true opts-js))

(defn- make-browser-wire-rpc-sender!
  [na peer-id timeout-ms]
  (when (and na peer-id)
    (fn [wire-bytes rpc-req cb]
      (-> (send-wire-rpc-bytes! na peer-id wire-bytes rpc-req (or timeout-ms 10000))
          (.then (fn [wres]
                   (if (:rpc-res wres)
                     (cb {:ok? true :rpc-res (:rpc-res wres)})
                     (cb {:ok? false :error (or (:error wres) :wire-rpc-failed)}))))
          (.catch (fn [e]
                    (cb {:ok? false :error (or (when e (.-message e)) :wire-rpc-failed)})))))))

(defn- run-browser-backup-storage-rpc!
  "Shared WebRTC-first + async-sign Storage RPC runner for browser backup publish & restore."
  [{:keys [na provider op pk sk opts relay-base st rpc-fn! on-ok on-payment-err on-fallback]}]
  (let [explicit-v (schema/kget opts :voucher :voucher_id)
        explicit-did (schema/kget opts :spend-dac-id :spend_dac_id :spendDacId)
        open-peer (relay-pool/select-open-storage-rpc-peer (browser-cli/open-mesh-peer-ids na) (assoc opts :relay-url relay-base))
        wire-sender! (make-browser-wire-rpc-sender! na open-peer (schema/kget opts :timeout-ms :timeoutMs))
        rpc-io (cond-> {:send-http-rpc! browser-cli/browser-http-rpc-sender!}
                 wire-sender! (assoc :send-wire-rpc! wire-sender!)
                 (and (nil? sk) provider) (assoc :sign-bytes-async! (browser-cli/make-browser-async-signer! provider)))]
    (browser-cli/hydrate-browser-live-mldsa65! na)
    (-> (js/Promise.all
         #js [(browser-cli/ensure-browser-storage-voucher-snapshot-async! na provider op pk sk explicit-v explicit-did)
              (browser-cli/ensure-browser-mldsa65-pk-sig! na)])
        (.then
         (fn [pair]
           (let [{:keys [state-snap eff-ep]} (aget pair 0)]
             (js/Promise.
              (fn [resolve reject]
                (let [rpc-ctx (relay-pool/build-browser-storage-rpc-opts
                               (when (browser-cli/deref-safe na) @na)
                               {:pubkey-hex pk
                                :privkey-bytes sk
                                :relay-url relay-base
                                :relay-only? (boolean (schema/kget opts :relay-only? :relayOnly))
                                :wire-available? (boolean wire-sender!)
                                :current-epoch eff-ep
                                :state-snapshot (or state-snap
                                                    (select-keys st (into [:epoch :spend-dacs :faucet-spend-dacs]
                                                                          conn-core/env2-snapshot-keys)))})]
                  (rpc-fn!
                   {:voucher explicit-v :spend-dac-id explicit-did}
                   rpc-ctx
                   rpc-io
                   (fn [rpc-res]
                     (if-some [ok-val (on-ok rpc-res)]
                       (resolve ok-val)
                       (if (conn-core/storage-rpc-payment-or-enforce-error? rpc-res)
                         (resolve (on-payment-err rpc-res))
                         (-> (on-fallback (name (or (:error rpc-res) :storage-rpc-transport-error)))
                             (.then resolve)
                             (.catch reject)))))))))))))))

(defn browser-backup-put-v1
  "Internal helper."
  [& [opts-js]]
  (let [na @browser-cli/active-node-atom
        opts (browser-cli/opts-obj->clj opts-js)]
    (if-not na
      (browser-cli/canonical-node-not-initialized-promise)
      (let [node @na
            provider (browser-cli/active-browser-key-provider node)
            st (or (:light-state node) {})
            next-seq (inc (schema/long0 (:backup-seq st)))
            {:keys [sub-id relay-base]} (relay-pool/resolve-backup-endpoint opts node)
            prep (backup/prepare-encrypted-backup-unsigned {:key-provider provider
                                                            :state st
                                                            :subnet-id sub-id
                                                            :slot (or (:slot opts) backup/default-backup-slot)
                                                            :seq next-seq
                                                            :node-role :browser
                                                            :now-ms (.now js/Date)})
            fail-err! (fn [diag-reason err-kw detail & [diag-extra]]
                        (let [err (errors/canonical-error err-kw detail)]
                          (browser-cli/record-browser-backup-diag! na (or diag-reason (:error err)) (merge detail diag-extra))
                          (clj->js (errors/canonical-error->wire err))))]
        (if-not (:ok? prep)
          (js/Promise.resolve (fail-err! nil (:error prep) {:stage "backup-pack"}))
          (let [fetch-fn (gobj/get js/globalThis "fetch")
                {own-pk :pk rpc-sk :sk can-rpc? :can-rpc?} (browser-cli/resolve-backup-rpc-creds na provider (kp/public-key provider))
                fail-fetch-unavail! #(js/Promise.resolve
                                      (fail-err! :backup-publish-failed :storage-publish-failed {:stage "blob"} {:stage :blob :error "fetch-unavailable"}))]
            (if-not (or can-rpc? (fn? fetch-fn))
              (fail-fetch-unavail!)
              (-> (js/Promise.resolve (kp/sign-async provider (:pointer-signing-bytes prep)))
                  (.then (fn [ptr-sig]
                           (let [packed (backup/finalize-encrypted-backup-pointer prep ptr-sig)]
                             (if-not (:ok? packed)
                               (fail-err! nil (:error packed) {:stage "backup-pack"})
                               (let [{:keys [blob pointer]} packed
                                     finish-ok! (fn [transport]
                                                  (swap! na update :light-state assoc
                                                         :backup-seq next-seq
                                                         :backup-last-cid (:cid packed)
                                                         :backup-path (:path packed))
                                                  (clj->js (relay-pool/format-backup-put-success next-seq packed transport)))
                                     legacy-backup!
                                     (fn [fallback-reason]
                                       (browser-cli/record-browser-backup-diag! na :backup-put-legacy-http-fallback {:reason fallback-reason})
                                       (if-not (fn? fetch-fn)
                                         (fail-fetch-unavail!)
                                         (let [blob-ts (.now js/Date)
                                               blob-ep (browser-cli/browser-synced-epoch na)
                                               blob-auth-bytes (core-infra/http-blob-auth-v2-signing-bytes (:blob/cid blob) (or blob-ep 0))]
                                           (-> (js/Promise.resolve (kp/sign-async provider blob-auth-bytes))
                                               (.then (fn [blob-sig]
                                                        (let [sig-chk (relay-pool/validate-backup-blob-sig blob-sig)]
                                                          (if-not (:ok? sig-chk)
                                                            (fail-err! :backup-publish-failed (:error-kw sig-chk)
                                                                       {:stage "blob-auth"} {:stage :blob-auth :error (name (:error-kw sig-chk))})
                                                            (let [blob-headers (clj->js (relay-pool/build-backup-blob-upload-headers blob own-pk blob-ep blob-ts (:sig sig-chk)))]
                                                              (-> (fetch-fn (str relay-base "/artifact/v1/blob") (js-obj "method" "POST" "headers" blob-headers "body" (:blob/bytes blob)))
                                                                  (.then (fn [resp]
                                                                           (if-not (boolean (gobj/get resp "ok"))
                                                                             (fail-err! :backup-publish-failed :storage-publish-failed {:stage "blob" :status (gobj/get resp "status")} {:stage :blob})
                                                                             (let [ptr-body (.stringify js/JSON (clj->js (relay-pool/build-legacy-backup-pointer-body pointer)))
                                                                                   ptr-headers (js-obj "Content-Type" "application/json; charset=utf-8" "X-Bitecho-Pubkey" own-pk)]
                                                                               (-> (fetch-fn (str relay-base "/artifact/v1/pointer") (js-obj "method" "POST" "headers" ptr-headers "body" ptr-body))
                                                                                   (.then (fn [p-resp]
                                                                                            (if-not (boolean (gobj/get p-resp "ok"))
                                                                                              (fail-err! :backup-publish-failed :storage-publish-failed {:stage "pointer" :status (gobj/get p-resp "status")} {:stage :pointer})
                                                                                              (finish-ok! nil)))))))))))))))))))]
                                 (if can-rpc?
                                   (run-browser-backup-storage-rpc!
                                    {:na na :provider provider :op :blob-put-chunk :pk own-pk :sk rpc-sk
                                     :opts opts :relay-base relay-base :st st
                                     :rpc-fn! (fn [{:keys [voucher spend-dac-id]} rpc-ctx rpc-io cb]
                                                (conn-core/storage-rpc-put-artifact!
                                                 nil
                                                 {:blob blob :pointer pointer :subnet (or (:pointer/subnet pointer) sub-id)
                                                  :voucher voucher :spend-dac-id spend-dac-id}
                                                 rpc-ctx rpc-io cb))
                                     :on-ok (fn [rpc-res] (when (:ok? rpc-res) (finish-ok! (:transport rpc-res))))
                                     :on-payment-err (fn [rpc-res]
                                                       (let [pe (relay-pool/format-backup-put-payment-error
                                                                 rpc-res (relay-pool/storage-rpc-error->http-status rpc-res))]
                                                         (browser-cli/record-browser-backup-diag! na :backup-publish-failed (:diag-detail pe))
                                                         (clj->js (:wire pe))))
                                     :on-fallback legacy-backup!})
                                   (legacy-backup! "missing-signing-credentials")))))))
                  (.catch (fn [e]
                            (let [msg (schema/err-msg e)]
                              (fail-err! :backup-publish-failed :storage-publish-failed {:detail msg} {:stage :network :error msg}))))))))))))

(defn browser-backup-restore-v1
  "Internal helper."
  [& [opts-js]]
  (let [na @browser-cli/active-node-atom
        opts (browser-cli/opts-obj->clj opts-js)]
    (if-not na
      (browser-cli/canonical-node-not-initialized-promise)
      (let [node @na
            provider (browser-cli/active-browser-key-provider node)
            st (or (:light-state node) {})
            own-pk (kp/public-key provider)
            plan (relay-pool/plan-backup-restore-request node opts own-pk)]
        (case (:mode plan)
          :inline
          (js/Promise.resolve (browser-cli/apply-browser-backup-restore! na provider st (:blob plan) (:pointer plan) opts))

          :hardware-unlock-required
          (do
            (browser-cli/record-browser-backup-diag! na :hardware-unlock-required {:stage :backup-restore})
            (browser-cli/p-js (:wire plan)))

          :remote
          (let [{:keys [path sub-id relay-base]} plan
                fetch-fn (gobj/get js/globalThis "fetch")
                fail-r! (fn [diag-k err-s diag-extra wire-extra]
                          (browser-cli/record-browser-backup-diag! na diag-k diag-extra)
                          (clj->js (merge {"ok" false "error" err-s} wire-extra)))
                list-url (str relay-base "/artifact/v1/list?subnet=" (js/encodeURIComponent (str sub-id))
                              "&prefix=" (js/encodeURIComponent path))]
            (if-not (fn? fetch-fn)
              (js/Promise.resolve (fail-r! :backup-restore-fetch-unavailable "fetch-unavailable" {:stage :backup-restore} nil))
              (-> (browser-read-auth-fetch-async! na list-url "GET" "/artifact/v1/list" (str sub-id) provider fetch-fn)
                  (.then (fn [resp]
                           (if-not (boolean (gobj/get resp "ok"))
                             (let [st-c (gobj/get resp "status")]
                               (fail-r! :backup-restore-failed "backup-pointer-fetch-failed" {:stage :list :status st-c} {"status" st-c}))
                             (.then (.call (gobj/get resp "json") resp)
                                    (fn [data-js]
                                      (let [ptrs (js->clj (gobj/get data-js "pointers") :keywordize-keys false)
                                            matched (some #(when (= path (get % "path")) %) ptrs)]
                                        (if-not matched
                                          (fail-r! :backup-not-found "backup-not-found" {:path path} {"path" path})
                                          (let [{:keys [cid pointer]} (relay-pool/backup-list-match->pointer-map matched sub-id)
                                                {rpc-pk :pk rpc-sk :sk can-rpc? :can-rpc?} (browser-cli/resolve-backup-rpc-creds na provider own-pk)
                                                legacy-blob-fetch!
                                                (fn [fallback-reason]
                                                  (browser-cli/record-browser-backup-diag! na :backup-restore-legacy-http-fallback
                                                                                           {:reason fallback-reason :cid cid})
                                                  (let [blob-path (str "/artifact/v1/blob/" cid)
                                                        blob-url (str relay-base blob-path "?subnet=" (js/encodeURIComponent (str sub-id)))]
                                                    (-> (browser-read-auth-fetch-async! na blob-url "GET" blob-path (str sub-id) provider fetch-fn)
                                                        (.then (fn [b-resp]
                                                                 (if-not (boolean (gobj/get b-resp "ok"))
                                                                   (let [st-c (gobj/get b-resp "status")]
                                                                     (fail-r! :backup-restore-failed "backup-blob-fetch-failed" {:stage :blob :status st-c} {"status" st-c}))
                                                                   (.then (.call (gobj/get b-resp "arrayBuffer") b-resp)
                                                                          (fn [ab]
                                                                            (browser-cli/apply-browser-backup-restore!
                                                                             na provider st
                                                                             {:blob/cid cid
                                                                              :blob/media-type "application/x-bitecho-e2ee-fressian"
                                                                              :blob/bytes (js/Uint8Array. ab)}
                                                                             pointer opts)))))))))]
                                            (if can-rpc?
                                              (run-browser-backup-storage-rpc!
                                               {:na na :provider provider :op :blob-get-chunk :pk rpc-pk :sk rpc-sk
                                                :opts opts :relay-base relay-base :st st
                                                :rpc-fn! (fn [{:keys [voucher spend-dac-id]} rpc-ctx rpc-io cb]
                                                           (conn-core/storage-rpc-get-blob!
                                                            nil
                                                            {:cid cid :subnet (or (:pointer/subnet pointer) sub-id)
                                                             :voucher voucher :spend-dac-id spend-dac-id}
                                                            rpc-ctx rpc-io cb))
                                                :on-ok (fn [rpc-res]
                                                         (when (and (:ok? rpc-res) (some? (:bytes rpc-res)))
                                                           (browser-cli/apply-browser-backup-restore!
                                                            na provider st
                                                            {:blob/cid cid
                                                             :blob/media-type (or (:media-type rpc-res) "application/x-bitecho-e2ee-fressian")
                                                             :blob/bytes (:bytes rpc-res)}
                                                            pointer opts)))
                                                :on-payment-err (fn [rpc-res]
                                                                  (let [pe (relay-pool/format-backup-restore-payment-error rpc-res)]
                                                                    (browser-cli/record-browser-backup-diag! na :backup-restore-failed
                                                                                                             {:stage :blob :status (:status pe) :error (:error-name pe)})
                                                                    (clj->js (:wire pe))))
                                                :on-fallback legacy-blob-fetch!})
                                              (legacy-blob-fetch! "missing-signing-credentials"))))))))))
                  (.catch (fn [e]
                            (let [msg (schema/err-msg e)]
                              (fail-r! :backup-restore-failed "backup-restore-failed" {:stage :network :error msg} {"detail" msg}))))))))))))
