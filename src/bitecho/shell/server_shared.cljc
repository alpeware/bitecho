(ns bitecho.shell.server-shared
  "Wave 20A (Northstar S2/S4/S6): Shared pure Sans-IO helpers and thin cross-platform
   atom/cursor adapters unified from `bitecho.full-node-main` (Node.js) and
   `bitecho.shell.http` (JVM)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.storage.app-release :as app-release]
            #?(:clj [clojure.data.json :as json])
            [clojure.edn :as edn]
            [clojure.string :as str])
  #?(:clj (:import [java.nio.charset StandardCharsets]
                   [javax.crypto Cipher]
                   [javax.crypto.spec GCMParameterSpec SecretKeySpec])))

;; =============================================================================
;; 1. Single-Authority Atom Cursors & Pure State-Pair Stepper
;; =============================================================================

(defn make-atom-cursor
  "Zero-atom `IDeref`/`IAtom` (JVM) or `IDeref`/`IReset`/`ISwap` (CLJS) lens into a
   single-authority root atom at nested `path`."
  [root-atom path]
  (let [p (vec path)]
    #?(:clj
       (reify
         clojure.lang.IDeref
         (deref [_] (get-in @root-atom p))
         clojure.lang.IAtom
         (reset [_ v] (swap! root-atom assoc-in p v) v)
         (swap [_ f] (get-in (swap! root-atom update-in p f) p))
         (swap [_ f a] (get-in (swap! root-atom update-in p f a) p))
         (swap [_ f a b] (get-in (swap! root-atom update-in p f a b) p))
         (swap [_ f x y args]
           (get-in (swap! root-atom
                          #(assoc-in % p (apply f (get-in % p) x y args)))
                   p))
         (compareAndSet [_ o n]
           (let [ok? (volatile! false)]
             (swap! root-atom
                    #(if (= (get-in % p) o)
                       (do (vreset! ok? true) (assoc-in % p n))
                       (do (vreset! ok? false) %)))
             @ok?)))
       :cljs
       (reify
         IDeref
         (-deref [_] (get-in @root-atom p))
         IReset
         (-reset! [_ v] (swap! root-atom assoc-in p v) v)
         ISwap
         (-swap! [_ f] (get-in (swap! root-atom update-in p f) p))
         (-swap! [_ f a] (get-in (swap! root-atom update-in p f a) p))
         (-swap! [_ f a b] (get-in (swap! root-atom update-in p f a b) p))
         (-swap! [_ f a b xs]
           (get-in (swap! root-atom
                          #(assoc-in % p (apply f (get-in % p) a b xs)))
                   p))))))

(defn init-atom-cursor!
  "Initializes `path` in `root-atom` to `initial-val` and returns its cursor lens."
  [root-atom path initial-val]
  (swap! root-atom assoc-in (vec path) initial-val)
  (make-atom-cursor root-atom path))

(defn step-atom-pair!
  "Applies a pure `[st' res]` transition function `f` atomically to `a` and returns `res`."
  [a f]
  (let [box (volatile! nil)]
    (swap! a (fn [st]
               (let [[st' r] (f st)]
                 (vreset! box r)
                 st')))
    @box))

;; =============================================================================
;; 2. Pure HTTP Header Scanner & Relay Replication Auth
;; =============================================================================

(defn find-header-end-idx
  "Finds the byte offset immediately after `\\r\\n\\r\\n` in `buf[0..len)`, or `nil`."
  ([buf]
   (find-header-end-idx buf #?(:clj (alength ^bytes buf)
                               :cljs (.-length buf))))
  ([#?(:clj ^bytes buf :cljs buf) #?(:clj ^long len :cljs len)]
   (loop [i 0]
     (when (<= (+ i 4) len)
       (if (and (= 13 (aget buf i))
                (= 10 (aget buf (+ i 1)))
                (= 13 (aget buf (+ i 2)))
                (= 10 (aget buf (+ i 3))))
         (+ i 4)
         (recur (inc i)))))))

(defn verify-relay-replication-auth
  "Pure fail-closed validator for `X-Bitecho-Relay-Replicated` + `X-Bitecho-Relay-Auth`
   HMAC headers shared by JVM `shell/http.clj` and Node.js `full_node_main.cljs`.
   Returns:
     `{:ok? true :replicated? false}` — header not claimed
     `{:ok? true :replicated? true}`  — claimed and verified
     `{:ok? false :error :unauthorized-replication}` — claimed but missing/invalid"
  [{:keys [replicated-header auth-header secret-bytes endpoint body-bytes
           compute-hmac-fn timing-safe-eq-fn fallback-verify-fn]}]
  (let [rep-val (str/lower-case (str (or replicated-header "")))]
    (if (not= rep-val "true")
      {:ok? true :replicated? false}
      (let [auth-str (str (or auth-header ""))
            expected (when compute-hmac-fn
                       (compute-hmac-fn secret-bytes endpoint body-bytes))]
        (cond
          (some? expected)
          (if (and (seq auth-str)
                   (= (count auth-str) (count expected))
                   (boolean (timing-safe-eq-fn auth-str expected)))
            {:ok? true :replicated? true}
            {:ok? false :error :unauthorized-replication})

          (fn? fallback-verify-fn)
          (if (boolean (fallback-verify-fn))
            {:ok? true :replicated? true}
            {:ok? false :error :unauthorized-replication})

          :else
          {:ok? false :error :unauthorized-replication})))))

;; =============================================================================
;; 3. Public Config Asset CID Resolution & Artifact Ingest Planning
;; =============================================================================

(defn effective-public-blob-cids
  "Unions configured `base-cids` with deploy asset and BIP-017a chunk-manifest CIDs
   referenced by public `config/*` and `bitecho.org/infra` pointers. Caches parsed
   manifest CIDs under `:config-manifest-cids-cache` inside `cache-atom` (0 extra atoms)."
  [inst base-cids cache-atom read-blob-utf8-fn]
  (let [prev-cache (when cache-atom (:config-manifest-cids-cache @cache-atom))
        {:keys [cids cache]} (core-infra/resolve-public-config-asset-cids-cached
                              inst
                              prev-cache
                              read-blob-utf8-fn)]
    (when (and cache-atom (not= cache prev-cache))
      (swap! cache-atom assoc :config-manifest-cids-cache cache))
    (if (seq cids)
      (into (set (or base-cids #{})) cids)
      base-cids)))

(defn parse-artifact-ingest-plan
  "Pure Sans-IO decoder/planner for replicated artifact envelopes (`:sync-pointer`,
   `:artifact-replicate`, `:replicate-pointer`). Returns `nil` for non-artifact
   envelopes or a vector of normalized subnet events (`:put-blob`, `:publish-pointer`)."
  [raw-env default-sender now-ms]
  (try
    (let [env-val (if (and (string? raw-env) (re-matches #"[0-9a-fA-F]+" (str/trim raw-env)))
                    (try (basalt/hex->bytes (str/trim raw-env))
                         (catch #?(:clj Exception :cljs :default) _ raw-env))
                    raw-env)
          unwrapped (or (try (hub-wire/unwrap-wire-message env-val)
                             (catch #?(:clj Exception :cljs :default) _ nil))
                        (when (fressian/bytes? env-val)
                          (try (fressian/decode-wire env-val)
                               (catch #?(:clj Exception :cljs :default) _ nil)))
                        (when (map? env-val) env-val))]
      (when (map? unwrapped)
        (let [raw-type (or (:bitecho/type unwrapped) (:type unwrapped) (get unwrapped "type"))
              mtype (when (some? raw-type) (keyword raw-type))]
          (when (contains? #{:sync-pointer :artifact-replicate :replicate-pointer} mtype)
            (let [ptr (core-infra/normalize-artifact-pointer
                       (or (:pointer unwrapped) (get unwrapped "pointer") unwrapped))
                  blob-res (core-infra/normalize-artifact-blob
                            (or (:blob unwrapped) (get unwrapped "blob")))
                  sender (or (:pointer/authority ptr)
                             (:sender unwrapped)
                             (get unwrapped "sender")
                             default-sender)]
              (cond-> []
                (and blob-res (:ok? blob-res))
                (conj {:type :put-blob
                       :blob (:blob blob-res)
                       :sender sender
                       :now-ms now-ms})
                (some? ptr)
                (conj {:type :publish-pointer
                       :pointer ptr
                       :sender (or (:pointer/authority ptr) sender)
                       :now-ms now-ms})))))))
    (catch #?(:clj Exception :cljs :default) _ nil)))

(defn ingest-artifact-envelope!
  "Thin cross-platform adapter executing `parse-artifact-ingest-plan` via `submit-event-fn`."
  [submit-event-fn default-sender raw-env now-ms]
  (when submit-event-fn
    (doseq [ev (parse-artifact-ingest-plan raw-env default-sender now-ms)]
      (submit-event-fn ev))))

;; =============================================================================
;; 4. BIP-057 Native Datalog Service-Gateway Init & WAL Payload Formatting
;; =============================================================================

(defn format-service-gateway-wal-payload
  "Pure helper extracting `:wal-append-fsync` records from `effects` and formatting
   EDN lines. Returns `nil` when no WAL effects exist; fails closed on blank `state-dir`."
  [state-dir effects]
  (let [wal-recs (keep #(when (= :wal-append-fsync (:effect %)) (:record %)) effects)]
    (when (seq wal-recs)
      (when-not (and (string? state-dir) (not (str/blank? state-dir)))
        (throw (ex-info "Cannot persist service-gateway WAL: blank or missing state-dir"
                        {:error :service-gateway-wal-invalid-state-dir
                         :state-dir state-dir})))
      (apply str (map #(str (pr-str %) "\n") wal-recs)))))

(defn validate-and-init-native-datalog-gateway
  "Pure/Sans-IO BIP-057 Phase 3 gateway policy & key validation + state initialization.
   Strictly default-OFF: returns `nil` without invoking `load-wal-lines-fn` unless
   `:enable-datalog-service-gateway?` is `true`."
  [{:keys [cfg ident default-state-dir load-wal-lines-fn now-ms]}]
  (let [pol (service-gw/resolve-native-datalog-gateway-policy cfg)]
    (when (:enabled? pol)
      (let [raw-sd (if (contains? cfg :state-dir) (:state-dir cfg) default-state-dir)
            _ (when-not (and (string? raw-sd) (not (str/blank? raw-sd)))
                (throw (ex-info "Cannot enable service gateway: blank or invalid :state-dir"
                                {:error :service-gateway-invalid-state-dir
                                 :state-dir raw-sd})))
            prov-pk (or (:pubkey-hex ident) (:pubkey ident))
            prov-sk (or (:privkey-bytes ident) (:privkey ident) (:private ident))
            _ (when-not (and (string? prov-pk) (not (str/blank? prov-pk)) (some? prov-sk))
                (throw (ex-info "Cannot enable service gateway: missing provider signing key"
                                {:error :service-gateway-missing-provider-key})))
            wal-lines (or (when load-wal-lines-fn (load-wal-lines-fn raw-sd)) [])
            gw-st (service-gw/init-native-datalog-gateway-state
                   {:provider-principal prov-pk
                    :signing-configured? true
                    :price-ech (:price-ech pol)
                    :settlement-mode (:settlement-mode pol)
                    :advertise? (:advertise? pol)
                    :wal-lines wal-lines
                    :now-ms now-ms})]
        {:policy pol
         :state-dir raw-sd
         :prov-pk prov-pk
         :prov-sk prov-sk
         :gw-st gw-st}))))

;; =============================================================================
;; 5. Shared Relay-to-Agent Forward Dispatcher (Wave 22A)
;; =============================================================================

(defn dispatch-relay-agent-forward!
  "Cross-platform planner & dispatcher for relay `:forward-to-agents` effects across
   authenticated WebRTC agent DataChannels or colocated `:on-message` callbacks (Wave 22A/24A).
   Accepts either a pre-computed `plan` (`:wire-bytes`/`:targets`) or a raw relay `eff` map
   (planning via `core-mesh/plan-relay-agent-forward` when `:plan? true` or `:plan-opts` present)."
  [agent-conns plan-or-eff
   {:keys [plan? plan-opts on-read-denied! channel-id-fn send-node! record-sent! on-send-failed!]}]
  (when agent-conns
    (let [{:keys [wire-bytes msg-id envelope-id targets denied-read-targets subnet-id]}
          (if (or plan? (some? plan-opts) (and (map? plan-or-eff) (not (contains? plan-or-eff :targets))))
            (core-mesh/plan-relay-agent-forward @agent-conns plan-or-eff (merge {:skip-bridge? true} plan-opts))
            plan-or-eff)]
      (when (and on-read-denied! (seq denied-read-targets))
        (on-read-denied! {:effect :diagnose
                          :type :diagnose
                          :reason :subnet-read-denied
                          :subnet subnet-id
                          :denied-count (count denied-read-targets)}))
      (when (and wire-bytes (seq targets))
        (doseq [pk targets]
          (when-let [conn (get @agent-conns pk)]
            (let [record! (fn []
                            (when msg-id (record-sent! agent-conns pk conn msg-id))
                            (when (and envelope-id (not= envelope-id msg-id))
                              (record-sent! agent-conns pk conn envelope-id)))
                  fail! (fn [e]
                          (when on-send-failed!
                            (on-send-failed! agent-conns pk
                                             (or #?(:clj (.getMessage ^Throwable e) :cljs (.-message e))
                                                 "send-failed")))
                          nil)]
              (if-let [on-msg (:on-message conn)]
                (try (on-msg wire-bytes) (record!)
                     (catch #?(:clj Exception :cljs :default) e (fail! e)))
                (when-let [node (:node conn)]
                  (try (send-node! node wire-bytes (or (when channel-id-fn (channel-id-fn conn)) 0))
                       (record!)
                       (catch #?(:clj Exception :cljs :default) e (fail! e))))))))))))

;; =============================================================================
;; 6. Shell Lifecycle Event Applier, TLS Secret/Decrypt & BIP-017b Helpers (Wave 23A)
;; =============================================================================

(defn apply-shell-event!
  "Atomically applies `core-infra/transition-shell` to `shell-atom` and executes
   `:close-resources` and optional `:diagnose` effects outside `swap!`."
  ([shell-atom event]
   (apply-shell-event! shell-atom event nil nil))
  ([shell-atom event close-fn]
   (apply-shell-event! shell-atom event close-fn nil))
  ([shell-atom event close-fn on-diagnose-fn]
   (let [effs (step-atom-pair! shell-atom #(core-infra/transition-shell % event))]
     (doseq [eff effs]
       (cond
         (and (= :close-resources (:effect eff)) close-fn)
         (try (close-fn (:resources eff)) (catch #?(:clj Exception :cljs :default) _ nil))

         (and (= :diagnose (:effect eff)) on-diagnose-fn)
         (on-diagnose-fn eff)))
     @shell-atom)))

(defn make-shell-event-applier
  "Returns a 2/3-arity `(fn [shell-atom event & [close-fn]])` bound to `on-diagnose-fn`."
  [on-diagnose-fn]
  (fn
    ([shell-atom event] (apply-shell-event! shell-atom event nil on-diagnose-fn))
    ([shell-atom event close-fn] (apply-shell-event! shell-atom event close-fn on-diagnose-fn))))

(defn- decode-secret-string
  [raw-s preserve-utf8-string?]
  (let [s (str/trim (str raw-s))]
    (when-not (str/blank? s)
      (cond
        (re-matches #"[0-9a-fA-F]{64}" s) (basalt/hex->bytes (str/lower-case s))
        preserve-utf8-string? s
        :else (fressian/utf8->bytes s)))))

(defn resolve-tls-secret
  "Resolves an explicit shared TLS bundle encryption secret from `:tls-secret` (bytes or
   non-blank string) or `:tls-secret-file` (via optional `:read-file-fn`). Browser-safe."
  ([cfg]
   (resolve-tls-secret cfg nil))
  ([{:keys [tls-secret tls-secret-file]} {:keys [read-file-fn preserve-utf8-string?]}]
   (cond
     (and (some? tls-secret) (fressian/bytes? tls-secret) (pos? (fressian/count-bytes tls-secret)))
     tls-secret

     (and (string? tls-secret) (not (str/blank? tls-secret)))
     (decode-secret-string tls-secret preserve-utf8-string?)

     (and (some? tls-secret-file) read-file-fn)
     (when-let [content (read-file-fn tls-secret-file)]
       (decode-secret-string content preserve-utf8-string?))

     :else nil)))

(defn normalize-32-byte-secret
  "Normalizes a shared TLS secret (bytes or non-blank string) to an exact 32-byte key."
  [secret]
  (cond
    (and (some? secret) (fressian/bytes? secret) (= 32 (fressian/count-bytes secret)))
    secret

    (and (some? secret) (fressian/bytes? secret) (pos? (fressian/count-bytes secret)))
    (crypto/sha256 secret)

    (and (string? secret) (not (str/blank? secret)))
    (crypto/sha256 (fressian/utf8->bytes secret))

    :else
    (throw (ex-info "Invalid 32-byte TLS cluster secret" {}))))

(defn decrypt-tls-key-pem
  "Decrypts `{:iv <bytes> :ciphertext <bytes-with-16B-gcm-tag>}` under `secret` into UTF-8 PEM.
   On JVM uses standard `javax.crypto.Cipher` (`AES/GCM/NoPadding`); on CLJS delegates to
   caller-provided `aes-gcm-decrypt-fn` so `server-shared` stays 100% browser-safe."
  ([secret enc]
   (decrypt-tls-key-pem secret enc nil))
  ([secret {:keys [iv ciphertext]} aes-gcm-decrypt-fn]
   (let [key-bytes (normalize-32-byte-secret secret)
         ct-len (if (and (some? ciphertext) (fressian/bytes? ciphertext))
                  (fressian/count-bytes ciphertext)
                  0)]
     (when (< ct-len 16)
       (throw (ex-info "AES-GCM ciphertext too short" {:len ct-len})))
     (if aes-gcm-decrypt-fn
       (aes-gcm-decrypt-fn key-bytes iv ciphertext)
       #?(:clj
          (let [cipher (Cipher/getInstance "AES/GCM/NoPadding")
                spec (SecretKeySpec. ^bytes key-bytes "AES")
                gcm (GCMParameterSpec. 128 ^bytes iv)]
            (.init cipher Cipher/DECRYPT_MODE spec gcm)
            (String. (.doFinal cipher ^bytes ciphertext) StandardCharsets/UTF_8))
          :cljs
          (throw (ex-info "CLJS decrypt-tls-key-pem requires aes-gcm-decrypt-fn" {})))))))

(defn resolve-path-blob!
  "Resolves `(subnet, path)` in `rt` using `resolve-cid-fn`, enforcing hard-denied tombstones
   and `:subnet/denied-cids` identically across JVM and Node.js infra runtimes."
  [rt path now-ms resolve-cid-fn]
  (if (or (nil? rt) (nil? (:subnet-atom rt)))
    {:ok? false :error :not-found}
    (let [inst @(:subnet-atom rt)
          sid (:subnet-id inst)
          path-str (str path)
          raw-ptr (or (get-in inst [:data :pointers [(str sid) path-str]])
                      (get-in inst [:pointers [(str sid) path-str]])
                      (get-in inst [:pointers path-str]))
          tombstoned? (boolean (or (contains? (:tombstones inst) path-str)
                                   (contains? (get-in inst [:data :tombstones]) path-str)
                                   (and raw-ptr (nil? (:pointer/target raw-ptr)))))
          denied (into #{} (map core-infra/normalize-cid) (get-in inst [:policy :subnet/denied-cids] #{}))
          raw-cid (when-let [t (:pointer/target raw-ptr)] (core-infra/normalize-cid t))
          denied-cid? (boolean (and raw-cid (contains? denied raw-cid)))]
      (if (or tombstoned? denied-cid?)
        {:ok? false
         :denied? true
         :tombstoned? tombstoned?
         :error (if tombstoned? :tombstoned :denied-cid)
         :pointer raw-ptr
         :cid raw-cid}
        (let [ptr (data/resolve-pointer (:data inst) sid path-str now-ms)]
          (if-not ptr
            {:ok? false :error :not-found}
            (assoc (resolve-cid-fn rt (:pointer/target ptr) now-ms) :pointer ptr)))))))

(defn parse-release-pointer-payload
  "Parses a `web/app/release` blob (JSON or EDN) into `{:release ... :envelope ...}`."
  [bs]
  (let [s (fressian/bytes->utf8 bs)
        parsed (or (try #?(:clj (json/read-str s)
                           :cljs (js->clj (js/JSON.parse s)))
                        (catch #?(:clj Exception :cljs :default) _ nil))
                   (try (edn/read-string s)
                        (catch #?(:clj Exception :cljs :default) _ nil)))]
    (when (map? parsed)
      (let [rel (or (:release parsed) (get parsed "release"))
            env (or (:envelope parsed) (get parsed "envelope"))]
        (when (and (map? rel) (map? env))
          {:release rel :envelope env})))))

(defn hydrate-release-blobs!
  "Hydrates all distinct header-config and asset blobs for `release` via `resolve-cid-fn`."
  [rt release now-ms resolve-cid-fn]
  (let [hdr-cid (or (:headers-config-cid release) (get release "headers_config_cid") (get release "headers-config-cid"))
        assets (or (:assets release) (get release "assets") {})
        asset-cids (keep (fn [[_ v]] (when (map? v) (or (:cid v) (get v "cid")))) assets)
        all-cids (distinct (remove nil? (cons hdr-cid asset-cids)))]
    (reduce (fn [acc cid]
              (let [res (resolve-cid-fn rt cid now-ms)]
                (if-let [bs (and (:ok? res) (get-in res [:blob :blob/bytes]))]
                  (assoc acc (str/lower-case (str/trim (str cid))) bs)
                  acc)))
            {}
            all-cids)))

(defn resolve-app-release-asset!
  "Resolves `/app/*` requests atomically against the `web/app/release` pointer across JVM & Node.js."
  [rt req-path now-ms {:keys [resolve-path-fn resolve-cid-fn on-diagnose-fn]}]
  (let [ar-atom (:app-release-atom rt)
        ptr-res (resolve-path-fn rt "web/app/release" now-ms)
        emit-diags! (fn [effs]
                      (doseq [eff effs]
                        (when (and (= :diagnose (:type eff)) on-diagnose-fn)
                          (on-diagnose-fn {:type :diagnose
                                           :reason (or (:kind eff) :app-release-diagnose)
                                           :detail (:reason eff)}))))]
    (cond
      (nil? ar-atom)
      {:ok? false :fallback? true}

      (and (not (:ok? ptr-res))
           (nil? (:active-release @ar-atom)))
      {:ok? false :fallback? true}

      :else
      (do
        (when (:ok? ptr-res)
          (when-let [{:keys [release envelope]} (parse-release-pointer-payload (get-in ptr-res [:blob :blob/bytes]))]
            (let [cur-cid (get-in @ar-atom [:active-release :release-cid])
                  cand-cid (app-release/release-cid release)]
              (when (not= cand-cid cur-cid)
                (let [blobs (hydrate-release-blobs! rt release now-ms resolve-cid-fn)
                      effs (step-atom-pair!
                            ar-atom
                            (fn [st]
                              (app-release/transition st {:type :apply-release
                                                          :generation (:generation st 0)
                                                          :release release
                                                          :envelope envelope
                                                          :blobs blobs})))]
                  (emit-diags! effs))))))
        (let [st @ar-atom
              active (:active-release st)]
          (if-not active
            {:ok? false :status 503 :error (or (:last-error st) :release-not-active)}
            (let [asset-key (app-release/sanitize-app-asset-key req-path)
                  asset-cid (when asset-key (get-in active [:assets asset-key :cid]))
                  blobs (if asset-cid
                          (let [r (resolve-cid-fn rt asset-cid now-ms)]
                            (if-let [bs (and (:ok? r) (get-in r [:blob :blob/bytes]))]
                              {asset-cid bs}
                              {}))
                          {})
                  resp (app-release/resolve-app-asset-response st req-path blobs)]
              (emit-diags! (:effects resp))
              resp)))))))

;; =============================================================================
;; 7. Wave 24A: SIGTERM Pointer-Snapshot Flush & Mesh/HTTP/Infra Shared Helpers
;; =============================================================================

(defn plan-pointer-snapshot-shutdown-flush
  "Pure `23A L1` planner for flushing any pending debounced pointer snapshot on SIGTERM/shutdown.
   Returns `{:flush? bool :clear-timer-id tid :state st :state-dir dir :shell-atom sa :effects [...]}`."
  [debounce-state live-subnet-state]
  (let [tid (:timer-id debounce-state)
        pending-st (:pending-state debounce-state)
        state-dir (:pending-state-dir debounce-state)
        shell-atom (:pending-shell-atom debounce-state)
        chosen-st (or live-subnet-state pending-st)
        flush? (boolean (and (or (some? tid) (some? pending-st))
                             (some? state-dir)
                             (some? chosen-st)))]
    {:flush? flush?
     :clear-timer-id tid
     :state (when flush? chosen-st)
     :state-dir (when flush? state-dir)
     :shell-atom (when flush? shell-atom)
     :effects (if flush?
                [{:effect :diagnose
                  :type :diagnose
                  :reason :pointer-snapshot-shutdown-flushed
                  :had-timer? (some? tid)}]
                [])}))

(defn execute-mesh-conn-effects!
  "Cross-platform runner for mesh connection transition effects (`:close-node`, `:diagnose`, `:ignore-stale`)."
  [effects {:keys [close-node! on-diagnose! diagnostics-atom]}]
  (doseq [eff effects]
    (case (:effect eff)
      :close-node
      (when-let [n (:node eff)]
        (when close-node!
          (try (close-node! n) (catch #?(:clj Exception :cljs :default) _ nil))))

      (:diagnose :ignore-stale)
      (do
        (when (fn? on-diagnose!)
          (try (on-diagnose! eff) (catch #?(:clj Exception :cljs :default) _ nil)))
        (when diagnostics-atom
          (swap! diagnostics-atom (fn [curr] (vec (take-last 64 (conj (vec curr) eff)))))))

      nil)))

(defn resolve-cid-blob!
  "Cross-platform immutable CID blob resolver (fail-closed `:subnet/denied-cids`, hot RAM, cold disk hydration)."
  [rt cid now-ms {:keys [get-hot-fn fetch-cold-fn file-entry-fn]}]
  (if (or (nil? rt) (nil? (:subnet-atom rt)) (nil? cid) (str/blank? (str cid)))
    {:ok? false :error :not-found}
    (let [ncid (core-infra/normalize-cid cid)
          inst @(:subnet-atom rt)
          sid (:subnet-id inst)
          denied (into #{} (map core-infra/normalize-cid) (get-in inst [:policy :subnet/denied-cids] #{}))]
      (if (contains? denied ncid)
        {:ok? false :denied? true :tombstoned? false :error :denied-cid :cid ncid}
        (let [r1 (get-hot-fn rt ncid sid now-ms)]
          (if (:hit? r1)
            (merge {:ok? true :cid ncid :blob (:blob r1)}
                   (when file-entry-fn (file-entry-fn rt ncid)))
            (let [cold (fetch-cold-fn rt ncid sid now-ms)]
              (if (:ok? cold)
                (merge {:ok? true :cid ncid :blob (:blob cold)}
                       (dissoc cold :ok? :cid :blob))
                {:ok? false :error :missing-blob :cid ncid}))))))))

(defn maybe-init-native-datalog-service-gateway!
  "Cross-platform BIP-057 Phase 3 opt-in native `:datalog-query` service gateway initializer.
   Strictly default-OFF: returns `nil` unless `:enable-datalog-service-gateway?` is `true`."
  [{:keys [cfg ident default-state-dir load-wal-lines-fn make-atom-fn append-wal-fn now-ms]}]
  (when-let [{:keys [policy state-dir prov-sk gw-st]}
             (validate-and-init-native-datalog-gateway
              {:cfg cfg
               :ident ident
               :default-state-dir default-state-dir
               :load-wal-lines-fn load-wal-lines-fn
               :now-ms now-ms})]
    {:service-gateway-atom (make-atom-fn gw-st)
     :service-gateway-sign-fn (fn [msg-bytes] (crypto/sign prov-sk msg-bytes))
     :service-gateway-wal-fn (fn [effects] (append-wal-fn state-dir effects))
     :boot-diagnostics (:boot-diagnostics gw-st)
     :policy policy}))
