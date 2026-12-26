(ns bitecho.shell.server-shared
  "Wave 20A (Northstar S2/S4/S6): Shared pure Sans-IO helpers and thin cross-platform
   atom/cursor adapters unified from `bitecho.full-node-main` (Node.js) and
   `bitecho.shell.http` (JVM)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.record-codec :as rc]
            [bitecho.crypto :as crypto]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.observability.core :as obs]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.status.core :as status-core]
            [bitecho.storage.app-release :as app-release]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.transport.rpc :as transport-rpc]
            #?(:clj [clojure.data.json :as json])
            [clojure.edn :as edn]
            [clojure.string :as str])
  #?(:clj (:import [java.nio.charset StandardCharsets]
                   [javax.crypto Cipher]
                   [javax.crypto.spec GCMParameterSpec SecretKeySpec])))

;; =============================================================================
;; 1. Single-Authority Atom Cursors & Pure State-Pair Stepper
;; =============================================================================

(defn- non-blank-str? [x] (and (string? x) (not (str/blank? x))))
(defn- map-get [m sk kk] (or (get m sk) (kk m)))

(def ^:private inc0 (fnil inc 0))
(defn- long0 [x] (long (or x 0)))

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
                            (map-get unwrapped "blob" :blob))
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
      (when-not (non-blank-str? state-dir)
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
            _ (when-not (non-blank-str? raw-sd)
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

     (non-blank-str? tls-secret)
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

    (non-blank-str? secret)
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
      (let [rel (map-get parsed "release" :release)
            env (map-get parsed "envelope" :envelope)]
        (when (and (map? rel) (map? env))
          {:release rel :envelope env})))))

(defn hydrate-release-blobs!
  "Hydrates all distinct header-config and asset blobs for `release` via `resolve-cid-fn`."
  [rt release now-ms resolve-cid-fn]
  (let [hdr-cid (or (:headers-config-cid release) (get release "headers_config_cid") (get release "headers-config-cid"))
        assets (or (:assets release) (get release "assets") {})
        asset-cids (keep (fn [[_ v]] (when (map? v) (map-get v "cid" :cid))) assets)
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

;; =============================================================================
;; 8. Wave 25A: Pointer Snapshots, TLS Reload, STUN, Peer Chain-State, & Agent DC
;; =============================================================================

(defn build-pointers-snapshot-payload
  "Builds canonical `subnet-pointers.fressian` snapshot payload map from `subnet-state`."
  [subnet-state]
  (cond-> {:subnet-id (:subnet-id subnet-state)
           :policy (:policy subnet-state)
           :pointers (get-in subnet-state [:data :pointers] {})}
    (some? (:policy-seq-floor subnet-state)) (assoc :policy-seq-floor (long (:policy-seq-floor subnet-state)))
    (map? (:operational-params subnet-state)) (assoc :operational-params (:operational-params subnet-state))))

(defn encode-pointers-snapshot
  "Canonically Fressian-encodes `subnet-state` pointer snapshot payload."
  [subnet-state]
  (fressian/encode-canonical (build-pointers-snapshot-payload subnet-state)))

(defn load-pointers-snapshot
  "Cross-platform loader for `subnet-pointers.fressian`; returns decoded map or `nil` on missing/corrupt."
  [state-dir {:keys [read-bytes! on-error!]}]
  (when state-dir
    (try (when-let [bs (read-bytes! state-dir)] (fressian/decode-wire bs))
         (catch #?(:clj Exception :cljs :default) e (when on-error! (on-error! e)) nil))))

(defn maybe-hot-reload-tls!
  "Cross-platform hot-reload hook for `tls/current-cert` pointers with Rule 5 error reporting."
  [rt ptr {:keys [load-cert-key! apply-cert-key! on-error!]}]
  (when (and (= "tls/current-cert" (:pointer/path ptr)) (some? (:pointer/target ptr)) (:tls-secret rt))
    (try
      (when-let [{:keys [cert-pem key-pem]} (load-cert-key! rt)]
        (when (and cert-pem key-pem apply-cert-key!) (apply-cert-key! cert-pem key-pem)))
      (catch #?(:clj Exception :cljs :default) e (when on-error! (on-error! e))))))

(defn handle-stun-datagram!
  "Cross-platform RFC 5389 UDP STUN Binding datagram handler with per-subnet rate limiting and Rule 5 callbacks."
  [limiter-atom req-bytes peer-ip peer-port now-ms {:keys [send-response! on-rate-limited! on-invalid! on-send-error!]}]
  (let [subnet-key (dns-proto/ip->subnet-key peer-ip)
        allowed? (step-atom-pair! limiter-atom (fn [st] (let [r (dns-proto/check-and-consume st subnet-key 1.0 now-ms)]
                                                          [(:state r) (:allowed? r)])))]
    (if-not allowed?
      (when on-rate-limited! (on-rate-limited! subnet-key))
      (let [res (stun-proto/handle-stun-binding-request req-bytes {:ip peer-ip :port peer-port})]
        (if (:ok? res)
          (try (when send-response! (send-response! (:response res)))
               (catch #?(:clj Exception :cljs :default) e (when on-send-error! (on-send-error! e))))
          (when on-invalid! (on-invalid! res)))))))

(defn resolve-peer-http-snapshot-target
  "Resolves `{:ip :http-port :accountz-port}` for a peer node's local chain-state HTTP query."
  [node]
  (let [ip (or (:ip4 node) (:ip node) (:host node))
        http-port (or (:http-port node)
                      (when (or (contains? #{:ns1 :ns2 :ns3 "ns1" "ns2" "ns3"} (:node-id node))
                                (contains? #{"35.212.172.159" "35.209.253.119" "35.211.30.106"} ip)
                                (and (string? (:ingress-host node)) (not (str/includes? (:ingress-host node) ".ingress."))))
                        80))]
    {:ip ip :http-port http-port :accountz-port (:accountz-port node)}))

(defn build-peer-chain-state-path
  "Builds the URL path for `/relay/v1/chain-state?pubkey=...&nonce=...&local_only=true`."
  [target-pubkey nonce encode-uri-fn]
  (str "/relay/v1/chain-state?pubkey=" (encode-uri-fn (str target-pubkey))
       "&nonce=" (encode-uri-fn (str (or nonce ""))) "&local_only=true"))

(defn extract-first-verified-snapshot
  "Returns the first normalized verified chain-state snapshot from `raw-snaps`."
  [raw-snaps]
  (first (keep relay/normalize-verified-chain-state-snapshot raw-snaps)))

(defn collect-seen-validator-pks
  "Collects normalized hex validator pubkeys from a collection of chain-state snapshots."
  [snaps]
  (set (keep #(hub-common/normalize-pubkey-hex (:validator-pubkey %)) snaps)))

(defn collect-remaining-snapshot-peers
  "Returns peer node configs from `nodes-map` whose normalized `:pubkey` is not in `seen-pks`."
  [nodes-map seen-pks]
  (into [] (comp (map (fn [[nid ncfg]] (assoc ncfg :node-id (or (:node-id ncfg) nid))))
                 (filter (fn [ncfg] (when-let [pk (hub-common/normalize-pubkey-hex (:pubkey ncfg))]
                                      (not (contains? seen-pks pk))))))
        nodes-map))

(defn build-peer-datachannel-opts
  "Builds canonical peer DataChannel node options map with `:use-turn-relay?` precedence."
  [local-port setup turn-config]
  (cond-> {:port local-port :setup setup}
    turn-config (assoc :turn-config turn-config)
    (and turn-config (some? (:use-turn-relay? turn-config))) (assoc :use-turn-relay? (boolean (:use-turn-relay? turn-config)))
    (and turn-config (nil? (:use-turn-relay? turn-config)) (true? (:force-relay? turn-config))) (assoc :use-turn-relay? true)))

(defn apply-ledger-sync-response!
  "Steps `ls-atom` via `core-mesh/transition-ledger-sync` for an incoming response and emits `:diagnose` effects."
  [ls-atom msg on-diagnose!]
  (let [cur-gen (:generation @ls-atom)
        effs (step-atom-pair! ls-atom #(core-mesh/transition-ledger-sync % {:type :response :generation cur-gen :response msg}))]
    (when on-diagnose! (doseq [ef effs :when (= :diagnose (:effect ef))] (on-diagnose! ef)))
    effs))

(defn open-peer-conns-for-query
  "Returns open peer connection entries (`:phase :open` with non-nil `:node`) from `pconns-atom`."
  [pconns-atom]
  (when (and pconns-atom #?(:clj (instance? clojure.lang.IDeref pconns-atom) :cljs (satisfies? IDeref pconns-atom)))
    (filterv #(and (= :open (:phase %)) (:node %)) (vals @pconns-atom))))

(defn encode-peer-chain-state-query
  "Encodes a `:peer-chain-state-query` Fressian wire payload."
  [target-pubkey nonce]
  (fressian/encode-wire {:type :peer-chain-state-query :target-pubkey target-pubkey :nonce (str (or nonce ""))}))

(defn send-peer-chain-state-queries!
  "Broadcasts encoded `:peer-chain-state-query` `payload` across `open-conns`, isolating per-peer send errors."
  [open-conns payload send-fn channel-id-fn]
  (doseq [c open-conns]
    (try (send-fn (:node c) payload (or (channel-id-fn c) 0)) (catch #?(:clj Exception :cljs :default) _ nil))))

(defn extract-dc-channel-id
  "Extracts numeric DataChannel stream/channel ID from an incoming callback event (default 0)."
  [evt]
  (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0))

(defn has-dc-channel-id?
  "Returns true when `evt` explicitly carries a channel/stream ID."
  [evt]
  (boolean (or (contains? evt :channel-id) (contains? evt :stream-id) (some? (get-in evt [:channel :id])))))

(defn next-agent-conn-generation
  "Computes the next strictly monotonic generation number (`>= 1`) above all entries in `conns-map`."
  [conns-map]
  (inc (long (reduce max 0 (map #(long0 (:generation %)) (vals (or conns-map {})))))))

(defn build-agent-unwrap-opts
  "Builds canonical options map for `unwrap-authenticated-agent-event` from node config `cfg`."
  [cfg]
  (cond-> {:envelope-v2-read? (if (contains? cfg :envelope-v2-read?) (boolean (:envelope-v2-read? cfg)) true)}
    (:network-uri cfg) (assoc :net-uri (:network-uri cfg))))

(defn make-agent-open-callbacks
  "Builds shared `:on-open` and `:on-data-channel` callbacks for incoming agent DataChannels."
  [{:keys [agent-conns conn-key-fn node-gen-fn agent-node apply-event! replay-gossip!]}]
  (let [handle! (fn [ev-type require-cid? evt]
                  (let [ck (conn-key-fn)
                        updated (when agent-conns
                                  (apply-event! agent-conns ck {:type ev-type :generation (node-gen-fn)
                                                                :node agent-node :channel-id (extract-dc-channel-id evt)}))]
                    (when (and (or (not require-cid?) (has-dc-channel-id? evt))
                               (or (nil? agent-conns) (= agent-node (:node updated)))
                               (not (core-mesh/anon-conn-key? ck)))
                      (replay-gossip! ck))))]
    {:on-open (partial handle! :on-open true)
     :on-data-channel (partial handle! :on-data-channel false)}))

(defn apply-register-home-set-ice!
  "Validates and applies `:register-home-set` ICE credentials on `agent-node` and bounded `peer-ice-pwds`."
  [agent-node unwrapped peer-ice-pwds {:keys [max-pwds set-remote-ice! on-evict-diag!]}]
  (when (and (= :register-home-set (:type unwrapped)) (:ice-ufrag unwrapped) (:ice-pwd unwrapped))
    (let [ufrag (:ice-ufrag unwrapped)
          pwd (:ice-pwd unwrapped)
          sender (:sender unwrapped)
          node-ufrag (when-let [sa (:state-atom agent-node)] (:remote-ice-ufrag @sa))
          pwds-atom? (and peer-ice-pwds #?(:clj (instance? clojure.lang.IAtom peer-ice-pwds)
                                           :cljs (satisfies? ISwap peer-ice-pwds)))
          can-set? (and (or (nil? node-ufrag) (= node-ufrag ufrag))
                        (or (not pwds-atom?)
                            (let [owner (get @peer-ice-pwds [:owner ufrag])]
                              (or (nil? owner) (= owner sender)))))]
      (when can-set?
        (when pwds-atom?
          (let [effs (step-atom-pair! peer-ice-pwds
                                      #(core-infra/put-bounded-peer-ice-pwd
                                        % ufrag pwd sender (or max-pwds core-infra/default-max-peer-ice-pwds)))]
            (when on-evict-diag! (doseq [d effs] (on-evict-diag! d)))))
        (try (set-remote-ice! agent-node ufrag pwd)
             (catch #?(:clj Exception :cljs :default) _
               (when-let [st-atom (:state-atom agent-node)]
                 (swap! st-atom assoc :remote-ice-ufrag ufrag :remote-ice-pwd pwd))))))))

(defn forward-agent-dm-and-bridges!
  "Forwards a non-gossip unicast DM payload to `recip`'s authenticated DataChannel (deduped) and all active bridge conns."
  [agent-conns recip payload-bytes {:keys [send-node! apply-event! channel-id-fn]}]
  (when-let [dm-bytes (and recip agent-conns (core-mesh/ensure-fressian-wire-bytes payload-bytes))]
    (let [dm-id (core-mesh/extract-gossip-msg-id dm-bytes)]
      (when-let [conn (get @agent-conns recip)]
        (when (and (not (core-mesh/anon-conn-key? recip))
                   (not (and dm-id (contains? (core-mesh/conn-sent-msg-ids conn) dm-id))))
          (when-let [node (:node conn)]
            (try
              (send-node! node dm-bytes (or (channel-id-fn conn) 0))
              (when dm-id (apply-event! agent-conns recip {:type :record-sent-msg :msg-id dm-id}))
              (catch #?(:clj Exception :cljs :default) e
                (apply-event! agent-conns recip {:type :send-failed :error (or #?(:clj (.getMessage e) :cljs (.-message e)) "send-failed")})
                nil)))))
      (doseq [[bkey bconn] @agent-conns
              :when (and (core-mesh/bridge-agent-conn-key? bkey) (some? (:on-message bconn)))]
        (try ((:on-message bconn) dm-bytes) (catch #?(:clj Exception :cljs :default) _ nil))))))

(defn build-disk-blob-chunk-res
  "Builds canonical `:artifact-blob-chunk-res` wire map from a disk blob slice read result."
  [req-cid req-id disk-res]
  (if (:ok? disk-res)
    (cond-> {:type :artifact-blob-chunk-res :ok? true :cid req-cid
             :offset (:offset disk-res) :length (:length disk-res)
             :total-bytes (:total-bytes disk-res) :eof? (:eof? disk-res) :bytes (:bytes disk-res)}
      req-id (assoc :req-id req-id))
    (cond-> {:type :artifact-blob-chunk-res :ok? false :error (or (:error disk-res) :not-found) :cid req-cid}
      (:total-bytes disk-res) (assoc :total-bytes (:total-bytes disk-res))
      req-id (assoc :req-id req-id))))

;; =============================================================================
;; Wave 26A: Pure Telemetry & /artifact/v1/* Shared Helpers
;; =============================================================================

(defn compute-counter-rate-deltas
  "Computes non-negative counter deltas between `prev-rates` (or `nil`) and `cur-rates`."
  [prev-rates cur-rates]
  (let [next-rates (into {} (map (fn [[k v]] [k (long0 v)])) cur-rates)
        deltas (into {} (map (fn [[k v]]
                               [k (if prev-rates
                                    (max 0 (- v (long0 (get prev-rates k))))
                                    0)]))
                     next-rates)]
    {:deltas deltas :next-rates next-rates}))

(defn next-monotonic-telemetry-seq
  "Computes next strictly monotonic telemetry pointer sequence above `prev-seq`, `prev-on-chain`, and epoch seconds."
  ([prev-seq now-ms] (next-monotonic-telemetry-seq prev-seq now-ms 0))
  ([prev-seq now-ms prev-on-chain]
   (max (inc (long0 prev-seq))
        (inc (long0 prev-on-chain))
        (quot (long0 now-ms) 1000))))

(defn build-node-telemetry-runtime-summary
  "Builds canonical runtime-summary telemetry map from sampled memory, event-loop lag, and snapshot metrics."
  [{:keys [rss-bytes heap-used-bytes heap-total-bytes heap-slope-bytes-per-min
           v8-heap-headroom-pct lag-samples rtm runtime]}]
  (let [cpu-ms (long0 (:snapshot-encode-cpu-ms rtm))
        wall-ms (long0 (:snapshot-encode-wall-ms rtm))
        ratio-eval (status-core/evaluate-cpu-wall-ratio cpu-ms wall-ms)]
    {:rss-bytes rss-bytes
     :heap-used-bytes heap-used-bytes
     :heap-total-bytes heap-total-bytes
     :heap-slope-bytes-per-min (Math/round (double (or heap-slope-bytes-per-min 0.0)))
     :v8-heap-headroom-pct v8-heap-headroom-pct
     :event-loop-lag-p99-ms (obs/p99-ms lag-samples)
     :event-loop-lag-max-ms (if (seq lag-samples) (double (apply max lag-samples)) 0.0)
     :last-snapshot-encode-ms (long0 (:last-snapshot-encode-ms rtm))
     :snapshot-encode-cpu-ms cpu-ms
     :snapshot-encode-wall-ms wall-ms
     :snapshot-encode-cpu-wall-ratio (:ratio ratio-eval)
     :cpu-throttle-suspected? (boolean (:cpu-throttle-suspected? ratio-eval))
     :runtime (or runtime "nodejs")}))

(defn record-telemetry-stall-step
  "Pure `[next-ledger transition?]` step recording a stall sample and detecting stall active-state transitions."
  [ledger {:keys [node-id now-ms head-epoch finalized-epoch max-frozen-ms]}]
  (let [prev-active? (some? (:active-stall-started-ms ledger))
        next-ledger (obs/record-stall-sample
                     ledger
                     {:node-id node-id
                      :now-ms now-ms
                      :head-epoch head-epoch
                      :finalized-epoch finalized-epoch
                      :max-frozen-ms (or max-frozen-ms obs/default-max-frozen-ms)})]
    [next-ledger (not= prev-active? (some? (:active-stall-started-ms next-ledger)))]))

(defn prepare-node-telemetry-publication
  "Builds canonical privacy-preserving node telemetry publication via `obs/prepare-telemetry-publication`."
  [{:keys [node-id version bundle-sha256 started-ms now-ms ledger head-epoch finalized-epoch
           runtime-summary service-counters defense-counters]}]
  (obs/prepare-telemetry-publication
   {:node-id node-id
    :version version
    :bundle-sha256 bundle-sha256
    :uptime-ms (max 0 (- (long now-ms) (long started-ms)))
    :restart-count (:restart-count ledger)
    :restart-causes (:restart-causes ledger)
    :downtime-events (obs/effective-downtime-events ledger now-ms)
    :daily-rollups (:daily-rollups ledger)
    :head-epoch head-epoch
    :finalized-epoch finalized-epoch
    :runtime-summary runtime-summary
    :service-counters service-counters
    :defense-counters defense-counters}))

(defn evaluate-artifact-blob-pre-enforcement
  "Evaluates pre-body enforcement and peer-pressure deferral for `POST /artifact/v1/blob`."
  [{:keys [method path metering-mode replicated? peer-auth-hdr]}]
  (let [defer? (boolean (and replicated? (not (str/blank? (str peer-auth-hdr)))))
        gate (if (and (= :enforce metering-mode) defer?)
               {:admitted? true :mode :enforce}
               (core-infra/evaluate-http-artifact-enforcement
                {:method method
                 :path path
                 :metering-mode metering-mode
                 :replicated? (boolean replicated?)
                 :peer-auth-verified? false}))]
    {:gate gate :defer-peer-pressure? defer?}))

(defn classify-blob-put-error-status
  "Maps `/artifact/v1/blob` write rejection keywords to canonical HTTP status codes."
  ([err-kw] (classify-blob-put-error-status err-kw nil))
  ([err-kw {:keys [default-status]}]
   (cond
     (= :payload-too-large err-kw) 413
     (= :self-path-owner-blob-rate-limited err-kw) 429
     (= :chunk-store-quota-exceeded err-kw) 507
     (contains? #{:not-in-allowlist :unauthorized-pointer-authority
                  :invalid-or-missing-dac :mtls-admission-denied
                  :insufficient-stake :invalid-blob-cid}
                err-kw) 403
     :else (or default-status 503))))

(defn evaluate-artifact-blob-post-auth
  "Evaluates peer HMAC replication auth or signed HTTP blob auth for `POST /artifact/v1/blob`."
  [{:keys [replicated? expected-hmac got-hmac pubkey default-sender sig-hex ts-str epoch-str cid now-ms server-epoch]}]
  (if replicated?
    (if (core-infra/verify-peer-artifact-hmac expected-hmac got-hmac)
      {:ok? true :sender (or pubkey default-sender)}
      {:ok? false
       :error :invalid-peer-artifact-auth
       :diagnose {:effect :diagnose
                  :type :diagnose
                  :reason :http-blob-auth-failed
                  :error :invalid-peer-artifact-auth}})
    (core-infra/verify-http-blob-auth
     {:pubkey pubkey :sig-hex sig-hex :ts-str ts-str :epoch-str epoch-str
      :cid cid :now-ms now-ms :server-epoch server-epoch})))

(defn build-artifact-gate-rejection
  "Builds canonical `{:status :headers :body :diagnose}` response descriptors for artifact gate rejections."
  [kind gate]
  (case kind
    :enforcement
    {:status (:status gate)
     :headers {}
     :body {"ok" false "error" (name (:error gate)) "mode" (name (:mode gate))}
     :diagnose (:diagnose gate)}
    :pressure
    {:status (:status gate)
     :headers {"Retry-After" (str (:retry-after-sec gate))}
     :body {"ok" false "error" (:error gate) "retry_after_ms" (:retry-after-ms gate)}
     :diagnose (:diagnose gate)}))

(defn build-pointer-get-response
  "Builds canonical `GET/HEAD /artifact/v1/pointer` response descriptor for found or missing pointers."
  [{:keys [ptr subnet path]}]
  (if-not ptr
    {:status 404
     :body-json {"ok" false "error" "pointer-not-found" "subnet" subnet "path" path}}
    {:status 200
     :headers (cond-> {"Content-Type" "application/edn; charset=utf-8"
                       "Cache-Control" "no-store"}
                (:pointer/target ptr) (assoc "X-Bitecho-Blob-Cid" (str (:pointer/target ptr))))
     :body-edn (pr-str {:ok true
                        :subnet (:pointer/subnet ptr)
                        :path (:pointer/path ptr)
                        :cid (:pointer/target ptr)
                        :seq (:pointer/seq ptr)
                        :authority (:pointer/authority ptr)
                        :pointer ptr})}))

(defn build-pointer-publish-response
  "Builds canonical `POST /artifact/v1/pointer` response descriptor handling accepted, idempotent, and rejected outcomes."
  [{:keys [ptr sub-res inst fallback-error]}]
  (let [accepted? (boolean (:applied? sub-res))
        sid (:subnet-id inst)
        existing (when inst
                   (or (get-in inst [:data :pointers [(str sid) (:pointer/path ptr)]])
                       (get-in inst [:data :pointers [(:pointer/subnet ptr) (:pointer/path ptr)]])
                       (get-in inst [:pointers [(str sid) (:pointer/path ptr)]])
                       (get-in inst [:pointers (:pointer/path ptr)])))
        idempotent? (boolean (and (not accepted?)
                                  existing
                                  (= (:pointer/target existing) (:pointer/target ptr))
                                  (>= (long0 (:pointer/seq existing))
                                      (long0 (:pointer/seq ptr)))))]
    (cond
      accepted?
      {:status 200
       :body {"ok" true "path" (:pointer/path ptr) "cid" (:pointer/target ptr)
              "seq" (:pointer/seq ptr) "authority" (:pointer/authority ptr)
              "tombstoned" (nil? (:pointer/target ptr))}}
      idempotent?
      {:status 200
       :body {"ok" true "idempotent" true "path" (:pointer/path ptr) "cid" (:pointer/target existing)
              "seq" (:pointer/seq existing) "authority" (:pointer/authority existing)
              "tombstoned" (nil? (:pointer/target existing))}}
      :else
      {:status 403
       :body {"ok" false "error" (name (or (:error sub-res) fallback-error :pointer-rejected))
              "path" (:pointer/path ptr) "seq" (:pointer/seq ptr)}})))

(defn build-artifact-list-payload
  "Builds canonical `/artifact/v1/list` JSON response map with sorted live pointers and tombstones."
  [inst {:keys [subnet-filter prefix include-legacy-tombstones?]}]
  (let [pfx (or prefix "")
        raw-ptrs (core-infra/authoritative-hosted-pointers inst)
        match? (fn [psub p]
                 (and (or (nil? subnet-filter) (= psub subnet-filter))
                      (or (str/blank? pfx) (str/starts-with? p pfx))))
        ptrs (->> raw-ptrs
                  (keep (fn [[k ptr]]
                          (let [psub (when (vector? k) (str (first k)))
                                p (if (vector? k) (str (second k)) (str k))]
                            (when (and (some? (:pointer/target ptr)) (match? psub p))
                              (cond-> {"path" p
                                       "subnet" (or (:pointer/subnet ptr) psub)
                                       "cid" (:pointer/target ptr)
                                       "seq" (:pointer/seq ptr)
                                       "leader_term" (:pointer/leader-term ptr)
                                       "authority" (:pointer/authority ptr)
                                       "sig" (:pointer/sig ptr)
                                       "timestamp" (:pointer/timestamp ptr)}
                                (:pointer/sig-alg ptr) (assoc "sig_alg" (name (:pointer/sig-alg ptr)))
                                (:pointer/mldsa65-pk ptr) (assoc "mldsa65_pk" (:pointer/mldsa65-pk ptr))
                                (:pointer/mldsa65-sig ptr) (assoc "mldsa65_sig" (:pointer/mldsa65-sig ptr))
                                (:pointer/mldsa65-pk-sig ptr) (assoc "mldsa65_pk_sig" (:pointer/mldsa65-pk-sig ptr)))))))
                  (sort-by #(get % "path"))
                  vec)
        ptr-tombs (keep (fn [[k ptr]]
                          (let [psub (when (vector? k) (str (first k)))
                                p (if (vector? k) (str (second k)) (str k))]
                            (when (and (nil? (:pointer/target ptr)) (match? psub p)) p)))
                        raw-ptrs)
        tombs (->> (if include-legacy-tombstones?
                     (concat (or (:tombstones inst) #{}) ptr-tombs)
                     ptr-tombs)
                   (map str)
                   distinct
                   (filter #(or (str/blank? pfx) (str/starts-with? % pfx)))
                   sort
                   vec)]
    {:ok true :count (count ptrs) :pointers ptrs :tombstones tombs}))

;; =============================================================================
;; Wave 27A: Pure /relay/v1/*, /directory/v1/* & /faucet/v1/* Shared Helpers
;; =============================================================================

(defn- parse-long-safe
  [v default-val]
  (if (nil? v)
    default-val
    (let [s (str/trim (str v))]
      (if (str/blank? s)
        default-val
        (try
          #?(:clj (Long/parseLong s)
             :cljs (let [n (js/parseInt s 10)]
                     (if (js/isNaN n) default-val (long n))))
          (catch #?(:clj Exception :cljs :default) _ default-val))))))

(defn- parse-long-strict
  [v]
  (when (some? v)
    (let [s (str/trim (str v))]
      (if (re-matches #"-?\d+" s)
        (parse-long-safe s :invalid)
        :invalid))))

(defn- first-present-key
  [body-json query-params header-fn ks hdr-name]
  (let [b-hit (some (fn [k] (when (and (map? body-json) (contains? body-json k))
                              [:found (get body-json k)])) ks)]
    (if b-hit
      (second b-hit)
      (let [q-hit (some (fn [k] (when (and (map? query-params) (contains? query-params k))
                                  [:found (get query-params k)])) ks)]
        (if q-hit
          (second q-hit)
          (when (and header-fn hdr-name) (header-fn hdr-name)))))))

(defn classify-relay-send-error-status
  "Maps `/relay/v1/send` reducer rejection keywords to canonical HTTP status codes."
  [err-kw]
  (case err-kw
    (:payload-too-large :lobby-payload-too-large) 413
    :insufficient-balance-at-relay 402
    :unsolicited-p2p-rate-limited 429
    (:invalid-signature
     :subnet-speak-denied
     :cleartext-rejected-on-encrypted-subnet
     :encrypted-broadcast-epoch-revoked) 403
    400))

(defn build-relay-rpc-dispatch-opts
  "Builds canonical options map for `transport-rpc/try-dispatch-relay-rpc-envelope`."
  [cfg async?]
  (cond-> {:async? (boolean async?)
           :envelope-v2-read? (if (contains? cfg :envelope-v2-read?)
                                (boolean (:envelope-v2-read? cfg))
                                true)}
    (:network-uri cfg) (assoc :net-uri (:network-uri cfg))))

(defn build-relay-rpc-inline-response
  "Builds canonical `{:status :body}` response descriptor for inline `/relay/v1/send` RPC responses."
  [rpc-out]
  (let [rpc-res (:rpc-res rpc-out)]
    {:status (int (:status rpc-out))
     :body (cond-> {"ok" (boolean (:ok? rpc-res))
                    "req_id" (:req-id rpc-res)
                    "rpc_res_hex" (:rpc-res-hex rpc-out)}
             (:error rpc-res) (assoc "error" (name (:error rpc-res))))}))

(defn- parse-relay-pop-inputs
  [body-json query-params hdr]
  (let [pubkey (or (get body-json "pubkey") (get query-params "pubkey") (hdr "x-bitecho-pubkey"))
        raw-poll-epoch (first-present-key body-json query-params hdr ["poll_epoch" "poll-epoch"] "x-bitecho-poll-epoch")
        ts-ms (parse-long-safe
               (or (get body-json "timestamp_ms") (get body-json "timestamp-ms")
                   (get body-json "ts") (hdr "x-bitecho-timestamp-ms")) 0)
        nonce (or (get body-json "nonce") (hdr "x-bitecho-nonce"))
        sig (or (get body-json "signature") (get body-json "sig") (hdr "x-bitecho-signature"))
        query-pop? (boolean (and (map? query-params)
                                 (some #(contains? query-params %)
                                       ["signature" "sig" "nonce" "timestamp_ms" "timestamp-ms" "ts" "poll_epoch" "poll-epoch"])))]
    {:pubkey pubkey
     :raw-poll-epoch raw-poll-epoch
     :timestamp-ms ts-ms
     :nonce nonce
     :signature sig
     :missing-query-pop? (boolean (and query-pop? (or (str/blank? (str sig))
                                                      (str/blank? (str nonce))
                                                      (and (zero? ts-ms) (nil? raw-poll-epoch)))))}))

(defn parse-relay-poll-inputs
  "Pure cross-platform parser for `/relay/v1/poll` body, query params, and HTTP headers."
  [{:keys [body-json query-params header-fn]}]
  (let [hdr (or header-fn (constantly nil))
        pop (parse-relay-pop-inputs body-json query-params hdr)
        since-seq (parse-long-safe (first-present-key body-json query-params hdr ["since_seq" "since-seq"] "x-bitecho-since-seq") 0)
        since-bseq (parse-long-safe (first-present-key body-json query-params hdr ["since_broadcast_seq" "since-broadcast-seq"] "x-bitecho-since-broadcast-seq") 0)
        raw-wait (first-present-key body-json query-params hdr ["wait_ms" "wait-ms" "timeout_ms" "timeout-ms"] "x-bitecho-wait-ms")
        parsed-wait (parse-long-strict raw-wait)
        raw-subs (or (get body-json "subnets") (get query-params "subnets") (hdr "x-bitecho-subnets"))
        subs (let [v (cond
                       (coll? raw-subs) (vec (remove str/blank? (map (comp str/trim str) raw-subs)))
                       (non-blank-str? raw-subs) (vec (remove str/blank? (map str/trim (str/split raw-subs #","))))
                       :else nil)]
               (when (seq v) v))]
    (assoc pop
           :since-seq since-seq
           :since-broadcast-seq since-bseq
           :subnets subs
           :sub-filter-set (when (seq subs) (set subs))
           :parsed-wait parsed-wait
           :invalid-wait? (or (= parsed-wait :invalid)
                              (and (number? parsed-wait) (or (neg? parsed-wait) (> parsed-wait 25000))))
           :wait-ms-clamped (min 25000 (max 0 (parse-long-safe raw-wait 0))))))

(defn build-relay-poll-wakeup-response
  "Builds canonical `/relay/v1/poll` JSON response map after a long-poll waiter wakes or times out."
  [relay-st {:keys [norm-pk since-seq since-bseq sub-filter-set now-ms]}]
  (let [cutoff (- (long now-ms) (long (get relay-st :ttl-ms 86400000)))
        max-inbox-seq (long (get-in relay-st [:inbox-seqs norm-pk] 0))
        eff-since-seq (if (> (long since-seq) max-inbox-seq) 0 (long since-seq))
        raw-inbox (get-in relay-st [:inboxes norm-pk] [])
        fresh-m (if (empty? raw-inbox)
                  []
                  (filterv #(and (> (long (:relay-seq %)) eff-since-seq)
                                 (>= (long (:received-at % 0)) cutoff))
                           raw-inbox))
        bcast-sel (relay/select-poll-broadcasts relay-st since-bseq now-ms sub-filter-set)]
    {"ok" true
     "pubkey" norm-pk
     "relay_id" (str (or (:relay-id relay-st) "relay-default"))
     "messages" fresh-m
     "broadcasts" (:filtered-bcasts bcast-sel)
     "last_broadcast_seq" (:last-broadcast-seq bcast-sel)
     "min_available_broadcast_seq" (:min-available-broadcast-seq bcast-sel)}))

(defn parse-relay-ack-inputs
  "Pure cross-platform parser for `/relay/v1/ack` body, query params, and HTTP headers."
  [{:keys [body-json query-params header-fn]}]
  (let [hdr (or header-fn (constantly nil))]
    (assoc (parse-relay-pop-inputs body-json query-params hdr)
           :ack-seq (parse-long-safe (first-present-key body-json query-params hdr ["ack_seq" "ack-seq" "up_to_seq" "up-to-seq"] "x-bitecho-ack-seq") 0)
           :ack-broadcast-seq (parse-long-safe (first-present-key body-json query-params hdr ["ack_broadcast_seq" "ack-broadcast-seq"] "x-bitecho-ack-broadcast-seq") 0))))

(defn parse-relay-chain-state-inputs
  "Pure cross-platform parser for `/relay/v1/chain-state` body, query params, and HTTP headers."
  [{:keys [body-json query-params header-fn]}]
  (let [hdr (or header-fn (constantly nil))
        ep-raw (or (get body-json "epoch") (get query-params "epoch"))]
    {:pubkey (or (get body-json "pubkey") (get query-params "pubkey") (hdr "x-bitecho-pubkey"))
     :nonce (or (get body-json "nonce") (get query-params "nonce"))
     :op (or (get body-json "op") (get query-params "op"))
     :signer (or (get body-json "signer") (get query-params "signer") (hdr "x-bitecho-signer"))
     :sig (or (get body-json "sig") (get body-json "signature") (get query-params "sig") (hdr "x-bitecho-signature"))
     :epoch (when (some? ep-raw) (parse-long-safe ep-raw 0))
     :local-only? (contains? #{"true" "1"}
                             (str/lower-case (str (or (get body-json "local_only")
                                                      (get body-json "local-only")
                                                      (get query-params "local_only")
                                                      (get query-params "local-only")
                                                      ""))))}))

(defn parse-directory-route
  "Parses `/directory/v1/<net-uri>/<path...>` or `/directory/v1/<nickname>` into `{:net-uri :dir-path}`."
  [clean-path default-net-uri]
  (let [subpath (subs clean-path (count "/directory/v1/"))
        segs (remove str/blank? (str/split subpath #"/"))
        [raw-net dir-path] (if (>= (count segs) 2)
                             [(first segs) (str/join "/" (rest segs))]
                             [(or default-net-uri "bitecho.org") (first segs)])]
    {:net-uri (str/lower-case (str/trim (str raw-net)))
     :dir-path dir-path}))

(defn build-directory-signed-blob-and-pointer
  "Countersigns a validated directory PoP, constructs its descriptor blob, and signs its record pointer."
  [{:keys [rt inst net-uri ptr-path pop-map current-epoch now-ms fressian? encode-json-bytes-fn]}]
  (let [sid (or (get-in inst [:policy :subnet/id]) net-uri)
        prev-seq (long0 (get-in inst [:data :pointers [sid ptr-path] :pointer/seq]))
        resolved-auth (core-infra/resolve-directory-authority rt)
        kp (when-not resolved-auth (crypto/generate-keypair (str "dir-authority-" sid)))
        auth-priv (or (:auth-priv resolved-auth) (:private kp))
        auth-pub (or (:auth-pub resolved-auth) (basalt/bytes->hex (:public kp)))
        cs (hub-identity/countersign-directory-pop auth-priv auth-pub pop-map current-epoch)]
    (if-not (:ok? cs)
      {:ok? false :error :invalid-directory-pop}
      (let [desc-wire (:wire-map cs)
            out-bytes (if fressian?
                        (fressian/encode-wire (:descriptor cs))
                        (encode-json-bytes-fn desc-wire))
            media-type (if fressian? "application/fressian" "application/json")
            blob (data/make-blob out-bytes media-type)
            pop-tuple ["bitecho-pointer-pop-v1"
                       (str/lower-case auth-pub)
                       (str sid)
                       ptr-path
                       (:blob/cid blob)
                       (str/lower-case auth-pub)
                       ""]
            pop-sig-raw (crypto/sign-canonical auth-priv pop-tuple)
            pop-sig (if (string? pop-sig-raw) pop-sig-raw (basalt/bytes->hex pop-sig-raw))
            ptr-res (rc/sign-record-pointer
                     auth-priv
                     {:pointer/subnet sid
                      :pointer/path ptr-path
                      :pointer/authority auth-pub
                      :pointer/seq (inc prev-seq)
                      :pointer/leader-term 1
                      :pointer/target (:blob/cid blob)
                      :pointer/proof {:proof/type :pop
                                      :agent-pubkey auth-pub
                                      :pop-sig pop-sig}
                      :pointer/timestamp now-ms})]
        {:ok? true
         :auth-pub auth-pub
         :blob blob
         :desc-wire desc-wire
         :pubkey (map-get pop-map "pubkey" :pubkey)
         :ptr-res ptr-res
         :pointer (when (:ok? ptr-res) (assoc (:pointer ptr-res) :pointer/timestamp now-ms))}))))

(defn normalize-faucet-attestation
  "Normalizes WebAuthn/hardware attestation JSON map for `/faucet/v1/{claim,spend-dac}`."
  [raw-att]
  (when (map? raw-att)
    {:attestation-object-hex (or (get raw-att "attestation_object_hex")
                                 (get raw-att "attestation-object-hex")
                                 (get raw-att "attestationObject"))
     :client-data-hash-hex (or (get raw-att "client_data_hash_hex")
                               (get raw-att "client-data-hash-hex")
                               (get raw-att "clientDataHash"))
     :hw-pubkey (or (get raw-att "hw_pubkey") (get raw-att "hw-pubkey"))
     :assertion-sig (or (get raw-att "assertion_sig") (get raw-att "assertion-sig"))
     :claimant-pop-sig (or (get raw-att "claimant_pop_sig") (get raw-att "claimant-pop-sig"))
     :cred-hash-bound? (boolean (or (get raw-att "cred_hash_bound?") (get raw-att "cred-hash-bound?")))}))

(defn build-faucet-claim-req
  "Builds fail-closed `/faucet/v1/claim` request map (always forces `:authenticator-verified? false`)."
  [body-json {:keys [default-net-uri epoch]}]
  (let [voucher-comm (or (get body-json "voucher_commitment") (get body-json "voucher-commitment"))
        attestation (normalize-faucet-attestation (get body-json "attestation"))]
    (cond-> {:nonce (get body-json "nonce")
             :credential-id-hash (or (get body-json "credential_id_hash") (get body-json "credential_hash"))
             :claimant-pubkey (or (get body-json "claimant_pubkey") (get body-json "pubkey"))
             :network-uri (or (get body-json "network_uri") default-net-uri "devnet.bitecho.org")
             :authenticator-verified? false}
      (integer? epoch) (assoc :epoch (long epoch))
      voucher-comm (assoc :voucher-commitment voucher-comm)
      attestation (assoc :attestation attestation))))

(defn build-faucet-claim-response
  "Builds canonical `{:status :body}` response descriptor for `/faucet/v1/claim`."
  [claim-res]
  (if-not (:ok? claim-res)
    {:status 400
     :body {"ok" false "error" (name (or (:error claim-res) :faucet-claim-rejected)) "reason" (:reason claim-res)}}
    {:status 200
     :body (cond-> {"ok" true
                    "mode" (name (or (:mode claim-res) :direct))
                    "nullifier_path" (:nullifier-path claim-res)
                    "nullifier_cid" (:nullifier-cid claim-res)
                    "hardware_nullifier" (:hardware-nullifier claim-res)}
             (:blinded-voucher claim-res) (assoc "blinded_voucher" (:blinded-voucher claim-res))
             (:transfer-intent claim-res) (assoc "transfer_intent" (:transfer-intent claim-res))
             (:receipt-path claim-res) (assoc "receipt_path" (:receipt-path claim-res))
             (:receipt-cid claim-res) (assoc "receipt_cid" (:receipt-cid claim-res))
             (:signed-transfer claim-res) (assoc "signed_transfer" (:signed-transfer claim-res)))}))

(defn build-faucet-spend-dac-req
  "Builds canonical `/faucet/v1/spend-dac` request map."
  [body-json {:keys [default-net-uri epoch]}]
  (let [attestation (normalize-faucet-attestation (get body-json "attestation"))]
    (cond-> {:nonce (get body-json "nonce")
             :network-uri (or (get body-json "network_uri") default-net-uri "devnet.bitecho.org")
             :holder-pubkey (or (get body-json "holder_pubkey") (get body-json "holder"))
             :holder-pop-sig (or (get body-json "holder_pop_sig") (get body-json "pop_sig"))
             :epoch (long0 epoch)}
      (get body-json "invite_code") (assoc :invite-code (get body-json "invite_code"))
      (get body-json "credential_id_hash") (assoc :credential-id-hash (get body-json "credential_id_hash"))
      (some? (get body-json "cap")) (assoc :cap (get body-json "cap"))
      (some? (get body-json "max_per_epoch_bps")) (assoc :max-per-epoch-bps (get body-json "max_per_epoch_bps"))
      (some? (get body-json "ttl_epochs")) (assoc :ttl-epochs (get body-json "ttl_epochs"))
      attestation (assoc :attestation attestation))))

(defn build-faucet-spend-dac-response
  "Builds canonical `{:status :body}` response descriptor for `/faucet/v1/spend-dac`."
  ([sd-res] (build-faucet-spend-dac-response sd-res nil))
  ([sd-res {:keys [fwd-targets]}]
   (if-not (:ok? sd-res)
     {:status (if (= :faucet-spend-dac-disabled (:error sd-res)) 403 400)
      :body {"ok" false "error" (name (or (:error sd-res) :faucet-spend-dac-rejected)) "reason" (:reason sd-res)}}
     {:status 200
      :body (cond-> {"ok" true
                     "dac_id" (:dac-id sd-res)
                     "vault_id" (:vault-id sd-res)
                     "issuer" (:issuer sd-res)
                     "holder" (:holder sd-res)
                     "cap" (:cap sd-res)
                     "max_per_epoch_bps" (:max-per-epoch-bps sd-res)
                     "issued_epoch" (:issued-epoch sd-res)
                     "expires_epoch" (:expires-epoch sd-res)
                     "auth_mode" (name (or (:auth-mode sd-res) :invite))
                     "vault_spend_dac_issue_payload" (:vault-spend-dac-issue-payload sd-res)
                     "signed_spend_dac" (:signed-spend-dac sd-res)}
              (some? fwd-targets) (assoc "validator_forward_targets" fwd-targets)
              (:nullifier-path sd-res) (assoc "nullifier_path" (:nullifier-path sd-res)
                                              "nullifier_cid" (:nullifier-cid sd-res)
                                              "hardware_nullifier" (:hardware-nullifier sd-res)))})))

;; =============================================================================
;; 11. Wave 28A: /dist/*, RPC Context, Legacy-HTTP Sunset & Web Route Planners
;; =============================================================================

(defn parse-dist-request
  "Pure parser for `/dist/*` (inline/separate `?cid=`, `If-Match`, `.sha256`). Nil on invalid/blank."
  [{:keys [raw-path query-str if-match]}]
  (let [[path-only inline-query] (str/split (or raw-path "") #"\?" 2)
        subpath (core-infra/sanitize-web-subpath path-only)
        rel-path (cond (nil? subpath) nil
                       (str/starts-with? subpath "dist/") (subs subpath 5)
                       (= subpath "dist") ""
                       :else subpath)]
    (when (and rel-path (not (str/blank? rel-path)))
      (let [eff-query (or query-str inline-query)
            qcid (some-> (get (core-infra/parse-query-params eff-query) "cid") str str/trim)
            im-cid (when (non-blank-str? if-match)
                     (-> if-match str/trim (str/replace #"^\"|\"$" "") str/lower-case))
            pinned-cid (or (when (and qcid (core-infra/valid-cid? qcid)) (core-infra/normalize-cid qcid))
                           (when (and im-cid (core-infra/valid-cid? im-cid)) (core-infra/normalize-cid im-cid)))
            sha-req? (str/ends-with? rel-path ".sha256")
            target-name (if sha-req? (subs rel-path 0 (- (count rel-path) 7)) rel-path)
            slash-idx (str/last-index-of target-name "/")]
        {:rel-path rel-path :sha-req? sha-req? :target-name target-name
         :dist-path (str "dist/" rel-path) :base-dist-path (str "dist/" target-name)
         :base-file-name (if slash-idx (subs target-name (inc slash-idx)) target-name)
         :pinned-cid pinned-cid :query-str eff-query}))))

(defn decide-dist-response
  "Pure 5-branch priority planner for `/dist/*`: hard-404 on denied -> explicit/synthesized `.sha256` ->
   pinned CID -> active pointer -> `:disk-fallback`."
  [{:keys [parsed direct-res base-res pinned-res]}]
  (let [{:keys [sha-req? dist-path base-file-name pinned-cid]} parsed]
    (cond
      (or (:denied? direct-res) (:denied? base-res) (:denied? pinned-res)) {:action :not-found}
      (and sha-req? (:ok? direct-res)) {:action :serve-blob :resolved direct-res}
      (and sha-req? (:ok? base-res))
      (let [cid (get-in base-res [:blob :blob/cid])
            ptr (:pointer base-res)
            ptr-pk (or (:pointer/authority ptr) (:pointer/authority-pubkey ptr))
            body (str cid "  " base-file-name "\n")]
        {:action :serve-sha256 :cid cid :body body
         :headers (cond-> {"Content-Type" "text/plain; charset=utf-8"
                           "Content-Length" (str (count body))
                           "ETag" (str "\"" cid "\"")
                           "X-Checksum-SHA256" (or cid "")}
                    cid (assoc "X-Bitecho-Blob-Cid" cid)
                    ptr-pk (assoc "X-Bitecho-Pointer-Pubkey" ptr-pk)
                    (:pointer/seq ptr) (assoc "X-Bitecho-Pointer-Seq" (str (:pointer/seq ptr)))
                    (:pointer/sig ptr) (assoc "X-Bitecho-Pointer-Signature" (:pointer/sig ptr)))})
      (and (not sha-req?) (:ok? pinned-res))
      (let [active-ptr (:pointer direct-res)
            eff-ptr (if (and active-ptr (= (:pointer/target active-ptr) pinned-cid))
                      active-ptr
                      {:pointer/path dist-path})]
        {:action :serve-blob :resolved (assoc pinned-res :pointer eff-ptr)})
      (and (not sha-req?) (:ok? direct-res)) {:action :serve-blob :resolved direct-res}
      :else {:action :disk-fallback})))

(defn resolve-directory-lookup-candidates
  "Resolves `{:net-uri :path :candidates}` for RPC directory lookup."
  [{:keys [name domain nickname default-domain]}]
  (let [raw (or nickname name)
        d0 (or default-domain "bitecho.org")
        [net p] (if (and (string? raw) (str/includes? raw "/"))
                  (let [[d seg] (str/split raw #"/" 2)] [(or domain d d0) seg])
                  [(or domain d0) raw])]
    {:net-uri net :path p
     :candidates (when (non-blank-str? p)
                   [(str "dir/" net "/" p) (str "dir/" p) (str "directory/" p ".json")])}))

(defn rpc-pointer-get
  "Pure RPC `pointer/get` lookup against subnet instance `inst`."
  [{:keys [subnet-id subnet_id path]} inst sid-default]
  (let [sid (or subnet-id subnet_id sid-default)]
    (if-let [ptr (core-infra/lookup-hosted-pointer inst sid path)]
      {:ok? true :data {:subnet_id sid :path path :pointer ptr}}
      {:ok? false :error :not-found})))

(defn rpc-pointer-list
  "Pure RPC `pointer/list` prefix scan against subnet instance `inst`."
  [{:keys [subnet-id subnet_id prefix]} inst sid-default]
  (let [sid (or subnet-id subnet_id sid-default)]
    {:ok? true
     :data {:subnet_id sid
            :pointers (into []
                            (keep (fn [[[s p] ptr]]
                                    (when (and (= s sid) (or (nil? prefix) (str/starts-with? (str p) (str prefix))))
                                      {:path p :pointer_seq (:pointer/seq ptr) :pointer_target (:pointer/target ptr)})))
                            (get-in inst [:data :pointers] {}))}}))

(defn rpc-capability-invoke
  "Pure RPC `capability/invoke` pointer lookup against subnet instance `inst`."
  [{:keys [capability-id capability_id subnet-id subnet_id]} inst sid-default]
  (let [cap-id (or capability-id capability_id)
        sid (or subnet-id subnet_id sid-default)]
    (if (or (nil? cap-id) (str/blank? (str cap-id)))
      {:ok? false :error :missing-capability-id}
      (if-let [ptr (get-in inst [:data :pointers [sid (str "capabilities/" cap-id)]])]
        {:ok? true :data {:capability_id cap-id :subnet_id sid :pointer ptr}}
        {:ok? false :error :capability-not-found}))))

(defn build-rpc-relay-event
  "Builds canonical relay reducer event for `:relay-send`, `:relay-poll`, and `:relay-ack`."
  [op p {:keys [current-epoch now-ms]}]
  (case op
    :relay-send (if-not (map? (:envelope p))
                  {:ok? false :error :relay-unavailable}
                  {:ok? true :event (cond-> {:type :relay-submit :envelope (:envelope p) :now-ms now-ms}
                                      (integer? current-epoch) (assoc :current-epoch current-epoch))})
    :relay-poll {:ok? true :event (assoc p :type :relay-poll
                                         :subnet-id (or (:subnet-id p) (:subnet_id p))
                                         :since-seq (long (or (:since-seq p) (:since_seq p) 0))
                                         :now-ms now-ms)}
    :relay-ack (let [up (long (or (:up-to-seq p) (:up_to_seq p) (:ack-seq p) (:ack_seq p) 0))
                     raw-ep (or (:poll-epoch p) (:poll_epoch p))]
                 {:ok? true :ack-seq up
                  :event (cond-> (assoc p :type :relay-ack :ack-seq up :up-to-seq up :now-ms now-ms)
                           (integer? current-epoch) (assoc :current-epoch current-epoch)
                           (some? raw-ep) (assoc :poll-epoch raw-ep))})
    {:ok? false :error :unsupported-relay-op}))

(defn resolve-or-init-hmac-salt!
  "Resolves configured or atom-cached `:datalog-hmac-salt`, generating 16 random bytes on first call."
  [config state-atom]
  (or (:hmac-salt config)
      (:datalog-hmac-salt @state-atom)
      (let [fresh (basalt/bytes->hex (crypto/random-bytes 16))]
        (swap! state-atom update :datalog-hmac-salt #(or % fresh))
        (:datalog-hmac-salt @state-atom))))

(defn prepare-rpc-directory-register
  "Validates RPC directory register request and builds signed fressian blob + record pointer."
  [{:keys [rt inst pop domain rotation-record current-epoch now-ms resolve-existing-fn]}]
  (let [net-uri (str/lower-case (str/trim (str (or domain (when (map? pop) (map-get pop "domain" :domain))
                                                   (get-in rt [:config :domain]) "bitecho.org"))))
        raw-p (when (map? pop) (map-get pop "nickname" :nickname))
        norm-p (when (and (string? raw-p) (hub-identity/valid-directory-path? raw-p))
                 (hub-identity/normalize-directory-path raw-p))
        ptr-path (when norm-p (str "dir/" net-uri "/" norm-p))
        existing (when (and ptr-path resolve-existing-fn) (resolve-existing-fn [ptr-path (str "dir/" norm-p)]))
        val-res (hub-identity/validate-directory-register-request
                 {:net-uri net-uri :dir-path norm-p :pop pop :existing-descriptor existing
                  :rotation-record rotation-record :current-epoch current-epoch})]
    (if-not (:ok? val-res)
      {:ok? false :error (or (:error val-res) :invalid-directory-pop)}
      (let [built (build-directory-signed-blob-and-pointer
                   {:rt rt :inst inst :net-uri net-uri :ptr-path ptr-path
                    :pop-map pop :current-epoch current-epoch :now-ms now-ms :fressian? true})]
        (if-not (:ok? built)
          built
          (assoc built :net-uri net-uri :uri (str net-uri "/" norm-p) :ptr-path ptr-path :nickname norm-p))))))

(defn verify-http-read-auth-with-nonce!
  "Cross-platform epoch-aware `verify-http-read-auth` + atomic replay-nonce gate."
  [{:keys [header-fn method clean-path subnet-id now-ms server-epoch nonce-atom on-diagnose-fn record-nonce-diag-fn]}]
  (let [hdr (or header-fn (constantly nil))
        raw (core-infra/verify-http-read-auth
             {:pubkey (hdr "x-bitecho-pubkey") :sig-hex (hdr "x-bitecho-read-sig")
              :ts-str (hdr "x-bitecho-read-ts") :epoch-str (hdr "x-bitecho-read-epoch")
              :nonce (hdr "x-bitecho-read-nonce") :method method :path clean-path
              :subnet subnet-id :now-ms now-ms :server-epoch server-epoch})]
    (if-not (:ok? raw)
      raw
      (do
        (when (and (:legacy-wallclock? raw) (:diagnose raw) on-diagnose-fn)
          (on-diagnose-fn (:diagnose raw)))
        (if-not nonce-atom
          raw
          (let [nr (step-atom-pair!
                    nonce-atom
                    (fn [st]
                      (let [r (core-infra/check-and-record-http-read-nonce
                               (:http-read-nonces st)
                               {:reader (:reader raw) :nonce (:nonce raw) :auth-version (:auth-version raw)
                                :epoch (:epoch raw) :ts-ms (:ts-ms raw) :server-epoch server-epoch :now-ms now-ms})
                            st' (assoc st :http-read-nonces (:nonces r))]
                        [(if (and (not (:ok? r)) record-nonce-diag-fn) (record-nonce-diag-fn st' r) st') r])))]
            (if (:ok? nr)
              raw
              (do
                (when (and (:diagnose nr) on-diagnose-fn) (on-diagnose-fn (:diagnose nr)))
                {:ok? false :error (:error nr) :diagnose (:diagnose nr)}))))))))

(defn http-status-text
  "Canonical plain-text body for 403/503/404 web responses."
  [status]
  (case (int (or status 404))
    403 "Forbidden\n"
    503 "Service Unavailable\n"
    "Not Found\n"))

(defn build-sandbox-frame-response
  "Canonical `/sandbox-frame` response descriptor (strict GET/HEAD `200`, else `405`)."
  [method]
  (let [m (str/upper-case (name method))]
    (if-not (or (= m "GET") (= m "HEAD"))
      {:status 405 :headers {"Allow" "GET, HEAD" "Content-Type" "text/plain; charset=utf-8"} :body "Method Not Allowed\n"}
      {:status 200 :headers artifact-browser/sandbox-frame-headers
       :body (when (not= m "HEAD") artifact-browser/sandbox-frame-html)})))

(def ^:private app-alias-paths
  #{"/onboard" "/onboard/" "/onboarding" "/onboarding/" "/chat" "/chat/"})

(defn build-app-redirect-response
  "Canonical `/app` (301) and `/onboard`/`/onboarding`/`/chat` (302) redirect descriptor preserving `?query`."
  [raw-path query-str]
  (let [loc (if (non-blank-str? query-str) (str "/app/?" query-str) "/app/")]
    (cond
      (= raw-path "/app")
      {:status 301 :headers {"Location" loc "Cache-Control" "public, max-age=86400" "Content-Type" "text/plain; charset=utf-8"}
       :body (str "Moved Permanently: " loc "\n")}
      (contains? app-alias-paths raw-path)
      {:status 302 :headers {"Location" loc "Cache-Control" "public, max-age=300" "Content-Type" "text/plain; charset=utf-8"}
       :body (str "Found: " loc "\n")})))

(defn resolve-incident-request
  "Validates `/incidents/*` and `/infra/incidents/*` paths, resolves pointer target CID and Content-Type."
  [clean-path sub]
  (let [prefix (if (str/starts-with? clean-path "/infra/incidents/") "/infra/incidents/" "/incidents/")
        fname (subs clean-path (count prefix))]
    (if (or (str/blank? fname) (str/includes? fname "..") (str/includes? fname "/") (str/includes? fname "\\"))
      {:ok? false :status 400 :body "Invalid incident path"}
      (let [ptr-path (str "incidents/" fname)
            ptrs (get-in sub [:data :pointers])
            ptr (or (get ptrs [(str (:subnet-id sub)) ptr-path])
                    (get ptrs ["bitecho.org/infra" ptr-path])
                    (some (fn [[[_ p] v]] (when (= p ptr-path) v)) ptrs))
            ct (cond (str/ends-with? fname ".md") "text/markdown; charset=utf-8"
                     (str/ends-with? fname ".edn") "application/edn; charset=utf-8"
                     (str/ends-with? fname ".json") "application/json; charset=utf-8"
                     :else "text/plain; charset=utf-8")]
        (if-let [cid (:pointer/target ptr)]
          {:ok? true :cid cid :content-type ct}
          {:ok? false :status 404 :body "Not Found"})))))

(defn check-legacy-http-sunset
  "Evaluates `transport-rpc/legacy-http-route-allowed?` from unified runtime/config/env inputs."
  [clean-path {:keys [rt env-enforced? env-epoch current-epoch]}]
  (transport-rpc/legacy-http-route-allowed?
   clean-path
   {:paid-reads-enabled? (boolean (or (:paid-reads-enabled? rt) (get-in rt [:config :paid-reads-enabled?])))
    :legacy-http-sunset-enforced? (boolean (or (:legacy-http-sunset-enforced? rt)
                                               (get-in rt [:config :legacy-http-sunset-enforced?])
                                               env-enforced?))
    :legacy-http-sunset-epoch (or (:legacy-http-sunset-epoch rt) (get-in rt [:config :legacy-http-sunset-epoch]) env-epoch)
    :current-epoch current-epoch}))

;; =============================================================================
;; 12. Wave 29A: /artifact/v1/*, /directory/v1/*, Chain-State & Quorum Planners
;; =============================================================================

(defn parse-artifact-blob-payload
  "Parses `/artifact/v1/blob` POST body (JSON wrapper or raw bytes) via `core-infra/normalize-artifact-blob`."
  [{:keys [body-bytes content-type header-cid parse-json-fn empty-bytes]}]
  (let [ct (str (or content-type ""))
        has-bytes? (and body-bytes (pos? (fressian/count-bytes body-bytes)))
        looks-json? (and has-bytes? (or (str/includes? (str/lower-case ct) "application/json")
                                        (= 0x7B (bit-and 0xff (aget #?(:clj ^bytes body-bytes :cljs body-bytes) 0)))))
        parsed-json (when (and looks-json? parse-json-fn)
                      (try (let [m (parse-json-fn body-bytes)]
                             (when (and (map? m) (some #(contains? m %) ["bytes_hex" "bytes-hex" "data" "bytes" "blob"]))
                               (or (get m "blob") m)))
                           (catch #?(:clj Exception :cljs :default) _ nil)))]
    (if parsed-json
      (core-infra/normalize-artifact-blob parsed-json)
      (core-infra/normalize-artifact-blob {:bytes (or body-bytes empty-bytes)
                                           :media-type (if (str/blank? ct) "application/octet-stream" ct)
                                           :cid header-cid}))))

(defn parse-artifact-pointer-payload
  "Parses `/artifact/v1/pointer` POST body (JSON -> EDN -> Fressian) into normalized pointer map or nil."
  [{:keys [body-bytes body-str parse-json-fn]}]
  (let [try-or (fn [f] (try (f) (catch #?(:clj Exception :cljs :default) _ nil)))
        parsed (or (when (and body-str parse-json-fn) (try-or #(parse-json-fn body-str)))
                   (when body-str (try-or #(edn/read-string body-str)))
                   (when (and body-bytes (pos? (fressian/count-bytes body-bytes))) (try-or #(fressian/decode-wire body-bytes))))
        raw-ptr (when (map? parsed) (or (get parsed "pointer") (:pointer parsed) parsed))]
    (core-infra/normalize-artifact-pointer raw-ptr)))

(defn resolve-anchor-prev-target
  "Returns prior `:pointer/target` CID if `ptr` updates an `anchor/*` (or optional `witness/*`) pointer to a new CID."
  [inst ptr include-witness?]
  (let [pstr (str (:pointer/path ptr))]
    (when (or (str/starts-with? pstr "anchor/") (and include-witness? (str/starts-with? pstr "witness/")))
      (let [sid (or (:subnet-id inst) (:pointer/subnet ptr))
            prev-target (:pointer/target (or (get-in inst [:data :pointers [(str sid) (:pointer/path ptr)]])
                                             (get-in inst [:data :pointers [(:pointer/subnet ptr) (:pointer/path ptr)]])))]
        (when (and (string? prev-target) (not= prev-target (:pointer/target ptr))) prev-target)))))

(defn evaluate-chunk-store-quota
  "Resolves effective `:max-chunk-store-bytes` from config maps and runs `chunk-const/evaluate-chunk-quota`."
  [{:keys [committed-bytes staged-unhashed-bytes incoming-bytes config rt-config]}]
  (chunk-const/evaluate-chunk-quota
   {:committed-bytes (long0 committed-bytes)
    :staged-unhashed-bytes (long0 staged-unhashed-bytes)
    :incoming-bytes (long0 incoming-bytes)
    :max-quota-bytes (or (get-in config [:http :max-chunk-store-bytes]) (:max-chunk-store-bytes config)
                         (get-in rt-config [:http :max-chunk-store-bytes]) (:max-chunk-store-bytes rt-config)
                         chunk-const/default-infra-chunk-quota-bytes)}))

(defn plan-artifact-blob-post-gates
  "Evaluates post-auth enforcement, deferred peer pressure, staged-atom presence, chunk quota,
   and blob auth for `POST /artifact/v1/blob`. Returns `{:ok? true ...}` or structured rejection."
  [{:keys [method path metering-mode replicated? defer-peer-pressure? pressure-fn staged-missing? quota-res auth-res]}]
  (let [peer-auth-ok? (and replicated? (true? (:ok? auth-res)))
        post-enf (core-infra/evaluate-http-artifact-enforcement
                  {:method method :path path :metering-mode metering-mode :replicated? replicated? :peer-auth-verified? peer-auth-ok?})
        post-p (if defer-peer-pressure? (pressure-fn peer-auth-ok?) {:admitted? true})
        admitted-p-diag (when (and (:admitted? post-p) (:diagnose post-p)) (:diagnose post-p))]
    (cond
      (not (:admitted? post-enf)) {:ok? false :kind :enforcement :gate post-enf :admitted-pressure-diag admitted-p-diag}
      (not (:admitted? post-p)) {:ok? false :kind :pressure :gate post-p}
      staged-missing? {:ok? false :kind :staged-missing :status 503
                       :body {"ok" false "error" "admission-control-source-missing"}
                       :diagnose {:effect :diagnose :reason :admission-control-source-missing :source :staged-unhashed-bytes-atom}
                       :admitted-pressure-diag admitted-p-diag}
      (not (:ok? quota-res)) {:ok? false :kind :quota :status 507
                              :body {"ok" false "error" "chunk-store-quota-exceeded"
                                     "bytes_at_rest" (:bytes-at-rest quota-res) "quota_bytes" (:quota-bytes quota-res)}
                              :admitted-pressure-diag admitted-p-diag}
      (not (:ok? auth-res)) {:ok? false :kind :auth :status (if (:retryable? auth-res) 503 403)
                             :headers (when (:retryable? auth-res) {"Retry-After" "5"})
                             :body {"ok" false "error" (name (or (:error auth-res) :http-blob-auth-failed))}
                             :diagnose (:diagnose auth-res) :admitted-pressure-diag admitted-p-diag}
      :else {:ok? true :sender (:sender auth-res) :legacy-wallclock? (boolean (:legacy-wallclock? auth-res))
             :auth-diagnose (:diagnose auth-res) :admitted-pressure-diag admitted-p-diag})))

(defn plan-blob-byte-response
  "Pure 200 / 206 / 416 byte-range and `chunk-const/safe-blob-response-headers` planner."
  [{:keys [cid content-type total-size range-hdr]}]
  (let [ct (or content-type "application/octet-stream")
        sz (long total-size)
        hdrs #(chunk-const/safe-blob-response-headers (merge {:cid cid :content-type ct} %))]
    (if range-hdr
      (if-let [[start end] (core-infra/parse-byte-range range-hdr sz)]
        (let [part-len (inc (- (long end) (long start)))]
          {:status 206 :start (long start) :end (long end) :length part-len
           :headers (hdrs {:content-length part-len :content-range (str "bytes " start "-" end "/" sz)})})
        {:status 416 :length 0 :headers (hdrs {:content-length 0 :content-range (str "bytes */" sz)})})
      {:status 200 :start 0 :end (dec sz) :length sz :headers (hdrs {:content-length sz})})))

(defn evaluate-blob-get-enforcement
  "Evaluates `GET/HEAD /artifact/v1/blob/<cid>` enforcement gate & public-read-tier flag."
  [{:keys [method path metering-mode pub-blob-cids pub-web-target? matching-ptrs admitted-subnet
           read-auth-ok? config meter-policy ncid policy]}]
  {:enf-gate (core-infra/evaluate-http-artifact-enforcement
              {:method method :path path :metering-mode metering-mode :replicated? false :peer-auth-verified? false
               :public-blob-cids pub-blob-cids :public-web-pointer-target? (boolean pub-web-target?)
               :authenticated-keybox-target? (core-infra/authenticated-keybox-pointer-target? matching-ptrs admitted-subnet (boolean read-auth-ok?))
               :allow-unauthenticated-blob-get? (or (:allow-unauthenticated-blob-get? config) (:allow-unauthenticated-blob-get? meter-policy))})
   :public-read-tier? (boolean (or pub-web-target? (= :public policy) (contains? (set pub-blob-cids) ncid)))})

(defn plan-resolved-blob-response
  "Pure cross-platform response planner for resolved web/dist blobs (`render-resolved-blob` in JVM
   and `send-resolved-blob!` in Node.js): resolves Content-Type, pointer auth headers, 304, 206/416, or 200."
  [{:keys [resolved fallback-name total-size inm range-hdr extra-headers include-vary-on-304?]}]
  (let [blob (:blob resolved)
        cid (:blob/cid blob)
        raw-ct (:blob/media-type blob)
        ptr (:pointer resolved)
        ptr-pk (or (:pointer/authority ptr) (:pointer/authority-pubkey ptr) (:authority-pubkey ptr) (:authority ptr))
        ptr-seq (or (:pointer/seq ptr) (:seq ptr))
        ptr-sig (or (:pointer/sig ptr) (:pointer/signature ptr) (:signature ptr) (:sig ptr))
        path-ct (core-infra/content-type-for-file fallback-name)
        ct (cond (and (string? raw-ct) (not (str/blank? raw-ct)) (not (contains? core-infra/default-extension-media-types raw-ct))) raw-ct
                 (not= path-ct "application/octet-stream") path-ct
                 (non-blank-str? raw-ct) raw-ct
                 :else "application/octet-stream")
        etag (str "\"" cid "\"")
        auth-hdrs (cond-> (merge {} extra-headers)
                    cid (assoc "X-Bitecho-Blob-Cid" cid)
                    ptr-pk (assoc "X-Bitecho-Pointer-Pubkey" ptr-pk)
                    ptr-seq (assoc "X-Bitecho-Pointer-Seq" (str ptr-seq))
                    ptr-sig (assoc "X-Bitecho-Pointer-Signature" ptr-sig))
        sz (long total-size)]
    (cond
      (core-infra/etag-matches? inm etag)
      (let [h304 (assoc auth-hdrs "ETag" etag "Cache-Control" "public, max-age=3600")]
        {:action :not-modified :status 304 :cid cid :content-type ct :etag etag
         :headers (if include-vary-on-304? (core-infra/merge-vary-accept-encoding h304) h304)})
      range-hdr
      (if-let [[start end] (core-infra/parse-byte-range range-hdr sz)]
        (let [part-len (inc (- (long end) (long start)))]
          {:action :range :status 206 :cid cid :content-type ct :etag etag :start (long start) :end (long end) :length part-len
           :headers (assoc auth-hdrs "Content-Type" ct "Content-Range" (str "bytes " start "-" end "/" sz)
                           "Accept-Ranges" "bytes" "Content-Length" (str part-len) "ETag" etag "X-Checksum-SHA256" (or cid ""))})
        {:action :range-not-satisfiable :status 416 :cid cid :content-type ct :etag etag
         :headers {"Content-Range" (str "bytes */" sz)}})
      :else
      {:action :full :status 200 :cid cid :content-type ct :etag etag :total-size sz
       :auth-headers (assoc auth-hdrs "ETag" etag "X-Checksum-SHA256" (or cid ""))})))

(defn evaluate-chain-state-auth!
  "Cross-platform `/relay/v1/chain-state` auth evaluator & defense-state updater."
  [{:keys [req-map def-atom config inst socket-ip now-ms]}]
  (let [cur-def (or (when def-atom (:defense-state @def-atom)) (defense/init-defense-state))
        auth-ev (relay/evaluate-chain-state-request
                 req-map cur-def
                 {:trusted-socket-addr socket-ip :trusted-cosign-pubkeys (:trusted-cosign-pubkeys config)
                  :validator-committee (or (:validator-committee config) (get-in inst [:streamlet :validators]))
                  :allowed-peer-pubkeys (:allowed-peer-pubkeys config)
                  :require-chain-state-auth? (:require-chain-state-auth? config) :now-ms now-ms})]
    (when (and def-atom (:defense-state auth-ev)) (swap! def-atom assoc :defense-state (:defense-state auth-ev)))
    auth-ev))

(defn evaluate-validator-epoch-quorum
  "Pure `2f+1` validator chain-state quorum & monotonic finalized-epoch evaluator for `sync-runtime-epoch-from-validators!`."
  [{:keys [bootstrap rt-mirror snaps pubkey nonce trusted cur-ep]}]
  (let [snap-ep (reduce max 0 (map #(long (or (:finalized-epoch %) (get % "finalized-epoch") (get % "finalized_epoch") 0)) snaps))
        t-ep (or (seq (hub-sync/trusted-validators-for-epoch (merge {:bootstrap bootstrap} rt-mirror) snap-ep)) trusted)
        q-res (if (empty? snaps)
                {:ok? false :error "no-inband-snapshots-returned"}
                (hub-sync/verify-chain-state-quorum
                 snaps {:expected-pubkey pubkey :expected-nonce nonce :trusted-validators t-ep :min-finalized-epoch 0 :max-epoch-skew 2}))]
    (if-not (:ok? q-res)
      {:ok? false :error :validator-epoch-quorum-failed :detail (:error q-res)
       :diagnose {:type :diagnose :reason :validator-epoch-quorum-failed :detail (:error q-res) :responses (count snaps)}}
      (let [q-thresh (max 1 (long (Math/ceil (/ (* 2.0 (count t-ep)) 3.0))))
            agreed-set (set (:validators q-res))
            sorted-eps (->> snaps (filter #(contains? agreed-set (map-get % "validator_pubkey" :validator-pubkey)))
                            (keep #(map-get % "finalized_epoch" :finalized-epoch)) (map long) sort vec)
            agreed (if (seq sorted-eps) (nth sorted-eps (max 0 (- (count sorted-eps) q-thresh)))
                       (long0 (get-in q-res [:snapshot :finalized-epoch])))]
        (if (and (integer? cur-ep) (< (long agreed) (long cur-ep)))
          {:ok? false :error :validator-epoch-regressive :current cur-ep :proposed agreed
           :diagnose {:type :diagnose :reason :validator-epoch-regressive :current cur-ep :proposed agreed}}
          {:ok? true :epoch agreed :quorum-count (:quorum-count q-res) :validators (:validators q-res)})))))

(defn parse-directory-post-payload
  "Parses `POST /directory/v1/*` Fressian or JSON body into `{:fressian? :pop-map :rotation-record}`."
  [{:keys [content-type body-bytes parse-json-fn]}]
  (let [fressian? (str/includes? (str/lower-case (str (or content-type ""))) "fressian")
        parsed (try (if fressian? (fressian/decode-wire body-bytes) (parse-json-fn body-bytes))
                    (catch #?(:clj Exception :cljs :default) _ nil))
        pop-map (if (and (map? parsed) (map? (map-get parsed "pop" :pop)))
                  (map-get parsed "pop" :pop)
                  parsed)]
    {:fressian? fressian?
     :pop-map pop-map
     :rotation-record (when (map? parsed) (or (get parsed "rotation_record") (get parsed "rotation-record") (:rotation-record parsed)))}))

(defn submit-directory-registration!
  "Submits a pre-built directory `built` blob + pointer via `submit-event!`, returning `{:status :body :error}`."
  [{:keys [built net-uri dir-path now-ms submit-event!]}]
  (if-not (:ok? built)
    {:status 400 :body {"ok" false "error" "invalid-directory-pop"}}
    (let [{:keys [auth-pub blob desc-wire pubkey ptr-res pointer]} built
          blob-res (when pointer (submit-event! {:type :put-blob :blob blob :sender auth-pub :now-ms now-ms}))
          ptr-sub (when (:applied? blob-res) (submit-event! {:type :publish-pointer :pointer pointer :sender auth-pub :now-ms now-ms}))]
      (if (and pointer (:applied? blob-res) (:applied? ptr-sub))
        {:status 200 :body {"ok" true "network_uri" net-uri "path" dir-path "uri" (str net-uri "/" dir-path)
                            "pubkey" pubkey "cid" (:blob/cid blob) "descriptor" desc-wire}}
        (let [err-kw (or (:error ptr-sub) (:error blob-res) (:error ptr-res) :directory-publish-rejected)]
          {:status 403 :error err-kw :body {"ok" false "error" (name err-kw) "path" dir-path}})))))

;; =============================================================================
;; 12. Wave 30A: Server Envelope v2 Outbound/Inbound Wiring & /statusz Counters
;; =============================================================================

(def ^:private max-server-env2-peer-caps 4096)

(defn identity->server-mldsa65-signer
  "Extracts `{:signer-alg :mldsa65 :signer-pk ... :signer-sk ... :principal-id ...}`
   from a server identity/runtime map, or `nil` for legacy Ed25519-only identities."
  [ident]
  (when (map? ident)
    (let [kp (or (:mldsa65-keypair ident)
                 (get-in ident [:peer-identity :mldsa65-keypair])
                 (when (= :mldsa65 (:signer-alg ident)) ident))
          pk (when (map? kp) (or (:public-key kp) (:signer-pk kp)))
          sk (when (map? kp) (or (:private-key kp) (:signer-sk kp)))
          pid (or (when (map? kp) (:principal-id kp))
                  (:principal-id ident)
                  (get-in ident [:peer-identity :principal-id]))]
      (when (and pk sk)
        (cond-> {:signer-alg :mldsa65 :signer-pk pk :signer-sk sk}
          (non-blank-str? pid) (assoc :principal-id pid))))))

(defn init-server-env2-metrics
  "Pure initial server Envelope v2 live counters + bounded in-memory peer capability map (zero pin persist)."
  []
  {:env2-tx-count 0
   :env2-rx-count 0
   :env2-fallback-v1-count 0
   :env2-rejected-count 0
   :env2-forbidden-wire-backref 0
   :env2-sign-failed 0
   :wire-bounds-exceeded 0
   :env2-peer-caps {}})

(defn- classify-env2-wire-error
  [err-kw]
  (let [nm (when (keyword? err-kw) (name err-kw))]
    (cond
      (= err-kw :env2-forbidden-wire-backref) :env2-forbidden-wire-backref
      (or (contains? #{:wire-bounds-exceeded :wire-depth-exceeded :wire-nodes-exceeded :wire-collection-len-exceeded} err-kw)
          (and nm (str/starts-with? nm "wire-max-"))) :wire-bounds-exceeded
      (= err-kw :env2-sign-failed) :env2-sign-failed
      :else nil)))

(defn- apply-server-shadow-pin-obs-detailed
  ([metrics-map wire-version peer-id authenticated? policy]
   (apply-server-shadow-pin-obs-detailed metrics-map wire-version peer-id authenticated? policy nil))
  ([metrics-map wire-version peer-id authenticated? policy extra]
   (let [enf? (and (map? policy) (true? (:pin-enforce? policy)))
         per? (and (map? policy) (true? (:pin-persist? policy)))]
     (if-not (or per? enf?)
       {:metrics metrics-map :downgrade-rejected? false :downgrade-diag nil}
       (let [prev-e2 (:env2-state metrics-map)
             [next-e2 fx] (env2/record-shadow-pin-observation
                           prev-e2
                           {:peer-id peer-id
                            :wire-version wire-version
                            :authenticated? (true? authenticated?)
                            :epoch (:epoch policy)
                            :alias-registry (:alias-registry policy)
                            :pin-persist? true
                            :pin-enforce? enf?
                            :unpin-epoch (:unpin-epoch policy)
                            :transport-tag (or (:transport-tag policy) :server)})
             dg-fx (some #(when (= :env2-would-reject-downgrade (:code %)) %) fx)
             v1-ret-fx (some #(when (= :env2-v1-wire-retired (:code %)) %) fx)
             rej? (boolean (and enf? (or dg-fx v1-ret-fx)))
             ev-t (when (keyword? (:event-type extra)) (:event-type extra))
             dg-stats (:shadow-pin-stats next-e2)
             dg-diag (when (or dg-fx (and enf? v1-ret-fx))
                       (cond-> {:effect :diagnose
                                :reason (cond
                                          (and enf? dg-fx) :env2-downgrade-rejected
                                          (and enf? v1-ret-fx) :env2-v1-wire-retired
                                          :else :env2-would-reject-downgrade)
                                :peer-hash (if dg-fx (:last-downgrade-peer-hash dg-stats) (:peer-hash v1-ret-fx))
                                :count (if dg-fx (:would-reject-downgrade-count dg-stats) (:unpinned-v1-rx-count dg-stats))}
                         ev-t (assoc :event-type ev-t)
                         (keyword? (:op extra)) (assoc :op (:op extra))))
             next-m (cond-> (assoc metrics-map :env2-state next-e2)
                      (and per? (not= prev-e2 next-e2)) (assoc :shadow-pins-dirty? true)
                      dg-diag (assoc :last-downgrade-diag dg-diag)
                      (and dg-fx ev-t) (assoc :last-downgrade-event-type ev-t)
                      rej? (update :env2-rejected-count inc0))]
         {:metrics next-m :downgrade-rejected? rej? :downgrade-diag dg-diag})))))

(defn record-server-env2-metric-detailed
  "Pure Wave 30A/39/46 reducer applying a metric event (`:tx-v2`, `:rx-v2`, `:rx-v1`, `:fallback-v1`,
   `:rejected-v2`) to `metrics-map`, returning `{:metrics :downgrade-rejected? :downgrade-diag}`."
  ([metrics-map evt] (record-server-env2-metric-detailed metrics-map evt nil))
  ([metrics-map evt policy]
   (let [base (if (map? metrics-map) metrics-map (init-server-env2-metrics))
         pass #(hash-map :metrics % :downgrade-rejected? false :downgrade-diag nil)]
     (if-not (map? evt)
       (pass base)
       (case (:type evt)
         :tx-v2
         (pass (update base :env2-tx-count inc0))

         :rx-v2
         (let [pid (:peer-id evt)
               root (when (non-blank-str? pid)
                      (str/lower-case (str/trim pid)))
               caps (or (:env2-peer-caps base) {})
               caps' (cond
                       (nil? root) caps
                       (contains? caps root) caps
                       (>= (count caps) max-server-env2-peer-caps)
                       (assoc (dissoc caps (first (keys caps))) root {:min-v 1 :max-v 2})
                       :else (assoc caps root {:min-v 1 :max-v 2}))
               next-base (-> base
                             (update :env2-rx-count inc0)
                             (assoc :env2-peer-caps caps'))]
           (apply-server-shadow-pin-obs-detailed
            next-base :v2 root (if (contains? evt :authenticated?) (:authenticated? evt) (some? root)) policy))

         :rx-v1
         (apply-server-shadow-pin-obs-detailed base :v1 (:peer-id evt) (:authenticated? evt) policy evt)

         :fallback-v1
         (let [spec (classify-env2-wire-error (:reason evt))]
           (pass (cond-> (update base :env2-fallback-v1-count inc0)
                   (= spec :env2-sign-failed) (update :env2-sign-failed inc0))))

         :rejected-v2
         (let [spec (classify-env2-wire-error (:error evt))]
           (pass (cond-> (update base :env2-rejected-count inc0)
                   spec (update spec inc0))))

         (pass base))))))

(defn record-server-env2-metric
  "Pure reducer applying a Wave 30A/39/46 metric event to `metrics-map`."
  ([metrics-map evt] (record-server-env2-metric metrics-map evt nil))
  ([metrics-map evt policy]
   (:metrics (record-server-env2-metric-detailed metrics-map evt policy))))

(defn export-server-env2-pins
  "Pure Wave 39 exporter for full-node `<state-dir>/env2-shadow-pins.edn` (`:env2-peer-pins/v1`),
   returning `nil` whenever `(:pin-persist? policy)` is not `true`."
  [metrics-map policy]
  (hub-pers/export-persisted-env2-pins
   {:env2-state (:env2-state metrics-map)}
   {:pin-persist? (true? (:pin-persist? policy))}))

(defn hydrate-server-env2-pins
  "Pure Wave 39 hydrator for full-node `<state-dir>/env2-shadow-pins.edn`, enforcing
   `M1` flip-off non-resurrection (`persisted=0` when `pin-persist?` is false) and Wave 36 legacy compat."
  [metrics-map persisted-map opts]
  (let [base (if (map? metrics-map) metrics-map (init-server-env2-metrics))
        hyd (hub-pers/hydrate-persisted-env2-pins
             {:env2-state (:env2-state base)
              :env2-persisted-pins persisted-map}
             (assoc (or opts {}) :pin-persist? (true? (:pin-persist? opts))))]
    (assoc base :env2-state (:env2-state hyd) :shadow-pins-dirty? false)))

(defn resolve-rotation-registry
  "Pure Wave 45c (Finding D) single-authority `:rotation-registry` resolver across
   validator state, relay state, subnet state, and static config (including standalone
   infra relays where `:validator-node` is nil)."
  [live-st relay-st subnet-st cfg]
  (let [non-empty-map (fn [m] (when (and (map? m) (seq m)) m))]
    (or (non-empty-map (:rotation-registry live-st))
        (non-empty-map (:rotation-registry relay-st))
        (non-empty-map (:rotation-registry subnet-st))
        (non-empty-map (:rotation-registry cfg)))))

(defn resolve-server-shadow-pin-policy
  "Pure Wave 39/45 policy resolver for full-node shadow pin persistence (`full_node_main.cljs` & `shell/http.clj`).
   Correlates rotated ML-DSA-65 principals via `:alias-registry` sourced from the first non-empty
   `:rotation-registry` across `live-st`, `:relay-state`, `cfg`, or `policy-ctx` (Lumen 728 L2)."
  [policy-ctx live-st]
  (when (map? policy-ctx)
    (let [cfg (or (:config policy-ctx) policy-ctx)
          relay-st (:relay-state policy-ctx)
          pol (core-infra/resolve-full-node-effective-env2-policy policy-ctx live-st cfg)
          non-empty-map (fn [m] (when (and (map? m) (seq m)) m))
          alias-reg (or (resolve-rotation-registry live-st relay-st nil cfg)
                        (non-empty-map (:rotation-registry policy-ctx)))
          sub-pols (or (non-empty-map (:subnet-policies live-st))
                       (non-empty-map (:subnet-policies relay-st))
                       (non-empty-map (:subnet-policies cfg)))]
      (cond-> {:pin-persist? (boolean (and (:ok? pol) (:envelope-v2-pin-persist? pol)))
               :pin-enforce? (boolean (and (:ok? pol) (:envelope-v2-pin-enforce? pol)))
               :unpin-epoch (:envelope-v2-unpin-epoch pol)
               :epoch (long (or (:last-executed-finalized-epoch live-st)
                                (get-in live-st [:streamlet :finalized-epoch])
                                (:epoch live-st)
                                (:epoch relay-st)
                                0))
               :state-dir (or (:state-dir cfg) (:infra-state-dir cfg) (:state-dir policy-ctx))}
        alias-reg (assoc :alias-registry alias-reg)
        sub-pols (assoc :subnet-policies sub-pols)))))

(defn auth-src->v1-metric-event
  "Pure Wave 39 H2 / Wave 45 Finding B helper: converts an authenticated `:v 1`
   `extract-authenticated-relay-send-source` result into a `:rx-v1` shadow-pin metric event
   (preserving `:v1-mixed-subnet-gossip?` and `:subnet-id` for `D5` mixed-subnet gossip)."
  [auth-src]
  (when (and (map? auth-src)
             (true? (:authenticated? auth-src))
             (= 1 (:wire-version auth-src))
             (string? (:source-pubkey auth-src))
             (not (str/blank? (:source-pubkey auth-src))))
    (cond-> {:type :rx-v1
             :peer-id (:source-pubkey auth-src)
             :authenticated? true}
      (keyword? (:event-type auth-src)) (assoc :event-type (:event-type auth-src)))))

(defn plan-server-shadow-pin-persist
  "Pure Wave 39 debounced/flush planner for `<state-dir>/env2-shadow-pins.edn`.
   Returns `{:write? true :payload <map>}` only when `pin-persist?` is true, dirty, and
   either `force?` is true or `now-ms - last-saved-ms >= 15000`."
  [rt-metrics policy now-ms force?]
  (let [e2 (:env2-metrics rt-metrics)
        last-ms (long0 (:shadow-pins-last-saved-ms rt-metrics))]
    (if (and (true? (:pin-persist? policy))
             (true? (:shadow-pins-dirty? e2))
             (or force? (>= (- (long now-ms) last-ms) 15000)))
      (when-let [payload (export-server-env2-pins e2 policy)]
        {:write? true :payload payload})
      {:write? false})))

(defn parse-window1-pqc-cli-flags
  "Pure cross-platform helper extracting Ceremony Window 1 PQC & Envelope v2 CLI flags from `argv`."
  [argv]
  (let [v (vec (or argv []))
        flag-val (fn [flag]
                   (let [idx (.indexOf v flag)]
                     (when (and (>= idx 0) (< (inc idx) (count v)))
                       (nth v (inc idx)))))
        principal-id (flag-val "--principal-id")
        sig-alg (flag-val "--sig-alg")
        has-flag? #(boolean (some #{%} v))
        env2-flags (flags/parse-envelope-v2-flags v)
        ck-flags (flags/parse-pre-auth-cookie-flags v)
        cs-flags (flags/parse-cell-shadow-flags v)
        explicit-cli-keys (set (keep (fn [[flag k]]
                                       (when (some #(or (= % flag) (str/starts-with? % (str flag "="))) v) k))
                                     [["--envelope-v2-read" :envelope-v2-read?]
                                      ["--envelope-v2-emit" :envelope-v2-emit?]
                                      ["--envelope-v2-pin-enforce" :envelope-v2-pin-enforce?]
                                      ["--envelope-v2-pin-persist" :envelope-v2-pin-persist?]
                                      ["--envelope-v2-unpin-epoch" :envelope-v2-unpin-epoch]
                                      ["--pre-auth-cookie-enforce" :pre-auth-cookie-enforce?]
                                      ["--pre-auth-cookie-force" :pre-auth-cookie-force?]
                                      ["--cell-shadow-mode" :cell-shadow-mode]]))]
    (when-not (:ok? env2-flags)
      (throw (ex-info (str "Invalid Envelope v2 CLI flag " (:flag env2-flags) ": " (pr-str (:value env2-flags))) env2-flags)))
    (when-not (:ok? ck-flags)
      (throw (ex-info (str "Invalid pre-auth cookie CLI flag " (:flag ck-flags) ": " (pr-str (:value ck-flags))) ck-flags)))
    (when-not (:ok? cs-flags)
      (throw (ex-info (str "Invalid cell-shadow CLI flag " (:flag cs-flags) ": " (pr-str (:value cs-flags))) cs-flags)))
    (cond-> (merge (select-keys env2-flags [:envelope-v2-read? :envelope-v2-emit? :envelope-v2-pin-enforce? :envelope-v2-pin-persist?])
                   (select-keys ck-flags [:pre-auth-cookie-enforce? :pre-auth-cookie-force?])
                   (select-keys cs-flags [:cell-shadow-mode]))
      (seq explicit-cli-keys) (assoc :explicit-cli-keys explicit-cli-keys)
      (some? (:envelope-v2-unpin-epoch env2-flags)) (assoc :envelope-v2-unpin-epoch (:envelope-v2-unpin-epoch env2-flags))
      principal-id (assoc :principal-id principal-id)
      sig-alg (assoc :sig-alg sig-alg)
      (has-flag? "--require-pqc-identity") (assoc :require-pqc-identity? true)
      (has-flag? "--require-pqc") (assoc :require-pqc? true)
      (has-flag? "--require-pqc-validator-qc") (assoc :require-pqc-validator-qc? true)
      (has-flag? "--enable-peer-devops-admin") (assoc :enable-peer-devops-admin? true))))

(defn should-bypass-agent-pre-auth-cookie?
  "Wave 47 (Gate 4): Returns true when an incoming agent connection has already proved
   return-routability via TCP 3-way handshake (`:transport :tcp` / `:return-routable? true`)
   or was already evaluated by the pre-allocation UDP gate (`:pre-auth-verified? true` or
   `:pre-auth-checked? true` in shadow/nominal mode, preventing shadow double-counting)."
  [agent-node]
  (boolean (and (map? agent-node)
                (or (= :tcp (:transport agent-node))
                    (true? (:return-routable? agent-node))
                    (true? (:pre-auth-verified? agent-node))
                    (true? (:pre-auth-checked? agent-node))))))

(defn resolve-server-pre-auth-cookie-policy
  "Wave 47 (Gate 4): Resolves effective full-node pre-auth cookie policy from `config`
   (`CLI > :domains :defense / :defense > default-OFF`) against `cookie-secret`."
  [config cookie-secret]
  (let [cfg (if (map? config) config {})]
    (flags/resolve-effective-pre-auth-cookie-policy
     (select-keys cfg [:pre-auth-cookie-enforce? :pre-auth-cookie-force?])
     {:explicit-cli-keys (:explicit-cli-keys cfg)
      :config-pointer-override (merge (when-let [d (:defense cfg)] (when (map? d) d))
                                      (when-let [d (get-in cfg [:domains :defense])] (when (map? d) d)))
      :cookie-secret cookie-secret})))

(def resolve-server-cell-shadow-policy
  "Wave 50: Resolves effective full-node `--cell-shadow-mode` policy from `config`
   (`CLI > :domains :cell-shadow / :cell-shadow > :disabled`), failing closed on held modes."
  flags/resolve-config-cell-shadow-policy)

(defn apply-pre-auth-cookie-policy-to-defense-state
  "Merges resolved `:pre-auth-cookie-enforce?` and `:pre-auth-cookie-force?` into `defense-state`."
  [defense-state policy]
  (-> (or defense-state (defense/init-defense-state))
      (assoc-in [:policy :pre-auth-cookie-enforce?] (boolean (:pre-auth-cookie-enforce? policy)))
      (assoc-in [:policy :pre-auth-cookie-force?] (boolean (:pre-auth-cookie-force? policy)))))

(defn make-pre-auth-cookie-callback
  "Wave 47 (Gate 4): Returns a stateless `:pre-auth-cookie-fn` callback for `api/listen!`
   that updates adaptive pressure and evaluates `defense/evaluate-dtls-pre-auth-cookie`
   (binding `:ch1-hash-hex`) against the single-authority `:defense-state` in `defense-atom`."
  [{:keys [defense-atom active-conns-fn on-diagnose!]}]
  (fn [{:keys [transport-ip cookie ch1-hash-hex now-ms]}]
    (let [now (long (or now-ms #?(:clj (System/currentTimeMillis) :cljs (.now js/Date))))
          active-cnt (long (if (fn? active-conns-fn) (or (active-conns-fn) 0) 0))
          res-box (volatile! nil)]
      (swap! defense-atom update :defense-state
             (fn [dst]
               (let [d0 (or dst (defense/init-defense-state))
                     [d1 _ p-effs] (defense/update-adaptive-pressure
                                    d0 {:relay-legs-active active-cnt :now-ms now})
                     [d2 dec ck-effs] (defense/evaluate-dtls-pre-auth-cookie
                                       d1 {:transport-ip transport-ip
                                           :cookie cookie
                                           :ch1-hash-hex ch1-hash-hex
                                           :now-ms now})]
                 (vreset! res-box [dec (into (vec p-effs) ck-effs)])
                 d2)))
      (let [[dec effs] @res-box]
        (when (fn? on-diagnose!)
          (doseq [eff effs] (on-diagnose! eff)))
        dec))))

(defn server-env2-metrics->statusz-map
  "Formats server Envelope v2 counters & shadow pin summary into the canonical Wave 30/39 wire JSON keys."
  [metrics-map]
  (let [m (if (map? metrics-map) metrics-map {})
        sh (env2/shadow-pin-status-summary (:env2-state m))]
    {"env2_tx_count" (long0 (:env2-tx-count m))
     "env2_rx_count" (long0 (:env2-rx-count m))
     "env2_fallback_v1_count" (long0 (:env2-fallback-v1-count m))
     "env2_rejected_count" (long0 (:env2-rejected-count m))
     "env2_forbidden_wire_backref" (long0 (:env2-forbidden-wire-backref m))
     "env2_sign_failed" (long0 (:env2-sign-failed m))
     "wire_bounds_exceeded" (long0 (:wire-bounds-exceeded m))
     "env2_pin_persisted_count" (:persisted-count sh)
     "env2_would_reject_downgrade_count" (:would-reject-downgrade-count sh)
     "env2_unpinned_v1_rx_count" (:unpinned-v1-rx-count sh)
     "env2_mixed_subnet_v1_gossip_allowed_count" (:mixed-subnet-v1-gossip-allowed-count sh)
     "last_downgrade_peer_hash" (:last-downgrade-peer-hash sh)
     "last_downgrade_event_type" (when (keyword? (:last-downgrade-event-type m))
                                   (name (:last-downgrade-event-type m)))}))

(defn format-validator-env2-statusz-suffix
  "Formats canonical Wave 30 key=value counter tokens for validator text `/statusz`."
  [metrics-map]
  (let [sz (server-env2-metrics->statusz-map metrics-map)]
    (str " env2_tx_count=" (get sz "env2_tx_count")
         " env2_rx_count=" (get sz "env2_rx_count")
         " env2_fallback_v1_count=" (get sz "env2_fallback_v1_count")
         " env2_rejected_count=" (get sz "env2_rejected_count")
         " env2_forbidden_wire_backref=" (get sz "env2_forbidden_wire_backref")
         " env2_sign_failed=" (get sz "env2_sign_failed")
         " wire_bounds_exceeded=" (get sz "wire_bounds_exceeded"))))

(defn- normalize-peer-host
  [raw]
  (when (non-blank-str? raw)
    (-> (str/lower-case (str/trim raw))
        (str/replace #"^https?://" "")
        (str/split #"/" 2)
        first
        (str/split #":" 2)
        first)))

(defn- strip-ed25519-spki-prefix
  [pk]
  (when (non-blank-str? pk)
    (let [s (str/lower-case (str/trim pk))]
      (if (and (= 88 (count s)) (str/starts-with? s "302a300506032b6570032100"))
        (subs s 24)
        s))))

(defn- extract-entry-principal-id
  [entry val-keys-maps]
  (let [direct (cond
                 (string? entry) entry
                 (map? entry) (map-get entry "principal_id" :principal-id)
                 :else nil)]
    (if (non-blank-str? direct)
      (str/trim direct)
      (when (map? entry)
        (when-let [pk (or (:pubkey entry) (:pubkey-hex entry) (get entry "pubkey"))]
          (let [pk-lc (str/lower-case (str/trim (str pk)))
                raw64 (strip-ed25519-spki-prefix pk-lc)]
            (some (fn [vm]
                    (when (map? vm)
                      (when-let [ve (or (get vm pk-lc) (get vm raw64))]
                        (let [pid (if (string? ve) ve (map-get ve "principal_id" :principal-id))]
                          (when (non-blank-str? pid)
                            (str/trim pid))))))
                  val-keys-maps)))))))

(defn resolve-server-destination-peer-id
  "Pure Wave 30A r2 / 31A helper resolving a destination hostname or node-id (e.g. `\"ns1.bitecho.org\"`,
   `\"node1\"`, or URL) to its verified ML-DSA-65 `principal-id` from config/live-state (`:peer-principals`,
   `:nodes`, `:cluster :nodes`, `:validator-keys`, `:validator :validator-keys` — including the deployed
   2-hop `:cluster :nodes :pubkey` SPKI -> raw-64 `:validator-keys` join) so outbound
   `select-outbound-wire-version` matches `:env2-peer-caps` learned via authenticated `:rx-v2`."
  [raw-peer-id cfg live-state env2-metrics]
  (when (non-blank-str? raw-peer-id)
    (let [raw-norm (str/lower-case (str/trim raw-peer-id))
          caps (or (:env2-peer-caps env2-metrics) {})]
      (if (contains? caps raw-norm)
        raw-norm
        (let [host (normalize-peer-host raw-peer-id)
              short-id (when (string? host) (first (str/split host #"\." 2)))
              candidates (into #{} (remove str/blank?) [raw-norm host short-id])
              val-keys-maps (filter map?
                                    [(:validator-keys cfg)
                                     (get-in cfg [:validator :validator-keys])
                                     (:validator-keys live-state)
                                     (get-in live-state [:config :validator-keys])])
              lookup-map (fn [m]
                           (when (map? m)
                             (some (fn [[k v]]
                                     (let [kn (cond
                                                (keyword? k) (str/lower-case (name k))
                                                (string? k) (str/lower-case (str/trim k))
                                                :else nil)
                                           vh (when (map? v)
                                                (keep normalize-peer-host
                                                      [(:host v) (:domain v) (:url v) (:http-url v)
                                                       (get v "host") (get v "domain")]))]
                                       (when (or (contains? candidates kn)
                                                 (some #(contains? candidates %) vh))
                                         (extract-entry-principal-id v val-keys-maps))))
                                   m)))]
          (or (lookup-map (:peer-principals cfg))
              (lookup-map (:peer-principals live-state))
              (lookup-map (:peer-principals env2-metrics))
              (lookup-map (:nodes cfg))
              (lookup-map (get-in cfg [:cluster :nodes]))
              (lookup-map (get-in live-state [:config :nodes]))
              (lookup-map (:validator-keys cfg))
              (lookup-map (get-in cfg [:validator :validator-keys]))
              (lookup-map (:validator-keys live-state))
              (lookup-map (get-in live-state [:config :validator-keys]))
              raw-peer-id))))))

(defn build-server-env2-wrap-opts
  "Pure Wave 30A single-authority outbound Envelope v2 opts builder for server shells.
   Resolves effective policy via `core-infra/resolve-full-node-effective-env2-policy`
   (CLI explicit > verified config-pointer > default OFF), attaches unlocked ML-DSA-65 signer,
   resolves destination host/node-id to verified principal-id, and wires in-memory authenticated
   peer capabilities (zero pin persist/enforce)."
  [{:keys [rt live-state cfg identity peer-id peer-supports-v2? env2-metrics net-uri epoch skip-wire-bytes?]}]
  (let [pol (core-infra/resolve-full-node-effective-env2-policy rt live-state cfg)
        emit? (true? (:envelope-v2-emit? pol))
        signer (when emit? (identity->server-mldsa65-signer (or identity rt)))
        caps (or (:env2-peer-caps env2-metrics) {})
        eff-cfg (or cfg rt)
        eff-peer-id (resolve-server-destination-peer-id peer-id eff-cfg live-state env2-metrics)
        eff-net (or net-uri (:network-uri cfg) (:network-uri rt))]
    (cond-> {:envelope-v2-emit? emit?
             :envelope-v2-read? (boolean (:envelope-v2-read? pol true))
             :envelope-v2-pin-enforce? (boolean (:envelope-v2-pin-enforce? pol false))
             :envelope-v2-pin-persist? (boolean (:envelope-v2-pin-persist? pol false))}
      signer (assoc :mldsa65-signer signer)
      (seq caps) (assoc :env2-state {:emit-v2? emit? :peer-caps caps})
      (non-blank-str? eff-peer-id) (assoc :peer-id eff-peer-id)
      (some? peer-supports-v2?) (assoc :peer-supports-v2? (boolean peer-supports-v2?))
      (non-blank-str? eff-net) (assoc :net-uri eff-net)
      (integer? epoch) (assoc :epoch (long epoch))
      (true? skip-wire-bytes?) (assoc :skip-wire-bytes? true))))

(defn wrap-server-agent-event-and-track
  "Wraps an outbound server agent event via `core-mesh/wrap-agent-event-detailed`, encodes
   canonical wire bytes (unless `:skip-wire-bytes? true`), and returns
   `{:envelope :wire-bytes :wire-version :fallback-reason :metric-event :diagnose}`."
  [event auth-pub auth-priv dac wrap-opts]
  (let [res (core-mesh/wrap-agent-event-detailed event auth-pub auth-priv dac wrap-opts)
        wire-bytes (when-not (true? (:skip-wire-bytes? wrap-opts))
                     (core-mesh/encode-agent-envelope-wire (:envelope res)))
        emit? (true? (:envelope-v2-emit? wrap-opts))
        wv (:wire-version res)
        fb (:fallback-reason res)
        m-evt (cond
                (= :v2 wv) {:type :tx-v2}
                (and emit? (some? fb)) {:type :fallback-v1 :reason fb}
                :else nil)
        diag (or (:diagnose res)
                 (when (and emit? (some? fb))
                   {:effect :diagnose :type :diagnose :reason :env2-outbound-fallback-v1 :detail fb}))]
    (cond-> {:envelope (:envelope res)
             :wire-version wv}
      wire-bytes (assoc :wire-bytes wire-bytes)
      fb (assoc :fallback-reason fb)
      m-evt (assoc :metric-event m-evt)
      diag (assoc :diagnose diag))))

(defn- env2-rejection-error?
  [err-kw]
  (boolean (and (keyword? err-kw) (not= err-kw :wire-malformed))))

(defn agent-envelope-candidate?
  "True iff `env` is a v1 agent envelope map (`:event {:type kw}`) or a v2 Envelope candidate map."
  [env]
  (boolean
   (and (map? env)
        (or (and (map? (:event env)) (keyword? (get-in env [:event :type])))
            (env2/envelope-v2-candidate-map? env)))))

(defn unwrap-server-agent-event-and-track
  "Unwraps an inbound v1/v2 agent envelope via `core-mesh/unwrap-authenticated-agent-event`
   and returns `{:unwrapped :wire-version :metric-event :diagnose}` so shells count live
   `env2_rx_count`, record authenticated peer v2 capability, and count v2/wire-bounds rejections."
  [raw-msg unwrap-opts]
  (let [u (try (core-mesh/unwrap-authenticated-agent-event raw-msg unwrap-opts)
               (catch #?(:clj Exception :cljs :default) _ nil))]
    (if (map? u)
      (let [snd (:sender u)
            auth-snd? (boolean (non-blank-str? snd))]
        (if (= 2 (:envelope-version u))
          {:unwrapped u
           :wire-version :v2
           :metric-event {:type :rx-v2 :peer-id snd :authenticated? auth-snd?}}
          {:unwrapped u
           :wire-version :v1
           :metric-event (when auth-snd?
                           (cond-> {:type :rx-v1
                                    :peer-id snd
                                    :authenticated? true}
                             (keyword? (:type u)) (assoc :event-type (:type u))
                             (keyword? (:op u)) (assoc :op (:op u))))}))
      (let [probe (when (or (fressian/bytes? raw-msg) (env2/envelope-v2-candidate-map? raw-msg))
                    (try (env2/decode-inbound-wire-v1-or-v2 raw-msg unwrap-opts)
                         (catch #?(:clj Exception :cljs :default) _ nil)))
            err-kw (when (and (map? probe) (not (:ok? probe))) (:error probe))]
        (if (env2-rejection-error? err-kw)
          {:unwrapped nil
           :wire-version :v2
           :error err-kw
           :metric-event {:type :rejected-v2 :error err-kw}
           :diagnose {:effect :diagnose :type :diagnose :reason err-kw}}
          {:unwrapped nil
           :wire-version :v1})))))

(defn make-relay-send-v2-verifier
  "Shared JVM/Node Wave 39 H2 `:verify-v2-fn` builder for `relay/extract-authenticated-relay-send-source`:
   unwraps `:v 2` frames over `:http`, invokes `on-metric!` / `on-diag!`, and returns verified sender."
  [cfg on-metric! on-diag!]
  (let [unwrap-opts (assoc (build-agent-unwrap-opts cfg) :channel :http)]
    (fn [raw-v2]
      (let [u-res (unwrap-server-agent-event-and-track raw-v2 unwrap-opts)
            _ (when (and on-metric! (:metric-event u-res)) (on-metric! (:metric-event u-res)))
            _ (when (and on-diag! (:diagnose u-res)) (on-diag! (:diagnose u-res)))
            u (:unwrapped u-res)]
        (when (and (map? u) (= 2 (:envelope-version u)))
          {:ok? true :wire-version 2 :verified-sender (or (:sender u) (:agent-pubkey u) (:from u))})))))

(defn resolve-passthrough-client-ip
  "Pure Wave 46b helper: resolves the real external client IP behind an in-process loopback TLS
   passthrough proxy using the kernel ephemeral port map (`{local-port -> client-ip}`).
   - Only consults `forwarded-ips` when `socket-ip` is loopback (`127.0.0.1` / `::1` / `::ffff:127.0.0.1`).
   - Strips IPv4-mapped `::ffff:` prefix; never trusts spoofable HTTP headers."
  [socket-ip socket-port forwarded-ips]
  (let [norm (fn [s]
               (when (string? s)
                 (let [t (str/trim s)]
                   (when-not (str/blank? t)
                     (if (str/starts-with? (str/lower-case t) "::ffff:")
                       (subs t 7)
                       t)))))
        sock (norm socket-ip)
        loopback? (contains? #{"127.0.0.1" "::1"} sock)
        fwd (when (and loopback? (some? socket-port) (map? forwarded-ips))
              (norm (get forwarded-ips socket-port)))]
    (or fwd sock "unknown")))
