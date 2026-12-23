(ns bitecho.shell.server-shared
  "Wave 20A (Northstar S2/S4/S6): Shared pure Sans-IO helpers and thin cross-platform
   atom/cursor adapters unified from `bitecho.full-node-main` (Node.js) and
   `bitecho.shell.http` (JVM)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.infra :as core-infra]
            [bitecho.fressian :as fressian]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.rpc.service-gateway :as service-gw]
            [clojure.string :as str]))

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
  "Cross-platform dispatcher for `core-mesh/plan-relay-agent-forward` across authenticated
   connected agent DataChannels or colocated `:on-message` callbacks (Wave 22A)."
  [agent-conns {:keys [wire-bytes msg-id envelope-id targets]}
   {:keys [channel-id-fn send-node! record-sent! on-send-failed!]}]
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
                   (catch #?(:clj Exception :cljs :default) e (fail! e))))))))))
