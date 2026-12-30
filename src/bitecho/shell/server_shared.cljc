(ns bitecho.shell.server-shared
  "Wave 20A (Northstar S2/S4/S6): Shared pure Sans-IO helpers and thin cross-platform
   atom/cursor adapters unified from `bitecho.full-node-main` (Node.js) and
   `bitecho.shell.http` (JVM)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.record :as record]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.observability.core :as obs]
            [bitecho.ops.incident :as incident]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.schema :as schema]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.storage.app-release :as app-release]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.transport.rpc :as transport-rpc]
            #?(:clj [clojure.data.json :as json])
            [clojure.edn :as edn]
            [clojure.string :as str]
            [datachannel.api :as api])
  #?(:clj (:import [java.nio.charset StandardCharsets]
                   [javax.crypto Cipher]
                   [javax.crypto.spec GCMParameterSpec SecretKeySpec])))

;; =============================================================================
;; 1. Single-Authority Atom Cursors & Pure State-Pair Stepper
;; =============================================================================

(defn- map-get [m sk kk] (or (get m sk) (kk m)))

(def ^:private inc0 (fnil inc 0))
(def make-atom-cursor "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/make-atom-cursor)
(def init-atom-cursor! "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/init-atom-cursor!)
(def make-io-cell "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/make-io-cell)
(def step-atom-pair! "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/step-atom-pair!)
(def step-atom-in! "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/step-atom-in!)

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
                          (:value (fressian/decode-wire-bounded env-val :large)))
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
  (let [wal-recs (keep #(when (and (= :fx/persist (:fx/type %))
                                   (= :wal-append-fsync (:op %)))
                          (:record %))
                       effects)]
    (when (seq wal-recs)
      (when-not (schema/non-blank-str? state-dir)
        (throw (ex-info "Cannot persist service-gateway WAL: blank or missing state-dir"
                        {:error :service-gateway-wal-invalid-state-dir
                         :state-dir state-dir})))
      (apply str (map #(str (pr-str (service-gw/hex-normalize-proof %)) "\n") wal-recs)))))

(declare identity->server-mldsa65-signer)

(defn validate-and-init-native-datalog-gateway
  "Pure/Sans-IO BIP-057 Phase 3 + Slice P7-B gateway policy & key validation + pipeline state
   initialization registering native `core.datalog` via `pipeline/init-pipeline-state` +
   `pipeline/register-service` (enforcing `:validator` hard-forbid via `rpc.registry`).
   Strictly default-OFF: returns `nil` without invoking `load-wal-lines-fn` unless
   `:enable-datalog-service-gateway?` is `true`."
  [{:keys [cfg ident default-state-dir load-wal-lines-fn now-ms]}]
  (let [pol (service-gw/resolve-native-datalog-gateway-policy cfg)]
    (when (:enabled? pol)
      (let [raw-sd (if (contains? cfg :state-dir) (:state-dir cfg) default-state-dir)
            _ (when-not (schema/non-blank-str? raw-sd)
                (throw (ex-info "Cannot enable service gateway: blank or invalid :state-dir"
                                {:error :service-gateway-invalid-state-dir
                                 :state-dir raw-sd})))
            pqc-signer (identity->server-mldsa65-signer ident)
            pqc-pid (when (and pqc-signer (schema/non-blank-str? (:principal-id pqc-signer)))
                      (:principal-id pqc-signer))
            prov-pk (or pqc-pid (:pubkey-hex ident) (:pubkey ident))
            prov-sk (or (:privkey-bytes ident) (:privkey ident) (:private ident))
            _ (when-not (or pqc-pid (and (schema/non-blank-str? prov-pk) (some? prov-sk)))
                (throw (ex-info "Cannot enable service gateway: missing provider signing key"
                                {:error :service-gateway-missing-provider-key})))
            wal-lines (or (when load-wal-lines-fn (load-wal-lines-fn raw-sd)) [])
            init-opts {:provider-principal prov-pk
                       :signing-configured? true
                       :role (or (:node-role cfg) (:role cfg) :relay)}
            {:keys [state diagnostics]} (if (seq wal-lines)
                                          (pipeline/replay-wal-lines init-opts wal-lines (schema/long0 now-ms))
                                          {:state (pipeline/init-pipeline-state init-opts) :diagnostics []})
            spec (service-gw/make-native-datalog-service-spec
                  (cond-> {:advertise? (:advertise? pol)
                           :price-ech (:price-ech pol)
                           :settlement-mode (:settlement-mode pol)}
                    (= :escrow (:settlement-mode pol)) (assoc :recipient-principal prov-pk)))
            [st' reg-fx] (pipeline/register-service state (assoc spec :executor-id :exec/datalog))
            reg-diags (filterv fx/diagnose? reg-fx)
            gw-st (assoc st'
                         :services (get-in st' [:registry :services])
                         :diagnostics {}
                         :boot-diagnostics (into (vec (or diagnostics [])) reg-diags))]
        {:policy pol
         :state-dir raw-sd
         :prov-pk prov-pk
         :prov-sk prov-sk
         :pqc-signer (when pqc-pid pqc-signer)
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
        (on-read-denied! {:fx/type :fx/diagnose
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
     (kernel-exec/exec-effects!
      effs
      (cond-> {}
        close-fn (assoc :close-resources
                        (fn [eff]
                          (try (close-fn (:resources eff))
                               (catch #?(:clj Exception :cljs :default) _ nil))))
        on-diagnose-fn (assoc :fx/diagnose on-diagnose-fn
                              :diagnose on-diagnose-fn))
      (when on-diagnose-fn {:on-diagnose! on-diagnose-fn}))
     @shell-atom)))

(defn make-shell-event-applier
  "Returns a 2/3-arity `(fn [shell-atom event & [close-fn]])` bound to `on-diagnose-fn`."
  [on-diagnose-fn]
  (fn
    ([shell-atom event] (apply-shell-event! shell-atom event nil on-diagnose-fn))
    ([shell-atom event close-fn] (apply-shell-event! shell-atom event close-fn on-diagnose-fn))))

(defn cache-disk-blob-in-subnet!
  "BIP-067 Wave 2B (ns1 hotfix + Lumen 1072 L1): Atomically caches a disk-read `blob`
   into `subnet-atom` via a single `data/put-data-blob` call and forwards any
   `:fx/diagnose` effects to `shell-atom` via `apply-shell-event!` (preserving
   `shell-atom`'s vector `:diagnostics` log and `:diagnostics-counts` map)."
  [subnet-atom shell-atom blob now-ms on-diagnose-fn]
  (let [effs (step-atom-pair!
              subnet-atom
              (fn [cur]
                (let [r (data/put-data-blob (:data cur) blob now-ms)]
                  [(assoc cur :data (:state r)) (vec (or (:effects r) []))])))
        diag-effs (filterv fx/diagnose? effs)]
    (when shell-atom
      (doseq [eff diag-effs]
        (apply-shell-event! shell-atom eff nil on-diagnose-fn)))
    diag-effs))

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

     (schema/non-blank-str? tls-secret)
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

    (schema/non-blank-str? secret)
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
          raw-ptr (or (record/state-resolve-pointer (:data inst) sid path-str)
                      (record/state-resolve-pointer inst sid path-str))
          tomb-ptr (or (record/state-resolve-tombstone (:data inst) sid path-str)
                       (record/state-resolve-tombstone inst sid path-str))
          tombstoned? (boolean (or (contains? (:tombstones inst) path-str)
                                   (contains? (get-in inst [:data :tombstones]) path-str)
                                   (some? tomb-ptr)
                                   (and raw-ptr (nil? (:pointer/target raw-ptr)))))
          eff-raw-ptr (or raw-ptr tomb-ptr)
          denied (into #{} (map core-infra/normalize-cid) (get-in inst [:policy :subnet/denied-cids] #{}))
          raw-cid (when-let [t (:pointer/target eff-raw-ptr)] (core-infra/normalize-cid t))
          denied-cid? (boolean (and raw-cid (contains? denied raw-cid)))]
      (if (or tombstoned? denied-cid?)
        {:ok? false
         :denied? true
         :tombstoned? tombstoned?
         :error (if tombstoned? :tombstoned :denied-cid)
         :pointer eff-raw-ptr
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
                      (when on-diagnose-fn
                        (let [emit-one! (fn [eff]
                                          (on-diagnose-fn {:fx/type :fx/diagnose
                                                           :reason (or (:kind eff) :app-release-diagnose)
                                                           :detail (:reason eff)}))]
                          (kernel-exec/exec-effects!
                           effs
                           {:fx/diagnose emit-one!
                            :diagnose emit-one!}))))]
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
                [{:fx/type :fx/diagnose
                  :reason :pointer-snapshot-shutdown-flushed
                  :had-timer? (some? tid)}]
                [])}))

(def execute-mesh-conn-effects!
  "Cross-platform runner for mesh connection transition effects (re-exported from `bitecho.shell.kernel-exec`)."
  kernel-exec/exec-conn-effects!)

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

(defn payment-ledger-ctx-opts
  "Builds single-authority `:payment-ledger-step-fn` / `:payment-ledger-read-fn` adapter map
   for `build-server-rpc-ctx` backed by ONE unified `rpc/pipeline` atom."
  ([pl-atom] (payment-ledger-ctx-opts pl-atom nil))
  ([pl-atom wrap-step-fn]
   (let [step (or wrap-step-fn (fn [a] #(step-atom-pair! a %)))]
     {:payment-ledger-step-fn (step pl-atom)
      :payment-ledger-read-fn #(deref pl-atom)})))

(defn maybe-init-native-datalog-service-gateway!
  "Cross-platform BIP-057 Phase 3 opt-in native `:datalog-query` service gateway initializer.
   Strictly default-OFF: returns `nil` unless `:enable-datalog-service-gateway?` is `true`."
  [{:keys [cfg ident default-state-dir load-wal-lines-fn make-atom-fn append-wal-fn now-ms]}]
  (when-let [{:keys [policy state-dir prov-sk pqc-signer gw-st]}
             (validate-and-init-native-datalog-gateway
              {:cfg cfg
               :ident ident
               :default-state-dir default-state-dir
               :load-wal-lines-fn load-wal-lines-fn
               :now-ms now-ms})]
    {:service-gateway-atom (make-atom-fn gw-st)
     :service-gateway-sign-fn (if pqc-signer
                                (let [s (assoc pqc-signer :context :tx)]
                                  #(some-> (principal/sign-principal-proof s %) :proof service-gw/hex-normalize-proof))
                                (fn [msg-bytes] (crypto/sign prov-sk msg-bytes)))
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
           :pointers (record/state-all-pointers (:data subnet-state))}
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
    (try (when-let [bs (read-bytes! state-dir)] (fressian/decode-local-persistence-wire bs))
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
  [limiter-target req-bytes peer-ip peer-port now-ms {:keys [send-response! on-rate-limited! on-invalid! on-send-error!]}]
  (let [subnet-key (dns-proto/ip->subnet-key peer-ip)
        step-fn (fn [st]
                  (let [r (dns-proto/check-and-consume st subnet-key 1.0 now-ms)]
                    [(:state r) (:allowed? r)]))
        allowed? (if (fn? limiter-target)
                   (limiter-target step-fn)
                   (step-atom-pair! limiter-target step-fn))]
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
    (when on-diagnose! (doseq [ef effs :when (fx/diagnose? ef)] (on-diagnose! ef)))
    effs))

(defn open-peer-conns-for-query
  "Returns open peer connection entries (`:phase :open` with non-nil `:node`) from `pconns-atom`."
  [pconns-atom]
  (when (and pconns-atom #?(:clj (instance? clojure.lang.IDeref pconns-atom) :cljs (satisfies? IDeref pconns-atom)))
    (filterv #(and (= :open (:phase %)) (:node %)) (vals @pconns-atom))))

(defn encode-peer-mesh-frame
  "Encodes an outbound validator DTLS peer-mesh frame in canonical Envelope v2 (`:chain/consensus`)."
  ([msg] (env2/encode-dtls-consensus-v2 msg {}))
  ([msg opts]
   (let [net (or (:net-uri opts) (get-in opts [:config :network-uri]))]
     (env2/encode-dtls-consensus-v2 msg (if net {:net-uri net} {})))))

(defn encode-peer-chain-state-query
  "Encodes a `:peer-chain-state-query` canonical Envelope v2 DTLS peer-mesh wire payload."
  ([target-pubkey nonce]
   (encode-peer-mesh-frame {:type :peer-chain-state-query :target-pubkey target-pubkey :nonce (str (or nonce ""))}))
  ([target-pubkey nonce net-uri]
   (encode-peer-mesh-frame {:type :peer-chain-state-query :target-pubkey target-pubkey :nonce (str (or nonce ""))} {:net-uri net-uri})))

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
  (inc (long (reduce max 0 (map #(schema/long0 (:generation %)) (vals (or conns-map {})))))))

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
  (let [next-rates (into {} (map (fn [[k v]] [k (schema/long0 v)])) cur-rates)
        deltas (into {} (map (fn [[k v]]
                               [k (if prev-rates
                                    (max 0 (- v (schema/long0 (get prev-rates k))))
                                    0)]))
                     next-rates)]
    {:deltas deltas :next-rates next-rates}))

(defn next-monotonic-telemetry-seq
  "Computes next strictly monotonic telemetry pointer sequence above `prev-seq`, `prev-on-chain`, and epoch seconds."
  ([prev-seq now-ms] (next-monotonic-telemetry-seq prev-seq now-ms 0))
  ([prev-seq now-ms prev-on-chain]
   (max (inc (schema/long0 prev-seq))
        (inc (schema/long0 prev-on-chain))
        (quot (schema/long0 now-ms) 1000))))

(defn build-node-telemetry-runtime-summary
  "Builds canonical runtime-summary telemetry map from sampled memory, event-loop lag, and snapshot metrics."
  [{:keys [rss-bytes heap-used-bytes heap-total-bytes heap-slope-bytes-per-min
           v8-heap-headroom-pct lag-samples rtm runtime]}]
  (let [cpu-ms (schema/long0 (:snapshot-encode-cpu-ms rtm))
        wall-ms (schema/long0 (:snapshot-encode-wall-ms rtm))
        ratio-eval (status-core/evaluate-cpu-wall-ratio cpu-ms wall-ms)]
    {:rss-bytes rss-bytes
     :heap-used-bytes heap-used-bytes
     :heap-total-bytes heap-total-bytes
     :heap-slope-bytes-per-min (Math/round (double (or heap-slope-bytes-per-min 0.0)))
     :v8-heap-headroom-pct v8-heap-headroom-pct
     :event-loop-lag-p99-ms (obs/p99-ms lag-samples)
     :event-loop-lag-max-ms (if (seq lag-samples) (double (apply max lag-samples)) 0.0)
     :last-snapshot-encode-ms (schema/long0 (:last-snapshot-encode-ms rtm))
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
       :diagnose {:fx/type :fx/diagnose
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
                   (let [p (:pointer/path ptr)
                         psub (:pointer/subnet ptr)]
                     (or (record/state-resolve-pointer (:data inst) (str sid) p)
                         (record/state-resolve-pointer (:data inst) psub p)
                         (record/state-resolve-tombstone (:data inst) (str sid) p)
                         (record/state-resolve-tombstone (:data inst) psub p)
                         (record/state-resolve-pointer inst (str sid) p)
                         (record/state-resolve-tombstone inst (str sid) p))))
        idempotent? (boolean (and (not accepted?)
                                  existing
                                  (= (:pointer/target existing) (:pointer/target ptr))
                                  (>= (schema/long0 (:pointer/seq existing))
                                      (schema/long0 (:pointer/seq ptr)))))]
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

(defn- parse-long-strict
  [v]
  (when (some? v)
    (let [s (str/trim (str v))]
      (if (re-matches #"-?\d+" s)
        (schema/parse-long-safe s :invalid)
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

(defn- bq-get
  ([body query k] (or (get body k) (get query k)))
  ([body query hdr k hk] (or (get body k) (get query k) (hdr hk))))

(defn- parse-relay-pop-inputs
  [body-json query-params hdr]
  (let [pubkey (bq-get body-json query-params hdr "pubkey" "x-bitecho-pubkey")
        raw-poll-epoch (first-present-key body-json query-params hdr ["poll_epoch" "poll-epoch"] "x-bitecho-poll-epoch")
        nonce (or (get body-json "nonce") (hdr "x-bitecho-nonce"))
        sig (or (schema/kget body-json "signature" "sig") (hdr "x-bitecho-signature"))
        query-pop? (boolean (and (map? query-params)
                                 (some #(contains? query-params %)
                                       ["signature" "sig" "nonce" "poll_epoch" "poll-epoch"])))]
    {:pubkey pubkey
     :raw-poll-epoch raw-poll-epoch
     :nonce nonce
     :signature sig
     :missing-query-pop? (boolean (and query-pop? (or (str/blank? (str sig))
                                                      (str/blank? (str nonce))
                                                      (nil? raw-poll-epoch))))}))

(defn parse-relay-poll-inputs
  "Pure cross-platform parser for `/relay/v1/poll` body, query params, and HTTP headers."
  [{:keys [body-json query-params header-fn]}]
  (let [hdr (or header-fn (constantly nil))
        pop (parse-relay-pop-inputs body-json query-params hdr)
        fp #(first-present-key body-json query-params hdr %1 %2)
        since-seq (schema/parse-long-safe (fp ["since_seq" "since-seq"] "x-bitecho-since-seq") 0)
        since-bseq (schema/parse-long-safe (fp ["since_broadcast_seq" "since-broadcast-seq"] "x-bitecho-since-broadcast-seq") 0)
        raw-wait (fp ["wait_ms" "wait-ms" "timeout_ms" "timeout-ms"] "x-bitecho-wait-ms")
        parsed-wait (parse-long-strict raw-wait)
        raw-subs (bq-get body-json query-params hdr "subnets" "x-bitecho-subnets")
        subs (let [v (cond
                       (coll? raw-subs) (vec (remove str/blank? (map (comp str/trim str) raw-subs)))
                       (schema/non-blank-str? raw-subs) (vec (remove str/blank? (map str/trim (str/split raw-subs #","))))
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
           :wait-ms-clamped (min 25000 (max 0 (schema/parse-long-safe raw-wait 0))))))

(defn build-relay-poll-wakeup-response
  "Builds canonical `/relay/v1/poll` JSON response map after a long-poll waiter wakes or times out."
  [relay-st {:keys [norm-pk since-seq since-bseq sub-filter-set now-ms rotation-registry current-epoch dac]}]
  (let [cutoff (- (long now-ms) (long (get relay-st :ttl-ms 86400000)))
        rot-reg (or rotation-registry (:rotation-registry relay-st))
        st-rot (cond-> relay-st (map? rot-reg) (assoc :rotation-registry rot-reg))
        eff-since (if (> (long since-seq) (long (get-in relay-st [:inbox-seqs norm-pk] 0))) 0 (long since-seq))
        raw-inbox (relay/resolve-inbox-with-aliases (:inboxes relay-st) norm-pk rot-reg)
        fresh-m (if raw-inbox
                  (filterv #(and (> (long (:relay-seq %)) eff-since) (>= (long (:received-at % 0)) cutoff)) raw-inbox)
                  [])
        bcast-sel (relay/select-poll-broadcasts relay-st since-bseq now-ms sub-filter-set)
        ep (or current-epoch (:current-epoch relay-st))
        bcasts (filterv #(:admitted? (relay/check-subnet-read-admission st-rot (str (or (:subnet-id %) (:subnet_id %) (get % "subnet_id") "global")) norm-pk dac ep))
                        (:filtered-bcasts bcast-sel))]
    {"ok" true
     "pubkey" norm-pk
     "relay_id" (str (or (:relay-id relay-st) "relay-default"))
     "messages" fresh-m
     "broadcasts" bcasts
     "last_broadcast_seq" (:last-broadcast-seq bcast-sel)
     "min_available_broadcast_seq" (:min-available-broadcast-seq bcast-sel)}))

(defn parse-relay-ack-inputs
  "Pure cross-platform parser for `/relay/v1/ack` body, query params, and HTTP headers."
  [{:keys [body-json query-params header-fn]}]
  (let [hdr (or header-fn (constantly nil))]
    (assoc (parse-relay-pop-inputs body-json query-params hdr)
           :ack-seq (schema/parse-long-safe (first-present-key body-json query-params hdr ["ack_seq" "ack-seq" "up_to_seq" "up-to-seq"] "x-bitecho-ack-seq") 0)
           :ack-broadcast-seq (schema/parse-long-safe (first-present-key body-json query-params hdr ["ack_broadcast_seq" "ack-broadcast-seq"] "x-bitecho-ack-broadcast-seq") 0))))

(defn parse-relay-chain-state-inputs
  "Pure cross-platform parser for `/relay/v1/chain-state` body, query params, and HTTP headers."
  [{:keys [body-json query-params header-fn]}]
  (let [hdr (or header-fn (constantly nil))
        ep-raw (bq-get body-json query-params "epoch")]
    {:pubkey (bq-get body-json query-params hdr "pubkey" "x-bitecho-pubkey")
     :nonce (bq-get body-json query-params "nonce")
     :op (bq-get body-json query-params "op")
     :signer (bq-get body-json query-params hdr "signer" "x-bitecho-signer")
     :sig (or (schema/kget body-json "sig" "signature") (get query-params "sig") (hdr "x-bitecho-signature"))
     :epoch (when (some? ep-raw) (schema/parse-long-safe ep-raw 0))
     :local-only? (contains? #{"true" "1"}
                             (str/lower-case (str (or (schema/kget body-json "local_only" "local-only")
                                                      (schema/kget query-params "local_only" "local-only")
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
  [{:keys [rt inst net-uri ptr-path pop-map current-epoch now-ms fressian? encode-json-bytes-fn pqc-signer mldsa65-provider]}]
  (let [sid (or (get-in inst [:policy :subnet/id]) net-uri)
        prev-seq (record/state-min-seq (:data inst) sid ptr-path)
        resolved-auth (core-infra/resolve-directory-authority rt)
        kp (when-not resolved-auth (crypto/generate-keypair (str "dir-authority-" sid)))
        auth-priv (or (:auth-priv resolved-auth) (:private kp))
        auth-pub (or (:auth-pub resolved-auth) (basalt/bytes->hex (:public kp)))
        cs (hub-identity/countersign-directory-pop auth-priv auth-pub pop-map current-epoch)]
    (if-not (:ok? cs)
      {:ok? false :error :invalid-directory-pop}
      (let [d (:descriptor cs)
            {:keys [mldsa65-keypair mldsa65-pk-hex mldsa65-privkey-bytes]} (:peer-identity rt)
            pk (or (:public-key mldsa65-keypair) mldsa65-pk-hex)
            sk (or (:private-key mldsa65-keypair) mldsa65-privkey-bytes)
            eff-pqc (or pqc-signer (:pqc-signer rt)
                        (when (and pk sk) {:signer-alg :mldsa65 :signer-pk pk :signer-sk sk}))
            pqc-desc (when eff-pqc
                       (apply hub-identity/sign-directory-descriptor-pqc eff-pqc pop-map d
                              (when-let [prov (or mldsa65-provider (:mldsa65-provider rt))] [prov])))
            final-desc (if pqc-desc (assoc pqc-desc :directory-signature (:directory-signature d)) d)
            desc-wire (if pqc-desc
                        (let [pr (:principal-proof final-desc)]
                          (assoc (hub-identity/directory-descriptor->wire-map final-desc)
                                 "principal_proof"
                                 (cond-> pr
                                   (fressian/bytes? (:signer-pk pr)) (update :signer-pk basalt/bytes->hex)
                                   (fressian/bytes? (:sig pr)) (update :sig basalt/bytes->hex))))
                        (:wire-map cs))
            out-bytes (if fressian?
                        (fressian/encode-wire final-desc)
                        (encode-json-bytes-fn desc-wire))
            media-type (if fressian? "application/fressian" "application/json")
            blob (data/make-blob out-bytes media-type)
            cid (:blob/cid blob)
            lpub (str/lower-case auth-pub)
            pop-tuple ["bitecho-pointer-pop-v1" lpub (str sid) ptr-path cid lpub ""]
            pop-sig-raw (crypto/sign-canonical auth-priv pop-tuple)
            pop-sig (if (string? pop-sig-raw) pop-sig-raw (basalt/bytes->hex pop-sig-raw))
            ptr-res (rc/sign-record-pointer
                     auth-priv
                     {:pointer/subnet sid
                      :pointer/path ptr-path
                      :pointer/authority auth-pub
                      :pointer/seq (inc prev-seq)
                      :pointer/leader-term 1
                      :pointer/target cid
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
    {:attestation-object-hex (schema/kget raw-att "attestation_object_hex" "attestation-object-hex" "attestationObject")
     :client-data-hash-hex (schema/kget raw-att "client_data_hash_hex" "client-data-hash-hex" "clientDataHash")
     :hw-pubkey (schema/kget raw-att "hw_pubkey" "hw-pubkey")
     :assertion-sig (schema/kget raw-att "assertion_sig" "assertion-sig")
     :claimant-pop-sig (schema/kget raw-att "claimant_pop_sig" "claimant-pop-sig")
     :cred-hash-bound? (boolean (schema/kget raw-att "cred_hash_bound?" "cred-hash-bound?"))}))

(defn build-faucet-claim-req
  "Builds fail-closed `/faucet/v1/claim` request map (always forces `:authenticator-verified? false`)."
  [body-json {:keys [default-net-uri epoch]}]
  (let [voucher-comm (schema/kget body-json "voucher_commitment" "voucher-commitment")
        attestation (normalize-faucet-attestation (get body-json "attestation"))]
    (cond-> {:nonce (get body-json "nonce")
             :credential-id-hash (schema/kget body-json "credential_id_hash" "credential_hash")
             :claimant-pubkey (schema/kget body-json "claimant_pubkey" "pubkey")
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
     :body (reduce (fn [m [k sk]] (if-let [v (get claim-res k)] (assoc m sk v) m))
                   {"ok" true
                    "mode" (name (or (:mode claim-res) :direct))
                    "nullifier_path" (:nullifier-path claim-res)
                    "nullifier_cid" (:nullifier-cid claim-res)
                    "hardware_nullifier" (:hardware-nullifier claim-res)}
                   [[:blinded-voucher "blinded_voucher"] [:transfer-intent "transfer_intent"]
                    [:receipt-path "receipt_path"] [:receipt-cid "receipt_cid"]
                    [:signed-transfer "signed_transfer"]])}))

(defn build-faucet-spend-dac-req
  "Builds canonical `/faucet/v1/spend-dac` request map."
  [body-json {:keys [default-net-uri epoch]}]
  (let [attestation (normalize-faucet-attestation (get body-json "attestation"))]
    (cond-> (reduce (fn [m [sk k]] (if-some [v (get body-json sk)] (assoc m k v) m))
                    {:nonce (get body-json "nonce")
                     :network-uri (or (get body-json "network_uri") default-net-uri "devnet.bitecho.org")
                     :holder-pubkey (schema/kget body-json "holder_pubkey" "holder")
                     :holder-pop-sig (schema/kget body-json "holder_pop_sig" "pop_sig")
                     :epoch (schema/long0 epoch)}
                    [["invite_code" :invite-code] ["credential_id_hash" :credential-id-hash]
                     ["cap" :cap] ["max_per_epoch_bps" :max-per-epoch-bps] ["ttl_epochs" :ttl-epochs]])
      attestation (assoc :attestation attestation))))

(defn build-faucet-spend-dac-response
  "Builds canonical `{:status :body}` response descriptor for `/faucet/v1/spend-dac`."
  ([sd-res] (build-faucet-spend-dac-response sd-res nil))
  ([sd-res {:keys [fwd-targets]}]
   (if-not (:ok? sd-res)
     {:status (if (= :faucet-spend-dac-disabled (:error sd-res)) 403 400)
      :body {"ok" false "error" (name (or (:error sd-res) :faucet-spend-dac-rejected)) "reason" (:reason sd-res)}}
     {:status 200
      :body (let [base (into {"ok" true "auth_mode" (name (or (:auth-mode sd-res) :invite))}
                             (map (fn [[k sk]] [sk (get sd-res k)]))
                             [[:dac-id "dac_id"] [:vault-id "vault_id"] [:issuer "issuer"] [:holder "holder"]
                              [:cap "cap"] [:max-per-epoch-bps "max_per_epoch_bps"]
                              [:issued-epoch "issued_epoch"] [:expires-epoch "expires_epoch"]
                              [:vault-spend-dac-issue-payload "vault_spend_dac_issue_payload"]
                              [:signed-spend-dac "signed_spend_dac"]])]
              (cond-> base
                (some? fwd-targets) (assoc "validator_forward_targets" fwd-targets)
                (:nullifier-path sd-res) (assoc "nullifier_path" (:nullifier-path sd-res)
                                                "nullifier_cid" (:nullifier-cid sd-res)
                                                "hardware_nullifier" (:hardware-nullifier sd-res))))})))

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
            im-cid (when (schema/non-blank-str? if-match)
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
     :candidates (when (schema/non-blank-str? p)
                   [(str "dir/" net "/" p) (str "dir/" p) (str "directory/" p ".json")])}))

(defn rpc-pointer-get
  "Pure RPC `pointer/get` lookup against subnet instance `inst`."
  [req inst sid-default]
  (let [subnet-id (or (:subnet-id req) (:subnet_id req))
        path (:path req)
        sid (or subnet-id sid-default)]
    (if-let [ptr (core-infra/lookup-hosted-pointer inst sid path)]
      {:ok? true :data {:subnet_id sid :path path :pointer ptr}}
      {:ok? false :error :not-found})))

(defn rpc-pointer-list
  "Pure RPC `pointer/list` prefix scan against subnet instance `inst`."
  [req inst sid-default]
  (let [sid (or (:subnet-id req) (:subnet_id req) sid-default)
        prefix (:prefix req)]
    {:ok? true
     :data {:subnet_id sid
            :pointers (into []
                            (keep (fn [[[s p] ptr]]
                                    (when (and (= s sid) (or (nil? prefix) (str/starts-with? (str p) (str prefix))))
                                      {:path p :pointer_seq (:pointer/seq ptr) :pointer_target (:pointer/target ptr)})))
                            (record/state-all-pointers (:data inst)))}}))

(defn rpc-capability-invoke
  "Pure RPC `capability/invoke` pointer lookup against subnet instance `inst`."
  [req inst sid-default]
  (let [cap-id (or (:capability-id req) (:capability_id req))
        sid (or (:subnet-id req) (:subnet_id req) sid-default)]
    (if (or (nil? cap-id) (str/blank? (str cap-id)))
      {:ok? false :error :missing-capability-id}
      (if-let [ptr (record/state-resolve-pointer (:data inst) sid (str "capabilities/" cap-id))]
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
                                         :subnet-id (schema/kget p :subnet-id :subnet_id)
                                         :since-seq (long (or (schema/kget p :since-seq :since_seq) 0))
                                         :now-ms now-ms)}
    :relay-ack (let [up (long (or (schema/kget p :up-to-seq :up_to_seq :ack-seq :ack_seq) 0))
                     raw-ep (schema/kget-some p :poll-epoch :poll_epoch)]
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
  [{:keys [rt inst pop domain rotation-record rotation-registry current-epoch now-ms resolve-existing-fn]}]
  (let [net-uri (str/lower-case (str/trim (str (or domain (when (map? pop) (map-get pop "domain" :domain))
                                                   (get-in rt [:config :domain]) "bitecho.org"))))
        raw-p (when (map? pop) (map-get pop "nickname" :nickname))
        norm-p (when (and (string? raw-p) (hub-identity/valid-directory-path? raw-p))
                 (hub-identity/normalize-directory-path raw-p))
        ptr-path (when norm-p (str "dir/" net-uri "/" norm-p))
        existing (when (and ptr-path resolve-existing-fn) (resolve-existing-fn [ptr-path (str "dir/" norm-p)]))
        val-res (hub-identity/validate-directory-register-request
                 {:net-uri net-uri :dir-path norm-p :pop pop :existing-descriptor existing
                  :rotation-record rotation-record :rotation-registry rotation-registry :current-epoch current-epoch})]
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
              :epoch-str (hdr "x-bitecho-read-epoch")
              :nonce (hdr "x-bitecho-read-nonce") :method method :path clean-path
              :subnet subnet-id :server-epoch server-epoch})]
    (if-not (:ok? raw)
      raw
      (if-not nonce-atom
        raw
        (let [nr (step-atom-pair!
                  nonce-atom
                  (fn [st]
                    (let [r (core-infra/check-and-record-http-read-nonce
                             (:http-read-nonces st)
                             {:reader (:reader raw) :nonce (:nonce raw) :auth-version (:auth-version raw)
                              :epoch (:epoch raw) :server-epoch server-epoch :now-ms now-ms})
                          st' (assoc st :http-read-nonces (:nonces r))]
                      [(if (and (not (:ok? r)) record-nonce-diag-fn) (record-nonce-diag-fn st' r) st') r])))]
          (if (:ok? nr)
            raw
            (do
              (when (and (:diagnose nr) on-diagnose-fn) (on-diagnose-fn (:diagnose nr)))
              {:ok? false :error (:error nr) :diagnose (:diagnose nr)})))))))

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
  (let [loc (if (schema/non-blank-str? query-str) (str "/app/?" query-str) "/app/")]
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
            ptrs (record/state-all-pointers (:data sub))
            ptr (or (schema/kget ptrs [(str (:subnet-id sub)) ptr-path] ["bitecho.org/infra" ptr-path])
                    (some (fn [[[_ p] v]] (when (= p ptr-path) v)) ptrs))
            ct (or (some (fn [[ext m]] (when (str/ends-with? fname ext) m))
                         [[".md" "text/markdown; charset=utf-8"] [".edn" "application/edn; charset=utf-8"]
                          [".json" "application/json; charset=utf-8"]])
                   "text/plain; charset=utf-8")]
        (if-let [cid (:pointer/target ptr)]
          {:ok? true :cid cid :content-type ct}
          {:ok? false :status 404 :body "Not Found"})))))

(defn check-legacy-http-sunset
  "Evaluates `transport-rpc/legacy-http-route-allowed?` from unified runtime/config/env inputs."
  [clean-path {:keys [rt env-enforced? env-epoch current-epoch]}]
  (let [opt #(or (get rt %) (get-in rt [:config %]))]
    (transport-rpc/legacy-http-route-allowed?
     clean-path
     {:paid-reads-enabled? (boolean (opt :paid-reads-enabled?))
      :legacy-http-sunset-enforced? (boolean (or (opt :legacy-http-sunset-enforced?) env-enforced?))
      :legacy-http-sunset-epoch (or (opt :legacy-http-sunset-epoch) env-epoch)
      :current-epoch current-epoch})))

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
                   (when (and body-bytes (pos? (fressian/count-bytes body-bytes)))
                     (:value (fressian/decode-wire-bounded body-bytes))))
        raw-ptr (when (map? parsed) (or (get parsed "pointer") (:pointer parsed) parsed))]
    (core-infra/normalize-artifact-pointer raw-ptr)))

(defn resolve-anchor-prev-target
  "Returns prior `:pointer/target` CID if `ptr` updates an `anchor/*` (or optional `witness/*`) pointer to a new CID."
  [inst ptr include-witness?]
  (let [pstr (str (:pointer/path ptr))]
    (when (or (str/starts-with? pstr "anchor/") (and include-witness? (str/starts-with? pstr "witness/")))
      (let [sid (or (:subnet-id inst) (:pointer/subnet ptr))
            prev-target (:pointer/target (or (record/state-resolve-pointer (:data inst) (str sid) (:pointer/path ptr))
                                             (record/state-resolve-pointer (:data inst) (:pointer/subnet ptr) (:pointer/path ptr))))]
        (when (and (string? prev-target) (not= prev-target (:pointer/target ptr))) prev-target)))))

(defn evaluate-chunk-store-quota
  "Resolves effective `:max-chunk-store-bytes` from config maps and runs `chunk-const/evaluate-chunk-quota`."
  [{:keys [committed-bytes staged-unhashed-bytes incoming-bytes config rt-config]}]
  (chunk-const/evaluate-chunk-quota
   {:committed-bytes (schema/long0 committed-bytes)
    :staged-unhashed-bytes (schema/long0 staged-unhashed-bytes)
    :incoming-bytes (schema/long0 incoming-bytes)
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
                       :diagnose {:fx/type :fx/diagnose :reason :admission-control-source-missing :source :staged-unhashed-bytes-atom}
                       :admitted-pressure-diag admitted-p-diag}
      (not (:ok? quota-res)) {:ok? false :kind :quota :status 507
                              :body {"ok" false "error" "chunk-store-quota-exceeded"
                                     "bytes_at_rest" (:bytes-at-rest quota-res) "quota_bytes" (:quota-bytes quota-res)}
                              :admitted-pressure-diag admitted-p-diag}
      (not (:ok? auth-res)) {:ok? false :kind :auth :status (if (:retryable? auth-res) 503 403)
                             :headers (when (:retryable? auth-res) {"Retry-After" "5"})
                             :body {"ok" false "error" (name (or (:error auth-res) :http-blob-auth-failed))}
                             :diagnose (:diagnose auth-res) :admitted-pressure-diag admitted-p-diag}
      :else {:ok? true :sender (:sender auth-res)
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
                 (schema/non-blank-str? raw-ct) raw-ct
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
                 snaps {:expected-pubkey pubkey :expected-nonce nonce :trusted-validators t-ep :min-finalized-epoch 0 :max-epoch-skew (:validator-quorum/inband-max-epoch-skew crypto/protocol-skew-policy)}))]
    (if-not (:ok? q-res)
      {:ok? false :error :validator-epoch-quorum-failed :detail (:error q-res)
       :diagnose {:fx/type :fx/diagnose :reason :validator-epoch-quorum-failed :detail (:error q-res) :responses (count snaps)}}
      (let [q-thresh (max 1 (long (Math/ceil (/ (* 2.0 (count t-ep)) 3.0))))
            agreed-set (set (:validators q-res))
            sorted-eps (->> snaps (filter #(contains? agreed-set (map-get % "validator_pubkey" :validator-pubkey)))
                            (keep #(map-get % "finalized_epoch" :finalized-epoch)) (map long) sort vec)
            agreed (if (seq sorted-eps) (nth sorted-eps (max 0 (- (count sorted-eps) q-thresh)))
                       (schema/long0 (get-in q-res [:snapshot :finalized-epoch])))]
        (if (and (integer? cur-ep) (< (long agreed) (long cur-ep)))
          {:ok? false :error :validator-epoch-regressive :current cur-ep :proposed agreed
           :diagnose {:fx/type :fx/diagnose :reason :validator-epoch-regressive :current cur-ep :proposed agreed}}
          {:ok? true :epoch agreed :quorum-count (:quorum-count q-res) :validators (:validators q-res)})))))

(defn parse-directory-post-payload
  "Parses `POST /directory/v1/*` Fressian or JSON body into `{:fressian? :pop-map :rotation-record}`."
  [{:keys [content-type body-bytes parse-json-fn]}]
  (let [fressian? (str/includes? (str/lower-case (str (or content-type ""))) "fressian")
        parsed (try (if fressian?
                      (:value (fressian/decode-wire-bounded body-bytes))
                      (parse-json-fn body-bytes))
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

(def identity->server-mldsa65-signer "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/identity->server-mldsa65-signer)

(defn init-server-env2-metrics
  "Pure initial server Envelope v2 live counters + bounded in-memory peer capability map."
  []
  {:env2-tx-count 0
   :env2-rx-count 0
   :env2-rejected-count 0
   :env2-v1-wire-retired-count 0
   :env2-forbidden-wire-backref 0
   :env2-sign-failed 0
   :wire-bounds-exceeded 0
   :env2-peer-caps {}})

(defn- classify-env2-wire-error
  [err-kw]
  (let [nm (when (keyword? err-kw) (name err-kw))]
    (cond
      (= err-kw :env2-v1-wire-retired) :env2-v1-wire-retired-count
      (= err-kw :env2-forbidden-wire-backref) :env2-forbidden-wire-backref
      (or (contains? #{:wire-bounds-exceeded :wire-depth-exceeded :wire-nodes-exceeded :wire-collection-len-exceeded} err-kw)
          (and nm (str/starts-with? nm "wire-max-"))) :wire-bounds-exceeded
      (contains? #{:env2-sign-failed :env2-missing-signer :env2-pqc-signer-required :env2-invalid-signer-principal} err-kw)
      :env2-sign-failed
      :else nil)))

(defn record-server-env2-metric-detailed
  "Pure Gate G-A (Wave 49b) reducer applying a metric event (`:tx-v2`, `:rx-v2`, `:rx-v1`,
   `:rejected-v2`) to `metrics-map`, returning `{:metrics :downgrade-rejected? :downgrade-diag}`.
   Unconditionally rejects `:rx-v1` with `:env2-v1-wire-retired` and counted Rule 5 diagnostic."
  ([metrics-map evt] (record-server-env2-metric-detailed metrics-map evt nil))
  ([metrics-map evt _policy]
   (let [base (if (map? metrics-map) metrics-map (init-server-env2-metrics))
         pass #(hash-map :metrics % :downgrade-rejected? false :downgrade-diag nil)]
     (if-not (map? evt)
       (pass base)
       (case (:type evt)
         :tx-v2
         (pass (update base :env2-tx-count inc0))

         :rx-v2
         (let [pid (:peer-id evt)
               root (when (schema/non-blank-str? pid)
                      (str/lower-case (str/trim pid)))
               caps (or (:env2-peer-caps base) {})
               caps' (cond
                       (nil? root) caps
                       (contains? caps root) caps
                       (>= (count caps) max-server-env2-peer-caps)
                       (assoc (dissoc caps (first (keys caps))) root {:min-v 1 :max-v 2})
                       :else (assoc caps root {:min-v 1 :max-v 2}))]
           (pass (-> base
                     (update :env2-rx-count inc0)
                     (assoc :env2-peer-caps caps'))))

         :rx-v1
         (let [pid (:peer-id evt)
               ph (when (schema/non-blank-str? pid)
                    (subs (crypto/sha256-hex (fressian/utf8->bytes (str/lower-case (str/trim pid)))) 0 16))
               diag (cond-> {:fx/type :fx/diagnose
                             :reason :env2-v1-wire-retired}
                      ph (assoc :peer-hash ph)
                      (keyword? (:event-type evt)) (assoc :event-type (:event-type evt)))
               next-m (-> base
                          (update :env2-rejected-count inc0)
                          (update :env2-v1-wire-retired-count inc0))]
           {:metrics next-m :downgrade-rejected? true :downgrade-diag diag})

         :rejected-v2
         (let [spec (classify-env2-wire-error (:error evt))]
           (pass (cond-> (update base :env2-rejected-count inc0)
                   spec (update spec inc0))))

         (pass base))))))

(defn record-server-env2-metric
  "Pure reducer applying a Wave 49b metric event to `metrics-map`."
  ([metrics-map evt] (record-server-env2-metric metrics-map evt nil))
  ([metrics-map evt policy]
   (:metrics (record-server-env2-metric-detailed metrics-map evt policy))))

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
        cs-flags (cell-shadow/parse-cell-shadow-flags v)
        explicit-cli-keys (set (keep (fn [[flag k]]
                                       (when (some #(or (= % flag) (str/starts-with? % (str flag "="))) v) k))
                                     [["--envelope-v2-read" :envelope-v2-read?]
                                      ["--envelope-v2-pin-enforce" :envelope-v2-pin-enforce?]
                                      ["--pre-auth-cookie-enforce" :pre-auth-cookie-enforce?]
                                      ["--pre-auth-cookie-force" :pre-auth-cookie-force?]
                                      ["--cell-shadow-mode" :cell-shadow-mode]]))]
    (doseq [[label res] [["Envelope v2" env2-flags]
                         ["pre-auth cookie" ck-flags]
                         ["cell-shadow" cs-flags]]]
      (when-not (:ok? res)
        (throw (ex-info (str "Invalid " label " CLI flag " (:flag res) ": " (pr-str (:value res))) res))))
    (reduce (fn [m [flag k]] (if (has-flag? flag) (assoc m k true) m))
            (cond-> (merge (select-keys env2-flags [:envelope-v2-read? :envelope-v2-pin-enforce?])
                           {:envelope-v2-emit? true}
                           (select-keys ck-flags [:pre-auth-cookie-enforce? :pre-auth-cookie-force?])
                           (select-keys cs-flags [:cell-shadow-mode]))
              (seq explicit-cli-keys) (assoc :explicit-cli-keys explicit-cli-keys)
              principal-id (assoc :principal-id principal-id)
              sig-alg (assoc :sig-alg sig-alg))
            [["--require-pqc-identity" :require-pqc-identity?]
             ["--require-pqc" :require-pqc?]
             ["--require-pqc-validator-qc" :require-pqc-validator-qc?]
             ["--enable-peer-devops-admin" :enable-peer-devops-admin?]
             ["--enable-vault-dac-issuance" :enable-vault-dac-issuance?]
             ["--enable-plugin-rpc" :enable-plugin-rpc?]
             ["--plugin-allow-describe" :plugin-allow-describe?]])))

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
  "Wave 50 / BIP-065 Wave 2A: Resolves effective full-node `--cell-shadow-mode` policy from `config`
   (`CLI > :domains :cell-shadow / :cell-shadow > :active-cutover`), failing closed on held modes."
  cell-shadow/resolve-config-cell-shadow-policy)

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
          [dec effs] (rt-adapter/step-atom-in!
                      defense-atom [:defense-state]
                      (fn [dst]
                        (let [d0 (or dst (defense/init-defense-state))
                              [d1 _ p-effs] (defense/update-adaptive-pressure
                                             d0 {:relay-legs-active active-cnt :now-ms now})
                              [d2 dec ck-effs] (defense/evaluate-dtls-pre-auth-cookie
                                                d1 {:transport-ip transport-ip
                                                    :cookie cookie
                                                    :ch1-hash-hex ch1-hash-hex
                                                    :now-ms now})]
                          [d2 [dec (into (vec p-effs) ck-effs)]])))]
      (when (fn? on-diagnose!)
        (doseq [eff effs] (on-diagnose! eff)))
      dec)))

(defn server-env2-metrics->statusz-map
  "Formats server Envelope v2 counters into the canonical Gate G-A (Wave 49b) wire JSON keys."
  [metrics-map]
  (let [m (if (map? metrics-map) metrics-map {})]
    {"env2_tx_count" (schema/long0 (:env2-tx-count m))
     "env2_rx_count" (schema/long0 (:env2-rx-count m))
     "env2_rejected_count" (schema/long0 (:env2-rejected-count m))
     "env2_v1_wire_retired_count" (schema/long0 (:env2-v1-wire-retired-count m))
     "env2_forbidden_wire_backref" (schema/long0 (:env2-forbidden-wire-backref m))
     "env2_sign_failed" (schema/long0 (:env2-sign-failed m))
     "wire_bounds_exceeded" (schema/long0 (:wire-bounds-exceeded m))}))

(defn format-validator-env2-statusz-suffix
  "Formats canonical key=value counter tokens for validator text `/statusz`."
  [metrics-map]
  (let [sz (server-env2-metrics->statusz-map metrics-map)]
    (str " env2_tx_count=" (get sz "env2_tx_count")
         " env2_rx_count=" (get sz "env2_rx_count")
         " env2_rejected_count=" (get sz "env2_rejected_count")
         " env2_v1_wire_retired_count=" (get sz "env2_v1_wire_retired_count")
         " env2_forbidden_wire_backref=" (get sz "env2_forbidden_wire_backref")
         " env2_sign_failed=" (get sz "env2_sign_failed")
         " wire_bounds_exceeded=" (get sz "wire_bounds_exceeded"))))

(defn- normalize-peer-host
  [raw]
  (when (schema/non-blank-str? raw)
    (-> (str/lower-case (str/trim raw))
        (str/replace #"^https?://" "")
        (str/split #"/" 2)
        first
        (str/split #":" 2)
        first)))

(defn- strip-ed25519-spki-prefix
  [pk]
  (when (schema/non-blank-str? pk)
    (let [s (str/lower-case (str/trim pk))]
      (if (and (= 88 (count s)) (str/starts-with? s principal/ed25519-spki-prefix-hex))
        (subs s 24)
        s))))

(defn- extract-entry-principal-id
  [entry val-keys-maps]
  (let [direct (cond
                 (string? entry) entry
                 (map? entry) (map-get entry "principal_id" :principal-id)
                 :else nil)]
    (if (schema/non-blank-str? direct)
      (str/trim direct)
      (when (map? entry)
        (when-let [pk (or (:pubkey entry) (:pubkey-hex entry) (get entry "pubkey"))]
          (let [pk-lc (str/lower-case (str/trim (str pk)))
                raw64 (strip-ed25519-spki-prefix pk-lc)]
            (some (fn [vm]
                    (when (map? vm)
                      (when-let [ve (or (get vm pk-lc) (get vm raw64))]
                        (let [pid (if (string? ve) ve (map-get ve "principal_id" :principal-id))]
                          (when (schema/non-blank-str? pid)
                            (str/trim pid))))))
                  val-keys-maps)))))))

(defn resolve-server-destination-peer-id
  "Pure Wave 30A r2 / 31A helper resolving a destination hostname or node-id (e.g. `\"ns1.bitecho.org\"`,
   `\"node1\"`, or URL) to its verified ML-DSA-65 `principal-id` from config/live-state (`:peer-principals`,
   `:nodes`, `:cluster :nodes`, `:validator-keys`, `:validator :validator-keys` — including the deployed
   2-hop `:cluster :nodes :pubkey` SPKI -> raw-64 `:validator-keys` join) so outbound
   `select-outbound-wire-version` matches `:env2-peer-caps` learned via authenticated `:rx-v2`."
  [raw-peer-id cfg live-state env2-metrics]
  (when (schema/non-blank-str? raw-peer-id)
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
  "Pure Gate G-A (Wave 49b) single-authority outbound Envelope v2 opts builder for server shells.
   Defaults unconditionally to `:v 2` (`read/emit/pin-enforce = true`) at `t=0`."
  [{:keys [rt live-state cfg identity peer-id peer-supports-v2? env2-metrics net-uri epoch skip-wire-bytes?]}]
  (let [pol (core-infra/resolve-full-node-effective-env2-policy rt live-state cfg)
        emit? (if (contains? pol :envelope-v2-emit?) (boolean (:envelope-v2-emit? pol)) true)
        signer (when emit? (identity->server-mldsa65-signer (or identity rt)))
        caps (or (:env2-peer-caps env2-metrics) {})
        eff-cfg (or cfg rt)
        eff-peer-id (resolve-server-destination-peer-id peer-id eff-cfg live-state env2-metrics)
        eff-net (or net-uri (:network-uri cfg) (:network-uri rt))]
    (cond-> {:envelope-v2-emit? emit?
             :envelope-v2-read? (if (contains? pol :envelope-v2-read?) (boolean (:envelope-v2-read? pol)) true)
             :envelope-v2-pin-enforce? (if (contains? pol :envelope-v2-pin-enforce?) (boolean (:envelope-v2-pin-enforce? pol)) true)}
      signer (assoc :mldsa65-signer signer)
      (seq caps) (assoc :env2-state {:emit-v2? emit? :peer-caps caps})
      (schema/non-blank-str? eff-peer-id) (assoc :peer-id eff-peer-id)
      (some? peer-supports-v2?) (assoc :peer-supports-v2? (boolean peer-supports-v2?))
      (schema/non-blank-str? eff-net) (assoc :net-uri eff-net)
      (integer? epoch) (assoc :epoch (long epoch))
      (true? skip-wire-bytes?) (assoc :skip-wire-bytes? true))))

(defn wrap-server-agent-event-and-track
  "Wraps an outbound server agent event via `core-mesh/wrap-agent-event-detailed` (strictly `:v 2`),
   encodes canonical wire bytes (unless `:skip-wire-bytes? true`), and fails closed if PQC signer
   is missing or signing fails (NEVER falls back to `:v 1`)."
  [event auth-pub auth-priv dac wrap-opts]
  (let [res (core-mesh/wrap-agent-event-detailed event auth-pub auth-priv dac wrap-opts)]
    (if (and (:ok? res) (= :v2 (:wire-version res)) (map? (:envelope res)))
      (let [wire-bytes (when-not (true? (:skip-wire-bytes? wrap-opts))
                         (core-mesh/encode-agent-envelope-wire (:envelope res)))]
        (cond-> {:ok? true
                 :envelope (:envelope res)
                 :wire-version :v2
                 :metric-event {:type :tx-v2}}
          wire-bytes (assoc :wire-bytes wire-bytes)))
      (let [err (or (:error res) (:reason res) :env2-sign-failed)
            diag (or (:diagnose res)
                     {:fx/type :fx/diagnose :reason err :detail err})]
        {:ok? false
         :envelope nil
         :wire-version nil
         :error err
         :metric-event {:type :rejected-v2 :error err}
         :diagnose diag}))))

(defn- env2-rejection-error?
  [err-kw]
  (boolean (and (keyword? err-kw) (not= err-kw :wire-malformed))))

(defn agent-envelope-candidate?
  "True iff `env` is a retired v1 agent envelope map (`:event {:type kw}`) or a v2 Envelope candidate map."
  [env]
  (boolean
   (and (map? env)
        (or (and (map? (:event env)) (keyword? (get-in env [:event :type])))
            (env2/envelope-v2-candidate-map? env)))))

(defn project-relay-forward-envelope
  "Projects a decoded relay envelope (`:v 2` or internal map) into `{:v2-ev :ev-type :gossip-msg :sub-id}`
   for colocated validator forwarding across JVM `http.clj` and Node.js `full_node_main.cljs`."
  [env]
  (let [v2? (and (map? env) (= 2 (:v env)) (map? (:body env)))
        body (when v2? (:body env))
        inner (when (and v2? (= :rpc/call (:t env)) (= :bitecho.env2/agent-event (:op body)))
                (get-in body [:payload :event]))
        ev-type (if v2?
                  (case (:t env)
                    :gossip/msg (if (= :receive-gossip (:kind body)) :receive-gossip :broadcast)
                    :rpc/call (or (:type inner) :rpc-req)
                    :session/msg (if (contains? env2/valid-session-msg-kinds (:kind body)) (:kind body) :session-msg)
                    (:t env))
                  (when (map? env) (or (get-in env [:event :type]) (:type env))))
        gossip-msg (if v2?
                     (case (:t env) :gossip/msg (:body body) :rpc/call (:message inner) nil)
                     (when (map? env)
                       (if (= :receive-gossip ev-type)
                         (or (get-in env [:event :message]) (:message env))
                         (or (:message env) (get-in env [:event :message])))))
        sub-id (or (when v2? (or (:subnet body) (:subnet env) (:subnet-id inner)))
                   (when (map? env) (or (:subnet env) (:subnet-id env) (get-in env [:event :subnet-id])))
                   "global")]
    {:v2-ev (when v2? (or inner env)) :ev-type ev-type :gossip-msg gossip-msg :sub-id sub-id}))

(defn unwrap-server-agent-event-and-track
  "Unwraps an inbound `:v 2` agent envelope via canonical `env2/admit-wire-frame`."
  [raw-msg unwrap-opts]
  (let [r (env2/admit-wire-frame raw-msg (assoc (if (map? unwrap-opts) unwrap-opts {}) :mode :agent-event))
        u (:event r)]
    (if (and (:ok? r) (map? u) (= 2 (:envelope-version u)))
      {:unwrapped u :wire-version :v2 :effects (:effects r)
       :metric-event {:type :rx-v2 :peer-id (:sender u) :authenticated? (boolean (schema/non-blank-str? (:sender u)))}}
      (let [err-kw (:error r)
            retired? (= :env2-v1-wire-retired err-kw)
            eff-err (cond retired? :env2-v1-wire-retired (env2-rejection-error? err-kw) err-kw :else :wire-malformed)]
        {:unwrapped nil :wire-version (if retired? :v1 :v2) :error eff-err
         :metric-event {:type :rejected-v2 :error eff-err}
         :diagnose (:diagnose r) :effects (:effects r)}))))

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

(defn run-genesis-reset-cli!
  "Shared GATE-C2A offline `genesis-reset` CLI runner."
  [args {:keys [read-file! write-file! emit! exit! apply-fn sanitize-fn] :or {sanitize-fn identity}}]
  (let [v (vec (or args []))
        arg (fn [f]
              (let [p (str f "=")]
                (or (some #(when (and (string? %) (str/starts-with? % p)) (subs % (count p))) v)
                    (some (fn [[a b]] (when (= f a) b)) (partition 2 1 v)))))
        fmt (fn [res]
              (if (:ok? res)
                (let [{:keys [network-generation active-cells total-supply-pre total-supply-post
                              preserved-accounts cell-shadow-mode]} (:summary res)]
                  {:ok true :state_digest (:state-digest res) :lifted_cells_cid (:lifted-cells-cid res)
                   :network_generation network-generation :active_cells active-cells
                   :total_supply_pre total-supply-pre :total_supply_post total-supply-post
                   :preserved_accounts preserved-accounts :cell_shadow_mode (name cell-shadow-mode)})
                (merge {:ok false :error (name (or (:error res) :genesis-reset-failed))}
                       (select-keys res [:cause :detail :message]))))
        fail! #(do (emit! (fmt %)) (exit! 1))
        dec-f (fn [p]
                (let [[u8 s] (read-file! p)
                      tm (fn [f] (try (let [d (f u8)] (when (map? d) d)) (catch #?(:clj Exception :cljs :default) _ nil)))]
                  [u8 (or (tm fressian/decode) (tm fressian/decode-local-persistence-wire) (edn/read-string s))]))]
    (try
      (let [[in-s ptr-p acct-p out-s] (mapv arg ["--in-snapshot" "--reset-pointer" "--preserved-accounts" "--out-snapshot"])]
        (if-not (and in-s ptr-p acct-p out-s)
          (fail! {:error :missing-required-flag})
          (let [[_ in-m] (dec-f in-s)
                [_ ptr] (dec-f ptr-p)
                [a-u8 a-m] (dec-f acct-p)
                blob (if (:cid a-m) a-m {:bytes a-u8 :accounts (or (:preserved-accounts a-m) a-m)})
                res (apply-fn (core-mesh/restore-unserializable-state in-m) ptr blob
                              {:target-mode (keyword (or (arg "--cell-shadow-mode") "active-cutover"))})]
            (if-not (:ok? res)
              (fail! res)
              (let [st (:state res)
                    out-bytes (core-mesh/encode-snapshot-bytes (sanitize-fn st))
                    rt (core-mesh/decode-snapshot-bytes out-bytes)]
                (if (and (map? rt) (= (count (:cells st)) (count (:cells rt))))
                  (do (write-file! out-s out-bytes) (emit! (fmt res)))
                  (fail! {:error :genesis-reset-roundtrip-failed})))))))
      (catch #?(:clj Exception :cljs :default) e
        (fail! {:error :genesis-reset-exception
                :message #?(:clj (.getMessage e) :cljs (or (.-message e) (str e)))})))))

;; =============================================================================
;; 13. Gate G-D3: Mechanical Shell Collapse (Statusz, Relay, Artifact, Faucet, RPC & Telemetry)
;; =============================================================================

(defn build-https-redirect-location
  "Pure 308 HTTPS redirect URL builder from `Host` header, default domain, port, and raw URL."
  [host-hdr default-domain bound-https-port raw-url]
  (let [raw-host (if (schema/non-blank-str? host-hdr) host-hdr (or default-domain "localhost"))
        host (first (str/split (str raw-host) #":"))
        port-suf (if (and bound-https-port (not= (long bound-https-port) 443))
                   (str ":" bound-https-port)
                   "")]
    (str "https://" host port-suf raw-url)))

(defn parse-config-pointer-body
  "Parses `/config/v1/stage` EDN or JSON request body into a pointer map, or `nil`."
  [raw-str parse-json-fn]
  (try
    (let [trimmed (str/trim (str (or raw-str "")))]
      (when-not (str/blank? trimmed)
        (if (str/starts-with? trimmed "{:")
          (edn/read-string {:readers {}} trimmed)
          (when parse-json-fn
            (let [parsed (parse-json-fn trimmed)]
              (if (map? (:pointer parsed)) (:pointer parsed) parsed))))))
    (catch #?(:clj Exception :cljs :default) _ nil)))

(defn build-config-stage-response
  "Formats `deploy/stage-config-pointer` outcome into `{:status :body}`."
  [chk]
  (if-not (:ok? chk)
    {:status 403
     :body {:ok false :error (name (or (:error chk) :config-pointer-rejected))}}
    (let [p (:pointer chk)]
      {:status 200
       :body {:ok true
              :staged true
              :idempotent (boolean (:idempotent? chk))
              :config_hash (:config-hash p)
              :seq (:seq p)
              :activate_at_epoch (:activate-at-epoch p)}})))

(defn build-public-status-snapshot
  "Pure builder for `/status` public status snapshot via `incident/build-status-snapshot`."
  [sub config fin-ep now-ms]
  (let [le (:leader-election sub)
        peers (get-in config [:cluster :nodes] {})
        healthy (or (:healthy-nodes le) #{})
        relays (mapv (fn [[nid cfg]]
                       {:url (or (:http-url cfg) (str "https://" (name nid) ".bitecho.org"))
                        :status (if (contains? healthy nid) :healthy :degraded)
                        :ewma-rtt-ms 0.0
                        :finalized-epoch fin-ep})
                     peers)
        rel-seq (record/state-min-seq (:data sub) "bitecho.org/infra" "web/app/release")]
    (incident/build-status-snapshot
     {:finalized-epoch fin-ep
      :release-seq rel-seq
      :relays relays
      :updated-at-ms now-ms})))

(defn build-full-node-statusz-payload
  "Pure full-node `/statusz` contract builder consolidating security_flags, cell_shadow,
   envelope_v2, config_pointer, diagnostics, off-heap attribution, storage, defense, and latency."
  [{:keys [runtime version node-id sub fin-ep egress memory has-mem-raw? max-old-space-mb
           heap-spaces rt-metrics ab-dm pt-reg tcp-socket-wraps open-fds cfg rt live-st
           shell-summaries telem-missing-cnt all-missing agent-conns-cnt live-agent-conns-cnt
           ice-pwds-cnt hot-blob-bytes relay-q-bytes dc-q-bytes scratch-ab-bytes st-ab-bytes
           dc-sess-ab-bytes tls-ab-bytes mem-acct storage-metering-state voucher-ledger-state
           validator-keys kernel-diagnostics now-ms]}]
  (let [le (:leader-election sub)
        blob-store (get-in sub [:data :blobs])
        opt #(or (get cfg %) (get rt %))
        sid (or (opt :subnet-id) (:subnet-id sub) "devnet.bitecho.org")
        dac-anchors (opt :trusted-dac-anchors)
        env2-pol (core-infra/resolve-full-node-effective-env2-policy rt live-st cfg)
        cs-mode (cell-shadow/resolve-cell-mode (or live-st cfg))
        env2-sz (server-env2-metrics->statusz-map (:env2-metrics rt-metrics))
        dm (:diagnostics rt-metrics)
        dg #(long (get dm % 0))
        kdiag (or kernel-diagnostics
                  (get-in rt-metrics [:validator-kernel :diagnostics])
                  (get-in live-st [:kernel :diagnostics])
                  {:dropped 0 :causes {} :info {}})
        k-dropped (long (or (:dropped kdiag) 0))
        base {:ok true
              :runtime (or runtime "nodejs")
              :version version
              :node_id (name (or node-id :ns3))
              :role (name (or (:role le) :standalone))
              :leader (str (or (:leader-id le) :none))
              :term (schema/long0 (:term le))
              :epoch fin-ep
              :finalized_epoch fin-ep
              :healthy (count (or (:healthy-nodes le) #{}))
              :egress_bytes egress
              :pointer_count (count (record/state-all-pointers (:data sub)))
              :memory (cond-> (assoc memory
                                     :gc_pause_ms (long (:last-gc-pause-ms rt-metrics 0))
                                     :array_buffers_bytes (:array-buffers-bytes memory)
                                     :external_bytes (:external-bytes memory))
                        (number? max-old-space-mb) (assoc :max_old_space_mb max-old-space-mb)
                        (seq heap-spaces) (assoc :heap_spaces heap-spaces))
              :passthrough {:active_pairs (count (:active-pairs pt-reg))
                            :draining_pairs (count (:draining-order pt-reg))
                            :active_drain_timers (long (:active-timers pt-reg 0))
                            :tcp_socket_wraps tcp-socket-wraps
                            :open_fds open-fds}
              :security_flags
              (flags/security-flags->wire
               (flags/build-security-flags-echo
                (into {:subnet-id sid
                       :subnet-id-overridden? (boolean (and (some? (:subnet-id cfg))
                                                            (not= (:subnet-id cfg) "devnet.bitecho.org")))
                       :trusted-dac-anchors dac-anchors
                       :trusted-dac-anchors-provenance (if (seq dac-anchors) :config :default)
                       :keystore-security-tier (or (:keystore-security-tier rt) :ephemeral-memory)
                       :require-pqc-validator-qc? (boolean (or (:require-pqc-validator-qc? cfg)
                                                               (get-in cfg [:validator :require-pqc-validator-qc?])
                                                               (:require-pqc-validator-qc? rt)))
                       :validator-pqc-qc-ready? (boolean (and (:mldsa65-ready? rt) (seq validator-keys)))
                       :envelope-v2-read? (boolean (:envelope-v2-read? env2-pol true))
                       :envelope-v2-emit? (boolean (:envelope-v2-emit? env2-pol true))
                       :envelope-v2-pin-enforce? (boolean (:envelope-v2-pin-enforce? env2-pol true))
                       :pre-auth-cookie-enforce? (boolean (get-in rt-metrics [:defense-state :policy :pre-auth-cookie-enforce?]))
                       :pre-auth-cookie-force? (boolean (get-in rt-metrics [:defense-state :policy :pre-auth-cookie-force?]))
                       :cell-shadow-mode cs-mode
                       :datalog-service-settlement-mode (or (opt :datalog-service-settlement-mode) :burn)}
                      (concat (map (fn [k] [k (opt k)])
                                   [:trusted-deploy-authorities :pin-version :auto-update-pointer :principal-id :sig-alg])
                              (map (fn [k] [k (boolean (opt k))])
                                   [:require-pqc-identity? :require-pqc? :enable-datalog-service-gateway?
                                    :enable-vault-dac-issuance? :enable-plugin-rpc? :plugin-allow-describe?
                                    :enable-peer-devops-admin?])))))
              :cell_shadow (cell-shadow/shadow-status-summary (:cell-shadow live-st) cs-mode (:cells live-st))
              :envelope_v2 env2-sz
              :config_pointer (when live-st (deploy/statusz-config-pointer-summary live-st))
              :diagnostics
              (merge
               (into {:runtime (:runtime shell-summaries) :http (:http shell-summaries)
                      :dns (:dns shell-summaries) :smtp (:smtp shell-summaries)
                      :snapshot_encode_cpu_ms (schema/long0 (:snapshot-encode-cpu-ms rt-metrics))
                      :snapshot_encode_wall_ms (schema/long0 (:snapshot-encode-wall-ms rt-metrics))
                      :snapshot_encode_cpu_wall_ratio (:snapshot-encode-cpu-wall-ratio rt-metrics)
                      :cpu_throttle_suspected (boolean (:cpu-throttle-suspected? rt-metrics))
                      :ab_dedup_cache_hits (long (get ab-dm :ab-dedup-cache-hits 0))
                      :ab_dedup_cache_misses (long (get ab-dm :ab-dedup-cache-misses 0))
                      :telemetry_source_missing telem-missing-cnt
                      :missing_sources (mapv #(if (keyword? %) (subs (str %) 1) (str %)) all-missing)
                      :kernel_dropped k-dropped
                      :kernel_diagnostics {:dropped k-dropped
                                           :causes (or (:causes kdiag) {})
                                           :info (or (:info kdiag) {})}}
                     (map (fn [k] [(keyword (str/replace (name k) "-" "_")) (dg k)])
                          [:event-loop-lag-high :snapshot-encode-slow :snapshot-encode-backoff-shedding
                           :pointer-snapshot-backoff-shedding :pointer-snapshot-shutdown-flushed
                           :host-cpu-throttle-detected :peer-heartbeat-probe-backed-off
                           :peer-artifact-replicate-perm-rejected :artifact-http-shed-peer-replication-paced
                           :cold-blob-write-queue-full :snapshot-shutdown-flush-skipped-fresh
                           :snapshot-orphan-tmp-cleaned :agent-conn-idle-reaped]))
               (into {} (map (fn [[k v]] [(keyword k) v])) env2-sz))}]
    (status-core/merge-full-node-statusz-contract
     base
     {:runtime :full-node
      :network-generation (long (or (:network-generation live-st)
                                    (get-in live-st [:config :network-generation])
                                    (:network-generation cfg)
                                    1))
      :network-genesis-cid (or (:network-genesis-cid live-st)
                               (get-in live-st [:config :network-genesis-cid])
                               (:network-genesis-cid cfg))
      :lock-state (:lock-state rt)
      :max-old-space-mb max-old-space-mb
      :os (:os-telemetry rt-metrics)
      :os-threshold-counts (get-in rt-metrics [:os-threshold-state :counts])
      :off-heap-attribution (into {:agent-conns-count agent-conns-cnt
                                   :peer-ice-pwds-count ice-pwds-cnt
                                   :passthrough-active-pairs (count (:active-pairs pt-reg))
                                   :hot-blob-cache-bytes hot-blob-bytes
                                   :relay-queue-bytes relay-q-bytes
                                   :datachannel-queue-bytes dc-q-bytes
                                   :snapshot-scratch-ab-bytes scratch-ab-bytes
                                   :state-machine-ab-bytes st-ab-bytes
                                   :datachannel-session-ab-bytes dc-sess-ab-bytes
                                   :tls-http-static-ab-bytes tls-ab-bytes
                                   :array-buffers-bytes (when has-mem-raw? (:array-buffers-bytes memory))
                                   :external-bytes (when has-mem-raw? (:external-bytes memory))
                                   :missing-sources all-missing}
                                  (map (fn [k] [k (get mem-acct k)]))
                                  [:node-runtime-baseline-ab-bytes :v8-pending-gc-ab-bytes
                                   :attributed-array-buffers-bytes :unattributed-array-buffers-bytes
                                   :unattributed-ab-pct :unattributed-rss-bytes-heuristic])
      :storage {:state-bytes (long (:last-snapshot-bytes rt-metrics 0))
                :cache-bytes (schema/long0 hot-blob-bytes)
                :cache-entries (count (or (:entries blob-store) {}))
                :cache-budget-bytes (schema/long0 (:max-hot-bytes blob-store))}
      :defense (defense/defense-status-summary
                 (:defense-state rt-metrics)
                 {:relay-legs-active (schema/long0 live-agent-conns-cnt)
                  :now-ms now-ms})
      :storage-rpc-metering (transport-rpc/storage-metering-status-summary
                             storage-metering-state
                             (transport-rpc/resolve-storage-metering-policy cfg)
                             voucher-ledger-state)
      :latency {:event-loop-lag-ms (:loop-lag-samples rt-metrics)
                :snapshot-encode-ms (:snapshot-encode-samples rt-metrics)}})))

(defn extract-relay-send-envelope
  "Extracts `{:parsed-json :envelope :async-rpc?}` from a `/relay/v1/send` body."
  [{:keys [content-type body-bytes first-byte parse-json-fn]}]
  (let [ct (str (or content-type ""))
        json-hint? (or (str/includes? (str/lower-case ct) "application/json")
                       (= 0x7B first-byte))
        parsed-json (when (and json-hint? parse-json-fn)
                      (parse-json-fn body-bytes))
        env (if (map? parsed-json)
              (or (get parsed-json "envelope_hex") (get parsed-json "envelope") parsed-json)
              body-bytes)]
    {:parsed-json parsed-json
     :envelope env
     :async-rpc? (boolean (and (map? parsed-json) (get parsed-json "async")))}))

(defn relay-auth-error-status
  "Maps relay poll/ack auth rejection error to HTTP 503 (`:poll-epoch-unsynced`) or 403."
  [err]
  (if (= :poll-epoch-unsynced err) 503 403))

(defn- build-relay-auth-event
  [ev-type m ks current-epoch now-ms]
  (cond-> (assoc (select-keys m (into [:pubkey :nonce :signature] ks))
                 :type ev-type :now-ms now-ms)
    (some? (:raw-poll-epoch m)) (assoc :poll-epoch (:raw-poll-epoch m))
    (integer? current-epoch) (assoc :current-epoch current-epoch)))

(defn build-relay-poll-event
  "Builds canonical `:relay-poll` reducer event from `parse-relay-poll-inputs` result."
  [m current-epoch now-ms]
  (cond-> (build-relay-auth-event :relay-poll m [:since-seq :since-broadcast-seq] current-epoch now-ms)
    (seq (:subnets m)) (assoc :subnets (:subnets m))))

(defn build-relay-ack-event
  "Builds canonical `:relay-ack` reducer event from `parse-relay-ack-inputs` result."
  [m current-epoch now-ms]
  (cond-> (build-relay-auth-event :relay-ack m [:ack-seq] current-epoch now-ms)
    (pos? (schema/long0 (:ack-broadcast-seq m))) (assoc :ack-broadcast-seq (:ack-broadcast-seq m))))

(defn merge-cached-chain-state-snapshots
  "Merges freshly fetched validator snapshots with non-stale (<60s) cached snapshots, fresh-wins."
  [v-snaps cached now-ms]
  (if (and (< (count v-snaps) 4)
           cached
           (< (- (long now-ms) (schema/long0 (:cached-at-ms cached))) 60000))
    (let [fresh-by-val (into {} (map (fn [s] [(:validator-pubkey s) s]) v-snaps))
          cached-by-val (into {} (map (fn [s] [(:validator-pubkey s) s]) (:snapshots cached)))]
      (vec (vals (merge cached-by-val fresh-by-val))))
    v-snaps))

(defn build-relay-chain-state-response
  "Formats `/relay/v1/chain-state` JSON response map (keyword keys for Node, string keys for JVM)."
  [{:keys [pubkey snapshots epoch min-signaling-burn bootstrap include-runtime-tip? tip-seq root string-keys?]}]
  (if string-keys?
    (cond-> {"ok" true
             "pubkey" pubkey
             "snapshots" (vec (or snapshots []))
             "min_signaling_burn" (schema/long0 min-signaling-burn)
             "bootstrap" bootstrap}
      include-runtime-tip? (assoc "epoch" (or epoch 1)
                                  "tip_seq" (or tip-seq 0)
                                  "root" (or root "")))
    {:ok true
     :pubkey pubkey
     :snapshots (vec (or snapshots []))
     :epoch (long (or epoch 1))
     :min_signaling_burn (schema/long0 min-signaling-burn)
     :bootstrap bootstrap}))

(defn execute-relay-send-body!
  "Cross-platform `POST /relay/v1/send` body processor shared by JVM `shell/http.clj` and
   Node.js `full_node_main.cljs`: v1 downgrade check, RPC inline/async dispatch,
   `relay/reduce-relay`, artifact ingest, validator/agent forwarding, peer replication,
   waiter notification, and response emission."
  [{:keys [env async-rpc? replicated? v1-res config rpc-ctx relay-atom now-ms current-epoch
           rot-reg reduce-relay! on-ingest-artifact! on-forward-validator! on-forward-agent!
           on-replicate! on-wake-waiters! send-json! send-err!]}]
  (if (:downgrade-rejected? v1-res)
    (send-err! 403 (name (or (:reason (:downgrade-diag v1-res)) :env2-v1-wire-retired)))
    (let [rpc-out (transport-rpc/try-dispatch-relay-rpc-envelope
                   env rpc-ctx (build-relay-rpc-dispatch-opts config async-rpc?))]
      (if (:handled? rpc-out)
        (if (:enqueue-poll? rpc-out)
          (let [rpc-res (:rpc-res rpc-out)
                norm-sender (relay/normalize-pubkey-hex (:sender rpc-out))]
            (swap! relay-atom
                   (fn [st]
                     (:state (relay/enqueue-rpc-res-item st norm-sender (:rpc-res-bytes rpc-out) (:req-id rpc-res) now-ms))))
            (on-wake-waiters! norm-sender false)
            (send-json! 200 {"ok" true "queued" true "async" true "req_id" (:req-id rpc-res)}))
          (let [{:keys [status body]} (build-relay-rpc-inline-response rpc-out)]
            (send-json! status body)))
        (let [sub-ev (cond-> {:type :relay-submit :envelope env :now-ms now-ms}
                       (integer? current-epoch) (assoc :current-epoch current-epoch)
                       (map? rot-reg) (assoc :rotation-registry rot-reg))
              r (reduce-relay! sub-ev)]
          (if (:ok? r)
            (do
              (when on-ingest-artifact! (on-ingest-artifact! env now-ms))
              (when (and (not replicated?) on-forward-validator!)
                (doseq [eff (:effects r) :when (= :forward-to-validators (:op eff))]
                  (on-forward-validator! eff)))
              (when on-forward-agent!
                (doseq [eff (:effects r) :when (= :forward-to-agents (:op eff))]
                  (on-forward-agent! eff)))
              (when (and on-replicate! (relay/should-replicate-to-peers? r {:replicated? replicated?}))
                (on-replicate!))
              (on-wake-waiters!
               (or (get-in r [:response "recipient"])
                   (some #(when (= :forward-to-validators (:op %)) (:recipient %)) (:effects r)))
               (boolean (get-in r [:response "broadcast"])))
              (send-json! 200 (:response r)))
            (send-json! (classify-relay-send-error-status (:error r)) (:response r))))))))

(defn resolve-max-artifact-blob-bytes
  "Resolves clamped max artifact blob upload size from `config` against `chunk-const/max-chunk-bytes`."
  [config]
  (let [req-max (long (or (get-in config [:http :max-artifact-blob-bytes])
                          chunk-const/max-chunk-bytes))]
    (:value (chunk-const/clamp-cap :max-chunk-bytes chunk-const/max-chunk-bytes req-max))))

(defn execute-artifact-pointer-get!
  "Cross-platform `GET/HEAD /artifact/v1/pointer` responder."
  [{:keys [inst req-subnet req-path send-json! send-edn!]}]
  (let [ptr (core-infra/lookup-hosted-pointer inst req-subnet req-path)
        pr (build-pointer-get-response {:ptr ptr :subnet (or req-subnet (:subnet-id inst)) :path req-path})]
    (if (:body-json pr)
      (send-json! (:status pr) (:body-json pr))
      (send-edn! (:status pr) (:headers pr) (:body-edn pr)))))

(defn execute-faucet-endpoint!
  "Cross-platform `/faucet/v1/{challenge,claim,spend-dac}` dispatcher shared by JVM `shell/http.clj`
   and Node.js `full_node_main.cljs`."
  [{:keys [clean-path method config faucet-atom query-params now-ms
           on-before-challenge! on-before-spend-dac! read-body! parse-json-fn
           resolve-claim-epoch-fn resolve-spend-dac-epoch-fn
           step-faucet! on-claim-ok! on-spend-dac-ok! send-json! send-405! send-404!]}]
  (cond
    (= clean-path "/faucet/v1/challenge")
    (do
      (when on-before-challenge! (on-before-challenge!))
      (let [issue! (fn [body-bytes]
                     (let [body-json (when body-bytes (parse-json-fn body-bytes))
                           net-uri (or (get body-json "network_uri") (get query-params "network_uri")
                                       (:network-uri config) "devnet.bitecho.org")
                           nonce (fressian/bytes->hex (crypto/random-bytes 16))
                           ch (:challenge (step-faucet! faucet-atom #(faucet/issue-faucet-challenge
                                                                      %
                                                                      {:network-uri net-uri
                                                                       :nonce nonce}
                                                                      now-ms)))]
                       (send-json! 200 {"ok" true "challenge" ch})))]
        (if (= method :POST) (read-body! 16384 false issue!) (issue! nil))))

    (= clean-path "/faucet/v1/claim")
    (if (not= method :POST)
      (send-405!)
      (read-body!
       65536 true
       (fn [body-bytes]
         (let [claim-req (build-faucet-claim-req
                          (parse-json-fn body-bytes)
                          {:default-net-uri (:network-uri config) :epoch (resolve-claim-epoch-fn)})
               claim-res (step-faucet! faucet-atom #(faucet/reduce-faucet-claim % claim-req now-ms))
               {:keys [status body]} (build-faucet-claim-response claim-res)]
           (when (and (:ok? claim-res) on-claim-ok!) (on-claim-ok! claim-res))
           (send-json! status body)))))

    (= clean-path "/faucet/v1/spend-dac")
    (if (not= method :POST)
      (send-405!)
      (do
        (when on-before-spend-dac! (on-before-spend-dac!))
        (read-body!
         65536 true
         (fn [body-bytes]
           (let [body-json (parse-json-fn body-bytes)
                 sd-req (build-faucet-spend-dac-req
                         body-json
                         {:default-net-uri (:network-uri config) :epoch (resolve-spend-dac-epoch-fn body-json)})
                 sd-res (step-faucet! faucet-atom #(faucet/reduce-faucet-spend-dac-issue % sd-req now-ms))
                 fwd-targets (when (and (:ok? sd-res) on-spend-dac-ok!) (on-spend-dac-ok! sd-res))
                 {:keys [status body]} (build-faucet-spend-dac-response sd-res {:fwd-targets fwd-targets})]
             (send-json! status body))))))

    :else (send-404!)))

(defn resolve-server-node-role
  "Resolves canonical server RPC role (`:validator` or `:relay`)."
  [rt config]
  (if (or (:validator-node rt)
          (= :validator (:role rt))
          (= :validator (:role config)))
    :validator
    :relay))

(defn build-effective-rpc-config
  "Normalizes effective RPC config inheriting runtime datalog/paid-read options and default DAC anchors."
  [base-cfg rt subnet-st include-default-validators?]
  (let [cfg (or base-cfg {})]
    (cond-> cfg
      (and include-default-validators? (empty? (:trusted-dac-anchors cfg)))
      (assoc :trusted-dac-anchors
             (into (transport-rpc/resolve-trusted-dac-anchors cfg subnet-st)
                   [core-infra/k-node1-validator-pubkey
                    core-infra/k-node2-validator-pubkey
                    core-infra/k-node3-validator-pubkey]))
      (some? (:paid-reads-enabled? rt))
      (assoc :paid-reads-enabled? (boolean (:paid-reads-enabled? rt)))
      (and (nil? (:datalog-ech-cost-opts cfg)) (:datalog-ech-cost-opts rt))
      (assoc :datalog-ech-cost-opts (:datalog-ech-cost-opts rt))
      (and (nil? (:datalog-require-paid? cfg)) (:datalog-require-paid? rt))
      (assoc :datalog-require-paid? (:datalog-require-paid? rt)))))

(defn run-mode-b-datalog-step!
  "Runs `cap-dl/run-mode-b-server-query` against `dl-atom` & `def-atom` and commits updated states."
  [dl-atom def-atom dl-req {:keys [dl-key datalog-limits]}]
  (let [cur-raw (if dl-key (get @dl-atom dl-key) @dl-atom)
        cur-conn (if (and (map? cur-raw) (map? (:datalog cur-raw)) (map? (:limits cur-raw)))
                   cur-raw
                   (if datalog-limits
                     (cap-dl/init-datalog-conn {:limits datalog-limits})
                     (cap-dl/init-datalog-conn)))
        cur-def (or (:defense-state @def-atom) (defense/init-defense-state))
        res (cap-dl/run-mode-b-server-query cur-conn cur-def dl-req)]
    (if dl-key
      (swap! dl-atom assoc dl-key (:conn-state res))
      (reset! dl-atom (:conn-state res)))
    (swap! def-atom assoc :defense-state (:defense-state res))
    res))

(defn sign-telemetry-artifact-blob-and-pointer
  "Builds an EDN telemetry blob and self-signed record pointer for `path` at `seq`."
  [{:keys [auth-pub auth-priv subnet-id path edn-bytes seq]}]
  (let [blob (data/make-blob edn-bytes "application/edn")
        ptr-res (rc/sign-record-pointer
                 auth-priv
                 {:pointer/authority auth-pub
                  :pointer/subnet (str subnet-id)
                  :pointer/path path
                  :pointer/seq seq
                  :pointer/target (:blob/cid blob)
                  :pointer/proof {:proof/type :self}})]
    (if (:ok? ptr-res)
      {:ok? true :blob blob :pointer (:pointer ptr-res)}
      {:ok? false :blob blob :error (:error ptr-res)})))

(defn build-validator-telemetry-metrics
  "Pure validator telemetry digest metric-map builder for `start-validator-telemetry-publisher!`."
  [st rtm peers-up conn-diag]
  (let [failed-now (schema/long0 (:failed-receipts-count st))
        verr-now (schema/long0 (:validator-event-error-count rtm))]
    {:head-epoch (schema/long0 (:epoch st))
     :finalized-epoch (schema/long0 (:last-executed-finalized-epoch st))
     :rate-counters {:failed failed-now :verr verr-now}
     :service-counters-fn
     (fn [d]
       {:peers-connected peers-up
        :pending-receipts (count (:pending-receipts st))
        :failed-receipts failed-now
        :failed-receipts-last-60s (:failed d)
        :validator-event-errors verr-now
        :validator-event-errors-last-60s (:verr d)
        :notarized-count (+ (count (:notarized-blocks st)) (schema/long0 (:pruned-notarized-count st)))
        :finalized-count (+ (count (:finalized-blocks st)) (schema/long0 (:pruned-finalized-count st)))})
     :defense-counters
     {:conn-dropped (long (or (:conn_dropped conn-diag) (:dropped conn-diag) 0))
      :conn-stale (long (or (:conn_stale conn-diag) (:ignored-stale conn-diag) 0))
      :corrupt-block-depth-repaired (schema/long0 (get-in st [:diagnostics :corrupt-block-depth-repaired]))}}))

(defn build-infra-telemetry-metrics
  "Pure infra telemetry digest metric-map builder for `start-infra-telemetry-publisher!`."
  [inst vst rtm conn-diag rt-shell active-waiters]
  (let [failed-now (schema/long0 (:failed-receipts-count vst))
        verr-now (schema/long0 (:validator-event-error-count rtm))
        http-5xx-now (schema/long0 (:http-5xx-count rtm))]
    {:head-epoch (long (or (:epoch vst) (:epoch inst) 0))
     :finalized-epoch (long (or (:last-executed-finalized-epoch vst) (:epoch inst) 0))
     :rate-counters {:failed failed-now :verr verr-now :http-5xx http-5xx-now}
     :service-counters-fn
     (fn [d]
       {:pointer-count (count (record/state-all-pointers (:data inst)))
        :poll-count (schema/long0 (get-in rtm [:poll-telemetry :poll-count]))
        :active-waiters active-waiters
        :http-5xx-last-60s (:http-5xx d)
        :validator-event-errors verr-now
        :validator-event-errors-last-60s (:verr d)
        :failed-receipts failed-now
        :failed-receipts-last-60s (:failed d)})
     :defense-counters
     {:conn-dropped (long (or (:conn_dropped conn-diag) (:dropped conn-diag) (:dropped rt-shell) 0))
      :conn-stale (long (or (:conn_stale conn-diag) (:ignored-stale conn-diag) (:ignored-stale rt-shell) 0))}
     :extra {:inst inst :sid (or (:subnet-id inst) "bitecho.org/infra")}}))

(defn check-artifact-blob-gate-admission
  "Runs `subnet/check-gate-admission` for `:put-blob` with optional `:rotation-registry`."
  [inst blob sender rot-reg]
  (subnet/check-gate-admission
   (:policy inst) inst
   (cond-> {:type :put-blob :blob blob :sender sender}
     rot-reg (assoc :rotation-registry rot-reg))))

(defn execute-directory-get!
  "Cross-platform `GET/HEAD /directory/v1/*` resolver shared by JVM `shell/http.clj` and Node.js `full_node_main.cljs`."
  [{:keys [net-uri dir-path resolve-path! extract-bytes-fn send-ok! send-not-found!]}]
  (let [r (when dir-path
            (let [r1 (resolve-path! (str "dir/" net-uri "/" dir-path))]
              (if (:ok? r1) r1 (resolve-path! (str "dir/" dir-path)))))]
    (if (and r (:ok? r))
      (let [blob (:blob r)
            bs (if extract-bytes-fn (extract-bytes-fn r) (:blob/bytes blob))
            ct (if (= "application/fressian" (:blob/media-type blob))
                 "application/fressian"
                 "application/json; charset=utf-8")]
        (send-ok! ct bs))
      (send-not-found!))))

(defn execute-artifact-blob-post!
  "Cross-platform `POST /artifact/v1/blob` orchestrator shared by JVM `shell/http.clj` and Node.js `full_node_main.cljs`."
  [{:keys [method clean-path metering-mode replicated? peer-auth-hdr config now-ms
           check-pressure! send-gate-rejected! read-body! send-413!
           header-fn parse-json-fn empty-bytes read-quota-res! expected-hmac-fn
           default-sender server-epoch staged-missing? on-admitted-pressure-diag!
           on-gate-fail-extra! persist-and-submit! send-json! send-err!]}]
  (let [{:keys [gate defer-peer-pressure?]}
        (evaluate-artifact-blob-pre-enforcement
         {:method method :path clean-path :metering-mode metering-mode
          :replicated? replicated? :peer-auth-hdr peer-auth-hdr})]
    (if-not (:admitted? gate)
      (send-gate-rejected! :enforcement gate)
      (let [p-gate (if defer-peer-pressure? {:admitted? true} (check-pressure! false))]
        (if-not (:admitted? p-gate)
          (send-gate-rejected! :pressure p-gate)
          (let [max-blob (resolve-max-artifact-blob-bytes config)]
            (read-body!
             max-blob
             (fn [body-bytes exceeded?]
               (if exceeded?
                 (send-413! max-blob)
                 (let [blob-res (parse-artifact-blob-payload
                                 {:body-bytes body-bytes
                                  :content-type (header-fn "content-type")
                                  :header-cid (header-fn "x-bitecho-blob-cid")
                                  :parse-json-fn parse-json-fn
                                  :empty-bytes empty-bytes})]
                   (if-not (:ok? blob-res)
                     (send-err! 400 (name (or (:error blob-res) :invalid-blob)))
                     (let [blob (:blob blob-res)
                           blob-len (fressian/count-bytes (:blob/bytes blob))
                           quota-res (read-quota-res! blob-len)
                           auth-res (evaluate-artifact-blob-post-auth
                                     {:replicated? replicated?
                                      :expected-hmac (when replicated? (expected-hmac-fn body-bytes))
                                      :got-hmac peer-auth-hdr
                                      :pubkey (header-fn "x-bitecho-pubkey")
                                      :default-sender default-sender
                                      :sig-hex (header-fn "x-bitecho-blob-sig")
                                      :epoch-str (header-fn "x-bitecho-blob-epoch")
                                      :cid (:blob/cid blob)
                                      :now-ms now-ms
                                      :server-epoch server-epoch})
                           gate-res (plan-artifact-blob-post-gates
                                     {:method method :path clean-path :metering-mode metering-mode
                                      :replicated? replicated? :defer-peer-pressure? defer-peer-pressure?
                                      :pressure-fn check-pressure!
                                      :staged-missing? staged-missing?
                                      :quota-res quota-res :auth-res auth-res})]
                       (when (and on-admitted-pressure-diag! (:admitted-pressure-diag gate-res))
                         (on-admitted-pressure-diag! (:admitted-pressure-diag gate-res)))
                       (if-not (:ok? gate-res)
                         (do
                           (when on-gate-fail-extra! (on-gate-fail-extra! gate-res))
                           (case (:kind gate-res)
                             (:enforcement :pressure) (send-gate-rejected! (:kind gate-res) (:gate gate-res))
                             (send-json! (:status gate-res) (:headers gate-res) (:body gate-res))))
                         (persist-and-submit! blob blob-len (:sender gate-res)))))))))))))))

(defn execute-artifact-pointer-post!
  "Cross-platform `POST /artifact/v1/pointer` body parser, optional hydration hook, and response builder."
  [{:keys [body-bytes body-str parse-json-fn hydrate-and-submit! send-err! send-json!]}]
  (let [ptr (parse-artifact-pointer-payload
             {:body-bytes body-bytes :body-str body-str :parse-json-fn parse-json-fn})]
    (if-not ptr
      (send-err! 400 "invalid-pointer")
      (hydrate-and-submit!
       ptr
       (fn [sub-res inst fallback-err]
         (let [resp (build-pointer-publish-response
                     (cond-> {:ptr ptr :sub-res sub-res :inst inst}
                       fallback-err (assoc :fallback-error fallback-err)))]
           (send-json! (:status resp) (:body resp))))))))

(defn forward-colocated-validator-envelope!
  "Shared colocated validator forwarding helper for JVM `shell/http.clj` and Node.js `full_node_main.cljs`."
  [{:keys [env config default-sender fallback-pk dispatch-ev! forward-gossip!
           record-env2-metric! on-diag! on-unrecognized! rng-fn]}]
  (let [{:keys [gossip-msg sub-id]} (project-relay-forward-envelope env)]
    (cond
      gossip-msg
      (let [sender-pk (or default-sender
                          (when (map? env) (or (:from env) (:agent-pubkey env)))
                          fallback-pk)]
        (dispatch-ev! {:type :receive-gossip :subnet-id sub-id :message gossip-msg
                       :sender sender-pk :rng (rng-fn)})
        (when forward-gossip!
          (forward-gossip!
           (if (and (map? env) (= 2 (:v env)))
             (core-mesh/encode-agent-envelope-wire env)
             (fressian/encode-wire {:type :receive-gossip :subnet-id sub-id :message gossip-msg})))))

      (agent-envelope-candidate? env)
      (let [u-res (unwrap-server-agent-event-and-track env (build-agent-unwrap-opts config))
            m-res (when (and record-env2-metric! (:metric-event u-res))
                    (record-env2-metric! (:metric-event u-res)))
            _ (when on-diag!
                (doseq [d (keep identity [(:downgrade-diag m-res) (:diagnose u-res)])] (on-diag! d)))
            unwrapped (when-not (:downgrade-rejected? m-res) (:unwrapped u-res))
            inner-ev (when-not (:downgrade-rejected? m-res)
                       (if (or (:signature env) (= 2 (:v env))) unwrapped (:event env)))
            sender-pk (when (map? inner-ev)
                        (or (:sender inner-ev) (:agent-pubkey env) default-sender fallback-pk))]
        (when (map? inner-ev)
          (dispatch-ev! (assoc inner-ev :sender sender-pk))))

      :else
      (when on-unrecognized! (on-unrecognized!)))))

(defn handle-colocated-bridge-msg!
  "Shared colocated validator->relay bridge callback for JVM `shell/http.clj` and Node.js `full_node_main.cljs`."
  [{:keys [payload now-ms on-ingest! reduce-relay! on-replicate-hex! on-wake-waiters!]}]
  (try
    (when on-ingest! (on-ingest! payload now-ms))
    (let [res (reduce-relay! {:type :relay-submit :envelope payload :from-validator? true :now-ms now-ms})]
      (when (:ok? res)
        (let [recip (or (get-in res [:response "recipient"]) (get-in res [:response "pubkey"]))
              broadcast? (boolean (get-in res [:response "broadcast"]))]
          (when (and on-replicate-hex! (relay/should-replicate-to-peers? res {:replicated? false :from-validator? true}))
            (try
              (let [bs (if (fressian/bytes? payload) payload (core-mesh/encode-agent-envelope-wire payload))]
                (on-replicate-hex! (basalt/bytes->hex bs)))
              (catch #?(:clj Exception :cljs :default) _ nil)))
          (when (and on-wake-waiters! (or recip broadcast?))
            (on-wake-waiters! recip broadcast?)))))
    (catch #?(:clj Exception :cljs :default) _ nil)))

(def acquire-serve-lock! "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/acquire-serve-lock!)
(def release-serve-lock! "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/release-serve-lock!)
(def dissoc-peer-ice-pwd "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/dissoc-peer-ice-pwd)
#?(:cljs
   (do
     (def attach-node-http-byte-response-handlers! "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/attach-node-http-byte-response-handlers!)
     (def sample-v8-heap-spaces "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/sample-v8-heap-spaces)
     (def refresh-post-gc-anchor! "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/refresh-post-gc-anchor!)
     (def measure-ab-bytes-dedup "Re-exported from `bitecho.shell.runtime-adapter`." rt-adapter/measure-ab-bytes-dedup)))

;; =============================================================================
;; Shared DataChannel Mesh Boundary Helpers (Merged from bitecho.shell.mesh-shared in BIP-060 W8-B)
;; =============================================================================

(defn- wall-ms []
  #?(:clj (System/currentTimeMillis) :cljs (.now js/Date)))

(defn apply-mesh-conn-event!
  "Atomically transitions `k` in `conns-atom` via `core-mesh/transition-mesh-conn`,
   prunes closed tombstones, executes resulting effects via `execute-effects!`,
   and returns the updated connection entry."
  ([conns-atom k event execute-effects!]
   (apply-mesh-conn-event! conns-atom k event execute-effects! nil))
  ([conns-atom k event execute-effects! opts]
   (let [ev (cond-> event (and (map? event) (not (:now-ms event))) (assoc :now-ms (wall-ms)))
         max-tomb (long (or (:max-tombstones opts) 64))
         effects (step-atom-pair!
                  conns-atom
                  (fn [conns]
                    (let [[new-conn fx] (core-mesh/transition-mesh-conn (get conns k) ev)]
                      [(core-mesh/prune-closed-conn-tombstones (assoc conns k new-conn) max-tomb)
                       fx])))]
     (when execute-effects!
       (execute-effects! effects opts))
     (get @conns-atom k))))

(defn apply-agent-sender-rebind!
  "Atomically moves an agent connection from `anon-key` to `sender-hex` via
   `core-mesh/rebind-agent-conn-sender`, executing resulting effects outside `swap!`."
  ([agent-conns anon-key sender-hex cid now-ms execute-effects!]
   (apply-agent-sender-rebind! agent-conns anon-key sender-hex cid now-ms execute-effects! nil))
  ([agent-conns anon-key sender-hex cid now-ms execute-effects! opts]
   (let [max-tomb (long (or (:max-tombstones opts) 64))
         effects (step-atom-pair!
                  agent-conns
                  (fn [conns]
                    (let [[new-conns fx] (core-mesh/rebind-agent-conn-sender conns anon-key sender-hex cid now-ms)]
                      [(core-mesh/prune-closed-conn-tombstones new-conns max-tomb)
                       fx])))]
     (when execute-effects!
       (execute-effects! effects opts))
     (get @agent-conns sender-hex))))

(defn- derefable-ref?
  [x]
  #?(:clj (instance? clojure.lang.IDeref x)
     :cljs (satisfies? IDeref x)))

(defn reap-idle-anon-agent-conns!
  "Reaps idle unauthenticated anonymous and stale authenticated agent connections via
   `core-infra/plan-idle-agent-reap`, forwarding counted `:agent-conn-idle-reaped` effects
   to `:on-diagnostics!` (Rule 5) and bounding closed tombstones when `:max-tombstones` is set."
  [agent-conns anon-max-age-ms auth-max-age-ms now-ms {:keys [apply-event! on-diagnostics! max-tombstones]}]
  (when agent-conns
    (let [{:keys [reap-keys effects diagnostics]}
          (core-infra/plan-idle-agent-reap
           (if (derefable-ref? agent-conns) @agent-conns agent-conns) now-ms
           {:anon-idle-ms (long (or anon-max-age-ms core-infra/default-anon-agent-idle-ms))
            :auth-idle-ms (long (or auth-max-age-ms core-infra/default-auth-agent-idle-ms))})]
      (doseq [k reap-keys]
        (apply-event! agent-conns k {:type :reap :now-ms now-ms}))
      (when (and (derefable-ref? agent-conns) (integer? max-tombstones))
        (swap! agent-conns core-mesh/prune-closed-conn-tombstones (max 1 (long max-tombstones))))
      (when-let [reap-diags (and on-diagnostics! (or (seq effects) (seq diagnostics)))]
        (on-diagnostics! (vec reap-diags)))
      (count reap-keys))))

(defn- ex-msg-or
  [e fallback]
  (or #?(:clj (.getMessage ^Throwable e) :cljs (.-message e)) fallback))

(defn- mark-sent-msg!
  [conn agent-conns conn-key msg-id apply-event!]
  (when msg-id
    (if (derefable-ref? (:sent-msg-ids conn))
      (swap! (:sent-msg-ids conn) conj msg-id)
      (apply-event! agent-conns conn-key {:type :record-sent-msg :msg-id msg-id}))))

(defn forward-gossip-to-agents!
  "Forwards a frozen gossip event across authenticated active agent DataChannels,
   deduplicating by `:sent-msg-ids`, enforcing BIP A Wave 2 (U3) `:subscribed-subnets`
   + `:read-policy` read isolation, and failing loudly on malformed bytes."
  [agent-conns frozen-evt exclude-sender {:keys [apply-event! require-established? subnet-policies current-epoch revoked-dac-ids rotation-registry]}]
  (when agent-conns
    (if-let [wire-bytes (core-mesh/ensure-fressian-wire-bytes frozen-evt)]
      (let [conf-res (relay/check-gossip-wire-confidentiality subnet-policies wire-bytes)
            subnet-id (core-mesh/extract-gossip-subnet-id wire-bytes)]
        (if-not (:ok? conf-res)
          (when (fn? apply-event!)
            (apply-event! agent-conns (or exclude-sender :confidentiality-gate)
                          {:fx/type :fx/diagnose
                           :reason (or (:error conf-res) :cleartext-rejected-on-encrypted-subnet)
                           :subnet subnet-id}))
          (let [msg-id (core-mesh/extract-gossip-msg-id wire-bytes)
                acl-opts {:subnet-policies subnet-policies
                          :current-epoch current-epoch
                          :revoked-dac-ids revoked-dac-ids
                          :rotation-registry rotation-registry}]
            (doseq [[pk conn] @agent-conns
                    :when (and (not= pk exclude-sender)
                               (not (core-mesh/anon-conn-key? pk))
                               (not (#{:down :failed} (:phase conn))))]
              (let [adm (core-mesh/agent-conn-admitted-for-broadcast? pk conn subnet-id acl-opts)]
                (if-not (:admitted? adm)
                  (when (= :subnet-read-denied (:reason adm))
                    (apply-event! agent-conns pk
                                  {:fx/type :fx/diagnose
                                   :reason :subnet-read-denied
                                   :subnet (:subnet adm)}))
                  (let [sent-ids (core-mesh/conn-sent-msg-ids conn)]
                    (when-not (and msg-id (contains? sent-ids msg-id))
                      (when-let [cid (or (core-mesh/conn-channel-id conn) 0)]
                        (if-let [on-msg (:on-message conn)]
                          (try
                            (on-msg wire-bytes)
                            (mark-sent-msg! conn agent-conns pk msg-id apply-event!)
                            (catch #?(:clj Exception :cljs :default) e
                              (apply-event! agent-conns pk
                                            {:type :send-failed :error (ex-msg-or e "send-failed")})
                              nil))
                          (when-let [node (:node conn)]
                            (let [dc-st (when require-established?
                                          (try (api/get-state node) (catch #?(:clj Exception :cljs :default) _ nil)))]
                              (if (or (not require-established?) (= :established dc-st))
                                (try
                                  (api/send! node wire-bytes cid)
                                  (mark-sent-msg! conn agent-conns pk msg-id apply-event!)
                                  (catch #?(:clj Exception :cljs :default) e
                                    (apply-event! agent-conns pk
                                                  {:type :send-failed :error (ex-msg-or e "send-failed")})
                                    nil))
                                (apply-event! agent-conns pk
                                              {:type :send-failed
                                               :reason :agent-gossip-send-not-established
                                               :error (str "not-established:" (or dc-st "nil"))}))))))))))))))
      (doseq [[pk _] @agent-conns
              :when (not= pk exclude-sender)]
        (apply-event! agent-conns pk
                      {:type :invalid-frame :error "garbage-wire-bytes-dropped"})))))

(defn replay-cached-gossip-to-agent!
  "Replays cached epoch gossip messages from state map `st` to an agent DataChannel,
   enforcing BIP A Wave 2 (U3) `:subscribed-subnets` + `:read-policy` read isolation."
  [st agent-conns conn-key {:keys [apply-event! subnet-policies current-epoch revoked-dac-ids rotation-registry]}]
  (when st
    (let [messages-map (or (:messages st) {})
          epochs-map (or (:message-epochs st) {})
          sorted-msgs (sort-by (fn [[mid _]] [(long (get epochs-map mid 0)) (str mid)]) messages-map)
          acl-opts {:subnet-policies subnet-policies
                    :current-epoch (or current-epoch (:epoch st) 0)
                    :revoked-dac-ids revoked-dac-ids
                    :rotation-registry (or rotation-registry (:rotation-registry st))}]
      (doseq [[mid message] sorted-msgs]
        (let [conn (when agent-conns (get @agent-conns conn-key))
              subnet-id (core-mesh/extract-gossip-subnet-id message)
              conf-res (relay/check-gossip-wire-confidentiality subnet-policies message)
              adm (when (:ok? conf-res)
                    (core-mesh/agent-conn-admitted-for-broadcast? conn-key conn subnet-id acl-opts))]
          (when (:admitted? adm)
            (when-let [node (:node conn)]
              (let [sent-ids (core-mesh/conn-sent-msg-ids conn)]
                (when-not (contains? sent-ids mid)
                  (let [cid (or (core-mesh/conn-channel-id conn) 0)
                        frozen (fressian/encode-wire {:type :receive-gossip :message message})]
                    (try
                      (api/send! node frozen cid)
                      (mark-sent-msg! conn agent-conns conn-key mid apply-event!)
                      (catch #?(:clj Exception :cljs :default) e
                        (when agent-conns
                          (apply-event! agent-conns conn-key
                                        {:type :send-failed :error (ex-msg-or e "send-failed")}))
                        nil))))))))))))

(defn send-peer-keepalives!
  "Sends a canonical Envelope v2 `:keepalive` frame to each connected peer DataChannel."
  [peer-conns {:keys [apply-event! on-send-error! net-uri]}]
  (when peer-conns
    (let [keepalive-bytes (encode-peer-mesh-frame {:type :keepalive} {:net-uri net-uri})]
      (doseq [[peer-hex conn] @peer-conns
              :let [cid (core-mesh/conn-channel-id conn)]
              :when (some? cid)]
        (try
          (when-let [node (:node conn)]
            (api/send! node keepalive-bytes cid))
          (catch #?(:clj Exception :cljs :default) e
            (apply-event! peer-conns peer-hex
                          {:type :send-failed :peer peer-hex :error (ex-msg-or e "send-failed")})
            (when on-send-error!
              (on-send-error! peer-hex e))))))))

(defn check-and-reconnect-peers!
  "Checks peer DataChannel health and reconnects closed, stalled-unconnected, or timed-out peers."
  [ctx active-peers-map timeout-ms now-ms {:keys [apply-event! init-peer! on-reconnect-error!]}]
  (let [{:keys [nodes-cfg node-id peer-conns]} ctx
        enforce-active? (boolean (seq active-peers-map))]
    (when (and enforce-active? peer-conns)
      (doseq [[peer-hex conn] @peer-conns
              :when (and (not (contains? active-peers-map peer-hex))
                         (not= :down (:phase conn)))]
        (apply-event! peer-conns peer-hex {:type :shutdown})))
    (doseq [[pid pcfg] nodes-cfg
            :when (not= pid node-id)
            :let [peer-hex (:pubkey pcfg)]
            :when (or (not enforce-active?) (contains? active-peers-map peer-hex))
            :let [conn (get @peer-conns peer-hex)
                  node (:node conn)
                  st (when node (try (api/get-state node) (catch #?(:clj Exception :cljs :default) _ :closed)))
                  cid (when conn (core-mesh/conn-channel-id conn))
                  created-at (long (get conn :created-at 0))
                  last-rx (long (or (when conn (core-mesh/conn-last-rx-at conn)) now-ms))
                  stalled-unconnected? (and (nil? cid) (> (- (long now-ms) created-at) 12000))
                  timed-out-connected? (and (some? cid) (> (- (long now-ms) last-rx) (long timeout-ms)))]]
      (when (or (nil? conn)
                (= st :closed)
                stalled-unconnected?
                timed-out-connected?)
        (try
          (init-peer! ctx pid pcfg)
          (catch #?(:clj Exception :cljs :default) e
            (when on-reconnect-error!
              (on-reconnect-error! pid e))))))))

(defn decode-peer-mesh-frame
  "BIP-062 Wave 2: Strictly decodes an inbound DTLS peer-mesh frame via canonical `env2/admit-wire-frame`."
  [payload {:keys [envelope-v2-read? net-uri dtls-attestation]}]
  (let [r (env2/admit-wire-frame
           payload
           {:mode :envelope-v2 :envelope-v2-read? (not (false? envelope-v2-read?))
            :net-uri (or net-uri env2/default-net-uri)
            :enforce-dtls-attestation? true :dtls-attestation dtls-attestation})
        v2? (and (:ok? r) (= 2 (:wire-version r)))]
    (cond-> {:v2? v2? :msg (when v2? (:envelope r)) :dec-res r}
      (:diagnose r) (assoc :diagnose (:diagnose r)))))

(defn resolve-forwarded-gossip-wire-bytes
  "Gap3 C5: Preserves original signed Envelope v2 wire bytes when forwarding gossip to `agent-conns`."
  [envelope-type raw-bytes ev]
  (let [raw-ok? (and (fressian/bytes? raw-bytes) (pos? (fressian/count-bytes raw-bytes)))]
    (cond
      (and (= :gossip/msg envelope-type) raw-ok?) raw-bytes
      (and (map? (:message ev)) (= 2 (:v (:message ev)))) (core-mesh/encode-agent-envelope-wire (:message ev))
      raw-ok? raw-bytes
      :else (fressian/encode-wire ev))))

(defn deliver-net-out-targets!
  "Delivers an outbound network event across DataChannel `peer-conns` (wrapped in canonical
   `:v 2 :t :chain/consensus` with 0 extra PQC CPU) and `agent-conns` (raw Fressian)."
  [{:keys [peer-conns agent-conns config]} targets evt frozen apply-event!]
  (let [net-uri (get config :network-uri env2/default-net-uri)
        peer-frozen (delay (env2/encode-dtls-consensus-v2 evt {:net-uri net-uri}))]
    (doseq [target targets]
      (let [pconn (when peer-conns (get @peer-conns target))
            conn (or pconn (when agent-conns (get @agent-conns target)))]
        (when-let [cid (when conn (core-mesh/conn-channel-id conn))]
          (try
            (when-let [node (:node conn)]
              (api/send! node (if pconn @peer-frozen frozen) cid))
            (catch #?(:clj Exception :cljs :default) e
              (let [tconns (if pconn peer-conns agent-conns)]
                (when tconns
                  (apply-event! tconns target
                                {:type :send-failed :peer target :error (ex-msg-or e "send-failed")}))))))))))

(defn init-datachannel-peer!
  "Shared DataChannel peer dialer using single-authority lifecycle transitions and platform `io` hooks."
  [ctx pid peer-cfg
   {:keys [apply-event! create-peer-node! get-state-map on-dial-invalid! on-init-error!
           on-ledger-sync-response! handle-chunk-req! on-chunk-res!
           dispatch-peer-event! forward-gossip! on-diagnose!]}]
  (try
    (let [peer-hex (:pubkey peer-cfg)
          raw-fp (:fingerprint peer-cfg)
          peer-fp (when (core-mesh/verify-peer-fingerprint? raw-fp raw-fp)
                    (core-mesh/normalize-fingerprint raw-fp))
          {:keys [node-id identity node-idx nodes-cfg peer-conns agent-conns]} ctx
          local-fp (:fingerprint identity)
          local-ice (or (:ice-creds identity)
                        (when (and (:ice-ufrag identity) (:ice-pwd identity))
                          {:ufrag (:ice-ufrag identity) :pwd (:ice-pwd identity)}))
          remote-ice (or (:ice-creds peer-cfg)
                         (when (and (:ice-ufrag peer-cfg) (:ice-pwd peer-cfg))
                           {:ufrag (:ice-ufrag peer-cfg) :pwd (:ice-pwd peer-cfg)}))]
      (cond
        (not peer-fp)
        (do
          (when peer-hex
            (apply-event! peer-conns peer-hex
                          {:type :dial-failed :peer pid :error "invalid-peer-fingerprint"}))
          (when on-dial-invalid!
            (on-dial-invalid! :invalid-peer-fingerprint pid raw-fp)))

        (or (nil? (:ufrag local-ice)) (nil? (:pwd local-ice))
            (nil? (:ufrag remote-ice)) (nil? (:pwd remote-ice)))
        (do
          (when peer-hex
            (apply-event! peer-conns peer-hex
                          {:type :dial-failed :peer pid :error "missing-ice-credentials"}))
          (when on-dial-invalid!
            (on-dial-invalid! :missing-ice-credentials pid {:local-ice local-ice :remote-ice remote-ice})))

        :else
        (let [next-gen (inc (long (get-in @peer-conns [peer-hex :generation] 0)))
              peer-ip (or (:ip peer-cfg) (:ip4 peer-cfg) "127.0.0.1")
              base-peer-port (int (or (:port peer-cfg) 5000))
              peer-port (+ base-peer-port (int (get node-idx node-id 0)))
              base-local-port (int (or (get-in nodes-cfg [node-id :port]) 5000))
              local-port (+ base-local-port (int (get node-idx pid 0)))
              setup (if (neg? (compare (name node-id) (name pid))) "active" "passive")
              turn-cfg (or (:turn-config peer-cfg) (get-in ctx [:config :cluster :turn-config]))
              node (create-peer-node! local-port setup (:cert-data identity) local-ice local-fp turn-cfg)
              _ (apply-event! peer-conns peer-hex
                              {:type :dial-started :generation next-gen :node node :peer pid})
              remote-sdp {:ip peer-ip
                          :port peer-port
                          :fingerprint peer-fp
                          :remote-ice-ufrag (:ufrag remote-ice)
                          :remote-ice-pwd (:pwd remote-ice)}
              callbacks
              {:on-open
               (fn [evt]
                 (let [curr-conn (get @peer-conns peer-hex)]
                   (if (or (< next-gen (long (:generation curr-conn 0)))
                           (not= node (:node curr-conn)))
                     (apply-event! peer-conns peer-hex
                                   {:type :on-open :generation next-gen :node node :peer pid})
                     (let [cid (or (:channel-id evt)
                                   (try (api/create-data-channel! node "bitecho" {:ordered true})
                                        (catch #?(:clj Exception :cljs :default) _ 0)))]
                       (apply-event! peer-conns peer-hex
                                     {:type :on-open :generation next-gen :node node :channel-id cid :peer pid})))))
               :on-message
               (fn [evt]
                 (let [updated (apply-event!
                                peer-conns peer-hex
                                (cond-> {:type :on-message :generation next-gen :node node :peer pid}
                                  (:channel-id evt) (assoc :channel-id (:channel-id evt))))]
                   (when (= node (:node updated))
                     (let [net-uri (get-in ctx [:config :network-uri] env2/default-net-uri)
                           dtls-att (env2/make-dtls-attestation
                                     {:peer-fp peer-fp :peer-pubkey peer-hex :generation next-gen
                                      :term (get-in (get-state-map) [:consensus :view] 0)})
                           {:keys [v2? msg dec-res diagnose]}
                           (decode-peer-mesh-frame
                            (:payload evt)
                            {:envelope-v2-read? (get-in ctx [:config :envelope-v2-read?] true)
                             :net-uri net-uri
                             :dtls-attestation dtls-att})
                           _ (when (and diagnose on-diagnose!) (on-diagnose! diagnose))
                           stamp-wire #(cond-> %
                                         (map? %) (assoc :generation next-gen :ingress :wire))]
                       (if-not (and v2? (map? msg))
                         (apply-event! peer-conns peer-hex
                                       {:type :invalid-frame :generation next-gen :node node :peer pid
                                        :error (name (or (:error dec-res) :malformed-peer-frame))})
                         (let [body (:body msg)]
                           (case (:t msg)
                             :cas/chunk (when on-chunk-res!
                                          (on-chunk-res! (assoc body :type :artifact-blob-chunk-res :envelope-version 2)))
                             :gossip/msg (let [ev (if (= :receive-gossip (:kind body))
                                                    {:type :receive-gossip :subnet-id (or (:subnet body) (:subnet msg))
                                                     :message (:body body) :envelope-version 2}
                                                    {:type :broadcast :subnet-id (or (:subnet body) (:subnet msg))
                                                     :body (:body body) :msg-id (:msg-id body) :seq (:seq body) :envelope-version 2})]
                                           (dispatch-peer-event! peer-hex (stamp-wire ev))
                                           (when (= :receive-gossip (:type ev))
                                             (forward-gossip! agent-conns
                                                              (resolve-forwarded-gossip-wire-bytes :gossip/msg (:payload evt) ev)
                                                              nil)))
                             :chain/consensus
                             (let [ev (if (map? (:payload body))
                                        (assoc (:payload body) :envelope-version 2)
                                        (assoc body :type (:kind body) :envelope-version 2))]
                               (case (:type ev)
                                 :keepalive nil

                                 :peer-chain-state-query
                                 (try
                                   (let [st (get-state-map)
                                         tpk (:target-pubkey ev)
                                         n (:nonce ev)
                                         snap (when (and (map? st) (seq st) tpk)
                                                (core-mesh/build-validator-chain-state-snapshot st identity tpk n))
                                         cid (or (:channel-id evt) (core-mesh/conn-channel-id updated) 0)]
                                     (when (and (map? snap) (string? (:signature snap)))
                                       (api/send! node
                                                  (encode-peer-mesh-frame
                                                   {:type :peer-chain-state-response
                                                    :target-pubkey tpk
                                                    :nonce (or n "")
                                                    :snapshot snap}
                                                   {:net-uri net-uri})
                                                  cid)))
                                   (catch #?(:clj Exception :cljs :default) _ nil))

                                 :peer-chain-state-response
                                 (try
                                   (when-let [w-atom (:peer-snapshot-waiters ctx)]
                                     (let [k [(:target-pubkey ev) (or (:nonce ev) "")]
                                           snap (:snapshot ev)]
                                       (when-let [waiter (and (map? snap) (get @w-atom k))]
                                         (let [snaps (if-let [add-fn (:add-snap! waiter)]
                                                       (add-fn snap)
                                                       (swap! (:snapshots-atom waiter) conj snap))]
                                           (when (>= (count snaps) (long (or (:target-count waiter) 5)))
                                             (when-let [done-fn (:done-fn waiter)]
                                               (done-fn))
                                             #?(:clj (when-let [p (:done-promise waiter)]
                                                       (deliver p true))))))))
                                   (catch #?(:clj Exception :cljs :default) _ nil))

                                 :peer-ledger-sync-request
                                 (try
                                   (let [st (get-state-map)
                                         n (or (:nonce ev) "")
                                         resp (when (and (map? st) (seq st))
                                                (core-mesh/build-signed-ledger-sync-response st identity n))
                                         cid (or (:channel-id evt) (core-mesh/conn-channel-id updated) 0)]
                                     (when (and (map? resp) (string? (:signature resp)))
                                       (api/send! node (encode-peer-mesh-frame resp {:net-uri net-uri}) cid)))
                                   (catch #?(:clj Exception :cljs :default) _ nil))

                                 :peer-ledger-sync-response
                                 (try
                                   (when-let [ls-atom (:ledger-sync-atom ctx)]
                                     (on-ledger-sync-response! ls-atom ev))
                                   (catch #?(:clj Exception :cljs :default) _ nil))

                                 :artifact-blob-chunk-req
                                 (let [ch-id (or (:channel-id evt) (core-mesh/conn-channel-id updated) 0)
                                       st (get-state-map)
                                       hot-bytes (get-in st [:data :blob-store :entries (str (:cid ev)) :bytes])]
                                   (if (fressian/bytes? hot-bytes)
                                     (try
                                       (api/send! node (encode-peer-mesh-frame (deploy/serve-mesh-blob-chunk hot-bytes ev) {:net-uri net-uri}) ch-id)
                                       (catch #?(:clj Exception :cljs :default) e
                                         (when on-init-error!
                                           (on-init-error! :peer-mesh-chunk-send-failed pid e))))
                                     (handle-chunk-req! node ch-id ev)))

                                 :artifact-blob-chunk-res
                                 (when on-chunk-res!
                                   (on-chunk-res! ev))

                                 (do
                                   (dispatch-peer-event!
                                    peer-hex
                                    (stamp-wire
                                     (cond-> ev
                                       (env2/dtls-attestation? (:dtls-attestation msg))
                                       (assoc :dtls-attestation (:dtls-attestation msg)))))
                                   (when (= :receive-gossip (:type ev))
                                     (forward-gossip! agent-conns
                                                      (resolve-forwarded-gossip-wire-bytes :chain/consensus (:payload evt) ev)
                                                      nil)))))
                             :rpc/call (dispatch-peer-event!
                                        peer-hex
                                        (stamp-wire
                                         (if (= :bitecho.env2/agent-event (:op body))
                                           (assoc (get-in body [:payload :event]) :envelope-version 2)
                                           (merge {:bitecho/type :rpc-req :type :rpc-req :req-id (:id body)
                                                   :op (:op body) :payload (:payload body) :envelope-version 2}
                                                  (when (contains? body :idem-key) {:dedup-id (:idem-key body)})
                                                  (select-keys body [:ts-ms :grant :payment :voucher :meta])))))
                             (dispatch-peer-event! peer-hex (stamp-wire msg)))))))))
               :on-close
               (fn [_]
                 (apply-event! peer-conns peer-hex
                               {:type :on-close :generation next-gen :node node :peer pid}))}]
          (try
            (api/start! node remote-sdp callbacks)
            (api/set-max-message-size! node)
            (catch #?(:clj Exception :cljs :default) e
              (apply-event! peer-conns peer-hex
                            {:type :dial-failed :generation next-gen :node node :peer pid :error (ex-msg-or e "start-failed")})
              (throw e))))))
    (catch #?(:clj Exception :cljs :default) e
      (when on-init-error!
        (on-init-error! :peer-init-failed pid e))
      nil)))

(defn make-shared-agent-connection-handler
  "Cross-platform incoming agent DataChannel connection handler unifying JVM `shell/mesh.clj`
   and Node.js `full_node_main.cljs` with single-authority lifecycle transitions and zero extra atoms."
  [{:keys [agent-conns peer-ice-pwds max-agent-conns max-pwds
           prepare-agent-node! admit-connect! on-cap-exceeded! safe-close-dc!
           alloc-anon-key! on-anon-source-hash! apply-event! rebind-sender!
           replay-gossip! admit-frame! unwrap-event! on-invalid-frame!
           on-ice-evict-diag! support-rpc-req? on-ephemeral-anon! on-auth-rebound!
           on-ignored-stale-rpc! handle-rpc-req! handle-chunk-req! handle-query-chain-state!
           subnet-policies-fn on-gossip-rejected! on-gossip-admitted! on-other-event!
           channel-id-fn on-close-extra! now-ms-fn]}]
  (let [cap (long (or max-agent-conns state-root/default-max-agent-conns))
        now! (or now-ms-fn wall-ms)]
    (fn [agent-node]
      (when prepare-agent-node! (prepare-agent-node! agent-node))
      (let [remote-ip (defense/extract-transport-ip
                       (or (when-let [ra (:remote-addr agent-node)]
                             (if (derefable-ref? ra) @ra ra))
                           (:routing-key agent-node)))
            active-cnt (if agent-conns (core-mesh/live-agent-conns-count @agent-conns) 0)
            adm (if admit-connect!
                  (admit-connect! agent-node remote-ip active-cnt (now!))
                  {:admitted? true})]
        (cond
          (not (:admitted? adm))
          (safe-close-dc! agent-node)

          (>= active-cnt cap)
          (do
            (when on-cap-exceeded! (on-cap-exceeded! active-cnt cap))
            (safe-close-dc! agent-node))

          :else
          (let [init-key (alloc-anon-key! agent-node)
                init-gen (next-agent-conn-generation (when agent-conns @agent-conns))
                find-entry (fn []
                             (when agent-conns
                               (some (fn [[k v]]
                                       (when (and (map? v) (= (:node v) agent-node))
                                         [k v]))
                                     @agent-conns)))
                fallback-cell (make-io-cell
                               {:conn-key init-key :node-gen init-gen :first-frame-seen? false})
                read-key #(or (first (find-entry)) (:conn-key @fallback-cell))
                read-gen #(long (or (:generation (second (find-entry))) (:node-gen @fallback-cell)))
                conn-key #?(:clj (reify clojure.lang.IDeref (deref [_] (read-key)))
                            :cljs (reify IDeref (-deref [_] (read-key))))
                node-gen #?(:clj (reify clojure.lang.IDeref (deref [_] (read-gen)))
                            :cljs (reify IDeref (-deref [_] (read-gen))))]
            (when (and on-anon-source-hash! (:source-hash adm))
              (on-anon-source-hash! init-key (:source-hash adm)))
            (try (api/set-max-message-size! agent-node) (catch #?(:clj Exception :cljs :default) _ nil))
            (when agent-conns
              (apply-event! agent-conns init-key
                            {:type :accept-started :generation init-gen :node agent-node :channel-id 0}))
            (api/set-callbacks!
             agent-node
             (assoc (make-agent-open-callbacks
                     {:agent-conns agent-conns
                      :conn-key-fn read-key
                      :node-gen-fn read-gen
                      :agent-node agent-node
                      :apply-event! apply-event!
                      :replay-gossip! replay-gossip!})
                    :on-message
                    (fn [evt]
                      (let [cid (extract-dc-channel-id evt)
                            entry (find-entry)
                            cur-key (or (first entry) (:conn-key @fallback-cell))
                            active? (or (nil? agent-conns) (some? entry))]
                        (if-not active?
                          (when (and agent-conns (contains? @agent-conns cur-key))
                            (apply-event! agent-conns cur-key
                                          {:type :on-message :generation (read-gen) :node agent-node :channel-id cid}))
                          (let [payload (:payload evt)
                                auth? (not (core-mesh/anon-conn-key? cur-key))
                                seen? (if agent-conns
                                        (boolean (:first-frame-seen? (second entry)))
                                        (boolean (:first-frame-seen? @fallback-cell)))
                                first-unauth? (and (not auth?) (not seen?))
                                _ (when-not seen?
                                    (if agent-conns
                                      (swap! agent-conns update cur-key
                                             #(if (and (map? %) (= (:node %) agent-node))
                                                (assoc % :first-frame-seen? true)
                                                %))
                                      (swap! fallback-cell assoc :first-frame-seen? true)))
                                frame-ok? (if admit-frame!
                                            (admit-frame! agent-node remote-ip payload auth? first-unauth?)
                                            true)]
                            (when frame-ok?
                              (let [unwrapped (unwrap-event! payload)]
                                (if-not unwrapped
                                  (do
                                    (when on-invalid-frame! (on-invalid-frame! agent-node remote-ip auth?))
                                    (when agent-conns
                                      (apply-event! agent-conns @conn-key
                                                    {:type :invalid-frame :generation @node-gen :node agent-node :error "invalid-agent-envelope"})))
                                  (do
                                    (apply-register-home-set-ice!
                                     agent-node unwrapped peer-ice-pwds
                                     {:max-pwds (or max-pwds 512)
                                      :set-remote-ice! api/set-remote-ice-credentials!
                                      :on-evict-diag! on-ice-evict-diag!})
                                    (let [sender (:sender unwrapped)
                                          evt-type (:type unwrapped)
                                          query-only? (= evt-type :query-chain-state)
                                          chunk-req? (= evt-type :artifact-blob-chunk-req)
                                          rpc-req? (and support-rpc-req? (= evt-type :rpc-req))
                                          ephemeral-rpc? (or query-only? chunk-req? rpc-req?)]
                                      (when (and on-ephemeral-anon! ephemeral-rpc? (or sender query-only?) (core-mesh/anon-conn-key? @conn-key))
                                        (on-ephemeral-anon! @conn-key))
                                      (when (and sender (not ephemeral-rpc?) (core-mesh/anon-conn-key? @conn-key) (not= sender @conn-key))
                                        (let [old-key @conn-key]
                                          (if agent-conns
                                            (let [rebound (rebind-sender! agent-conns old-key sender cid (now!))]
                                              (when (= agent-node (:node rebound))
                                                (swap! fallback-cell assoc :conn-key sender)
                                                (when on-auth-rebound! (on-auth-rebound! old-key))
                                                (when replay-gossip! (replay-gossip! sender))))
                                            (do
                                              (when on-auth-rebound! (on-auth-rebound! old-key))
                                              (swap! fallback-cell assoc :conn-key sender)))))
                                      (let [updated (when (and agent-conns
                                                               (core-mesh/should-touch-agent-conn-on-message? @conn-key evt-type))
                                                      (apply-event! agent-conns @conn-key
                                                                    {:type :on-message :generation @node-gen :node agent-node :channel-id cid}))
                                            live-conn (or updated (when agent-conns (get @agent-conns @conn-key)))]
                                        (if-not (core-mesh/should-serve-agent-rpc? (boolean agent-conns) @conn-key evt-type live-conn agent-node)
                                          (when on-ignored-stale-rpc! (on-ignored-stale-rpc! @conn-key evt-type @node-gen))
                                          (cond
                                            rpc-req?
                                            (handle-rpc-req! agent-node unwrapped sender cid conn-key node-gen)

                                            chunk-req?
                                            (handle-chunk-req! agent-node unwrapped cid conn-key node-gen)

                                            query-only?
                                            (handle-query-chain-state! agent-node unwrapped cid conn-key node-gen)

                                            :else
                                            (let [conf-ok? (if (= evt-type :receive-gossip)
                                                             (let [cr (relay/check-gossip-wire-confidentiality
                                                                       (when subnet-policies-fn (subnet-policies-fn))
                                                                       payload)]
                                                               (when (and (not (:ok? cr)) on-gossip-rejected!)
                                                                 (on-gossip-rejected! cr))
                                                               (boolean (:ok? cr)))
                                                             true)]
                                              (when conf-ok?
                                                (on-gossip-admitted! unwrapped payload))
                                              (when (not= evt-type :receive-gossip)
                                                (if on-other-event!
                                                  (on-other-event! unwrapped payload)
                                                  (forward-agent-dm-and-bridges!
                                                   agent-conns (:recipient unwrapped) payload
                                                   {:send-node! api/send!
                                                    :apply-event! apply-event!
                                                    :channel-id-fn channel-id-fn}))))))))))))))))
                    :on-close (fn [_]
                                (let [ck @conn-key
                                      ng @node-gen]
                                  (when on-close-extra! (on-close-extra! ck))
                                  (when (and agent-conns (contains? @agent-conns ck))
                                    (apply-event! agent-conns ck
                                                  {:type :on-close :generation ng :node agent-node}))))))))))))
