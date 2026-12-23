(ns bitecho.node-main
  "Standalone Node.js Light-Node CLI & Daemon Boundary Shell (Phase 4 Milestone 14 Step 14B / M2b).
   Provides 100% CLI flag, JSONL wire, `state.fressian` persistence, `node-identity.edn` identity,
   and transport (`UDP` via `node:dgram` + RFC 4571 `TCP` / `HTTP CONNECT` via `node:net`) parity
   with the JVM `bitecho.shell.light-node` shell, backed by `bitecho.light-node.core`,
   `bitecho.fressian`, and `datachannel.api`."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.p2p-ring :as p2p-ring]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.record :as core-record]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.storage :as core-storage]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.puzzle]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.observability.telemetry-archive :as tarchive]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.shell.bootstrap-codec :as boot-codec]
            [bitecho.shell.identity-shared :as id-shared]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.node :as node-shell]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.snapshot.core :as snap]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.mealy-rpc :as mealy-rpc]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.plugin-rpc :as plugin-rpc]
            [bitecho.transport.rpc :as transport-rpc]
            [bitecho.transport.sci-plugin :as sci-plugin]
            [bitecho.transport.sci-repl]
            [bitecho.vcs.checkout :as vcs-checkout]
            [bitecho.vcs.patch :as vcs-patch]
            [cljs.reader :as edn]
            [clojure.string :as str]
            [datachannel.api :as api]
            [datachannel.dtls :as dtls]
            [datachannel.mdns :as mdns]
            [goog.object :as gobj]))

(def ^:private node-fs (js/require "node:fs"))
(def ^:private node-fsp (.-promises node-fs))
(def ^:private node-path (js/require "node:path"))
(def ^:private node-os (js/require "node:os"))
(def ^:private node-http (js/require "node:http"))
(def ^:private node-https (js/require "node:https"))
(def ^:private node-tls (js/require "node:tls"))
(def ^:private node-readline (js/require "node:readline"))
(def ^:private node-crypto (js/require "node:crypto"))
(crypto/ensure-node-webcrypto-global!)
(def ^:private node-dgram (js/require "node:dgram"))
(def ^:private node-child-process (js/require "node:child_process"))
(def ^:private node-v8 (try (js/require "node:v8") (catch :default _ nil)))

(defn- cursor
  "BIP-039 Wave A (Rule 4): Returns an IDeref/IReset/ISwap lens focused on `ks` inside a
   single authoritative root atom so sub-modules share one atomic state root with zero
   competing atoms."
  [root-atom ks]
  (reify
    IDeref
    (-deref [_] (get-in @root-atom ks))
    IReset
    (-reset! [_ new-val]
      (swap! root-atom assoc-in ks new-val)
      new-val)
    ISwap
    (-swap! [_ f]
      (get-in (swap! root-atom update-in ks f) ks))
    (-swap! [_ f a]
      (get-in (swap! root-atom update-in ks f a) ks))
    (-swap! [_ f a b]
      (get-in (swap! root-atom update-in ks f a b) ks))
    (-swap! [_ f a b xs]
      (get-in (swap! root-atom update-in ks #(apply f % a b xs)) ks))))

(defn- make-io-cell
  "BIP-039 Wave A: Ephemeral single-request IO callback cell (IDeref/IReset/ISwap).
   Used strictly for per-request timer/socket/settled guards — never for domain or
   daemon lifecycle state (which lives in `process-runtime-atom` / `runtime-atom`)."
  [init]
  (let [box (array init)]
    (reify
      IDeref
      (-deref [_] (aget box 0))
      IReset
      (-reset! [_ new-val]
        (aset box 0 new-val)
        new-val)
      ISwap
      (-swap! [_ f]
        (let [nv (f (aget box 0))]
          (aset box 0 nv)
          nv))
      (-swap! [_ f a]
        (let [nv (f (aget box 0) a)]
          (aset box 0 nv)
          nv))
      (-swap! [_ f a b]
        (let [nv (f (aget box 0) a b)]
          (aset box 0 nv)
          nv))
      (-swap! [_ f a b xs]
        (let [nv (apply f (aget box 0) a b xs)]
          (aset box 0 nv)
          nv)))))

(defn- cas!
  "Single-threaded JS compare-and-set! that works uniformly on atoms, cursors, and IO cells."
  [ref old-val new-val]
  (if (= @ref old-val)
    (do (reset! ref new-val) true)
    false))

;; Atom #1 of <= 3 (BIP-039 Wave A hard CI gate): single process-wide runtime root.
(defonce ^:private process-runtime-atom
  (atom {:telemetry {:ab-baseline nil
                     :post-gc-anchor {:last-post-gc-ab nil :last-post-gc-attr nil :last-gc-ms 0}
                     :attr-gap-hysteresis-high? false
                     :runtime {:state-save-ms []
                               :ctl-ms []
                               :event-loop-lag-ms []
                               :state-bytes 0
                               :events-log-bytes 0
                               :events-log-max-bytes cli/default-max-events-log-bytes
                               :cache-budget-bytes cache/default-max-cache-bytes
                               :cache-index (cache/init-cache-index)
                               :loop-sampler-started? false
                               :warn-thresholds status-core/default-latency-thresholds
                               :diagnostics {}}
                     :scratch-guard (state-root/init-scratch-buffer-guard)
                     :events-out-errors 0
                     :last-load-diagnostics []}
         :writers {}
         :barrier-chains {}
         :mesh-chunk-handlers {}}))

;; Atom #2 of <= 3 (BIP-039 Wave A hard CI gate): single per-instance runtime root factory.
(defn- make-runtime-atom
  [opts]
  (atom (light-rt/init-node-runtime opts)))

(def ^:private light-runtime-baseline-ab-atom (cursor process-runtime-atom [:telemetry :ab-baseline]))
(def ^:private light-post-gc-anchor-atom (cursor process-runtime-atom [:telemetry :post-gc-anchor]))
(def ^:private light-attr-gap-hysteresis-high-atom (cursor process-runtime-atom [:telemetry :attr-gap-hysteresis-high?]))

(defn- maybe-refresh-light-post-gc-anchor!
  "BIP-028 Phase 4 (Axiom L4): Periodic 30s post-GC anchor on light-node when `--expose-gc` is available."
  ([attributed-bytes]
   (maybe-refresh-light-post-gc-anchor! attributed-bytes nil))
  ([attributed-bytes current-ab]
   (let [gc-fn (aget js/globalThis "gc")
         now-ms (.now js/Date)
         cur @light-post-gc-anchor-atom
         ran-gc? (and (fn? gc-fn)
                      (or (nil? (:last-post-gc-ab cur))
                          (>= (- now-ms (long (or (:last-gc-ms cur) 0))) 30000)))]
     (cond
       ran-gc?
       (try
         (gc-fn)
         (gc-fn)
         (let [post-ab (long (or (.-arrayBuffers (.memoryUsage js/process)) 0))]
           (reset! light-post-gc-anchor-atom {:last-post-gc-ab post-ab
                                              :last-post-gc-attr (long (or attributed-bytes 0))
                                              :last-gc-ms now-ms}))
         (catch :default _ nil))

       (and (number? current-ab)
            (number? (:last-post-gc-ab cur))
            (< (long current-ab) (long (:last-post-gc-ab cur))))
       (swap! light-post-gc-anchor-atom assoc
              :last-post-gc-ab (long current-ab)
              :last-post-gc-attr (long (or attributed-bytes 0)))

       :else nil)
     (assoc @light-post-gc-anchor-atom :just-ran-gc? (boolean ran-gc?)))))

(defn- sample-light-runtime-baseline-ab-bytes
  "BIP-028 Phase 4: Measures Node.js/V8 runtime baseline ArrayBuffer bytes during the first
   90s post-boot warmup (post-GC only, excluding already-attributed app buckets so it NEVER
   double-counts), hard-capped at 384 KiB (empirically proven: Node Buffer allocPool + libuv
   recv slabs + runtime tables), then frozen permanently."
  ([current-ab app-buckets-bytes]
   (sample-light-runtime-baseline-ab-bytes current-ab app-buckets-bytes false))
  ([current-ab app-buckets-bytes post-gc?]
   (let [now-ms (.now js/Date)
         cur @light-runtime-baseline-ab-atom
         net-base (max 0 (- (long (or current-ab 0)) (long (or app-buckets-bytes 0))))
         measured (min 393216 net-base)]
     (cond
       (nil? cur)
       (do
         (reset! light-runtime-baseline-ab-atom {:bytes measured :first-ms now-ms})
         measured)

       (and post-gc?
            (<= (- now-ms (long (or (:first-ms cur) 0))) 90000)
            (> measured (long (or (:bytes cur) 0))))
       (do
         (swap! light-runtime-baseline-ab-atom assoc :bytes measured)
         measured)

       :else
       (long (or (:bytes cur) 0))))))

(defn- sample-light-heap-spaces
  []
  (try
    (when (and node-v8 (fn? (.-getHeapSpaceStatistics node-v8)))
      (mapv (fn [sp]
              {"space_name" (str (gobj/get sp "space_name"))
               "space_size" (long (or (gobj/get sp "space_size") 0))
               "space_used_size" (long (or (gobj/get sp "space_used_size") 0))
               "space_available_size" (long (or (gobj/get sp "space_available_size") 0))
               "physical_space_size" (long (or (gobj/get sp "physical_space_size") 0))})
            (array-seq (.getHeapSpaceStatistics node-v8))))
    (catch :default _ nil)))

(defn- measure-light-ab-bytes-dedup
  "BIP-028 Phase 4: Bounded, ArrayBuffer-identity-deduplicated walker for light-node live buffers
   (including `IDeref` atoms and JS objects/deftypes)."
  [seen-bufs roots]
  (let [total (volatile! 0)
        visited (volatile! 0)
        visited-objs (js/Set.)
        max-nodes 15000
        add-ab! (fn [ab]
                  (when (and ab (not (.has seen-bufs ab)))
                    (.add seen-bufs ab)
                    (vswap! total + (long (or (.-byteLength ab) 0)))))]
    (letfn [(walk! [x depth]
              (when (and (some? x) (< depth 20) (< @visited max-nodes))
                (vswap! visited inc)
                (cond
                  (instance? js/ArrayBuffer x)
                  (add-ab! x)

                  (js/ArrayBuffer.isView x)
                  (add-ab! (.-buffer x))

                  (satisfies? IDeref x)
                  (when-not (.has visited-objs x)
                    (.add visited-objs x)
                    (walk! @x (inc depth)))

                  (map? x)
                  (when-not (.has visited-objs x)
                    (.add visited-objs x)
                    (doseq [[k v] x]
                      (when (< @visited max-nodes)
                        (walk! k (inc depth))
                        (walk! v (inc depth)))))

                  (coll? x)
                  (when-not (.has visited-objs x)
                    (.add visited-objs x)
                    (doseq [item x]
                      (when (< @visited max-nodes)
                        (walk! item (inc depth)))))

                  (js/Array.isArray x)
                  (when-not (.has visited-objs x)
                    (.add visited-objs x)
                    (dotimes [i (min 256 (.-length x))]
                      (when (< @visited max-nodes)
                        (walk! (aget x i) (inc depth)))))

                  (and (object? x) (not (string? x)) (not (keyword? x)) (not (symbol? x)))
                  (when-not (.has visited-objs x)
                    (.add visited-objs x)
                    (let [ks (try (js/Object.keys x) (catch :default _ #js []))]
                      (dotimes [i (min 64 (.-length ks))]
                        (when (< @visited max-nodes)
                          (walk! (gobj/get x (aget ks i)) (inc depth))))))

                  :else nil)))]
      (doseq [r roots]
        (walk! r 0))
      @total)))

(def ^:private bytes? fressian/bytes?)

;; =============================================================================
;; 1. Fingerprints, ICE Credentials, & Bootstrap Descriptor Parsing
;; =============================================================================

(def default-devnet-authority-pubkey
  "Pinned Directory Authority public key for bitecho.org devnet."
  "302a300506032b657003210056b505baa32c3b99663d163d6ee00b5018a26e182405f5ec4d5062f12f633ce9")

(declare dial-p2p-peer! send-routed-envelopes! resolve-proxy-url detect-lan-ipv4 fetch-keybox-bundle-node! handle-ctl-plugin-node! handle-ctl-service-node! emit-stderr-diagnose!)

(defn normalize-fingerprint
  "Normalizes a SHA-256 DTLS fingerprint string to 32 uppercase colon-separated hex pairs."
  [fp]
  (boot-codec/normalize-fingerprint fp))

(defn generate-random-ice-creds
  "Generates cryptographically random ICE credentials via `node:crypto`."
  ([] (generate-random-ice-creds nil nil))
  ([_node-id] (generate-random-ice-creds nil nil))
  ([_node-id _fingerprint]
   (let [ufrag-buf (.randomBytes node-crypto 4)
         pwd-buf (.randomBytes node-crypto 12)]
     {:ufrag (.toString ufrag-buf "hex")
      :pwd (.toString pwd-buf "hex")})))

(defn parse-bootstrap-edn
  "Parses a `bootstrap.edn` string or map into a validated descriptor map."
  [edn-or-map]
  (boot-codec/parse-bootstrap-edn edn-or-map {:default-bitecho-relay? true}))

(defn parse-bootstrap-txt
  "Parses a `bootstrap.txt` descriptor string into a validated descriptor map."
  [txt-str]
  (boot-codec/parse-bootstrap-txt txt-str {:default-bitecho-relay? true}))

(defn parse-bootstrap-descriptor
  "Auto-detects EDN, `bitecho-bootstrap-v1:<base64-edn>`, or canonical text format
   and parses into a validated descriptor map."
  [str-or-map]
  (cond
    (map? str-or-map)
    (parse-bootstrap-edn str-or-map)

    (string? str-or-map)
    (let [trimmed (str/trim str-or-map)]
      (cond
        (str/starts-with? trimmed "{")
        (parse-bootstrap-edn trimmed)

        (str/starts-with? trimmed "bitecho-bootstrap-v1:")
        (let [b64 (str/replace (subs trimmed (count "bitecho-bootstrap-v1:")) #"\s+" "")]
          (when (or (str/blank? b64)
                    (not (zero? (mod (count b64) 4)))
                    (not (re-matches #"^[A-Za-z0-9+/]+={0,2}$" b64)))
            (throw (ex-info "Invalid descriptor: malformed bitecho-bootstrap-v1 base64 payload"
                            {:error :invalid-descriptor})))
          (let [decoded (.toString (js/Buffer.from b64 "base64") "utf8")]
            (parse-bootstrap-edn decoded)))

        (str/starts-with? trimmed ";;")
        (try
          (parse-bootstrap-edn trimmed)
          (catch :default _
            (parse-bootstrap-txt trimmed)))

        :else
        (parse-bootstrap-txt trimmed)))

    :else
    (throw (ex-info "Unsupported descriptor format" {:error :invalid-descriptor :input str-or-map}))))

(def ^:private recognized-header-prefixes
  [#"(?i)^Network:"
   #"(?i)^Domain:"
   #"(?i)^Authority Pubkey:"
   #"(?i)^Issued Epoch:"
   #"(?i)^Expires Epoch:"
   #"(?i)^Authority Signature:"
   #"(?i)^Authority Principal Proof:"
   #"(?i)^Treasury Public Key:"
   #"(?i)^Custody Public Key:"
   #"(?i)^Directory Authority Public Key:"
   #"(?i)^Economy Enabled:"
   #"(?i)^Burn Floor:"
   #"(?i)^Min Signaling Burn:"
   #"(?i)^Relay URL:"
   #"(?i)^relay[=:]"
   #"(?i)^Bootstrap Validators:"
   #"(?i)^Connection Instructions"
   #"(?i)^Node:"
   #"(?i)^Cluster Address:"
   #"(?i)^Agent Ingress:"
   #"(?i)^Agent TCP Ingress:"
   #"(?i)^Agent HTTPS/Proxy Ingress:"
   #"(?i)^HTTP Diagnostics:"
   #"(?i)^Ed25519 Pubkey:"
   #"(?i)^DTLS Fingerprint:"
   #"(?i)^ICE Credentials:"
   #"(?i)^Generated:"
   #"(?i)^Agents connect"
   #"(?i)^\"bitecho\""
   #"(?i)^All inbound"
   #"(?i)^Ed25519-signed"])

(defn parse-bootstrap-descriptor-with-diagnostics
  "Parses a bootstrap descriptor (EDN or text) with strict validation, returning the
   descriptor map augmented with :diagnostics (vector of dropped/unrecognized lines/elements)
   and :dropped count. Fails closed throwing on invalid validator entries."
  [str-or-map]
  (let [desc (parse-bootstrap-descriptor str-or-map)
        diags (if (string? str-or-map)
                (let [trimmed-input (str/trim str-or-map)]
                  (if (or (str/starts-with? trimmed-input "{")
                          (str/starts-with? trimmed-input ";;"))
                    ;; EDN string diagnostics
                    (let [data (try (edn/read-string trimmed-input) (catch :default _ {}))
                          known-keys #{:network :domain :authority-pubkey :issued-epoch :expires-epoch
                                       :signature :principal-proof :treasury-pubkey :custody-pubkey :directory-pubkey
                                       :economy-enabled? :burn-floor :min-signaling-burn :relay-url
                                       :nodes :dropped-entries :diagnostics :dropped}
                          extra (remove known-keys (keys data))]
                      (mapv (fn [k] {:reason :unrecognized-key :key k :value (get data k)}) extra))
                    ;; Text descriptor line diagnostics
                    (let [lines (str/split-lines str-or-map)]
                      (loop [rem-lines lines
                             acc []]
                        (if (empty? rem-lines)
                          acc
                          (let [line (first rem-lines)
                                tr (str/trim line)]
                            (cond
                              (str/blank? tr)
                              (recur (rest rem-lines) acc)

                              (or (str/starts-with? tr "#")
                                  (str/starts-with? tr ";")
                                  (str/starts-with? tr "=")
                                  (str/starts-with? tr "-"))
                              (recur (rest rem-lines) acc)

                              ;; Optional keys with format checks
                              (re-find #"(?i)^turn[=:]" tr)
                              (let [val (str/trim (subs tr (if (str/includes? tr "=") (inc (str/index-of tr "=")) (inc (str/index-of tr ":")))))]
                                (if (re-matches #"^turn:[^\s]+:[0-9]+" val)
                                  (recur (rest rem-lines) acc)
                                  (recur (rest rem-lines) (conj acc {:reason :malformed-optional :line tr :element :turn}))))

                              (re-find #"(?i)^signal[=:]" tr)
                              (let [val (str/trim (subs tr (if (str/includes? tr "=") (inc (str/index-of tr "=")) (inc (str/index-of tr ":")))))]
                                (if (re-matches #"^https?://[^\s]+" val)
                                  (recur (rest rem-lines) acc)
                                  (recur (rest rem-lines) (conj acc {:reason :malformed-optional :line tr :element :signal}))))

                              (some #(re-find % tr) recognized-header-prefixes)
                              (recur (rest rem-lines) acc)

                              :else
                              (recur (rest rem-lines) (conj acc {:reason :unrecognized-line :line tr})))))))))
                [])]
    (assoc desc
           :diagnostics diags
           :dropped (count diags)
           :descriptor desc)))

(defn http-get-string!
  "Fetches `url-str` over HTTP/HTTPS with a timeout and optional headers map, invoking `(cb body-or-nil)`."
  ([url-str timeout-ms cb]
   (http-get-string! url-str timeout-ms nil cb))
  ([url-str timeout-ms headers cb]
   (let [settled? (make-io-cell false)
         done! (fn [res]
                 (when (cas! settled? false true)
                   (cb res)))]
     (try
       (let [client (if (str/starts-with? (str/lower-case url-str) "https://")
                      node-https
                      node-http)
             req-opts (if (seq headers)
                        #js {:timeout (or timeout-ms 4000) :headers (clj->js headers)}
                        #js {:timeout (or timeout-ms 4000)})
             req (.get client url-str req-opts
                       (fn [res]
                         (if (not= 200 (.-statusCode res))
                           (do (.resume res) (done! nil))
                           (let [chunks #js []]
                             (.on res "data" (fn [c] (.push chunks c)))
                             (.on res "end" (fn []
                                              (let [buf (js/Buffer.concat chunks)]
                                                (done! (.toString buf "utf8")))))
                             (.on res "error" (fn [_] (done! nil)))))))]
         (.on req "timeout" (fn [] (.destroy req) (done! nil)))
         (.on req "error" (fn [_] (done! nil)))
        ;; BIP-026 S6.3 (B11): Defensive .once socket ECONNRESET guard (no keep-alive listener leak)
         (.once req "socket"
                (fn [sock]
                  (when sock
                    (.once sock "error" (fn [_] (done! nil)))))))
       (catch :default _
         (done! nil))))))

(defn- open-https-proxy-tls-socket!
  "Opens an HTTP CONNECT tunnel through `proxy-url-str` to `target-host`:`target-port`
   and upgrades the socket via `node:tls`, invoking `(cb tls-socket-or-nil err-or-nil)`."
  [proxy-url-str target-host target-port timeout-ms cb]
  (try
    (let [proxy-u (js/URL. (if (re-find #"^https?://" proxy-url-str)
                             proxy-url-str
                             (str "http://" proxy-url-str)))
          p-host (.-hostname proxy-u)
          p-port (int (or (not-empty (str (.-port proxy-u))) 3128))
          p-user (not-empty (str (.-username proxy-u)))
          p-pass (not-empty (str (.-password proxy-u)))
          auth-hdr (when (or p-user p-pass)
                     (let [u (js/decodeURIComponent (or p-user ""))
                           p (js/decodeURIComponent (or p-pass ""))
                           b64 (.toString (.from (.-Buffer js/globalThis) (str u ":" p) "utf8") "base64")]
                       (str "Basic " b64)))
          req-headers (if auth-hdr
                        #js {"Host" (str target-host ":" target-port)
                             "Proxy-Authorization" auth-hdr}
                        #js {"Host" (str target-host ":" target-port)})
          settled? (make-io-cell false)
          eff-timeout (or timeout-ms 5000)
          done! (fn [tls-sock err]
                  (if (cas! settled? false true)
                    (cb tls-sock err)
                    ;; Late settlement race after timeout/error: destroy leaked socket immediately
                    (when tls-sock
                      (try (.destroy tls-sock) (catch :default _ nil)))))
          connect-req (.request node-http
                                #js {:hostname p-host
                                     :port p-port
                                     :method "CONNECT"
                                     :path (str target-host ":" target-port)
                                     :headers req-headers
                                     :timeout eff-timeout})]
      (.on connect-req "connect"
           (fn [res sock _head]
             (cond
               @settled?
               (try (.destroy sock) (catch :default _ nil))

               (not= 200 (.-statusCode res))
               (do (try (.destroy sock) (catch :default _ nil))
                   (done! nil (str "proxy-connect-status-" (.-statusCode res))))

               :else
               (try
                 (let [tls-sock (.connect node-tls #js {:socket sock :servername target-host})]
                   ;; Bound TLS handshake duration so stalled proxy tunnels cannot leak FDs
                   (.setTimeout tls-sock eff-timeout
                                (fn []
                                  (try (.destroy tls-sock) (catch :default _ nil))
                                  (try (.destroy sock) (catch :default _ nil))
                                  (done! nil "proxy-tls-timeout")))
                   ;; BIP-026 S6.3 (B11): .once error guard on proxy TLS socket
                   (.once tls-sock "error"
                          (fn [e]
                            (try (.destroy tls-sock) (catch :default _ nil))
                            (try (.destroy sock) (catch :default _ nil))
                            (done! nil (str e))))
                   (.once tls-sock "secureConnect"
                          (fn []
                            (try (.setTimeout tls-sock 0) (catch :default _ nil))
                            (try (.setTimeout sock 0) (catch :default _ nil))
                            (done! tls-sock nil))))
                 (catch :default e
                   (try (.destroy sock) (catch :default _ nil))
                   (done! nil (str e)))))))
      (.on connect-req "timeout" (fn [] (try (.destroy connect-req) (catch :default _ nil)) (done! nil "proxy-connect-timeout")))
      (.on connect-req "error" (fn [e] (try (.destroy connect-req) (catch :default _ nil)) (done! nil (str e))))
      (.end connect-req))
    (catch :default e
      (cb nil (str e)))))

(defn- make-proxy-tls-agent
  "Returns a single-use `https.Agent` whose `createConnection` returns the
   pre-opened CONNECT `tls-sock` directly (Node 22 ignores `opts.createConnection`
   when `agent` is set/false) with `keepAlive: true` so CONNECT proxies do not
   half-close truncate mid-drain on >16 KiB responses; callers destroy `tls-sock` in `done!`."
  [tls-sock]
  (let [AgentCtor (.-Agent node-https)
        ag (new AgentCtor #js {:keepAlive true :maxSockets 1})]
    (gobj/set ag "createConnection" (fn [_ _] tls-sock))
    ag))

(defn- http-get-json!
  "Fetches `url-str` over HTTP/HTTPS with a timeout (tunneling via HTTPS_PROXY when present),
   reading body on any status code, parsing JSON, attaching `:status (.-statusCode res)`,
   and invoking `(cb parsed-map)`."
  ([url-str timeout-ms cb]
   (http-get-json! url-str nil timeout-ms cb))
  ([url-str headers timeout-ms cb]
   (let [settled? (make-io-cell false)
         active-tls-sock (make-io-cell nil)
         done! (fn [res]
                 (when (cas! settled? false true)
                   (when-let [^js ts @active-tls-sock]
                     (reset! active-tls-sock nil)
                     (try (.destroy ts) (catch :default _ nil)))
                   (cb res)))]
     (try
       (let [https? (str/starts-with? (str/lower-case url-str) "https://")
             url-obj (js/URL. url-str)
             target-host (.-hostname url-obj)
             target-port (int (or (not-empty (str (.-port url-obj))) (if https? 443 80)))
             proxy-str (when (and https?
                                  (not= target-host "127.0.0.1")
                                  (not= target-host "localhost"))
                         (resolve-proxy-url nil))
             run-get! (fn [tls-sock]
                        (try
                          (let [client (if https? node-https node-http)
                                opts-obj #js {:protocol (.-protocol url-obj)
                                              :hostname target-host
                                              :port target-port
                                              :path (str (.-pathname url-obj) (.-search url-obj))
                                              :method "GET"
                                              :timeout (or timeout-ms 4000)}
                                _ (when (map? headers)
                                    (set! (.-headers opts-obj) (clj->js headers)))
                                _ (when tls-sock
                                    (set! (.-agent opts-obj) (make-proxy-tls-agent tls-sock))
                                    (let [h (or (.-headers opts-obj) #js {})]
                                      (aset h "Connection" "keep-alive")
                                      (set! (.-headers opts-obj) h)))
                                req (.request client opts-obj
                                              (fn [res]
                                                (let [status-code (.-statusCode res)
                                                      chunks #js []]
                                                  (.on res "data" (fn [c] (.push chunks c)))
                                                  (.on res "end" (fn []
                                                                   (try
                                                                     (let [buf (js/Buffer.concat chunks)
                                                                           txt (.toString buf "utf8")
                                                                           parsed (try (js->clj (js/JSON.parse txt)) (catch :default _ nil))]
                                                                       (done! (if (map? parsed)
                                                                                (assoc parsed :status status-code)
                                                                                {:status status-code :raw-body txt})))
                                                                     (catch :default _
                                                                       (done! {:status status-code :error "json-parse-failed"})))))
                                                  (.on res "error" (fn [err] (done! {:error (str err) :status status-code}))))))]
                            (.on req "timeout" (fn [] (.destroy req) (done! {:error "timeout" :status 408})))
                            (.on req "error" (fn [err] (done! {:error (str err) :status 500})))
                            (.end req))
                          (catch :default e
                            (done! {:error (str e) :status 500}))))]
         (if proxy-str
           (open-https-proxy-tls-socket!
            proxy-str target-host target-port (or timeout-ms 4000)
            (fn [tls-sock err]
              (if tls-sock
                (if @settled?
                  (try (.destroy tls-sock) (catch :default _ nil))
                  (do
                    (reset! active-tls-sock tls-sock)
                    (run-get! tls-sock)))
                (done! {:error (or err "proxy-connect-failed") :status 502}))))
           (run-get! nil)))
       (catch :default e
         (done! {:error (str e) :status 500}))))))

(defn http-get-bytes!
  "Fetches raw bytes from `url-str` over HTTP/HTTPS (honoring `proxy-url` / `HTTPS_PROXY`),
   using a dedicated non-pooled connection (`agent: false`, `Connection: close`,
   `Accept-Encoding: identity`), explicit `aborted`/`close`/truncation detection, optional
   HTTP `Range: bytes=S-E`, and a hard total transfer deadline (BIP-022 Stage D.1)."
  ([url-str proxy-url timeout-ms cb]
   (http-get-bytes! url-str proxy-url timeout-ms nil cb))
  ([url-str proxy-url timeout-ms extra-opts cb]
   (let [settled? (make-io-cell false)
         total-timer (make-io-cell nil)
         active-req (make-io-cell nil)
         active-tls-sock (make-io-cell nil)
         done! (fn [res]
                 (when (cas! settled? false true)
                   (when-let [t @total-timer]
                     (js/clearTimeout t)
                     (reset! total-timer nil))
                   (when-let [^js ts @active-tls-sock]
                     (reset! active-tls-sock nil)
                     (try (.destroy ts) (catch :default _ nil)))
                   (cb res)))
         total-deadline-ms (long (or (:total-timeout-ms extra-opts) timeout-ms 30000))
         inactivity-ms (long (min 15000 (or timeout-ms 15000)))
         range-vec (:range extra-opts)
         max-b (when-let [mb (:max-bytes extra-opts)] (long mb))]
     (try
       (let [https? (str/starts-with? (str/lower-case (str url-str)) "https://")
             ^js url-obj (js/URL. url-str)
             target-host (.-hostname url-obj)
             target-port (int (or (not-empty (str (.-port url-obj))) (if https? 443 80)))
             eff-proxy (when (and https?
                                  (not= target-host "127.0.0.1")
                                  (not= target-host "localhost"))
                         (or proxy-url (resolve-proxy-url nil)))
             run-get! (fn [tls-sock]
                        (try
                          (let [^js client (if https? node-https node-http)
                                hdrs #js {"Accept-Encoding" "identity"}
                                _ (when (map? (:headers extra-opts))
                                    (doseq [[k v] (:headers extra-opts)]
                                      (when (and (some? k) (some? v))
                                        (gobj/set hdrs (name k) (str v)))))
                                _ (when (and (vector? range-vec) (= 2 (count range-vec)))
                                    (gobj/set hdrs "Range" (str "bytes=" (first range-vec) "-" (second range-vec))))
                                opts-obj #js {:protocol (.-protocol url-obj)
                                              :hostname target-host
                                              :port target-port
                                              :path (str (.-pathname url-obj) (.-search url-obj))
                                              :method "GET"
                                              :headers hdrs
                                              :timeout inactivity-ms}
                                ;; Route via single-use Agent({keepAlive: true}) with instance-level
                                ;; createConnection so Node 22 actually uses `tls-sock` and CONNECT
                                ;; proxies do not half-close truncate mid-drain on >16 KiB responses;
                                ;; `done!` destroys `active-tls-sock` immediately on settlement.
                                _ (if tls-sock
                                    (do
                                      (gobj/set hdrs "Connection" "keep-alive")
                                      (gobj/set opts-obj "agent" (make-proxy-tls-agent tls-sock)))
                                    (gobj/set opts-obj "agent" false))
                                ^js req (.request
                                         client opts-obj
                                         (fn [^js res]
                                           (let [status-code (.-statusCode res)
                                                 res-hdrs (.-headers res)
                                                 cl-raw (gobj/get res-hdrs "content-length")
                                                 expected-len (when (and cl-raw (not (str/blank? (str cl-raw))))
                                                                (let [n (js/parseInt (str cl-raw) 10)]
                                                                  (when (and (not (js/isNaN n)) (>= n 0)) n)))
                                                 etag (gobj/get res-hdrs "etag")
                                                 content-range (gobj/get res-hdrs "content-range")
                                                 chunks #js []
                                                 received-len (make-io-cell 0)
                                                 partial-u8 (fn []
                                                              (when (pos? @received-len)
                                                                (crypto/compact-u8 (js/Buffer.concat chunks))))]
                                             (if (and max-b (number? expected-len) (> (long expected-len) max-b))
                                               (do
                                                 (when-let [^js r @active-req] (try (.destroy r) (catch :default _ nil)))
                                                 (try (.destroy res) (catch :default _ nil))
                                                 (done! {:ok? false
                                                         :status status-code
                                                         :aborted-mid-body? false
                                                         :received-bytes 0
                                                         :total-bytes expected-len
                                                         :bytes-limit max-b
                                                         :etag etag
                                                         :error "response-too-large"}))
                                               (do
                                                 (.on res "data"
                                                      (fn [^js c]
                                                        (when-not @settled?
                                                          (let [next-len (+ @received-len (.-length c))]
                                                            (if (and max-b (> next-len max-b))
                                                              (do
                                                                (when-let [^js r @active-req] (try (.destroy r) (catch :default _ nil)))
                                                                (try (.destroy res) (catch :default _ nil))
                                                                (done! {:ok? false
                                                                        :status status-code
                                                                        :aborted-mid-body? true
                                                                        :received-bytes next-len
                                                                        :total-bytes expected-len
                                                                        :bytes-limit max-b
                                                                        :etag etag
                                                                        :error "response-too-large"}))
                                                              (do
                                                                (.push chunks c)
                                                                (reset! received-len next-len)))))))
                                                 (.on res "aborted"
                                                      (fn []
                                                        (let [n @received-len]
                                                          (done! {:ok? false
                                                                  :status status-code
                                                                  :aborted-mid-body? (pos? n)
                                                                  :received-bytes n
                                                                  :total-bytes expected-len
                                                                  :partial-bytes (partial-u8)
                                                                  :etag etag
                                                                  :error "aborted"}))))
                                                 (.on res "close"
                                                      (fn []
                                                        (when (and (not @settled?)
                                                                   (not (boolean (gobj/get res "complete"))))
                                                          (let [n @received-len]
                                                            (done! {:ok? false
                                                                    :status status-code
                                                                    :aborted-mid-body? (pos? n)
                                                                    :received-bytes n
                                                                    :total-bytes expected-len
                                                                    :partial-bytes (partial-u8)
                                                                    :etag etag
                                                                    :error "premature-close"})))))
                                                 (.on res "end"
                                                      (fn []
                                                        (let [n @received-len]
                                                          (if (and (>= status-code 200) (< status-code 300)
                                                                   (number? expected-len)
                                                                   (< (long n) (long expected-len)))
                                                            (done! {:ok? false
                                                                    :status status-code
                                                                    :aborted-mid-body? true
                                                                    :received-bytes n
                                                                    :total-bytes expected-len
                                                                    :partial-bytes (partial-u8)
                                                                    :etag etag
                                                                    :error "truncated-body"})
                                                            (let [buf (js/Buffer.concat chunks)
                                                                  u8 (crypto/compact-u8 buf)]
                                                              (done! {:ok? (and (>= status-code 200) (< status-code 300))
                                                                      :status status-code
                                                                      :bytes u8
                                                                      :content-range content-range
                                                                      :etag etag
                                                                      :total-bytes expected-len
                                                                      :headers (js->clj res-hdrs)}))))))
                                                 (.on res "error"
                                                      (fn [err]
                                                        (let [n @received-len]
                                                          (done! {:ok? false
                                                                  :status status-code
                                                                  :aborted-mid-body? (pos? n)
                                                                  :received-bytes n
                                                                  :total-bytes expected-len
                                                                  :partial-bytes (partial-u8)
                                                                  :etag etag
                                                                  :error (str err)})))))))))]
                            (reset! active-req req)
                            (.on req "timeout" (fn [] (done! {:ok? false :status 408 :error "timeout"}) (try (.destroy req) (catch :default _ nil))))
                            (.on req "error" (fn [err] (done! {:ok? false :status 500 :error (str err)})))
                            ;; BIP-026 S6.3 (B11): Defensive .once socket ECONNRESET guard
                            (.once req "socket"
                                   (fn [sock]
                                     (when sock
                                       (.once sock "error"
                                              (fn [err]
                                                (done! {:ok? false :status 500 :error (str err)}))))))
                            (.end req))
                          (catch :default e
                            (done! {:ok? false :status 500 :error (str e)}))))]
         (if (and max-b (neg? max-b))
           (done! {:ok? false
                   :status 400
                   :aborted-mid-body? false
                   :received-bytes 0
                   :total-bytes nil
                   :bytes-limit max-b
                   :etag nil
                   :error "invalid-max-bytes"})
           (do
             (reset! total-timer
                     (js/setTimeout (fn []
                                      (done! {:ok? false :status 408 :error "total-transfer-timeout"})
                                      (when-let [^js r @active-req]
                                        (try (.destroy r) (catch :default _ nil))))
                                    total-deadline-ms))
             (if eff-proxy
               (open-https-proxy-tls-socket!
                eff-proxy target-host target-port inactivity-ms
                (fn [tls-sock err]
                  (if tls-sock
                    (if @settled?
                      (try (.destroy tls-sock) (catch :default _ nil))
                      (do
                        (reset! active-tls-sock tls-sock)
                        (run-get! tls-sock)))
                    (done! {:ok? false :status 502 :error (or err "proxy-connect-failed")}))))
               (run-get! nil)))))
       (catch :default e
         (done! {:ok? false :status 500 :error (str e)}))))))

(defn- http-post-json!
  "Posts `json-body-str` to `url-str` over HTTP/HTTPS with a timeout (tunneling via HTTPS_PROXY when present),
   invoking `(cb body-or-nil)`."
  ([url-str json-body-str timeout-ms cb]
   (http-post-json! url-str json-body-str nil timeout-ms cb))
  ([url-str json-body-str headers timeout-ms cb]
   (let [settled? (make-io-cell false)
         active-tls-sock (make-io-cell nil)
         done! (fn [res]
                 (when (cas! settled? false true)
                   (when-let [^js ts @active-tls-sock]
                     (reset! active-tls-sock nil)
                     (try (.destroy ts) (catch :default _ nil)))
                   (cb res)))]
     (try
       (let [https? (str/starts-with? (str/lower-case url-str) "https://")
             buf-ctor (.-Buffer js/globalThis)
             body-buf (cond
                        (.isBuffer buf-ctor json-body-str) json-body-str
                        (instance? js/Uint8Array json-body-str) (.from buf-ctor json-body-str)
                        :else (.from buf-ctor (str json-body-str) "utf8"))
             url-obj (js/URL. url-str)
             target-host (.-hostname url-obj)
             target-port (int (or (not-empty (str (.-port url-obj))) (if https? 443 80)))
             proxy-str (when (and https?
                                  (not= target-host "127.0.0.1")
                                  (not= target-host "localhost"))
                         (resolve-proxy-url nil))
             hdrs (cond-> {"Content-Type" "application/json"
                           "Content-Length" (.-length body-buf)}
                    (map? headers) (merge headers))
             run-post! (fn [tls-sock]
                         (try
                           (let [client (if https? node-https node-http)
                                 options #js {:protocol (.-protocol url-obj)
                                              :hostname target-host
                                              :port target-port
                                              :path (str (.-pathname url-obj) (.-search url-obj))
                                              :method "POST"
                                              :timeout (or timeout-ms 5000)
                                              :headers (clj->js hdrs)}
                                 _ (when tls-sock
                                     (set! (.-agent options) (make-proxy-tls-agent tls-sock))
                                     (let [h (or (.-headers options) #js {})]
                                       (aset h "Connection" "keep-alive")
                                       (set! (.-headers options) h)))
                                 req (.request client options
                                               (fn [res]
                                                 (let [chunks #js []]
                                                   (.on res "data" (fn [c] (.push chunks c)))
                                                   (.on res "end" (fn []
                                                                    (let [buf (.concat (.-Buffer js/globalThis) chunks)]
                                                                      (done! (.toString buf "utf8")))))
                                                   (.on res "error" (fn [_] (done! nil))))))]
                             (.on req "timeout" (fn [] (.destroy req) (done! nil)))
                             (.on req "error" (fn [_] (done! nil)))
                             (.write req body-buf)
                             (.end req))
                           (catch :default _
                             (done! nil))))]
         (if proxy-str
           (open-https-proxy-tls-socket!
            proxy-str target-host target-port (or timeout-ms 5000)
            (fn [tls-sock _err]
              (if tls-sock
                (if @settled?
                  (try (.destroy tls-sock) (catch :default _ nil))
                  (do
                    (reset! active-tls-sock tls-sock)
                    (run-post! tls-sock)))
                (done! nil))))
           (run-post! nil)))
       (catch :default _
         (done! nil))))))

(defn ^:no-doc http-post-bytes-detailed!
  "Posts raw `Buffer`/`Uint8Array` or UTF-8 string `body` to `url-str` over HTTP/HTTPS,
   invoking `(cb {:status int-or-nil :body str-or-nil :error str-or-nil})`."
  [url-str body headers timeout-ms cb]
  (let [settled? (make-io-cell false)
        active-tls-sock (make-io-cell nil)
        done! (fn [res]
                (when (cas! settled? false true)
                  (when-let [^js ts @active-tls-sock]
                    (reset! active-tls-sock nil)
                    (try (.destroy ts) (catch :default _ nil)))
                  (cb res)))]
    (try
      (let [https? (str/starts-with? (str/lower-case url-str) "https://")
            Buf (.-Buffer js/globalThis)
            body-buf (cond
                       (.isBuffer Buf body) body
                       (instance? js/Uint8Array body) (.from Buf (.-buffer body) (.-byteOffset body) (.-byteLength body))
                       :else (.from Buf (str body) "utf8"))
            url-obj (js/URL. url-str)
            target-host (.-hostname url-obj)
            target-port (int (or (not-empty (str (.-port url-obj))) (if https? 443 80)))
            proxy-str (when (and https?
                                 (not= target-host "127.0.0.1")
                                 (not= target-host "localhost"))
                        (resolve-proxy-url nil))
            hdrs (cond-> {"Content-Type" "application/octet-stream"
                          "Content-Length" (.-length body-buf)}
                   (map? headers) (merge headers))
            run-post! (fn [tls-sock]
                        (try
                          (let [client (if https? node-https node-http)
                                options #js {:protocol (.-protocol url-obj)
                                             :hostname target-host
                                             :port target-port
                                             :path (str (.-pathname url-obj) (.-search url-obj))
                                             :method "POST"
                                             :timeout (or timeout-ms 30000)
                                             :headers (clj->js hdrs)}
                                _ (when tls-sock
                                    (set! (.-agent options) (make-proxy-tls-agent tls-sock))
                                    (let [h (or (.-headers options) #js {})]
                                      (aset h "Connection" "keep-alive")
                                      (set! (.-headers options) h)))
                                req (.request client options
                                              (fn [res]
                                                (let [status (.-statusCode res)
                                                      chunks #js []
                                                      ended? (make-io-cell false)]
                                                  (.on res "data" (fn [c] (.push chunks c)))
                                                  (.on res "end" (fn []
                                                                   (reset! ended? true)
                                                                   (let [buf (.concat Buf chunks)]
                                                                     (done! {:status status
                                                                             :body (.toString buf "utf8")
                                                                             :error nil}))))
                                                  (.on res "aborted" (fn []
                                                                       (when-not @ended?
                                                                         (done! {:status status
                                                                                 :body nil
                                                                                 :error "response-aborted"}))))
                                                  (.on res "close" (fn []
                                                                     (when-not @ended?
                                                                       (done! {:status status
                                                                               :body nil
                                                                               :error "response-closed-early"}))))
                                                  (.on res "error" (fn [e]
                                                                     (done! {:status status
                                                                             :body nil
                                                                             :error (or (.-message e) (str e))}))))))]
                            (.on req "timeout" (fn []
                                                 (.destroy req)
                                                 (done! {:status nil :body nil :error "timeout"})))
                            (.on req "error" (fn [e]
                                               (done! {:status nil :body nil :error (or (.-message e) (str e))})))
                            ;; BIP-026 S6.3 (B11): Defensive .once socket ECONNRESET guard (no keep-alive listener leak)
                            (.once req "socket"
                                   (fn [sock]
                                     (when sock
                                       (.once sock "error"
                                              (fn [e]
                                                (done! {:status nil :body nil :error (or (.-message e) (str e))}))))))
                            (.write req body-buf)
                            (.end req))
                          (catch :default e
                            (done! {:status nil :body nil :error (or (.-message e) (str e))}))))]
        (if proxy-str
          (open-https-proxy-tls-socket!
           proxy-str target-host target-port (or timeout-ms 30000)
           (fn [tls-sock err]
             (if tls-sock
               (if @settled?
                 (try (.destroy tls-sock) (catch :default _ nil))
                 (do
                   (reset! active-tls-sock tls-sock)
                   (run-post! tls-sock)))
               (done! {:status nil :body nil :error (or err "proxy-connect-failed")}))))
          (run-post! nil)))
      (catch :default e
        (done! {:status nil :body nil :error (or (.-message e) (str e))})))))

(defn- read-json-str
  [s]
  (try
    (js->clj (js/JSON.parse s) :keywordize-keys true)
    (catch :default _ nil)))

;; -----------------------------------------------------------------------------
;; HTTP Gateway Relay Client Helpers (/relay/v1/*)
;; -----------------------------------------------------------------------------

(defn submit-relay-envelope!
  "Submits an envelope (hex string, bytes, or map) to HTTP relay at `relay-url`."
  ([relay-url envelope] (submit-relay-envelope! relay-url envelope nil nil))
  ([relay-url envelope arg]
   (if (fn? arg)
     (submit-relay-envelope! relay-url envelope nil arg)
     (submit-relay-envelope! relay-url envelope arg nil)))
  ([relay-url envelope opts cb]
   (let [promise-fn
         (fn [resolve _]
           (let [url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/send")
                 env-hex (cond
                           (fressian/bytes? envelope) (fressian/bytes->hex envelope)
                           (string? envelope) envelope
                           (map? envelope) (try (fressian/bytes->hex (fressian/encode-canonical envelope)) (catch :default _ nil))
                           :else (str envelope))
                 body-str (js/JSON.stringify #js {:envelope_hex env-hex})
                 done (fn [res-str]
                        (let [parsed (when res-str (read-json-str res-str))
                              res (or parsed {:ok false :error "network-or-timeout"})]
                          (if cb (cb res) (resolve res))))]
             (http-post-json! url body-str (or (:timeout-ms opts) 5000) done)))]
     (if (fn? cb)
       (do (promise-fn nil nil) nil)
       (js/Promise. promise-fn)))))

(defn- record-node-poll-auth-v1-fallback!
  [state-atom path]
  (when state-atom
    (swap! state-atom core-infra/bump-diagnostic-counter :poll-auth-v1-n1-fallback))
  (emit-stderr-diagnose! {:reason :poll-auth-v1-n1-fallback
                          :path (str (or path ""))}))

(defn poll-relay-envelopes!
  "Polls HTTP relay at `relay-url` for envelopes addressed to `pubkey`.
   Wave 11A: Signs epoch-bound `poll-v2` (`X-Bitecho-Poll-Epoch`) when synced `:poll-epoch > 0`
   (strictly omitted when unsynced/nil/0), with single-shot narrow N-1 v1 retry & Rule 5 counter."
  ([relay-url pubkey privkey] (poll-relay-envelopes! relay-url pubkey privkey nil nil))
  ([relay-url pubkey privkey arg]
   (if (fn? arg)
     (poll-relay-envelopes! relay-url pubkey privkey nil arg)
     (poll-relay-envelopes! relay-url pubkey privkey arg nil)))
  ([relay-url pubkey privkey opts cb]
   (let [promise-fn
         (fn [resolve _]
           (let [pk-hex (if (fressian/bytes? pubkey) (fressian/bytes->hex pubkey) (str pubkey))
                 since-seq (long (or (:since-seq opts) (:seq-gte opts) 0))
                 bseq (long (or (:since-broadcast-seq opts) 0))
                 sub-param (when-let [s (:subnets opts)]
                             (if (coll? s) (str/join "," s) (str s)))
                 params (cond-> {"pubkey" pk-hex
                                 "since_seq" (str since-seq)}
                          (:since-broadcast-seq opts) (assoc "since_broadcast_seq" (str (:since-broadcast-seq opts)))
                          (:limit opts) (assoc "limit" (str (:limit opts)))
                          (:timeout-ms opts) (assoc "timeout_ms" (str (:timeout-ms opts)))
                          sub-param (assoc "subnets" sub-param))
                 q-str (str/join "&" (map (fn [[k v]] (str (js/encodeURIComponent (name k)) "=" (js/encodeURIComponent (str v)))) params))
                 base-url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/poll")
                 url (str base-url "?" q-str)
                 sa (:state-atom opts)
                 poll-ep (or (:poll-epoch opts) (:poll_epoch opts)
                             (when sa (let [st @sa
                                            ep (long (or (get-in st [:account :finalized-epoch]) (:finalized-epoch st) (:epoch st) 0))]
                                        (when (pos? ep) ep))))
                 done (fn [res]
                        (if cb (cb res) (resolve res)))
                 run-once!
                 (fn [force-v1? on-res]
                   (let [now-ms (.now js/Date)
                         nonce (if (and (not force-v1?) (:nonce opts))
                                 (:nonce opts)
                                 (fressian/bytes->hex (crypto/random-bytes 16)))
                         auth (relay/build-poll-auth-fields
                               privkey
                               (cond-> {:pubkey pk-hex
                                        :since-seq since-seq
                                        :timestamp-ms now-ms
                                        :nonce nonce
                                        :force-v1? (boolean force-v1?)}
                                 poll-ep (assoc :poll-epoch poll-ep)))
                         ep-used (:poll-epoch auth)
                         headers (cond-> {"X-Bitecho-Pubkey" pk-hex
                                          "X-Bitecho-Since-Seq" (str since-seq)
                                          "X-Bitecho-Since-Broadcast-Seq" (str bseq)
                                          "X-Bitecho-Timestamp-Ms" (str now-ms)
                                          "X-Bitecho-Nonce" nonce
                                          "X-Bitecho-Signature" (:sig auth)}
                                   ep-used (assoc "X-Bitecho-Poll-Epoch" (str ep-used))
                                   (:timeout-ms opts) (assoc "X-Bitecho-Wait-Ms" (str (:timeout-ms opts)))
                                   sub-param (assoc "X-Bitecho-Subnets" sub-param))]
                     (http-get-json! url headers (+ (or (:timeout-ms opts) 0) 5000)
                                     (fn [res] (on-res res ep-used)))))]
             (run-once!
              false
              (fn [res ep-used]
                (if (and ep-used
                         (map? res)
                         (false? (or (:ok res) (get res "ok")))
                         (relay/should-fallback-poll-auth-v1?
                          {:status (or (:status res) (get res "status"))
                           :error (or (:error res) (get res "error"))
                           :reason (or (:reason res) (get res "reason"))
                           :auth-v2? (boolean (or (:auth_v2 res) (get res "auth_v2")))}))
                  (do
                    (record-node-poll-auth-v1-fallback! sa "/relay/v1/poll")
                    (run-once! true (fn [res2 _] (done res2))))
                  (done res))))))]
     (if (fn? cb)
       (do (promise-fn nil nil) nil)
       (js/Promise. promise-fn)))))

(defn ack-relay-envelopes!
  "Acknowledges envelopes processed up to `up-to-seq` at `relay-url`.
   Wave 11A: Signs epoch-bound `poll-v2` (`poll_epoch` / `X-Bitecho-Poll-Epoch`) when synced
   `:poll-epoch > 0` (strictly omitted when unsynced/nil/0), with single-shot narrow N-1 v1 retry."
  ([relay-url pubkey privkey up-to-seq] (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil nil))
  ([relay-url pubkey privkey up-to-seq arg]
   (if (fn? arg)
     (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil arg)
     (ack-relay-envelopes! relay-url pubkey privkey up-to-seq arg nil)))
  ([relay-url pubkey privkey up-to-seq opts cb]
   (let [promise-fn
         (fn [resolve _]
           (let [pk-hex (if (fressian/bytes? pubkey) (fressian/bytes->hex pubkey) (str pubkey))
                 ack-seq (long (or up-to-seq 0))
                 ack-bseq (or (:ack-broadcast-seq opts) (:ack_broadcast_seq opts))
                 url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/ack")
                 sa (:state-atom opts)
                 poll-ep (or (:poll-epoch opts) (:poll_epoch opts)
                             (when sa (let [st @sa
                                            ep (long (or (get-in st [:account :finalized-epoch]) (:finalized-epoch st) (:epoch st) 0))]
                                        (when (pos? ep) ep))))
                 done (fn [res]
                        (if cb (cb res) (resolve res)))
                 run-once!
                 (fn [force-v1? on-res]
                   (let [now-ms (.now js/Date)
                         nonce (if (and (not force-v1?) (:nonce opts))
                                 (:nonce opts)
                                 (fressian/bytes->hex (crypto/random-bytes 16)))
                         auth (relay/build-poll-auth-fields
                               privkey
                               (cond-> {:pubkey pk-hex
                                        :since-seq ack-seq
                                        :timestamp-ms now-ms
                                        :nonce nonce
                                        :force-v1? (boolean force-v1?)}
                                 poll-ep (assoc :poll-epoch poll-ep)))
                         ep-used (:poll-epoch auth)
                         sig (:sig auth)
                         payload-map (cond-> {"pubkey" pk-hex
                                              "sig" sig
                                              "signature" sig
                                              "ts" now-ms
                                              "timestamp_ms" now-ms
                                              "nonce" nonce
                                              "ack_seq" ack-seq
                                              "up_to_seq" ack-seq}
                                       ep-used (assoc "poll_epoch" ep-used)
                                       ack-bseq (assoc "ack_broadcast_seq" (long ack-bseq)
                                                       "ack-broadcast-seq" (long ack-bseq)))
                         payload (js/JSON.stringify (clj->js payload-map))
                         headers (cond-> {"X-Bitecho-Pubkey" pk-hex
                                          "X-Bitecho-Ack-Seq" (str ack-seq)
                                          "X-Bitecho-Timestamp-Ms" (str now-ms)
                                          "X-Bitecho-Nonce" nonce
                                          "X-Bitecho-Signature" sig}
                                   ep-used (assoc "X-Bitecho-Poll-Epoch" (str ep-used))
                                   ack-bseq (assoc "X-Bitecho-Ack-Broadcast-Seq" (str ack-bseq)))]
                     (http-post-json!
                      url payload headers (or (:timeout-ms opts) 5000)
                      (fn [res-str]
                        (let [parsed (when res-str (read-json-str res-str))
                              res (or parsed {:ok false :error "network-or-timeout"})]
                          (on-res res ep-used))))))]
             (run-once!
              false
              (fn [res ep-used]
                (if (and ep-used
                         (map? res)
                         (false? (or (:ok res) (get res "ok")))
                         (relay/should-fallback-poll-auth-v1?
                          {:status (or (:status res) (get res "status"))
                           :error (or (:error res) (get res "error"))
                           :reason (or (:reason res) (get res "reason"))
                           :auth-v2? (boolean (or (:auth_v2 res) (get res "auth_v2")))}))
                  (do
                    (record-node-poll-auth-v1-fallback! sa "/relay/v1/ack")
                    (run-once! true (fn [res2 _] (done res2))))
                  (done res))))))]
     (if (fn? cb)
       (do (promise-fn nil nil) nil)
       (js/Promise. promise-fn)))))

(defn fetch-relay-chain-state!
  "Fetches chain-state and bootstrap info from `relay-url`."
  ([relay-url] (fetch-relay-chain-state! relay-url nil nil))
  ([relay-url arg]
   (if (fn? arg)
     (fetch-relay-chain-state! relay-url nil arg)
     (fetch-relay-chain-state! relay-url arg nil)))
  ([relay-url opts cb]
   (let [promise-fn
         (fn [resolve _]
           (let [base-url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/chain-state")
                 q-parts (cond-> []
                           (:pubkey opts) (conj (str "pubkey=" (js/encodeURIComponent (str (:pubkey opts)))))
                           (:nonce opts) (conj (str "nonce=" (js/encodeURIComponent (str (:nonce opts))))))
                 url (if (seq q-parts) (str base-url "?" (str/join "&" q-parts)) base-url)
                 done (fn [res]
                        (if cb (cb res) (resolve res)))]
             (http-get-json! url (or (:timeout-ms opts) 12000) done)))]
     (if (fn? cb)
       (do (promise-fn nil nil) nil)
       (js/Promise. promise-fn)))))

(defn- bootstrap-load-opts
  "Builds options map for `load-bootstrap-descriptor!` from CLI `opts`,
   preserving `:require-pqc-identity?` and forwarding `--trusted-directory-pubkeys`
   as `:expected-authority-pubkey` when explicitly supplied."
  [opts]
  (let [tdp (:trusted-directory-pubkeys opts)
        m (cond-> {}
            (contains? opts :require-pqc-identity?)
            (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
            (seq tdp)
            (assoc :expected-authority-pubkey (set tdp)))]
    (when (seq m) m)))

(defn load-bootstrap-descriptor!
  "Loads and verifies a bootstrap descriptor from a local file or HTTP/HTTPS URL,
   invoking `(cb {:ok? true :descriptor desc})` or `(cb {:ok? false :error ...})`."
  [source-or-url opts cb]
  (let [finish-parse (fn [content remote-url?]
                       (try
                         (let [desc (parse-bootstrap-descriptor content)
                               expected-pk (:expected-authority-pubkey opts)
                               verify-sig? (:verify-signature? opts)
                               current-epoch (:current-epoch opts)
                               req-pqc-id? (boolean (:require-pqc-identity? opts))
                               must-verify? (or (true? verify-sig?)
                                                (true? req-pqc-id?)
                                                (some? expected-pk)
                                                (and (not (false? verify-sig?))
                                                     (or remote-url? (some? (:signature desc)) (map? (:principal-proof desc)))))]
                           (when must-verify?
                             (let [auth-pk (or expected-pk
                                               config/default-devnet-bootstrap-authorities)
                                   v-res (hub-fed/verify-bootstrap-descriptor
                                          auth-pk desc current-epoch
                                          (cond-> {}
                                            (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? req-pqc-id?)))]
                               (when-not (:ok? v-res)
                                 (throw (ex-info (str "Bootstrap descriptor verification failed: " (:error v-res))
                                                 {:type :UntrustedBootstrapDescriptor :error (:error v-res)})))))
                           (cb {:ok? true :descriptor desc}))
                         (catch :default e
                           (cb {:ok? false :error (or (ex-message e) "invalid-bootstrap-descriptor")}))))]
    (cond
      (map? source-or-url)
      (finish-parse source-or-url false)

      (and (string? source-or-url) (re-matches #"^https?://.*" source-or-url))
      (http-get-string! source-or-url 4000
                        (fn [body]
                          (if (and body (not (str/blank? body)))
                            (finish-parse body true)
                            (if (.existsSync node-fs "devnet/bootstrap.txt")
                              (finish-parse (.readFileSync node-fs "devnet/bootstrap.txt" "utf8") true)
                              (cb {:ok? false :error "descriptor-load-failed"})))))

      :else
      (if (.existsSync node-fs (str source-or-url))
        (finish-parse (.readFileSync node-fs (str source-or-url) "utf8") false)
        (cb {:ok? false :error "descriptor-file-not-found"})))))

;; =============================================================================
;; 2. Argument Parsing (`parse-light-node-args` & `build-one-shot-cmd-map`)
;; =============================================================================

(defn strip-sensitive-keys
  "Pure helper delegating to `bitecho.light-node.core/strip-sensitive-keys` (`M2a-1`)."
  [state]
  (hub-pers/strip-sensitive-keys state))

(defn- parse-json-safe
  [s]
  (cond
    (map? s) s
    (nil? s) nil
    :else
    (try
      (js->clj (js/JSON.parse s))
      (catch :default _ nil))))

(defn build-one-shot-cmd-map
  "Constructs a JSON command map from parsed CLI arguments via shared `bitecho.light-node.args`."
  [verb args]
  (light-args/build-one-shot-cmd-map
   verb args
   {:parse-json parse-json-safe
    :file-exists? #(.existsSync node-fs %)
    :read-utf8! #(try (.readFileSync node-fs % "utf8") (catch :default _ nil))
    :read-hex! #(try (.toString (.readFileSync node-fs %) "hex") (catch :default _ nil))}))

(defn resolve-proxy-url
  "Pure helper resolving proxy URL via shared `bitecho.light-node.args`."
  ([explicit-proxy]
   (resolve-proxy-url explicit-proxy #(aget (.-env js/process) %)))
  ([explicit-proxy getenv-fn]
   (light-args/resolve-proxy-url explicit-proxy getenv-fn)))

(defn resolve-relay-url
  "Pure helper resolving relay URL via shared `bitecho.light-node.args`."
  ([explicit-relay]
   (resolve-relay-url explicit-relay #(aget (.-env js/process) %)))
  ([explicit-relay getenv-fn]
   (light-args/resolve-relay-url explicit-relay getenv-fn)))

(defn parse-light-node-args
  "Parses light-node command line arguments via shared `bitecho.light-node.args`."
  ([args]
   (parse-light-node-args args #(aget (.-env js/process) %)))
  ([args getenv-fn]
   (light-args/parse-light-node-args
    args
    {:getenv getenv-fn
     :default-state-dir (.join node-path (.homedir node-os) ".bitecho" "light-node")
     :build-cmd-map-fn build-one-shot-cmd-map
     :default-verb "status"})))

;; =============================================================================
;; 3. Atomic `state.fressian` & `node-identity.edn` Persistence (`0600`)
;; =============================================================================

(def ^:private light-state-writers-atom (cursor process-runtime-atom [:writers]))

(def ^{:doc "BIP-025 §5.3 / BIP-039 Wave A: Cursor into single-authority process-runtime-atom for Node.js light-node storage, cache index, and latency ring buffers."}
  light-runtime-telemetry-atom
  (cursor process-runtime-atom [:telemetry :runtime]))

(defn- start-light-event-loop-lag-sampler!
  "BIP-025 §5.3: Starts a lightweight 1s `.unref()`'d event-loop lag probe for light-node `serve`."
  [warn-ms]
  (when-not (:loop-sampler-started? @light-runtime-telemetry-atom)
    (swap! light-runtime-telemetry-atom assoc :loop-sampler-started? true)
    (let [expected-atom (make-io-cell (+ (.now js/Date) 1000))
          thr (long (or warn-ms (:event-loop-lag-ms status-core/default-latency-thresholds)))
          iv (js/setInterval
              (fn []
                (let [now (.now js/Date)
                      lag (max 0 (- now @expected-atom))]
                  (reset! expected-atom (+ now 1000))
                  (let [[next-ring effs] (status-core/record-latency-sample
                                          (:event-loop-lag-ms @light-runtime-telemetry-atom)
                                          lag
                                          {:max-samples status-core/default-latency-ring-max
                                           :warn-ms thr
                                           :diag-reason :event-loop-lag-high})]
                    (swap! light-runtime-telemetry-atom
                           (fn [m]
                             (cond-> (assoc m :event-loop-lag-ms next-ring)
                               (seq effs) (update-in [:diagnostics :event-loop-lag-high] (fnil inc 0))))))))
              1000)]
      (when (.-unref iv) (.unref iv)))))

(defonce ^:private light-snapshot-scratch-writer
  (fressian/make-reusable-writer 65536))

(def ^:private light-snapshot-scratch-guard-atom
  (cursor process-runtime-atom [:telemetry :scratch-guard]))

(defn- sample-tls-http-static-ab-bytes!
  "BIP-033 M1: Measures live deduplicated ArrayBuffer bytes referenced by Node.js HTTP/HTTPS
   globalAgent active & idle TLS sockets and writes `:tls-http-static-ab-bytes` into
   `light-runtime-telemetry-atom`."
  [seen-abs]
  (let [collect-agent (fn [^js agent]
                        (when agent
                          (let [out (transient [])]
                            (doseq [k ["sockets" "freeSockets"]]
                              (when-let [m (gobj/get agent k)]
                                (doseq [host-key (js/Object.keys m)]
                                  (when-let [arr (gobj/get m host-key)]
                                    (dotimes [i (.-length arr)]
                                      (conj! out (aget arr i)))))))
                            (persistent! out))))
        tls-roots (try
                    (into (vec (collect-agent (.-globalAgent node-https)))
                          (collect-agent (.-globalAgent node-http)))
                    (catch :default _ []))
        measured (long (measure-light-ab-bytes-dedup seen-abs tls-roots))]
    (swap! light-runtime-telemetry-atom assoc :tls-http-static-ab-bytes measured)
    measured))

(defn- monotonic-now-ns
  "Returns a monotonic high-resolution timestamp in nanoseconds via `process.hrtime.bigint()`,
   or `nil` if unavailable."
  []
  (try
    (.bigint (.-hrtime js/process))
    (catch :default _ nil)))

(defn- monotonic-elapsed-ms
  "Computes elapsed whole milliseconds since `t0-ns` using monotonic `process.hrtime.bigint()`,
   clamping negative deltas to `0` (BIP-033 Item 9 / Gate 4)."
  [t0-ns]
  (if (some? t0-ns)
    (try
      (let [t1-ns (.bigint (.-hrtime js/process))
            delta-ms (js/Number (js* "(~{} - ~{}) / 1000000n" t1-ns t0-ns))]
        (max 0 (long delta-ms)))
      (catch :default _ 0))
    0))

(defn record-ctl-latency!
  "BIP-025 §5.3 (F3): Records a `/ctl` HTTP request latency sample in `light-runtime-telemetry-atom`
   and emits a counted `:ctl-latency-high` diagnostic when exceeding threshold."
  ([elapsed-ms] (record-ctl-latency! elapsed-ms nil))
  ([elapsed-ms state-atom]
   (let [ms (max 0 (long (or elapsed-ms 0)))
         warn-ms (long (or (get-in @light-runtime-telemetry-atom [:warn-thresholds :ctl-ms])
                           (:ctl-ms status-core/default-latency-thresholds)))
         [next-ring effs] (status-core/record-latency-sample
                           (:ctl-ms @light-runtime-telemetry-atom)
                           ms
                           {:max-samples status-core/default-latency-ring-max
                            :warn-ms warn-ms
                            :diag-reason :ctl-latency-high})]
     (swap! light-runtime-telemetry-atom
            (fn [m]
              (cond-> (assoc m :ctl-ms next-ring)
                (seq effs) (update-in [:diagnostics :ctl-latency-high] (fnil inc 0)))))
     (when (and state-atom (seq effs))
       (swap! state-atom update-in [:diagnostics :ctl-latency-high] (fnil inc 0)))
     effs)))

(defn sample-light-os-fd-telemetry
  "Samples current process open FD count (`/proc/self/fd`) and soft NOFILE limit
   (`/proc/self/limits`) on Linux, returning `{:open_fds n :fd_limit_soft m :fd_utilization_pct pct}`
   or `nil` when unavailable (e.g. non-Linux hosts)."
  []
  (let [open-fds (try
                   (alength (.readdirSync node-fs "/proc/self/fd"))
                   (catch :default _ nil))
        limits-txt (try
                     (.readFileSync node-fs "/proc/self/limits" "utf8")
                     (catch :default _ nil))
        fd-limit-soft (:soft (status-core/parse-proc-self-limits-nofile limits-txt))
        fd-util (status-core/compute-fd-utilization-pct open-fds fd-limit-soft)]
    (when (or (number? open-fds) (number? fd-limit-soft))
      {:open_fds open-fds
       :fd_limit_soft fd-limit-soft
       :fd_utilization_pct fd-util})))

(defn check-light-fd-pressure!
  "Evaluates live process FD utilization via pure `status-core/evaluate-os-thresholds`.
   On rising-edge `>= 75%` pressure (latched until `< 60%`), increments `:diagnostics :fd-pressure-high`
   in `light-runtime-telemetry-atom` and `state-atom` (Rule 5) and emits a structured `fd-pressure-high`
   event to `event-out`. Pure inside `swap!` (CAS-retry safe)."
  [state-atom event-out]
  (when-let [os-fd (sample-light-os-fd-telemetry)]
    (let [next-m (swap! light-runtime-telemetry-atom
                        (fn [m]
                          (let [[t-st effs] (status-core/evaluate-os-thresholds
                                             (:os-threshold-state m)
                                             os-fd)
                                fp? (boolean (some #(= :fd-pressure-high (:reason %)) effs))]
                            (cond-> (assoc m
                                           :os-threshold-state t-st
                                           :last-fd-pressure-fire? fp?)
                              fp? (update-in [:diagnostics :fd-pressure-high] (fnil inc 0))))))]
      (when (:last-fd-pressure-fire? next-m)
        (when state-atom
          (swap! state-atom update-in [:diagnostics :fd-pressure-high] (fnil inc 0)))
        (when event-out
          (when-let [ev (status-core/build-fd-pressure-event os-fd)]
            (event-out ev))))
      os-fd)))

(def ^:private process-binary-sha256
  "BIP-059 Phase A Hygiene (Prism 145): Cached SHA-256 of the running Node.js bundle (`process.argv[1]`)
   computed once at first `ctl status` call (0 atoms, 0 per-request disk I/O)."
  (delay
    (try
      (let [entry (aget (.-argv js/process) 1)]
        (when (and (string? entry) (not (str/blank? entry)) (.existsSync node-fs entry))
          (.digest (.update (.createHash node-crypto "sha256") (.readFileSync node-fs entry)) "hex")))
      (catch :default _ nil))))

(defn build-light-runtime-ctx
  "BIP-025 §5.3 (F3) / BIP-026 S6.1 (B11) / BIP-028 Phase 4: Builds the live `:storage`,
   `:latency`, `:memory`, and `:off-heap-attribution` runtime-ctx map for
   `bitecho.status.core/render-status` (`bitecho.status/v1`)."
  ([] (build-light-runtime-ctx nil))
  ([live-state]
   (let [t @light-runtime-telemetry-atom
         idx (or (:cache-index t) (cache/init-cache-index))
         cs (cache/cache-storage-summary idx)
         state-dir (or (:state-dir t) ".")
         disk-idx-bytes (try
                          (let [idx-path (.join node-path (str state-dir) "cache" "index.fressian")]
                            (when (.existsSync node-fs idx-path)
                              (long (or (.-size (.statSync node-fs idx-path)) 0))))
                          (catch :default _ nil))
         host-free (try
                     (when (fn? (.-statfsSync node-fs))
                       (let [st (.statfsSync node-fs state-dir)]
                         (when st
                           (* (long (or (gobj/get st "bavail") (gobj/get st "bfree") 0))
                              (long (or (gobj/get st "bsize") 0))))))
                     (catch :default _ nil))
         seen-abs (js/Set.)
         st-ab-bytes (measure-light-ab-bytes-dedup seen-abs [live-state (:state-snapshot t)])
         dc-sess-ab-bytes (measure-light-ab-bytes-dedup seen-abs [(:p2p-conns t)])
         scratch-ab-bytes (long (fressian/writer-capacity-bytes light-snapshot-scratch-writer))
         tls-http-ab-bytes (sample-tls-http-static-ab-bytes! seen-abs)
         hot-cache-bytes (long (or (:total-bytes idx) (:cache-bytes cs) 0))
         app-buckets-sum (+ hot-cache-bytes st-ab-bytes dc-sess-ab-bytes scratch-ab-bytes tls-http-ab-bytes)
         gc-attr-mode (if (fn? (aget js/globalThis "gc")) "expose-gc" "no-expose-gc")
         ;; On first boot, run GC before measuring light-runtime-baseline-ab so boot garbage isn't baked in
         _ (when (nil? @light-runtime-baseline-ab-atom)
             (let [gc-fn (aget js/globalThis "gc")]
               (when (fn? gc-fn)
                 (try (gc-fn) (catch :default _ nil)))))
         read-mem (fn []
                    (try
                      (let [m (.memoryUsage js/process)]
                        {:rss-bytes (long (or (.-rss m) 0))
                         :heap-used-bytes (long (or (.-heapUsed m) 0))
                         :heap-total-bytes (long (or (.-heapTotal m) 0))
                         :external-bytes (long (or (.-external m) 0))
                         :array-buffers-bytes (long (or (.-arrayBuffers m) 0))})
                      (catch :default _ nil)))
         mem-raw0 (read-mem)
         runtime-base-ab (sample-light-runtime-baseline-ab-bytes
                          (:array-buffers-bytes mem-raw0)
                          app-buckets-sum)
         runtime-base-ab-eff0 (if mem-raw0
                                (min runtime-base-ab
                                     (max 0 (- (long (or (:array-buffers-bytes mem-raw0) 0)) app-buckets-sum)))
                                runtime-base-ab)
         live-attr-sum0 (+ app-buckets-sum runtime-base-ab-eff0)
         gc-anchor (maybe-refresh-light-post-gc-anchor! live-attr-sum0 (:array-buffers-bytes mem-raw0))
         mem-raw (or (read-mem) mem-raw0)
         runtime-base-ab (sample-light-runtime-baseline-ab-bytes
                          (:array-buffers-bytes mem-raw)
                          app-buckets-sum
                          (true? (:just-ran-gc? gc-anchor)))
         runtime-base-ab-eff (if mem-raw
                               (min runtime-base-ab
                                    (max 0 (- (long (or (:array-buffers-bytes mem-raw) 0)) app-buckets-sum)))
                               runtime-base-ab)
         live-attr-sum (+ app-buckets-sum runtime-base-ab-eff)
         pending-gc-ab (state-root/compute-v8-pending-gc-ab-bytes
                        (:array-buffers-bytes mem-raw)
                        live-attr-sum
                        gc-anchor)
         mem-acct (when mem-raw
                    (state-root/compute-memory-accounting
                     mem-raw
                     {:hot-blob-cache-bytes hot-cache-bytes
                      :snapshot-scratch-ab-bytes scratch-ab-bytes
                      :state-machine-ab-bytes st-ab-bytes
                      :datachannel-session-ab-bytes dc-sess-ab-bytes
                      :tls-http-static-ab-bytes tls-http-ab-bytes
                      :node-runtime-baseline-ab-bytes runtime-base-ab-eff
                      :v8-pending-gc-ab-bytes pending-gc-ab}))
         _ (when mem-acct
             (let [hyst (state-root/evaluate-attribution-gap-hysteresis
                         @light-attr-gap-hysteresis-high-atom
                         (:unattributed-ab-pct mem-acct))]
               (reset! light-attr-gap-hysteresis-high-atom (:high? hyst))
               (when (:emit-diag? hyst)
                 (swap! light-runtime-telemetry-atom
                        update-in [:diagnostics :offheap-attribution-gap-high] (fnil inc 0)))))
         heap-spaces (sample-light-heap-spaces)
         os-fd (sample-light-os-fd-telemetry)]
     (cond-> {:storage (cond-> (merge cs
                                      {:state-bytes (long (or (:state-bytes t) 0))
                                       :cache-bytes hot-cache-bytes
                                       :cache-index-bytes (long (or disk-idx-bytes (:cache-index-bytes t) (:cache-index-bytes cs) 0))
                                       :cache-entries (long (or (:cache-entries cs) (count (or (:entries idx) {}))))
                                       :cache-budget-bytes (long (or (:cache-budget-bytes t) cache/default-max-cache-bytes))
                                       :cache-evictions (long (or (get-in t [:diagnostics :cache-blob-evicted]) 0))
                                       :events-log-bytes (long (or (:events-log-bytes t) 0))
                                       :events-log-max-bytes (long (or (:events-log-max-bytes t) cli/default-max-events-log-bytes))})
                         (number? host-free) (assoc :host-free-disk-bytes (long host-free)))
              :latency {:state-save-ms (vec (or (:state-save-ms t) []))
                        :ctl-ms (vec (or (:ctl-ms t) []))
                        :event-loop-lag-ms (vec (or (:event-loop-lag-ms t) []))}}
       mem-raw
       (assoc :memory (cond-> {:rss_bytes (:rss-bytes mem-raw)
                               :heap_used_bytes (:heap-used-bytes mem-raw)
                               :heap_total_bytes (:heap-total-bytes mem-raw)
                               :external_bytes (:external-bytes mem-raw)
                               :array_buffers_bytes (:array-buffers-bytes mem-raw)}
                        (seq heap-spaces) (assoc :heap_spaces heap-spaces))
              :off-heap-attribution {:hot-blob-cache-bytes hot-cache-bytes
                                     :relay-queue-bytes 0
                                     :datachannel-queue-bytes 0
                                     :snapshot-scratch-ab-bytes scratch-ab-bytes
                                     :state-machine-ab-bytes st-ab-bytes
                                     :datachannel-session-ab-bytes dc-sess-ab-bytes
                                     :tls-http-static-ab-bytes tls-http-ab-bytes
                                     :gc-attribution-mode gc-attr-mode
                                     :node-runtime-baseline-ab-bytes (:node-runtime-baseline-ab-bytes mem-acct)
                                     :v8-pending-gc-ab-bytes (:v8-pending-gc-ab-bytes mem-acct)
                                     :attributed-array-buffers-bytes (:attributed-array-buffers-bytes mem-acct)
                                     :array-buffers-bytes (:array-buffers-bytes mem-raw)
                                     :external-bytes (:external-bytes mem-raw)
                                     :unattributed-array-buffers-bytes (:unattributed-array-buffers-bytes mem-acct)
                                     :unattributed-ab-pct (:unattributed-ab-pct mem-acct)
                                     :unattributed-rss-bytes-heuristic (:unattributed-rss-bytes-heuristic mem-acct)})
       os-fd
       (assoc :os (cond-> os-fd
                    (map? (get-in t [:os-threshold-state :active]))
                    (assoc :thresholds (get-in t [:os-threshold-state :active]))))
       (map? (:auto-update t))
       (assoc :auto-update (:auto-update t))
       @process-binary-sha256
       (assoc :binary-sha256 @process-binary-sha256)))))

(declare dispatch-light-writer-effects!)

(defn- dispatch-light-writer-effects!
  [path-key writer-atom effects]
  (doseq [eff effects]
    (when (= :write-snapshot (:effect eff))
      (let [gen (:generation eff)
            ep (:epoch eff)
            st-to-save (:payload eff)]
        (js/setImmediate
         (fn []
           (let [acq-res (state-root/swap-transition!
                          light-snapshot-scratch-guard-atom
                          (fn [g]
                            (let [[g' res _effs] (state-root/transition-scratch-buffer-guard
                                                  g {:type :acquire-scratch})]
                              [g' res])))
                 use-scratch? (boolean (:acquired? acq-res))
                 scratch-gen (:generation acq-res)
                 released? (make-io-cell false)
                 release-scratch! (fn []
                                    (when (and use-scratch? (cas! released? false true))
                                      (swap! light-snapshot-scratch-guard-atom
                                             (fn [g]
                                               (first (state-root/transition-scratch-buffer-guard
                                                       g {:type :release-scratch :generation scratch-gen}))))))]
             (try
               (let [t0-ns (monotonic-now-ns)
                     encoded (hub-pers/encode-light-state
                              (state-root/sanitize-state-root-for-persistence st-to-save)
                              (when use-scratch? {:reusable-writer light-snapshot-scratch-writer}))
                     encoded-len (fressian/count-bytes encoded)]
                 (-> (node-shell/atomic-write-file-async! path-key encoded 0600)
                     (.then (fn [_]
                              (release-scratch!)
                              (let [save-ms (monotonic-elapsed-ms t0-ns)
                                    warn-ms (long (or (get-in @light-runtime-telemetry-atom [:warn-thresholds :state-save-ms])
                                                      (:state-save-ms status-core/default-latency-thresholds)))
                                    [next-ring slow-effs] (status-core/record-latency-sample
                                                           (:state-save-ms @light-runtime-telemetry-atom)
                                                           save-ms
                                                           {:max-samples status-core/default-latency-ring-max
                                                            :warn-ms warn-ms
                                                            :diag-reason :state-save-slow})
                                    _ (swap! light-runtime-telemetry-atom
                                             (fn [m]
                                               (cond-> (assoc m :state-save-ms next-ring :state-bytes encoded-len)
                                                 (seq slow-effs) (update-in [:diagnostics :state-save-slow] (fnil inc 0)))))
                                    next-effs (state-root/swap-transition!
                                               writer-atom
                                               #(snap/transition-writer % {:type :write-succeeded :generation gen :epoch ep}))]
                                (dispatch-light-writer-effects! path-key writer-atom next-effs))))
                     (.catch (fn [e]
                               (release-scratch!)
                               (let [next-effs (state-root/swap-transition!
                                                writer-atom
                                                #(snap/transition-writer
                                                  %
                                                  {:type :write-failed
                                                   :generation gen
                                                   :epoch ep
                                                   :error (or (.-message e) (str e))}))]
                                 (dispatch-light-writer-effects! path-key writer-atom next-effs))))))
               (catch :default e
                 (release-scratch!)
                 (let [next-effs (state-root/swap-transition!
                                  writer-atom
                                  #(snap/transition-writer
                                    %
                                    {:type :write-failed
                                     :generation gen
                                     :epoch ep
                                     :error (or (.-message e) (str e))}))]
                   (dispatch-light-writer-effects! path-key writer-atom next-effs)))))))))))

(defn save-light-state-async!
  "Coalesces and offloads runtime `state.fressian` persistence via `bitecho.snapshot.core/transition-writer`
   and `fs.promises` so the Node.js event loop never blocks on disk I/O (BIP-014 / P-ASYNC-2).
   Refuses to overwrite legacy `state.fressian` when `:migration-deferred?` is true (BIP-025 F2)."
  [state-file state]
  (when (and (some? state-file) (not (str/blank? (str state-file))))
    (if (true? (:migration-deferred? state))
      (do
        (swap! light-runtime-telemetry-atom update-in [:diagnostics :state-save-deferred-pending-migration] (fnil inc 0))
        false)
      (let [path-key (str state-file)
            _ (when-not (contains? @light-state-writers-atom path-key)
                (swap! light-state-writers-atom assoc path-key (snap/init-writer-state {:node-id "light-node"})))
            writer-atom (cursor process-runtime-atom [:writers path-key])
            ep (long (or (:epoch state) 0))
            effs (state-root/swap-transition!
                  writer-atom
                  #(snap/transition-writer % {:type :request-write
                                              :epoch ep
                                              :payload state}))]
        (dispatch-light-writer-effects! path-key writer-atom effs)
        true))))

(defn save-light-state!
  "Persists sanitized light-node state via cross-platform Fressian (`state.fressian`)
   with atomic rename and `0600` permissions (`M2a-2`).
   Synchronous entry point reserved for one-shot CLI commands and graceful SIGTERM flush.
   Refuses to overwrite legacy `state.fressian` when `:migration-deferred?` is true (BIP-025 F2)."
  [state-file state]
  (when (and (some? state-file) (not (str/blank? (str state-file))))
    (if (true? (:migration-deferred? state))
      (do
        (swap! light-runtime-telemetry-atom update-in [:diagnostics :state-save-deferred-pending-migration] (fnil inc 0))
        false)
      (let [encoded (hub-pers/encode-light-state (state-root/sanitize-state-root-for-persistence state))]
        (node-shell/atomic-write-file! (str state-file) encoded 0600)
        true))))

(def ^:private light-state-barrier-chains-atom (cursor process-runtime-atom [:barrier-chains]))

(defn save-light-state-barrier!
  "BIP-021 §2.4: Non-blocking generation-ordered async write-barrier (`write-temp` + async `fh.sync()` + `rename`)
   serialized per `state-file` via `fs.promises` (NEVER blocking `.fsyncSync` on Node.js's event loop).
   Returns a Promise that resolves once state is durably flushed."
  [state-file state]
  (if-not (and (some? state-file) (not (str/blank? (str state-file))))
    (js/Promise.resolve false)
    (let [path-key (str state-file)
          encoded (hub-pers/encode-light-state (state-root/sanitize-state-root-for-persistence state))
          buf (if (.isBuffer js/Buffer encoded)
                encoded
                (.from js/Buffer (.-buffer encoded) (.-byteOffset encoded) (.-byteLength encoded)))
          ;; BIP-033 Item 1: reuse deterministic single-slot .barrier.tmp per state-file
          tmp-path (str path-key ".barrier.tmp")
          prev-p (or (get @light-state-barrier-chains-atom path-key) (js/Promise.resolve true))
          next-p (-> prev-p
                     (.catch (fn [_] nil))
                     (.then (fn [_]
                              (-> (.open node-fsp tmp-path "w" 0600)
                                  (.then (fn [fh]
                                           (-> (.writeFile fh buf)
                                               (.then (fn [_] (.sync fh)))
                                               (.then (fn [_] (.close fh))
                                                      (fn [err]
                                                        (-> (.close fh)
                                                            (.catch (fn [_] nil))
                                                            (.then (fn [_] (throw err)))))))))
                                  (.then (fn [_] (.rename node-fsp tmp-path path-key)))
                                  (.then (fn [_] true))
                                  (.catch (fn [err]
                                            (try (.unlink node-fsp tmp-path) (catch :default _ nil))
                                            (throw err)))))))]
      (swap! light-state-barrier-chains-atom assoc path-key next-p)
      next-p)))

(def ^:private last-load-diagnostics-atom (cursor process-runtime-atom [:telemetry :last-load-diagnostics]))

(defn- emit-stderr-diagnose!
  [d]
  (let [reason-str (if (keyword? (:reason d)) (name (:reason d)) (str (or (:reason d) "unknown")))
        payload (merge {"event" "diagnose" "reason" reason-str}
                       (when (:path d) {"path" (str (:path d))})
                       (when (:state-file d) {"state_file" (str (:state-file d))})
                       (when (:detail d) {"detail" (if (keyword? (:detail d)) (name (:detail d)) (str (:detail d)))})
                       (when (:hint d) {"hint" (str (:hint d))})
                       (when (some? (:migrated-count d)) {"migrated_count" (:migrated-count d)})
                       (when (some? (:deduplicated-count d)) {"deduplicated_count" (:deduplicated-count d)})
                       (when (some? (:reclaimed-bytes d)) {"reclaimed_bytes" (:reclaimed-bytes d)})
                       (when (some? (:spilled-tier2-count d)) {"spilled_tier2_count" (:spilled-tier2-count d)})
                       (when (some? (:corrupt-skipped-count d)) {"corrupt_skipped_count" (:corrupt-skipped-count d)}))]
    (.write (.-stderr js/process) (str (.stringify js/JSON (clj->js payload)) "\n"))))

(defn- apply-telemetry-cli-opts!
  "BIP-025 (V-RT2): Applies CLI cache/log budget flags to `light-runtime-telemetry-atom` at startup."
  [opts]
  (swap! light-runtime-telemetry-atom
         (fn [m]
           (cond-> m
             (some? (:max-cache-bytes opts)) (assoc :cache-budget-bytes (long (:max-cache-bytes opts)))
             (some? (:max-events-log-bytes opts)) (assoc :events-log-max-bytes (long (:max-events-log-bytes opts)))))))

(defn- apply-startup-identity-and-load-diagnostics!
  "Propagates live identity `:keystore-security-tier`, merges identity + corrupt-state-load
   diagnostics into `[:diagnostics]`, marks `:pending-corrupt-auto-restore? true` on corrupt
   `state.fressian` fallback (F3b), and emits structured JSON `:diagnose` lines on stderr."
  [state identity]
  (let [load-diags @last-load-diagnostics-atom
        _ (reset! last-load-diagnostics-atom [])
        corrupt-fallback? (boolean (some #(= :local-state-corrupt-fallback (:reason %)) load-diags))
        all-diags (into (vec (or (:diagnostics identity) [])) load-diags)
        tier (or (:keystore-security-tier identity) (:keystore-security-tier state) :legacy-file-0600)
        st-with-diags (reduce (fn [st d]
                                (if-let [r (:reason d)]
                                  (update-in st [:diagnostics r] (fnil inc 0))
                                  st))
                              (assoc state :keystore-security-tier tier)
                              all-diags)]
    (doseq [d all-diags]
      (emit-stderr-diagnose! d))
    (cond-> st-with-diags
      corrupt-fallback? (assoc :pending-corrupt-auto-restore? true))))

(defn- query-host-free-disk-bytes
  [dir-path]
  (try
    (when (fn? (.-statfsSync node-fs))
      (let [st (.statfsSync node-fs (str dir-path))]
        (when st
          (* (long (or (gobj/get st "bavail") (gobj/get st "bfree") 0))
             (long (or (gobj/get st "bsize") 0))))))
    (catch :default _ nil)))

(defn write-cache-blob!
  "BIP-025 §2.1: Atomically writes raw blob bytes to `<state-dir>/cache/blobs/<2>/<cid>` (`0600`).
   Skips rewrite if an identical verified blob already exists on disk."
  [state-dir cid bs]
  (when-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (.join node-path (str state-dir) "cache" "blobs" shard norm-cid)
          sz (fressian/count-bytes bs)]
      (if (and (.existsSync node-fs dest)
               (= (.-size (.statSync node-fs dest)) sz)
               (try
                 (= norm-cid (data/compute-cid (crypto/compact-u8 (.readFileSync node-fs dest))))
                 (catch :default _ false)))
        {:ok? true :cid norm-cid :skipped? true :path dest}
        (do
          (node-shell/atomic-write-file! (str dest) bs 0600)
          {:ok? true :cid norm-cid :skipped? false :path dest})))))

(defn save-cache-index!
  "BIP-025 §2.2 (Axiom A2): Atomically persists `<state-dir>/cache/index.fressian` (`0600`)."
  [state-dir cache-index]
  (let [idx-path (.join node-path (str state-dir) "cache" "index.fressian")
        encoded (fressian/encode-wire-uncompressed cache-index)]
    (node-shell/atomic-write-file! (str idx-path) encoded 0600)
    {:ok? true :bytes (fressian/count-bytes encoded) :path idx-path}))

(defn write-cache-blob-async!
  "BIP-025 §2.1 (F1/F4): Non-blocking async atomic write of raw blob bytes to
   `<state-dir>/cache/blobs/<2>/<cid>` (`0600`) via `fs.promises`."
  [state-dir cid bs]
  (if-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (.join node-path (str state-dir) "cache" "blobs" shard norm-cid)]
      (-> (node-shell/atomic-write-file-async! (str dest) bs 0600)
          (.then (fn [_] {:ok? true :cid norm-cid :path dest}))
          (.catch (fn [e]
                    (swap! light-runtime-telemetry-atom update-in [:diagnostics :cache-blob-write-failed] (fnil inc 0))
                    {:ok? false :cid norm-cid :error (or (.-message e) (str e))}))))
    (js/Promise.resolve {:ok? false :error "invalid-cid"})))

(defn save-cache-index-async!
  "BIP-025 §2.2 (F1/F4): Non-blocking async atomic persistence of `<state-dir>/cache/index.fressian`."
  [state-dir cache-index]
  (let [idx-path (.join node-path (str state-dir) "cache" "index.fressian")
        encoded (fressian/encode-wire-uncompressed cache-index)]
    (-> (node-shell/atomic-write-file-async! (str idx-path) encoded 0600)
        (.then (fn [_] {:ok? true :bytes (fressian/count-bytes encoded) :path idx-path}))
        (.catch (fn [e]
                  (swap! light-runtime-telemetry-atom update-in [:diagnostics :cache-index-write-failed] (fnil inc 0))
                  {:ok? false :error (or (.-message e) (str e))})))))

(defn delete-cache-blob-async!
  "BIP-025 §2.3 (F1/F4): Non-blocking async unlink of evicted blob `<state-dir>/cache/blobs/<2>/<cid>`."
  [state-dir cid]
  (if-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (.join node-path (str state-dir) "cache" "blobs" shard norm-cid)]
      (-> (.unlink node-fsp dest)
          (.then (fn [_] true))
          (.catch (fn [e]
                    (when (not= "ENOENT" (.-code e))
                      (swap! light-runtime-telemetry-atom update-in [:diagnostics :cache-blob-unlink-failed] (fnil inc 0)))
                    false))))
    (js/Promise.resolve false)))

(defn delete-cache-blob!
  "BIP-025 §2.3 (F1): Synchronous unlink helper (non-hot-path / deterministic tests)."
  [state-dir cid]
  (when-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (.join node-path (str state-dir) "cache" "blobs" shard norm-cid)]
      (try
        (when (.existsSync node-fs dest)
          (.unlinkSync node-fs dest)
          true)
        (catch :default _
          (swap! light-runtime-telemetry-atom update-in [:diagnostics :cache-blob-unlink-failed] (fnil inc 0))
          false)))))

(defn- apply-cache-effects*
  [state-file state cache-effects opts {:keys [put-blob! delete-blob! save-index! collect-promise!]}]
  (let [state-dir (.dirname node-path (str state-file))
        pinned (set (or (:pinned-cids state) #{}))
        active (core-record/collect-state-pinned-cids state (:external-pinned-cids opts))
        max-bytes (long (or (:max-cache-bytes opts)
                            (:cache-budget-bytes @light-runtime-telemetry-atom)
                            cache/default-max-cache-bytes))
        idx0 (or (:cache-index @light-runtime-telemetry-atom) (cache/init-cache-index))
        [idx1 st1]
        (reduce
         (fn [[idx st] eff]
           (case (:effect eff)
             :cache-put
             (let [cid (cache/normalize-cid (:cid eff))
                   blob (:blob eff)
                   bs (or (:blob/bytes blob) (:bytes eff))
                   sz (long (or (:size-bytes eff) (when bs (fressian/count-bytes bs)) 0))
                   mt (or (:media-type eff) (:blob/media-type blob) "application/octet-stream")]
               (if (and (string? cid) (some? bs))
                 (let [res (put-blob! state-dir cid bs)
                       _ (when collect-promise! (collect-promise! res))
                       tier (or (:tier eff) (cache/classify-tier cid pinned active))
                       idx' (cache/record-put idx {:cid cid
                                                   :size-bytes sz
                                                   :media-type mt
                                                   :tier tier})]
                   [idx' st])
                 [idx st]))

             (:cache-evict :cache-delete)
             (let [cid (:cid eff)]
               (if (string? cid)
                 (do
                   (delete-blob! state-dir cid)
                   (swap! light-runtime-telemetry-atom update-in [:diagnostics :cache-blob-evicted] (fnil inc 0))
                   [(cache/record-evict idx cid)
                    (update-in st [:diagnostics :cache-blob-evicted] (fnil inc 0))])
                 [idx st]))

             [idx st]))
         [idx0 state]
         cache-effects)
        ev-res (cache/plan-evictions idx1 {:max-cache-bytes max-bytes
                                           :pinned-cids pinned
                                           :active-pointer-cids active})
        index (:cache-index ev-res)
        effects (:effects ev-res)
        st2 (reduce
             (fn [st eff]
               (case (:effect eff)
                 (:cache-evict :cache-delete)
                 (let [cid (:cid eff)]
                   (when (string? cid)
                     (delete-blob! state-dir cid))
                   st)

                 :diagnose
                 (if-let [r (:reason eff)]
                   (do
                     (swap! light-runtime-telemetry-atom update-in [:diagnostics r] (fnil inc 0))
                     (update-in st [:diagnostics r] (fnil inc 0)))
                   st)

                 st))
             st1
             effects)]
    (swap! light-runtime-telemetry-atom assoc :cache-index index)
    (save-index! state-dir index)
    st2))

(defn execute-cache-effects!
  "BIP-025 §2.1-2.3 (F1/F8/F9): Strictly non-blocking async hot-path drainer for pure reducer
   `:cache-effects` (`:cache-put`, `:cache-evict`, `:cache-delete`).
   Writes blobs via `fs.promises`, runs GDSF eviction, unlinks evicted files asynchronously,
   and retains the inline hot copy until all async writes settle cleanly (F8) before pruning
   `state-atom` via `cache/prune-inline-hot-blobs`."
  ([state-file state cache-effects] (execute-cache-effects! state-file state cache-effects nil))
  ([state-file state cache-effects opts]
   (if (or (nil? state-file) (str/blank? (str state-file)) (empty? cache-effects))
     state
     (let [max-hot (long (or (:max-inline-hot-blobs opts) 0))
           state-atom (:state-atom opts)
           ps-arr #js []
           st2 (apply-cache-effects*
                state-file state cache-effects opts
                {:put-blob! write-cache-blob-async!
                 :delete-blob! delete-cache-blob-async!
                 :save-index! save-cache-index-async!
                 :collect-promise! #(.push ps-arr %)})]
       ;; BIP-025 F8: Retain inline hot copy until async blob writes settle cleanly.
       (if (and state-atom (pos? (.-length ps-arr)))
         (do
           (-> (.all js/Promise ps-arr)
               (.then (fn [results]
                        (when (every? #(true? (:ok? %)) (array-seq results))
                          (swap! state-atom cache/prune-inline-hot-blobs max-hot))))
               (.catch (fn [_]
                         (swap! light-runtime-telemetry-atom update-in [:diagnostics :cache-blob-write-failed] (fnil inc 0)))))
           st2)
         (cache/prune-inline-hot-blobs st2 max-hot))))))

(defn execute-cache-effects-sync!
  "BIP-025 §2.1-2.3 (F1/F9): Synchronous cache-effects drainer reserved exclusively for
   one-shot CLI invocations (`run-one-shot!`) and deterministic synchronous tests."
  ([state-file state cache-effects] (execute-cache-effects-sync! state-file state cache-effects nil))
  ([state-file state cache-effects opts]
   (if (or (nil? state-file) (str/blank? (str state-file)) (empty? cache-effects))
     state
     (let [st2 (apply-cache-effects*
                state-file state cache-effects opts
                {:put-blob! write-cache-blob!
                 :delete-blob! delete-cache-blob!
                 :save-index! (fn [sd idx] (try (save-cache-index! sd idx) (catch :default _ nil)))})]
       (cache/prune-inline-hot-blobs st2 (or (:max-inline-hot-blobs opts) 0))))))

(defn hydrate-cache-blob!
  "BIP-025 §2.1 (F1): Read-through Tier-2 cache hydration. Checks hot `:blobs` first,
   then loads `<state-dir>/cache/blobs/<2>/<cid>`, verifies SHA-256 CID, updates GDSF hit
   count via `cache/record-hit`, or emits counted `:cache-miss` diagnostic on miss."
  ([state-file state cid] (hydrate-cache-blob! state-file state cid nil))
  ([state-file state cid opts]
   (if-let [hot (get-in state [:blobs cid])]
     {:hit? true :source :memory :bytes hot :state state}
     (let [state-dir (when (and state-file (not (str/blank? (str state-file))))
                       (.dirname node-path (str state-file)))
           shard-pair (when (string? cid) (cache/cid-shard-relpath cid))
           dest (when (and state-dir shard-pair)
                  (.join node-path (str state-dir) "cache" "blobs" (first shard-pair) (second shard-pair)))]
       (if (and dest (.existsSync node-fs dest))
         (let [raw (try (crypto/compact-u8 (.readFileSync node-fs dest)) (catch :default _ nil))
               norm-cid (second shard-pair)
               valid? (and raw (= norm-cid (try (data/compute-cid raw) (catch :default _ nil))))]
           (if valid?
             (let [idx0 (or (:cache-index @light-runtime-telemetry-atom) (cache/init-cache-index))
                   idx1 (cache/record-hit idx0 norm-cid)]
               (swap! light-runtime-telemetry-atom
                      #(-> %
                           (assoc :cache-index idx1)
                           (update-in [:diagnostics :cache-hydrate] (fnil inc 0))))
               (if (true? (:sync? opts))
                 (try (save-cache-index! state-dir idx1) (catch :default _ nil))
                 (save-cache-index-async! state-dir idx1))
               {:hit? true
                :source :disk
                :bytes raw
                :state (update-in state [:diagnostics :cache-hydrate] (fnil inc 0))})
             (do
               (swap! light-runtime-telemetry-atom update-in [:diagnostics :cache-miss] (fnil inc 0))
               {:hit? false
                :reason :cache-miss
                :state (update-in state [:diagnostics :cache-miss] (fnil inc 0))})))
         (do
           (swap! light-runtime-telemetry-atom update-in [:diagnostics :cache-miss] (fnil inc 0))
           {:hit? false
            :reason :cache-miss
            :state (update-in state [:diagnostics :cache-miss] (fnil inc 0))}))))))

(defn maybe-hydrate-state-for-read!
  "BIP-025 F7 + BIP-035: Production read-through hydration wrapper for `storage-get` / `artifact-get`.
   If target/ancestor CIDs are absent from hot `:blobs`/`:storage-blobs`/`:artifact-blobs`, hydrates
   each missing CID from `<state-dir>/cache/blobs/<2>/<cid>`, updates GDSF hit counts,
   and ephemerally injects them into the returned transient state map (leaving `state-atom` pruned)."
  ([state-file state eff-verb cmd-map] (maybe-hydrate-state-for-read! state-file state eff-verb cmd-map nil))
  ([state-file state eff-verb cmd-map opts]
   (let [needed-cids (if state-file (cache/resolve-read-chain-cids state eff-verb cmd-map) [])]
     (if (seq needed-cids)
       (reduce (fn [cur-st target-cid]
                 (let [hyd (hydrate-cache-blob! state-file cur-st target-cid opts)]
                   (if (:hit? hyd)
                     (do
                       (when-let [sa (:state-atom opts)]
                         (swap! sa update-in [:diagnostics :cache-hydrate] (fnil inc 0)))
                       (cache/inject-hydrated-blob (:state hyd) target-cid (:bytes hyd)))
                     (do
                       (when-let [sa (:state-atom opts)]
                         (swap! sa update-in [:diagnostics :cache-miss] (fnil inc 0)))
                       (:state hyd)))))
               state
               needed-cids)
       state))))

(defn node-http-rpc-sender!
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b: Node.js HTTP sender for signed binary Fressian
   storage RPC envelopes to `POST /relay/v1/send`, decoding via shared
   `ln-shared/decode-http-rpc-response`."
  [relay-endpoint wire-bytes _rpc-req on-done]
  (let [body-buf (.from (.-Buffer js/globalThis) wire-bytes)]
    (http-post-bytes-detailed!
     relay-endpoint
     body-buf
     {"Content-Type" "application/octet-stream"}
     30000
     (fn [{:keys [status body error]}]
       (let [body-map (when (and (string? body) (not (str/blank? body)))
                        (try (js->clj (js/JSON.parse body)) (catch :default _ nil)))]
         (on-done (ln-shared/decode-http-rpc-response {:status status
                                                       :body-map body-map
                                                       :error error})))))))

(defn- node-synced-epoch
  "Returns positive synced consensus epoch from a light-node state map or atom, else nil."
  [state-or-atom]
  (when state-or-atom
    (let [st (if (satisfies? IDeref state-or-atom) @state-or-atom state-or-atom)
          ep (or (get-in st [:account :finalized-epoch]) (:finalized-epoch st) (:epoch st) 0)]
      (when (and (integer? ep) (pos? ep))
        (long ep)))))

(defn- node-read-auth-headers
  "Signs BIP A Wave 2 (U5) / Wave 10B `X-Bitecho-Read-Sig` headers when signing credentials
   are available. Emits v2 `X-Bitecho-Read-Epoch` when synced `epoch > 0` (unless `force-v1?`),
   else legacy v1."
  ([pubkey-hex privkey-or-provider method path subnet]
   (node-read-auth-headers pubkey-hex privkey-or-provider method path subnet nil false))
  ([pubkey-hex privkey-or-provider method path subnet epoch]
   (node-read-auth-headers pubkey-hex privkey-or-provider method path subnet epoch false))
  ([pubkey-hex privkey-or-provider method path subnet epoch force-v1?]
   (when (and (string? pubkey-hex) (not (str/blank? pubkey-hex)) (some? privkey-or-provider))
     (let [signer (cond
                    (fn? privkey-or-provider) privkey-or-provider
                    (instance? js/Uint8Array privkey-or-provider) privkey-or-provider
                    :else #(kp/sign privkey-or-provider %))
           ts (.now js/Date)
           nonce (str ts "-" (.toString (.randomBytes node-crypto 8) "hex"))]
       (try
         (core-infra/sign-http-read-auth
          signer pubkey-hex
          {:method method
           :path path
           :subnet subnet
           :timestamp-ms ts
           :epoch epoch
           :nonce nonce
           :force-v1? (boolean force-v1?)})
         (catch :default _ nil))))))

(defn- record-node-http-auth-v1-fallback!
  [state-atom kind path]
  (when state-atom
    (swap! state-atom core-infra/bump-diagnostic-counter :http-auth-v1-n1-fallback))
  (emit-stderr-diagnose! {:reason :http-auth-v1-n1-fallback
                          :kind (name kind)
                          :path (str (or path ""))}))

(defn- bytes->utf8-safe
  [bs]
  (when bs
    (try
      (.toString (.from (.-Buffer js/globalThis) bs) "utf8")
      (catch :default _ nil))))

(defn- node-http-get-bytes-signed!
  "Wave 10B-r2: Executes `http-get-bytes!` with v2 `X-Bitecho-Read-Epoch` when synced; if an N-1
   Wave 9 relay rejects with an exact legacy 403 signature (`should-fallback-http-auth-v1?`),
   records counted Rule 5 `:http-auth-v1-n1-fallback` and retries ONCE with legacy v1."
  [state-atom url proxy-url timeout-ms extra-opts {:keys [pk sk method path subnet]} cb]
  (let [m (or method "GET")
        ep (node-synced-epoch state-atom)
        has-creds? (and (string? pk) (not (str/blank? pk)) (some? sk))
        run-once!
        (fn [force-v1? on-res]
          (let [hdrs (when has-creds?
                       (node-read-auth-headers pk sk m path subnet ep force-v1?))
                merged-opts (cond-> (or extra-opts {})
                              (seq hdrs) (update :headers #(merge (or % {}) hdrs)))]
            (http-get-bytes! url proxy-url timeout-ms (when (seq merged-opts) merged-opts) on-res)))]
    (run-once!
     false
     (fn [res]
       (if (and has-creds? ep
                (not (:ok? res))
                (core-infra/should-fallback-http-auth-v1?
                 {:kind :read :status (:status res) :body-str (bytes->utf8-safe (:bytes res))}))
         (do
           (record-node-http-auth-v1-fallback! state-atom :read path)
           (run-once! true cb))
         (cb res))))))

(defn- node-http-get-string-signed!
  "Wave 10B-r2: UTF-8 string variant of `node-http-get-bytes-signed!` with single-shot N-1 v1 fallback."
  [state-atom url timeout-ms auth-ctx cb]
  (node-http-get-bytes-signed!
   state-atom url nil timeout-ms nil auth-ctx
   (fn [res]
     (if (and (:ok? res) (:bytes res))
       (cb (bytes->utf8-safe (:bytes res)))
       (cb nil)))))

(defn hydrate-artifact-get-async!
  "P0 Pointer-Layer Read-Through + BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b (Node.js):
   For `artifact-get`, checks local hot/disk cache first. On local miss with `relay-url`:
   1. When signing credentials are present in `opts`, prefers signed `:pointer-get` and
      `:blob-get-chunk` storage RPCs (wire-first with `/relay/v1/send` fallback).
   2. Falls back to legacy HTTP `GET <base>/artifact/v1/{pointer,blob}` during the shadow
      soak window. Always verifies pointer signatures and `data/compute-cid == cid` fail-closed."
  [state-file state-atom cmd-map relay-url opts cb]
  (let [base (when (and (string? relay-url) (not (str/blank? relay-url)))
               (or (relay/normalize-relay-base-url relay-url)
                   (str/replace (str/trim relay-url) #"/+$" "")))
        state-dir (when (and state-file (not (str/blank? (str state-file))))
                    (.dirname node-path (str state-file)))
        rpc-pk (or (:pubkey-hex opts) (:pubkey opts))
        rpc-sk (:privkey-bytes opts)
        has-rpc-creds? (and (string? rpc-pk) (not (str/blank? rpc-pk)) (some? rpc-sk))
        sync-plan (hub-storage/plan-artifact-get-pointer-sync @state-atom cmd-map (boolean base))
        local-only? (boolean (or (true? (get cmd-map "local_only"))
                                 (true? (get cmd-map "local-only"))
                                 (true? (:local-only cmd-map))
                                 (true? (:local-only? cmd-map))))
        raw-cid (or (get cmd-map "cid") (:cid cmd-map))
        explicit-cid (when (and (string? raw-cid) (not (str/blank? raw-cid)))
                       (str/lower-case (str/trim raw-cid)))
        req-path (or (get cmd-map "path") (:path cmd-map))
        norm-path (when (and (string? req-path) (not (str/blank? (str req-path))))
                    (str/replace (str/trim (str req-path)) #"^/+" ""))
        req-sub (or (get cmd-map "subnet_id") (get cmd-map "subnet-id")
                    (:subnet-id cmd-map) (:subnet-id @state-atom) config/default-network-uri)
        cached-ptr-cid (when (and (nil? explicit-cid) norm-path)
                         (get-in @state-atom [:artifact-pointers [(str req-sub) norm-path] :pointer/target]))
        local-cid (cache/resolve-read-target-cid @state-atom "artifact-get" cmd-map)
        fallback-cid (or local-cid cached-ptr-cid)
        hot-blob? (boolean (and fallback-cid
                                (or (get-in @state-atom [:artifact-blobs fallback-cid])
                                    (get-in @state-atom [:blobs fallback-cid]))))
        fetch-blob!
        (fn [target-cid sync-mark?]
          (if-not (and target-cid (string? target-cid) (not (str/blank? target-cid)))
            (cb @state-atom)
            (let [done-cb (if sync-mark?
                            (fn [st]
                              (if (or (get-in st [:artifact-blobs target-cid])
                                      (get-in st [:blobs target-cid]))
                                (cb (vary-meta st assoc :bitecho/sync-completed? true))
                                (cb st)))
                            cb)
                  sub-for-auth (or (get cmd-map "subnet_id") (:subnet-id cmd-map) (:subnet-id @state-atom))
                  fetch-remote-bytes!
                  (fn [req-cid on-bytes]
                    (let [legacy-get!
                          (fn []
                            (let [blob-path (str "/artifact/v1/blob/" req-cid)]
                              (node-http-get-bytes-signed!
                               state-atom
                               (str base blob-path (when (and sub-for-auth (not (str/blank? (str sub-for-auth))))
                                                     (str "?subnet=" (js/encodeURIComponent (str sub-for-auth)))))
                               nil 15000 nil
                               (when has-rpc-creds?
                                 {:pk rpc-pk :sk rpc-sk :method "GET" :path blob-path :subnet sub-for-auth})
                               (fn [res]
                                 (if (:ok? res)
                                   (on-bytes {:ok? true :bytes (:bytes res)})
                                   (on-bytes {:ok? false :error (or (:error res) :blob-fetch-failed)}))))))]
                      (if has-rpc-creds?
                        (ln-shared/storage-rpc-get-blob!
                         state-atom
                         {:cid req-cid
                          :subnet sub-for-auth
                          :voucher (or (get cmd-map "voucher") (:voucher cmd-map))
                          :spend-dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))}
                         {:pubkey-hex rpc-pk
                          :privkey-bytes rpc-sk
                          :relay-url base
                          :relay-only? true
                          :wire-available? false}
                         {:send-http-rpc! node-http-rpc-sender!}
                         (fn [rpc-res]
                           (if (:ok? rpc-res)
                             (on-bytes rpc-res)
                             (legacy-get!))))
                        (legacy-get!))))
                  maybe-hydrate-manifest!
                  (fn [st-with-blob raw-blob-bytes]
                    (let [u8 (when raw-blob-bytes
                               (try (crypto/compact-u8 raw-blob-bytes) (catch :default _ nil)))
                          mval (when u8 (chunk-const/try-parse-chunk-manifest-bytes u8))]
                      (if-not mval
                        (done-cb st-with-blob)
                        (let [total-sha (get-in mval [:manifest "total_sha256"])
                              hot-a (or (get-in st-with-blob [:artifact-blobs total-sha])
                                        (get-in st-with-blob [:blobs total-sha]))]
                          (if hot-a
                            (done-cb st-with-blob)
                            (let [hyd-a (if state-file
                                          (hydrate-cache-blob! state-file st-with-blob total-sha opts)
                                          {:hit? false :state st-with-blob})]
                              (if (:hit? hyd-a)
                                (done-cb (cache/inject-hydrated-blob (:state hyd-a) total-sha (:bytes hyd-a)))
                                (if-not base
                                  (done-cb st-with-blob)
                                  (ln-shared/storage-rpc-reassemble-chunk-manifest!
                                   state-atom
                                   mval
                                   {:subnet sub-for-auth
                                    :voucher (or (get cmd-map "voucher") (:voucher cmd-map))
                                    :spend-dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))}
                                   {:pubkey-hex rpc-pk
                                    :privkey-bytes rpc-sk
                                    :relay-url base
                                    :relay-only? true
                                    :wire-available? false}
                                   {:fetch-chunk! fetch-remote-bytes!}
                                   (fn [rres]
                                     (if-not (:ok? rres)
                                       (done-cb st-with-blob)
                                       (let [assembled (crypto/compact-u8 (:bytes rres))]
                                         (when state-dir
                                           (try (write-cache-blob! state-dir total-sha assembled) (catch :default _ nil)))
                                         (done-cb (cache/inject-hydrated-blob st-with-blob total-sha assembled))))))))))))))
                  commit-blob! (fn [raw-bytes]
                                 (let [u8 (when raw-bytes
                                            (try (crypto/compact-u8 raw-bytes) (catch :default _ nil)))
                                       actual-cid (when u8
                                                    (try (data/compute-cid u8) (catch :default _ nil)))
                                       norm-target (str/lower-case (str/trim target-cid))]
                                   (if (not (and u8 actual-cid (= actual-cid norm-target)))
                                     (do
                                       (swap! state-atom update-in [:diagnostics :remote-blob-cid-mismatch] (fnil inc 0))
                                       (cb @state-atom))
                                     (do
                                       (when state-dir
                                         (try (write-cache-blob! state-dir target-cid u8) (catch :default _ nil)))
                                       (maybe-hydrate-manifest!
                                        (cache/inject-hydrated-blob @state-atom target-cid u8)
                                        u8)))))
                  hot (when sync-mark?
                        (or (get-in @state-atom [:artifact-blobs target-cid])
                            (get-in @state-atom [:blobs target-cid])))]
              (if hot
                (maybe-hydrate-manifest!
                 (cache/inject-hydrated-blob @state-atom target-cid hot)
                 (if (map? hot) (:blob/bytes hot) hot))
                (let [hyd (if state-file
                            (hydrate-cache-blob! state-file @state-atom target-cid opts)
                            {:hit? false :state @state-atom})]
                  (if (:hit? hyd)
                    (maybe-hydrate-manifest!
                     (cache/inject-hydrated-blob (:state hyd) target-cid (:bytes hyd))
                     (:bytes hyd))
                    (if (or (not base) local-only?)
                      (cb (:state hyd))
                      (fetch-remote-bytes!
                       target-cid
                       (fn [res]
                         (if (:ok? res)
                           (commit-blob! (:bytes res))
                           (cb @state-atom)))))))))))]
    (cond
      (and explicit-cid norm-path)
      (cb @state-atom)

      explicit-cid
      (if-let [hot (or (get-in @state-atom [:artifact-blobs explicit-cid])
                       (get-in @state-atom [:blobs explicit-cid]))]
        (cb (cache/inject-hydrated-blob @state-atom explicit-cid hot))
        (fetch-blob! explicit-cid false))

      (not (:sync-pointer? sync-plan))
      (if fallback-cid
        (if hot-blob? (cb @state-atom) (fetch-blob! fallback-cid false))
        (cb @state-atom))

      :else
      (let [on-sync-failed!
            (fn []
              (if (and (not (:fail-closed? sync-plan)) fallback-cid)
                (do
                  (swap! state-atom update-in [:diagnostics :artifact-get-pointer-sync-fallback] (fnil inc 0))
                  (fetch-blob! fallback-cid true))
                (if fallback-cid
                  (if hot-blob? (cb @state-atom) (fetch-blob! fallback-cid false))
                  (cb @state-atom))))
            apply-remote-pointer!
            (fn [raw-ptr on-invalid]
              (let [hb (volatile! nil)
                    _ (swap! state-atom
                             (fn [st]
                               (let [h (hub-storage/hydrate-fetched-artifact-pointer st req-sub norm-path raw-ptr)]
                                 (vreset! hb h)
                                 (:state h))))
                    hyd @hb]
                (cond
                  (:ok? hyd)
                  (fetch-blob! (:cid hyd) true)

                  (= :stale-remote-pointer (:error hyd))
                  (fetch-blob! fallback-cid true)

                  :else
                  (on-invalid))))
            legacy-ptr-get!
            (fn []
              (let [url (str base "/artifact/v1/pointer?subnet=" (js/encodeURIComponent (str req-sub))
                             "&path=" (js/encodeURIComponent norm-path))]
                (node-http-get-string-signed!
                 state-atom url 10000
                 (when has-rpc-creds?
                   {:pk rpc-pk :sk rpc-sk :method "GET" :path "/artifact/v1/pointer" :subnet (str req-sub)})
                 (fn [body]
                   (if-not (and (string? body) (not (str/blank? body)))
                     (on-sync-failed!)
                     (let [parsed (or (try (edn/read-string body) (catch :default _ nil))
                                      (try (js->clj (js/JSON.parse body)) (catch :default _ nil)))
                           raw-ptr (when (map? parsed) (or (:pointer parsed) (get parsed "pointer") parsed))]
                       (apply-remote-pointer! raw-ptr on-sync-failed!)))))))]
        (if has-rpc-creds?
          (ln-shared/storage-rpc-pointer-get!
           state-atom
           {:subnet (str req-sub)
            :path norm-path
            :voucher (or (get cmd-map "voucher") (:voucher cmd-map))
            :spend-dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))}
           {:pubkey-hex rpc-pk
            :privkey-bytes rpc-sk
            :relay-url base
            :relay-only? true
            :wire-available? false}
           {:send-http-rpc! node-http-rpc-sender!}
           (fn [rpc-res]
             (if-not (:ok? rpc-res)
               (legacy-ptr-get!)
               (let [raw-ptr (or (get-in rpc-res [:data :pointer]) (:data rpc-res))]
                 (apply-remote-pointer! raw-ptr legacy-ptr-get!)))))
          (legacy-ptr-get!))))))

(defn hydrate-pointer-readthrough-async!
  "D2 / BIP-037 Wave 4 (Node.js): Fail-closed HTTP pointer-layer read-through on local cache miss for
   `verify-subnet-anchor`, `capability-resolve`, and `capability-list`. Uses pure
   `hub-storage/plan-pointer-readthrough`, `relay/normalize-relay-base-url` (strips `/relay/v1`),
   and `hub-storage/hydrate-fetched-pointer-and-blob`, counting any failures in `:diagnostics` (Rule 5).
   Attaches BIP A Wave 2 (U5) `X-Bitecho-Read-Sig` headers when `opts` supplies signing credentials."
  ([state-atom eff-verb cmd-map relay-url cb]
   (hydrate-pointer-readthrough-async! state-atom eff-verb cmd-map relay-url nil cb))
  ([state-atom eff-verb cmd-map relay-url opts cb]
   (let [plan (hub-storage/plan-pointer-readthrough @state-atom eff-verb cmd-map)
         base (relay/normalize-relay-base-url relay-url)
         id (:identity opts)
         rpc-pk (or (:pubkey-hex opts) (:pubkey opts) (:pubkey-hex id) (:pubkey id))
         rpc-sk (or (:privkey-bytes opts) (:privkey-bytes id) (:key-provider id))
         auth-ctx (fn [path sub]
                    {:pk rpc-pk :sk rpc-sk :method "GET" :path path :subnet sub})]
     (if-not (and (:needed? plan) base)
       (cb @state-atom)
       (let [kind (:kind plan)
             sub (:subnet plan)]
         (cond
           (or (= :capability-list kind) (= :capability-resolve kind))
           (let [subs (vec (distinct (remove str/blank? (or (:subnets plan) (when sub [(str sub)]) []))))
                 prefixes (vec (distinct (remove str/blank? (or (:prefixes plan) (when-let [p (:prefix plan)] [p]) ["capability/"]))))
                 queries (vec (for [s subs p prefixes] [s p]))
                 cap-id (:capability-id plan)
                 req-provider (:provider plan)
                 hydrate-matching!
                 (fn [q-sub entries done-cb]
                   (letfn [(step [rem]
                             (if (empty? rem)
                               (done-cb)
                               (let [e (first rem)
                                     raw-ptr (or (get e "pointer") (:pointer e) e)
                                     norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
                                     p-path (when norm-ptr (:pointer/path norm-ptr))
                                     cid (when norm-ptr (:pointer/target norm-ptr))
                                     matches? (and cid p-path
                                                   (or (= :capability-list kind)
                                                       (hub-storage/matching-capability-entry? norm-ptr cap-id req-provider)))]
                                 (if-not matches?
                                   (step (rest rem))
                                   (let [cached-ptr (get-in @state-atom [:capabilities [q-sub p-path]])
                                         cached-blob (get-in @state-atom [:capability-blobs cid])]
                                     (cond
                                       (and cached-ptr cached-blob
                                            (>= (long (or (:pointer/seq cached-ptr) 0))
                                                (long (or (:pointer/seq norm-ptr) 0))))
                                       (step (rest rem))

                                       (and cached-blob (bytes? (:blob/bytes cached-blob)))
                                       (let [hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                                  @state-atom :capability q-sub p-path raw-ptr (:blob/bytes cached-blob))]
                                         (if (:ok? hyd)
                                           (reset! state-atom (:state hyd))
                                           (let [reason (or (get-in hyd [:diagnose :reason]) :remote-pointer-verify-failed)]
                                             (swap! state-atom update-in [:diagnostics reason] (fnil inc 0))))
                                         (step (rest rem)))

                                       :else
                                       (let [b-path (str "/artifact/v1/blob/" cid)]
                                         (node-http-get-bytes-signed!
                                          state-atom
                                          (str base b-path "?subnet=" (js/encodeURIComponent (str q-sub)))
                                          nil 15000 nil
                                          (auth-ctx b-path (str q-sub))
                                          (fn [res]
                                            (if-not (:ok? res)
                                              (swap! state-atom update-in [:diagnostics :remote-capability-blob-failed] (fnil inc 0))
                                              (let [u8 (crypto/compact-u8 (:bytes res))
                                                    hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                                         @state-atom :capability q-sub p-path raw-ptr u8)]
                                                (if (:ok? hyd)
                                                  (reset! state-atom (:state hyd))
                                                  (let [reason (or (get-in hyd [:diagnose :reason]) :remote-pointer-verify-failed)]
                                                    (swap! state-atom update-in [:diagnostics reason] (fnil inc 0))))))
                                            (step (rest rem)))))))))))]
                     (step entries)))]
             (letfn [(run-queries [rem-q]
                       (if (empty? rem-q)
                         (cb @state-atom)
                         (let [[q-sub q-prefix] (first rem-q)
                               list-url (str base "/artifact/v1/list?subnet=" (js/encodeURIComponent (str q-sub))
                                             "&prefix=" (js/encodeURIComponent (str q-prefix)))]
                           (node-http-get-string-signed!
                            state-atom list-url 10000 (auth-ctx "/artifact/v1/list" (str q-sub))
                            (fn [body]
                              (let [parsed (when (and (string? body) (not (str/blank? body)))
                                             (or (try (js->clj (js/JSON.parse body)) (catch :default _ nil))
                                                 (try (edn/read-string body) (catch :default _ nil))))]
                                (if-not (or (map? parsed) (sequential? parsed))
                                  (do
                                    (swap! state-atom update-in [:diagnostics :remote-capability-list-failed] (fnil inc 0))
                                    (run-queries (rest rem-q)))
                                  (let [raw-entries (or (when (map? parsed) (or (get parsed "pointers") (:pointers parsed) (get parsed "entries") (:entries parsed)))
                                                        (when (sequential? parsed) parsed)
                                                        [])
                                        planned (hub-storage/plan-capability-list-readthrough-entries @state-atom q-sub raw-entries)
                                        _ (reset! state-atom (:state planned))
                                        entries (:entries planned)]
                                    (if (seq entries)
                                      (hydrate-matching! q-sub entries #(run-queries (rest rem-q)))
                                      (run-queries (rest rem-q)))))))))))]
               (run-queries queries)))

           (or (= :artifact-list kind) (= :storage-list kind))
           (let [prefix (str (or (:prefix plan) ""))
                 list-url (str base "/artifact/v1/list?subnet=" (js/encodeURIComponent (str sub))
                               "&prefix=" (js/encodeURIComponent prefix))]
             (node-http-get-string-signed!
              state-atom list-url 10000 (auth-ctx "/artifact/v1/list" (str sub))
              (fn [body]
                (let [parsed (when (and (string? body) (not (str/blank? body)))
                               (or (try (js->clj (js/JSON.parse body)) (catch :default _ nil))
                                   (try (edn/read-string body) (catch :default _ nil))))
                      raw-entries (or (when (map? parsed) (or (get parsed "pointers") (:pointers parsed) (get parsed "entries") (:entries parsed)))
                                      (when (sequential? parsed) parsed)
                                      [])
                      new-st (swap! state-atom
                                    (fn [st]
                                      (:state (if (= :storage-list kind)
                                                (hub-storage/hydrate-fetched-storage-list st sub raw-entries)
                                                (hub-storage/hydrate-fetched-artifact-list st sub raw-entries)))))]
                  (cb new-st)))))

           (= :artifact-cid kind)
           (let [cid (:cid plan)
                 b-path (str "/artifact/v1/blob/" cid)]
             (node-http-get-bytes-signed!
              state-atom
              (str base b-path (when (and sub (not (str/blank? (str sub))))
                                 (str "?subnet=" (js/encodeURIComponent (str sub)))))
              nil 15000 nil (auth-ctx b-path (str (or sub "")))
              (fn [res]
                (if-not (:ok? res)
                  (cb @state-atom)
                  (let [u8 (crypto/compact-u8 (:bytes res))
                        hyd (hub-storage/hydrate-fetched-artifact-blob @state-atom cid u8)]
                    (if (:ok? hyd)
                      (do
                        (reset! state-atom (:state hyd))
                        (cb @state-atom))
                      (do
                        (swap! state-atom update-in [:diagnostics :remote-blob-cid-mismatch] (fnil inc 0))
                        (cb @state-atom))))))))

           :else
           (let [primary-path (:path plan)
                 fallback-path (:fallback-path plan)]
             (letfn [(fetch-pointer-path! [target-path try-fallback?]
                       (let [ptr-url (str base "/artifact/v1/pointer?subnet=" (js/encodeURIComponent (str sub))
                                          "&path=" (js/encodeURIComponent (str target-path)))]
                         (node-http-get-string-signed!
                          state-atom ptr-url 10000 (auth-ctx "/artifact/v1/pointer" (str sub))
                          (fn [body]
                            (let [parsed (when (and (string? body) (not (str/blank? body)))
                                           (or (try (edn/read-string body) (catch :default _ nil))
                                               (try (js->clj (js/JSON.parse body)) (catch :default _ nil))))
                                  raw-ptr (when (map? parsed) (or (:pointer parsed) (get parsed "pointer") parsed))
                                  norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
                                  cid (when norm-ptr (:pointer/target norm-ptr))]
                              (if-not (and cid (string? cid) (not (str/blank? cid)))
                                (if (and try-fallback? (string? fallback-path) (not (str/blank? fallback-path)))
                                  (fetch-pointer-path! fallback-path false)
                                  (do
                                    (swap! state-atom update-in [:diagnostics :remote-pointer-verify-failed] (fnil inc 0))
                                    (cb @state-atom)))
                                (let [b-path (str "/artifact/v1/blob/" cid)]
                                  (node-http-get-bytes-signed!
                                   state-atom
                                   (str base b-path "?subnet=" (js/encodeURIComponent (str sub)))
                                   nil 15000 nil (auth-ctx b-path (str sub))
                                   (fn [res]
                                     (if-not (:ok? res)
                                       (do
                                         (swap! state-atom update-in [:diagnostics :remote-capability-blob-failed] (fnil inc 0))
                                         (cb @state-atom))
                                       (let [u8 (crypto/compact-u8 (:bytes res))
                                             hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                                  @state-atom kind sub target-path raw-ptr u8)]
                                         (if (:ok? hyd)
                                           (do
                                             (reset! state-atom (:state hyd))
                                             (cb @state-atom))
                                           (let [reason (or (get-in hyd [:diagnose :reason]) :remote-pointer-verify-failed)]
                                             (swap! state-atom update-in [:diagnostics reason] (fnil inc 0))
                                             (cb @state-atom))))))))))))))]
               (fetch-pointer-path! primary-path true)))))))))

(defn replicate-published-pointer-async!
  "D2 / BIP-037 Wave 2 #1 + FIX-CAPABILITY-PUBLISH-STORAGE-RPC (Node.js):
   Replicates a locally published `anchor-subnet` or `capability-publish` signed
   pointer + blob via signed Storage RPC (`ln-shared/storage-rpc-put-artifact!`)
   when signing credentials are available, falling back to legacy HTTP only on
   non-enforcement/non-semantic transport errors (or when signing credentials
   are absent). Always invokes `(cb outcome-map)` with explicit
   `{:ok? bool :status int :stage kw :body str}` — never silently swallows errors."
  [state-atom eff-verb res relay-url cb]
  (let [pub-art (hub-storage/extract-publishable-pointer-artifact @state-atom eff-verb res)
        base (relay/normalize-relay-base-url relay-url)]
    (if-not (and pub-art base)
      (cb {:ok? true :skipped? true})
      (let [id-map (:blob-auth-identity res)
            blob-cid (or (:cid pub-art) (get-in pub-art [:pointer :pointer/target]))
            blob-signer (or (:privkey-bytes id-map)
                            (when-let [kprov (:key-provider id-map)]
                              #(kp/sign kprov %)))
            blob-pk (or (:pubkey-hex id-map)
                        (:pubkey id-map)
                        (when-let [kprov (:key-provider id-map)]
                          (kp/public-key kprov)))
            rpc-sk (:privkey-bytes id-map)
            can-rpc? (and (string? blob-pk)
                          (not (str/blank? blob-pk))
                          (some? rpc-sk))
            legacy-replicate!
            (fn [fallback-reason]
              (swap! state-atom update-in [:diagnostics :capability-publish-legacy-http-fallback] (fnil inc 0))
              (emit-stderr-diagnose! {:reason :capability-publish-legacy-http-fallback
                                      :detail (str (or fallback-reason "legacy-http-fallback"))})
              (let [blob-url (str base "/artifact/v1/blob")
                    ptr-url (str base "/artifact/v1/pointer")
                    ptr-edn (pr-str (:pointer pub-art))
                    ep (node-synced-epoch state-atom)
                    post-blob!
                    (fn post-blob! [force-v1?]
                      (let [auth-hdrs (when (and blob-signer blob-pk blob-cid)
                                        (core-infra/sign-http-blob-auth
                                         blob-signer blob-pk blob-cid (.now js/Date)
                                         (cond-> {:epoch ep} force-v1? (assoc :force-v1? true))))]
                        (http-post-bytes-detailed!
                         blob-url (:blob-bytes pub-art)
                         (merge {"Content-Type" (or (:media-type pub-art) "application/octet-stream")}
                                (when blob-cid {"X-Bitecho-Blob-Cid" blob-cid})
                                auth-hdrs)
                         15000
                         (fn [b-res]
                           (cond
                             (and (not force-v1?) ep blob-signer blob-pk blob-cid
                                  (core-infra/should-fallback-http-auth-v1?
                                   {:kind :blob :status (:status b-res) :body-str (:body b-res)}))
                             (do
                               (record-node-http-auth-v1-fallback! state-atom :blob "/artifact/v1/blob")
                               (post-blob! true))

                             (not (and (:status b-res) (<= 200 (:status b-res) 299)))
                             (do
                               (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
                               (cb {:ok? false
                                    :status (:status b-res)
                                    :stage :put-blob
                                    :body (:body b-res)}))

                             :else
                             (http-post-bytes-detailed!
                              ptr-url ptr-edn
                              {"Content-Type" "application/edn"}
                              15000
                              (fn [p-res]
                                (if-not (and (:status p-res) (<= 200 (:status p-res) 299))
                                  (do
                                    (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
                                    (cb {:ok? false
                                         :status (:status p-res)
                                         :stage :publish-pointer
                                         :body (:body p-res)}))
                                  (cb {:ok? true
                                       :status (:status p-res)
                                       :stage :publish-pointer})))))))))]
                (post-blob! false)))]
        (if can-rpc?
          (let [st @state-atom
                blob-map {:blob/cid blob-cid
                          :blob/bytes (:blob-bytes pub-art)
                          :blob/media-type (or (:media-type pub-art) "application/octet-stream")}
                resp (:response res)]
            (ln-shared/storage-rpc-put-artifact!
             state-atom
             {:blob blob-map
              :pointer (:pointer pub-art)
              :subnet (or (:subnet pub-art) (get-in pub-art [:pointer :pointer/subnet]))
              :voucher (or (:voucher resp) (get resp "voucher"))
              :spend-dac-id (or (:spend-dac-id resp) (get resp "spend_dac_id"))}
             {:pubkey-hex blob-pk
              :privkey-bytes rpc-sk
              :relay-url base
              :relay-only? true
              :wire-available? false
              :state-snapshot (select-keys st [:epoch :spend-dacs :faucet-spend-dacs])}
             {:send-http-rpc! node-http-rpc-sender!}
             (fn [rpc-res]
               (cond
                 (:ok? rpc-res)
                 (cb {:ok? true
                      :status 200
                      :stage :publish-pointer
                      :transport (:transport rpc-res)
                      :storage-rpc? true})

                 (ln-shared/storage-rpc-payment-or-enforce-error? rpc-res)
                 (let [eff-rpc-err (or (:rpc-error rpc-res) (:error rpc-res) :payment-required)]
                   (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
                   (cb {:ok? false
                        :status (or (:status rpc-res) 402)
                        :stage (or (:stage rpc-res) :storage-rpc)
                        :error (name eff-rpc-err)
                        :body (or (:detail rpc-res) (name eff-rpc-err))}))

                 :else
                 (legacy-replicate! (name (or (:error rpc-res) :storage-rpc-transport-error)))))))
          (legacy-replicate! "missing-signing-credentials"))))))

(defn handle-node-faucet-claim!
  "BIP-038 onboarding DX (Node.js): Executes native `faucet-claim` (`POST /faucet/v1/challenge` ->
   sign canonical v2 Fressian holder PoP -> `POST /faucet/v1/spend-dac`) and commits the outcome
   through pure `hub-sync/commit-faucet-claim-outcome`."
  [cmd-map state-atom identity on-done]
  (let [prep (hub-sync/prepare-faucet-claim @state-atom cmd-map)]
    (if-not (:ok? prep)
      (do
        (reset! state-atom (:state prep))
        (on-done (dissoc prep :ok?)))
      (let [commit-and-done! (fn [outcome]
                               (let [committed (hub-sync/commit-faucet-claim-outcome @state-atom prep outcome)]
                                 (when (:state committed) (reset! state-atom (:state committed)))
                                 (on-done committed)))
            ch-body (.stringify js/JSON (clj->js {"network_uri" (:network-uri prep)}))]
        (http-post-bytes-detailed!
         (:challenge-url prep)
         ch-body
         {"Content-Type" "application/json"}
         15000
         (fn [ch-resp]
           (let [ch-status (:status ch-resp)
                 ch-parsed (when (string? (:body ch-resp))
                             (try (parse-json-safe (:body ch-resp)) (catch :default _ nil)))
                 nonce (when (and ch-status (<= 200 ch-status 299))
                         (faucet/extract-challenge-nonce ch-parsed))]
             (if-not nonce
               (commit-and-done!
                {:ok? false
                 :stage :challenge
                 :status ch-status
                 :parsed ch-parsed
                 :error (or (when (map? ch-parsed) (get ch-parsed "error"))
                            (:error ch-resp)
                            "faucet-challenge-failed")})
               (let [req-res (faucet/build-spend-dac-claim-request
                              {:holder-privkey (:privkey-bytes identity)
                               :holder-pubkey (:holder-pubkey prep)
                               :network-uri (:network-uri prep)
                               :nonce nonce
                               :invite-code (:invite-code prep)})]
                 (if-not (:ok? req-res)
                   (commit-and-done!
                    {:ok? false
                     :stage :sign-pop
                     :error (name (or (:error req-res) :faucet-pop-sign-failed))})
                   (let [sd-body (.stringify js/JSON (clj->js (:body req-res)))]
                     (http-post-bytes-detailed!
                      (:spend-dac-url prep)
                      sd-body
                      {"Content-Type" "application/json"}
                      15000
                      (fn [sd-resp]
                        (let [sd-status (:status sd-resp)
                              sd-parsed (when (string? (:body sd-resp))
                                          (try (parse-json-safe (:body sd-resp)) (catch :default _ nil)))]
                          (if (and sd-status (<= 200 sd-status 299)
                                   (map? sd-parsed)
                                   (true? (get sd-parsed "ok")))
                            (commit-and-done! {:ok? true :status sd-status :parsed sd-parsed})
                            (commit-and-done!
                             {:ok? false
                              :stage :spend-dac
                              :status sd-status
                              :parsed sd-parsed
                              :error (or (when (map? sd-parsed) (get sd-parsed "error"))
                                         (:error sd-resp)
                                         "faucet-spend-dac-failed")}))))))))))))))))

(defn post-directory-register-async!
  "BIP-037 Wave 3 F4 (Node.js): Executes `:http/post-directory` effect against the full-node
   authority-signing endpoint `POST /directory/v1/<domain>/<nickname>` (Axiom M1: never weakens
   `verify-directory-descriptor`). Invokes `(cb outcome-map)`."
  [eff relay-url cb]
  (let [base (relay/normalize-relay-base-url relay-url)
        path (or (:path eff) (str "/directory/v1/" (:domain eff) "/" (:nickname eff)))
        pop-map (:pop eff)]
    (if-not (and base pop-map)
      (cb {:ok? false :error "missing-relay-url-or-pop"})
      (let [url (str base path)
            body (.stringify js/JSON (clj->js {"pop" pop-map}))]
        (http-post-bytes-detailed!
         url body
         {"Content-Type" "application/json"}
         15000
         (fn [resp]
           (let [status (:status resp)
                 parsed (when (string? (:body resp))
                          (try (parse-json-safe (:body resp)) (catch :default _ nil)))]
             (if (and status (<= 200 status 299))
               (cb {:ok? true
                    :status status
                    :descriptor (when (map? parsed) (or (get parsed "descriptor") (:descriptor parsed)))})
               (cb {:ok? false
                    :status status
                    :error (or (when (map? parsed) (get parsed "error")) "directory-register-failed")
                    :body (:body resp)})))))))))

(defn execute-planned-effects-async!
  "BIP-037 Wave 2 #1/#2 (Node.js): Single mechanical effect runner over pure
   `hub-ops/plan-command-effects`. Unconditionally forwards `:net/send-envelopes`
   (when `send-envs-fn` is supplied), executes `:http/replicate-pointer` and
   `:http/post-directory`, and commits outcomes via pure `commit-*-outcome` reducers."
  [state-atom eff-domain-verb cmd-map res relay-url send-envs-fn done-cb]
  (let [effects (hub-ops/plan-command-effects @state-atom eff-domain-verb cmd-map res)
        net-eff (first (filter #(= :net/send-envelopes (:effect %)) effects))
        rep-eff (first (filter #(= :http/replicate-pointer (:effect %)) effects))
        dir-eff (first (filter #(= :http/post-directory (:effect %)) effects))]
    (when (and send-envs-fn net-eff (seq (:envelopes net-eff)))
      (send-envs-fn (:envelopes net-eff)))
    (cond
      rep-eff
      (replicate-published-pointer-async!
       state-atom eff-domain-verb res relay-url
       (fn [outcome]
         (done-cb (if (:skipped? outcome)
                    res
                    (hub-storage/commit-pointer-replication-outcome @state-atom res outcome)))))

      dir-eff
      (post-directory-register-async!
       dir-eff relay-url
       (fn [outcome]
         (done-cb (hub-identity/commit-directory-register-outcome @state-atom res outcome))))

      :else
      (done-cb res))))

(defn migrate-legacy-state-file!
  "BIP-025 §2.4: Crash-safe, idempotent extract-before-compact migration of legacy bloated `state.fressian`,
   delegating to `ln-shared/migrate-legacy-state-file!`."
  ([state-file decoded-state] (migrate-legacy-state-file! state-file decoded-state nil))
  ([state-file decoded-state opts]
   (let [res (ln-shared/migrate-legacy-state-file!
              state-file decoded-state opts
              {:parent-dir #(.dirname node-path (str %))
               :host-free-bytes query-host-free-disk-bytes
               :bytes-length fressian/count-bytes
               :file-size (fn [sf] (if (.existsSync node-fs (str sf)) (.-size (.statSync node-fs (str sf))) 0))
               :write-cache-blob! write-cache-blob!
               :save-cache-index! save-cache-index!
               :write-state-atomic! #(node-shell/atomic-write-file! (str %1) %2 0600)
               :inc-diag! (fn [_] nil)})]
     (when (:migrated? res)
       (swap! light-runtime-telemetry-atom assoc
              :cache-index (:cache-index res)
              :state-bytes (fressian/count-bytes (hub-pers/encode-light-state (:state res)))))
     (doseq [d (:effects res)] (swap! last-load-diagnostics-atom conj d))
     res)))

(defn load-light-state!
  "Loads persisted light-node state from `state.fressian`, returning nil if absent or corrupt.
   Guards `(map? decoded)` so corrupt bytes never crash downstream state reducers, emitting
   a counted `:local-state-corrupt-fallback` diagnostic. Automatically migrates legacy inline
   blobs into `<state-dir>/cache/blobs/<2>/<cid>` + `cache/index.fressian` (BIP-025 §2.4).
   On migration failure (BIP-025 F2), preserves `(:state mig-res)` intact with
   `:migration-deferred? true` so the next save does NOT strip/clobber legacy blobs."
  ([state-file] (load-light-state! state-file nil))
  ([state-file opts]
   (when (and (some? state-file)
              (not (str/blank? (str state-file)))
              (.existsSync node-fs (str state-file)))
     (let [buf (.readFileSync node-fs (str state-file))
           u8 (crypto/compact-u8 buf)]
       (when (pos? (.-byteLength u8))
         (swap! light-runtime-telemetry-atom assoc :state-bytes (.-byteLength u8))
         (let [decoded (try
                         (hub-pers/decode-light-state u8)
                         (catch :default e
                           {:__corrupt_error__ (or (.-message e) (str e))}))]
           (if (or (not (map? decoded)) (contains? decoded :__corrupt_error__))
             (let [diag {:effect :diagnose
                         :reason :local-state-corrupt-fallback
                         :state-file (str state-file)
                         :detail (if (map? decoded) (:__corrupt_error__ decoded) "non-map-fressian-root")}]
               (swap! last-load-diagnostics-atom conj diag)
               nil)
             (do
               (when (hub-pers/legacy-v0238-state? decoded)
                 (let [bak-path (str state-file ".v0238.bak")]
                   (when-not (.existsSync node-fs bak-path)
                     (try (node-shell/atomic-write-file! bak-path buf 0600) (catch :default _ nil)))))
               (let [migrated-v0238 (hub-pers/migrate-light-state decoded)
                     mig-res (migrate-legacy-state-file! (str state-file) migrated-v0238 opts)]
                 (if (:ok? mig-res)
                   (dissoc (:state mig-res) :migration-deferred?)
                   (-> (:state mig-res)
                       (assoc :migration-deferred? true)
                       (update-in [:diagnostics :migration-insufficient-disk-space] (fnil inc 0)))))))))))))

(defn- resolve-node-keystore-passphrase!
  [{:keys [passphrase passphrase-file keystore-passphrase-file]}]
  (let [pw-file (or passphrase-file keystore-passphrase-file)]
    (cond
      (and (string? passphrase) (not (str/blank? passphrase)))
      {:passphrase passphrase :diagnostics []}

      (and (string? pw-file) (not (str/blank? pw-file)))
      (if-not (.existsSync node-fs pw-file)
        {:passphrase nil
         :diagnostics [{:effect :diagnose
                        :reason :keystore-passphrase-file-not-found
                        :path pw-file}]}
        (let [st (.statSync node-fs pw-file)
              mode (bit-and (.-mode st) 0777)
              insecure? (pos? (bit-and mode 0077))
              pw (str/trim (.readFileSync node-fs pw-file "utf8"))]
          {:passphrase (when-not (str/blank? pw) pw)
           :diagnostics (if insecure?
                          [{:effect :diagnose
                            :reason :keystore-passphrase-file-insecure-perms
                            :path pw-file}]
                          [])}))

      :else
      (let [env-pw (aget (.-env js/process) "BITECHO_KEYSTORE_PASSPHRASE")]
        {:passphrase (when (and (string? env-pw) (not (str/blank? env-pw))) env-pw)
         :diagnostics []}))))

(defn- write-sealed-keystore!
  [enc-file ks-opts verify?]
  (let [sealed-ks (kp/seal-keystore-edn ks-opts)]
    (node-shell/atomic-write-file! (str enc-file) (pr-str sealed-ks) 0600)
    (when verify?
      (kp/open-keystore-edn (edn/read-string (.readFileSync node-fs enc-file "utf8"))
                            (:passphrase ks-opts)))))

(defn load-or-create-light-identity!
  "Loads or creates persistent light-node identity in `<state-dir>/identity/` with `0600` permissions,
   supporting Row 11 Phase 1 encrypted `keystore.enc.edn` and seamless read-migration from legacy
   `node-identity.edn`, fully interchangeable with JVM `bitecho.shell.identity`."
  ([state-dir]
   (load-or-create-light-identity! state-dir {}))
  ([state-dir opts]
   (let [identity-dir (.join node-path (str state-dir) "identity")
         _ (.mkdirSync node-fs identity-dir #js {:recursive true})
         enc-file (.join node-path identity-dir "keystore.enc.edn")
         identity-file (.join node-path identity-dir "node-identity.edn")
         {:keys [passphrase diagnostics]} (resolve-node-keystore-passphrase! opts)
         kdf-iters (long (or (:kdf-iterations opts) kp/min-kdf-iterations))]
     (cond
       ;; Case 1: Encrypted keystore exists -> fail-closed unlock via shared identity-shared
       (.existsSync node-fs enc-file)
       (let [ks-map (try (edn/read-string (.readFileSync node-fs enc-file "utf8")) (catch :default _ nil))
             res (id-shared/unlock-encrypted-keystore-map ks-map passphrase)]
         (when-not (:ok? res)
           (throw (ex-info (str "Keystore unlock failed: " (name (or (:detail res) (:error res) :invalid-passphrase-or-corrupt)))
                           {:error (or (:error res) :keystore-unlock-failed)
                            :detail (:detail res)
                            :diagnostics (into (vec diagnostics) (:diagnostics res))})))
         (let [meta-m (:metadata res)
               gen-cert (when-not (and (string? (:cert-pem meta-m)) (string? (:key-pem meta-m)))
                          (dtls/generate-cert))
               cert-pem (or (:cert-pem meta-m) (:cert-pem gen-cert))
               key-pem (or (:key-pem meta-m) (:key-pem gen-cert))
               fp (normalize-fingerprint (or (:fingerprint meta-m) (:fingerprint gen-cert)))
               ice-creds (or (id-shared/resolve-persisted-ice-creds meta-m)
                             (generate-random-ice-creds :light-node fp))
               mldsa-res (:mldsa65-res res)
               kem-res (:kem-res res)]
           (cond-> {:node-id :light-node
                    :key-provider (:key-provider res)
                    :keystore-security-tier :encrypted-keystore-0600
                    :raw-pubkey-hex (:raw-pubkey-hex res)
                    :pubkey-hex (:pubkey-hex res)
                    :privkey-hex (:privkey-hex res)
                    :privkey-bytes (:privkey-bytes res)
                    :keypair (:keypair res)
                    :fingerprint fp
                    :ice-creds ice-creds
                    :cert-data {:cert cert-pem
                                :key key-pem
                                :fingerprint fp}
                    :live-mldsa65-atom (make-io-cell (when (:present? mldsa-res)
                                                       {:principal-id (:principal-id mldsa-res)
                                                        :sig-alg (:sig-alg mldsa-res)
                                                        :mldsa65-pk-hex (:pk-hex mldsa-res)
                                                        :mldsa65-privkey-bytes (:private-key mldsa-res)}))
                    :live-kem-keys-atom (make-io-cell (when (:present? kem-res)
                                                        {:kem-keys (:kem-keys kem-res)
                                                         :kem-member-keys (:member-keys kem-res)}))
                    :diagnostics (vec diagnostics)}
             (:present? mldsa-res)
             (assoc :principal-id (:principal-id mldsa-res)
                    :sig-alg (:sig-alg mldsa-res)
                    :mldsa65-pk-hex (:pk-hex mldsa-res)
                    :mldsa65-privkey-bytes (:private-key mldsa-res))

             (:present? kem-res)
             (assoc :kem-keys (:kem-keys kem-res)
                    :kem-member-keys (:member-keys kem-res))

             (seq (:archival-keyboxes res))
             (assoc :archival-keyboxes (:archival-keyboxes res)))))

       ;; Case 2: Legacy node-identity.edn exists -> migrate if passphrase supplied, else loud advisory
       (.existsSync node-fs identity-file)
       (let [edn-data (edn/read-string (.readFileSync node-fs identity-file "utf8"))]
         (when-not (and (map? edn-data)
                        (:pubkey-hex edn-data)
                        (:privkey-hex edn-data)
                        (:cert-pem edn-data)
                        (:key-pem edn-data)
                        (:fingerprint edn-data)
                        (:ice-creds edn-data))
           (throw (ex-info "Corrupt node-identity.edn file: missing required fields"
                           {:file identity-file})))
         (let [pub-bytes (basalt/hex->bytes (:pubkey-hex edn-data))
               priv-bytes (basalt/hex->bytes (:privkey-hex edn-data))
               seed (kp/extract-ed25519-seed priv-bytes)
               fp (normalize-fingerprint (:fingerprint edn-data))
               base {:node-id :light-node
                     :pubkey-hex (:pubkey-hex edn-data)
                     :privkey-hex (:privkey-hex edn-data)
                     :privkey-bytes priv-bytes
                     :keypair {:public pub-bytes :private priv-bytes}
                     :fingerprint fp
                     :ice-creds (:ice-creds edn-data)
                     :cert-data {:cert (:cert-pem edn-data)
                                 :key (:key-pem edn-data)
                                 :fingerprint fp}}]
           (if-not (str/blank? (str passphrase))
             (let [verify-open (write-sealed-keystore! enc-file
                                                       {:pubkey (:pubkey-hex edn-data)
                                                        :seed-bytes seed
                                                        :passphrase passphrase
                                                        :iterations kdf-iters
                                                        :created-ms (.now js/Date)
                                                        :metadata {:cert-pem (:cert-pem edn-data)
                                                                   :key-pem (:key-pem edn-data)
                                                                   :fingerprint fp
                                                                   :ice-creds (:ice-creds edn-data)}}
                                                       true)]
               (when-not (:ok? verify-open)
                 (throw (ex-info "Keystore migration verification failed"
                                 {:error :keystore-unlock-failed})))
               (let [provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)]
                 (assoc base
                        :key-provider provider
                        :keystore-security-tier :encrypted-keystore-0600
                        :raw-pubkey-hex (kp/public-key provider)
                        :live-mldsa65-atom (make-io-cell nil)
                        :live-kem-keys-atom (make-io-cell nil)
                        :diagnostics (conj (vec diagnostics)
                                           {:effect :diagnose :reason :keystore-migrated-to-encrypted :path enc-file}))))
             (let [provider (kp/make-memory-key-provider seed :legacy-file-0600)]
               (assoc base
                      :key-provider provider
                      :keystore-security-tier :legacy-file-0600
                      :raw-pubkey-hex (kp/public-key provider)
                      :live-mldsa65-atom (make-io-cell nil)
                      :live-kem-keys-atom (make-io-cell nil)
                      :diagnostics (conj (vec diagnostics)
                                         {:effect :diagnose
                                          :reason :legacy-plaintext-keystore-in-use
                                          :hint "Provide --keystore-passphrase-file or BITECHO_KEYSTORE_PASSPHRASE to migrate to keystore.enc.edn (0600)."}))))))

       ;; Case 3: Fresh state-dir
       :else
       (let [cert-data (dtls/generate-cert)
             fp (normalize-fingerprint (:fingerprint cert-data))
             cert-pem (:cert-pem cert-data)
             key-pem (:key-pem cert-data)
             ice-creds (generate-random-ice-creds :light-node fp)
             kp-map (crypto/generate-keypair)
             seed (kp/extract-ed25519-seed (:private kp-map))
             pub-hex (basalt/bytes->hex (:public kp-map))
             priv-hex (basalt/bytes->hex (:private kp-map))]
         (if-not (str/blank? (str passphrase))
           (let [fresh-pqc (kp/generate-fresh-mldsa65-metadata)
                 fresh-kem (when (:ok? fresh-pqc) (kp/generate-fresh-kem-keys-metadata))]
             (when-not (:ok? fresh-pqc)
               (throw (ex-info "ML-DSA-65 key generation failed during fresh encrypted keystore birth"
                               {:error (or (:error fresh-pqc) :mldsa65-keygen-failed)
                                :diagnostics (conj (vec diagnostics)
                                                   (or (:diagnose fresh-pqc)
                                                       {:effect :diagnose :reason :mldsa65-keygen-failed}))})))
             (let [meta-m (cond-> (merge {:cert-pem cert-pem
                                          :key-pem key-pem
                                          :fingerprint fp
                                          :ice-creds ice-creds}
                                         (:metadata-patch fresh-pqc))
                            (:ok? fresh-kem) (merge (:metadata-patch fresh-kem)))
                   _ (write-sealed-keystore! enc-file
                                             {:pubkey pub-hex
                                              :seed-bytes seed
                                              :passphrase passphrase
                                              :iterations kdf-iters
                                              :created-ms (.now js/Date)
                                              :metadata meta-m}
                                             false)
                   provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                   pqc-live {:principal-id (:principal-id fresh-pqc)
                             :sig-alg (:sig-alg fresh-pqc)
                             :mldsa65-pk-hex (:pk-hex fresh-pqc)
                             :mldsa65-privkey-bytes (:private-key fresh-pqc)}]
               (cond-> {:node-id :light-node
                        :key-provider provider
                        :keystore-security-tier :encrypted-keystore-0600
                        :raw-pubkey-hex (kp/public-key provider)
                        :pubkey-hex pub-hex
                        :privkey-hex priv-hex
                        :privkey-bytes (:private kp-map)
                        :keypair kp-map
                        :fingerprint fp
                        :ice-creds ice-creds
                        :cert-data {:cert cert-pem :key key-pem :fingerprint fp}
                        :principal-id (:principal-id fresh-pqc)
                        :sig-alg (:sig-alg fresh-pqc)
                        :mldsa65-pk-hex (:pk-hex fresh-pqc)
                        :mldsa65-privkey-bytes (:private-key fresh-pqc)
                        :live-mldsa65-atom (make-io-cell pqc-live)
                        :live-kem-keys-atom (make-io-cell (when (:ok? fresh-kem)
                                                            {:kem-keys (:kem-keys fresh-kem)
                                                             :kem-member-keys (:member-keys fresh-kem)}))
                        :diagnostics (vec diagnostics)}
                 (:ok? fresh-kem)
                 (assoc :kem-keys (:kem-keys fresh-kem)
                        :kem-member-keys (:member-keys fresh-kem)))))
           (let [data-to-save {:pubkey-hex pub-hex
                               :privkey-hex priv-hex
                               :cert-pem cert-pem
                               :key-pem key-pem
                               :fingerprint fp
                               :ice-creds ice-creds}
                 _ (node-shell/atomic-write-file! (str identity-file) (pr-str data-to-save) 0600)
                 provider (kp/make-memory-key-provider seed :legacy-file-0600)]
             {:node-id :light-node
              :key-provider provider
              :keystore-security-tier :legacy-file-0600
              :raw-pubkey-hex (kp/public-key provider)
              :pubkey-hex pub-hex
              :privkey-hex priv-hex
              :privkey-bytes (:private kp-map)
              :keypair kp-map
              :fingerprint fp
              :ice-creds ice-creds
              :cert-data {:cert cert-pem :key key-pem :fingerprint fp}
              :live-mldsa65-atom (make-io-cell nil)
              :live-kem-keys-atom (make-io-cell nil)
              :diagnostics (conj (vec diagnostics)
                                 {:effect :diagnose
                                  :reason :legacy-plaintext-keystore-in-use
                                  :hint "Provide --keystore-passphrase-file or BITECHO_KEYSTORE_PASSPHRASE to use encrypted keystore.enc.edn (0600)."})})))))))

(declare pack-node-encrypted-backup restore-node-encrypted-backup)

(defn- node-artifact-base-url
  [relay-url]
  (-> (str (or relay-url "https://ns1.bitecho.org"))
      (str/replace #"/relay/v1/?$" "")
      (str/replace #"/+$" "")))

(defn- node-http-request!
  "Low-level Node.js HTTP/HTTPS request helper returning `{:ok? :status :body-buf :error}` via `cb`."
  [url-str method headers body-buf timeout-ms cb]
  (try
    (let [u (js/URL. url-str)
          is-https? (= (.-protocol u) "https:")
          mod (if is-https? node-https node-http)
          done (make-io-cell false)
          finish! (fn [res]
                    (when (cas! done false true)
                      (cb res)))
          req-opts #js {:hostname (.-hostname u)
                        :port (when (not (str/blank? (.-port u))) (js/parseInt (.-port u) 10))
                        :path (str (.-pathname u) (.-search u))
                        :method method
                        :headers (clj->js headers)
                        :timeout (or timeout-ms 10000)}
          req (.request mod req-opts
                        (fn [res]
                          (let [chunks #js []
                                code (.-statusCode res)]
                            (.on res "data" (fn [c] (.push chunks c)))
                            (.on res "end" (fn []
                                             (let [buf (.concat js/Buffer chunks)]
                                               (finish! {:ok? (and (>= code 200) (<= code 299))
                                                         :status code
                                                         :body-buf buf}))))
                            (.on res "error" (fn [e]
                                               (finish! {:ok? false :status 0 :error (or (.-message e) (str e))}))))))]
      (.on req "timeout" (fn []
                           (.destroy req)
                           (finish! {:ok? false :status 0 :error "timeout"})))
      (.on req "error" (fn [e]
                         (finish! {:ok? false :status 0 :error (or (.-message e) (str e))})))
      (.once req "socket"
             (fn [sock]
               (when sock
                 (.once sock "error"
                        (fn [e]
                          (finish! {:ok? false :status 0 :error (or (.-message e) (str e))}))))))
      (when body-buf
        (.write req body-buf))
      (.end req))
    (catch :default e
      (cb {:ok? false :status 0 :error (or (.-message e) (str e))}))))

(defn- handle-node-stage-c-verb!
  "Handles Row 6 & Row 11 Phase 1 shell verbs (`backup-put`, `backup-restore`, `identity-migrate`)
   uniformly across Node.js Light one-shot CLI and `ctl` daemon control server."
  [verb cmd-map state-atom identity state-dir state-file relay-url opts cb]
  (case verb
    "backup-put"
    (let [st @state-atom
          provider (:key-provider identity)
          sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) "bitecho.org/infra"))
          slot (or (get cmd-map "slot") (:slot cmd-map) (:slot opts) backup/default-backup-slot)
          next-seq (inc (long (or (:backup-seq st) 0)))
          packed (pack-node-encrypted-backup {:key-provider provider
                                              :state st
                                              :subnet-id sub-id
                                              :slot slot
                                              :seq next-seq
                                              :now-ms (.now js/Date)})]
      (if-not (:ok? packed)
        (let [err (errors/canonical-error (:error packed) {:stage "backup-pack"})
              st' (errors/record-error-diagnostic st err)]
          (reset! state-atom st')
          (cb {:ok? false :state st' :response (errors/canonical-error->wire err)}))
        (let [base-url (node-artifact-base-url (or (get cmd-map "relay_url") (get cmd-map "relay-url")
                                                   (:relay-url cmd-map) relay-url (:relay-url opts)))
              own-pk (kp/public-key provider)
              rpc-sk (:privkey-bytes identity)
              blob (:blob packed)
              ptr (:pointer packed)
              raw-bytes (:blob/bytes blob)
              can-rpc? (and (string? base-url)
                            (string? own-pk)
                            (not (str/blank? own-pk))
                            (some? rpc-sk)
                            (some? raw-bytes))
              finish-ok! (fn [transport]
                           (let [st' (assoc @state-atom
                                            :backup-seq next-seq
                                            :backup-last-cid (:cid packed)
                                            :backup-path (:path packed))]
                             (reset! state-atom st')
                             (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil)))
                             (cb {:ok? true
                                  :state st'
                                  :response (cond-> {"ok" true
                                                     "seq" next-seq
                                                     "cid" (:cid packed)
                                                     "path" (:path packed)
                                                     "subnet_id" sub-id}
                                              transport (assoc "transport" (name transport)))})))
              legacy-backup!
              (fn []
                (let [blob-buf (.from js/Buffer raw-bytes)
                      ep (node-synced-epoch state-atom)
                      post-blob!
                      (fn post-blob! [force-v1?]
                        (let [auth-hdrs (core-infra/sign-http-blob-auth
                                         #(kp/sign provider %) own-pk (:blob/cid blob) (.now js/Date)
                                         (cond-> {:epoch ep} force-v1? (assoc :force-v1? true)))]
                          (node-http-request!
                           (str base-url "/artifact/v1/blob")
                           "POST"
                           (merge {"Content-Type" (or (:blob/media-type blob) "application/x-bitecho-e2ee-fressian")
                                   "X-Bitecho-Blob-Cid" (:blob/cid blob)
                                   "X-Bitecho-Pubkey" own-pk
                                   "Content-Length" (.-length blob-buf)}
                                  auth-hdrs)
                           blob-buf
                           10000
                           (fn [b-res]
                             (cond
                               (and (not force-v1?) ep
                                    (not (:ok? b-res))
                                    (core-infra/should-fallback-http-auth-v1?
                                     {:kind :blob :status (:status b-res) :body-str (bytes->utf8-safe (:body-buf b-res))}))
                               (do
                                 (record-node-http-auth-v1-fallback! state-atom :blob "/artifact/v1/blob")
                                 (post-blob! true))

                               (not (:ok? b-res))
                               (let [err (errors/canonical-error :storage-publish-failed {:stage "blob" :status (:status b-res)})
                                     st' (-> (errors/record-error-diagnostic @state-atom err)
                                             (update-in [:diagnostics :backup-publish-failed] (fnil inc 0)))]
                                 (emit-stderr-diagnose! {:reason :backup-publish-failed :detail (str "blob-http-" (:status b-res))})
                                 (reset! state-atom st')
                                 (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil)))
                                 (cb {:ok? false :state st' :response (errors/canonical-error->wire err)}))

                               :else
                               (let [ptr-json (.stringify js/JSON
                                                          (clj->js {"subnet" (:pointer/subnet ptr)
                                                                    "path" (:pointer/path ptr)
                                                                    "authority" (:pointer/authority ptr)
                                                                    "seq" (:pointer/seq ptr)
                                                                    "leader_term" (:pointer/leader-term ptr)
                                                                    "target" (:pointer/target ptr)
                                                                    "proof" {"type" "self"}
                                                                    "sig" (:pointer/sig ptr)}))
                                     ptr-buf (.from js/Buffer ptr-json "utf8")]
                                 (node-http-request!
                                  (str base-url "/artifact/v1/pointer")
                                  "POST"
                                  {"Content-Type" "application/json; charset=utf-8"
                                   "X-Bitecho-Pubkey" own-pk
                                   "Content-Length" (.-length ptr-buf)}
                                  ptr-buf
                                  10000
                                  (fn [p-res]
                                    (if-not (:ok? p-res)
                                      (let [err (errors/canonical-error :storage-publish-failed {:stage "pointer" :status (:status p-res)})
                                            st' (-> (errors/record-error-diagnostic @state-atom err)
                                                    (update-in [:diagnostics :backup-publish-failed] (fnil inc 0)))]
                                        (emit-stderr-diagnose! {:reason :backup-publish-failed :detail (str "pointer-http-" (:status p-res))})
                                        (reset! state-atom st')
                                        (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil)))
                                        (cb {:ok? false :state st' :response (errors/canonical-error->wire err)}))
                                      (finish-ok! nil))))))))))]
                  (post-blob! false)))]
          (if can-rpc?
            (ln-shared/storage-rpc-put-artifact!
             nil
             {:blob blob
              :pointer ptr
              :subnet (or (:pointer/subnet ptr) sub-id)
              :voucher (or (get cmd-map "voucher") (:voucher cmd-map))
              :spend-dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))}
             {:pubkey-hex own-pk
              :privkey-bytes rpc-sk
              :relay-url base-url
              :relay-only? true
              :wire-available? false
              :state-snapshot (select-keys st [:epoch :spend-dacs :faucet-spend-dacs])}
             {:send-http-rpc! node-http-rpc-sender!}
             (fn [rpc-res]
               (cond
                 (:ok? rpc-res)
                 (finish-ok! (:transport rpc-res))

                 (ln-shared/storage-rpc-payment-or-enforce-error? rpc-res)
                 (let [stage (or (:stage rpc-res) :storage-rpc)
                       status (or (:status rpc-res) 402)
                       eff-rpc-err (or (:rpc-error rpc-res) (:error rpc-res))
                       err (errors/canonical-error :storage-publish-failed {:stage (name stage) :status status})
                       st' (-> (errors/record-error-diagnostic @state-atom err)
                               (update-in [:diagnostics :backup-publish-failed] (fnil inc 0)))]
                   (emit-stderr-diagnose! {:reason :backup-publish-failed :detail (str "rpc-" (name (or eff-rpc-err :failed)) "-" status)})
                   (reset! state-atom st')
                   (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil)))
                   (cb {:ok? false
                        :state st'
                        :response (cond-> (errors/canonical-error->wire err)
                                    eff-rpc-err (assoc "rpc_error" (name eff-rpc-err)))}))

                 :else
                 (legacy-backup!))))
            (legacy-backup!)))))

    "backup-restore"
    (let [st @state-atom
          provider (:key-provider identity)
          own-pk (kp/public-key provider)
          slot (or (get cmd-map "slot") (:slot cmd-map) (:slot opts) backup/default-backup-slot)
          sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) "bitecho.org/infra"))
          path (backup/backup-pointer-path own-pk slot)
          base-url (node-artifact-base-url (or (get cmd-map "relay_url") (get cmd-map "relay-url")
                                               (:relay-url cmd-map) relay-url (:relay-url opts)))
          list-url (str base-url "/artifact/v1/list?subnet=" (js/encodeURIComponent sub-id)
                        "&prefix=" (js/encodeURIComponent path))]
      (node-http-get-bytes-signed!
       state-atom list-url nil 10000 nil
       {:pk own-pk :sk provider :method "GET" :path "/artifact/v1/list" :subnet sub-id}
       (fn [l-res]
         (if-not (:ok? l-res)
           (cb {:ok? false :state st :response {"ok" false "error" "backup-pointer-fetch-failed" "status" (:status l-res)}})
           (let [parsed (try (parse-json-safe (bytes->utf8-safe (:bytes l-res))) (catch :default _ nil))
                 ptrs (or (get parsed "pointers") [])
                 matched (first (filter #(= (get % "path") path) ptrs))]
             (if-not matched
               (cb {:ok? false :state st :response {"ok" false "error" "backup-not-found" "path" path}})
               (let [cid (get matched "cid")
                     ptr-map {:pointer/subnet (or (get matched "subnet") sub-id)
                              :pointer/path (get matched "path")
                              :pointer/authority (get matched "authority")
                              :pointer/seq (long (or (get matched "seq") 1))
                              :pointer/leader-term (long (or (get matched "leader_term") 1))
                              :pointer/target cid
                              :pointer/proof {:proof/type :self}
                              :pointer/sig (get matched "sig")}
                     blob-path (str "/artifact/v1/blob/" cid)]
                 (node-http-get-bytes-signed!
                  state-atom (str base-url blob-path "?subnet=" (js/encodeURIComponent sub-id)) nil 10000 nil
                  {:pk own-pk :sk provider :method "GET" :path blob-path :subnet sub-id}
                  (fn [b-res]
                    (if-not (:ok? b-res)
                      (cb {:ok? false :state st :response {"ok" false "error" "backup-blob-fetch-failed" "status" (:status b-res)}})
                      (let [blob-map {:blob/cid cid
                                      :blob/media-type "application/x-bitecho-e2ee-fressian"
                                      :blob/bytes (crypto/compact-u8 (:bytes b-res))}
                            res (restore-node-encrypted-backup {:key-provider provider
                                                                :local-state @state-atom
                                                                :blob blob-map
                                                                :pointer ptr-map
                                                                :slot slot
                                                                :min-expected-seq (or (get cmd-map "min_expected_seq") (:min-expected-seq cmd-map))
                                                                :observed-hwm (or (get cmd-map "observed_hwm") (:observed-hwm cmd-map))})]
                        (if-not (:ok? res)
                          (cb {:ok? false :state @state-atom :response {"ok" false "error" (name (or (:error res) :backup-restore-failed))}})
                          (let [st' (assoc (:state res) :keystore-security-tier (:keystore-security-tier identity))]
                            (doseq [e (:effects res)]
                              (when (= :diagnose (:effect e))
                                (emit-stderr-diagnose! e)))
                            (reset! state-atom st')
                            (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil)))
                            (cb {:ok? true
                                 :state st'
                                 :response {"ok" true
                                            "restored" true
                                            "seq" (:seq res)
                                            "cid" (:cid res)
                                            "path" (:path res)
                                            "summary" (:summary res)}}))))))))))))))

    "identity-migrate"
    (let [pw-file (or (get cmd-map "keystore_passphrase_file")
                      (get cmd-map "keystore-passphrase-file")
                      (get cmd-map "passphrase_file")
                      (get cmd-map "passphrase-file")
                      (:keystore-passphrase-file opts))
          {:keys [passphrase diagnostics]} (resolve-node-keystore-passphrase!
                                            {:passphrase (or (get cmd-map "passphrase") (:passphrase cmd-map))
                                             :passphrase-file pw-file})]
      (doseq [d diagnostics] (emit-stderr-diagnose! d))
      (if (str/blank? (str passphrase))
        (cb {:ok? false
             :state @state-atom
             :response (errors/canonical-error->wire (errors/canonical-error :keystore-unlock-failed {:detail "missing-passphrase"}))})
        (let [identity-dir (.join node-path (str state-dir) "identity")
              _ (.mkdirSync node-fs identity-dir #js {:recursive true})
              enc-file (.join node-path identity-dir "keystore.enc.edn")
              seed (kp/extract-ed25519-seed (:privkey-bytes identity))
              verify-open (write-sealed-keystore! enc-file
                                                  {:pubkey (:pubkey-hex identity)
                                                   :seed-bytes seed
                                                   :passphrase passphrase
                                                   :created-ms (.now js/Date)
                                                   :metadata {:cert-pem (get-in identity [:cert-data :cert])
                                                              :key-pem (get-in identity [:cert-data :key])
                                                              :fingerprint (:fingerprint identity)
                                                              :ice-creds (:ice-creds identity)}}
                                                  true)]
          (if-not (:ok? verify-open)
            (cb {:ok? false
                 :state @state-atom
                 :response (errors/canonical-error->wire (errors/canonical-error :keystore-unlock-failed {:detail "migration-verify-failed"}))})
            (let [st' (-> @state-atom
                          (assoc :keystore-security-tier :encrypted-keystore-0600)
                          (update-in [:diagnostics :keystore-migrated-to-encrypted] (fnil inc 0)))]
              (emit-stderr-diagnose! {:reason :keystore-migrated-to-encrypted :path enc-file})
              (reset! state-atom st')
              (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil)))
              (cb {:ok? true
                   :state st'
                   :response {"ok" true
                              "migrated" true
                              "keystore_security_tier" "encrypted-keystore-0600"
                              "path" enc-file}}))))))

    "rotate-principal"
    (let [pw-file (or (get cmd-map "keystore_passphrase_file")
                      (get cmd-map "keystore-passphrase-file")
                      (get cmd-map "passphrase_file")
                      (get cmd-map "passphrase-file")
                      (:keystore-passphrase-file opts))
          {:keys [passphrase diagnostics]} (resolve-node-keystore-passphrase!
                                            {:passphrase (or (get cmd-map "passphrase") (:passphrase cmd-map))
                                             :passphrase-file pw-file})]
      (doseq [d diagnostics] (emit-stderr-diagnose! d))
      (if (str/blank? (str passphrase))
        (cb {:ok? false
             :state @state-atom
             :response (errors/canonical-error->wire (errors/canonical-error :keystore-unlock-failed {:detail "missing-passphrase"}))})
        (let [st @state-atom
              identity-dir (.join node-path (str state-dir) "identity")
              _ (.mkdirSync node-fs identity-dir #js {:recursive true})
              enc-file (.join node-path identity-dir "keystore.enc.edn")
              existing-open (when (.existsSync node-fs enc-file)
                              (try (kp/open-keystore-edn (edn/read-string (.readFileSync node-fs enc-file "utf8")) passphrase)
                                   (catch :default _ nil)))
              existing-meta (when (:ok? existing-open) (:metadata existing-open))
              existing-mldsa (when (:ok? existing-open) (kp/open-keystore-mldsa65 existing-open))]
          (cond
            (and (.existsSync node-fs enc-file) (not (:ok? existing-open)))
            (cb {:ok? false
                 :state st
                 :response (errors/canonical-error->wire (errors/canonical-error :keystore-unlock-failed {:detail "existing-keystore-unlock-failed"}))})

            (and (some? existing-mldsa) (not (:ok? existing-mldsa)))
            (cb {:ok? false
                 :state st
                 :response (errors/canonical-error->wire (errors/canonical-error :keystore-unlock-failed {:detail (name (or (:error existing-mldsa) :invalid-mldsa65-seed))}))})

            (and (:ok? existing-mldsa) (:present? existing-mldsa))
            (let [epoch (long (or (get cmd-map "epoch") (:epoch cmd-map) (:epoch st) 0))
                  rebuilt (kp/rebuild-v0-to-mldsa65-rotation-bundle-from-keystore
                           existing-open
                           {:ed25519-pubkey-hex (:pubkey-hex identity)
                            :ed25519-privkey-bytes (:privkey-bytes identity)
                            :epoch epoch})]
              (if-not (:ok? rebuilt)
                (cb {:ok? false
                     :state st
                     :response {"ok" false
                                "error" (name (or (:error rebuilt) :principal-rotation-resubmit-failed))
                                "principal_id" (:principal-id existing-mldsa)}})
                (let [rot-env (hub-dispatch/build-principal-rotate-envelope
                               (:pubkey-hex identity)
                               (:privkey-bytes identity)
                               (or (:subnet-id st) "devnet.bitecho.org")
                               (:record rebuilt))
                      finish-resubmit! (fn [submitted?]
                                         (when-let [la (:live-mldsa65-atom identity)]
                                           (reset! la {:principal-id (:principal-id existing-mldsa)
                                                       :sig-alg (:sig-alg existing-mldsa)
                                                       :mldsa65-pk-hex (:pk-hex existing-mldsa)
                                                       :mldsa65-privkey-bytes (:private-key existing-mldsa)}))
                                         (cb {:ok? true
                                              :state st
                                              :response {"ok" true
                                                         "already_rotated" true
                                                         "resubmitted" true
                                                         "prev_principal_id" (:prev-principal-id rebuilt)
                                                         "principal_id" (:principal-id rebuilt)
                                                         "sig_alg" (:sig-alg rebuilt)
                                                         "epoch" epoch
                                                         "mesh_submitted" (boolean submitted?)
                                                         "keystore_security_tier" "encrypted-keystore-0600"
                                                         "path" enc-file}}))]
                  (if (and (string? relay-url) (not (str/blank? relay-url)))
                    (submit-relay-envelope! relay-url rot-env {:timeout-ms 5000}
                                            (fn [r] (finish-resubmit! (boolean (and (map? r) (or (true? (:ok r)) (true? (get r "ok"))))))))
                    (finish-resubmit! false)))))

            :else
            (let [epoch (long (or (get cmd-map "epoch") (:epoch cmd-map) (:epoch st) 0))
                  bundle (kp/build-v0-to-mldsa65-rotation-bundle
                          {:ed25519-pubkey-hex (:pubkey-hex identity)
                           :ed25519-privkey-bytes (:privkey-bytes identity)
                           :epoch epoch})]
              (if-not (:ok? bundle)
                (cb {:ok? false
                     :state st
                     :response {"ok" false "error" (name (or (:error bundle) :principal-rotation-failed))}})
                (let [seed (kp/extract-ed25519-seed (:privkey-bytes identity))
                      meta-merged (merge (when (map? existing-meta) existing-meta)
                                         {:cert-pem (get-in identity [:cert-data :cert])
                                          :key-pem (get-in identity [:cert-data :key])
                                          :fingerprint (:fingerprint identity)
                                          :ice-creds (:ice-creds identity)}
                                         (:metadata-patch bundle))
                      verify-open (write-sealed-keystore! enc-file
                                                          {:pubkey (:pubkey-hex identity)
                                                           :seed-bytes seed
                                                           :passphrase passphrase
                                                           :created-ms (.now js/Date)
                                                           :metadata meta-merged}
                                                          true)
                      verify-mldsa (when (:ok? verify-open) (kp/open-keystore-mldsa65 verify-open))]
                  (if-not (and (:ok? verify-open) (:ok? verify-mldsa) (:present? verify-mldsa))
                    (cb {:ok? false
                         :state st
                         :response (errors/canonical-error->wire (errors/canonical-error :keystore-unlock-failed {:detail "rotation-verify-failed"}))})
                    (let [st' (-> st
                                  (assoc :keystore-security-tier :encrypted-keystore-0600
                                         :principal-id (:principal-id bundle)
                                         :sig-alg "mldsa65")
                                  (update-in [:diagnostics :principal-rotated] (fnil inc 0)))
                          rot-env (hub-dispatch/build-principal-rotate-envelope
                                   (:pubkey-hex identity)
                                   (:privkey-bytes identity)
                                   (or (:subnet-id st') "devnet.bitecho.org")
                                   (:record bundle))
                          finish! (fn [submitted?]
                                    (when-let [la (:live-mldsa65-atom identity)]
                                      (reset! la {:principal-id (:principal-id verify-mldsa)
                                                  :sig-alg (:sig-alg verify-mldsa)
                                                  :mldsa65-pk-hex (:pk-hex verify-mldsa)
                                                  :mldsa65-privkey-bytes (:private-key verify-mldsa)}))
                                    (emit-stderr-diagnose! {:reason :principal-rotated
                                                            :principal-id (:principal-id bundle)
                                                            :path enc-file})
                                    (reset! state-atom st')
                                    (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil)))
                                    (cb {:ok? true
                                         :state st'
                                         :response {"ok" true
                                                    "rotated" true
                                                    "prev_principal_id" (:prev-principal-id bundle)
                                                    "principal_id" (:principal-id bundle)
                                                    "sig_alg" "mldsa65"
                                                    "epoch" epoch
                                                    "mesh_submitted" (boolean submitted?)
                                                    "keystore_security_tier" "encrypted-keystore-0600"
                                                    "path" enc-file}}))]
                      (if (and (string? relay-url) (not (str/blank? relay-url)))
                        (submit-relay-envelope! relay-url rot-env {:timeout-ms 5000}
                                                (fn [r] (finish! (boolean (and (map? r) (or (true? (:ok r)) (true? (get r "ok"))))))))
                        (finish! false)))))))))))

    ("provision-kem-keys" "rotate-kem-keys")
    (let [rotate? (boolean (or (= verb "rotate-kem-keys")
                               (true? (get cmd-map "rotate"))
                               (true? (:rotate cmd-map))))
          eff-state-dir (or state-dir (:state-dir opts) (.join node-path (.homedir node-os) ".bitecho-light"))
          identity-dir (.join node-path (str eff-state-dir) "identity")
          enc-file (.join node-path identity-dir "keystore.enc.edn")
          pw-file (or (get cmd-map "keystore_passphrase_file")
                      (get cmd-map "keystore-passphrase-file")
                      (get cmd-map "passphrase_file")
                      (get cmd-map "passphrase-file")
                      (:keystore-passphrase-file opts)
                      (:passphrase-file opts))
          {:keys [passphrase diagnostics]} (resolve-node-keystore-passphrase!
                                            {:passphrase (or (get cmd-map "passphrase") (:passphrase cmd-map) (:passphrase opts))
                                             :passphrase-file pw-file})
          st @state-atom]
      (doseq [d diagnostics] (emit-stderr-diagnose! d))
      (cond
        (not (.existsSync node-fs enc-file))
        (cb {:ok? false
             :state st
             :response {"ok" false
                        "cmd" verb
                        "error" "encrypted-keystore-required"
                        "detail" "keystore.enc.edn does not exist; run identity-migrate first"
                        "path" enc-file}})

        (str/blank? (str passphrase))
        (cb {:ok? false
             :state st
             :response {"ok" false
                        "cmd" verb
                        "error" "keystore-unlock-failed"
                        "detail" "missing-passphrase"}})

        :else
        (let [existing-ks (try (edn/read-string (.readFileSync node-fs enc-file "utf8"))
                               (catch :default _ nil))
              kem-seq-raw (or (get cmd-map "kem_seq")
                              (get cmd-map "kem-seq")
                              (:kem-seq cmd-map)
                              (:kem_seq cmd-map))
              kem-seq-num (when (some? kem-seq-raw)
                            (let [parsed (cond
                                           (integer? kem-seq-raw) (long kem-seq-raw)
                                           (and (string? kem-seq-raw) (re-matches #"[0-9]+" (str/trim kem-seq-raw)))
                                           (js/parseInt (str/trim kem-seq-raw) 10)
                                           :else nil)]
                              (if (and (some? parsed) (pos? parsed))
                                parsed
                                :invalid)))
              prov (cond
                     (= kem-seq-num :invalid)
                     {:ok? false :error :invalid-kem-seq}

                     (not (map? existing-ks))
                     {:ok? false :error :keystore-unlock-failed}

                     :else
                     (kp/provision-keystore-kem-keys
                      (cond-> {:keystore-map existing-ks
                               :passphrase passphrase
                               :iterations (long (or (:kdf-iterations opts) kp/min-kdf-iterations))
                               :rotate? rotate?
                               :now-ms (.now js/Date)}
                        (some? kem-seq-num) (assoc :kem-seq kem-seq-num))))]
          (if-not (:ok? prov)
            (cb {:ok? false
                 :state st
                 :response {"ok" false
                            "cmd" verb
                            "error" (name (or (:error prov) :kem-provision-failed))}})
            (let [persist-ok?
                  (if-not (:modified? prov)
                    true
                    (do
                      (node-shell/atomic-write-file! (str enc-file) (pr-str (:keystore-map prov)) 0600)
                      (let [reopen (try (kp/open-keystore-edn (edn/read-string (.readFileSync node-fs enc-file "utf8")) passphrase)
                                        (catch :default _ nil))
                            rekem (when (:ok? reopen) (kp/open-keystore-kem-keys reopen))]
                        (boolean (and (:ok? reopen)
                                      (:ok? rekem)
                                      (:present? rekem)
                                      (= (:kem-keys prov) (:kem-keys rekem)))))))]
              (if-not persist-ok?
                (cb {:ok? false
                     :state st
                     :response {"ok" false
                                "cmd" verb
                                "error" "keystore-kem-verify-failed"}})
                (let [kem-pub (:kem-keys prov)
                      mkeys (:member-keys prov)
                      st' (assoc st
                                 :kem-keys kem-pub
                                 :keystore-security-tier :encrypted-keystore-0600)]
                  (when-let [ka (:live-kem-keys-atom identity)]
                    (reset! ka {:kem-keys kem-pub
                                :kem-member-keys mkeys}))
                  (reset! state-atom st')
                  (when state-file
                    (try (save-light-state-async! state-file st') (catch :default _ nil)))
                  (cb {:ok? true
                       :state st'
                       :response {"ok" true
                                  "cmd" verb
                                  "provisioned" true
                                  "modified" (boolean (:modified? prov))
                                  "already_provisioned" (boolean (:already-provisioned? prov))
                                  "rotated" (boolean (and (:modified? prov) rotate?))
                                  "kem_keys" (sb/kem-keys->wire-map kem-pub)
                                  "keystore_security_tier" "encrypted-keystore-0600"
                                  "path" enc-file}}))))))))
    nil))

(defn pack-node-encrypted-backup
  "Node.js Light encrypted backup packer backed by `bitecho.backup.core` (Row 6)."
  [{:keys [key-provider state subnet-id slot seq now-ms]}]
  (backup/pack-encrypted-backup {:key-provider key-provider
                                 :state state
                                 :subnet-id (or subnet-id "bitecho.org/infra")
                                 :slot slot
                                 :seq (or seq (inc (long (or (:backup-seq state) 0))))
                                 :node-role :nodejs
                                 :now-ms (or now-ms (.now js/Date))}))

(defn restore-node-encrypted-backup
  "Node.js Light encrypted backup restore backed by `bitecho.backup.core` (Row 6)."
  [{:keys [key-provider local-state blob pointer slot min-expected-seq observed-hwm]}]
  (let [unpacked (backup/unpack-encrypted-backup {:key-provider key-provider
                                                  :blob blob
                                                  :pointer pointer
                                                  :slot slot
                                                  :min-expected-seq min-expected-seq})]
    (if-not (:ok? unpacked)
      {:ok? false :error (:error unpacked) :state local-state :effects (:effects unpacked)}
      (let [merged (backup/merge-restored-state local-state (:payload unpacked) observed-hwm)]
        {:ok? true
         :seq (:seq unpacked)
         :cid (:cid unpacked)
         :path (:path unpacked)
         :summary (:summary merged)
         :state (:state merged)
         :effects (:effects merged)}))))

;; =============================================================================
;; 4. Single-Authority Shell Lifecycle State Machine (Rules 4 & 5)
;; =============================================================================

(defn ordered-validator-candidates
  "Builds a deterministic, failover-prioritized list of validator candidate nodes."
  [bootstrap-descriptor home-set validator-cursor]
  (ln-shared/ordered-validator-candidates bootstrap-descriptor home-set validator-cursor))

(defn init-conn-state
  "Delegates to shared pure `.cljc` `bitecho.light-node.conn/init-conn-state` (`BIP-037` Wave 4 §A4)
   and attaches the live single-authority `runtime-adapter` shell lifecycle slot (`BIP-059-S6-5a`)."
  []
  (assoc (conn-core/init-conn-state)
         :shell-lifecycle (rt-adapter/init-shell-lifecycle {:peer-id :node-light-node})))

(defn transition-conn
  "Delegates to shared pure `.cljc` `bitecho.light-node.conn/transition-conn` (`BIP-037` Wave 4 §A4)."
  [conn event]
  (conn-core/transition-conn conn event))

(defn execute-conn-effects!
  "Executes boundary side-effects resulting from connection state machine transitions."
  ([effects] (execute-conn-effects! effects nil))
  ([effects opts]
   (doseq [eff effects]
     (case (:effect eff)
       :close-node
       (when-let [n (:node eff)]
         (try (api/close! n) (catch :default _ nil)))

       (:diagnose :ignore-stale)
       (do
         (when-let [dfn (:diagnose-fn opts)]
           (when (fn? dfn)
             (try (dfn eff) (catch :default _ nil))))
         (when-let [datom (:diagnostics-atom opts)]
           (when (satisfies? ISwap datom)
             (swap! datom (fn [curr] (vec (take-last 64 (conj (vec curr) eff))))))))

       nil))))

(defn apply-conn-event!
  "Atomically transitions `conn-atom` via `transition-conn`, executes effects outside the swap,
   and drives the live `runtime-adapter` lifecycle slot (`BIP-059-S6-5a`)."
  ([conn-atom event] (apply-conn-event! conn-atom event nil))
  ([conn-atom event opts]
   (let [effects (state-root/swap-transition! conn-atom #(transition-conn % event))]
     (execute-conn-effects! effects opts)
     (ln-shared/apply-shell-lifecycle-event! conn-atom :node-light-node event)
     @conn-atom)))

(defn load-transport-floor!
  "BIP-042 §2.4: Loads persisted generation-tagged anti-rollback floor snapshot
   (`transport-floor.edn`) into `conn-atom` via `:disco/floor-loaded` (never liveness)."
  [conn-atom state-dir opts]
  (ln-shared/load-transport-floor!
   conn-atom state-dir opts
   {:apply-conn-event! apply-conn-event!
    :floor-file-path #(.join node-path % "transport-floor.edn")
    :file-exists? #(.existsSync node-fs %)
    :read-utf8! #(.readFileSync node-fs % "utf8")}))

(defn save-transport-floor!
  "BIP-042 §2.4: Persists ONLY the generation-tagged anti-rollback floor snapshot
   (`disco/build-floor-snapshot`) to `transport-floor.edn`."
  [conn-atom state-dir]
  (ln-shared/save-transport-floor!
   conn-atom state-dir
   {:floor-file-path #(.join node-path % "transport-floor.edn")
    :write-utf8! #(.writeFileSync node-fs %1 %2 "utf8")}))

(defn select-node-transports
  "BIP-042 §2.4: Selects peer transports for the Node.js runtime via pure `disco/select-transports`."
  [conn-atom peer-pk opts]
  (let [{:keys [transports effects]} (disco/select-transports (:disco @conn-atom) peer-pk :node)]
    (execute-conn-effects! effects opts)
    transports))

(defn discover-peer-transports!
  "BIP-042 Stage 1: Feeds fetched `{:pointer :blob :seed-id}` capability descriptor responses
   for `peer-pk` into `conn-atom`'s single-authority `:disco` sub-reducer and executes
   resulting `:diagnose` effects."
  [conn-atom peer-pk responses now-ms opts]
  (doseq [{:keys [pointer blob seed-id]} responses]
    (apply-conn-event!
     conn-atom
     (disco/ingest-capability-pointer-response
      {:peer-pk peer-pk
       :pointer pointer
       :blob blob
       :now-ms now-ms
       :seed-id seed-id})
     opts))
  (:disco @conn-atom))

(defn fetch-and-discover-peer-transports!
  "BIP-042 Stage 1 (Node.js): Asynchronously fetches `bitecho.org/infra @ capability/<peer-pk>/transport`
   across seed `relay-urls` and dispatches responses into `discover-peer-transports!`."
  [conn-atom relay-urls peer-pk opts]
  (let [norm-path (str "capability/" peer-pk "/transport")]
    (doseq [rurl relay-urls]
      (when (and (string? rurl) (not (str/blank? rurl)))
        (let [base (str/replace (str/trim rurl) #"/+$" "")
              base (if (str/ends-with? base "/relay/v1")
                     (subs base 0 (- (count base) (count "/relay/v1")))
                     base)
              ptr-url (str base "/artifact/v1/pointer?subnet=" (js/encodeURIComponent "bitecho.org/infra")
                           "&path=" (js/encodeURIComponent norm-path))]
          (http-get-string!
           ptr-url 1500
           (fn [body-str]
             (when (string? body-str)
               (let [parsed (try (edn/read-string body-str) (catch :default _ nil))
                     ptr (:pointer parsed)
                     cid (or (:cid parsed) (:pointer/target ptr))]
                 (when (and (map? ptr) (string? cid))
                   (http-get-bytes!
                    (str base "/artifact/v1/blob/" cid) nil 1500
                    (fn [b-res]
                      (when-let [bs (and (map? b-res) (or (:bytes b-res) (:body b-res)))]
                        (discover-peer-transports!
                         conn-atom peer-pk
                         [{:pointer ptr :blob {:blob/cid cid :blob/bytes bs} :seed-id base}]
                         (.now js/Date) opts))))))))))))))

(defn conn-diagnostics-summary
  "Constructs diagnostic summary map from a connection state map."
  [conn]
  (ln-shared/conn-diagnostics-summary
   conn
   (fn [eng]
     {:dtls-version (dtls/negotiated-version eng)
      :dtls-group (dtls/negotiated-group eng)})))

(def ^:private mesh-chunk-handlers-atom (cursor process-runtime-atom [:mesh-chunk-handlers]))

(defn- try-dispatch-mesh-chunk-res!
  "Intercepts inbound `:artifact-blob-chunk-res` (BIP-022 Stage D.1) and `:rpc-res`
   (BIP-039 Wave D M1) frames strictly by `:req-id`.
   Returns true if handled, false otherwise. Emits counted Rule 5 diagnostics on error."
  ([payload]
   (try-dispatch-mesh-chunk-res! payload nil nil))
  ([payload state-atom event-out]
   (let [has-chunk? (boolean (seq @mesh-chunk-handlers-atom))
         has-rpc? (boolean (seq (get @process-runtime-atom :rpc-wire-callbacks)))]
     (when (or has-chunk? has-rpc?)
       (let [decoded (try (hub-pers/thaw-payload payload) (catch :default _ nil))]
         (cond
           (and has-rpc? (map? decoded) (= :rpc-res (:type decoded)))
           (let [req-id (str (:req-id decoded))
                 handler (get-in @process-runtime-atom [:rpc-wire-callbacks req-id])]
             (when (fn? handler)
               (swap! process-runtime-atom update :rpc-wire-callbacks dissoc req-id)
               (try
                 (handler decoded)
                 (catch :default e
                   (let [msg (or (ex-message e) (str e))]
                     (when state-atom
                       (swap! state-atom update-in [:diagnostics :wire-rpc-dispatch-error] (fnil inc 0)))
                     (when event-out
                       (event-out {"event" "diagnose"
                                   "reason" "wire-rpc-dispatch-error"
                                   "req_id" req-id
                                   "detail" msg})))))
               true))

           (and has-chunk? (map? decoded) (= :artifact-blob-chunk-res (:type decoded)))
           (let [req-id (:req-id decoded)
                 cid (str (:cid decoded))
                 handler (when req-id (get @mesh-chunk-handlers-atom req-id))]
             (when (fn? handler)
               (try
                 (handler decoded)
                 (catch :default e
                   (let [msg (or (ex-message e) (str e))]
                     (when state-atom
                       (swap! state-atom update-in [:diagnostics :mesh-chunk-dispatch-error] (fnil inc 0)))
                     (when event-out
                       (event-out {"event" "auto-update-diagnose"
                                   "reason" "mesh-chunk-dispatch-error"
                                   "cid" cid
                                   "detail" msg})))))
               true))))))))

(defn- sync-conn-diagnostics!
  "Synchronizes derived runtime liveness, conn-diagnostics, and live :runtime-ctx into `state-atom`."
  [state-atom conn-atom]
  (when (and state-atom conn-atom)
    (let [c @conn-atom
          diag (conn-diagnostics-summary c)
          mesh-summary (status-core/derive-node-mesh-summary {:conn c})
          open? (boolean (or (true? (:ok? c)) (#{:open :connected} (:phase c))))]
      (swap! state-atom (fn [st]
                          (-> st
                              (assoc :connected? open?
                                     :connection-error (when-not open? (:error c))
                                     :conn-diagnostics diag)
                              (update :runtime-ctx merge
                                      {:runtime :nodejs
                                       :conn (assoc c :diagnostics diag)
                                       :mesh-summary mesh-summary
                                       :connected? open?})))))))

(defn- record-conn-diagnostic!
  "Records a connection-level diagnostic failure into state-atom under :diagnostics."
  [state-atom tag info]
  (when state-atom
    (swap! state-atom (fn [st]
                        (-> st
                            (update-in [:diagnostics tag] (fnil inc 0))
                            (assoc-in [:diagnostics :last-diagnostic] {:effect :diagnose :tag tag :info info}))))))

(defn connection-live?
  "Checks if connection is marked ok and open, channel-id is present, and state is connected."
  [conn state]
  (and (boolean (:ok? conn))
       (or (nil? (:phase conn)) (= :open (:phase conn)))
       (not (false? (:connected? state)))
       (if-let [cid (:channel-id conn)]
         (if (satisfies? IDeref cid)
           (some? @cid)
           (some? cid))
         true)))

(defn send-all-envelopes!
  "Transmits all envelopes using `send-fn` and returns true only if all succeeded.
   Supports optional callback `(send-all-envelopes! send-fn envelopes cb)` chaining
   sequential delivery over async transports (such as HTTP gateway relay)."
  ([send-fn envelopes]
   (if (empty? envelopes)
     true
     (and (fn? send-fn)
          (every? true? (mapv #(boolean (send-fn %)) envelopes)))))
  ([send-fn envelopes cb]
   (if (empty? envelopes)
     (when (fn? cb) (cb true))
     (letfn [(step [rem]
               (if-let [env (first rem)]
                 (if (fn? send-fn)
                   (send-fn env (fn [ok?]
                                  (if ok?
                                    (step (rest rem))
                                    (when (fn? cb) (cb false)))))
                   (when (fn? cb) (cb false)))
                 (when (fn? cb) (cb true))))]
       (step (vec envelopes))))))

(defn build-reconnect-recovery-envelopes
  "Pure helper to build recovery envelopes upon reconnection."
  [state privkey-bytes]
  (ln-shared/build-reconnect-recovery-envelopes state privkey-bytes))

;; =============================================================================
;; 5. Async DataChannel Dialing, Validator Quorum Sync, & Directory Fetching
;; =============================================================================

(defn- dispatch-auto-reply!
  [envelopes send-fn-atom state-atom conn-atom event-out reconnect-fn conn-opts]
  (let [live? (and @send-fn-atom (not (false? (:connected? @state-atom))))
        sent? (when live?
                (send-all-envelopes! @send-fn-atom envelopes))]
    (when-not sent?
      (if reconnect-fn
        (reconnect-fn
         (fn [reconn]
           (when-not (and (:ok? reconn)
                          (send-all-envelopes! (:send-fn reconn) envelopes))
             (let [err (or (:error reconn) "connection-closed")]
               (when conn-atom
                 (apply-conn-event! conn-atom {:type :send-failed :error err} conn-opts))
               (when state-atom
                 (swap! state-atom assoc :connected? false :connection-error err))
               (sync-conn-diagnostics! state-atom conn-atom)
               (when event-out
                 (event-out {"event" "connection-failed" "connected" false "error" err}))))))
        (let [err "connection-closed"]
          (when conn-atom
            (apply-conn-event! conn-atom {:type :send-failed :error err} conn-opts))
          (when state-atom
            (swap! state-atom assoc :connected? false :connection-error err))
          (sync-conn-diagnostics! state-atom conn-atom)
          (when event-out
            (event-out {"event" "connection-failed" "connected" false "error" err})))))))

(defn- node-transport-ip
  [dc-node]
  (defense/extract-transport-ip
   (or (when-let [ra (:remote-addr dc-node)]
         (if (satisfies? IDeref ra) @ra ra))
       (:routing-key dc-node))))

(defn make-client-callbacks
  "Creates callback handlers for client DataChannel connection on Node.js, delegating to `ln-shared/make-client-callbacks`."
  [client-node channel-id on-connected send-fn-atom ctx]
  (ln-shared/make-client-callbacks
   client-node channel-id on-connected send-fn-atom ctx
   {:apply-conn-event! apply-conn-event!
    :sync-conn-diagnostics! sync-conn-diagnostics!
    :create-data-channel! api/create-data-channel!
    :try-dispatch-chunk-res! try-dispatch-mesh-chunk-res!
    :with-state-lock! (fn [_c f] (f))
    :node-transport-ip node-transport-ip
    :execute-cache-effects! (fn [sf effs sa] (reset! sa (execute-cache-effects! sf @sa effs {:state-atom sa})))
    :save-state-async! save-light-state-async!
    :dial-p2p-peer! dial-p2p-peer!
    :send-routed-envelopes! send-routed-envelopes!
    :dispatch-auto-reply! dispatch-auto-reply!
    :on-close-pre! #(on-connected :connect-failed)
    :proactive-reconnect! (fn [rfn _c] (rfn (fn [_] nil)))}))

(defn dial-single-node!
  "Dials a single validator node via `datachannel.api` (UDP, TCP, or HTTP CONNECT proxy) on Node.js
   and invokes `(cb {:ok? true ...})` or `(cb {:ok? false :error ...})`."
  [identity node opts cb]
  (let [client-node (api/create-node (light-rt/build-validator-node-config identity node opts nil))
        channel-id (make-io-cell nil)
        send-fn-atom (make-io-cell nil)
        settled? (make-io-cell false)
        timer-atom (make-io-cell nil)
        send-fn (ln-shared/make-validator-send-fn
                 client-node channel-id opts
                 {:bytes-pred #(instance? js/Uint8Array %) :api-send! api/send!
                  :apply-conn-event! apply-conn-event! :sync-conn-diagnostics! sync-conn-diagnostics!})
        _ (reset! send-fn-atom send-fn)
        settle! (fn [res]
                  (when (cas! settled? false true)
                    (when-let [t @timer-atom] (js/clearTimeout t) (reset! timer-atom nil))
                    (cb (ln-shared/dial-single-node-outcome res client-node channel-id send-fn api/close!))))
        callbacks (make-client-callbacks client-node channel-id settle! send-fn-atom (assoc opts :identity identity))
        transport (:transport opts)
        remote-sdp (light-rt/build-validator-remote-sdp node opts normalize-fingerprint #(resolve-proxy-url nil))]
    (reset! timer-atom (js/setTimeout #(settle! :timeout) (long (or (:timeout-ms opts) 8000))))
    (try
      (if (or (= transport :tcp) (= transport :connect))
        (api/start-tcp! client-node remote-sdp callbacks)
        (api/start! client-node remote-sdp callbacks))
      (api/set-max-message-size! client-node)
      (catch :default _ (settle! :connect-failed)))))

(defn connect-validators!
  "Establishes WebRTC DataChannel connection to validators in `bootstrap-descriptor` on Node.js,
   delegating failover orchestration to `ln-shared/connect-validators!`."
  [identity bootstrap-descriptor opts cb]
  (ln-shared/connect-validators!
   identity bootstrap-descriptor opts
   {:make-relay-send-fn
    (fn [relay-url o]
      (let [queue-atom (make-io-cell #queue [])
            in-flight? (make-io-cell false)
            state-atom (:state-atom o)
            drain! (fn drain! []
                     (if (empty? @queue-atom)
                       (reset! in-flight? false)
                       (let [[env send-cb] (peek @queue-atom)]
                         (submit-relay-envelope!
                          relay-url env o
                          (fn [r]
                            (let [ok? (true? (or (get r "ok") (:ok r)))
                                  err (when-not ok? (or (get r "error") (:error r) "relay-send-failed"))]
                              (when-not ok?
                                (record-conn-diagnostic! state-atom :validator-relay-send-failed {:error err}))
                              (swap! queue-atom pop)
                              (when send-cb
                                (send-cb (if ok?
                                           {:ok? true}
                                           {:ok? false
                                            :error err
                                            :permanent? (hub-storage/permanent-relay-send-error? err)})))
                              (drain!)))))))]
        (fn [env & [send-cb]]
          (swap! queue-atom conj [env send-cb])
          (when (cas! in-flight? false true) (drain!))
          true)))
    :validate-node-fingerprints ln-shared/validate-node-fingerprints
    :invoke-custom-dialer! (fn [dialer id bs o on-res] (dialer id bs o on-res))
    :ordered-validator-candidates ordered-validator-candidates
    :dial-single-node! dial-single-node!}
   cb))

(defn query-validator-chain-state!
  "Dials a single validator node over Port 5010/DTLS on Node.js, sends `:query-chain-state`,
   and invokes `(cb snap)` with the signed `:chain-state-snapshot` map (or nil on timeout/error)."
  [identity node pubkey privkey-bytes opts cb]
  (let [client-node (api/create-node (light-rt/build-validator-node-config identity node opts (generate-random-ice-creds)))
        settled? (make-io-cell false)
        timer-atom (make-io-cell nil)
        settle! (fn [val]
                  (when (cas! settled? false true)
                    (when-let [t @timer-atom] (js/clearTimeout t) (reset! timer-atom nil))
                    (try (api/close! client-node) (catch :default _ nil))
                    (cb val)))
        nonce (or (:nonce opts) (str (js/Date.now) "-" (.toString (.randomBytes node-crypto 8) "hex")))
        transport (or (:transport opts) :datachannel)
        remote-sdp (light-rt/build-validator-remote-sdp node opts normalize-fingerprint #(resolve-proxy-url nil))
        callbacks (ln-shared/make-chain-state-query-callbacks
                   client-node identity pubkey privkey-bytes nonce settle!
                   {:api-send! api/send! :bytes-pred #(instance? js/Uint8Array %)})]
    (reset! timer-atom (js/setTimeout #(settle! nil) (long (or (:timeout-ms opts) 4000))))
    (try
      (if (or (= transport :tcp) (= transport :connect))
        (api/start-tcp! client-node remote-sdp callbacks)
        (api/start! client-node remote-sdp callbacks))
      (api/set-max-message-size! client-node)
      (catch :default _ (settle! nil)))))

(defn fetch-inband-chain-state-quorum!
  "Queries all validator nodes in `bootstrap` in parallel and verifies quorum via `hub-sync/verify-chain-state-quorum`."
  [identity bootstrap pubkey privkey-bytes opts cb]
  (if-let [fetcher (:inband-snapshot-fetcher opts)]
    (let [res (fetcher pubkey)]
      (if (and (map? res) (contains? res :ok?) (false? (:ok? res)))
        (cb res)
        (let [snaps (if (map? res) (or (:snapshots res) [res]) res)
              snap-ep (reduce max 0 (map #(long (or (:finalized-epoch %) (get % "finalized-epoch") (get % "finalized_epoch") 0)) snaps))
              trusted (hub-sync/trusted-validators-for-epoch (or (:state opts) {:bootstrap bootstrap}) snap-ep)
              q-opts (assoc opts
                            :expected-pubkey pubkey
                            :trusted-validators trusted
                            :min-finalized-epoch (or (:min-finalized-epoch opts) 0))]
          (cb (if (empty? snaps)
                {:ok? false :error "no-inband-snapshots-returned"}
                (hub-sync/verify-chain-state-quorum snaps q-opts))))))
    (let [nodes (vec (vals (:nodes bootstrap)))]
      (if (empty? nodes)
        (cb {:ok? false :error "empty-bootstrap-nodes"})
        (let [timeout-ms (or (:timeout-ms opts) 4000)
              nonce (str (js/Date.now) "-" (.toString (.randomBytes node-crypto 8) "hex"))
              q-opts (assoc opts :timeout-ms timeout-ms :nonce nonce)
              remaining (make-io-cell (count nodes))
              results (make-io-cell [])
              trusted (set (keep :pubkey nodes))
              verify-opts (assoc opts
                                 :expected-pubkey pubkey
                                 :expected-nonce nonce
                                 :trusted-validators trusted
                                 :min-finalized-epoch (or (:min-finalized-epoch opts) 0))]
          (doseq [node nodes]
            (query-validator-chain-state!
             identity node pubkey privkey-bytes q-opts
             (fn [snap]
               (when snap
                 (swap! results conj snap))
               (when (zero? (swap! remaining dec))
                 (let [snaps @results]
                   (if (empty? snaps)
                     (cb {:ok? false :error "no-inband-snapshots-returned"})
                     (let [snap-ep (reduce max 0 (map #(long (or (:finalized-epoch %) (get % "finalized-epoch") (get % "finalized_epoch") 0)) snaps))
                           trusted' (hub-sync/trusted-validators-for-epoch (or (:state opts) {:bootstrap bootstrap}) snap-ep)]
                       (cb (hub-sync/verify-chain-state-quorum snaps (assoc verify-opts :trusted-validators trusted')))))))))))))))

(defn fetch-validator-accountz!
  "Fallback HTTP `/accountz` fetcher across validator candidates."
  [bootstrap pubkey opts cb]
  (if-let [fetcher (:accountz-fetcher opts)]
    (cb (fetcher pubkey))
    (let [candidates (ordered-validator-candidates bootstrap nil 0)]
      (letfn [(step [rem-cands]
                (if-let [cand (first rem-cands)]
                  (let [ip (:ip cand)
                        http-port (or (:http-port cand) (:http_port cand) 8080)
                        url-str (str "http://" ip ":" http-port "/accountz?pubkey=" pubkey)]
                    (http-get-string!
                     url-str 1500
                     (fn [body]
                       (let [parsed (when body (try (edn/read-string body) (catch :default _ nil)))]
                         (if (map? parsed)
                           (cb parsed)
                           (step (rest rem-cands)))))))
                  (cb nil)))]
        (step candidates)))))

(defn maybe-sync-account-state!
  "Wire-first chain-state 2f+1 quorum sync on Node.js (tries in-band validator quorum first,
   falling back to HTTPS `/relay/v1/chain-state` with counted `:chain-state-http-fallback`
   unless explicit `--relay-only` is set). Delegates to `ln-shared/maybe-sync-account-state!`."
  [state-atom bootstrap pubkey privkey-bytes opts cb]
  (let [opts' (if (and (not (:relay-url opts)) (:relay_url opts))
                (assoc opts :relay-url (:relay_url opts))
                opts)]
    (ln-shared/maybe-sync-account-state!
     state-atom bootstrap pubkey privkey-bytes opts'
     {:gen-nonce! #(str (js/Date.now) "-" (.toString (.randomBytes node-crypto 8) "hex"))
      :infer-bootstrap-relay-url (fn [bs o] (light-rt/resolve-effective-relay-url o bs nil))
      :fetch-relay-chain-state! (fn [url ropts on-res]
                                  (fetch-relay-chain-state!
                                   url (merge opts' ropts)
                                   (fn [resp]
                                     (let [raw-snaps (vec (or (get resp "snapshots") (get resp :snapshots)))
                                           parsed (mapv #(if (string? %) (try (edn/read-string %) (catch :default _ %)) %) raw-snaps)]
                                       (on-res (assoc (or resp {}) "snapshots" parsed))))))
      :fetch-inband-quorum! fetch-inband-chain-state-quorum!}
     cb)))

(defn query-validator-statusz!
  "Dials a single validator/relay node over Port 5010/DTLS on Node.js, sends a signed
   `:rpc-req` `:statusz` frame, and invokes `(cb res)` with the matching `:rpc-res`
   (or nil on timeout/error)."
  [identity node req opts cb]
  (let [client-node (api/create-node (light-rt/build-validator-node-config identity node opts (generate-random-ice-creds)))
        settled? (make-io-cell false)
        timer-atom (make-io-cell nil)
        settle! (fn [val]
                  (when (cas! settled? false true)
                    (when-let [t @timer-atom] (js/clearTimeout t) (reset! timer-atom nil))
                    (try (api/close! client-node) (catch :default _ nil))
                    (cb val)))
        transport (or (:transport opts) :datachannel)
        remote-sdp (light-rt/build-validator-remote-sdp node opts normalize-fingerprint #(resolve-proxy-url nil))
        callbacks (ln-shared/make-statusz-query-callbacks
                   client-node identity req settle!
                   {:api-send! api/send! :bytes-pred #(instance? js/Uint8Array %)})]
    (reset! timer-atom (js/setTimeout #(settle! nil) (long (or (:timeout-ms opts) 4000))))
    (try
      (if (or (= transport :tcp) (= transport :connect))
        (api/start-tcp! client-node remote-sdp callbacks)
        (api/start! client-node remote-sdp callbacks))
      (api/set-max-message-size! client-node)
      (catch :default _ (settle! nil)))))

(defn query-statusz!
  "Wire-first `:statusz` RPC query on Node.js: prefers `:wire-send!` or `query-validator-statusz!`
   (`:rpc-req :statusz` over Port 5010/DTLS), falling back to HTTP `GET <url>/statusz` with counted
   `:statusz-http-fallback` (honoring explicit `--relay-only`). Delegates to `ln-shared/query-statusz-wire-first!`."
  [state-atom opts cb]
  (let [wire-fn (or (:wire-send! opts)
                    (when (and (:identity opts) (:node opts))
                      (fn [req on-res]
                        (query-validator-statusz!
                         (:identity opts) (:node opts) req opts
                         (fn [res]
                           (if (and (map? res) (:ok? res))
                             (on-res {:ok? true :data (:data res)})
                             (on-res {:ok? false :error (or (:error res) :statusz-wire-timeout)})))))))]
    (ln-shared/query-statusz-wire-first!
     state-atom
     (assoc opts :wire-available? (boolean (and (not (:relay-only? opts))
                                                (fn? wire-fn))))
     {:query-wire-statusz! (fn [req on-res]
                             (if (fn? wire-fn)
                               (wire-fn req on-res)
                               (on-res {:ok? false :error :wire-adapter-not-configured})))
      :fetch-http-statusz! (fn [base-url on-res]
                             (let [clean (relay/normalize-relay-base-url base-url)
                                   url (when clean (str clean "/statusz"))]
                               (if-not url
                                 (on-res {:ok? false :error :invalid-http-statusz-url})
                                 (http-get-json!
                                  url (or (:timeout-ms opts) 5000)
                                  (fn [resp]
                                    (if (map? resp)
                                      (on-res {:ok? true :data resp})
                                      (on-res {:ok? false :error :statusz-http-failed})))))))}
     cb)))

(defn handle-node-statusz!
  "Production CLI handler for `ctl statusz` / one-shot `statusz` on Node.js."
  [cmd-map state-atom identity relay-url opts on-done]
  (let [st @state-atom
        prep (hub-ops/prepare-statusz-query st cmd-map (assoc opts :relay-url (or (:relay-url opts) relay-url)))
        target-node (hub-ops/resolve-statusz-target-node st prep opts)
        q-opts (cond-> (merge opts prep {:identity identity})
                 (map? target-node) (assoc :node target-node))]
    (query-statusz!
     state-atom q-opts
     (fn [outcome]
       (on-done {:state @state-atom
                 :response (hub-ops/format-statusz-response outcome)
                 :effects []
                 :net-envelopes []
                 :stdout-events []})))))

(defn- settle-rpc-on-runtime!
  "Settles an in-flight RPC response on `runtime-atom` via `transport-rpc/reduce-rpc-client`
   so `[:rpc :pending]` never leaks (BIP-039 Wave C M1 / Rules 4 & 5)."
  [runtime-atom sent-gen rpc-res]
  (when runtime-atom
    (swap! runtime-atom
           (fn [rt]
             (let [[rpc' _effs] (transport-rpc/reduce-rpc-client
                                 (:rpc rt)
                                 {:type :recv-res
                                  :gen sent-gen
                                  :res rpc-res})]
               (assoc rt :rpc rpc'))))))

(defn tick-rpc-timeouts!
  "Periodic maintenance hook evicting timed-out in-flight RPCs from `runtime-atom`."
  [runtime-atom now-ms]
  (when runtime-atom
    (swap! runtime-atom
           (fn [rt]
             (let [[rpc' _effs] (transport-rpc/reduce-rpc-client
                                 (:rpc rt)
                                 {:type :tick-timeout :now-ms now-ms})]
               (assoc rt :rpc rpc'))))))

(defn reset-rpc-transport!
  "Fails all prior-generation in-flight RPCs loudly on link reset (Rules 4 & 5)."
  [runtime-atom reason]
  (when runtime-atom
    (swap! runtime-atom
           (fn [rt]
             (let [[rpc' _effs] (transport-rpc/reduce-rpc-client
                                 (:rpc rt)
                                 {:type :transport-reset :reason (or reason :link-closed)})]
               (assoc rt :rpc rpc'))))))

(defn send-rpc!
  "BIP-039 Wave C (Pillar 1): Pluggable transport-agnostic RPC client adapter.
   Uses `bitecho.transport.rpc/select-transport-route` + `reduce-rpc-client` on the
   single-authority `runtime-atom` `:rpc` slice (zero new atoms):
   - `:wire` (default when UDP/DataChannel open): transmits via `(:wire-send! opts)` with 0 HTTP sockets.
   - `:http` (fallback when wire closed or `:relay-only?`): POSTs signed Fressian `:rpc-req` to `<http-url>/relay/v1/send`.
   - `:none`: fails closed immediately with `:no-transport-available`.
   Always settles `[:rpc :pending]` via `:recv-res` and validates responses via `json-map->rpc-res`."
  [runtime-atom req opts cb]
  (let [v (transport-rpc/validate-rpc-req req)]
    (if-not (:ok? v)
      (cb (assoc (transport-rpc/make-rpc-res (or (:req-id req) "") false {} (:error v))
                 :diagnose (:diagnose v)))
      (let [route-info (transport-rpc/select-transport-route
                        {:wire-open? (boolean (:wire-open? opts))
                         :http-url (:http-url opts)
                         :relay-only? (boolean (:relay-only? opts))})]
        (case (:route route-info)
          :none
          (cb (assoc (transport-rpc/make-rpc-res (:req-id req) false {} (:error route-info))
                     :diagnose (:diagnose route-info)))

          :wire
          (let [now-ms (.now js/Date)
                sent-gen (long (or (when runtime-atom (get-in @runtime-atom [:rpc :generation])) 1))
                _ (when runtime-atom
                    (swap! runtime-atom
                           (fn [rt]
                             (let [[rpc' _] (transport-rpc/reduce-rpc-client
                                             (:rpc rt)
                                             {:type :send-req
                                              :req-id (:req-id req)
                                              :op (:op req)
                                              :route :wire
                                              :now-ms now-ms
                                              :timeout-ms (or (:timeout-ms opts) 15000)})]
                               (assoc rt :rpc rpc')))))
                wire-fn (:wire-send! opts)
                done! (fn [res-map]
                        (let [final-res (if (:ok? (transport-rpc/validate-rpc-res res-map))
                                          res-map
                                          (transport-rpc/make-rpc-res (:req-id req) false {} :invalid-wire-rpc-res))]
                          (settle-rpc-on-runtime! runtime-atom sent-gen final-res)
                          (cb final-res)))]
            (if (fn? wire-fn)
              (wire-fn req done!)
              (done! (transport-rpc/make-rpc-res (:req-id req) false {} :wire-adapter-not-configured))))

          :http
          (let [now-ms (.now js/Date)
                sent-gen (long (or (when runtime-atom (get-in @runtime-atom [:rpc :generation])) 1))
                _ (when runtime-atom
                    (swap! runtime-atom
                           (fn [rt]
                             (let [[rpc' _] (transport-rpc/reduce-rpc-client
                                             (:rpc rt)
                                             {:type :send-req
                                              :req-id (:req-id req)
                                              :op (:op req)
                                              :route :http
                                              :now-ms now-ms
                                              :timeout-ms (or (:timeout-ms opts) 15000)})]
                               (assoc rt :rpc rpc')))))
                endpoint (:endpoint route-info)
                pub-hex (or (:pubkey opts)
                            (when runtime-atom (get-in @runtime-atom [:core :pubkey])))
                priv-bytes (:privkey-bytes opts)
                [signer-pub signer-priv] (if (and (string? pub-hex) priv-bytes)
                                           [pub-hex priv-bytes]
                                           (let [kp (crypto/generate-keypair)]
                                             [(basalt/bytes->hex (:public kp)) (:private kp)]))
                signed-env (hub-dispatch/wrap-agent-event-with-opts core-mesh/wrap-agent-event req signer-pub signer-priv nil (select-keys opts [:envelope-v2-emit? :env2-state :peer-id :subnet-subscriber-ids :subnet-min-version :net-uri :mldsa65-signer :to :epoch]))
                wire-bytes (core-mesh/encode-agent-envelope-wire signed-env)
                body-buf (.from (.-Buffer js/globalThis) wire-bytes)]
            (http-post-json!
             endpoint body-buf {"Content-Type" "application/octet-stream"} (or (:timeout-ms opts) 15000)
             (fn [resp-body]
               (let [final-res (if (string? resp-body)
                                 (let [parsed (try (js->clj (js/JSON.parse resp-body))
                                                   (catch :default _ nil))
                                       res-hex (when (map? parsed) (get parsed "rpc_res_hex"))
                                       decoded (when (string? res-hex)
                                                 (try (fressian/decode-wire (basalt/hex->bytes res-hex))
                                                      (catch :default _ nil)))]
                                   (cond
                                     (and (map? decoded) (:ok? (transport-rpc/validate-rpc-res decoded)))
                                     decoded

                                     (map? parsed)
                                     (let [norm (transport-rpc/json-map->rpc-res parsed)]
                                       (if (:ok? norm)
                                         (:res norm)
                                         (transport-rpc/make-rpc-res (:req-id req) false {} :invalid-http-rpc-res)))

                                     :else
                                     (transport-rpc/make-rpc-res (:req-id req) false {} :invalid-http-rpc-json)))
                                 (transport-rpc/make-rpc-res (:req-id req) false {} :http-rpc-failed))]
                 (settle-rpc-on-runtime! runtime-atom sent-gen final-res)
                 (cb final-res))))))))))

(defn fetch-directory-descriptor!
  "Fetches and parses a directory descriptor for `nickname` under `domain`.
   BIP-039 Wave C (H1.1 / welcome-01 Friction #4): tries pluggable `send-rpc!`
   (`:directory-lookup` over `:wire` DataChannel with 0 HTTP sockets or `POST /relay/v1/send`)
   first, falling back to transitional legacy `GET /directory/v1/...` during rolling upgrade."
  [domain nickname opts cb]
  (if-let [custom-fetcher (:directory-fetcher opts)]
    (try
      (let [res (custom-fetcher domain nickname)]
        (cb (cond
              (map? res) res
              (string? res) (hub-identity/parse-directory-descriptor-text res)
              :else nil)))
      (catch :default _ (cb nil)))
    (let [dom (if (or (nil? domain) (str/blank? domain)) "bitecho.org" (str/trim domain))
          net-uri (or (:network-uri opts) "bitecho.org")
          url-v1 (str "https://" dom "/directory/v1/" net-uri "/" nickname)
          url1 (str "https://" dom "/directory/" nickname ".json")
          url2 (str "https://" dom "/" nickname)
          local-path (.join node-path "devnet" "directory" (str nickname ".json"))
          legacy-fallback!
          (fn []
            (http-get-string!
             url-v1 4000
             (fn [body-v1]
               (if-let [dv1 (when body-v1 (hub-identity/parse-directory-descriptor-text body-v1))]
                 (cb dv1)
                 (http-get-string!
                  url1 4000
                  (fn [body1]
                    (if-let [d1 (when body1 (hub-identity/parse-directory-descriptor-text body1))]
                      (cb d1)
                      (http-get-string!
                       url2 4000
                       (fn [body2]
                         (if-let [d2 (when body2 (hub-identity/parse-directory-descriptor-text body2))]
                           (cb d2)
                           (if (.existsSync node-fs local-path)
                             (cb (hub-identity/parse-directory-descriptor-text (.readFileSync node-fs local-path "utf8")))
                             (cb nil))))))))))))
          rpc-req (transport-rpc/make-rpc-req
                   (str "dir-" (.now js/Date))
                   :directory-lookup
                   {:domain net-uri :nickname nickname :name (str net-uri "/" nickname)})
          wire-open? (let [wo (:wire-open? opts)]
                       (if (fn? wo) (boolean (wo)) (boolean wo)))
          rpc-pubkey (or (:pubkey opts) (get-in opts [:identity :pubkey-hex]) (get-in opts [:identity :pubkey]))
          rpc-privkey (or (:privkey-bytes opts) (get-in opts [:identity :privkey-bytes]))
          http-rpc-fallback!
          (fn []
            (send-rpc!
             (:runtime-atom opts)
             (transport-rpc/make-rpc-req
              (str "dir-http-" (.now js/Date))
              :directory-lookup
              {:domain net-uri :nickname nickname :name (str net-uri "/" nickname)})
             {:wire-open? false
              :http-url (str "https://" dom)
              :relay-only? true
              :pubkey rpc-pubkey
              :privkey-bytes rpc-privkey
              :timeout-ms 4000}
             (fn [http-res]
               (let [desc (or (get-in http-res [:data :descriptor])
                              (get-in http-res [:data "descriptor"]))]
                 (if (and (:ok? http-res) (map? desc) (seq desc))
                   (cb desc)
                   (legacy-fallback!))))))]
      (send-rpc!
       (:runtime-atom opts)
       rpc-req
       {:wire-open? wire-open?
        :wire-send! (:wire-send! opts)
        :http-url (str "https://" dom)
        :relay-only? (boolean (:relay-only? opts))
        :pubkey rpc-pubkey
        :privkey-bytes rpc-privkey
        :timeout-ms 4000}
       (fn [rpc-res]
         (let [desc (or (get-in rpc-res [:data :descriptor])
                        (get-in rpc-res [:data "descriptor"]))]
           (cond
             (and (:ok? rpc-res) (map? desc) (seq desc))
             (cb desc)

             ;; M1: if :wire failed/timed out, fail over to POST /relay/v1/send before legacy HTTP
             wire-open?
             (http-rpc-fallback!)

             :else
             (legacy-fallback!))))))))

;; =============================================================================
;; 6. JSONL Output, `wait-event`, `serve`, & `one-shot` Execution Modes
;; =============================================================================

(def waitable-event-types
  "Set of incoming asynchronous event types eligible to wake `wait-event`."
  hub-ops/waitable-event-types)

(defn event-matches-wait-filter?
  "Delegates to unified pure `.cljc` core `hub-ops/event-matches-wait-filter?`
   (supporting `broadcast_seq` and `config/equivalent-subnet-id?`)."
  [evt opts]
  (hub-ops/event-matches-wait-filter? evt opts))

(defn- write-json-str
  [data]
  (js/JSON.stringify (clj->js data)))

(def ^:private log-sanitize-opts
  {:size-key "size_bytes" :cid-key "cid" :media-type-key "media_type"})

(defn append-event-jsonl!
  "BIP-025 §5.2 (V1): Appends a single JSON object line to `events-out-path` with a `timestamp_ms` field,
   enforcing bounded atomic rotate-1 (`<path> -> <path>.1`) when size exceeds `--max-events-log-bytes`
   (default 32 MiB), emitting counted `:events-log-rotated`."
  ([events-out-path data]
   (append-event-jsonl! events-out-path data nil))
  ([events-out-path data opts]
   (when (and (some? events-out-path) (not (str/blank? (str events-out-path))) (map? data))
     (let [p (str events-out-path)
           parent (.dirname node-path p)
           _ (when parent (.mkdirSync node-fs parent #js {:recursive true}))
           safe-data (status-core/sanitize-log-payload data log-sanitize-opts)
           enriched (if (or (contains? safe-data "timestamp_ms") (contains? safe-data :timestamp-ms))
                      safe-data
                      (assoc safe-data "timestamp_ms" (js/Date.now)))
           line (str (write-json-str enriched) "\n")
           line-bytes (.-length (js/Buffer.from line "utf8"))
           max-bytes (max 1 (long (or (:max-events-log-bytes opts)
                                      (:events-log-max-bytes @light-runtime-telemetry-atom)
                                      cli/default-max-events-log-bytes)))
           cur-size (if (.existsSync node-fs p)
                      (try (.-size (.statSync node-fs p)) (catch :default _ 0))
                      0)]
       (when (and (pos? cur-size) (> (+ cur-size line-bytes) max-bytes))
         (let [rot-path (str p ".1")]
           (.renameSync node-fs p rot-path)
           (swap! light-runtime-telemetry-atom update-in [:diagnostics :events-log-rotated] (fnil inc 0))
           (when-let [st-atom (:state-atom opts)]
             (swap! st-atom update-in [:diagnostics :events-log-rotated] (fnil inc 0)))
           (try
             (emit-stderr-diagnose! {:reason :events-log-rotated :path rot-path})
             (catch :default _ nil))))
       (.appendFileSync node-fs p line "utf8")
       (swap! light-runtime-telemetry-atom assoc
              :events-log-bytes (if (and (pos? cur-size) (> (+ cur-size line-bytes) max-bytes))
                                  line-bytes
                                  (+ cur-size line-bytes))
              :events-log-max-bytes max-bytes)))))

(def ^:private events-out-error-count-atom (cursor process-runtime-atom [:telemetry :events-out-errors]))

(defn emit-json-line!
  "Writes `data` as a JSON line to `process.stdout` and optionally mirrors to `events-out-path`.
   Sanitizes raw byte arrays so `artifact-replicated` / `put` logs never dump raw Uint8Arrays.
   Never swallows `append-event-jsonl!` I/O errors silently (Rule 5 / BIP-020 Catch 4)."
  ([data] (emit-json-line! data nil nil))
  ([data events-out-path] (emit-json-line! data events-out-path nil))
  ([data events-out-path state-atom]
   (let [safe-data (status-core/sanitize-log-payload data log-sanitize-opts)]
     (.write (.-stdout js/process) (str (write-json-str safe-data) "\n"))
     (when events-out-path
       (try
         (append-event-jsonl! events-out-path safe-data)
         (catch :default err
           (swap! events-out-error-count-atom inc)
           (when state-atom
             (swap! state-atom (fn [st]
                                 (-> st
                                     (update-in [:diagnostics :events-out-write-failed] (fnil inc 0))
                                     (update-in [:diagnostics :dropped] (fnil inc 0))))))
           (try
             (.write (.-stderr js/process)
                     (str "WARN: append-event-jsonl! failed for " events-out-path ": " err "\n"))
             (catch :default _ nil))))))))

(defn read-new-cmd-file-lines!
  "Reads newly appended complete UTF-8 lines or balanced JSON objects from `cmd-file-path` starting at byte `offset`."
  [cmd-file-path offset]
  (let [p (str cmd-file-path)]
    (if-not (.existsSync node-fs p)
      {:lines [] :next-offset offset}
      (let [stat (.statSync node-fs p)
            len (.-size stat)
            safe-off (if (< len offset) 0 offset)]
        (if (<= len safe-off)
          {:lines [] :next-offset safe-off}
          (let [rem (- len safe-off)
                buf (js/Buffer.alloc rem)
                fd (.openSync node-fs p "r")]
            (try
              (let [read-n (.readSync node-fs fd buf 0 rem safe-off)]
                (if (<= read-n 0)
                  {:lines [] :next-offset safe-off}
                  (let [last-nl (loop [idx (dec read-n)]
                                  (cond
                                    (neg? idx) -1
                                    (= (.readUInt8 buf idx) 10) idx
                                    :else (recur (dec idx))))
                        nl-consumed (if (neg? last-nl) 0 (inc last-nl))
                        nl-text (when (pos? nl-consumed)
                                  (.toString buf "utf8" 0 nl-consumed))
                        nl-lines (if nl-text
                                   (mapcat cli/split-jsonl-commands (str/split-lines nl-text))
                                   [])
                        trailing-len (- read-n nl-consumed)
                        trailing-text (when (pos? trailing-len)
                                        (.toString buf "utf8" nl-consumed read-n))
                        trailing-cmds (when (seq trailing-text)
                                        (cli/split-jsonl-commands trailing-text))
                        trailing-consumed (if (seq trailing-cmds)
                                            (let [last-cmd (last trailing-cmds)
                                                  last-idx (.lastIndexOf trailing-text last-cmd)]
                                              (if (>= last-idx 0)
                                                (let [sub (.substring trailing-text 0 (+ last-idx (count last-cmd)))]
                                                  (.-length (js/Buffer.from sub "utf8")))
                                                0))
                                            0)
                        total-consumed (+ nl-consumed trailing-consumed)
                        all-lines (vec (concat nl-lines (when (pos? trailing-consumed) trailing-cmds)))]
                    (if (zero? total-consumed)
                      {:lines [] :next-offset safe-off}
                      {:lines (->> all-lines (map str/trim) (remove str/blank?) vec)
                       :next-offset (+ safe-off total-consumed)}))))
              (finally
                (try (.closeSync node-fs fd) (catch :default _ nil))))))))))

(defn read-new-cmd-file-lines-with-ino!
  "BIP-025 §5.2 (V1): Inode-aware reader across atomic `<path> -> <path>.1` rotations.
   Tracks `{:offset :ino}`; when inode changes, drains any unread tail from `<path>.1` matching
   `last-ino` before resetting to `{:offset 0 :ino new-ino}` on `<path>`."
  [cmd-file-path cursor]
  (let [p (str cmd-file-path)
        last-off (max 0 (long (or (:offset cursor) 0)))
        last-ino (:ino cursor)]
    (if-not (.existsSync node-fs p)
      {:lines [] :cursor cursor}
      (let [stat (.statSync node-fs p)
            cur-ino (.-ino stat)
            rot-path (str p ".1")]
        (if (and (some? last-ino) (not= last-ino cur-ino))
          (let [tail-lines (if (.existsSync node-fs rot-path)
                             (let [rstat (try (.statSync node-fs rot-path) (catch :default _ nil))]
                               (if (and rstat (= (.-ino rstat) last-ino) (> (.-size rstat) last-off))
                                 (:lines (read-new-cmd-file-lines! rot-path last-off))
                                 []))
                             [])
                {:keys [lines next-offset]} (read-new-cmd-file-lines! p 0)]
            {:lines (into (vec tail-lines) lines)
             :cursor {:offset next-offset :ino cur-ino}})
          (let [{:keys [lines next-offset]} (read-new-cmd-file-lines! p last-off)]
            {:lines lines
             :cursor {:offset next-offset :ino cur-ino}}))))))

(defn run-wait-event!
  "Polls `--events-out` (or `<state-dir>/events.jsonl`) until a matching incoming event arrives.
   Checks `<state-dir>/control.json` for `events_out` mismatch and emits a loud warning + diagnostic (BIP-020 Catch 4).
   Uses inode-aware `{:offset :ino}` tailing with `.1` boundary drain across rotations (BIP-025 §5.2 / V1)."
  [opts]
  (let [state-dir (or (:state-dir opts) (.join node-path (.homedir node-os) ".bitecho" "light-node"))
        events-path (or (:events-out opts) (.join node-path state-dir "events.jsonl"))
        ctrl-file (.join node-path state-dir "control.json")
        _ (when (.existsSync node-fs ctrl-file)
            (when-let [ctrl (try (parse-json-safe (.readFileSync node-fs ctrl-file "utf8")) (catch :default _ nil))]
              (when (contains? ctrl "events_out")
                (let [daemon-ev (get ctrl "events_out")
                      canon-target (.resolve node-path (str events-path))
                      canon-daemon (when (and (string? daemon-ev) (not (str/blank? daemon-ev)))
                                     (.resolve node-path daemon-ev))]
                  (when (not= canon-target canon-daemon)
                    (try
                      (.write (.-stderr js/process)
                              (str "WARN: events-out-mismatch: wait-event targeting " canon-target
                                   " but daemon control.json has events_out=" (pr-str canon-daemon) "\n"))
                      (catch :default _ nil)))))))
        timeout-ms (max 1 (or (:timeout-ms opts) 300000))
        poll-ms (or (:poll-ms opts) 50)
        scan-from-start? (or (some? (:min-seq opts)) (some? (:min-broadcast-seq opts)) (some? (:after-ts opts)))
        init-stat (when (.existsSync node-fs events-path)
                    (try (.statSync node-fs events-path) (catch :default _ nil)))
        initial-cursor {:offset (if (and (not scan-from-start?) init-stat) (.-size init-stat) 0)
                        :ino (when init-stat (.-ino init-stat))}
        deadline (+ (js/Date.now) timeout-ms)]
    (letfn [(poll-step [cursor]
              (let [{:keys [lines] next-cursor :cursor} (read-new-cmd-file-lines-with-ino! events-path cursor)
                    matched (some (fn [line]
                                    (let [parsed (parse-json-safe line)]
                                      (when (event-matches-wait-filter? parsed opts)
                                        parsed)))
                                  lines)]
                (cond
                  matched
                  (do
                    (emit-json-line! matched)
                    (.exit js/process 0))

                  (>= (js/Date.now) deadline)
                  (do
                    (emit-json-line! {"ok" false "error" "timeout"})
                    (.exit js/process 1))

                  :else
                  (js/setTimeout #(poll-step next-cursor)
                                 (min poll-ms (max 1 (- deadline (js/Date.now))))))))]
      (poll-step initial-cursor))))

;; =============================================================================
;; P2P Direct Signaling & Transport Binding
;; =============================================================================

(defn build-p2p-link-bind-envelope
  "Builds and signs a :p2p-link-bind envelope proving peer pubkey and session identity."
  [sender-pub sender-priv sid]
  (let [norm-sender (hub-common/normalize-pubkey-hex sender-pub)
        sig-str (str "bitecho-p2p-link-bind-v1|" norm-sender "|" sid)
        sig-bytes (crypto/sign sender-priv (fressian/utf8->bytes sig-str))]
    {:bitecho/type :p2p-link-bind
     :type :p2p-link-bind
     :sender norm-sender
     :session-id sid
     :signature (fressian/bytes->hex sig-bytes)}))

(defn verify-p2p-link-bind
  "Verifies a :p2p-link-bind message signature."
  [msg]
  (when (and (map? msg) (= :p2p-link-bind (or (:type msg) (:bitecho/type msg))))
    (let [sender (hub-common/normalize-pubkey-hex (:sender msg))
          sid (:session-id msg)
          sig-hex (:signature msg)]
      (when (and sender sid sig-hex)
        (let [pub-bytes (try (basalt/hex->bytes sender) (catch :default _ nil))
              sig-bytes (try (basalt/hex->bytes sig-hex) (catch :default _ nil))
              sig-str (str "bitecho-p2p-link-bind-v1|" sender "|" sid)]
          (boolean
           (and pub-bytes sig-bytes
                (crypto/verify pub-bytes (fressian/utf8->bytes sig-str) sig-bytes))))))))

(defn route-net-envelope!
  "Routes an outgoing network envelope directly to P2P peer(s) or falls back to validator/relay mesh.
   Delegates to shared `bitecho.shell.light-node-shared/route-net-envelope!`."
  [env send-fn-atom p2p-peers-atom ingress-peers-atom state-atom privkey-bytes]
  (ln-shared/route-net-envelope! env send-fn-atom p2p-peers-atom ingress-peers-atom state-atom privkey-bytes))

(defn send-routed-envelopes!
  "Routes a sequence of outgoing network envelopes via route-net-envelope! and returns
   an aggregated delivery outcome map `{:ok? :mesh-submitted? :p2p-direct? :mesh-peers-targeted :p2p-peers-targeted :error}`."
  [envs send-fn-atom p2p-peers-atom ingress-peers-atom state-atom privkey-bytes]
  (let [outcomes (mapv #(route-net-envelope! % send-fn-atom p2p-peers-atom ingress-peers-atom state-atom privkey-bytes)
                       envs)
        mesh-ok? (boolean (some :mesh-submitted? outcomes))
        p2p-ok? (boolean (some :p2p-direct? outcomes))
        mesh-peers (reduce + 0 (map #(long (or (:mesh-peers-targeted %) 0)) outcomes))
        p2p-peers (reduce + 0 (map #(long (or (:p2p-peers-targeted %) 0)) outcomes))]
    {:ok? (or mesh-ok? p2p-ok? (empty? envs))
     :mesh-submitted? mesh-ok?
     :p2p-direct? p2p-ok?
     :mesh-peers-targeted mesh-peers
     :p2p-peers-targeted p2p-peers
     :error (when-not (or mesh-ok? p2p-ok? (empty? envs))
              (or (some :error outcomes) "send-routed-failed"))}))

(defn- admit-bounded-peer-entry!
  "BIP-028 Phase 2: Purely admits `peer-id -> entry` into `peers-atom` via
   `state-root/admit-bounded-peer`, invoking `:close-fn` on any overwritten or
   cap-evicted entry and recording counted `:diagnose` effects."
  [peers-atom peer-id entry {:keys [max-peers registry-name state-atom]}]
  (let [effs (state-root/swap-transition!
              peers-atom
              (fn [cur]
                (let [order (or (::order (meta cur)) (vec (keys cur)))
                      [reg' effs] (state-root/admit-bounded-peer
                                   {:entries (or cur {}) :order order}
                                   peer-id entry
                                   {:max-peers max-peers
                                    :registry-name registry-name})]
                  [(with-meta (:entries reg') {::order (:order reg')}) effs])))]
    (doseq [eff effs]
      (case (:effect eff)
        :close-peer
        (when-let [close-fn (when (map? (:entry eff)) (:close-fn (:entry eff)))]
          (try (close-fn) (catch :default _ nil)))
        :diagnose
        (when state-atom
          (swap! state-atom update-in [:diagnostics (:reason eff)] (fnil inc 0)))
        nil))))

(defn dial-p2p-peer!
  "Dials a remote P2P candidate peer via WebRTC DataChannel (TCP/UDP/mDNS) or HTTPS relay leg,
   delegating shared orchestration to `bitecho.shell.light-node-shared/dial-p2p-peer!`."
  [state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info & [state-file]]
  (ln-shared/dial-p2p-peer!
   state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info state-file
   {:resolve-proxy-url #(resolve-proxy-url nil)
    :plan-dial-targets (fn [pk cands]
                         (let [ca (:conn-atom dial-info)
                               relays (or (:relay-urls dial-info) (:relay-urls @state-atom))
                               _ (when (and ca (nil? (get-in @ca [:disco :hwm pk])) (seq relays))
                                   (fetch-and-discover-peer-transports! ca relays pk nil))
                               disco-st (or (:disco dial-info)
                                            (when ca (:disco @ca))
                                            (:disco @state-atom))
                               plan (disco/plan-dial-targets disco-st pk :node cands)]
                           (when (seq (:effects plan))
                             (execute-conn-effects! (:effects plan) nil))
                           plan))
    :save-state-async! save-light-state-async!
    :after-mdns-delay! (fn [queried? f]
                         (if queried? (js/setTimeout f 50) (f)))
    :dial-https-leg!
    (fn [cand {:keys [peer-pk sid]} on-result]
      (let [host (:host cand)
            initial-url (light-rt/normalize-p2p-https-relay-url cand)
            local-pub (or (:pubkey @state-atom) "")
            assigned-gen (make-io-cell nil)
            on-close-fired? (make-io-cell false)
            poll-timer (make-io-cell nil)
            probe-ok? (fn [r]
                        (and (map? r)
                             (or (true? (get r "ok")) (true? (:ok r))
                                 (vector? (get r "messages")) (vector? (:messages r)))))
            on-close-fn (fn [ev]
                          (when-let [t @poll-timer] (js/clearTimeout t) (reset! poll-timer nil))
                          ((ln-shared/make-p2p-on-close-fn
                            state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                            assigned-gen on-close-fired? state-file save-light-state-async!)
                           ev))
            start-https!
            (fn [active-url]
              (let [peer-send! (fn [env]
                                 (if @on-close-fired?
                                   false
                                   (try
                                     (submit-relay-envelope! active-url env (fn [_] nil) {:timeout-ms 5000})
                                     true
                                     (catch :default _ false))))
                    peer-close! #(try (on-close-fn {:type :on-close}) (catch :default _ nil))
                    my-gen (ln-shared/register-p2p-peer-and-bind!
                            state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                            peer-send! peer-close! {:transport "https" :relay-url active-url}
                            assigned-gen build-p2p-link-bind-envelope state-file save-light-state-async!)
                    since-mseq (make-io-cell 0)
                    since-bseq (make-io-cell 0)
                    poll-loop!
                    (fn poll-loop! []
                      (when (and (not @on-close-fired?)
                                 p2p-peers-atom
                                 (= my-gen (get-in @p2p-peers-atom [peer-pk :generation])))
                        (poll-relay-envelopes!
                         active-url local-pub privkey-bytes
                         (cond-> {:since-seq @since-mseq :since-broadcast-seq @since-bseq :timeout-ms 1500 :state-atom state-atom}
                           (node-synced-epoch state-atom) (assoc :poll-epoch (node-synced-epoch state-atom)))
                         (fn [poll-res]
                           (when (and (not @on-close-fired?)
                                      p2p-peers-atom
                                      (= my-gen (get-in @p2p-peers-atom [peer-pk :generation])))
                             (let [msgs (or (get poll-res "messages") (get poll-res :messages) [])
                                   bcasts (or (get poll-res "broadcasts") (get poll-res :broadcasts) [])]
                               (reset! since-mseq (long (or (get (last msgs) "relay_seq") (get (last msgs) "relay-seq") @since-mseq)))
                               (reset! since-bseq (long (or (get poll-res "last_broadcast_seq") (get poll-res :last_broadcast_seq) @since-bseq)))
                               (doseq [item (concat msgs bcasts)]
                                 (let [env-raw (or (get item "envelope_hex") (get item "envelope") (get item :envelope_hex) (get item :envelope))
                                       wire-bytes (when env-raw (try (fressian/hex->bytes (str env-raw)) (catch :default _ nil)))]
                                   (when wire-bytes
                                     (ln-shared/ingest-p2p-wire-payload!
                                      state-atom wire-bytes privkey-bytes (str "relay:" active-url)
                                      emit-event! send-routed-envelopes! p2p-peers-atom ingress-peers-atom)
                                     (when state-file (try (save-light-state-async! state-file @state-atom) (catch :default _ nil)))))))
                             (reset! poll-timer (js/setTimeout poll-loop! 250)))))))]
                (reset! poll-timer (js/setTimeout poll-loop! 100))
                (on-result true)))]
        (poll-relay-envelopes!
         initial-url local-pub privkey-bytes
         (cond-> {:since-seq 0 :timeout-ms 0 :state-atom state-atom}
           (node-synced-epoch state-atom) (assoc :poll-epoch (node-synced-epoch state-atom)))
         (fn [probe-res]
           (if (probe-ok? probe-res)
             (start-https! initial-url)
             (let [loopback-fb (relay/normalize-relay-base-url "http://127.0.0.1:18080/relay/v1")]
               (if (and (not= initial-url loopback-fb)
                        (not (contains? #{"127.0.0.1" "localhost" "::1"} (str/lower-case (str host)))))
                 (poll-relay-envelopes!
                  loopback-fb local-pub privkey-bytes
                  (cond-> {:since-seq 0 :timeout-ms 0 :state-atom state-atom}
                    (node-synced-epoch state-atom) (assoc :poll-epoch (node-synced-epoch state-atom)))
                  (fn [fb-res] (if (probe-ok? fb-res) (start-https! loopback-fb) (on-result false))))
                 (on-result false))))))))
    :dial-datachannel-leg!
    (fn [cand {:keys [peer-pk sid proxy-url]} on-result]
      (let [host (:host cand)
            transport (or (:transport cand) :tcp)
            client-node (api/create-node {:port 0 :setup "active"})
            channel-id (make-io-cell nil)
            assigned-gen (make-io-cell nil)
            on-close-fired? (make-io-cell false)
            settled? (make-io-cell false)
            timer (make-io-cell nil)
            settle! (fn [ok?]
                      (when (cas! settled? false true)
                        (when-let [t @timer] (js/clearTimeout t) (reset! timer nil))
                        (when-not ok? (try (api/close! client-node) (catch :default _ nil)))
                        (on-result ok?)))
            peer-send! (fn [env]
                         (if-let [cid @channel-id]
                           (if-let [payload (try (if (instance? js/Uint8Array env) env (core-mesh/encode-agent-envelope-wire env)) (catch :default _ nil))]
                             (try (api/send! client-node payload cid) true (catch :default _ false))
                             false)
                           false))
            on-close-fn (ln-shared/make-p2p-on-close-fn
                         state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                         assigned-gen on-close-fired? state-file save-light-state-async!)
            peer-close! #(try (api/close! client-node) (on-close-fn {:type :on-close}) (catch :default _ nil))
            on-opened! (fn [evt]
                         (let [cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0)]
                           (reset! channel-id cid)
                           (when (cas! settled? false true)
                             (when-let [t @timer] (js/clearTimeout t) (reset! timer nil))
                             (ln-shared/register-p2p-peer-and-bind!
                              state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                              peer-send! peer-close! {:transport (name transport)}
                              assigned-gen build-p2p-link-bind-envelope state-file save-light-state-async!)
                             (on-result true))))
            remote-sdp (light-rt/build-p2p-remote-sdp cand dial-info normalize-fingerprint proxy-url)
            callbacks {:on-open on-opened!
                       :on-data-channel on-opened!
                       :on-message (fn [evt]
                                     (let [nip (node-transport-ip client-node)
                                           eff-ip (if (= "unknown-transport" nip) (defense/extract-transport-ip host) nip)]
                                       (ln-shared/ingest-p2p-wire-payload!
                                        state-atom (:payload evt) privkey-bytes eff-ip
                                        emit-event! send-routed-envelopes! p2p-peers-atom ingress-peers-atom)
                                       (when state-file (try (save-light-state-async! state-file @state-atom) (catch :default _ nil)))))
                       :on-close (fn [ev] (if @settled? (on-close-fn ev) (settle! false)))}]
        (reset! timer (js/setTimeout #(settle! false) 3000))
        (try
          (api/set-callbacks! client-node callbacks)
          (if (or (= transport :tcp) (= transport :connect))
            (api/start-tcp! client-node remote-sdp callbacks)
            (api/start! client-node remote-sdp callbacks))
          (catch :default _ (settle! false)))))}))

(defn start-ingress-tcp-listener!
  "Starts a passive RFC 4571 DTLS-over-TCP & UDP DataChannel ingress listener on Node.js,
   delegating peer connection lifecycle to `ln-shared/make-ingress-on-connection-fn`."
  [identity opts]
  (let [tcp-port (int (or (:ingress-tcp-port opts) 0))
        udp-port (int (or (:p2p-udp-port opts) tcp-port 0))]
    (when (or (pos? tcp-port) (pos? udp-port))
      (let [{:keys [state-atom p2p-peers-atom]} opts
            ingress-peers-atom (or (:ingress-peers-atom opts)
                                   (do (swap! process-runtime-atom assoc-in [:ingress-fallback :peers] {})
                                       (cursor process-runtime-atom [:ingress-fallback :peers])))
            peer-ice-pwds (or (:peer-ice-pwds opts)
                              (do (swap! process-runtime-atom assoc-in [:ingress-fallback :ice-pwds] {:order []})
                                  (cursor process-runtime-atom [:ingress-fallback :ice-pwds])))
            on-conn-fn
            (ln-shared/make-ingress-on-connection-fn
             identity opts ingress-peers-atom
             {:set-max-message-size! api/set-max-message-size!
              :peer-node-key (fn [_pn] (str "ing-" (.now js/Date) "-" (.toString (.randomBytes node-crypto 4) "hex")))
              :bytes-pred #(instance? js/Uint8Array %)
              :api-send! api/send!
              :api-close! api/close!
              :api-set-callbacks! api/set-callbacks!
              :admit-bounded-peer! admit-bounded-peer-entry!
              :verify-p2p-link-bind verify-p2p-link-bind
              :node-transport-ip node-transport-ip
              :execute-cache-effects! (fn [sf effs sa] (reset! sa (execute-cache-effects! sf @sa effs {:state-atom sa})))
              :fetch-keybox-bundle! (fn [eff id sa sf eo rurl] (fetch-keybox-bundle-node! eff id sa sf eo rurl))
              :save-state-async! save-light-state-async!
              :dial-p2p-peer! dial-p2p-peer!
              :send-routed-envelopes! send-routed-envelopes!
              :send-routed-envelopes-async! (fn [envs conn p2p-peers-atom ingress-peers-atom state-atom privkey-bytes cb]
                                              (if (and (= :http-relay (:transport conn))
                                                       (:send-fn conn)
                                                       (empty? (when p2p-peers-atom @p2p-peers-atom))
                                                       (empty? (when ingress-peers-atom @ingress-peers-atom)))
                                                (let [sfn (:send-fn conn)]
                                                  (letfn [(step [rem ok-count first-err]
                                                            (if (empty? rem)
                                                              (let [mesh-ok? (or (pos? ok-count) (empty? envs))]
                                                                (cb {:ok? mesh-ok?
                                                                     :mesh-submitted? (pos? ok-count)
                                                                     :p2p-direct? false
                                                                     :mesh-peers-targeted ok-count
                                                                     :p2p-peers-targeted 0
                                                                     :error (when-not mesh-ok? (or first-err "relay-send-failed"))}))
                                                              (sfn (first rem)
                                                                   (fn [res]
                                                                     (let [ok? (if (map? res) (true? (:ok? res)) (true? res))
                                                                           err (when-not ok? (if (map? res) (:error res) "relay-send-failed"))]
                                                                       (step (rest rem)
                                                                             (if ok? (inc ok-count) ok-count)
                                                                             (or first-err err)))))))]
                                                    (step (vec envs) 0 nil)))
                                                (cb (send-routed-envelopes! envs (:send-fn conn) p2p-peers-atom ingress-peers-atom state-atom privkey-bytes))))
              :connection-live? connection-live?})
            tcp-listen-opts {:port tcp-port :cert-data (:cert-data identity) :ice-creds (:ice-creds identity) :peer-ice-pwds peer-ice-pwds}
            udp-listen-opts {:port udp-port :cert-data (:cert-data identity) :ice-creds (:ice-creds identity) :peer-ice-pwds peer-ice-pwds}
            listener (when (pos? tcp-port) (api/listen-tcp! tcp-listen-opts {:on-connection on-conn-fn}))
            udp-listener (when (pos? udp-port)
                           (try (api/listen! udp-listen-opts {:on-connection on-conn-fn})
                                (catch :default e
                                  (when state-atom
                                    (record-conn-diagnostic! state-atom :udp-listen-failed {:port udp-port :error (or (ex-message e) (str e))}))
                                  nil)))]
        {:listener listener
         :udp-listener udp-listener
         :tcp-port tcp-port
         :udp-port udp-port
         :ingress-peers-atom ingress-peers-atom
         :p2p-peers-atom p2p-peers-atom
         :stop! (fn []
                  (when listener (try (api/close! listener) (catch :default _ nil)))
                  (when udp-listener (try (api/close! udp-listener) (catch :default _ nil))))}))))

(defn probe-stun-srflx!
  "Asynchronously probes Bitecho bootstrap STUN servers (`[{:host :port}]`) with an RFC 5389
   Binding Request to discover a server-reflexive (`srflx`) UDP address (P2P scope #3/#7).
   Invokes `(cb {:ok? true :ip <str> :port <int> :server <map>})` or
   `(cb {:ok? false :error <kw>})` and emits a Rule 5 `:diagnose` counter on failure."
  [stun-servers opts cb]
  (let [servers (vec stun-servers)
        timeout-ms (long (or (:timeout-ms opts) 1500))
        state-atom (:state-atom opts)]
    (if (empty? servers)
      (cb {:ok? false :error :no-stun-servers})
      (letfn [(step [idx]
                (if (>= idx (count servers))
                  (do
                    (when state-atom
                      (record-conn-diagnostic! state-atom :stun-gather-failed {:servers (count servers)}))
                    (cb {:ok? false :error :stun-gather-failed}))
                  (let [{:keys [host port]} (nth servers idx)
                        tx-buf (.randomBytes node-crypto 12)
                        tx-u8 (js/Uint8Array. (.-buffer tx-buf) (.-byteOffset tx-buf) (.-byteLength tx-buf))
                        req-u8 (stun-proto/encode-binding-request tx-u8)
                        req-buf (.from js/Buffer (.-buffer req-u8) (.-byteOffset req-u8) (.-byteLength req-u8))
                        sock (.createSocket node-dgram #js {:type "udp4"})
                        done? (make-io-cell false)
                        timer-id (make-io-cell nil)
                        finish! (fn [res]
                                  (when (cas! done? false true)
                                    (when-let [t @timer-id] (js/clearTimeout t))
                                    (try (.close sock) (catch :default _ nil))
                                    (if (:ok? res)
                                      (cb (assoc res :server {:host host :port port}))
                                      (step (inc idx)))))]
                    (.on sock "message"
                         (fn [msg _rinfo]
                           (let [u8 (js/Uint8Array. (.-buffer msg) (.-byteOffset msg) (.-byteLength msg))
                                 dec-res (stun-proto/decode-binding-response u8 tx-u8)]
                             (when (:ok? dec-res)
                               (finish! dec-res)))))
                    (.on sock "error" (fn [_] (finish! {:ok? false :error :stun-socket-error})))
                    (reset! timer-id (js/setTimeout #(finish! {:ok? false :error :stun-timeout}) timeout-ms))
                    (try
                      (.send sock req-buf (int port) (str host))
                      (catch :default _
                        (finish! {:ok? false :error :stun-send-error}))))))]
        (step 0)))))

(defn- maybe-wait-open!
  [resp sid wait-ms state-atom conn-opts relay-url emit! done-cb]
  (if (and resp (true? (or (get resp "ok") (get resp :ok))) (string? sid) (pos? wait-ms))
    (let [deadline (+ (.now js/Date) wait-ms)
          poll-step!
          (fn poll-step! []
            (let [st (get-in @state-atom [:sessions sid :state])]
              (cond
                (= st "open")
                (let [final-resp (cli/evaluate-wait-open-outcome resp st false)]
                  (when emit! (emit! final-resp))
                  (done-cb final-resp))

                (>= (.now js/Date) deadline)
                (let [final-resp (cli/evaluate-wait-open-outcome resp st true)]
                  (when emit! (emit! final-resp))
                  (done-cb final-resp))

                :else
                (do
                  (when relay-url
                    (try
                      (let [pk (or (:pubkey-hex (:identity conn-opts)) (:pubkey @state-atom))
                            sk (or (:privkey-bytes (:identity conn-opts)) (:privkey @state-atom))]
                        (when (and pk sk)
                          (poll-relay-envelopes! relay-url pk sk nil nil)))
                      (catch :default _ nil)))
                  (js/setTimeout poll-step! 50)))))]
      (poll-step!))
    (do
      (when (and resp emit!) (emit! resp))
      (done-cb resp))))

(def ^:private node-artifact-io
  {:file-exists? #(.existsSync node-fs %)
   :read-hex! #(.toString (.readFileSync node-fs %) "hex")
   :read-utf8! #(.readFileSync node-fs % "utf8")
   :hex->bytes #(.from (.-Buffer js/globalThis) % "hex")
   :sha256-hex #(-> (.createHash node-crypto "sha256")
                    (.update %)
                    (.digest "hex")
                    str/lower-case)
   :write-bytes-atomic! #(node-shell/atomic-write-file! (str %1) %2 0600)
   :materialize-vcs-checkout!
   (fn [plan dest-dir]
     (vcs-checkout/materialize-checkout!
      plan
      (str dest-dir)
      {:mkdir! (fn [d mode]
                 (try
                   (.mkdirSync node-fs (str d) #js {:recursive true :mode (if (= mode "0700") 0700 0755)})
                   {:ok? true}
                   (catch :default e
                     {:ok? false :error :vcs-mkdir-failed :detail (.-message e)})))
       :write-file! (fn [p bs mode]
                      (try
                        (let [posix-mode (if (= mode "100755") 0755 0644)]
                          (node-shell/atomic-write-file! (str p) bs posix-mode)
                          (.chmodSync ^js node-fs (str p) posix-mode))
                        {:ok? true}
                        (catch :default e
                          {:ok? false :error :vcs-write-failed :detail (.-message e)})))
       :check-free-space! (fn [d req-bytes]
                            (try
                              (let [probe-dir (if (.existsSync node-fs (str d))
                                                (str d)
                                                (or (.dirname ^js node-path (str d)) "."))]
                                (if (fn? (.-statfsSync node-fs))
                                  (let [st (.statfsSync node-fs probe-dir)
                                        avail (* (.-bavail st) (.-bsize st))]
                                    (if (>= avail req-bytes)
                                      {:ok? true :free-bytes avail}
                                      {:ok? false :error :vcs-enospc :free-bytes avail :required-bytes req-bytes}))
                                  {:ok? true}))
                              (catch :default _ {:ok? true})))}))})

(defn- enrich-artifact-cmd-map
  [verb cmd-map]
  (ln-shared/enrich-artifact-cmd-map verb cmd-map nil node-artifact-io))

(defn maybe-write-artifact-out-file!
  "When `artifact-get` has `out_file` (`--out <file>`), writes verified raw bytes atomically
   (`node-shell/atomic-write-file!`) and returns `{:applied? true :ok? true :response <compact-receipt>}`.
   On error, fails closed with canonical `:artifact-out-write-failed` + counted Rule 5 `:diagnose`."
  [verb cmd-map resp state-atom]
  (ln-shared/maybe-write-artifact-out-file! verb cmd-map resp state-atom node-artifact-io))

(defn- post-artifact-to-relay!
  "Uploads raw binary blob bytes (`X-Bitecho-Blob-Cid`) and pointer to `raw-relay-url`.
   Validates both blob and pointer uploads via `core-infra/evaluate-artifact-blob-upload-response`
   and `core-infra/evaluate-artifact-pointer-upload-response` with up to 2 retries on retryable
   transport/5xx errors, failing closed (`{:ok? false ...}`) if either upload fails so callers
   never report `ok=true` after a failed upload (Rule 5, SOAK-F3/F4)."
  [raw-relay-url verb resp cb]
  (let [base-url (ln-shared/artifact-endpoint-base-url raw-relay-url)
        resp-ok? (and (map? resp) (true? (or (get resp "ok") (:ok resp))))
        is-put? (contains? #{"artifact-put" "put" "storage-put"} (str verb))]
    (cond
      (not resp-ok?)
      (when cb (cb {:ok? true}))

      (nil? base-url)
      (when cb
        (cb {:ok? false
             :error "artifact-blob-upload-failed"
             :status nil
             :detail "missing-relay-url"
             :relay-url raw-relay-url
             :cid (or (get resp "cid") (:cid resp))}))

      :else
      (let [ptr (or (get resp "pointer") (:pointer resp))
            blob (when is-put? (or (get resp "blob") (:blob resp)))
            id-map (:blob-auth-identity resp)
            rpc-pk (or (:pubkey-hex id-map) (:pubkey id-map))
            rpc-sk (:privkey-bytes id-map)
            raw-bytes (when (map? blob) (:blob/bytes blob))
            can-rpc? (and (string? rpc-pk)
                          (not (str/blank? rpc-pk))
                          (some? rpc-sk)
                          (or (not is-put?)
                              (some? raw-bytes)))
            legacy-upload!
            (fn []
              (let [post-ptr!
                    (fn []
                      (if ptr
                        (let [ptr-body (pr-str ptr)
                              ptr-attempt!
                              (fn ptr-attempt! [attempt]
                                (http-post-bytes-detailed!
                                 (str base-url "/artifact/v1/pointer")
                                 ptr-body
                                 {"Content-Type" "application/edn"}
                                 15000
                                 (fn [{:keys [status body error]}]
                                   (let [parsed (when (and (string? body) (not (str/blank? body)))
                                                  (try (js->clj (js/JSON.parse body)) (catch :default _ nil)))
                                         eval-res (core-infra/evaluate-artifact-pointer-upload-response
                                                   {:status status
                                                    :parsed-body parsed
                                                    :transport-error error})]
                                     (cond
                                       (:ok? eval-res)
                                       (when cb (cb {:ok? true :endpoints [base-url]}))

                                       (and (:retryable? eval-res) (< attempt 2))
                                       (js/setTimeout #(ptr-attempt! (inc attempt)) (* 250 (inc attempt)))

                                       :else
                                       (when cb
                                         (cb {:ok? false
                                              :error "artifact-pointer-upload-failed"
                                              :status (:status eval-res)
                                              :detail (or (:detail eval-res) (name (or (:error eval-res) :pointer-upload-failed)))
                                              :relay-url base-url
                                              :cid (or (get resp "cid") (:cid resp))})))))))]
                          (ptr-attempt! 0))
                        (when cb (cb {:ok? true}))))]
                (if is-put?
                  (let [cid (:blob/cid blob)
                        media-type (or (:blob/media-type blob) "application/octet-stream")]
                    (if-not (and (map? blob) (string? cid) (not (str/blank? cid)) (some? raw-bytes))
                      (when cb
                        (cb {:ok? false
                             :error "artifact-blob-upload-failed"
                             :status nil
                             :detail "missing-blob-payload"
                             :relay-url base-url
                             :cid (or cid (get resp "cid") (:cid resp))}))
                      (let [blob-signer (or (:privkey-bytes id-map)
                                            (when-let [kprov (:key-provider id-map)]
                                              #(kp/sign kprov %)))
                            blob-pk (or (:pubkey-hex id-map)
                                        (when-let [kprov (:key-provider id-map)]
                                          (kp/public-key kprov)))
                            upload-attempt!
                            (fn upload-attempt! [attempt]
                              (let [auth-hdrs (when (and blob-signer blob-pk cid)
                                                (core-infra/sign-http-blob-auth blob-signer blob-pk cid (.now js/Date)))]
                                (http-post-bytes-detailed!
                                 (str base-url "/artifact/v1/blob")
                                 raw-bytes
                                 (merge {"Content-Type" media-type
                                         "X-Bitecho-Blob-Cid" cid}
                                        auth-hdrs)
                                 30000
                                 (fn [{:keys [status body error]}]
                                   (let [parsed (when (and (string? body) (not (str/blank? body)))
                                                  (try (js->clj (js/JSON.parse body)) (catch :default _ nil)))
                                         eval-res (core-infra/evaluate-artifact-blob-upload-response
                                                   {:status status
                                                    :parsed-body parsed
                                                    :transport-error error
                                                    :expected-cid cid})]
                                     (cond
                                       (:ok? eval-res)
                                       (post-ptr!)

                                       (and (:retryable? eval-res) (< attempt 2))
                                       (js/setTimeout #(upload-attempt! (inc attempt))
                                                      (core-infra/compute-retry-after-delay-ms nil attempt))

                                       :else
                                       (when cb
                                         (cb {:ok? false
                                              :error "artifact-blob-upload-failed"
                                              :status (:status eval-res)
                                              :detail (or (:detail eval-res) (name (or (:error eval-res) :upload-failed)))
                                              :relay-url base-url
                                              :cid cid}))))))))]
                        (upload-attempt! 0))))
                  (post-ptr!))))]
        (if can-rpc?
          (ln-shared/storage-rpc-put-artifact!
           nil
           {:blob (when is-put? blob)
            :pointer ptr
            :subnet (or (:pointer/subnet ptr) (get resp "subnet_id"))
            :voucher (:voucher resp)
            :spend-dac-id (:spend-dac-id resp)}
           {:pubkey-hex rpc-pk
            :privkey-bytes rpc-sk
            :relay-url base-url
            :relay-only? true
            :wire-available? false
            :state-snapshot (:storage-rpc-state-snapshot resp)}
           {:send-http-rpc! node-http-rpc-sender!}
           (fn [rpc-res]
             (cond
               (:ok? rpc-res)
               (when cb
                 (cb (merge {:ok? true :endpoints [base-url] :transport (:transport rpc-res)}
                            (when (:chunked? rpc-res)
                              (select-keys rpc-res [:chunked? :cid :manifest-cid :total-sha256 :chunks-count :pointer :manifest-blob])))))

               (ln-shared/storage-rpc-payment-or-enforce-error? rpc-res)
               (let [eff-rpc-err (or (:rpc-error rpc-res) (:error rpc-res) :payment-required)]
                 (when cb
                   (cb {:ok? false
                        :error "artifact-storage-rpc-failed"
                        :status (or (:status rpc-res) 402)
                        :detail (name eff-rpc-err)
                        :rpc_error (name eff-rpc-err)
                        :relay-url base-url
                        :cid (or (get resp "cid") (:cid resp))})))

               :else
               (legacy-upload!))))
          (legacy-upload!))))))

(defn- upload-blob-with-retry!
  ([base-url raw-buf content-type expected-cid max-retries on-done]
   (upload-blob-with-retry! base-url raw-buf content-type expected-cid max-retries nil nil on-done))
  ([base-url raw-buf content-type expected-cid max-retries signer owner-pk on-done]
   (letfn [(attempt! [n]
             (let [auth-hdrs (when (and signer owner-pk expected-cid)
                               (core-infra/sign-http-blob-auth signer owner-pk expected-cid (.now js/Date)))]
               (http-post-bytes-detailed!
                (str base-url "/artifact/v1/blob")
                raw-buf
                (merge {"Content-Type" content-type}
                       (when expected-cid {"X-Bitecho-Blob-Cid" expected-cid})
                       auth-hdrs)
                30000
                (fn [{:keys [status body error]}]
                  (let [parsed (when (and (string? body) (not (str/blank? body)))
                                 (try (js->clj (js/JSON.parse body)) (catch :default _ nil)))
                        got-cid (some-> (or (get parsed "cid") (:cid parsed)) str str/lower-case)
                        ok? (and (= 200 status) (or (nil? expected-cid) (= got-cid expected-cid)))
                        retry-ms (when (and (map? parsed) (or (= 429 status) (= 503 status)))
                                   (let [ra (get parsed "retry_after_ms")]
                                     (when (number? ra) (str (js/Math.ceil (/ ra 1000))))))]
                    (cond
                      ok?
                      (on-done {:ok? true :cid (or got-cid expected-cid)})

                      (< n max-retries)
                      (js/setTimeout #(attempt! (inc n))
                                     (core-infra/compute-retry-after-delay-ms retry-ms n))

                      :else
                      (on-done {:ok? false
                                :error (or error (when status (str "http-" status)) "blob-upload-failed")
                                :status status
                                :detail (when (and expected-cid got-cid (not= got-cid expected-cid))
                                          (str "cid-mismatch:" got-cid "!=" expected-cid))})))))))]
     (attempt! 0))))

(defn run-bounded-workers!
  "BIP-048 §5.2: Runs `total-count` indexed async tasks with bounded concurrency `max-conc`.
   `start-item!` receives `(idx on-ok! on-fail! cancelled?)`; invokes `on-all-done!` once all complete.
   Guarantees once-only settlement per item, `max-conc >= 1` clamping, and clean cancellation if `start-item!` throws synchronously."
  [total-count max-conc start-item! on-all-done!]
  (if (<= total-count 0)
    (on-all-done!)
    (let [eff-conc (max 1 (long (or max-conc 1)))
          state #js {:next 0 :inflight 0 :done 0 :failed false}
          cancelled? (fn [] (.-failed state))]
      (letfn [(on-ok! []
                (set! (.-inflight state) (dec (.-inflight state)))
                (when-not (.-failed state)
                  (let [dc (inc (.-done state))]
                    (set! (.-done state) dc)
                    (if (= dc total-count)
                      (on-all-done!)
                      (pump!)))))
              (on-fail! [report!]
                (set! (.-inflight state) (dec (.-inflight state)))
                (when-not (.-failed state)
                  (set! (.-failed state) true)
                  (report!)))
              (pump! []
                (while (and (not (.-failed state))
                            (< (.-inflight state) eff-conc)
                            (< (.-next state) total-count))
                  (let [idx (.-next state)
                        settled? #js [false]
                        try-settle! (fn []
                                      (if (aget settled? 0)
                                        false
                                        (do
                                          (aset settled? 0 true)
                                          true)))
                        item-on-ok! (fn []
                                      (when (try-settle!)
                                        (on-ok!)))
                        item-on-fail! (fn [report!]
                                        (when (try-settle!)
                                          (on-fail! report!)))]
                    (set! (.-next state) (inc idx))
                    (set! (.-inflight state) (inc (.-inflight state)))
                    (try
                      (start-item! idx item-on-ok! item-on-fail! cancelled?)
                      (catch :default e
                        (when (try-settle!)
                          (set! (.-inflight state) (dec (.-inflight state)))
                          (set! (.-failed state) true))
                        (throw e))))))]
        (pump!)))))

(defn- handle-node-artifact-put-chunked!
  "BIP-044 / BIP-017a + FIX-STORAGE-RPC-MULTICHUNK-PUT Node.js light-node handler for
   `artifact-put-chunked`:
   - Slices `--file` via pure `chunk-const/plan-rpc-chunk-slices` (`<= 192 KiB` per chunk
     when signing credentials are present) or `chunk-const/plan-chunk-slices`.
   - Uploads chunks and the canonical BIP-017a v1 manifest via signed `:blob-put-chunk`
     Storage RPC with bounded concurrency (`<= 3`) and retries (`<= 3`), and publishes
     optional `--path` pointers via signed `:pointer-put` (never legacy HTTP `/artifact/v1/blob`
     when RPC credentials are present)."
  [cmd-map state-atom identity relay-url on-done]
  (let [file-path (or (get cmd-map "file") (:file cmd-map))
        sub-str (str (or (get cmd-map "subnet_id") (:subnet-id @state-atom) "devnet.bitecho.org"))
        path-str (or (get cmd-map "path") (:path cmd-map))
        req-chunk (or (get cmd-map "chunk_size") (:chunk-size cmd-map))
        req-conc (or (get cmd-map "concurrency") (:concurrency cmd-map) chunk-const/default-fetch-concurrency)
        grace-epochs (or (get cmd-map "grace_epochs") (:grace-epochs cmd-map) chunk-const/min-grace-epochs)
        max-bytes (or (get cmd-map "max_bytes") (:max-bytes cmd-map))
        req-seq (or (get cmd-map "seq") (:seq cmd-map))
        art-relay (light-rt/extract-cmd-relay-url cmd-map relay-url)
        base-url (when art-relay (str/replace (relay/normalize-relay-base-url art-relay) #"/+$" ""))
        owner-pk (str/lower-case (str (or (get cmd-map "owner_pubkey") (:pubkey-hex identity) "")))
        rpc-sk (:privkey-bytes identity)
        can-rpc? (and (string? owner-pk) (not (str/blank? owner-pk)) (some? rpc-sk))
        voucher (or (get cmd-map "voucher") (:voucher cmd-map))
        spend-dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))
        rpc-opts (when can-rpc?
                   {:pubkey-hex owner-pk
                    :privkey-bytes rpc-sk
                    :relay-url base-url
                    :relay-only? true
                    :wire-available? false
                    :state-snapshot (select-keys @state-atom [:epoch :spend-dacs :faucet-spend-dacs])})
        rpc-io {:send-http-rpc! node-http-rpc-sender!}
        upload-chunk-rpc-with-retry!
        (fn [raw-buf content-type expected-cid max-retries cb]
          (let [u8 (crypto/compact-u8 raw-buf)]
            (letfn [(attempt! [n]
                      (ln-shared/storage-rpc-put-chunk!
                       state-atom
                       {:cid expected-cid
                        :bytes u8
                        :media-type content-type
                        :subnet sub-str
                        :voucher voucher
                        :spend-dac-id spend-dac-id}
                       rpc-opts
                       rpc-io
                       (fn [res]
                         (cond
                           (:ok? res)
                           (cb {:ok? true :cid expected-cid :transport (:transport res)})

                           (ln-shared/storage-rpc-payment-or-enforce-error? res)
                           (cb {:ok? false
                                :status (:status res)
                                :error (name (or (:rpc-error res) (:error res) :storage-rpc-failed))})

                           (< n max-retries)
                           (js/setTimeout #(attempt! (inc n))
                                          (core-infra/compute-retry-after-delay-ms nil n))

                           :else
                           (cb {:ok? false
                                :status (:status res)
                                :error (name (or (:rpc-error res) (:error res) :chunk-upload-failed))})))))]
              (attempt! 0))))
        fail! (fn [err detail & [extra]]
                (on-done {:response (merge {"ok" false "error" err "detail" detail} extra)}))]
    (cond
      (or (nil? file-path) (str/blank? (str file-path)) (not (.existsSync node-fs (str file-path))))
      (fail! "missing-file" (str "file-not-found:" file-path))

      (nil? base-url)
      (fail! "no-relay-configured" "missing-relay-url")

      :else
      (let [st-stat (.statSync node-fs (str file-path))
            total-bytes (long (.-size st-stat))
            plan (if can-rpc?
                   (chunk-const/plan-rpc-chunk-slices total-bytes req-chunk)
                   (chunk-const/plan-chunk-slices total-bytes req-chunk))]
        (if-not (:ok? plan)
          (fail! (name (:error plan)) (:reason plan) {"diagnostics" (clj->js (:effects plan))})
          (let [conc-clamp (chunk-const/clamp-cap :concurrency chunk-const/max-fetch-concurrency-940mb req-conc)
                max-conc (max 1 (long (:value conc-clamp)))
                slices (:slices plan)
                eff-cs (:chunk-size plan)
                all-diags (into (vec (:effects plan)) (:effects conc-clamp))
                fd (.openSync node-fs (str file-path) "r")
                total-hasher (.createHash node-crypto "sha256")
                chunk-metas (try
                              (mapv (fn [{:keys [index offset size]}]
                                      (let [buf (.alloc js/Buffer size)
                                            nread (.readSync node-fs fd buf 0 size offset)]
                                        (when (not= nread size)
                                          (throw (js/Error. (str "short-read-at-chunk-" index))))
                                        (.update total-hasher buf)
                                        (let [ch-cid (.digest (.update (.createHash node-crypto "sha256") buf) "hex")]
                                          {:index index :offset offset :size size :cid ch-cid})))
                                    slices)
                              (catch :default e
                                (try (.closeSync node-fs fd) (catch :default _ nil))
                                {:read-error (.-message e)}))]
            (if (and (map? chunk-metas) (:read-error chunk-metas))
              (fail! "file-read-failed" (:read-error chunk-metas))
              (let [total-sha256 (.digest total-hasher "hex")
                    total-chunks (count chunk-metas)
                    close-fd! (fn [] (try (.closeSync node-fs fd) (catch :default _ nil)))
                    on-all-chunks-uploaded!
                    (fn []
                      (close-fd!)
                      (let [manifest-chunks (mapv (fn [{:keys [index cid size]}]
                                                    {"index" index "cid" cid "size" size})
                                                  chunk-metas)
                            art-name (if (and (string? path-str) (not (str/blank? path-str)))
                                       (.basename node-path path-str)
                                       (.basename node-path (str file-path)))
                            built (chunk-const/build-chunk-manifest
                                   {:artifact-name art-name
                                    :content-type "application/octet-stream"
                                    :chunk-size eff-cs
                                    :total-bytes total-bytes
                                    :total-sha256 total-sha256
                                    :state-owner owner-pk
                                    :grace-epochs grace-epochs
                                    :max-bytes max-bytes
                                    :chunks manifest-chunks})]
                        (if-not (:ok? built)
                          (fail! (name (:error built)) (:reason built))
                          (let [jcs-buf (.from js/Buffer (:jcs-json built) "utf8")
                                blob-cid (:blob-cid built)
                                mcid (:manifest-cid built)
                                on-manifest-uploaded!
                                (fn [mres]
                                  (if-not (:ok? mres)
                                    (fail! "manifest-blob-upload-failed" (:error mres))
                                    (if (or (nil? path-str) (str/blank? (str path-str)))
                                      (on-done {:response {"ok" true
                                                           "subnet_id" sub-str
                                                           "cid" blob-cid
                                                           "manifest_cid" mcid
                                                           "total_bytes" total-bytes
                                                           "total_sha256" total-sha256
                                                           "chunk_size" eff-cs
                                                           "chunks_count" total-chunks
                                                           "diagnostics" all-diags}})
                                      (let [seq-res (chunk-const/resolve-chunked-pointer-seq
                                                     @state-atom sub-str path-str req-seq)]
                                        (if-not (:ok? seq-res)
                                          (fail! (name (:error seq-res)) (:reason seq-res)
                                                 {"seq" (:seq seq-res) "current_seq" (:current-seq seq-res)
                                                  "cid" blob-cid "manifest_cid" mcid})
                                          (let [seq-num (:seq seq-res)
                                                clean-path (:path seq-res)
                                                ptr-res (rc/sign-record-pointer
                                                         (:privkey-bytes identity)
                                                         {:pointer/authority owner-pk
                                                          :pointer/subnet sub-str
                                                          :pointer/path clean-path
                                                          :pointer/seq seq-num
                                                          :pointer/target blob-cid
                                                          :pointer/leader-term 1
                                                          :pointer/proof {:proof/type :self}})]
                                            (if-not (:ok? ptr-res)
                                              (fail! (name (:error ptr-res)) (str (:error ptr-res))
                                                     {"cid" blob-cid "manifest_cid" mcid})
                                              (let [ptr (:pointer ptr-res)
                                                    on-ptr-ok!
                                                    (fn [transport]
                                                      (swap! state-atom
                                                             (fn [st]
                                                               (-> st
                                                                   (assoc-in [:artifact-min-seqs [sub-str clean-path]] seq-num)
                                                                   (assoc-in [:artifact-pointers [sub-str clean-path]] ptr))))
                                                      (on-done {:response (cond-> {"ok" true
                                                                                   "subnet_id" sub-str
                                                                                   "path" clean-path
                                                                                   "seq" seq-num
                                                                                   "cid" blob-cid
                                                                                   "manifest_cid" mcid
                                                                                   "total_bytes" total-bytes
                                                                                   "total_sha256" total-sha256
                                                                                   "chunk_size" eff-cs
                                                                                   "chunks_count" total-chunks
                                                                                   "confirmed_replicas" [base-url]
                                                                                   "diagnostics" all-diags}
                                                                            transport (assoc "transport" (name transport)))}))]
                                                (if can-rpc?
                                                  (ln-shared/storage-rpc-pointer-put!
                                                   state-atom
                                                   {:pointer ptr
                                                    :subnet sub-str
                                                    :path clean-path
                                                    :voucher voucher
                                                    :spend-dac-id spend-dac-id}
                                                   rpc-opts
                                                   rpc-io
                                                   (fn [pres]
                                                     (if (:ok? pres)
                                                       (on-ptr-ok! (:transport pres))
                                                       (let [st (:status pres)
                                                             err-name (name (or (:rpc-error pres) (:error pres) :pointer-upload-failed))]
                                                         (fail! (if (contains? #{401 403} st)
                                                                  "artifact-pointer-upload-rejected"
                                                                  "artifact-pointer-upload-failed")
                                                                err-name
                                                                {"status" st "cid" blob-cid "manifest_cid" mcid})))))
                                                  (http-post-bytes-detailed!
                                                   (str base-url "/artifact/v1/pointer")
                                                   (pr-str ptr)
                                                   {"Content-Type" "application/edn"}
                                                   15000
                                                   (fn [{:keys [status body error]}]
                                                     (if (= 200 status)
                                                       (on-ptr-ok! nil)
                                                       (fail! (if (contains? #{401 403} status)
                                                                "artifact-pointer-upload-rejected"
                                                                "artifact-pointer-upload-failed")
                                                              (or error (str "http-" status ":" body))
                                                              {"status" status "cid" blob-cid "manifest_cid" mcid})))))))))))))]
                            (if can-rpc?
                              (upload-chunk-rpc-with-retry!
                               jcs-buf "application/json" blob-cid chunk-const/default-max-retries-per-chunk
                               on-manifest-uploaded!)
                              (upload-blob-with-retry!
                               base-url jcs-buf "application/json" blob-cid chunk-const/default-max-retries-per-chunk
                               (:privkey-bytes identity) owner-pk
                               on-manifest-uploaded!))))))]
                (run-bounded-workers!
                 total-chunks max-conc
                 (fn [idx on-ok! on-fail! cancelled?]
                   (let [{:keys [offset size cid]} (nth chunk-metas idx)
                         buf (.alloc js/Buffer size)
                         nread (.readSync node-fs fd buf 0 size offset)]
                     (if (not= nread size)
                       (on-fail! #(do (close-fd!) (fail! "file-read-failed" (str "short-read-chunk-" idx))))
                       (let [on-chunk-res!
                             (fn [cres]
                               (when-not (cancelled?)
                                 (if (:ok? cres)
                                   (on-ok!)
                                   (on-fail! #(do (close-fd!)
                                                  (fail! "chunk-upload-failed" (:error cres)
                                                         {"chunk_index" idx "chunk_cid" cid}))))))]
                         (if can-rpc?
                           (upload-chunk-rpc-with-retry!
                            buf "application/octet-stream" cid chunk-const/default-max-retries-per-chunk
                            on-chunk-res!)
                           (upload-blob-with-retry!
                            base-url buf "application/octet-stream" cid chunk-const/default-max-retries-per-chunk
                            (:privkey-bytes identity) owner-pk
                            on-chunk-res!))))))
                 on-all-chunks-uploaded!)))))))))

(defn- handle-node-artifact-get-chunked!
  "BIP-044 / BIP-017a Node.js light-node handler for `artifact-get-chunked`:
   - Resolves `--cid` or fetches pointer for `--subnet-id` + `--path`.
   - Fetches & validates BIP-017a v1 manifest via `chunk-const/validate-manifest`.
   - Fetches chunks with bounded concurrency (`<= 3`), verifies per-chunk SHA-256 and final
     `total_sha256` fail-closed, and writes assembled bytes to `--out` when provided."
  [cmd-map state-atom identity relay-url on-done]
  (let [raw-cid (or (get cmd-map "cid") (:cid cmd-map))
        sub-str (str (or (get cmd-map "subnet_id") (:subnet-id @state-atom) "devnet.bitecho.org"))
        path-str (or (get cmd-map "path") (:path cmd-map))
        out-file (or (get cmd-map "out_file") (:out-file cmd-map) (get cmd-map "out"))
        req-conc (or (get cmd-map "concurrency") (:concurrency cmd-map) chunk-const/default-fetch-concurrency)
        max-bytes (or (get cmd-map "max_bytes") (:max-bytes cmd-map))
        art-relay (light-rt/extract-cmd-relay-url cmd-map relay-url)
        base-url (when art-relay (str/replace (relay/normalize-relay-base-url art-relay) #"/+$" ""))
        id-pk (or (:pubkey-hex identity) (:pubkey identity))
        id-sk (or (:privkey-bytes identity) (:key-provider identity))
        auth-ctx (fn [path sub]
                   {:pk id-pk :sk id-sk :method "GET" :path path :subnet sub})
        fail! (fn [err detail & [extra]]
                (on-done {:response (merge {"ok" false "error" err "detail" detail} extra)}))]
    (if (nil? base-url)
      (fail! "no-relay-configured" "missing-relay-url")
      (let [fetch-manifest!
            (fn [manifest-blob-cid]
              (let [m-path (str "/artifact/v1/blob/" manifest-blob-cid)]
                (node-http-get-bytes-signed!
                 state-atom
                 (str base-url m-path "?subnet=" (js/encodeURIComponent sub-str))
                 nil 30000 nil (auth-ctx m-path sub-str)
                 (fn [{:keys [status bytes error]}]
                   (if (or error (not= 200 status) (nil? bytes))
                     (fail! "manifest-fetch-failed" (or error (str "http-" status)))
                     (let [parsed (try (js->clj (js/JSON.parse (.toString (.from js/Buffer bytes) "utf8")))
                                       (catch :default _ nil))
                           val-res (chunk-const/validate-manifest
                                    parsed (cond-> {} (some? max-bytes) (assoc :max-bytes max-bytes)))]
                       (if-not (:ok? val-res)
                         (fail! (name (:error val-res)) (:reason val-res))
                         (let [manifest (:manifest val-res)
                               chunks (get manifest "chunks")
                               total-chunks (count chunks)
                               expected-sha (get manifest "total_sha256")
                               total-bytes (long (get manifest "total_bytes"))
                               conc-clamp (chunk-const/clamp-cap :concurrency chunk-const/max-fetch-concurrency-940mb req-conc)
                               max-conc (max 1 (long (:value conc-clamp)))
                               results-arr (js/Array. total-chunks)
                               finish-assembly!
                               (fn []
                                 (let [hasher (.createHash node-crypto "sha256")
                                       write-out? (and (string? out-file) (not (str/blank? out-file)))
                                       tmp-out (when write-out? (str out-file ".tmp." (.now js/Date)))
                                       fd-box #js {:fd nil}]
                                   (try
                                     (when tmp-out
                                       (set! (.-fd fd-box) (.openSync node-fs tmp-out "w")))
                                     (dotimes [i total-chunks]
                                       (let [buf (aget results-arr i)]
                                         (.update hasher buf)
                                         (when-let [fd (.-fd fd-box)] (.writeSync node-fs fd buf))))
                                     (when-let [fd (.-fd fd-box)]
                                       (.closeSync node-fs fd)
                                       (set! (.-fd fd-box) nil))
                                     (let [got-sha (.digest hasher "hex")]
                                       (if (not= got-sha expected-sha)
                                         (do
                                           (when tmp-out (try (.unlinkSync node-fs tmp-out) (catch :default _ nil)))
                                           (fail! "total-sha256-mismatch" (str got-sha "!=" expected-sha)))
                                         (do
                                           (when tmp-out (.renameSync node-fs tmp-out out-file))
                                           (on-done {:response (cond-> {"ok" true
                                                                        "cid" manifest-blob-cid
                                                                        "manifest_cid" (:manifest-cid val-res)
                                                                        "total_bytes" total-bytes
                                                                        "total_sha256" got-sha
                                                                        "chunks_count" total-chunks}
                                                                 write-out? (assoc "out_file" out-file))}))))
                                     (catch :default e
                                       (when-let [fd (.-fd fd-box)] (try (.closeSync node-fs fd) (catch :default _ nil)))
                                       (when tmp-out (try (.unlinkSync node-fs tmp-out) (catch :default _ nil)))
                                       (fail! "assemble-failed" (.-message e))))))]
                           (letfn [(fetch-one! [idx attempt on-ok! on-fail! cancelled?]
                                     (let [ch (nth chunks idx)
                                           cid (get ch "cid")
                                           exp-sz (long (get ch "size"))
                                           c-path (str "/artifact/v1/blob/" cid)]
                                       (node-http-get-bytes-signed!
                                        state-atom
                                        (str base-url c-path "?subnet=" (js/encodeURIComponent sub-str))
                                        nil 30000 nil (auth-ctx c-path sub-str)
                                        (fn [{:keys [status bytes error]}]
                                          (let [got-cid (when (and (= 200 status) bytes)
                                                          (.digest (.update (.createHash node-crypto "sha256") bytes) "hex"))
                                                ok? (and (= 200 status) bytes (= (.-length bytes) exp-sz) (= got-cid cid))]
                                            (cond
                                              (cancelled?) (on-ok!)

                                              ok?
                                              (do
                                                (aset results-arr idx bytes)
                                                (on-ok!))

                                              (< attempt chunk-const/default-max-retries-per-chunk)
                                              (js/setTimeout #(fetch-one! idx (inc attempt) on-ok! on-fail! cancelled?)
                                                             (* 250 (inc attempt)))

                                              :else
                                              (on-fail! #(fail! "chunk-fetch-failed"
                                                                (or error (str "http-" status "-cid-" got-cid))
                                                                {"chunk_index" idx "chunk_cid" cid}))))))))]
                             (run-bounded-workers!
                              total-chunks max-conc
                              (fn [idx on-ok! on-fail! cancelled?]
                                (fetch-one! idx 0 on-ok! on-fail! cancelled?))
                              finish-assembly!))))))))))]
        (cond
          (and (some? raw-cid) (not (str/blank? (str raw-cid)))
               (some? path-str) (not (str/blank? (str path-str))))
          (fail! "conflicting-artifact-targets" "Pass either --cid <cid> or --path <path>, not both.")

          (and (string? raw-cid) (re-matches #"^[0-9a-fA-F]{64}$" (str/trim raw-cid)))
          (fetch-manifest! (str/lower-case (str/trim raw-cid)))

          (and (string? path-str) (not (str/blank? path-str)))
          (node-http-get-bytes-signed!
           state-atom
           (str base-url "/artifact/v1/pointer?subnet=" (js/encodeURIComponent sub-str)
                "&path=" (js/encodeURIComponent (str path-str)))
           nil 15000 nil (auth-ctx "/artifact/v1/pointer" sub-str)
           (fn [{:keys [status bytes error]}]
             (if (or error (not= 200 status) (nil? bytes))
               (fail! "pointer-lookup-failed" (or error (str "http-" status)))
               (let [parsed (try (edn/read-string (.toString (.from js/Buffer bytes) "utf8")) (catch :default _ nil))
                     target-cid (or (:cid parsed) (get-in parsed [:pointer :pointer/target]))]
                 (if (and (string? target-cid) (re-matches #"^[0-9a-fA-F]{64}$" target-cid))
                   (fetch-manifest! (str/lower-case target-cid))
                   (fail! "pointer-not-found" (str sub-str "/" path-str)))))))

          :else
          (fail! "missing-cid-or-path" "provide --cid or --path"))))))

(defn read-node-regular-nofollow-bounded
  "TOCTOU-hardened O_NOFOLLOW + fstatSync + bounded-read regular file reader for Node VCS IO (Axiom M2 + Carried L1).
   When O_NOFOLLOW is unavailable (0, e.g. Windows) or `:force-zero-nofollow?` is set, verifies via `lstatSync`
   before open and validates `(dev, ino)` continuity on `fstatSync` fail-closed."
  ([file-path rel-or-label max-bytes too-large-err not-reg-err]
   (read-node-regular-nofollow-bounded file-path rel-or-label max-bytes too-large-err not-reg-err nil))
  ([file-path rel-or-label max-bytes too-large-err not-reg-err opts]
   (let [p (str file-path)
         max-b (long max-bytes)
         cap (inc max-b)
         const-obj (.-constants node-fs)
         o-rdonly (if const-obj (or (.-O_RDONLY const-obj) 0) 0)
         raw-nofollow (if const-obj (or (.-O_NOFOLLOW const-obj) 0) 0)
         o-nofollow (if (:force-zero-nofollow? opts) 0 raw-nofollow)
         flags (bit-or o-rdonly o-nofollow)
         pre-check (if (pos? o-nofollow)
                     {:ok? true :pre-lst nil}
                     (try
                       (let [lst (.lstatSync ^js node-fs p)]
                         (cond
                           (.isSymbolicLink lst)
                           {:ok? false :error :vcs-symlink-not-supported :detail {:path (str rel-or-label)}}

                           (not (.isFile lst))
                           {:ok? false :error not-reg-err :detail {:path (str rel-or-label)}}

                           :else
                           {:ok? true :pre-lst lst}))
                       (catch :default e
                         {:ok? false :error not-reg-err :detail {:path (str rel-or-label) :message (or (.-message e) (str e))}})))
         open-res (if-not (:ok? pre-check)
                    pre-check
                    (try
                      {:ok? true :fd (.openSync ^js node-fs p flags) :pre-lst (:pre-lst pre-check)}
                      (catch :default e
                        (if (= "ELOOP" (.-code e))
                          {:ok? false :error :vcs-symlink-not-supported :detail {:path (str rel-or-label)}}
                          {:ok? false :error not-reg-err :detail {:path (str rel-or-label) :message (or (.-message e) (str e))}}))))]
     (if-not (:ok? open-res)
       open-res
       (let [fd (:fd open-res)
             pre-lst (:pre-lst open-res)]
         (try
           (let [fst (.fstatSync ^js node-fs fd)]
             (cond
               (not (.isFile fst))
               {:ok? false :error not-reg-err :detail {:path (str rel-or-label)}}

               (and pre-lst
                    (or (not= (.-dev fst) (.-dev pre-lst))
                        (not= (.-ino fst) (.-ino pre-lst))))
               {:ok? false :error :vcs-symlink-not-supported :detail {:path (str rel-or-label) :reason "inode-changed"}}

               (> (long (.-size fst)) max-b)
               {:ok? false :error too-large-err :detail {:path (str rel-or-label) :bytes (long (.-size fst)) :max-bytes max-b}}

               :else
               (let [chunk (.alloc (.-Buffer js/globalThis) (int (min 65536 cap)))]
                 (loop [acc []
                        total 0]
                   (let [rem (- cap total)]
                     (if (<= rem 0)
                       {:ok? false :error too-large-err :detail {:path (str rel-or-label) :bytes total :max-bytes max-b}}
                       (let [n (.readSync ^js node-fs fd chunk 0 (int (min 65536 rem)) nil)]
                         (if (<= n 0)
                           (let [buf (.concat (.-Buffer js/globalThis) (into-array acc) total)]
                             {:ok? true
                              :buf buf
                              :bytes (crypto/compact-u8 buf)
                              :size total
                              :mode (if (pos? (bit-and (.-mode fst) 0111)) "100755" "100644")})
                           (let [nt (+ total n)]
                             (if (> nt max-b)
                               {:ok? false :error too-large-err :detail {:path (str rel-or-label) :bytes nt :max-bytes max-b}}
                               (recur (conj acc (.from (.-Buffer js/globalThis) (.subarray chunk 0 n))) nt)))))))))))
           (catch :default e
             {:ok? false :error not-reg-err :detail {:path (str rel-or-label) :message (or (.-message e) (str e))}})
           (finally
             (try (.closeSync ^js node-fs fd) (catch :default _ nil)))))))))

(defn- pointer-not-found-rpc-res?
  [rpc-res]
  (let [e (:error rpc-res)
        re (:rpc-error rpc-res)]
    (or (contains? #{:not-found :pointer-not-found "not-found" "pointer-not-found"} e)
        (contains? #{:not-found :pointer-not-found "not-found" "pointer-not-found"} re))))

(defn- pointer-seq-rpc-semantic-rejection?
  [rpc-res]
  (let [e (:error rpc-res)
        re (:rpc-error rpc-res)
        st (:status rpc-res)]
    (or (ln-shared/storage-rpc-payment-or-enforce-error? rpc-res)
        (contains? #{401 402 403} st)
        (contains? #{:unauthorized :forbidden :read-denied :unauthorized-read :payment-required} e)
        (contains? #{:unauthorized :forbidden :read-denied :unauthorized-read :payment-required} re))))

(defn fetch-remote-pointer-seq-async!
  "FOLLOWUP-ARTIFACT-PUT-STALE-SEQ-SYNC r1 (Node.js): Fetches and cryptographically
   verifies the remote pointer seq for `(sub-id, ptr-path)`.
   1. Prefers authenticated Storage RPC `:pointer-get` when identity creds are available,
      verifying signature + subnet + path fail-closed via `hub-storage/extract-verified-remote-pointer-seq`.
   2. Distinguishes clean 404 / `:not-found` / `:pointer-not-found` (`{:ok? true :seq 0 :found? false}`)
      from auth/payment/signature/transport errors (`{:ok? false :error-kw ...}`).
   3. Falls back to authenticated `GET /artifact/v1/pointer?subnet=...&path=...` (with
      `X-Bitecho-Read-Sig` headers) when Storage RPC is unavailable."
  [state-atom identity rurl sub-id ptr-path cb]
  (let [base (ln-shared/artifact-endpoint-base-url rurl)
        clean-path (when (string? ptr-path)
                     (str/replace (str/trim ptr-path) #"^/+" ""))
        eff-sub (or (when (and (string? sub-id) (not (str/blank? sub-id)))
                      (str/trim sub-id))
                    config/default-network-uri)
        rpc-pk (or (:pubkey-hex identity) (:pubkey identity))
        rpc-sk (:privkey-bytes identity)
        has-rpc-creds? (and (string? rpc-pk) (not (str/blank? rpc-pk)) (some? rpc-sk))]
    (if-not (and base (string? clean-path) (not (str/blank? clean-path)))
      (cb {:ok? false
           :error-kw :vcs-pointer-seq-lookup-failed
           :detail {:reason "invalid-endpoint-or-path" :path ptr-path}})
      (let [legacy-http-get!
            (fn []
              (let [url (str base "/artifact/v1/pointer?subnet=" (js/encodeURIComponent eff-sub)
                             "&path=" (js/encodeURIComponent clean-path))]
                (node-http-get-bytes-signed!
                 state-atom url nil 5000 nil
                 (when has-rpc-creds?
                   {:pk rpc-pk :sk rpc-sk :method "GET" :path "/artifact/v1/pointer" :subnet eff-sub})
                 (fn [res]
                   (cond
                     (= 404 (:status res))
                     (cb {:ok? true :seq 0 :found? false})

                     (not (and (:ok? res) (:bytes res)))
                     (cb {:ok? false
                          :error-kw :vcs-pointer-seq-lookup-failed
                          :status (:status res)
                          :detail {:reason "http-error" :error (or (:error res) "http-get-failed") :path clean-path}})

                     :else
                     (let [body (.toString (.from (.-Buffer js/globalThis) (:bytes res)) "utf8")
                           parsed (or (try (edn/read-string body) (catch :default _ nil))
                                      (parse-json-safe body))
                           raw-ptr (when (map? parsed)
                                     (or (:pointer parsed) (get parsed "pointer") parsed))
                           v (hub-storage/extract-verified-remote-pointer-seq raw-ptr eff-sub clean-path)]
                       (if (:ok? v)
                         (cb v)
                         (cb {:ok? false
                              :error-kw :vcs-pointer-seq-lookup-failed
                              :error (:error v)
                              :status (:status res)
                              :detail {:reason "invalid-pointer-signature"
                                       :verify-error (:error v)
                                       :path clean-path}}))))))))]
        (if has-rpc-creds?
          (ln-shared/storage-rpc-pointer-get!
           state-atom
           {:subnet eff-sub
            :path clean-path}
           {:pubkey-hex rpc-pk
            :privkey-bytes rpc-sk
            :relay-url base
            :relay-only? true
            :wire-available? false}
           {:send-http-rpc! node-http-rpc-sender!}
           (fn [rpc-res]
             (cond
               (:ok? rpc-res)
               (let [raw-ptr (or (get-in rpc-res [:data :pointer]) (:data rpc-res))
                     v (hub-storage/extract-verified-remote-pointer-seq raw-ptr eff-sub clean-path)]
                 (if (:ok? v)
                   (cb (assoc v :transport (:transport rpc-res)))
                   (cb {:ok? false
                        :error-kw :vcs-pointer-seq-lookup-failed
                        :error (:error v)
                        :detail {:reason "invalid-pointer-signature"
                                 :verify-error (:error v)
                                 :path clean-path}})))

               (pointer-not-found-rpc-res? rpc-res)
               (cb {:ok? true :seq 0 :found? false :transport (:transport rpc-res)})

               (pointer-seq-rpc-semantic-rejection? rpc-res)
               (cb (cond-> {:ok? false
                            :error-kw :vcs-pointer-seq-lookup-failed
                            :error (or (:rpc-error rpc-res) (:error rpc-res) :rpc-rejected)
                            :detail {:reason "rpc-rejected"
                                     :error (or (:rpc-error rpc-res) (:error rpc-res))
                                     :path clean-path}}
                     (some? (:status rpc-res)) (assoc :status (:status rpc-res))))

               :else
               (legacy-http-get!))))
          (legacy-http-get!))))))

(defn- make-node-vcs-io
  [state-file state-atom identity]
  (let [state-dir (when (and state-file (not (str/blank? (str state-file))))
                    (.dirname node-path (str state-file)))
        rpc-pk (or (:pubkey-hex identity) (:pubkey identity))
        rpc-sk (:privkey-bytes identity)
        has-rpc-creds? (and (string? rpc-pk) (not (str/blank? rpc-pk)) (some? rpc-sk))
        fetch-remote!
        (fn [urls cid sub-id max-bytes cb]
          (let [norm-cid (str/lower-case (str/trim (str cid)))
                clean-urls (vec (distinct (keep relay/normalize-relay-base-url urls)))
                max-b (when (some? max-bytes) (long max-bytes))]
            (letfn [(try-url [rem]
                      (if (empty? rem)
                        (cb {:ok? false :error-kw :vcs-missing-blob :detail {:cid norm-cid}})
                        (let [base (first rem)
                              legacy-get!
                              (fn []
                                (let [bpath (str "/artifact/v1/blob/" norm-cid)
                                      q (when (and (string? sub-id) (not (str/blank? sub-id)))
                                          (str "?subnet=" (js/encodeURIComponent sub-id)))
                                      get-opts (when max-b {:max-bytes max-b})]
                                  (node-http-get-bytes-signed!
                                   state-atom (str base bpath q) nil 15000 get-opts
                                   (when has-rpc-creds?
                                     {:pk rpc-pk :sk rpc-sk :method "GET" :path bpath :subnet sub-id})
                                   (fn [res]
                                     (cond
                                       (and (:ok? res) (:bytes res))
                                       (let [u8 (crypto/compact-u8 (:bytes res))
                                             actual (vcs-patch/blob-cid u8)]
                                         (if (= actual norm-cid)
                                           (cb {:ok? true :bytes u8})
                                           (do
                                             (swap! state-atom update-in [:diagnostics :remote-blob-cid-mismatch] (fnil inc 0))
                                             (cb {:ok? false :error-kw :vcs-blob-hash-mismatch
                                                  :detail {:cid norm-cid :actual actual}}))))

                                       (= "response-too-large" (:error res))
                                       (cb {:ok? false
                                            :error-kw :vcs-checkout-too-large
                                            :detail {:cid norm-cid
                                                     :bytes (or (:total-bytes res) (:received-bytes res))
                                                     :max-bytes max-b}})

                                       :else
                                       (try-url (rest rem)))))))]
                          (if has-rpc-creds?
                            (ln-shared/storage-rpc-get-blob!
                             state-atom
                             (cond-> {:cid norm-cid :subnet sub-id}
                               max-b (assoc :max-bytes max-b))
                             {:pubkey-hex rpc-pk
                              :privkey-bytes rpc-sk
                              :relay-url base
                              :relay-only? true
                              :wire-available? false
                              :state-snapshot (select-keys @state-atom [:epoch :spend-dacs :faucet-spend-dacs])}
                             {:send-http-rpc! node-http-rpc-sender!}
                             (fn [rpc-res]
                               (cond
                                 (and (:ok? rpc-res) (:bytes rpc-res))
                                 (let [u8 (crypto/compact-u8 (:bytes rpc-res))]
                                   (if (= norm-cid (vcs-patch/blob-cid u8))
                                     (cb {:ok? true :bytes u8})
                                     (cb {:ok? false :error-kw :vcs-blob-hash-mismatch
                                          :detail {:cid norm-cid :actual (vcs-patch/blob-cid u8)}})))

                                 (= :vcs-checkout-too-large (:error rpc-res))
                                 (cb {:ok? false
                                      :error-kw :vcs-checkout-too-large
                                      :detail {:cid norm-cid :bytes (:bytes rpc-res) :max-bytes max-b}})

                                 (= :blob-cid-mismatch (:error rpc-res))
                                 (cb {:ok? false :error-kw :vcs-blob-hash-mismatch :detail {:cid norm-cid}})

                                 (ln-shared/storage-rpc-payment-or-enforce-error? rpc-res)
                                 (cb {:ok? false
                                      :error-kw :vcs-missing-blob
                                      :detail {:cid norm-cid
                                               :status (:status rpc-res)
                                               :rpc_error (some-> (or (:rpc-error rpc-res) (:error rpc-res)) name)}})

                                 :else
                                 (legacy-get!))))
                            (legacy-get!)))))]
              (try-url clean-urls))))]
    {:read-cache-blob!
     (fn [cid]
       (if state-file
         (let [r (hydrate-cache-blob! state-file @state-atom cid {:sync? true})]
           (if (:hit? r)
             {:ok? true :bytes (:bytes r)}
             {:ok? false}))
         {:ok? false}))
     :write-cache-blob!
     (fn [cid bs]
       (when state-dir
         (write-cache-blob! state-dir cid bs)))
     :fetch-remote-blob!
     (fn [urls cid sub-id cb]
       (fetch-remote! urls cid sub-id nil cb))
     :fetch-remote-blob-bounded!
     fetch-remote!
     :put-remote-artifact!
     (fn [rurl blob ptr sub-id id-map st-snap cb]
       (post-artifact-to-relay!
        rurl "artifact-put"
        {"ok" true
         "blob" blob
         "pointer" ptr
         "subnet_id" sub-id
         :blob-auth-identity id-map
         :storage-rpc-state-snapshot (select-keys st-snap [:epoch :spend-dacs :faucet-spend-dacs])}
        cb))
     :fetch-remote-pointer-seq!
     (fn [rurl sub-id ptr-path cb]
       (fetch-remote-pointer-seq-async! state-atom identity rurl sub-id ptr-path cb))
     :walk-import-dir!
     (fn [in-dir {:keys [max-checkout-bytes max-file-bytes max-tree-entries]}]
       (try
         (let [root-str (str in-dir)
               root-st (when (.existsSync node-fs root-str) (.lstatSync node-fs root-str))]
           (cond
             (or (nil? root-st) (.isSymbolicLink root-st) (not (.isDirectory root-st)))
             {:ok? false :error :vcs-invalid-source-dir :detail {:in-dir root-str}}

             :else
             (let [abs-root (.resolve node-path root-str)
                   abs-real-root (.realpathSync node-fs abs-root)
                   real-prefix (if (str/ends-with? abs-real-root (.-sep node-path))
                                 abs-real-root
                                 (str abs-real-root (.-sep node-path)))]
               (loop [stack [abs-root]
                      entries []
                      total-bytes 0]
                 (if (empty? stack)
                   {:ok? true :entries entries}
                   (let [cur-dir (peek stack)
                         rem-stack (pop stack)
                         cur-real (.realpathSync node-fs cur-dir)]
                     (if-not (or (= cur-real abs-real-root)
                                 (str/starts-with? cur-real real-prefix))
                       {:ok? false :error :vcs-symlink-not-supported :detail {:path cur-dir}}
                       (let [names (vec (sort (.readdirSync node-fs cur-dir)))
                             step-res
                             (loop [ns names
                                    sub-dirs []
                                    acc-entries entries
                                    acc-bytes total-bytes]
                               (if (empty? ns)
                                 {:ok? true :dirs sub-dirs :entries acc-entries :total-bytes acc-bytes}
                                 (let [nm (first ns)]
                                   (if (= ".git" nm)
                                     (recur (rest ns) sub-dirs acc-entries acc-bytes)
                                     (let [full (.join node-path cur-dir nm)
                                           st (.lstatSync node-fs full)
                                           rel (.replace (.relative node-path abs-root full)
                                                         (js/RegExp. "\\\\" "g") "/")]
                                       (cond
                                         (.isSymbolicLink st)
                                         {:ok? false :error :vcs-symlink-not-supported :detail {:path rel}}

                                         (.isDirectory st)
                                         (let [real-sub (.realpathSync node-fs full)]
                                           (if-not (or (= real-sub abs-real-root)
                                                       (str/starts-with? real-sub real-prefix))
                                             {:ok? false :error :vcs-symlink-not-supported :detail {:path rel}}
                                             (recur (rest ns) (conj sub-dirs full) acc-entries acc-bytes)))

                                         (not (.isFile st))
                                         {:ok? false :error :vcs-invalid-source-dir :detail {:path rel}}

                                         (not (vcs-patch/valid-vcs-path? rel))
                                         {:ok? false :error :vcs-invalid-path :detail {:path rel}}

                                         (>= (count acc-entries) (long max-tree-entries))
                                         {:ok? false :error :vcs-tree-too-large
                                          :detail {:max-tree-entries max-tree-entries}}

                                         :else
                                         (let [rd (read-node-regular-nofollow-bounded
                                                   full rel max-file-bytes :vcs-file-too-large :vcs-invalid-source-dir)]
                                           (if-not (:ok? rd)
                                             rd
                                             (let [bs (:bytes rd)
                                                   sz (long (:size rd))
                                                   next-tot (+ acc-bytes sz)]
                                               (if (> next-tot (long max-checkout-bytes))
                                                 {:ok? false :error :vcs-checkout-too-large
                                                  :detail {:total-bytes next-tot :max-checkout-bytes max-checkout-bytes}}
                                                 (recur (rest ns)
                                                        sub-dirs
                                                        (conj acc-entries {:path rel :bytes bs :mode (:mode rd)})
                                                        next-tot)))))))))))]
                         (if-not (:ok? step-res)
                           step-res
                           (recur (into rem-stack (rseq (:dirs step-res)))
                                  (:entries step-res)
                                  (:total-bytes step-res)))))))))))
         (catch :default e
           {:ok? false :error :vcs-invalid-source-dir :detail {:message (or (.-message e) (str e))}})))
     :read-patch-file!
     (fn [patch-file max-bytes]
       (try
         (let [p (str patch-file)
               st (when (.existsSync node-fs p) (.lstatSync node-fs p))]
           (cond
             (or (nil? st) (.isSymbolicLink st) (not (.isFile st)))
             {:ok? false :error (if (and st (.isSymbolicLink st)) :vcs-symlink-not-supported :vcs-patch-read-failed)
              :detail {:patch-file p}}

             :else
             (let [rd (read-node-regular-nofollow-bounded
                       p p max-bytes :vcs-patch-too-large :vcs-patch-read-failed)]
               (if-not (:ok? rd)
                 rd
                 {:ok? true :diff (.toString ^js (:buf rd) "utf8")}))))
         (catch :default e
           {:ok? false :error :vcs-patch-read-failed :detail {:message (or (.-message e) (str e))}})))}))

(defn handle-node-vcs!
  "BIP-052 Phase A Node.js light-node handler for `vcs` (`fetch`, `import`, `apply`, `checkout`, `export-git`)."
  [cmd-map state-atom identity state-file relay-url on-done]
  (ln-shared/execute-vcs-async!
   cmd-map state-atom identity state-file relay-url
   (make-node-vcs-io state-file state-atom identity)
   on-done))

(defn handle-serve-line!
  "Processes a single STDIN or `--cmd-file` JSON line in `serve` mode, invoking `(done-cb resp)` when complete.
   Delegates shared orchestration to `bitecho.shell.light-node-shared/handle-serve-line!`."
  [line ctx done-cb]
  (let [{:keys [events-out state-file]} ctx
        emit! (fn [payload]
                (emit-json-line! payload (when (state-root/mirror-to-events-log? payload) events-out)))]
    (ln-shared/handle-serve-line!
     line
     ctx
     {:emit! emit!
      :on-done done-cb
      :parse-json parse-json-safe
      :resolve-relay-url (fn [bs copts]
                           (light-rt/resolve-effective-relay-url copts bs nil))
      :sync-account! maybe-sync-account-state!
      :send-http-rpc! node-http-rpc-sender!
      :fetch-directory-descriptor! fetch-directory-descriptor!
      :enrich-artifact-cmd-map (fn [verb m _relay-url] (enrich-artifact-cmd-map verb m))
      :fetch-remote-pointer-seq! (fn [rurl sub-id ptr-path cb]
                                   (fetch-remote-pointer-seq-async! (:state-atom ctx) (:identity ctx) rurl sub-id ptr-path cb))
      :handle-stage-c-verb! (fn [v m sa id rurl copts on-done]
                              (handle-node-stage-c-verb!
                               (str v) m sa id
                               (when state-file (.dirname node-path (str state-file)))
                               state-file rurl copts
                               (fn [res] (on-done (dissoc res :ok?)))))
      :handle-faucet-claim! handle-node-faucet-claim!
      :handle-statusz! handle-node-statusz!
      :handle-artifact-put-chunked! handle-node-artifact-put-chunked!
      :handle-artifact-get-chunked! handle-node-artifact-get-chunked!
      :handle-vcs! handle-node-vcs!
      :hydrate-state-for-read! (fn [sf sa verb m urls on-done]
                                 (if (and (= verb "artifact-get") (seq urls))
                                   (hydrate-artifact-get-async!
                                    sf sa m (first urls)
                                    (merge {:state-atom sa}
                                           (select-keys (:identity ctx) [:pubkey-hex :privkey-bytes]))
                                    on-done)
                                   (on-done (maybe-hydrate-state-for-read! sf @sa verb m {:state-atom sa}))))
      :hydrate-pointer-readthrough! (fn [sa verb m urls on-done]
                                      (if-let [rurl (first urls)]
                                        (hydrate-pointer-readthrough-async! sa verb m rurl {:identity (:identity ctx)} (fn [_] (on-done @sa)))
                                        (on-done @sa)))
      :build-runtime-ctx (fn []
                           (let [base (build-light-runtime-ctx)]
                             (if-let [ra (:runtime-atom ctx)]
                               (let [rt-val @ra
                                     c (:conn rt-val)
                                     mesh-summary (status-core/derive-node-mesh-summary
                                                   {:conn c
                                                    :p2p-peers (get-in rt-val [:p2p :peers])
                                                    :ingress-peers (get-in rt-val [:p2p :ingress])})]
                                 (cond-> (assoc base
                                                :runtime-root (light-rt/runtime-atom-summary rt-val)
                                                :mesh-summary mesh-summary)
                                   c (assoc :conn (assoc c :diagnostics (conn-diagnostics-summary c))
                                            :connected? (boolean (or (true? (:ok? c))
                                                                     (#{:open :connected} (:phase c)))))))
                               base)))
      :post-artifact! (fn [rurl verb intent on-done]
                        (post-artifact-to-relay!
                         rurl verb
                         (if (contains? #{"storage-put" "artifact-put"} verb)
                           (assoc intent "ok" true)
                           intent)
                         on-done))
      :post-artifact-fire-and-forget! (fn [rurl verb resp]
                                        (post-artifact-to-relay! rurl verb resp (fn [_] nil)))
      :execute-cache-effects! (fn [sf effs sa]
                                (reset! sa (execute-cache-effects! sf @sa effs {:state-atom sa})))
      :fetch-keybox-bundle! fetch-keybox-bundle-node!
      :maybe-write-artifact-out-file! maybe-write-artifact-out-file!
      :execute-planned-effects! (fn [sa verb m res rurl on-done]
                                  (execute-planned-effects-async! sa verb m res rurl nil on-done))
      :dial-p2p-peer! dial-p2p-peer!
      :maybe-wait-open! maybe-wait-open!
      :connection-live? connection-live?
      :send-routed-envelopes! send-routed-envelopes!
      :send-routed-envelopes-async! (fn [envs conn p2p-peers-atom ingress-peers-atom state-atom privkey-bytes cb]
                                      (if (and (= :http-relay (:transport conn))
                                               (:send-fn conn)
                                               (empty? (when p2p-peers-atom @p2p-peers-atom))
                                               (empty? (when ingress-peers-atom @ingress-peers-atom)))
                                        (let [sfn (:send-fn conn)]
                                          (letfn [(step [rem ok-count first-err]
                                                    (if (empty? rem)
                                                      (let [mesh-ok? (or (pos? ok-count) (empty? envs))]
                                                        (cb {:ok? mesh-ok?
                                                             :mesh-submitted? (pos? ok-count)
                                                             :p2p-direct? false
                                                             :mesh-peers-targeted ok-count
                                                             :p2p-peers-targeted 0
                                                             :error (when-not mesh-ok? (or first-err "relay-send-failed"))}))
                                                      (sfn (first rem)
                                                           (fn [res]
                                                             (let [ok? (if (map? res) (true? (:ok? res)) (true? res))
                                                                   err (when-not ok? (if (map? res) (:error res) "relay-send-failed"))]
                                                               (step (rest rem)
                                                                     (if ok? (inc ok-count) ok-count)
                                                                     (or first-err err)))))))]
                                            (step (vec envs) 0 nil)))
                                        (cb (send-routed-envelopes! envs (:send-fn conn) p2p-peers-atom ingress-peers-atom state-atom privkey-bytes))))
      :send-all-envelopes! send-all-envelopes!
      :send-all-envelopes-async! (fn [conn envs cb]
                                   (let [sfn (:send-fn conn)]
                                     (cond
                                       (or (nil? sfn) (empty? envs))
                                       (cb (boolean (send-all-envelopes! sfn envs)))

                                       (= :http-relay (:transport conn))
                                       (letfn [(step [rem all-ok? first-err]
                                                 (if (empty? rem)
                                                   (cb (if all-ok?
                                                         true
                                                         (or first-err false)))
                                                   (sfn (first rem)
                                                        (fn [res]
                                                          (let [ok? (if (map? res) (true? (:ok? res)) (true? res))
                                                                perm? (and (map? res) (true? (:permanent? res)))]
                                                            (if (and (not ok?) perm?)
                                                              (cb res)
                                                              (step (rest rem)
                                                                    (and all-ok? ok?)
                                                                    (or first-err (when (and (not ok?) (map? res)) res)))))))))]
                                         (step (vec envs) true nil))

                                       :else
                                       (cb (boolean (send-all-envelopes! sfn envs))))))
      :reconnect-cps! (fn [rfn on-done] (rfn on-done))
      :connect-validators! connect-validators!
      :apply-conn-event! apply-conn-event!
      :sync-conn-diagnostics! sync-conn-diagnostics!
      :save-state-async! save-light-state-async!
      :mirror-to-relay! (fn [rurl catom sa envs on-done]
                          (when (and (string? rurl)
                                     (not (str/blank? rurl))
                                     (not= :http-relay (:transport @catom)))
                            (doseq [env (remove :p2p-direct? envs)]
                              (try
                                (submit-relay-envelope!
                                 rurl env
                                 (fn [r]
                                   (when-not (and (map? r) (or (true? (get r "ok")) (true? (:ok r))))
                                     (swap! sa update-in [:diagnostics :relay-mirror-failed] (fnil inc 0))))
                                 {:timeout-ms 5000})
                                (catch :default _
                                  (swap! sa update-in [:diagnostics :relay-mirror-failed] (fnil inc 0))))))
                          (on-done false))})))

(defn- handle-ctl-wait!
  "Non-blocking wait handler for control server /ctl endpoint."
  [cmd-map ctx cb]
  (let [peek? (or (true? (get cmd-map "peek"))
                  (true? (:peek cmd-map))
                  (= (get cmd-map "peek") "true"))]
    (if peek?
      (handle-serve-line! cmd-map ctx cb)
      (let [state-atom (:state-atom ctx)
            timeout-ms (ln-shared/compute-ctl-wait-server-timeout-ms cmd-map)
            min-seq (when-let [ms (or (get cmd-map "min_seq") (get cmd-map "min-seq") (:min-seq cmd-map))]
                      (long ms))
            cursor (when-let [c (or (get cmd-map "cursor") (:cursor cmd-map))]
                     (long c))
            sub-filter (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet cmd-map))
            sid-filter (or (get cmd-map "session_id") (get cmd-map "session-id") (:session-id cmd-map))
            min-bseq (when-let [mb (or (get cmd-map "min_broadcast_seq") (get cmd-map "min-broadcast-seq") (:min-broadcast-seq cmd-map))]
                       (long mb))
            after-ts (when-let [at (or (get cmd-map "after_ts") (get cmd-map "after-ts") (:after-ts cmd-map))]
                       (long at))
            until-ev (let [ue (or (get cmd-map "until_event") (get cmd-map "until-event") (:until-event cmd-map))]
                       (when (and (string? ue) (not (str/blank? ue)))
                         (str/trim ue)))
            deadline (+ (.now js/Date) timeout-ms)
            check! (fn check! []
                     (let [st @state-atom
                           q (if (some? cursor)
                               (let [h (:event-history st)] (if (seq h) h (:event-queue st)))
                               (:event-queue st))
                           has-filter? (or min-seq cursor sub-filter sid-filter min-bseq after-ts until-ev)
                           filter-opts {:enforce-waitable-type? false
                                        :cursor cursor
                                        :session-id sid-filter
                                        :subnet-id sub-filter
                                        :min-seq min-seq
                                        :min-broadcast-seq min-bseq
                                        :after-ts after-ts
                                        :until-event until-ev
                                        :allow-eid-fallback-for-min-seq? (nil? cursor)}
                           has-event? (if has-filter?
                                        (boolean (some #(hub-ops/event-matches-wait-filter? % filter-opts) q))
                                        (boolean (seq q)))]
                       (if (or has-event?
                               (>= (.now js/Date) deadline))
                         (handle-serve-line! cmd-map ctx cb)
                         (js/setTimeout check! 50))))]
        (check!)))))

(defn start-control-server!
  "Starts loopback-only (127.0.0.1) control HTTP server on control-port (default 5020 or ephemeral).
   Writes <state-dir>/control.json with 0600 permissions including canonical `events_out` (BIP-020 Catch 4)."
  [state-dir ctx conn-opts]
  (let [req-port (int (or (:control-port conn-opts) 5020))
        raw-events-out (or (:events-out conn-opts) (:events-out ctx))
        canon-events-out (when (and (string? raw-events-out) (not (str/blank? raw-events-out)))
                           (.resolve node-path raw-events-out))
        _ (when-let [st-atom (:state-atom ctx)]
            (swap! st-atom assoc :events-out canon-events-out))
        token (.toString (.randomBytes node-crypto 32) "hex")
        pid (.-pid js/process)
        ctrl-file (.join node-path state-dir "control.json")
        record-ctl-sock-err! (fn [err]
                               (when-let [st-atom (:state-atom ctx)]
                                 (swap! st-atom update-in [:diagnostics :ctl-socket-error] (fnil inc 0)))
                               (emit-json-line! {"event" "diagnostic"
                                                 "reason" "ctl-socket-error"
                                                 "code" (or (when err (.-code err)) "unknown")
                                                 "detail" (or (when err (.-message err)) (str err))}
                                                (:events-out ctx)))
        safe-send-json! (fn [res status-code payload-map]
                          (when (and res (not (.-writableEnded res)) (not (.-destroyed res)))
                            (try
                              (.writeHead res status-code #js {"Content-Type" "application/json"})
                              (.end res (write-json-str payload-map))
                              (catch :default e
                                (record-ctl-sock-err! e)))))
        server (.createServer
                node-http
                (fn [req res]
                  (.on req "error" record-ctl-sock-err!)
                  (.on res "error" record-ctl-sock-err!)
                  (try
                    (let [url-str (str "http://127.0.0.1" (.-url req))
                          url-obj (js/URL. url-str)
                          path (.-pathname url-obj)
                          method (.-method req)
                          auth-hdr (aget (.-headers req) "authorization")
                          expected-auth (str "Bearer " token)]
                      (cond
                        (not= auth-hdr expected-auth)
                        (safe-send-json! res 401 {"ok" false "error" "unauthorized"})

                        (and (= method "POST") (= path "/ctl"))
                        (let [body-chunks #js []]
                          (.on req "data" (fn [chunk] (.push body-chunks chunk)))
                          (.on req "end"
                               (fn []
                                 (let [body-str (.toString (.concat (.-Buffer js/globalThis) body-chunks) "utf8")
                                       cmd-map (parse-json-safe body-str)]
                                   (if-not (and (map? cmd-map) (contains? cmd-map "cmd"))
                                     (safe-send-json! res 400 {"ok" false "error" "malformed-command"})
                                     (let [cmd-name (get cmd-map "cmd")
                                           ctl-t0-ns (monotonic-now-ns)
                                           done-fn (fn [result]
                                                     (when-not (status-core/ctl-latency-excluded-cmd? cmd-name)
                                                       (record-ctl-latency! (monotonic-elapsed-ms ctl-t0-ns) (:state-atom ctx)))
                                                     (safe-send-json! res 200 (or result {"ok" true})))]
                                       (cond
                                         (contains? #{"wait" "wait-event"} cmd-name)
                                         (handle-ctl-wait! cmd-map ctx done-fn)

                                         (= "plugin" cmd-name)
                                         (handle-ctl-plugin-node! cmd-map ctx done-fn)

                                         (= "service" cmd-name)
                                         (handle-ctl-service-node! cmd-map ctx done-fn)

                                         :else
                                         (handle-serve-line! cmd-map ctx done-fn))))))))

                        :else
                        (safe-send-json! res 404 {"ok" false "error" "not-found"})))
                    (catch :default _
                      (safe-send-json! res 500 {"ok" false "error" "internal-server-error"})))))]
    (try (set! (.-requestTimeout server) 0) (catch :default _ nil))
    (.on server "connection"
         (fn [sock]
           (when sock
             (.on sock "error" record-ctl-sock-err!))))
    (let [write-ctrl-file!
          (fn []
            (let [actual-port (.-port (.address server))
                  ctrl-info {"port" actual-port
                             "token" token
                             "pid" (or pid 0)
                             "events_out" canon-events-out}
                  json-str (write-json-str ctrl-info)]
              (try
                (node-shell/atomic-write-file! ctrl-file json-str 0600)
                (catch :default _ nil))))]
      (.once server "error"
             (fn [err]
               (let [code (.-code err)
                     st-atom (:state-atom ctx)]
                 (when (and st-atom (= code "EADDRINUSE"))
                   (swap! st-atom update-in [:diagnostics :control-port-bind-failed] (fnil inc 0)))
                 (try
                   (binding [*print-fn* *print-err-fn*]
                     (println (str "WARN: Control port " req-port " unavailable (" code "), falling back to ephemeral port")))
                   (catch :default _ nil))
                 (when (= code "EADDRINUSE")
                   (.listen server 0 "127.0.0.1" write-ctrl-file!)))))
      (.listen server req-port "127.0.0.1" write-ctrl-file!))
    {:server server
     :control-file ctrl-file
     :stop! (fn []
              (try (.close server) (catch :default _ nil))
              (try
                (when (.existsSync node-fs ctrl-file)
                  (.unlinkSync node-fs ctrl-file))
                (catch :default _ nil)))}))

(defn- exit-after-stdout-drain!
  "MATRIX-V3-21: Drains buffered non-blocking `process.stdout` pipe output (> 64 KiB)
   before terminating the Node.js CLI process."
  [code]
  (let [stdout (.-stdout js/process)]
    (set! (.-exitCode js/process) code)
    (if (and stdout (fn? (.-write stdout)))
      (.write stdout "" (fn [] (.exit js/process code)))
      (.exit js/process code))))

(defn run-ctl!
  "Executes a CLI command against a running light-node daemon via loopback control socket on Node.js.
   BIP-039 Wave B (Lumen L4): supports `--cmd-file <json>` without a positional subverb."
  [opts]
  (let [eff-opts (if (and (nil? (:ctl-subverb opts))
                          (nil? (:ctl-cmd-map opts))
                          (string? (:cmd-file opts))
                          (.existsSync node-fs (:cmd-file opts)))
                   (if-let [m (try (parse-json-safe (.readFileSync node-fs (:cmd-file opts) "utf8"))
                                   (catch :default _ nil))]
                     (if (map? m) (assoc opts :ctl-cmd-map m) opts)
                     opts)
                   opts)]
    (ln-shared/run-ctl!
     eff-opts
     {:emit! (fn [p] (emit-json-line! p))
      :emit-raw! (fn [s] (println s))
      :finish! (fn [_r code] (exit-after-stdout-drain! code))
      :write-utf8! (fn [p s]
                     (try
                       (node-shell/atomic-write-file! p s 0600)
                       {:ok? true}
                       (catch :default e
                         {:ok? false :error (.-message e)})))
      :control-exists? (fn [sd] (.existsSync node-fs (.join node-path sd "control.json")))
      :read-control-json (fn [sd]
                           (try (parse-json-safe (.readFileSync node-fs (.join node-path sd "control.json") "utf8"))
                                (catch :default e {"error" (.-message e)})))
      :build-cmd-map build-one-shot-cmd-map
      :parse-json-or-raw (fn [s] (or (parse-json-safe s) s))
      :http-post-ctl! (fn [port token cmd-map timeout-ms on-res]
                        (let [body-str (write-json-str cmd-map)
                              req (.request node-http
                                            #js {:hostname "127.0.0.1" :port (int port) :path "/ctl" :method "POST"
                                                 :timeout (int (min timeout-ms 2147483647))
                                                 :headers #js {"Authorization" (str "Bearer " token)
                                                               "Content-Type" "application/json"
                                                               "Content-Length" (.byteLength js/Buffer body-str "utf8")}}
                                            (fn [res]
                                              (let [chunks #js []]
                                                (.on res "data" #(.push chunks %))
                                                (.on res "end" (fn []
                                                                 (on-res {:ok? true
                                                                          :status (.-statusCode res)
                                                                          :body (.toString (.concat js/Buffer chunks) "utf8")}))))))]
                          (.on req "error" (fn [e] (on-res {:ok? false :error (.-message e)})))
                          (.on req "timeout" (fn [] (.destroy req) (on-res {:ok? false :error "timeout"})))
                          (.write req body-str)
                          (.end req)))})))

(defn run-auto-sync-tick!
  "Executes a single non-blocking background chain-state quorum sync tick on Node.js
   delegating shared orchestration to `bitecho.shell.light-node-shared/run-auto-sync-tick!`."
  [state-atom bootstrap identity state-file conn-opts]
  (let [sync-atom (or (:sync-atom conn-opts)
                      (do (swap! process-runtime-atom assoc :sync-fallback
                                 (sync-core/init-sync-state
                                  {:interval-ms (or (:sync-interval-ms conn-opts) sync-core/default-sync-interval-ms)
                                   :stall-threshold-ms (or (:stall-threshold-ms conn-opts) sync-core/default-stall-threshold-ms)}))
                          (cursor process-runtime-atom [:sync-fallback])))]
    (ln-shared/run-auto-sync-tick!
     state-atom bootstrap identity state-file conn-opts sync-atom
     {:check-fd-pressure! check-light-fd-pressure!
      :sync-account! maybe-sync-account-state!
      :connection-live? connection-live?
      :send-all-envelopes! send-all-envelopes!
      :reconnect-cps! (fn [rfn on-reconn] (rfn on-reconn))
      :apply-conn-event! apply-conn-event!
      :sync-conn-diagnostics! sync-conn-diagnostics!
      :save-state-async! save-light-state-async!})))

(defn- detect-lan-ipv4
  "Finds the first non-internal IPv4 address using node:os networkInterfaces,
   falling back to 127.0.0.1 on exception or if none found."
  []
  (try
    (let [ifaces (.networkInterfaces node-os)
          addrs (for [k (js/Object.keys ifaces)
                      entry (aget ifaces k)
                      :when (and (not (.-internal entry))
                                 (= (.-family entry) "IPv4"))]
                  (.-address entry))]
      (or (first addrs) "127.0.0.1"))
    (catch :default _
      "127.0.0.1")))

(declare verify-node-boot-trusted-root!)

(defn- start-light-node-auto-updater!
  "P-UPD-1 / D40.1: Runs the generation-tagged `deploy/reduce-light-update-tick` polling loop
   for Node.js light nodes (`serve` mode). Verifies pointer signature + monotonic version +
   SHA-256 == CID, runs async pre-swap `--version` health check, atomically swaps bundle (with
   `.lkg` rollback backup), emits structured JSONL events, and exits cleanly (`0`) for
   supervisor/driver respawn."
  ([opts identity events-out stop-all! save-state-fn!]
   (start-light-node-auto-updater! opts identity events-out stop-all! save-state-fn! nil))
  ([opts identity events-out stop-all! save-state-fn! conn-atom]
   (if-not (:auto-update-pointer opts)
     (do
       (swap! light-runtime-telemetry-atom assoc :auto-update
              {:enabled? false
               :pointer nil
               :trusted-authorities-count 0
               :last-check-ms nil
               :last-error nil
               :disabled-reason "opt-in-flags-not-set"})
       nil)
     (let [pointer-url (:auto-update-pointer opts)
           bundle-path (when (exists? js/__filename) js/__filename)
           current-cid (try
                         (when (and bundle-path (.existsSync node-fs bundle-path))
                           (let [h (.createHash node-crypto "sha256")]
                             (.update h (.readFileSync node-fs bundle-path))
                             (.digest h "hex")))
                         (catch :default _ nil))
           proxy-url (resolve-proxy-url (:proxy opts))
           poll-ms (max 5000 (long (or (:auto-update-interval-ms opts) 60000)))
           trusted-auths (if (contains? opts :trusted-deploy-authorities)
                           (:trusted-deploy-authorities opts)
                           config/default-trusted-deploy-authorities)
           state-dir (:state-dir opts)
           policy-path (when (and (string? state-dir) (not (str/blank? state-dir)))
                         (.join node-path state-dir "updater-policy.edn"))
           persisted-pol (when (and policy-path (.existsSync node-fs policy-path))
                           (try
                             (let [raw (edn/read-string (.readFileSync node-fs policy-path "utf8"))]
                               (or (deploy/parse-persisted-updater-policy raw)
                                   {:corrupt-fields [:unparseable]}))
                             (catch :default _ {:corrupt-fields [:read-error]})))
           read-cur-epoch (fn []
                            (let [ep (get-in @light-runtime-telemetry-atom [:sync :finalized-epoch])]
                              (when (and (integer? ep) (pos? ep)) ep)))
           _ (swap! light-runtime-telemetry-atom assoc :auto-update
                    {:enabled? true
                     :pointer pointer-url
                     :trusted-authorities-count (count (or trusted-auths []))
                     :last-check-ms (.now js/Date)
                     :last-error nil
                     :disabled-reason nil})
           _ (swap! process-runtime-atom assoc :updater
                    {:state (deploy/init-light-updater-state
                             (cond-> {:node-id (or (:peer-id identity) "light-node")
                                      :artifact-role :light-node
                                      :current-version config/version
                                      :current-cid current-cid
                                      :pointer-url pointer-url
                                      :force-http? (boolean (:auto-update-force-http? opts))
                                      :prefer-manifest-first? true
                                      :trusted-deploy-authorities trusted-auths
                                      :pinned-version (:pin-version opts)
                                      :proxy-url proxy-url
                                      :poll-interval-ms poll-ms}
                               (some? (:deploy-crl-url opts)) (assoc :crl-url (:deploy-crl-url opts))
                               (some? (:last-applied-seq opts)) (assoc :last-applied-seq (:last-applied-seq opts))
                               (some? (:require-pqc-identity? opts)) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
                               (some? (:enforce-deploy-quorum? opts)) (assoc :enforce-deploy-quorum? (boolean (:enforce-deploy-quorum? opts)))
                               (some? (:deploy-channel opts)) (assoc :deploy-channel (:deploy-channel opts))
                               (some? (:deploy-grace-until-epoch opts)) (assoc :deploy-grace-until-epoch (:deploy-grace-until-epoch opts))
                               (some? (:max-config-seq-floor-jump opts)) (assoc :max-config-seq-floor-jump (:max-config-seq-floor-jump opts))
                               (seq (:revoked-deploy-authorities opts)) (assoc :revoked-deploy-authorities (set (:revoked-deploy-authorities opts)))
                               (some? (:min-config-seq-floor opts)) (assoc :min-config-seq-floor (:min-config-seq-floor opts))
                               (some? persisted-pol) (assoc :persisted-policy persisted-pol)))
                     :staged-bytes nil
                     :staged-path nil
                     :stage-write-promise nil
                     :retry-timer nil})
           updater-atom (cursor process-runtime-atom [:updater :state])
           staged-bytes-atom (cursor process-runtime-atom [:updater :staged-bytes])
           staged-path-atom (cursor process-runtime-atom [:updater :staged-path])
           stage-write-promise-atom (cursor process-runtime-atom [:updater :stage-write-promise])
           retry-timer-atom (cursor process-runtime-atom [:updater :retry-timer])
           dispatch! (fn dispatch! [ev]
                       (let [effs (state-root/swap-transition! updater-atom #(deploy/reduce-light-update-tick % ev))]
                         (doseq [eff effs]
                           (case (:effect eff)
                             :fetch-pointer
                             (let [gen (:generation eff)]
                               (http-get-bytes!
                                pointer-url (:proxy-url eff) 15000
                                (fn [res]
                                  (let [now-ms (.now js/Date)]
                                    (if (:ok? res)
                                      (let [txt (fressian/bytes->utf8 (:bytes res))
                                            ptr (try (edn/read-string txt) (catch :default _ nil))]
                                        (if (map? ptr)
                                          (let [mesh-ok? (boolean (and conn-atom (fn? (:send-fn @conn-atom))))
                                                cur-ep (read-cur-epoch)]
                                            (swap! light-runtime-telemetry-atom update :auto-update
                                                   status-core/record-auto-update-check now-ms nil)
                                            (dispatch! (cond-> {:type :pointer-seen
                                                                :pointer ptr
                                                                :pointer-url pointer-url
                                                                :mesh-connected? mesh-ok?
                                                                :generation gen}
                                                         (integer? cur-ep) (assoc :epoch cur-ep))))
                                          (do
                                            (swap! light-runtime-telemetry-atom update :auto-update
                                                   status-core/record-auto-update-check now-ms "malformed-pointer-edn")
                                            (emit-json-line! {"event" "auto-update-diagnose"
                                                              "reason" "malformed-pointer-edn"
                                                              "url" pointer-url}
                                                             events-out))))
                                      (let [err-str (or (:error res) (str "fetch-pointer-http-" (or (:status res) "err")))]
                                        (swap! light-runtime-telemetry-atom update :auto-update
                                               status-core/record-auto-update-check now-ms err-str)
                                        (emit-json-line! {"event" "auto-update-diagnose"
                                                          "reason" "fetch-pointer-failed"
                                                          "status" (:status res)
                                                          "error" (:error res)}
                                                         events-out)))))))

                             :fetch-crl
                             (let [gen (:generation eff)
                                   from-poll? (boolean (:from-poll? eff))
                                   crl-url (:crl-url eff)]
                               (when (and (string? crl-url) (not (str/blank? crl-url)))
                                 (http-get-bytes!
                                  crl-url (:proxy-url eff) 15000
                                  (fn [res]
                                    (let [cur-ep (read-cur-epoch)]
                                      (if (:ok? res)
                                        (let [txt (fressian/bytes->utf8 (:bytes res))
                                              crl (try (edn/read-string txt) (catch :default _ nil))]
                                          (if (map? crl)
                                            (dispatch! (cond-> {:type :apply-crl
                                                                :crl crl
                                                                :from-poll? from-poll?
                                                                :generation gen}
                                                         (some? cur-ep) (assoc :epoch cur-ep)))
                                            (do
                                              (emit-json-line! {"event" "auto-update-diagnose"
                                                                "reason" "malformed-crl-edn"
                                                                "url" crl-url}
                                                               events-out)
                                              (dispatch! (cond-> {:type :crl-fetch-failed
                                                                  :reason :malformed-crl-edn
                                                                  :url crl-url
                                                                  :from-poll? from-poll?
                                                                  :generation gen}
                                                           (some? cur-ep) (assoc :epoch cur-ep))))))
                                        (do
                                          (emit-json-line! {"event" "auto-update-diagnose"
                                                            "reason" "fetch-crl-failed"
                                                            "url" crl-url
                                                            "status" (:status res)
                                                            "error" (:error res)}
                                                           events-out)
                                          (dispatch! (cond-> {:type :crl-fetch-failed
                                                              :reason (or (:error res) :fetch-crl-failed)
                                                              :url crl-url
                                                              :from-poll? from-poll?
                                                              :generation gen}
                                                       (some? cur-ep) (assoc :epoch cur-ep))))))))))

                             :persist-updater-policy
                             (when (and policy-path (map? (:policy eff)))
                               (try
                                 (let [tmp-path (str policy-path ".tmp")]
                                   (.mkdirSync node-fs state-dir #js {:recursive true})
                                   (.writeFileSync node-fs tmp-path (pr-str (:policy eff)) #js {:encoding "utf8" :mode 0600})
                                   (.renameSync node-fs tmp-path policy-path))
                                 (catch :default e
                                   (emit-json-line! {"event" "auto-update-diagnose"
                                                     "reason" "persist-updater-policy-failed"
                                                     "error" (str e)}
                                                    events-out))))

                             :fetch-bundle-mesh-chunks
                             (let [gen (:generation eff)
                                   cid (:cid eff)
                                   chunk-bytes (or (:chunk-size-bytes eff) deploy/default-mesh-chunk-size-bytes)
                                   probe-ms (or (:probe-timeout-ms eff) 3000)
                                   chunk-ms (or (:chunk-timeout-ms eff) 5000)
                                   total-ms (or (:total-timeout-ms eff) 15000)
                                   send-fn (when conn-atom (:send-fn @conn-atom))]
                               (if-not (fn? send-fn)
                                 (dispatch! {:type :mesh-fetch-failed
                                             :cid cid
                                             :reason :mesh-disconnected
                                             :generation gen})
                                 (let [req-id (str "mesh-upd-" gen "-" (subs (str cid) 0 (min 8 (count (str cid)))) "-" (.now js/Date))
                                       asm-atom (make-io-cell (deploy/init-mesh-chunk-assembly cid chunk-bytes))
                                       settled? (make-io-cell false)
                                       chunk-timer (make-io-cell nil)
                                       total-timer (make-io-cell nil)
                                       cleanup! (fn []
                                                  (swap! mesh-chunk-handlers-atom dissoc req-id)
                                                  (when-let [t @chunk-timer]
                                                    (js/clearTimeout t)
                                                    (reset! chunk-timer nil))
                                                  (when-let [t @total-timer]
                                                    (js/clearTimeout t)
                                                    (reset! total-timer nil)))
                                       fail! (fn [reason]
                                               (when (cas! settled? false true)
                                                 (cleanup!)
                                                 (dispatch! {:type :mesh-fetch-failed
                                                             :cid cid
                                                             :reason reason
                                                             :generation gen})))
                                       send-chunk! (fn send-chunk! [offset length timeout-ms retried?]
                                                     (when-let [t @chunk-timer]
                                                       (js/clearTimeout t))
                                                     (reset! chunk-timer
                                                             (js/setTimeout
                                                              (fn []
                                                                (if (and (not @settled?) (not retried?))
                                                                  (send-chunk! offset length chunk-ms true)
                                                                  (fail! :mesh-chunk-timeout)))
                                                              timeout-ms))
                                                     (try
                                                       (let [req (deploy/build-mesh-chunk-request cid offset length req-id)
                                                             pk-hex (or (:pubkey-hex identity) (:pubkey identity))
                                                             wire (hub-dispatch/wrap-agent-event-with-opts core-mesh/wrap-agent-event req pk-hex (:privkey-bytes identity) nil {:envelope-v2-emit? (true? (:envelope-v2-emit? opts))})]
                                                         (send-fn wire))
                                                       (catch :default _
                                                         (fail! :mesh-send-failed))))
                                       on-chunk-res (fn [res]
                                                      (when (and (not @settled?)
                                                                 (= req-id (:req-id res)))
                                                        (let [step (deploy/reduce-mesh-chunk-response @asm-atom res)]
                                                          (cond
                                                            (not (:ok? step))
                                                            (fail! (or (:error step) :mesh-chunk-error))

                                                            (:done? step)
                                                            (when (cas! settled? false true)
                                                              (cleanup!)
                                                              (reset! staged-bytes-atom (:bytes step))
                                                              (dispatch! {:type :blob-fetched
                                                                          :cid cid
                                                                          :bytes (:bytes step)
                                                                          :source :mesh
                                                                          :generation gen}))

                                                            :else
                                                            (do
                                                              (reset! asm-atom (:state step))
                                                              (send-chunk! (get-in step [:next-req :offset])
                                                                           (get-in step [:next-req :length])
                                                                           chunk-ms
                                                                           false))))))]
                                   (swap! mesh-chunk-handlers-atom assoc req-id on-chunk-res)
                                   (reset! total-timer (js/setTimeout #(fail! :mesh-total-timeout) total-ms))
                                   (send-chunk! 0 chunk-bytes probe-ms false))))

                             :schedule-http-retry
                             (let [gen (:generation eff)
                                   delay-ms (max 100 (long (or (:delay-ms eff) 1000)))]
                               (when-let [prev @retry-timer-atom]
                                 (js/clearTimeout prev))
                               (reset! retry-timer-atom
                                       (js/setTimeout #(dispatch! {:type :http-retry-timer-fired :generation gen})
                                                      delay-ms)))

                             :fetch-bundle-blob
                             (let [gen (:generation eff)
                                   cid (:cid eff)
                                   range-vec (:range eff)
                                   blob-url (or (:url eff) (deploy/build-blob-fetch-url pointer-url cid))
                                   timeout-ms (if range-vec 15000 30000)]
                               (http-get-bytes!
                                blob-url (:proxy-url eff) timeout-ms
                                {:range range-vec :total-timeout-ms timeout-ms}
                                (fn [res]
                                  (cond
                                    (and range-vec (:ok? res) (= 206 (:status res)))
                                    (if-let [cr (deploy/parse-content-range (:content-range res))]
                                      (dispatch! {:type :http-range-chunk-fetched
                                                  :status 206
                                                  :start (:start cr)
                                                  :end (:end cr)
                                                  :total-bytes (:total-bytes cr)
                                                  :bytes (:bytes res)
                                                  :etag (:etag res)
                                                  :generation gen})
                                      (dispatch! {:type :blob-fetch-failed
                                                  :cid cid
                                                  :status 206
                                                  :reason :malformed-content-range
                                                  :generation gen}))

                                    (and range-vec (:ok? res) (= 200 (:status res)))
                                    (do
                                      (reset! staged-bytes-atom (:bytes res))
                                      (dispatch! {:type :http-range-chunk-fetched
                                                  :status 200
                                                  :bytes (:bytes res)
                                                  :generation gen}))

                                    (:ok? res)
                                    (do
                                      (reset! staged-bytes-atom (:bytes res))
                                      (dispatch! {:type :blob-fetched :cid cid :bytes (:bytes res) :generation gen}))

                                    :else
                                    (do
                                      (emit-json-line! {"event" "auto-update-diagnose"
                                                        "reason" "fetch-bundle-blob-failed"
                                                        "cid" cid
                                                        "url" blob-url
                                                        "status" (:status res)
                                                        "error" (:error res)}
                                                       events-out)
                                      (dispatch! (cond-> {:type :blob-fetch-failed
                                                          :cid cid
                                                          :status (:status res)
                                                          :reason (or (:error res) :http-fetch-failed)
                                                          :aborted-mid-body? (true? (:aborted-mid-body? res))
                                                          :received-bytes (long (or (:received-bytes res) 0))
                                                          :generation gen}
                                                   (:total-bytes res) (assoc :total-bytes (:total-bytes res))
                                                   (:partial-bytes res) (assoc :partial-bytes (:partial-bytes res))
                                                   (:etag res) (assoc :etag (:etag res)))))))))

                             :stage-light-bundle
                             (let [bs (or (:bytes eff) @staged-bytes-atom)]
                               (when (and bundle-path bs)
                                 (reset! staged-bytes-atom bs)
                                 (let [dir (.dirname node-path bundle-path)
                                       cid8 (subs (str (:cid eff)) 0 (min 8 (count (str (:cid eff)))))
                                       tmp-p (.join node-path dir (str ".bitecho-update-" cid8 ".cjs.tmp"))
                                       buf (.from js/Buffer (.-buffer bs)
                                                  (.-byteOffset bs)
                                                  (.-byteLength bs))]
                                   (reset! staged-path-atom tmp-p)
                                   (reset! stage-write-promise-atom
                                           (-> (.writeFile node-fsp tmp-p buf #js {:mode 0755})
                                               (.catch (fn [e]
                                                         (emit-json-line! {"event" "auto-update-diagnose"
                                                                           "reason" "stage-write-failed"
                                                                           "detail" (.-message e)}
                                                                          events-out)
                                                         (throw e))))))))

                             :atomic-swap-and-restart-light-node
                             (let [gen (:generation eff)
                                   cid (:cid eff)
                                   tmp-p @staged-path-atom
                                   write-p (or @stage-write-promise-atom (js/Promise.resolve nil))]
                               (when (and bundle-path tmp-p)
                                 (-> write-p
                                     (.then (fn [_]
                                              (let [active-tr (or (:manifest (verify-node-boot-trusted-root! opts))
                                                                  state-root/bundled-trusted-root-manifest)
                                                    staged-str (try (.readFileSync node-fs tmp-p "utf8") (catch :default _ nil))
                                                    pupd-res (state-root/plan-pupd1-pre-swap-trust-root-check active-tr staged-str {})]
                                                (if-not (:ok? pupd-res)
                                                  (let [err-k (or (:error pupd-res) :pupd1-trust-root-mismatch)]
                                                    (swap! light-runtime-telemetry-atom update-in [:diagnostics err-k] (fnil inc 0))
                                                    (emit-json-line! {"event" "auto-update-diagnose"
                                                                      "reason" (name err-k)
                                                                      "preserve_active" true
                                                                      "preserve_lkg" true}
                                                                     events-out)
                                                    (dispatch! {:type :health-check-result :healthy? false :generation gen}))
                                                  (.execFile node-child-process
                                                             (.-execPath js/process)
                                                             (clj->js (light-rt/build-node-spawn-args
                                                                       (array-seq (.-execArgv js/process))
                                                                       tmp-p
                                                                       ["--help"]))
                                                             #js {:timeout 10000}
                                                             (fn [err _stdout _stderr]
                                                               (if err
                                                                 (dispatch! {:type :health-check-result :healthy? false :generation gen})
                                                                 (let [lkg-p (str bundle-path ".lkg")]
                                                                   (-> (.copyFile node-fsp bundle-path lkg-p)
                                                                       (.catch (fn [_] nil))
                                                                       (.then (fn [_] (.rename node-fsp tmp-p bundle-path)))
                                                                       (.then (fn [_]
                                                                                (when save-state-fn! (save-state-fn!))
                                                                                (when stop-all! (stop-all!))
                                                                                (emit-json-line! {"event" "auto-update-applied"
                                                                                                  "cid" cid
                                                                                                  "restarting" true}
                                                                                                 events-out)
                                                                                (.exit js/process 0)))
                                                                       (.catch (fn [e]
                                                                                 (emit-json-line! {"event" "auto-update-diagnose"
                                                                                                   "reason" "atomic-swap-failed"
                                                                                                   "detail" (.-message e)}
                                                                                                  events-out)
                                                                                 (dispatch! {:type :health-check-result :healthy? false :generation gen}))))))))))))
                                     (.catch (fn [_]
                                               (dispatch! {:type :health-check-result :healthy? false :generation gen}))))))

                             :restore-lkg-light-bundle
                             (do
                               (when-let [tmp-p @staged-path-atom]
                                 (-> (.unlink node-fsp tmp-p) (.catch (fn [_] nil))))
                               (emit-json-line! {"event" "auto-update-rolled-back"
                                                 "lkg_version" (:lkg-version eff)
                                                 "lkg_cid" (:lkg-cid eff)}
                                                events-out))

                             :diagnose
                             (emit-json-line! {"event" "auto-update-diagnose"
                                               "reason" (name (or (:reason eff) :unknown))
                                               "cause" (when (:cause eff) (name (:cause eff)))}
                                              events-out)

                             :obs-record
                             (emit-json-line! {"event" "auto-update-obs"
                                               "transition" (name (or (get-in eff [:record :data :transition]) :unknown))}
                                              events-out)

                             nil))))
           t0 (js/setTimeout #(dispatch! {:type :poll-tick}) 15000)
           iv (js/setInterval #(dispatch! {:type :poll-tick}) poll-ms)]
       (fn []
         (js/clearTimeout t0)
         (js/clearInterval iv)
         (when-let [rt @retry-timer-atom]
           (js/clearTimeout rt)
           (reset! retry-timer-atom nil)))))))

(defn- node-pid-alive?
  [pid]
  (if (and (number? pid) (pos? pid))
    (try
      (.kill js/process (int pid) 0)
      true
      (catch :default e
        (= "EPERM" (.-code e))))
    false))

(defn- generate-node-lock-token
  []
  (try
    (.toString (.randomBytes ^js node-crypto 8) "hex")
    (catch :default _
      (str (.now js/Date) "-" (.-pid js/process)))))

(defn- node-write-lock-exclusive!
  "OS-atomic O_CREAT|O_EXCL|O_WRONLY (mode 0600) write + fsyncSync + closeSync.
   Returns `:created` or `:exists`."
  [lock-path payload-map]
  (let [consts (.-constants ^js node-fs)
        flags (bit-or (.-O_CREAT ^js consts)
                      (.-O_EXCL ^js consts)
                      (.-O_WRONLY ^js consts))
        data (pr-str payload-map)]
    (try
      (let [fd (.openSync ^js node-fs lock-path flags 0600)]
        (try
          (.writeSync ^js node-fs fd data nil "utf8")
          (.fsyncSync ^js node-fs fd)
          (finally
            (.closeSync ^js node-fs fd))))
      :created
      (catch :default e
        (if (= "EEXIST" (.-code e))
          :exists
          (throw e))))))

(defn- node-read-existing-lock-holder
  [lock-path ctrl-path]
  (let [lock-info (when (.existsSync ^js node-fs lock-path)
                    (try (edn/read-string (.readFileSync ^js node-fs lock-path "utf8"))
                         (catch :default _ nil)))
        ctrl-info (when (.existsSync ^js node-fs ctrl-path)
                    (try (js->clj (.parse js/JSON (.readFileSync ^js node-fs ctrl-path "utf8")))
                         (catch :default _ nil)))
        raw-pid (or (when (map? lock-info) (:pid lock-info))
                    (when (map? ctrl-info) (or (get ctrl-info "pid") (:pid ctrl-info))))
        pid-num (when (some? raw-pid)
                  (let [n (js/Number raw-pid)]
                    (when (and (js/Number.isFinite n) (pos? n)) (long n))))]
    (when (or (map? lock-info) (some? pid-num))
      {:pid pid-num
       :token (when (map? lock-info) (:token lock-info))
       :timestamp-ms (when (map? lock-info) (:timestamp-ms lock-info))})))

(defn acquire-serve-lock!
  "OS-atomic single-instance `serve.lock` guard for Node.js (`BIP-022` Stage B Row 10; Rules 4 & 5).
   Driven by `bitecho.lifecycle.lock-core/transition-lock` using `O_CREAT|O_EXCL|O_WRONLY` (`0600`)."
  ([state-dir] (acquire-serve-lock! state-dir nil))
  ([state-dir {:keys [current-pid pid-alive-fn timestamp-ms token]}]
   (let [dir (or state-dir ".")
         _ (when-not (.existsSync ^js node-fs dir)
             (.mkdirSync ^js node-fs dir #js {:recursive true :mode 0700}))
         lock-path (.join ^js node-path dir "serve.lock")
         ctrl-path (.join ^js node-path dir "control.json")
         my-pid (long (or current-pid (.-pid js/process)))
         my-tok (or token (generate-node-lock-token))
         alive-fn (or pid-alive-fn node-pid-alive?)
         now-ms (long (or timestamp-ms (.now js/Date)))
         ctrl-holder (when (and (not (.existsSync ^js node-fs lock-path))
                                (.existsSync ^js node-fs ctrl-path))
                       (node-read-existing-lock-holder lock-path ctrl-path))
         init-st (lock-core/init-lock-state {:mode :pid-file
                                             :lock-id lock-path
                                             :self-id my-pid
                                             :token my-tok
                                             :runtime "nodejs"
                                             :generation 1})
         [st0 effs0] (lock-core/transition-lock init-st {:type :acquire-requested :now-ms now-ms})]
     (loop [cur-st st0
            effs effs0
            all-diags []]
       (let [diag-effs (filterv #(= :diagnose (:effect %)) effs)
             next-diags (into all-diags diag-effs)
             action-eff (first (remove #(= :diagnose (:effect %)) effs))]
         (case (:effect action-eff)
           :fs-create-exclusive
           (let [live-ctrl? (boolean (and ctrl-holder
                                          (some? (:pid ctrl-holder))
                                          (not= (:pid ctrl-holder) my-pid)
                                          (alive-fn (:pid ctrl-holder))))
                 create-res (if live-ctrl?
                              :exists
                              (node-write-lock-exclusive! lock-path (:payload action-eff)))]
             (if (= :created create-res)
               (let [[st' effs'] (lock-core/transition-lock cur-st {:type :create-exclusive-ok
                                                                    :generation (:generation action-eff)
                                                                    :now-ms now-ms})]
                 (recur st' effs' next-diags))
               (let [holder (or (node-read-existing-lock-holder lock-path ctrl-path) ctrl-holder)
                     h-pid (:pid holder)
                     alive? (boolean (and h-pid (not= h-pid my-pid) (alive-fn h-pid)))
                     [st' effs'] (lock-core/transition-lock cur-st {:type :create-exclusive-exists
                                                                    :generation (:generation action-eff)
                                                                    :existing-holder holder
                                                                    :holder-alive? alive?
                                                                    :now-ms now-ms})]
                 (recur st' effs' next-diags))))

           :fs-reclaim-stale
           (do
             (when (.existsSync ^js node-fs lock-path)
               (try (.unlinkSync ^js node-fs lock-path) (catch :default _ nil)))
             (let [recreate-res (node-write-lock-exclusive! lock-path (:payload action-eff))]
               (if (= :created recreate-res)
                 (let [[st' effs'] (lock-core/transition-lock cur-st {:type :stale-reclaim-ok
                                                                      :generation (:generation action-eff)
                                                                      :stale-pid (:expected-stale-pid action-eff)
                                                                      :now-ms now-ms})]
                   (recur st' effs' next-diags))
                 (let [[st' effs'] (lock-core/transition-lock cur-st {:type :stale-reclaim-race
                                                                      :generation (:generation action-eff)
                                                                      :now-ms now-ms})]
                   (recur st' effs' next-diags)))))

           :activate-leader
           (let [reclaimed? (boolean (:reclaimed-stale-lock? cur-st))
                 stale-pid (:stale-pid cur-st)]
             (cond-> {:ok? true
                      :locked-pid my-pid
                      :token my-tok
                      :lock-file lock-path
                      :reclaimed-stale-lock? reclaimed?
                      :lock-state cur-st
                      :effects next-diags}
               reclaimed? (assoc :stale-pid stale-pid)))

           :reject-duplicate
           (let [canon-err (:error action-eff)
                 locked-pid (:holder-pid cur-st)
                 diag (first (filter #(= :duplicate-serve-instance-rejected (:reason %)) next-diags))]
             {:ok? false
              :error "duplicate-instance"
              :canonical-error canon-err
              :locked-pid locked-pid
              :attempted-pid my-pid
              :lock-state cur-st
              :diagnose diag
              :effects next-diags})

           {:ok? false
            :error "lock-acquisition-failed"
            :lock-state cur-st
            :effects next-diags}))))))

(defn release-serve-lock!
  "Releases `<state-dir>/serve.lock` only if on-disk `:pid` and `:token` match self."
  ([state-dir] (release-serve-lock! state-dir nil nil))
  ([state-dir expected-pid] (release-serve-lock! state-dir expected-pid nil))
  ([state-dir expected-pid expected-token]
   (when state-dir
     (let [lock-path (.join ^js node-path state-dir "serve.lock")]
       (when (.existsSync ^js node-fs lock-path)
         (let [info (try (edn/read-string (.readFileSync ^js node-fs lock-path "utf8"))
                         (catch :default _ nil))
               owner-pid (when (map? info) (:pid info))
               owner-tok (when (map? info) (:token info))
               pid-ok? (or (nil? expected-pid)
                           (nil? owner-pid)
                           (= (long expected-pid) (long owner-pid)))
               tok-ok? (or (nil? expected-token)
                           (nil? owner-tok)
                           (= (str expected-token) (str owner-tok)))]
           (when (and pid-ok? tok-ok?)
             (try (.unlinkSync ^js node-fs lock-path) (catch :default _ false)))))))))

(defn- resolve-node-boot-trusted-root
  [opts]
  (let [explicit-path (or (:trusted-root-manifest-path opts)
                          (aget (.-env js/process) "BITECHO_TRUSTED_ROOT_MANIFEST"))
        bundle-cand (try (.-filename js/module) (catch :default _ nil))
        lkg-cand (or (:lkg-path opts)
                     (when bundle-cand (str bundle-cand ".lkg"))
                     (when-let [sd (:state-dir opts)] (.join ^js node-path sd "bitecho-light-node.cjs.lkg")))
        has-lkg? (boolean (and lkg-cand (.existsSync node-fs lkg-cand)))
        parse-edn-file (fn [p]
                         (try
                           (let [m (edn/read-string (.readFileSync node-fs p "utf8"))]
                             (when (map? m) m))
                           (catch :default _ nil)))]
    (cond
      (contains? opts :trusted-root-manifest)
      {:source :config :manifest (:trusted-root-manifest opts) :has-lkg? has-lkg?}

      (and (string? explicit-path) (not (str/blank? explicit-path)))
      {:source :override
       :manifest (when (.existsSync node-fs explicit-path) (parse-edn-file explicit-path))
       :has-lkg? has-lkg?}

      (.existsSync node-fs "resources/trusted-root-anchors.edn")
      {:source :disk :manifest (parse-edn-file "resources/trusted-root-anchors.edn") :has-lkg? has-lkg?}

      :else
      (let [ext (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)]
        {:source :bundled :manifest (when (:ok? ext) (:manifest ext)) :has-lkg? has-lkg?}))))

(defn verify-node-boot-trusted-root!
  "Verifies `:trusted-root-anchors` at Node.js light-node boot (`W2.1`), failing closed with
   counted `:trusted-root-manifest-unavailable` / `:untrusted-witness-committee` and `.lkg` retention."
  ([] (verify-node-boot-trusted-root! {}))
  ([opts]
   (let [{:keys [source manifest has-lkg?]} (resolve-node-boot-trusted-root opts)
         exp-dig (or (:expected-trust-root-digest opts)
                     (:expected-digest opts)
                     (let [ev (aget (.-env js/process) "BITECHO_TRUSTED_ROOT_EXPECTED_DIGEST")]
                       (when (and (string? ev) (not (str/blank? ev))) ev)))
         allow-ovr? (boolean (or (:allow-unpinned-override? opts)
                                 (= "1" (aget (.-env js/process) "BITECHO_ALLOW_UNPINNED_TRUSTED_ROOT_OVERRIDE"))))
         res (state-root/verify-boot-trusted-root
              manifest
              (cond-> {:source source
                       :has-lkg? has-lkg?
                       :allow-unpinned-override? allow-ovr?}
                exp-dig (assoc :expected-digest exp-dig)
                (:commercial-operators opts) (assoc :commercial-operators (:commercial-operators opts))))]
     (when (:unpinned-override? res)
       (.write (.-stderr js/process)
               (str "{\"event\":\"boot-diagnose\",\"reason\":\"trusted-root-unpinned-override-active\",\"source\":\""
                    (name source) "\",\"digest\":\"" (:digest res) "\"}\n")))
     res)))

(defn inspect-lkg-recovery-marker-node
  "Verifies `<state-dir>/lkg-recovery.marker` hygiene (`Prism seq 51 L2`): non-symlink regular file,
   strict POSIX `0600` (`rw-------`), and `fsyncSync` before floor reset."
  [state-dir]
  (let [marker-path (.join ^js node-path state-dir (:marker-filename state-root/lkg-recovery-marker-spec))]
    (if-not (.existsSync ^js node-fs marker-path)
      {:present? false :marker-mode nil :marker-fsynced? false :marker-path marker-path}
      (let [st (try (.lstatSync ^js node-fs marker-path) (catch :default _ nil))
            regular? (boolean (and st (.isFile st) (not (.isSymbolicLink st))))
            mode-bits (when st (bit-and (.-mode st) 0777))
            mode-ok? (and regular? (= mode-bits 0600))
            fsync-ok? (if-not mode-ok?
                        false
                        (try
                          (let [fd (.openSync ^js node-fs marker-path "r+")]
                            (try
                              (.fsyncSync ^js node-fs fd)
                              true
                              (finally (.closeSync ^js node-fs fd))))
                          (catch :default _ false)))]
        {:present? true
         :marker-mode (if mode-ok? "0600" (str (or mode-bits "non-regular")))
         :marker-fsynced? (boolean fsync-ok?)
         :marker-path marker-path}))))

(defn reconcile-boot-mode-b-floors!
  "Reconciles durable `:mode-b-floors` at Node.js boot (`W2.3`, `Prism seq 51 L1/L2`).
   Persists reset floors via `save-light-state!` (`write-atomic-fsync!`) STRICTLY BEFORE
   unlinking `lkg-recovery.marker` and syncing parent directory."
  [state-file state-dir initial-state active-generation opts]
  (let [lkg-flag? (boolean (:lkg-recovery? opts))
        marker-info (when (and state-dir lkg-flag?) (inspect-lkg-recovery-marker-node state-dir))
        persisted-floors (:mode-b-floors initial-state)
        eff-qc (or (:chain-state-qc opts)
                   (:lkg-recovery-qc opts)
                   (:last-verified-chain-state-qc initial-state))
        chk (state-root/check-floor-release-generation
             persisted-floors
             active-generation
             (cond-> {:lkg-recovery? lkg-flag?
                      :chain-state-qc eff-qc}
               marker-info (assoc :marker-mode (:marker-mode marker-info)
                                  :marker-fsynced? (:marker-fsynced? marker-info))))]
    (if-not (:ok? chk)
      {:ok? false
       :error (:error chk)
       :state initial-state
       :effects (:effects chk)}
      (let [next-floors (:floors chk)
            st' (if (some? next-floors)
                  (assoc initial-state :mode-b-floors next-floors)
                  initial-state)
            must-save? (boolean (and state-file
                                     (or (= :lkg-reset (:action chk))
                                         (and (= :missing-floors (:action chk))
                                              (.existsSync ^js node-fs (str state-file)))
                                         (not= persisted-floors next-floors))))]
        (when must-save?
          (when-let [f (:on-save-state! opts)] (f state-file))
          (save-light-state! state-file st'))
        (when (and (:consume-marker? chk)
                   marker-info
                   (:present? marker-info))
          (let [mp (:marker-path marker-info)]
            (when-let [f (:on-unlink-marker! opts)] (f mp))
            (.unlinkSync ^js node-fs mp)
            (try
              (let [dfd (.openSync ^js node-fs (.dirname ^js node-path mp) "r")]
                (try (.fsyncSync ^js node-fs dfd) (finally (.closeSync ^js node-fs dfd))))
              (catch :default _ nil))))
        {:ok? true
         :action (:action chk)
         :state st'
         :effects (:effects chk)}))))

(defn store-node-archival-keybox!
  "BIP-050 Wave 2 (`W2.5`): Stores an archival epoch master key into `<state-dir>/identity/keystore.enc.edn`
   (`0600` + `fsync` + parent dir `fsync`) STRICTLY BEFORE invoking `on-receipt-saved!` for `state.fressian`."
  [state-dir passphrase {:keys [subnet-id key-epoch epoch-master-key bundle-cid settled-epoch
                                on-keystore-saved! on-receipt-saved! now-ms]}]
  (let [identity-dir (.join ^js node-path (str state-dir) "identity")
        enc-file (.join ^js node-path identity-dir "keystore.enc.edn")
        plan (tarchive/plan-keybox-first-write {:subnet-id subnet-id :key-epoch key-epoch :charges 1})]
    (cond
      (not (.existsSync ^js node-fs enc-file))
      {:ok? false :error :encrypted-keystore-required}

      (str/blank? (str passphrase))
      {:ok? false :error :keystore-passphrase-required}

      :else
      (let [cur-ks (edn/read-string (.readFileSync ^js node-fs enc-file "utf8"))
            store-res (kp/store-archival-keybox
                       cur-ks passphrase
                       {:subnet-id subnet-id
                        :key-epoch key-epoch
                        :epoch-master-key epoch-master-key
                        :bundle-cid bundle-cid
                        :now-ms now-ms})]
        (if-not (:ok? store-res)
          store-res
          (do
            (node-shell/atomic-write-file! (str enc-file) (pr-str (:keystore store-res)) 0600)
            (try
              (let [dfd (.openSync ^js node-fs identity-dir "r")]
                (try (.fsyncSync ^js node-fs dfd) (finally (.closeSync ^js node-fs dfd))))
              (catch :default _ nil))
            (when (fn? on-keystore-saved!) (on-keystore-saved!))
            (let [receipt {:bundle-cid (when (string? bundle-cid)
                                         (str/lower-case (str/trim bundle-cid)))
                           :settled-epoch (long (or settled-epoch 0))
                           :key-epoch (:key-epoch store-res)
                           :subnet-id (:subnet-id store-res)}]
              (when (fn? on-receipt-saved!) (on-receipt-saved! receipt))
              {:ok? true
               :write-order (:write-order plan)
               :subnet-id (:subnet-id store-res)
               :key-epoch (:key-epoch store-res)
               :archival-keyboxes (:archival-keyboxes store-res)
               :receipt receipt})))))))

(defn reconcile-archival-startup!
  "BIP-050 Wave 2 (`W2.5`): Non-blocking archival startup recovery for Node.js light node."
  [state identity opts]
  (tarchive/reconcile-archival-startup state (:archival-keyboxes identity) (or opts {})))

(defn- resolve-mealy-workspace-roots!
  "Resolves configured `--mealy-workspace-roots` via `fs.realpathSync` at startup (Lumen L3)."
  [roots]
  (->> (or roots [])
       (keep (fn [r]
               (try
                 (let [rp (.realpathSync node-fs (str r))]
                   (when (.isDirectory (.statSync node-fs rp))
                     rp))
                 (catch :default _ nil))))
       distinct
       vec))

(defn- kill-mealy-proc-group!
  "Kills a detached Mealy worker process group cleanly (`process.kill(-pid, SIGKILL)`, Axiom M1)."
  [pid]
  (when (and (integer? pid) (pos? pid))
    (try
      (.kill js/process (- pid) "SIGKILL")
      (catch :default _
        (try (.kill js/process pid "SIGKILL") (catch :default _ nil))))))

(defn execute-structured-devops-plan!
  "BIP-053 M1 structured host-ops executor for Node light-node shell.
   Strictly gated behind `:enable-peer-devops-admin? true` (default OFF).
   Re-validates via `peer-rpc/build-structured-devops-plan`, spawns with `shell: false`,
   bounded timeout & maxBuffer, and scrubs secrets via `peer-rpc/redact-string-secrets`."
  [opts op payload req-id idem-key]
  (let [plan (peer-rpc/build-structured-devops-plan
              op
              payload
              {:enable-peer-devops-admin? (true? (:enable-peer-devops-admin? opts))
               :req-id req-id
               :idempotency-key idem-key})]
    (if-not (:ok? plan)
      plan
      (try
        (let [out (.execFileSync node-child-process
                                 (:bin plan)
                                 (clj->js (:argv plan))
                                 #js {"encoding" "utf8"
                                      "timeout" (:timeout-ms plan)
                                      "maxBuffer" (:max-bytes plan)
                                      "shell" false})]
          {:ok? true
           :op (:op plan)
           :idempotency-key (:idempotency-key plan)
           :output (peer-rpc/redact-string-secrets (str out))})
        (catch :default e
          {:ok? false
           :op (:op plan)
           :error :devops-admin-exec-failed
           :detail (peer-rpc/sanitize-error-detail
                    (peer-rpc/redact-string-secrets (or (.-message e) (str e))))})))))

(defn- handle-devops-rpc-exec-request!
  "Opt-in Node shell executor for `:devops/*` `peer-rpc-exec-request` events (BIP-053 M1).
   ONLY runs when `(:enable-peer-devops-admin? opts)` is explicitly `true` (default OFF).
   Executes the allowlisted non-shell plan and replies via `send-reply-fn!` (which atomically
   records the redacted response into `:peer-rpc-state`'s bounded idempotency cache)."
  [opts send-reply-fn! req-evt]
  (when (true? (:enable-peer-devops-admin? opts))
    (let [op-str (str (or (get req-evt "op") ""))
          op-kw (peer-rpc/normalize-op op-str)
          sid-wire (get req-evt "session_id")
          req-id (get req-evt "req_id")
          idem-key (get req-evt "idempotency_key")
          raw-payload (let [p (get req-evt "payload")] (if (map? p) p {}))
          res (execute-structured-devops-plan! opts op-kw raw-payload req-id idem-key)]
      (send-reply-fn!
       (cond-> {"cmd" "rpc-respond"
                "session_id" sid-wire
                "req_id" req-id
                "op" op-str
                "ok" (boolean (:ok? res))
                "now_ms" (.now js/Date)}
         idem-key (assoc "idempotency_key" idem-key)
         (:ok? res) (assoc "result" (peer-rpc/redact-devops-response
                                     {:op op-kw
                                      :idempotency-key (:idempotency-key res)
                                      :output (:output res)}))
         (not (:ok? res)) (assoc "error" (if (keyword? (:error res))
                                           (name (:error res))
                                           (str (or (:error res) "devops-admin-exec-failed")))))))))

(defn- persist-plugin-pins-node!
  "Atomically persists non-secret durable plugin pins (`plugins-pins.edn`, `0600`) in `state-dir` (`Prism L2`)."
  [state-dir pins]
  (when (and (string? state-dir) (not (str/blank? state-dir)))
    (try
      (let [pfile (.join ^js node-path state-dir "plugins-pins.edn")]
        (node-shell/atomic-write-file! pfile (pr-str (or pins {})) 0600))
      (catch :default _ nil))))

(defn- persist-plugin-blob-node!
  "Persists content-addressed plugin manifest/source bytes under `<state-dir>/plugins/<cid>.blob` (`0600`)."
  [state-dir cid bytes-u8]
  (when (and (string? state-dir) (not (str/blank? state-dir)) (string? cid) bytes-u8)
    (try
      (let [pdir (.join ^js node-path state-dir "plugins")
            bfile (.join ^js node-path pdir (str cid ".blob"))]
        (when-not (.existsSync ^js node-fs pdir)
          (.mkdirSync ^js node-fs pdir #js {"recursive" true "mode" 0700}))
        (node-shell/atomic-write-file! bfile (js/Buffer.from bytes-u8) 0600))
      (catch :default _ nil))))

(defn- append-gateway-wal-fsync!
  "BIP-057 Phase 1b r2 (`Axiom M2` / `Prism M2` / `Nexus M1`): Appends a canonical EDN WAL record
   to `0600` `<state-dir>/rpc-receipts.wal.edn` and calls `fsyncSync` before returning.
   Returns `{:ok? true}` or `{:ok? false :error :rpc-wal-write-failed :detail ...}` (Rule 5)."
  [state-dir record]
  (if-not (and (string? state-dir) (not (str/blank? state-dir)) (map? record))
    {:ok? false :error :rpc-wal-write-failed :detail "invalid-state-dir-or-record"}
    (try
      (.mkdirSync ^js node-fs state-dir #js {:recursive true :mode 0700})
      (let [wfile (.join ^js node-path state-dir "rpc-receipts.wal.edn")
            fd (.openSync ^js node-fs wfile "a" 0600)]
        (try
          (.writeSync ^js node-fs fd (str (pr-str record) "\n") nil "utf8")
          (.fsyncSync ^js node-fs fd)
          {:ok? true}
          (finally
            (.closeSync ^js node-fs fd))))
      (catch :default e
        {:ok? false
         :error :rpc-wal-write-failed
         :detail (or (when e (.-message e)) (str e))}))))

(defn- flush-gateway-wal-effects!
  "Flushes all `:wal-append-fsync` effects in `gw-fx`. Returns `{:ok? true}` if all succeeded,
   or the first `{:ok? false :error :rpc-wal-write-failed ...}` while counting `:rpc-wal-write-failed`."
  [runtime-atom state-dir gw-fx]
  (reduce (fn [acc gf]
            (if-not (:ok? acc)
              acc
              (if (= :wal-append-fsync (:effect gf))
                (let [wres (append-gateway-wal-fsync! state-dir (:record gf))]
                  (if (:ok? wres)
                    acc
                    (do
                      (when runtime-atom
                        (swap! runtime-atom update-in [:service-gateway :diagnostics :rpc-wal-write-failed] (fnil inc 0)))
                      wres)))
                acc)))
          {:ok? true}
          (or gw-fx [])))

(defn- load-service-gateway-node!
  "BIP-057 Phase 1b: Replays `0600` `<state-dir>/rpc-receipts.wal.edn` on boot via
   `service-gw/replay-wal-lines` (boot-expiring stale `:active-reserves`, trimming torn tail,
   and halting paid admission fail-closed on interior corruption)."
  [state-dir provider-pk provider-sk]
  (let [init-opts {:provider-principal provider-pk
                   :signing-configured? (some? provider-sk)}
        wfile (when (and (string? state-dir) (not (str/blank? state-dir)))
                (.join ^js node-path state-dir "rpc-receipts.wal.edn"))]
    (if-not (and wfile (.existsSync ^js node-fs wfile))
      (service-gw/init-gateway-state init-opts)
      (try
        (let [raw (.readFileSync ^js node-fs wfile "utf8")
              lines (str/split-lines raw)
              replayed (service-gw/replay-wal-lines init-opts lines (.now js/Date))]
          (:state replayed))
        (catch :default _
          (-> (service-gw/init-gateway-state init-opts)
              (assoc :paid-admission-halted? true)
              (update-in [:diagnostics :rpc-receipts-load-failed] (fnil inc 0))))))))

(defn- load-plugin-pins-node!
  "Reloads durable `plugins-pins.edn` + content-addressed plugin blobs on boot (`Lumen M1`).
   Every blob is re-verified `SHA-256 == cid` fail-closed via `plugin-rpc/reload-durable-pins`."
  [state-dir opts]
  (let [init-opts {:allow-describe? (true? (:plugin-allow-describe? opts))
                   :allow-paid-billing? true}
        pfile (when (and (string? state-dir) (not (str/blank? state-dir)))
                (.join ^js node-path state-dir "plugins-pins.edn"))]
    (if-not (and pfile (.existsSync ^js node-fs pfile))
      {:registry (plugin-rpc/init-plugin-registry init-opts) :sources {} :reply-routes {}}
      (try
        (let [pins (edn/read-string {:readers {}} (.readFileSync ^js node-fs pfile "utf8"))
              pdir (.join ^js node-path state-dir "plugins")
              lookup (fn [cid]
                       (let [bf (.join ^js node-path pdir (str cid ".blob"))]
                         (when (.existsSync ^js node-fs bf)
                           (js/Uint8Array. (.readFileSync ^js node-fs bf)))))
              reloaded (plugin-rpc/reload-durable-pins init-opts pins lookup (.now js/Date))]
          {:registry (:registry reloaded)
           :sources (:sources reloaded)
           :reply-routes {}})
        (catch :default _
          {:registry (plugin-rpc/init-plugin-registry init-opts) :sources {} :reply-routes {}})))))

(defn- parse-caps-csv
  [raw]
  (if (and (string? raw) (not (str/blank? raw)))
    (into #{}
          (keep (fn [tok]
                  (let [t (str/trim tok)
                        t (if (str/starts-with? t ":") (subs t 1) t)]
                    (when-not (str/blank? t)
                      (if (str/includes? t "/")
                        (let [i (str/index-of t "/")]
                          (keyword (subs t 0 i) (subs t (inc i))))
                        (keyword "cap" t))))))
          (str/split raw #","))
    #{:cap/none}))

(defn- prune-unreferenced-plugin-sources
  "Drops source strings in `sources` whose CID is no longer referenced by any active or `.lkg` plugin (`Lumen L3`)."
  [registry sources]
  (let [live-cids (into #{}
                        (mapcat (fn [[_ p]]
                                  (keep identity [(get-in p [:active :source-cid])
                                                  (get-in p [:lkg :source-cid])])))
                        (or (:plugins registry) {}))]
    (select-keys (or sources {}) live-cids)))

(defn- handle-ctl-plugin-node!
  "Local operator-only `ctl plugin <install|enable|disable|rollback|remove|list|status>` handler
   for BIP-056 Wave 2. Uses single-authority `runtime-atom` (`[:plugin-rpc]`, 0 new top-level atoms)."
  [cmd-map ctx done-fn]
  (let [rt-atom (or (:runtime-atom ctx) (get-in ctx [:opts :runtime-atom]))
        state-dir (or (:state-dir ctx) (get-in ctx [:opts :state-dir]))
        sub (str/lower-case (str (or (get cmd-map "subcommand") "list")))
        svc (get cmd-map "service_id")
        now-ms (.now js/Date)]
    (if-not rt-atom
      (done-fn {"ok" false "error" "plugin-runtime-unavailable"})
      (let [raw-price (get cmd-map "price_ech")
            parsed-price (when (some? raw-price)
                           (let [s (str/trim (str raw-price))]
                             (if (re-matches #"^\d+$" s)
                               (let [n (js/Number s)]
                                 (if (service-gw/safe-ech-int? n)
                                   {:ok? true :val n}
                                   {:ok? false :error "plugin-invalid-price-ech"}))
                               {:ok? false :error "plugin-invalid-price-ech"})))]
        (if (and (some? parsed-price) (not (:ok? parsed-price)))
          (done-fn {"ok" false "error" (:error parsed-price)})
          (let [op-price (:val parsed-price)
                op-settle (when-let [m (get cmd-map "settlement_mode")]
                            (keyword (str/lower-case (str/trim (str m)))))
                op-rec (get cmd-map "recipient_principal")
                pricing-ov (cond-> {}
                             (some? op-price) (assoc :price-ech op-price)
                             op-settle (assoc :settlement-mode op-settle)
                             op-rec (assoc :recipient-principal op-rec))
                apply-ev! (fn [ev extra-src]
                            (let [ev' (if (and (= :install-plugin (:type ev)) (seq pricing-ov))
                                        (assoc ev :pricing-override pricing-ov)
                                        ev)
                                  fx-cell (make-io-cell [])
                                  gw-fx-cell (make-io-cell [])
                                  reg' (swap! rt-atom
                                              (fn [rt]
                                                (let [cur (or (get-in rt [:plugin-rpc :registry])
                                                              (plugin-rpc/init-plugin-registry {:allow-paid-billing? true}))
                                                      [nxt fx] (plugin-rpc/transition-plugin-registry cur ev')
                                                      ok-ev? (not (some #(= :diagnose (:effect %)) fx))
                                                      srcs0 (or (get-in rt [:plugin-rpc :sources]) {})
                                                      srcs1 (if (and extra-src ok-ev?)
                                                              (assoc srcs0 (:source-cid extra-src) (:source-str extra-src))
                                                              srcs0)
                                                      srcs2 (prune-unreferenced-plugin-sources nxt srcs1)
                                                      routes' (plugin-rpc/prune-cancelled-reply-routes
                                                               (get-in rt [:plugin-rpc :reply-routes]) fx)
                                                      gw0 (or (:service-gateway rt) (service-gw/init-gateway-state {}))
                                                      inst-svc (or (:installed-service-id (first (filter #(= :persist-plugin-pins (:effect %)) fx)))
                                                                   svc
                                                                   (first (remove (set (keys (:plugins cur))) (keys (:plugins nxt)))))
                                                      [gw1 gw-fx]
                                                      (cond
                                                        (and ok-ev? (= :install-plugin (:type ev')))
                                                        (let [active-b (get-in nxt [:plugins inst-svc :active])]
                                                          (if active-b
                                                            (let [spec (plugin-rpc/resolve-plugin-service-spec active-b pricing-ov)]
                                                              (service-gw/transition-gateway gw0 {:type :register-service :service spec}))
                                                            [gw0 []]))

                                                        (and ok-ev? (= :enable-plugin (:type ev')))
                                                        (let [en-entry (get-in nxt [:plugins svc])
                                                              en-b (:active en-entry)]
                                                          (if (map? en-b)
                                                            (let [ov0 (if (map? (:pricing-override en-entry))
                                                                        (:pricing-override en-entry)
                                                                        {})
                                                                  eff-price (long (if (some? (:price-ech ov0))
                                                                                    (:price-ech ov0)
                                                                                    (or (get-in en-b [:manifest :price-ech]) 0)))
                                                                  eff-mode (or (:settlement-mode ov0) (if (pos? eff-price) :escrow :burn))
                                                                  ov (cond-> (assoc ov0 :advertise? (boolean (:advertise? en-entry)))
                                                                       (and (= :escrow eff-mode)
                                                                            (:provider-principal gw0)
                                                                            (nil? (:recipient-principal ov0)))
                                                                       (assoc :recipient-principal (:provider-principal gw0)))
                                                                  spec (plugin-rpc/resolve-plugin-service-spec en-b ov)]
                                                              (service-gw/transition-gateway gw0 {:type :register-service :service spec}))
                                                            [gw0 []]))

                                                        (and ok-ev? (= :rollback-plugin (:type ev')))
                                                        (let [[gw-rel fx-rel] (service-gw/transition-gateway
                                                                               gw0 {:type :release-service-reserves
                                                                                    :service-id svc
                                                                                    :reason :plugin-cancelled-by-lifecycle})
                                                              lkg-entry (get-in nxt [:plugins svc])
                                                              lkg-b (:active lkg-entry)]
                                                          (if (map? lkg-b)
                                                            (let [ov0 (if (map? (:pricing-override lkg-entry))
                                                                        (:pricing-override lkg-entry)
                                                                        {})
                                                                  eff-price (long (if (some? (:price-ech ov0))
                                                                                    (:price-ech ov0)
                                                                                    (or (get-in lkg-b [:manifest :price-ech]) 0)))
                                                                  eff-mode (or (:settlement-mode ov0) (if (pos? eff-price) :escrow :burn))
                                                                  ov (cond-> (assoc ov0 :advertise? (boolean (:advertise? lkg-entry)))
                                                                       (and (= :escrow eff-mode)
                                                                            (:provider-principal gw-rel)
                                                                            (nil? (:recipient-principal ov0)))
                                                                       (assoc :recipient-principal (:provider-principal gw-rel)))
                                                                  spec (plugin-rpc/resolve-plugin-service-spec lkg-b ov)
                                                                  [gw-reg fx-reg] (service-gw/transition-gateway
                                                                                   gw-rel {:type :register-service :service spec})]
                                                              [gw-reg (into fx-rel fx-reg)])
                                                            [gw-rel fx-rel]))

                                                        (and ok-ev? (= :remove-plugin (:type ev')))
                                                        (let [[gw-rel fx-rel] (service-gw/transition-gateway
                                                                               gw0 {:type :release-service-reserves
                                                                                    :service-id svc
                                                                                    :reason :plugin-cancelled-by-lifecycle})
                                                              [gw-unreg fx-unreg] (service-gw/transition-gateway
                                                                                   gw-rel {:type :unregister-service
                                                                                           :service-id svc})]
                                                          [gw-unreg (into fx-rel fx-unreg)])

                                                        (and ok-ev? (= :disable-plugin (:type ev')))
                                                        (let [[gw-rel fx-rel] (service-gw/transition-gateway
                                                                               gw0 {:type :release-service-reserves
                                                                                    :service-id svc
                                                                                    :reason :plugin-cancelled-by-lifecycle})
                                                              [gw-unreg fx-unreg] (service-gw/transition-gateway
                                                                                   gw-rel {:type :unregister-service
                                                                                           :service-id svc})]
                                                          [gw-unreg (into fx-rel fx-unreg)])

                                                        :else [gw0 []])
                                                      gw-diag? (boolean (some #(= :diagnose (:effect %)) gw-fx))]
                                                  (reset! fx-cell fx)
                                                  (reset! gw-fx-cell gw-fx)
                                                  (if (and (#{:install-plugin :enable-plugin :rollback-plugin} (:type ev')) gw-diag?)
                                                    ;; Nexus H1 / Lumen M1: fail closed atomically — do NOT mutate :plugin-rpc if gateway registration failed!
                                                    (assoc rt :service-gateway gw1)
                                                    (let [rt1 (-> rt
                                                                  (assoc-in [:plugin-rpc :registry] nxt)
                                                                  (assoc-in [:plugin-rpc :sources] srcs2)
                                                                  (assoc-in [:plugin-rpc :reply-routes] routes')
                                                                  (assoc :service-gateway gw1))
                                                          ;; Lumen H2: pack & publish :capability/rpc-service descriptor on advertise/lifecycle change
                                                          pack-cap-fn (:service-gateway-pack-cap-fn rt1)
                                                          should-pack? (and ok-ev?
                                                                            (#{:enable-plugin :disable-plugin :rollback-plugin :remove-plugin} (:type ev'))
                                                                            (fn? pack-cap-fn)
                                                                            (some? (:provider-principal gw1)))
                                                          meta-map (when should-pack?
                                                                     (service-gw/build-rpc-service-capability-metadata
                                                                      (vals (:services gw1))))
                                                          cap-sub (config/normalize-subnet-id
                                                                   (or (get cmd-map "subnet_id")
                                                                       (get-in rt1 [:core :subnet-id]))
                                                                   (or (get-in rt1 [:core :network-uri])
                                                                       config/default-network-uri))
                                                          cap-pk (:provider-principal gw1)
                                                          cap-path (str "subnet/" cap-sub "/capability/" cap-pk "/rpc-services")
                                                          prev-cap (get-in rt1 [:core :capabilities [cap-sub cap-path]])
                                                          pack-res (when (and should-pack?
                                                                              (or (seq (:rpc-services meta-map)) (some? prev-cap)))
                                                                     (pack-cap-fn
                                                                      {:pubkey cap-pk
                                                                       :subnet-id cap-sub
                                                                       :capability-id "rpc-services"
                                                                       :capability-type :capability/rpc-service
                                                                       :metadata meta-map
                                                                       :seq (inc (long (or (:pointer/seq prev-cap) 0)))}))]
                                                      (cond
                                                        (and pack-res (:ok? pack-res))
                                                        (-> rt1
                                                            (assoc-in [:core :capabilities [cap-sub (:path pack-res)]] (:pointer pack-res))
                                                            (assoc-in [:core :capability-blobs (:cid pack-res)] (:blob pack-res))
                                                            (assoc-in [:core :pointers [cap-sub (:path pack-res)]] (:pointer pack-res))
                                                            (assoc-in [:core :blobs (:cid pack-res)] (:blob pack-res)))

                                                        (and pack-res (not (:ok? pack-res)))
                                                        (update-in rt1 [:service-gateway :diagnostics (or (:error pack-res) :capability-pack-failed)] (fnil inc 0))

                                                        :else rt1))))))
                                  fx @fx-cell
                                  gw-fx @gw-fx-cell
                                  diag (or (first (filter #(= :diagnose (:effect %)) fx))
                                           (first (filter #(= :diagnose (:effect %)) gw-fx)))]
                              (flush-gateway-wal-effects! rt-atom state-dir gw-fx)
                              (when (and extra-src (not diag))
                                (persist-plugin-blob-node! state-dir (:manifest-cid extra-src) (:manifest-bytes extra-src))
                                (persist-plugin-blob-node! state-dir (:source-cid extra-src) (:source-bytes extra-src)))
                              (when-not diag
                                (doseq [f fx]
                                  (when (= :persist-plugin-pins (:effect f))
                                    (persist-plugin-pins-node! state-dir (:pins f)))))
                              (if diag
                                (done-fn {"ok" false "error" (name (:reason diag)) "detail" (:detail diag)})
                                (done-fn {"ok" true
                                          "subcommand" sub
                                          "service_id" (or (:installed-service-id (first (filter #(= :persist-plugin-pins (:effect %)) fx))) svc)
                                          "generation" (get-in reg' [:plugin-rpc :registry :generation])}))))]
            (case sub
              "list"
              (let [plugins (get-in @rt-atom [:plugin-rpc :registry :plugins] {})]
                (done-fn {"ok" true
                          "plugins" (mapv (fn [[k p]]
                                            {"service_id" k
                                             "enabled" (boolean (:enabled? p))
                                             "version" (get-in p [:active :manifest :version])
                                             "manifest_cid" (get-in p [:active :manifest-cid])
                                             "source_cid" (get-in p [:active :source-cid])
                                             "lkg_version" (get-in p [:lkg :manifest :version])})
                                          plugins)}))

              "status"
              (let [reg (get-in @rt-atom [:plugin-rpc :registry] (plugin-rpc/init-plugin-registry))]
                (done-fn {"ok" true
                          "generation" (:generation reg)
                          "plugins_count" (count (:plugins reg))
                          "diagnostics" (:diagnostics reg)}))

              "install"
              (let [mfile (get cmd-map "manifest_file")
                    sfile (get cmd-map "source_file")
                    mcid (get cmd-map "manifest_cid")
                    auth (get cmd-map "authority")
                    ptr-path (get cmd-map "pointer_path")
                    local-only? (true? (get cmd-map "local_only"))
                    req-sub (get cmd-map "subnet_id")
                    caps (parse-caps-csv (get cmd-map "grant_caps"))
                    core-st (:core @rt-atom)]
                (cond
                  (and (string? ptr-path) (string? mcid) (string? auth) (string? req-sub))
                  (let [ptr (get-in core-st [:artifact-pointers [req-sub ptr-path]])
                        vptr (plugin-rpc/verify-signed-pointer-for-plugin-install ptr mcid req-sub ptr-path)]
                    (if-not (:ok? vptr)
                      (done-fn {"ok" false "error" (name (:error vptr)) "detail" (:detail vptr)})
                      (let [mblob (or (get-in core-st [:artifact-blobs mcid]) (get-in core-st [:blobs mcid]))
                            mbytes (:blob/bytes mblob)
                            m-parsed (when mbytes
                                       (try (edn/read-string {:readers {}} (fressian/bytes->utf8 mbytes)) (catch :default _ nil)))
                            scid (:source-cid m-parsed)
                            sblob (when scid (or (get-in core-st [:artifact-blobs scid]) (get-in core-st [:blobs scid])))
                            sbytes (:blob/bytes sblob)
                            sstr (when sbytes (fressian/bytes->utf8 sbytes))
                            op-pol {:granted-capabilities caps
                                    :caller-policy {:required-subnet req-sub :allow-dac-scope? true}}]
                        (if-not (and mbytes sbytes)
                          (done-fn {"ok" false "error" "plugin-artifact-blobs-not-hydrated"
                                    "manifest_cid" mcid "source_cid" scid})
                          (apply-ev! {:type :install-plugin
                                      :manifest-bytes mbytes
                                      :expected-manifest-cid mcid
                                      :source-bytes sbytes
                                      :expected-authority auth
                                      :actual-authority (:actual-authority vptr)
                                      :operator-policy op-pol
                                      :now-ms now-ms}
                                     {:manifest-cid mcid :manifest-bytes mbytes
                                      :source-cid scid :source-bytes sbytes :source-str sstr})))))

                  (and local-only? (string? mfile) (string? sfile) (string? mcid) (string? auth))
                  (try
                    (let [mbytes (js/Uint8Array. (.readFileSync ^js node-fs mfile))
                          sbytes (js/Uint8Array. (.readFileSync ^js node-fs sfile))
                          sstr (fressian/bytes->utf8 sbytes)
                          scid (crypto/sha256-hex sbytes)
                          op-pol (cond-> {:granted-capabilities caps}
                                   req-sub (assoc :caller-policy {:required-subnet req-sub
                                                                  :allow-dac-scope? true}))]
                      (apply-ev! {:type :install-plugin
                                  :manifest-bytes mbytes
                                  :expected-manifest-cid mcid
                                  :source-bytes sbytes
                                  :expected-authority auth
                                  :actual-authority auth
                                  :operator-policy op-pol
                                  :now-ms now-ms}
                                 {:manifest-cid mcid :manifest-bytes mbytes
                                  :source-cid scid :source-bytes sbytes :source-str sstr}))
                    (catch :default e
                      (done-fn {"ok" false "error" "plugin-file-read-failed"
                                "detail" (peer-rpc/sanitize-error-detail (or (.-message e) (str e)))})))

                  :else
                  (done-fn {"ok" false "error" "missing-install-args"
                            "required" "either (--path --subnet-id --cid --authority) or (--local-only --file --in --cid --authority)"})))

              "enable" (apply-ev! (cond-> {:type :enable-plugin :service-id svc :now-ms now-ms}
                                    (contains? cmd-map "advertise")
                                    (assoc :advertise? (boolean (get cmd-map "advertise"))))
                                  nil)
              "disable" (apply-ev! {:type :disable-plugin :service-id svc :now-ms now-ms} nil)
              "rollback" (apply-ev! {:type :rollback-plugin :service-id svc :now-ms now-ms} nil)
              "remove" (apply-ev! {:type :remove-plugin :service-id svc :now-ms now-ms} nil)
              (done-fn {"ok" false "error" "unknown-plugin-subcommand" "subcommand" sub}))))))))

(defn- handle-ctl-service-node!
  "BIP-057 Phase 2 (`Lumen H2`): Local & remote `ctl service <list|quote>` handler for dry-run
   service discovery and canonical `:bitecho.rpc.quote/v1` quoting without mutating gateway balances.
   - Hides private (`:advertise? false`) local services unless `--all` is explicitly passed.
   - When `--peer` is provided and differs from local pubkey, resolves strictly from verified
     remote `:capability/rpc-service` descriptors (NEVER silently quotes local `:service-gateway`)."
  [cmd-map ctx done-fn]
  (let [rt-atom (or (:runtime-atom ctx) (get-in ctx [:opts :runtime-atom]))
        sub (str/lower-case (str (or (get cmd-map "subcommand") "list")))]
    (if-not rt-atom
      (done-fn {"ok" false "error" "service-gateway-unavailable"})
      (let [rt @rt-atom
            gw (:service-gateway rt)
            core-st (:core rt)
            self-pk (or (:provider-principal gw) (:pubkey core-st))
            peer (get cmd-map "peer")
            sub-filter (get cmd-map "subnet_id")
            remote-peer? (and (string? peer)
                              (not (str/blank? peer))
                              (not= (str/lower-case (str/trim peer))
                                    (str/lower-case (str/trim (str (or self-pk ""))))))
            cur-ep (long (or (:finalized-epoch core-st) (:epoch core-st) 0))]
        (case sub
          "list"
          (let [svcs (if remote-peer?
                       (service-gw/resolve-remote-rpc-services core-st {:peer peer :subnet-id sub-filter})
                       (service-gw/list-registered-services gw {:include-private? (boolean (get cmd-map "all"))}))]
            (done-fn {"ok" true
                      "count" (count svcs)
                      "services" (mapv (fn [s]
                                         (cond-> {"service_id" (:service-id s)
                                                  "version" (:version s)
                                                  "manifest_cid" (:manifest-cid s)
                                                  "ops" (mapv #(if (keyword? %) (subs (str %) 1) (str %)) (:ops s))
                                                  "pricing_model" (name (or (:pricing-model s) :flat))
                                                  "price_ech" (:price-ech s)
                                                  "settlement_mode" (name (or (:settlement-mode s) :burn))
                                                  "recipient_principal" (:recipient-principal s)
                                                  "descriptor_hash" (:descriptor-hash s)
                                                  "advertise" (boolean (:advertise? s))}
                                           (:provider s) (assoc "provider" (:provider s))
                                           (:subnet-id s) (assoc "subnet_id" (:subnet-id s))))
                                       svcs)}))

          "quote"
          (let [sid (get cmd-map "service_id")
                op (get cmd-map "op")
                q-res (if remote-peer?
                        (service-gw/dry-run-quote-remote-service
                         core-st {:peer peer
                                  :service-id sid
                                  :op op
                                  :subnet-id sub-filter
                                  :current-epoch cur-ep
                                  :ttl-epochs service-gw/max-quote-ttl-epochs})
                        (service-gw/dry-run-quote-service
                         gw {:service-id sid
                             :op op
                             :current-epoch cur-ep
                             :ttl-epochs service-gw/max-quote-ttl-epochs
                             :include-private? (boolean (get cmd-map "all"))}))]
            (if (:ok? q-res)
              (let [q (:quote q-res)]
                (done-fn (cond-> {"ok" true
                                  "quote_hash" (:quote-hash q-res)
                                  "quote" {"schema" (subs (str (:schema q)) 1)
                                           "service_id" (:service-id q)
                                           "op" (if (keyword? (:op q)) (subs (str (:op q)) 1) (str (:op q)))
                                           "manifest_cid" (:manifest-cid q)
                                           "descriptor_hash" (:descriptor-hash q)
                                           "pricing_model" (name (:pricing-model q))
                                           "max_price_ech" (:max-price-ech q)
                                           "settlement_mode" (name (:settlement-mode q))
                                           "recipient_principal" (:recipient-principal q)
                                           "quoted_epoch" (:quoted-epoch q)
                                           "quote_expires_epoch" (:quote-expires-epoch q)}}
                           (:peer q-res) (assoc "peer" (:peer q-res))
                           (:subnet-id q-res) (assoc "subnet_id" (:subnet-id q-res)))))
              (done-fn {"ok" false
                        "error" (name (or (:error q-res) :rpc-quote-failed))
                        "service_id" sid})))

          (done-fn {"ok" false "error" "unknown-service-subcommand" "subcommand" sub}))))))

(defn- handle-plugin-rpc-exec-request!
  "Opt-in Node shell executor for `:plugin.<service-id>/<op>` & `:plugin/describe`
   `peer-rpc-exec-request` events (`BIP-056` Wave 2). Strictly gated behind
   `(:enable-plugin-rpc? opts)` (default OFF) and single-authority `runtime-atom` (`[:plugin-rpc]`)."
  [runtime-atom opts send-reply-fn! req-evt]
  (when (true? (:enable-plugin-rpc? opts))
    (let [op-str (str (or (get req-evt "op") ""))
          op-kw (peer-rpc/normalize-op op-str)
          sid-wire (get req-evt "session_id")
          sender (get req-evt "from")
          req-id (get req-evt "req_id")
          raw-payload (let [p (get req-evt "payload")] (if (map? p) p {}))
          now-ms (.now js/Date)
          core-st (:core @runtime-atom)
          member-subs (set (hub-ops/verified-member-subnets-for-peer core-st sender))
          reply! (fn [ok? data err-kw]
                   (send-reply-fn!
                    (cond-> {"cmd" "rpc-respond"
                             "session_id" sid-wire
                             "req_id" req-id
                             "op" op-str
                             "ok" (boolean ok?)
                             "now_ms" (.now js/Date)}
                      ok? (assoc "result" (or data {}))
                      (not ok?) (assoc "error" (if (keyword? err-kw) (name err-kw) (str (or err-kw "plugin-rpc-error")))))))]
      (if (= op-kw :plugin/describe)
        (let [fx-cell (make-io-cell [])]
          (swap! runtime-atom
                 (fn [rt]
                   (let [reg (or (get-in rt [:plugin-rpc :registry]) (plugin-rpc/init-plugin-registry))
                         [reg' fx] (plugin-rpc/transition-plugin-registry
                                    reg {:type :describe-plugins
                                         :sender sender
                                         :member-subnets member-subs
                                         :now-ms now-ms})]
                     (reset! fx-cell fx)
                     (assoc-in rt [:plugin-rpc :registry] reg'))))
          (let [fx @fx-cell
                desc-fx (first (filter #(= :send-plugin-describe (:effect %)) fx))
                diag-fx (first (filter #(= :diagnose (:effect %)) fx))]
            (if desc-fx
              (reply! true {:plugins (:plugins desc-fx)} nil)
              (reply! false nil (or (:reason diag-fx) :plugin-describe-disabled)))))
        (let [state-dir (:state-dir opts)
              svc-name (when (and (keyword? op-kw) (namespace op-kw) (str/starts-with? (namespace op-kw) "plugin."))
                         (subs (namespace op-kw) 7))
              rt-init-snap @runtime-atom
              gw-svc (when svc-name (get-in rt-init-snap [:service-gateway :services svc-name]))
              manifest-price (when svc-name
                               (let [p-entry (get-in rt-init-snap [:plugin-rpc :registry :plugins svc-name])]
                                 (long (or (get-in p-entry [:pricing-override :price-ech])
                                           (get-in p-entry [:active :manifest :price-ech])
                                           0))))
              unregistered-paid? (and (nil? gw-svc) (pos? (long (or manifest-price 0))))
              paid-svc? (and (map? gw-svc) (pos? (long (or (:price-ech gw-svc) 0))))
              wire-payment (let [p (or (get req-evt "payment") (:payment req-evt))] (when (map? p) p))
              cur-ep (long (or (:finalized-epoch core-st) (:epoch core-st) 0))
              ;; Lumen L1 / Prism L2 / Axiom L2 / Lumen H2: derive channel cap, expiry, faucet status strictly from local verified map-keyed core-st
              local-ch-id (when (map? wire-payment)
                            (or (:dac-id wire-payment)
                                (get wire-payment "dac_id")
                                (get wire-payment "dac-id")))
              ch-meta (service-gw/resolve-local-channel-meta
                       core-st local-ch-id cur-ep
                       {:sender sender :settlement-mode (:settlement-mode gw-svc)})
              local-cap (:channel-cap ch-meta)
              local-exp (:channel-expiry-epoch ch-meta)
              local-faucet? (:faucet-dac? ch-meta)
              gw-admit-cell (make-io-cell nil)
              _ (when paid-svc?
                  (swap! runtime-atom
                         (fn [rt]
                           (let [gw0 (or (:service-gateway rt) (service-gw/init-gateway-state {}))
                                 [gw1 g-fx] (service-gw/transition-gateway
                                             gw0 (cond-> {:type :admit-paid-rpc
                                                          :sender sender
                                                          :service-id svc-name
                                                          :op op-kw
                                                          :req-id req-id
                                                          :payload raw-payload
                                                          :current-epoch cur-ep
                                                          :now-ms now-ms
                                                          :channel-id local-ch-id
                                                          :channel-cap local-cap
                                                          :channel-expiry-epoch local-exp
                                                          :faucet-dac? local-faucet?
                                                          :payment wire-payment}
                                                   (some? (:channel-raw-cap ch-meta))
                                                   (assoc :channel-raw-cap (:channel-raw-cap ch-meta))
                                                   (some? (:channel-spent ch-meta))
                                                   (assoc :channel-spent (:channel-spent ch-meta))))]
                             (reset! gw-admit-cell g-fx)
                             (assoc rt :service-gateway gw1)))))
              gw-admit-fx @gw-admit-cell
              wal-admit-res (if (seq gw-admit-fx)
                              (flush-gateway-wal-effects! runtime-atom state-dir gw-admit-fx)
                              {:ok? true})
              gw-cached-fx (first (filter #(= :return-cached-gateway-response (:effect %)) gw-admit-fx))
              gw-disp-fx (first (filter #(= :dispatch-gateway-service (:effect %)) gw-admit-fx))
              gw-diag-fx (first (filter #(= :diagnose (:effect %)) gw-admit-fx))
              _ (when (and (not (:ok? wal-admit-res)) (:lease-id gw-disp-fx))
                  (swap! runtime-atom
                         (fn [rt]
                           (assoc rt :service-gateway
                                  (first (service-gw/transition-gateway
                                          (:service-gateway rt)
                                          {:type :complete-paid-rpc
                                           :lease-id (:lease-id gw-disp-fx)
                                           :generation (:generation gw-disp-fx)
                                           :ok? false
                                           :error :rpc-wal-write-failed
                                           :now-ms (.now js/Date)
                                           :current-epoch cur-ep}))))))
              reply-for! (fn [target-sid target-req-id target-op-str ok? data err-kw rcpt]
                           (send-reply-fn!
                            (cond-> {"cmd" "rpc-respond"
                                     "session_id" target-sid
                                     "req_id" target-req-id
                                     "op" target-op-str
                                     "ok" (boolean ok?)
                                     "now_ms" (.now js/Date)}
                              ok? (assoc "result" (or data {}))
                              (map? rcpt) (assoc "settlement_receipt" rcpt)
                              (not ok?) (assoc "error" (if (keyword? err-kw)
                                                         (name err-kw)
                                                         (str (or err-kw "plugin-rpc-error")))))))]
          (cond
            unregistered-paid?
            (reply-for! sid-wire req-id op-str false nil :rpc-service-not-registered nil)

            (not (:ok? wal-admit-res))
            (reply-for! sid-wire req-id op-str false nil :rpc-wal-write-failed nil)

            gw-cached-fx
            (reply-for! sid-wire req-id op-str true (:result gw-cached-fx) nil (:settlement-receipt gw-cached-fx))

            (and paid-svc? gw-diag-fx)
            (reply-for! sid-wire req-id op-str false nil (:reason gw-diag-fx) nil)

            :else
            (let [fx-cell (make-io-cell [])
                  route-key [(peer-rpc/normalize-pubkey sender) op-kw req-id]]
              (swap! runtime-atom
                     (fn [rt]
                       (let [reg (or (get-in rt [:plugin-rpc :registry]) (plugin-rpc/init-plugin-registry {:allow-paid-billing? true}))
                             verified-dac (plugin-rpc/verify-wire-dac-for-plugin-invoke
                                           (or (get req-evt "dac") (:dac req-evt))
                                           {:sender sender
                                            :trust-anchors (or (:trusted-dac-anchors core-st) #{})
                                            :current-epoch cur-ep
                                            :revoked-dac-ids (or (:revoked-dacs core-st) #{})})
                             [reg' fx] (plugin-rpc/transition-plugin-registry
                                        reg {:type :admit-invoke
                                             :sender sender
                                             :member-subnets member-subs
                                             :dac verified-dac
                                             :op op-kw
                                             :req-id req-id
                                             :skip-idempotency? paid-svc?
                                             :payload raw-payload
                                             :now-ms now-ms})
                             queued-or-exec? (and (not (some #(= :diagnose (:effect %)) fx))
                                                  (not (some #(= :return-cached-plugin-response (:effect %)) fx)))]
                         (reset! fx-cell fx)
                         (cond-> (assoc-in rt [:plugin-rpc :registry] reg')
                           queued-or-exec?
                           (assoc-in [:plugin-rpc :reply-routes route-key]
                                     (cond-> {:session-id sid-wire :op-str op-str}
                                       gw-disp-fx (assoc :lease-id (:lease-id gw-disp-fx)
                                                         :gw-generation (:generation gw-disp-fx)
                                                         :claim-deadline-epoch (max cur-ep (dec local-exp)))))))))
              (let [fx @fx-cell
                    cached-fx (first (filter #(= :return-cached-plugin-response (:effect %)) fx))
                    exec-fx (first (filter #(= :execute-plugin-invoke (:effect %)) fx))
                    diag-fx (first (filter #(= :diagnose (:effect %)) fx))]
                (cond
                  cached-fx
                  (let [cr (:cached-response cached-fx)]
                    ;; Axiom M2: release any gateway reserve acquired for this call so the HWM channel is not wedged until TTL
                    (when (:lease-id gw-disp-fx)
                      (let [rel-cell (make-io-cell [])]
                        (swap! runtime-atom
                               (fn [rt]
                                 (let [[gw1 gfx] (service-gw/transition-gateway
                                                  (:service-gateway rt)
                                                  {:type :complete-paid-rpc
                                                   :lease-id (:lease-id gw-disp-fx)
                                                   :generation (:generation gw-disp-fx)
                                                   :ok? false
                                                   :error :plugin-cached-response
                                                   :now-ms (.now js/Date)
                                                   :current-epoch cur-ep})]
                                   (reset! rel-cell gfx)
                                   (assoc rt :service-gateway gw1))))
                        (flush-gateway-wal-effects! runtime-atom state-dir @rel-cell)))
                    (reply-for! sid-wire req-id op-str (boolean (:ok? cr)) (:data cr) (:error cr) nil))

                  exec-fx
                  ;; Drain initial + any promoted queued `:execute-plugin-invoke` effects (`Lumen H1`, `Axiom L2`)
                  (loop [cur-exec exec-fx
                         initial? true]
                    (when cur-exec
                      (let [svc (:service-id cur-exec)
                            rkey [(:sender cur-exec) (:op cur-exec) (:req-id cur-exec)]
                            rt-snap @runtime-atom
                            pre-route (get-in rt-snap [:plugin-rpc :reply-routes rkey])
                            lease-id (:lease-id pre-route)
                            ;; Re-verify reserve liveness before executing promoted queued calls (`Twin B H2`)
                            lease-alive? (if-not lease-id
                                           true
                                           (let [lcell (make-io-cell [])]
                                             (swap! runtime-atom
                                                    (fn [rt]
                                                      (let [[gw1 lfx] (service-gw/transition-gateway
                                                                       (:service-gateway rt)
                                                                       {:type :check-reserve-liveness
                                                                        :lease-id lease-id
                                                                        :now-ms (.now js/Date)})]
                                                        (reset! lcell lfx)
                                                        (assoc rt :service-gateway gw1))))
                                             (boolean (some #(= :reserve-alive (:effect %)) @lcell))))
                            cur-core (:core rt-snap)
                            src-cid (get-in rt-snap [:plugin-rpc :registry :plugins svc :active :source-cid])
                            src-str (get-in rt-snap [:plugin-rpc :sources src-cid])
                            hsym (get-in rt-snap [:plugin-rpc :registry :plugins svc :active :manifest :handler-symbol])
                            caller-subs (set (hub-ops/verified-member-subnets-for-peer cur-core (:sender cur-exec)))
                            op-art-pol {:allowed-subnets (set (keep identity [(get-in rt-snap [:plugin-rpc :registry :plugins svc :active :effective-caller-policy :required-subnet])]))
                                        :allowed-prefixes ["plans/" "docs/"]}
                            art-ro-fn (fn [{:keys [subnet cid path max-bytes]}]
                                        (let [blob (if cid
                                                     (or (get-in cur-core [:artifact-blobs cid]) (get-in cur-core [:blobs cid]))
                                                     (when-let [t (get-in cur-core [:artifact-pointers [subnet path] :pointer/target])]
                                                       (or (get-in cur-core [:artifact-blobs t]) (get-in cur-core [:blobs t]))))
                                              bs (:blob/bytes blob)]
                                          (cond
                                            (nil? bs) {:ok? false :error :artifact-not-found}
                                            (> (fressian/count-bytes bs) max-bytes) {:ok? false :error :artifact-too-large}
                                            :else {:ok? true :text (try (fressian/bytes->utf8 bs) (catch :default _ nil))})))
                            eval-res (cond
                                       (not lease-alive?)
                                       {:ok? false :error :rpc-reserve-expired :steps 0 :alloc-bytes 0 :duration-ms 0}

                                       (not (string? src-str))
                                       {:ok? false :error :plugin-source-not-loaded :steps 0 :alloc-bytes 0 :duration-ms 0}

                                       :else
                                       (sci-plugin/eval-plugin-invocation
                                        {:source src-str
                                         :handler-symbol hsym
                                         :ctx {:sender (:sender cur-exec)
                                               :service-id svc
                                               :op (:op cur-exec)
                                               :req-id (:req-id cur-exec)
                                               :service-seq (:service-seq cur-exec)
                                               :ts-ms (.now js/Date)
                                               :state (:state cur-exec)}
                                         :payload (:payload cur-exec)
                                         :capabilities (:capabilities cur-exec)
                                         :bounds (:bounds cur-exec)
                                         :artifact-ro-fn art-ro-fn
                                         :operator-artifact-policy op-art-pol
                                         :caller-authorized-subnets caller-subs
                                         :snapshot (when (contains? (:capabilities cur-exec) :cap/snapshot-ro)
                                                     {:status {:finalized-epoch (:finalized-epoch cur-core)
                                                               :version (or (:version cur-core) "unknown")}
                                                      :peers (:sessions cur-core)})}))
                            cfx-cell (make-io-cell [])
                            route-cell (make-io-cell nil)
                            gw-comp-cell (make-io-cell nil)]
                        (swap! runtime-atom
                               (fn [rt]
                                 (let [reg (or (get-in rt [:plugin-rpc :registry]) (plugin-rpc/init-plugin-registry {:allow-paid-billing? true}))
                                       [reg' cfx] (plugin-rpc/transition-plugin-registry
                                                   reg (merge {:type :complete-invoke
                                                               :service-id svc
                                                               :sender (:sender cur-exec)
                                                               :req-id (:req-id cur-exec)
                                                               :generation (:generation cur-exec)
                                                               :service-generation (:service-generation cur-exec)
                                                               :now-ms (.now js/Date)}
                                                              eval-res))
                                       res-accepted? (boolean (some #(= :send-peer-rpc-res (:effect %)) cfx))
                                       rinfo (get-in rt [:plugin-rpc :reply-routes rkey])
                                       [gw' gcfx] (if (and res-accepted? (:lease-id rinfo))
                                                    (service-gw/transition-gateway
                                                     (:service-gateway rt)
                                                     (cond-> {:type :complete-paid-rpc
                                                              :lease-id (:lease-id rinfo)
                                                              :generation (:gw-generation rinfo)
                                                              :ok? (boolean (:ok? eval-res))
                                                              :result (:data eval-res)
                                                              :error (:error eval-res)
                                                              :now-ms (.now js/Date)
                                                              :current-epoch (long (or (:finalized-epoch (:core rt)) (:epoch (:core rt)) 0))
                                                              :claim-deadline-epoch (:claim-deadline-epoch rinfo)}
                                                       (fn? (:service-gateway-sign-fn rt))
                                                       (assoc :provider-sign-fn (:service-gateway-sign-fn rt))))
                                                    [(:service-gateway rt) nil])]
                                   (reset! cfx-cell cfx)
                                   (reset! route-cell rinfo)
                                   (reset! gw-comp-cell gcfx)
                                   (cond-> (-> rt
                                               (assoc-in [:plugin-rpc :registry] reg')
                                               (assoc :service-gateway gw'))
                                     res-accepted?
                                     (update-in [:plugin-rpc :reply-routes] dissoc rkey)))))
                        (let [gcfx @gw-comp-cell
                              wal-comp-res (if (seq gcfx)
                                             (flush-gateway-wal-effects! runtime-atom state-dir gcfx)
                                             {:ok? true})
                              gw-send-fx (first (filter #(= :send-gateway-response (:effect %)) gcfx))
                              gw-late-fx (first (filter #(= :rpc-late-commit-dropped (:reason %)) gcfx))
                              cfx @cfx-cell
                              res-fx (first (filter #(= :send-peer-rpc-res (:effect %)) cfx))
                              next-exec (first (filter #(= :execute-plugin-invoke (:effect %)) cfx))
                              rt-info @route-cell
                              resp (:response res-fx)
                              target-sid (or (:session-id rt-info) (when initial? sid-wire))]
                          (when (and resp (not gw-late-fx))
                            (if target-sid
                              (if-not (:ok? wal-comp-res)
                                (reply-for! target-sid (:req-id cur-exec) (or (:op-str rt-info) op-str) false nil :rpc-wal-write-failed nil)
                                (reply-for! target-sid
                                            (:req-id cur-exec)
                                            (or (:op-str rt-info) op-str)
                                            (boolean (:ok? resp))
                                            (:data resp)
                                            (:error resp)
                                            (:settlement-receipt gw-send-fx)))
                              (swap! runtime-atom update-in [:plugin-rpc :registry :diagnostics :plugin-missing-reply-route] (fnil inc 0))))
                          (recur next-exec false)))))

                  diag-fx
                  (do
                    ;; If plugin-rpc rejected after gateway reserved, release the reserve cleanly
                    (when-let [lid (:lease-id gw-disp-fx)]
                      (let [rcell (make-io-cell [])]
                        (swap! runtime-atom
                               (fn [rt]
                                 (let [[gw1 rfx] (service-gw/transition-gateway
                                                  (:service-gateway rt)
                                                  {:type :complete-paid-rpc
                                                   :lease-id lid
                                                   :generation (:generation gw-disp-fx)
                                                   :ok? false
                                                   :error (:reason diag-fx)
                                                   :now-ms (.now js/Date)
                                                   :current-epoch cur-ep})]
                                   (reset! rcell rfx)
                                   (assoc rt :service-gateway gw1))))
                        (flush-gateway-wal-effects! runtime-atom state-dir @rcell)))
                    (reply-for! sid-wire req-id op-str false nil (:reason diag-fx) nil))

                  :else
                  nil)))))))))

(defn- handle-mealy-rpc-exec-request!
  "Opt-in Node shell executor for `:mealy/*` `peer-rpc-exec-request` events (BIP-054 PR 2).
   Uses single-authority `runtime-atom` (`[:mealy-rpc]`), shell-minted CSPRNG session IDs,
   `fs.realpathSync` workspace containment checks, allowlist-scrubbed child env, `shell: false`,
   and detached process-group cleanup."
  [runtime-atom identity send-reply-fn! req-evt]
  (let [op-str (str (or (get req-evt "op") ""))
        op-kw (keyword op-str)
        sid-wire (get req-evt "session_id")
        req-id (get req-evt "req_id")
        sender (get req-evt "from")
        verified-subnets (vec (or (get req-evt "member_subnets") []))
        raw-payload (let [p (get req-evt "payload")] (if (map? p) p {}))
        now-ms (.now js/Date)
        ;; Shell-minted CSPRNG session-id + realpathSync check on :mealy/launch (Axiom M1/L2, Lumen L3)
        launch-prep
        (if (= op-kw :mealy/launch)
          (let [minted-sid (.toString (.randomBytes node-crypto 16) "hex")
                raw-ws (or (:workspace-dir raw-payload) (get raw-payload "workspace_dir") (get raw-payload "workspace-dir"))
                real-ws (when (and (string? raw-ws) (not (str/blank? raw-ws)))
                          (try
                            (let [rp (.realpathSync node-fs (str/trim raw-ws))]
                              (when (.isDirectory (.statSync node-fs rp)) rp))
                            (catch :default _ nil)))
                raw-h (or (:harness raw-payload) (get raw-payload "harness") :mock)
                raw-m (or (:model raw-payload) (get raw-payload "model"))
                raw-ttl (or (:ttl-ms raw-payload) (get raw-payload "ttl_ms") (get raw-payload "ttl-ms"))]
            {:session-id minted-sid
             :harness raw-h
             :model raw-m
             :workspace-dir (or real-ws "")
             :ttl-ms raw-ttl})
          (let [s (or (:session-id raw-payload) (get raw-payload "session_id") (get raw-payload "session-id"))
                msg (or (:message raw-payload) (get raw-payload "message"))
                tmo (or (:timeout-ms raw-payload) (get raw-payload "timeout_ms") (get raw-payload "timeout-ms"))
                since (or (:since-seq raw-payload) (get raw-payload "since_seq") (get raw-payload "since-seq"))
                lim (or (:limit raw-payload) (get raw-payload "limit"))]
            (cond-> {}
              (some? s) (assoc :session-id s)
              (some? msg) (assoc :message msg)
              (some? tmo) (assoc :timeout-ms tmo)
              (some? since) (assoc :since-seq since)
              (some? lim) (assoc :limit lim))))
        fxs-cell (make-io-cell [])
        _ (swap! runtime-atom
                 (fn [rt]
                   (let [mst (or (get-in rt [:mealy-rpc :state]) (mealy-rpc/init-state {}))
                         [mst' fxs] (mealy-rpc/transition
                                     mst
                                     {:type :mealy-rpc-request
                                      :req-id req-id
                                      :authenticated-sender sender
                                      :member-subnets verified-subnets
                                      :op op-kw
                                      :now-ms now-ms
                                      :payload launch-prep})]
                     (reset! fxs-cell fxs)
                     (assoc-in rt [:mealy-rpc :state] mst'))))
        exec-fx!
        (fn exec-fx! [fxs]
          (doseq [fx fxs]
            (case (:effect fx)
              :mealy-rpc-reply
              (send-reply-fn!
               (cond-> {"cmd" "rpc-respond"
                        "session_id" sid-wire
                        "req_id" (:req-id fx)
                        "op" (str (namespace (:op fx)) "/" (name (:op fx)))
                        "ok" (boolean (:ok? fx))
                        "now_ms" (.now js/Date)}
                 (:ok? fx) (assoc "result" (:result fx))
                 (not (:ok? fx)) (assoc "error" (when (:error fx) (name (:error fx))))))

              :kill-mealy-process
              (let [pid (get-in @runtime-atom [:mealy-rpc :procs (:session-id fx)])]
                (swap! runtime-atom update-in [:mealy-rpc :procs] dissoc (:session-id fx))
                (kill-mealy-proc-group! pid))

              :execute-mealy-turn
              (let [sid (:session-id fx)
                    gen (:generation fx)
                    tid (:turn-id fx)
                    harness (:harness fx)
                    start-ms (.now js/Date)
                    finish-turn!
                    (fn [ok? reply err trace]
                      (let [out-fxs (make-io-cell [])]
                        (swap! runtime-atom
                               (fn [rt]
                                 (let [mst (or (get-in rt [:mealy-rpc :state]) (mealy-rpc/init-state {}))
                                       [mst' rfxs] (mealy-rpc/transition
                                                    mst
                                                    {:type :mealy-turn-completed
                                                     :session-id sid
                                                     :generation gen
                                                     :turn-id tid
                                                     :now-ms (.now js/Date)
                                                     :ok? ok?
                                                     :reply reply
                                                     :error err
                                                     :trace trace
                                                     :duration-ms (- (.now js/Date) start-ms)})]
                                   (reset! out-fxs rfxs)
                                   (-> rt
                                       (assoc-in [:mealy-rpc :state] mst')
                                       (update-in [:mealy-rpc :procs] dissoc sid)))))
                        (exec-fx! @out-fxs)))]
                (if (= :mock harness)
                  (finish-turn! true
                                (str "[mock:" (:model fx) "] " (:message fx))
                                nil
                                {:harness :mock :model (:model fx) :workspace (:workspace-dir fx) :turn-seq (:turn-seq fx)})
                  (let [roots (get-in @runtime-atom [:mealy-rpc :state :workspace-roots] [])
                        real-cwd (try (.realpathSync node-fs (:workspace-dir fx)) (catch :default _ nil))
                        ws-chk (when real-cwd (mealy-rpc/validate-workspace-dir real-cwd roots))
                        argv (:argv fx)]
                    (if-not (and (:ok? ws-chk) (:ok? argv))
                      (finish-turn! false nil :mealy-workspace-outside-roots {:reason :realpath-check-failed})
                      (let [raw-env (into {}
                                          (map (fn [k] [k (gobj/get (.-env js/process) k)])
                                               (js/Object.keys (.-env js/process))))
                            clean-env (mealy-rpc/scrub-child-env raw-env)
                            proc (.spawn node-child-process
                                         (:bin argv)
                                         (clj->js (:args argv))
                                         #js {:cwd real-cwd
                                              :env (clj->js clean-env)
                                              :shell false
                                              :detached true
                                              :stdio #js ["ignore" "pipe" "pipe"]})
                            pid (.-pid proc)
                            out-buf (make-io-cell "")
                            err-buf (make-io-cell "")
                            settled? (make-io-cell false)
                            tmo-id (js/setTimeout
                                    (fn []
                                      (when-not @settled?
                                        (reset! settled? true)
                                        (kill-mealy-proc-group! pid)
                                        (finish-turn! false nil :mealy-turn-timeout {:timeout-ms (:timeout-ms fx)})))
                                    (:timeout-ms fx))]
                        (swap! runtime-atom assoc-in [:mealy-rpc :procs sid] pid)
                        (.on (.-stdout proc) "data"
                             (fn [chunk]
                               (swap! out-buf
                                      (fn [cur]
                                        (if (>= (count cur) 65536)
                                          cur
                                          (let [s (str cur (.toString chunk "utf8"))]
                                            (if (> (count s) 65536) (subs s 0 65536) s)))))))
                        (.on (.-stderr proc) "data"
                             (fn [chunk]
                               (swap! err-buf
                                      (fn [cur]
                                        (if (>= (count cur) 16384)
                                          cur
                                          (let [s (str cur (.toString chunk "utf8"))]
                                            (if (> (count s) 16384) (subs s 0 16384) s)))))))
                        (.on proc "error" (fn [e]
                                            (when-not @settled?
                                              (reset! settled? true)
                                              (js/clearTimeout tmo-id)
                                              (finish-turn! false nil :mealy-spawn-failed {:detail (.-message e)}))))
                        (.on proc "close" (fn [code]
                                            (when-not @settled?
                                              (reset! settled? true)
                                              (js/clearTimeout tmo-id)
                                              (if (zero? (or code 0))
                                                (finish-turn! true @out-buf nil {:harness harness :model (:model fx) :exit-code 0})
                                                (finish-turn! false nil :mealy-turn-failed {:exit-code code :stderr @err-buf}))))))))))

              nil)))]
    (exec-fx! @fxs-cell)
    identity))

(defn run-serve!
  "Runs the Node.js light node in continuous JSONL `serve` mode reading STDIN (and optional `--cmd-file`)
   and writing STDOUT (and optional `--events-out`). Enforces OS-atomic `serve.lock` (Row 10),
   delegating shared startup/reconnect/poll/maintenance/teardown to `bitecho.light-node.runtime` & `bitecho.shell.light-node-shared`."
  [opts]
  (let [state-dir (:state-dir opts)
        events-out (:events-out opts)
        tr-boot (verify-node-boot-trusted-root! opts)
        lock-res (when (:ok? tr-boot)
                   (if (:skip-single-instance-lock? opts)
                     {:ok? true
                      :locked-pid (.-pid js/process)
                      :lock-state (assoc (lock-core/init-lock-state {:mode :pid-file
                                                                     :lock-id (.join ^js node-path state-dir "serve.lock")
                                                                     :self-id (.-pid js/process)
                                                                     :runtime "nodejs"})
                                         :role :single
                                         :holder-pid (.-pid js/process))}
                     (acquire-serve-lock! state-dir opts)))]
    (cond
      (not (:ok? tr-boot))
      (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
        (swap! light-runtime-telemetry-atom update-in [:diagnostics err-k] (fnil inc 0))
        (emit-json-line! {"ok" false
                          "event" "diagnose"
                          "reason" (name err-k)
                          "lkg_recovery_action" (name (or (:lkg-recovery-action tr-boot) :fail-closed))
                          "lkg_available" (boolean (:lkg-available? tr-boot))}
                         events-out)
        (if (:embedded? opts)
          {:ok? false :error err-k}
          (.exit js/process 1)))

      (not (:ok? lock-res))
      (do
        (emit-json-line!
         (light-rt/build-duplicate-serve-error-event lock-res (.join ^js node-path state-dir "serve.lock"))
         events-out)
        (.exit js/process 1))

      :else
      (let [my-lock-pid (:locked-pid lock-res)
            my-lock-token (:token lock-res)
            lock-state (:lock-state lock-res)
            _ (when (:reclaimed-stale-lock? lock-res)
                (emit-json-line! {"event" "stale-serve-lock-reclaimed" "stale_pid" (:stale-pid lock-res) "pid" my-lock-pid}
                                 events-out))
            state-file (.join node-path state-dir "state.fressian")
            _ (try
                (let [entries (js->clj (.readdirSync node-fs state-dir))
                      orphans (state-root/classify-orphan-state-tmps "state.fressian" entries)
                      reclaimed (reduce
                                 (fn [acc fname]
                                   (let [fp (.join node-path state-dir fname)
                                         sz (try (long (or (.-size (.statSync node-fs fp)) 0)) (catch :default _ 0))]
                                     (try (.unlinkSync node-fs fp) (+ acc sz) (catch :default _ acc))))
                                 0 orphans)]
                  (when (seq orphans)
                    (swap! light-runtime-telemetry-atom update-in [:diagnostics :state-orphan-tmp-cleaned] (fnil + 0) (count orphans))
                    (emit-json-line! {"event" "diagnose" "reason" "state-orphan-tmp-cleaned"
                                      "count" (count orphans) "reclaimed_bytes" reclaimed}
                                     events-out)))
                (catch :default _ nil))
            cmd-file (:cmd-file opts)
            identity (load-or-create-light-identity! state-dir opts)]
        (load-bootstrap-descriptor!
         (:bootstrap opts)
         (bootstrap-load-opts opts)
         (fn [b-res]
           (if-not (:ok? b-res)
             (do
               (release-serve-lock! state-dir my-lock-pid my-lock-token)
               (emit-json-line! {"event" "connection-failed" "connected" false "error" (:error b-res)} events-out)
               (.exit js/process 1))
             (let [_ (apply-telemetry-cli-opts! opts)
                   bootstrap (:descriptor b-res)
                   loaded-state (load-light-state! state-file (cond-> {} (some? (:min-free-disk-bytes opts)) (assoc :min-free-disk-bytes (:min-free-disk-bytes opts))))
                   hyd (light-rt/hydrate-startup-state loaded-state identity bootstrap opts
                                                       {:reset-network-state? (boolean (:reset-network-state? opts))})]
               (if-not (:ok? hyd)
                 (do (emit-json-line! (:blocked-event hyd) events-out) (.exit js/process 1))
                 (let [_ (doseq [ev (:stdout-events hyd)] (emit-json-line! ev events-out))
                       initial-state0 (apply-startup-identity-and-load-diagnostics! (:state hyd) identity)
                       _ (.write (.-stderr js/process) (str (write-json-str (:security-flags-event hyd)) "\n"))
                       active-gen (long (or (:release-generation tr-boot)
                                            (:release-generation state-root/bundled-trusted-root-manifest)
                                            1))
                       floor-rec (reconcile-boot-mode-b-floors! state-file state-dir initial-state0 active-gen opts)
                       _ (when-not (:ok? floor-rec)
                           (let [ferr (or (:error floor-rec) :mode-b-floor-release-generation-mismatch)]
                             (swap! light-runtime-telemetry-atom update-in [:diagnostics ferr] (fnil inc 0))
                             (emit-json-line! {"ok" false
                                               "event" "diagnose"
                                               "reason" (name ferr)
                                               "halt_crash_loop" true
                                               "recovery_required" true}
                                              events-out)
                             (release-serve-lock! state-dir my-lock-pid my-lock-token)
                             (.exit js/process 1)))
                       arch-rec (reconcile-archival-startup! (:state floor-rec) identity {})
                       initial-state (:state arch-rec)
                       _ (when (or (:needs-save? hyd)
                                   (not= (:state floor-rec) initial-state))
                           (try (save-light-state! state-file initial-state) (catch :default _ nil)))
                       mdns-host (mdns/generate-mdns-hostname)
                       lan-ip (detect-lan-ipv4)
                       ingress-port (int (or (:ingress-tcp-port opts) 0))
                       p2p-udp-port (int (or (:p2p-udp-port opts) ingress-port 0))
                       stun-servers (or (stun-proto/parse-stun-server-list (:stun-servers opts))
                                        (stun-proto/extract-bootstrap-stun-servers bootstrap))
                       default-cands (stun-proto/build-light-node-p2p-candidates
                                      {:mdns-host mdns-host :lan-ip lan-ip :udp-port p2p-udp-port :tcp-port ingress-port})
                       sync-interval-ms (max 1000 (long (or (:sync-interval-ms opts) sync-core/default-sync-interval-ms)))
                       init-sync (sync-core/init-sync-state {:interval-ms sync-interval-ms
                                                             :stall-threshold-ms (or (:stall-threshold-ms opts) sync-core/default-stall-threshold-ms)
                                                             :enabled? (boolean (:auto-sync? opts true))})
                       runtime-atom (make-runtime-atom
                                     {:core (assoc initial-state
                                                   :mdns-hostname mdns-host
                                                   :lan-ip lan-ip
                                                   :default-p2p-candidates default-cands
                                                   :runtime-ctx {:runtime :nodejs :lock-state lock-state :sync-state init-sync})
                                      :conn (init-conn-state)
                                      :sync init-sync
                                      :rpc (transport-rpc/init-rpc-client-state)
                                      :mealy-rpc {:state (mealy-rpc/init-state
                                                          {:enabled? (boolean (:enable-mealy-rpc? opts))
                                                           :workspace-roots (resolve-mealy-workspace-roots! (:mealy-workspace-roots opts))
                                                           :sandbox-mode :none
                                                           :allow-unsandboxed? (boolean (:mealy-allow-unsandboxed? opts))})
                                                  :procs {}}
                                      :plugin-rpc (load-plugin-pins-node! state-dir opts)
                                      :service-gateway (load-service-gateway-node! state-dir (:pubkey-hex identity) (:privkey-bytes identity))
                                      :service-gateway-sign-fn (when-let [sk (:privkey-bytes identity)]
                                                                 (fn [msg-bytes] (crypto/sign sk msg-bytes)))
                                      :service-gateway-pack-cap-fn (when-let [sk (:privkey-bytes identity)]
                                                                     (fn [cap-opts]
                                                                       (core-storage/pack-capability-descriptor
                                                                        (assoc cap-opts :privkey sk))))
                                      :p2p {:peers {} :ingress {} :mdns (mdns/init-mdns-table)}
                                      :control {:queue [] :processing? false :shutting-down? false
                                                :maint-timer nil :stop-updater nil :conn-opts nil
                                                :since-mseq (long (or (:relay-since-seq initial-state) 0))
                                                :since-bseq (long (or (:relay-since-broadcast-seq initial-state) 0))
                                                :polling? false :cmd-offset 0}})
                       _ (swap! runtime-atom
                                (fn [rt]
                                  (let [reg-res (plugin-rpc/register-reloaded-plugins-in-gateway
                                                 (:service-gateway rt)
                                                 (get-in rt [:plugin-rpc :registry]))]
                                    (-> rt
                                        (assoc :service-gateway (:gateway reg-res))
                                        (assoc :state-root (ln-shared/init-light-state-root (:pubkey-hex identity) :light-node nil))))))
                       state-atom (cursor runtime-atom [:core])
                       _ (when (:enable-mealy-rpc? opts)
                           (swap! state-atom hub-ops/seed-mealy-rpc-policy (:mealy-dev-members opts)))
                       _ (when (true? (:enable-peer-devops-admin? opts))
                           (swap! state-atom hub-ops/enable-peer-devops-admin-policy))
                       _ (swap! state-atom hub-ops/enable-plugin-rpc-policy (true? (:enable-plugin-rpc? opts)))
                       _ (load-transport-floor! (cursor runtime-atom [:conn]) state-dir nil)
                       _ (ln-shared/maybe-auto-restore-corrupt-state!
                          state-atom bootstrap opts
                          {:emit-stderr-diagnose! emit-stderr-diagnose!
                           :save-state-async! (fn [st] (save-light-state-async! state-file st))
                           :backup-restore! (fn [auto-relay on-res]
                                              (handle-node-stage-c-verb!
                                               "backup-restore"
                                               {"cmd" "backup-restore" "relay_url" auto-relay}
                                               state-atom identity state-dir state-file auto-relay opts on-res))})
                       conn-atom (cursor runtime-atom [:conn])
                       mealy-reply-fn! (fn [cmd-map]
                                         (let [skey (or (:privkey-bytes identity) (:key-provider identity))
                                               res-cell (make-io-cell nil)]
                                           (swap! state-atom
                                                  (fn [st]
                                                    (let [r (hub-dispatch/handle-command st cmd-map skey)]
                                                      (reset! res-cell r)
                                                      (:state r))))
                                           (when-let [r @res-cell]
                                             (let [envs (:net-envelopes r)
                                                   conn @conn-atom]
                                               (when (seq envs)
                                                 (send-routed-envelopes!
                                                  envs
                                                  (:send-fn conn)
                                                  (cursor runtime-atom [:p2p :peers])
                                                  (cursor runtime-atom [:p2p :ingress])
                                                  state-atom
                                                  skey))
                                               (when state-file
                                                 (try (save-light-state-async! state-file @state-atom)
                                                      (catch :default _ nil)))))))
                       event-out (fn [ev]
                                   (emit-json-line! ev events-out)
                                   (when (and (:enable-mealy-rpc? opts)
                                              (map? ev)
                                              (= "peer-rpc-exec-request" (get ev "event"))
                                              (str/starts-with? (str (get ev "op")) "mealy/"))
                                     (handle-mealy-rpc-exec-request! runtime-atom identity mealy-reply-fn! ev))
                                   (when (and (true? (:enable-peer-devops-admin? opts))
                                              (map? ev)
                                              (= "peer-rpc-exec-request" (get ev "event"))
                                              (str/starts-with? (str (get ev "op")) "devops/"))
                                     (handle-devops-rpc-exec-request! opts mealy-reply-fn! ev))
                                   (when (and (true? (:enable-plugin-rpc? opts))
                                              (map? ev)
                                              (= "peer-rpc-exec-request" (get ev "event"))
                                              (let [op-s (str (get ev "op"))]
                                                (or (= op-s "plugin/describe")
                                                    (str/starts-with? op-s "plugin."))))
                                     (handle-plugin-rpc-exec-request! runtime-atom opts mealy-reply-fn! ev)))
                       conn-opts-atom (cursor runtime-atom [:control :conn-opts])
                       reconnect-fn (fn [cb]
                                      (ln-shared/run-serve-reconnect!
                                       state-atom conn-atom conn-opts-atom identity bootstrap
                                       {:apply-conn-event! apply-conn-event!
                                        :connect-validators! connect-validators!
                                        :sync-conn-diagnostics! sync-conn-diagnostics!
                                        :build-recovery-envelopes build-reconnect-recovery-envelopes
                                        :send-all-envelopes! send-all-envelopes!}
                                       (fn [reconn] (when cb (cb reconn)))))
                       sync-atom (cursor runtime-atom [:sync])
                       mdns-svc (try (mdns/start-mdns-service! {:initial-hosts {mdns-host lan-ip}}) (catch :default _ nil))
                       mdns-atom (or mdns-svc (cursor runtime-atom [:p2p :mdns]))
                       p2p-peers-atom (cursor runtime-atom [:p2p :peers])
                       ingress-peers-atom (cursor runtime-atom [:p2p :ingress])
                       state-root-atom (cursor runtime-atom [:state-root])
                       wire-open-fn (fn []
                                      (let [c @conn-atom]
                                        (boolean (and (:ok? c)
                                                      (fn? (:send-fn c))
                                                      (not (:relay-only? opts))))))
                       wire-send-fn (fn [req done!]
                                      (let [c @conn-atom
                                            send-fn (:send-fn c)
                                            rid (str (:req-id req))
                                            pk-hex (or (:pubkey-hex identity) (:pubkey identity))]
                                        (if-not (and (:ok? c) (fn? send-fn))
                                          (done! (transport-rpc/make-rpc-res rid false {} :wire-not-open))
                                          (let [settled (make-io-cell false)
                                                t (js/setTimeout
                                                   (fn []
                                                     (when (cas! settled false true)
                                                       (swap! process-runtime-atom update :rpc-wire-callbacks dissoc rid)
                                                       (done! (transport-rpc/make-rpc-res rid false {} :wire-rpc-timeout))))
                                                   4000)]
                                            (swap! process-runtime-atom assoc-in [:rpc-wire-callbacks rid]
                                                   (fn [res-map]
                                                     (when (cas! settled false true)
                                                       (js/clearTimeout t)
                                                       (done! res-map))))
                                            (try
                                              (let [wrapped (hub-dispatch/wrap-agent-event-with-opts core-mesh/wrap-agent-event req pk-hex (:privkey-bytes identity) nil (select-keys opts [:envelope-v2-emit? :env2-state :peer-id :subnet-subscriber-ids :subnet-min-version :net-uri :mldsa65-signer :to :epoch]))]
                                                (send-fn (core-mesh/encode-agent-envelope-wire wrapped)))
                                              (catch :default _
                                                (when (cas! settled false true)
                                                  (js/clearTimeout t)
                                                  (swap! process-runtime-atom update :rpc-wire-callbacks dissoc rid)
                                                  (done! (transport-rpc/make-rpc-res rid false {} :wire-send-failed)))))))))
                       conn-opts (assoc opts
                                        :runtime-atom runtime-atom
                                        :wire-open? wire-open-fn
                                        :wire-send! wire-send-fn
                                        :state-atom state-atom :state-root-atom state-root-atom :conn-atom conn-atom
                                        :sync-atom sync-atom :event-out event-out :reconnect-fn reconnect-fn
                                        :ingress-peers-atom ingress-peers-atom :p2p-peers-atom p2p-peers-atom
                                        :mdns-atom mdns-atom :mdns-svc mdns-svc :state-file state-file)
                       _ (reset! conn-opts-atom conn-opts)
                       ingress-listener (start-ingress-tcp-listener! identity conn-opts)
                       _ (when (and (pos? p2p-udp-port) (seq stun-servers))
                           (probe-stun-srflx!
                            stun-servers {:state-atom state-atom :timeout-ms 1500}
                            (fn [res]
                              (when (:ok? res)
                                (let [srflx-ip (:ip res) srflx-port (or (:port res) p2p-udp-port)]
                                  (swap! state-atom assoc
                                         :srflx-address (str srflx-ip ":" srflx-port)
                                         :default-p2p-candidates (stun-proto/build-light-node-p2p-candidates
                                                                  {:mdns-host mdns-host :lan-ip lan-ip :udp-port p2p-udp-port
                                                                   :srflx-ip srflx-ip :srflx-port srflx-port :tcp-port ingress-port})))))))
                       ctx {:runtime-atom runtime-atom :state-atom state-atom :state-root-atom state-root-atom :conn-atom conn-atom
                            :events-out events-out :state-dir state-dir :state-file state-file :identity identity :bootstrap bootstrap
                            :ingress-peers-atom ingress-peers-atom :p2p-peers-atom p2p-peers-atom
                            :mdns-atom mdns-atom :conn-opts conn-opts}
                       ctrl-svc (try (start-control-server! state-dir ctx opts) (catch :default _ nil))
                       maint-timer (cursor runtime-atom [:control :maint-timer])
                       stop-updater-atom (cursor runtime-atom [:control :stop-updater])
                       stop-all! (fn []
                                   (when-let [su @stop-updater-atom] (try (su) (catch :default _ nil)))
                                   (reset-rpc-transport! runtime-atom :shutdown)
                                   (when @maint-timer (try (js/clearInterval @maint-timer) (catch :default _ nil)))
                                   (ln-shared/cleanup-serve-resources!
                                    {:release-lock! #(release-serve-lock! state-dir my-lock-pid my-lock-token)
                                     :p2p-peers-atom p2p-peers-atom :ingress-peers-atom ingress-peers-atom
                                     :ctrl-svc ctrl-svc :stop-mdns! (when mdns-svc #(mdns/stop-mdns-service! mdns-svc))
                                     :ingress-listener ingress-listener}))
                       _ (when-let [su (start-light-node-auto-updater!
                                        opts identity events-out stop-all!
                                        #(save-light-state! state-file @state-atom) conn-atom)]
                           (reset! stop-updater-atom su))
                       _ (when (:max-events-log-bytes opts)
                           (swap! light-runtime-telemetry-atom assoc :events-log-max-bytes (:max-events-log-bytes opts)))
                       _ (when (:max-cache-bytes opts)
                           (swap! light-runtime-telemetry-atom assoc :cache-budget-bytes (:max-cache-bytes opts)))
                       _ (start-light-event-loop-lag-sampler! (:event-loop-lag-warn-ms opts))
                       watchdog-ms (let [p (js/parseInt (or (aget (.-env js/process) "BITECHO_SHUTDOWN_WATCHDOG_MS") "0") 10)]
                                     (if (and (not (js/isNaN p)) (> (long p) 0)) (long p) 5000))
                       hang-ms (let [p (js/parseInt (or (aget (.-env js/process) "BITECHO_TEST_HANG_SHUTDOWN_MS") "0") 10)]
                                 (if (and (not (js/isNaN p)) (> (long p) 0)) (long p) 0))
                       graceful-shutdown!
                       (fn []
                         (let [effs (state-root/swap-transition! runtime-atom #(light-rt/reduce-runtime-event % {:type :shutdown}))]
                           (when (some #(= :shutdown-cleanup (:effect %)) effs)
                             (let [wd (js/setTimeout
                                       (fn []
                                         (try (.write (.-stderr js/process)
                                                      (str (.stringify js/JSON #js {:event "diagnose" :reason "shutdown-watchdog-forced-exit" :timeout_ms watchdog-ms}) "\n"))
                                              (catch :default _ nil))
                                         (.exit js/process 124))
                                       watchdog-ms)
                                   pre-p (if (pos? hang-ms)
                                           (js/Promise. (fn [resolve _] (js/setTimeout #(resolve true) hang-ms)))
                                           (js/Promise.resolve true))]
                               (-> pre-p
                                   (.then (fn [_]
                                            (if (and state-file (not (true? (:migration-deferred? @state-atom))))
                                              (save-light-state-barrier! state-file @state-atom)
                                              (js/Promise.resolve false))))
                                   (.catch (fn [_] nil))
                                   (.then (fn [_]
                                            (save-transport-floor! (cursor runtime-atom [:conn]) state-dir)
                                            (stop-all!)
                                            (js/clearTimeout wd)
                                            (.exit js/process 0))))))))
                       _ (do (.on js/process "exit" (fn [_] (stop-all!)))
                             (.on js/process "beforeExit" (fn [_] (stop-all!)))
                             (.on js/process "SIGINT" graceful-shutdown!)
                             (.on js/process "SIGTERM" graceful-shutdown!))
                       drain-queue! (fn drain! []
                                      (let [effs (state-root/swap-transition! runtime-atom #(light-rt/reduce-runtime-event % {:type :control-complete}))]
                                        (when-let [line (some #(when (= :process-control-line (:effect %)) (:line %)) effs)]
                                          (handle-serve-line! line ctx (fn [_] (drain!))))))
                       enqueue-line! (fn [line]
                                       (when-not (str/blank? line)
                                         (let [effs (state-root/swap-transition! runtime-atom #(light-rt/reduce-runtime-event % {:type :control-enqueue :line line}))]
                                           (when-let [next-line (some #(when (= :process-control-line (:effect %)) (:line %)) effs)]
                                             (handle-serve-line! next-line ctx (fn [_] (drain-queue!)))))))
                       _ (reset! maint-timer
                                 (js/setInterval
                                  #(do
                                     (tick-rpc-timeouts! runtime-atom (.now js/Date))
                                     (ln-shared/run-serve-maintenance-tick!
                                      state-atom conn-atom p2p-peers-atom ingress-peers-atom identity state-file opts
                                      {:save-state-async! save-light-state-async!
                                       :send-routed-envelopes! send-routed-envelopes!
                                       :send-routed-envelopes-async! (fn [envs conn p2p-peers-atom ingress-peers-atom state-atom privkey-bytes cb]
                                                                       (if (and (= :http-relay (:transport conn))
                                                                                (:send-fn conn)
                                                                                (empty? (when p2p-peers-atom @p2p-peers-atom))
                                                                                (empty? (when ingress-peers-atom @ingress-peers-atom)))
                                                                         (let [sfn (:send-fn conn)]
                                                                           (letfn [(step [rem ok-count first-err]
                                                                                     (if (empty? rem)
                                                                                       (let [mesh-ok? (or (pos? ok-count) (empty? envs))]
                                                                                         (cb {:ok? mesh-ok?
                                                                                              :mesh-submitted? (pos? ok-count)
                                                                                              :p2p-direct? false
                                                                                              :mesh-peers-targeted ok-count
                                                                                              :p2p-peers-targeted 0
                                                                                              :error (when-not mesh-ok? (or first-err "relay-send-failed"))}))
                                                                                       (sfn (first rem)
                                                                                            (fn [res]
                                                                                              (let [ok? (if (map? res) (true? (:ok? res)) (true? res))
                                                                                                    err (when-not ok? (if (map? res) (:error res) "relay-send-failed"))]
                                                                                                (step (rest rem)
                                                                                                      (if ok? (inc ok-count) ok-count)
                                                                                                      (or first-err err)))))))]
                                                                             (step (vec envs) 0 nil)))
                                                                         (cb (send-routed-envelopes! envs (:send-fn conn) p2p-peers-atom ingress-peers-atom state-atom privkey-bytes))))
                                       :emit! event-out
                                       :dispatch-cmd! (fn [cmd] (enqueue-line! (write-json-str cmd)))}))
                                  5000))]
                   (reconnect-fn
                    (fn [conn-res]
                      (emit-json-line! (light-rt/build-serve-ready-event conn-res opts) events-out)
                      (when-let [effective-relay-url (when-not (:no-poll? opts) (light-rt/resolve-effective-relay-url opts bootstrap nil))]
                        (when (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys)
                                  (:kem-member-keys identity))
                          (let [plan-atom (make-io-cell nil)]
                            (swap! state-atom
                                   (fn [st]
                                     (let [p (hub-msg/plan-keybox-boot-hydration st {:now-ms (.now js/Date)})]
                                       (reset! plan-atom p)
                                       (:state p))))
                            (doseq [eff (:effects @plan-atom)]
                              (when (= :http/fetch-keybox-bundle (:effect eff))
                                (try (fetch-keybox-bundle-node! eff identity state-atom state-file event-out effective-relay-url)
                                     (catch :default _ nil))))))
                        (let [since-mseq (cursor runtime-atom [:control :since-mseq])
                              since-bseq (cursor runtime-atom [:control :since-bseq])
                              polling? (cursor runtime-atom [:control :polling?])
                              poll-tick!
                              (fn poll-tick! []
                                (when (cas! polling? false true)
                                  (let [subnets (or (:subnets opts) (vec (sort (hub-dispatch/effective-subscribed-subnets @state-atom))))
                                        poll-ep (node-synced-epoch state-atom)]
                                    (poll-relay-envelopes!
                                     effective-relay-url (or (:pubkey-hex identity) (:pubkey identity)) (:privkey-bytes identity)
                                     (cond-> {:since-seq @since-mseq :since-broadcast-seq @since-bseq :timeout-ms 2000 :state-atom state-atom}
                                       poll-ep (assoc :poll-epoch poll-ep)
                                       subnets (assoc :subnets subnets))
                                     (fn [poll-res]
                                       (try
                                         (let [{:keys [new-mseq new-bseq had-items?]}
                                               (ln-shared/ingest-relay-poll-batch!
                                                poll-res @since-mseq @since-bseq state-atom state-file identity
                                                p2p-peers-atom ingress-peers-atom mdns-atom conn-res effective-relay-url
                                                {:hex->bytes basalt/hex->bytes
                                                 :execute-cache-effects! (fn [sf effs sa] (reset! sa (execute-cache-effects! sf @sa effs {:state-atom sa})))
                                                 :fetch-keybox-bundle! fetch-keybox-bundle-node!
                                                 :save-state-async! save-light-state-async!
                                                 :event-out event-out
                                                 :dial-p2p-peer! (fn [sa p2p ing mdns pk em di & [sf]]
                                                                   (dial-p2p-peer! sa p2p ing mdns pk em
                                                                                   (assoc di
                                                                                          :conn-atom (cursor runtime-atom [:conn])
                                                                                          :disco (get-in @runtime-atom [:conn :disco]))
                                                                                   sf))
                                                 :send-routed-envelopes! send-routed-envelopes!
                                                 :send-routed-envelopes-async! (fn [envs conn p2p-peers-atom ingress-peers-atom state-atom privkey-bytes cb]
                                                                                 (if (and (= :http-relay (:transport conn))
                                                                                          (:send-fn conn)
                                                                                          (empty? (when p2p-peers-atom @p2p-peers-atom))
                                                                                          (empty? (when ingress-peers-atom @ingress-peers-atom)))
                                                                                   (let [sfn (:send-fn conn)]
                                                                                     (letfn [(step [rem ok-count first-err]
                                                                                               (if (empty? rem)
                                                                                                 (let [mesh-ok? (or (pos? ok-count) (empty? envs))]
                                                                                                   (cb {:ok? mesh-ok?
                                                                                                        :mesh-submitted? (pos? ok-count)
                                                                                                        :p2p-direct? false
                                                                                                        :mesh-peers-targeted ok-count
                                                                                                        :p2p-peers-targeted 0
                                                                                                        :error (when-not mesh-ok? (or first-err "relay-send-failed"))}))
                                                                                                 (sfn (first rem)
                                                                                                      (fn [res]
                                                                                                        (let [ok? (if (map? res) (true? (:ok? res)) (true? res))
                                                                                                              err (when-not ok? (if (map? res) (:error res) "relay-send-failed"))]
                                                                                                          (step (rest rem)
                                                                                                                (if ok? (inc ok-count) ok-count)
                                                                                                                (or first-err err)))))))]
                                                                                       (step (vec envs) 0 nil)))
                                                                                   (cb (send-routed-envelopes! envs (:send-fn conn) p2p-peers-atom ingress-peers-atom state-atom privkey-bytes))))
                                                 :submit-relay! (fn [rurl env] (submit-relay-envelope! rurl env (fn [_] nil) {:timeout-ms 5000}))})]
                                           (reset! since-mseq new-mseq)
                                           (reset! since-bseq new-bseq)
                                           (when had-items?
                                             (let [ack-ep (node-synced-epoch state-atom)]
                                               (ack-relay-envelopes! effective-relay-url (or (:pubkey-hex identity) (:pubkey identity))
                                                                     (:privkey-bytes identity) new-mseq
                                                                     (cond-> {:ack-broadcast-seq new-bseq :state-atom state-atom}
                                                                       ack-ep (assoc :poll-epoch ack-ep))))))
                                         (finally (reset! polling? false))))))))]
                          (poll-tick!)
                          (js/setInterval poll-tick! 1000)))
                      (when (boolean (:auto-sync? opts true))
                        (run-auto-sync-tick! state-atom bootstrap identity state-file conn-opts)
                        (js/setInterval #(run-auto-sync-tick! state-atom bootstrap identity state-file conn-opts) sync-interval-ms))
                      (let [ring-peers (p2p-ring/normalize-ring-peers (:p2p-ring-peers opts) (:pubkey-hex identity))
                            kem-present? (boolean (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys seq)
                                                      (seq (:kem-member-keys identity))))]
                        (swap! state-atom update :runtime-ctx merge
                               {:p2p-ring-peers ring-peers
                                :kem-keys-present? kem-present?})
                        (when (seq ring-peers)
                          (let [ring-tick!
                                (fn []
                                  (try
                                    (let [st @state-atom
                                          now-ms (.now js/Date)
                                          prev-rt (get-in st [:runtime-ctx :p2p-ring-state] {})
                                          plan (p2p-ring/plan-p2p-ring-maintenance
                                                st prev-rt
                                                {:ring-peers ring-peers
                                                 :now-ms now-ms
                                                 :min-burn-floor (hub-common/effective-signaling-burn-floor st)
                                                 :jitter-seed (mod now-ms 1000003)})]
                                      (swap! state-atom
                                             (fn [s]
                                               (reduce (fn [acc d]
                                                         (core-infra/bump-diagnostic-counter acc (:reason d)))
                                                       (assoc-in s [:runtime-ctx :p2p-ring-state] (:ring-runtime plan))
                                                       (:diagnostics plan))))
                                      (doseq [act (:actions plan)]
                                        (when (and (= :p2p-reoffer (:action act))
                                                   (some? (:session-id act)))
                                          (let [eff-rurl (light-rt/resolve-effective-relay-url opts bootstrap nil)
                                                cands (or (seq (:default-p2p-candidates @state-atom))
                                                          (when eff-rurl [eff-rurl]))]
                                            (when (seq cands)
                                              (enqueue-line!
                                               (js/JSON.stringify
                                                (clj->js {"cmd" "p2p-offer"
                                                          "session_id" (:session-id act)
                                                          "candidates" (vec cands)}))))))))
                                    (catch :default _
                                      (swap! state-atom core-infra/bump-diagnostic-counter :p2p-ring-tick-error))))]
                            (js/setInterval ring-tick! p2p-ring/default-ring-backoff-base-ms))))
                      (when (and cmd-file (not (str/blank? (str cmd-file))))
                        (let [cf (str cmd-file)
                              parent (.dirname node-path cf)
                              _ (when parent (.mkdirSync node-fs parent #js {:recursive true}))
                              _ (when-not (.existsSync node-fs cf) (.writeFileSync node-fs cf "" "utf8"))
                              offset-atom (cursor runtime-atom [:control :cmd-offset])
                              _ (reset! offset-atom (.-size (.statSync node-fs cf)))]
                          (js/setInterval
                           (fn []
                             (let [{:keys [lines next-offset]} (try (read-new-cmd-file-lines! cf @offset-atom)
                                                                    (catch :default _ {:lines [] :next-offset @offset-atom}))]
                               (reset! offset-atom next-offset)
                               (doseq [ln lines] (enqueue-line! ln))))
                           50)))
                      (when-not (:no-stdio? opts)
                        (let [rl (.createInterface node-readline #js {:input (.-stdin js/process) :terminal false})]
                          (.on rl "line" (fn [line] (enqueue-line! line)))
                          (.on rl "close" (fn []
                                            (when-not (light-args/keep-alive-on-stdin-eof? opts)
                                              (js/setTimeout #(.exit js/process 0) 100))))))))))))))))))

(defn- pid-alive? [pid]
  (try
    (boolean (.kill js/process (long pid) 0))
    (catch :default e
      (= (.-code e) "EPERM"))))

(defn- try-delegate-one-shot-to-daemon!
  "If <state-dir>/control.json exists and the daemon's /ctl socket is reachable,
   delegates the one-shot command map to the running serve daemon (Rule 4).
   If unreachable and the daemon process is alive, fails closed with daemon-control-unreachable (F-D25-1).
   Invokes (cb result) if handled/rejected, or (cb nil) to proceed with one-shot."
  [state-dir cmd-map opts cb]
  (let [ctrl-file (when state-dir (.join node-path state-dir "control.json"))]
    (if-not (and ctrl-file (.existsSync node-fs ctrl-file) (map? cmd-map) (contains? cmd-map "cmd"))
      (cb nil)
      (let [control-data (try
                           (parse-json-safe (.readFileSync node-fs ctrl-file "utf8"))
                           (catch :default _ nil))
            pid (or (get control-data "pid") (get control-data :pid))
            port (or (:control-port opts) (get control-data "port") (get control-data :port))
            token (or (get control-data "token") (get control-data :token))
            eff-cmd (if (and (not (contains? cmd-map "sync"))
                             (not (contains? cmd-map :sync))
                             (or (true? (:sync? opts))
                                 (and (:auto-sync? opts) (contains? #{"account" "escrows"} (get cmd-map "cmd")))))
                      (assoc cmd-map "sync" true)
                      cmd-map)
            timeout-ms (or (:timeout-ms opts)
                           (if (contains? #{"put" "artifact-put"} (get cmd-map "cmd")) 60000 15000))]
        (if-not (and port token)
          (if (and pid (pid-alive? pid))
            (cb {"ok" false
                 "error" "daemon-control-unreachable"
                 "pid" pid
                 "port" port
                 "status" "rejected"})
            (cb nil))
          (let [body-json (write-json-str eff-cmd)
                body-buf (.from (.-Buffer js/globalThis) body-json "utf8")
                called? (make-io-cell false)
                finish! (fn [val]
                          (when (cas! called? false true)
                            (cb val)))
                req-opts #js {:hostname "127.0.0.1"
                              :port (int port)
                              :path "/ctl"
                              :method "POST"
                              :headers #js {"Authorization" (str "Bearer " token)
                                            "Content-Type" "application/json"
                                            "Content-Length" (.-length body-buf)}
                              :timeout timeout-ms}
                req (.request node-http req-opts
                              (fn [res]
                                (let [chunks #js []]
                                  (.on res "data" (fn [c] (.push chunks c)))
                                  (.on res "end"
                                       (fn []
                                         (let [resp-str (.toString (.concat (.-Buffer js/globalThis) chunks) "utf8")
                                               parsed (try (parse-json-safe resp-str) (catch :default _ nil))]
                                           (if (map? parsed)
                                             (finish! parsed)
                                             (if (and pid (pid-alive? pid))
                                               (finish! {"ok" false
                                                         "error" "daemon-control-unreachable"
                                                         "pid" pid
                                                         "port" port
                                                         "status" "rejected"})
                                               (finish! nil)))))))))]
            (.on req "error"
                 (fn [_]
                   (if (and pid (pid-alive? pid))
                     (finish! {"ok" false
                               "error" "daemon-control-unreachable"
                               "pid" pid
                               "port" port
                               "status" "rejected"})
                     (finish! nil))))
            (.on req "timeout"
                 (fn []
                   (.destroy req)
                   (if (and pid (pid-alive? pid))
                     (finish! {"ok" false
                               "error" "daemon-control-unreachable"
                               "pid" pid
                               "port" port
                               "status" "rejected"})
                     (finish! nil))))
            (.write req body-buf)
            (.end req)))))))

(defn- fetch-keybox-bundle-node!
  "Bounded runtime executor for `:http/fetch-keybox-bundle` on Node.js when unlocked `:kem-member-keys` exist."
  [eff identity state-atom state-file event-out relay-url]
  (let [mkeys (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys)
                  (:kem-member-keys identity))
        base (when (and (map? mkeys) relay-url (not (str/blank? (str relay-url))))
               (relay/normalize-relay-base-url relay-url))
        sub (:subnet-id eff)
        path (:path eff)
        id-pk (or (:pubkey-hex identity) (:pubkey identity))
        id-sk (or (:privkey-bytes identity) (:key-provider identity))]
    (when (and base (string? sub) (string? path))
      (let [commit! (fn [outcome]
                      (let [res-atom (make-io-cell nil)]
                        (swap! state-atom
                               (fn [st]
                                 (let [c (hub-dispatch/commit-keybox-bundle-fetch-outcome st eff outcome)]
                                   (reset! res-atom c)
                                   (:state c))))
                        (when-let [c @res-atom]
                          (doseq [ev (:stdout-events c)]
                            (when event-out (event-out ev)))
                          (when state-file
                            (try (save-light-state-async! state-file @state-atom)
                                 (catch :default _ nil))))))]
        (node-http-get-string-signed!
         state-atom
         (str base "/artifact/v1/pointer?subnet=" (js/encodeURIComponent (str sub))
              "&path=" (js/encodeURIComponent (str path)))
         10000
         {:pk id-pk :sk id-sk :method "GET" :path "/artifact/v1/pointer" :subnet sub}
         (fn [body]
           (let [parsed (when (and (string? body) (not (str/blank? body)))
                          (or (try (edn/read-string body) (catch :default _ nil))
                              (try (js->clj (js/JSON.parse body)) (catch :default _ nil))))
                 raw-ptr (when (map? parsed) (or (:pointer parsed) (get parsed "pointer") parsed))
                 v (when raw-ptr (core-infra/verify-fetched-artifact-pointer raw-ptr sub path))]
             (if-not (:ok? v)
               (commit! {:ok? false :error :keybox-bundle-pointer-failed})
               (let [cid (:pointer/target (:pointer v))
                     blob-path (str "/artifact/v1/blob/" cid)]
                 (node-http-get-bytes-signed!
                  state-atom
                  (str base blob-path "?subnet=" (js/encodeURIComponent (str sub)))
                  nil 15000 nil
                  {:pk id-pk :sk id-sk :method "GET" :path blob-path :subnet sub}
                  (fn [res]
                    (if-not (:ok? res)
                      (commit! {:ok? false :error :keybox-bundle-fetch-failed})
                      (let [u8 (crypto/compact-u8 (:bytes res))
                            actual-cid (try (data/compute-cid u8) (catch :default _ nil))]
                        (if (not= actual-cid cid)
                          (commit! {:ok? false :error :keybox-bundle-cid-mismatch})
                          (commit! {:ok? true
                                    :body-bytes u8
                                    :member-keys mkeys
                                    :verify-opts (cond-> {:subnet-id sub}
                                                   (seq (get-in @state-atom [:bootstrap :stewards]))
                                                   (assoc :trusted-stewards (get-in @state-atom [:bootstrap :stewards])))})))))))))))))))

(defn poll-and-ingest-relay-once!
  "Polls the relay once on Node.js, ingests incoming messages/broadcasts, saves state, and acks."
  [relay-url identity state-atom state-file opts cb]
  (ln-shared/poll-and-ingest-relay-once!
   relay-url identity state-atom state-file opts
   {:poll-relay! poll-relay-envelopes!
    :hex->bytes basalt/hex->bytes
    :execute-cache-effects! (fn [sf effs sa] (reset! sa (execute-cache-effects! sf @sa effs {:state-atom sa})))
    :fetch-keybox-bundle! fetch-keybox-bundle-node!
    :dial-p2p-peer! dial-p2p-peer!
    :save-state-async! save-light-state-async!
    :ack-relay! ack-relay-envelopes!}
   cb))

(defn- build-light-node-io
  "Builds shared Node.js IO adapter map used across `run-one-shot!`, `run-mcp!`, and `run-mcp-http!`."
  [opts]
  (let [submit-envs! (fn [rurl envs cb]
                       (letfn [(step [rem]
                                 (if (empty? rem)
                                   (cb {:ok? true})
                                   (submit-relay-envelope!
                                    rurl (first rem) {:timeout-ms 5000}
                                    (fn [res]
                                      (let [ok? (and (map? res)
                                                     (or (true? (:ok res))
                                                         (true? (get res "ok"))))]
                                        (if ok?
                                          (step (rest rem))
                                          (cb {:ok? false
                                               :error (or (when (map? res) (or (:error res) (get res "error")))
                                                          "relay-send-failed")})))))))]
                         (step (vec envs))))
        active-id-cell (make-io-cell nil)
        active-state-cell (make-io-cell nil)]
    {:emit! (fn [p] (emit-json-line! p))
     :emit-stderr! (fn [p] (.write (.-stderr js/process) (str (write-json-str p) "\n")))
     :on-diagnose! (fn [d] (.write (.-stderr js/process) (str (write-json-str d) "\n")))
     :finish-exit! (fn [_resp code] (exit-after-stdout-drain! code))
     :try-delegate! try-delegate-one-shot-to-daemon!
     :try-delegate-to-daemon! try-delegate-one-shot-to-daemon!
     :state-file-path (fn [sd] (.join node-path sd "state.fressian"))
     :load-identity! (fn [sd o]
                       (let [id (load-or-create-light-identity! sd o)]
                         (reset! active-id-cell id)
                         id))
     :load-bootstrap! (fn [bpath on-done]
                        (load-bootstrap-descriptor!
                         bpath
                         (bootstrap-load-opts opts)
                         on-done))
     :apply-telemetry! apply-telemetry-cli-opts!
     :load-state! (fn [sf o]
                    (load-light-state! sf (cond-> {} (some? (:min-free-disk-bytes o)) (assoc :min-free-disk-bytes (:min-free-disk-bytes o)))))
     :on-subnet-blocked! (fn [_] (.exit js/process 1))
     :apply-startup-diagnostics! (fn [st id]
                                   (when id (reset! active-id-cell id))
                                   (apply-startup-identity-and-load-diagnostics! st id))
     :save-state! save-light-state!
     :send-http-rpc! node-http-rpc-sender!
     :save-state-async! save-light-state-async!
     :make-state-atom (fn [s]
                        (let [a (cursor (make-runtime-atom {:core s}) [:core])]
                          (reset! active-state-cell a)
                          a))
     :resolve-relay-url (fn [o bs]
                          (light-rt/resolve-effective-relay-url o bs (resolve-relay-url nil)))
     :enrich-artifact-cmd-map (fn
                                ([verb m] (enrich-artifact-cmd-map verb m))
                                ([verb m _rurl] (enrich-artifact-cmd-map verb m)))
     :fetch-remote-pointer-seq! (fn [rurl sub-id ptr-path cb]
                                  (fetch-remote-pointer-seq-async! @active-state-cell @active-id-cell rurl sub-id ptr-path cb))
     :fetch-directory-descriptor! fetch-directory-descriptor!
     :sync-account! maybe-sync-account-state!
     :poll-relay-once! poll-and-ingest-relay-once!
     :handle-stage-c-verb! (fn [v m sa id sf rurl o on-done]
                             (handle-node-stage-c-verb! (str v) m sa id (when sf (.dirname node-path (str sf))) sf rurl o on-done))
     :handle-faucet-claim! handle-node-faucet-claim!
     :handle-statusz! handle-node-statusz!
     :handle-artifact-put-chunked! handle-node-artifact-put-chunked!
     :handle-artifact-get-chunked! handle-node-artifact-get-chunked!
     :handle-vcs! handle-node-vcs!
     :hydrate-state-for-read! (fn [sf sa verb m urls on-done]
                                (if (and (= verb "artifact-get") (seq urls))
                                  (hydrate-artifact-get-async!
                                   sf sa m (first urls)
                                   (merge {:state-atom sa}
                                          (select-keys @active-id-cell [:pubkey-hex :privkey-bytes]))
                                   on-done)
                                  (on-done (maybe-hydrate-state-for-read! sf @sa verb m {:state-atom sa}))))
     :hydrate-pointer-readthrough! (fn [sa verb m urls on-done]
                                     (if-let [rurl (first urls)]
                                       (hydrate-pointer-readthrough-async! sa verb m rurl {:identity @active-id-cell} (fn [_] (on-done @sa)))
                                       (on-done @sa)))
     :post-artifact! (fn [rurl verb intent on-done]
                       (post-artifact-to-relay!
                        rurl verb
                        (if (contains? #{"storage-put" "artifact-put"} verb) (assoc intent "ok" true) intent)
                        on-done))
     :post-artifact-fire-and-forget! (fn [rurl verb resp] (post-artifact-to-relay! rurl verb resp (fn [_] nil)))
     :execute-cache-effects! (fn [sf effs sa] (reset! sa (execute-cache-effects! sf @sa effs {:state-atom sa})))
     :maybe-write-artifact-out-file! maybe-write-artifact-out-file!
     :execute-planned-effects! (fn [sa verb m res rurl on-done]
                                 (execute-planned-effects-async! sa verb m res rurl nil on-done))
     :connect-validators! connect-validators!
     :send-and-close! (fn [conn-res envs on-done]
                        (let [close-and-done! (fn [sent?]
                                                (when-let [n (:node conn-res)] (try (api/close! n) (catch :default _ nil)))
                                                (on-done sent?))]
                          (if (= :http-relay (:transport conn-res))
                            (send-all-envelopes! (:send-fn conn-res) envs close-and-done!)
                            (let [sent? (send-all-envelopes! (:send-fn conn-res) envs)]
                              (js/setTimeout #(close-and-done! sent?) 50)))))
     :submit-relay-envelopes-async! submit-envs!
     :delay! (fn [ms f] (js/setTimeout f ms))}))

(defn run-one-shot!
  "Executes a single one-shot light-node command on Node.js and outputs JSON response,
   delegating shared orchestration to `bitecho.shell.light-node-shared/run-one-shot!`."
  [opts]
  (ln-shared/run-one-shot! opts (build-light-node-io opts)))

(defn- check-daemon-status
  "Checks if a daemon is running and responsive via control.json. Calls cb with status map or nil."
  [state-dir cb]
  (let [ctrl-file (.join node-path state-dir "control.json")]
    (if-not (.existsSync node-fs ctrl-file)
      (cb nil)
      (let [control-data (try
                           (parse-json-safe (.readFileSync node-fs ctrl-file "utf8"))
                           (catch :default _ nil))
            port (or (get control-data "port") (get control-data :port))
            token (or (get control-data "token") (get control-data :token))
            pid (or (get control-data "pid") (get control-data :pid))]
        (if-not (and port token)
          (cb nil)
          (let [body-json (write-json-str {"cmd" "get"})
                body-buf (.from (.-Buffer js/globalThis) body-json "utf8")
                called? (make-io-cell false)
                finish! (fn [val]
                          (when (cas! called? false true)
                            (cb val)))
                req-opts #js {:hostname "127.0.0.1"
                              :port (int port)
                              :path "/ctl"
                              :method "POST"
                              :headers #js {"Authorization" (str "Bearer " token)
                                            "Content-Type" "application/json"
                                            "Content-Length" (.-length body-buf)}
                              :timeout 2000}
                req (.request node-http req-opts
                              (fn [res]
                                (if (not= 200 (.-statusCode res))
                                  (finish! nil)
                                  (let [chunks #js []]
                                    (.on res "data" (fn [c] (.push chunks c)))
                                    (.on res "end"
                                         (fn []
                                           (let [resp-str (.toString (.concat (.-Buffer js/globalThis) chunks) "utf8")
                                                 st (try (parse-json-safe resp-str) (catch :default _ nil))]
                                             (if (and (map? st) (get st "ok"))
                                               (finish! (assoc st "running" true "pid" pid "control_port" port))
                                               (finish! nil)))))))))]
            (.on req "error" (fn [_] (finish! nil)))
            (.on req "timeout" (fn [] (.destroy req) (finish! nil)))
            (.write req body-buf)
            (.end req)))))))

(defn run-daemon!
  "Zero-glue process supervisor managing the Node.js light-node serve daemon,
   delegating shared orchestration to `ln-shared/run-daemon!`."
  [opts]
  (let [tr-boot (verify-node-boot-trusted-root! opts)]
    (if-not (:ok? tr-boot)
      (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
        (swap! light-runtime-telemetry-atom update-in [:diagnostics err-k] (fnil inc 0))
        (emit-json-line! {"ok" false
                          "event" "diagnose"
                          "reason" (name err-k)
                          "lkg_recovery_action" (name (or (:lkg-recovery-action tr-boot) :fail-closed))
                          "lkg_available" (boolean (:lkg-available? tr-boot))})
        (if (:embedded? opts)
          {:ok? false :error err-k}
          (.exit js/process 1)))
      (ln-shared/run-daemon!
       opts
       {:ensure-dir! (fn [sd] (when-not (.existsSync node-fs sd) (.mkdirSync node-fs sd #js {:recursive true})))
        :emit! (fn [m] (emit-json-line! m))
        :check-status! check-daemon-status
        :read-daemon-pid (fn [sd]
                           (let [pf (.join node-path sd "daemon.pid") cf (.join node-path sd "control.json")]
                             (or (when (.existsSync node-fs pf) (try (js/parseInt (str/trim (.readFileSync node-fs pf "utf8")) 10) (catch :default _ nil)))
                                 (when (.existsSync node-fs cf) (try (get (parse-json-safe (.readFileSync node-fs cf "utf8")) "pid") (catch :default _ nil))))))
        :kill-pid-and-clean! (fn [sd pid on-done]
                               (try (.kill js/process (long pid) "SIGTERM") (catch :default _ nil))
                               (doseq [f [(.join node-path sd "daemon.pid") (.join node-path sd "control.json")]]
                                 (when (.existsSync node-fs f) (try (.unlinkSync node-fs f) (catch :default _ nil))))
                               (on-done))
        :spawn-serve! (fn [sd serve-args]
                        (let [pf (.join node-path sd "daemon.pid")
                              lf (.join node-path sd "daemon.log")
                              out-fd (.openSync node-fs lf "a")
                              script (aget (.-argv js/process) 1)
                              child (.spawn node-child-process (.-execPath js/process)
                                            (clj->js (light-rt/build-node-spawn-args
                                                      (array-seq (.-execArgv js/process))
                                                      script
                                                      (into ["light-node"] serve-args)))
                                            #js {:detached true :stdio #js ["ignore" out-fd out-fd]})
                              pid (.-pid child)]
                          (.unref child)
                          (.writeFileSync node-fs pf (str pid "\n") "utf8")
                          {:pid pid :alive? #(pid-alive? pid)
                           :log-tail-fn #(try (.readFileSync node-fs lf "utf8") (catch :default _ ""))}))
        :delay! (fn [ms f] (js/setTimeout f ms))}
       (fn [res] (.exit js/process (if (false? (get res "ok")) 1 0)))))))

(defn- init-mcp-context!
  "Shared startup hydration for stdio `run-mcp!` and Streamable HTTP `run-mcp-http!`."
  [opts on-ready]
  (let [state-dir (:state-dir opts)
        state-file (.join node-path state-dir "state.fressian")
        identity (load-or-create-light-identity! state-dir opts)
        _ (apply-telemetry-cli-opts! opts)
        load-opts (cond-> {}
                    (some? (:min-free-disk-bytes opts)) (assoc :min-free-disk-bytes (:min-free-disk-bytes opts)))]
    (load-bootstrap-descriptor!
     (:bootstrap opts)
     (bootstrap-load-opts opts)
     (fn [b-res]
       (when (and (not (:ok? b-res)) (true? (:require-pqc-identity? opts)))
         (throw (ex-info (str "Bootstrap descriptor verification failed: " (:error b-res))
                         {:type :UntrustedBootstrapDescriptor :error (:error b-res)})))
       (let [bootstrap (when (:ok? b-res) (:descriptor b-res))
             _ (when-not (:ok? b-res)
                 (.write (.-stderr js/process)
                         (str (write-json-str {"event" "diagnose" "reason" "mcp-bootstrap-load-failed" "error" (str (:error b-res))}) "\n")))
             loaded-state (load-light-state! state-file load-opts)
             hyd (light-rt/hydrate-startup-state loaded-state identity bootstrap opts)
             base-state (apply-startup-identity-and-load-diagnostics!
                         (or (:state hyd)
                             loaded-state
                             (hub-pers/init-light-state identity (cond-> {:bootstrap bootstrap}
                                                                   (:subnet-id opts) (assoc :subnet-id (:subnet-id opts))
                                                                   (:principal-id opts) (assoc :principal-id (:principal-id opts))
                                                                   (:sig-alg opts) (assoc :sig-alg (:sig-alg opts))
                                                                   (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
                                                                   (contains? opts :require-pqc?) (assoc :require-pqc? (boolean (:require-pqc? opts))))))
                         identity)
             runtime-atom (make-runtime-atom {:core base-state})
             state-atom (cursor runtime-atom [:core])
             effective-relay-url (light-rt/resolve-effective-relay-url opts bootstrap (resolve-relay-url nil))
             io (build-light-node-io opts)]
         (on-ready {:state-dir state-dir
                    :identity identity
                    :state-atom state-atom
                    :bootstrap bootstrap
                    :effective-relay-url effective-relay-url
                    :io io}))))))

(defn run-mcp-http!
  "Runs the standalone localhost Streamable HTTP Bitecho MCP JSON-RPC 2.0 server
   (`--mcp-port <port>`, ONBOARDING-DAVE-BUN-MCP). Strictly loopback-only with
   Origin DNS-rebinding guard and 1 MiB request ceiling."
  [opts]
  (let [bind-res (mcp/validate-mcp-http-bind (:mcp-host opts) (:mcp-port opts))]
    (if-not (:ok? bind-res)
      (do
        (.write (.-stderr js/process)
                (str (write-json-str {"event" "diagnose"
                                      "reason" (name (:error bind-res))
                                      "effects" (:effects bind-res)})
                     "\n"))
        (.exit js/process 1))
      (let [{:keys [host port]} bind-res]
        (init-mcp-context!
         opts
         (fn [{:keys [state-dir identity state-atom bootstrap effective-relay-url io]}]
           (let [server-cell (make-io-cell nil)
                 send-json! (fn [^js res status payload origin]
                              (let [body (if (some? payload) (write-json-str payload) "")
                                    hdrs (cond-> {"Content-Type" "application/json; charset=utf-8"
                                                  "Cache-Control" "no-store"}
                                           (and (string? origin) (not (str/blank? origin)))
                                           (assoc "Access-Control-Allow-Origin" origin
                                                  "Access-Control-Allow-Methods" "POST, GET, OPTIONS"
                                                  "Access-Control-Allow-Headers" "Content-Type, Accept, Mcp-Session-Id"))]
                                (.writeHead res status (clj->js hdrs))
                                (.end res body)))
                 server
                 (.createServer
                  node-http
                  (fn [^js req ^js res]
                    (let [method (str (or (.-method req) ""))
                          url-path (str (or (.-url req) ""))
                          hdrs (.-headers req)
                          origin (when hdrs (aget hdrs "origin"))
                          cl-raw (when hdrs (aget hdrs "content-length"))
                          cl-num (mcp/parse-mcp-content-length cl-raw)
                          pre (mcp/validate-mcp-http-request
                               {:method method :path url-path :origin origin :body-bytes cl-num})]
                      (if-not (:ok? pre)
                        (do
                          (when (seq (:effects pre))
                            (.write (.-stderr js/process)
                                    (str (write-json-str {"event" "diagnose" "reason" (name (:error pre)) "status" (:status pre)}) "\n")))
                          (send-json! res (:status pre) {"ok" false "error" (name (:error pre))} nil))
                        (case (:route pre)
                          :healthz
                          (send-json! res 200
                                      {"ok" true
                                       "mode" "mcp-http"
                                       "host" host
                                       "port" (when-let [^js srv @server-cell] (.-port (.address srv)))
                                       "pubkey" (:pubkey-hex identity)
                                       "subnet_id" (:subnet-id @state-atom)}
                                      origin)

                          :cors-preflight
                          (do
                            (.writeHead res 204
                                        #js {"Access-Control-Allow-Origin" (or origin "*")
                                             "Access-Control-Allow-Methods" "POST, GET, OPTIONS"
                                             "Access-Control-Allow-Headers" "Content-Type, Accept, Mcp-Session-Id"})
                            (.end res))

                          :mcp-rpc
                          (let [chunks (array)
                                total-bytes (make-io-cell 0)
                                aborted? (make-io-cell false)]
                            (.on req "data"
                                 (fn [chunk]
                                   (when-not @aborted?
                                     (let [next-sz (+ @total-bytes (.-length chunk))]
                                       (if (> next-sz mcp/max-mcp-http-body-bytes)
                                         (do
                                           (reset! aborted? true)
                                           (.write (.-stderr js/process)
                                                   (str (write-json-str {"event" "diagnose" "reason" "mcp-http-body-too-large" "bytes" next-sz}) "\n"))
                                           (send-json! res 413 {"ok" false "error" "mcp-http-body-too-large"} origin)
                                           (.destroy req))
                                         (do
                                           (reset! total-bytes next-sz)
                                           (.push chunks chunk)))))))
                            (.on req "end"
                                 (fn []
                                   (when-not @aborted?
                                     (let [raw (.toString (.concat js/Buffer chunks) "utf8")]
                                       (mcp/handle-mcp-http-jsonrpc-body-async
                                        raw
                                        parse-json-safe
                                        (fn [cmd-map on-cmd-resp]
                                          (ln-shared/execute-mcp-command-async!
                                           state-dir state-atom identity bootstrap effective-relay-url
                                           cmd-map opts io on-cmd-resp))
                                        write-json-str
                                        (fn [{:keys [status body]}]
                                          (if body
                                            (send-json! res status body origin)
                                            (do
                                              (.writeHead res status #js {"Content-Length" "0"})
                                              (.end res)))))))))))))))]
             (reset! server-cell server)
             (.on server "error"
                  (fn [err]
                    (.write (.-stderr js/process)
                            (str (write-json-str {"event" "diagnose" "reason" "mcp-http-listen-failed" "error" (.-message err)}) "\n"))
                    (.exit js/process 1)))
             (.listen server port host
                      (fn []
                        (let [actual-port (.-port (.address server))
                              snip (mcp/build-claude-mcp-config-snippet {:host host :port actual-port :state-dir state-dir})]
                          (.write (.-stderr js/process)
                                  (str (write-json-str {"event" "mcp-http-ready"
                                                        "ok" true
                                                        "url" (:url snip)
                                                        "healthz" (str "http://" (if (= host "::1") "[::1]" host) ":" actual-port "/healthz")
                                                        "host" host
                                                        "port" actual-port
                                                        "pubkey" (:pubkey-hex identity)
                                                        "claude_http_config" (:http-config snip)})
                                       "\n"))))))))))))

(defn run-mcp!
  "Runs the Node.js Bitecho MCP JSON-RPC 2.0 server over stdio (`--mcp` / `mcp` mode, BIP-006 Part 1),
   or delegates to `run-mcp-http!` when `--mcp-port` is provided (ONBOARDING-DAVE-BUN-MCP).
   All diagnostics/logging go to stderr so stdout carries strictly newline-delimited JSON-RPC 2.0 frames."
  [opts]
  (if (some? (:mcp-port opts))
    (run-mcp-http! opts)
    (let [ctx-cell (make-io-cell nil)
          pending-lines (make-io-cell [])
          processing? (make-io-cell false)
          closed? (make-io-cell false)
          maybe-exit! (fn []
                        (when (and @closed? (not @processing?) (empty? @pending-lines))
                          (js/setTimeout #(when (and (not @processing?) (empty? @pending-lines))
                                            (.exit js/process 0))
                                         20)))
          process-next!
          (fn step! []
            (when (and @ctx-cell (not @processing?))
              (if-let [next-line (first @pending-lines)]
                (do
                  (swap! pending-lines #(subvec (vec %) 1))
                  (reset! processing? true)
                  (let [done-line! (fn []
                                     (reset! processing? false)
                                     (step!)
                                     (maybe-exit!))
                        {:keys [state-dir identity state-atom bootstrap effective-relay-url io]} @ctx-cell]
                    (ln-shared/handle-mcp-jsonrpc-line-async!
                     next-line
                     parse-json-safe
                     write-json-str
                     (fn [cmd-map on-cmd-resp]
                       (ln-shared/execute-mcp-command-async!
                        state-dir state-atom identity bootstrap effective-relay-url
                        cmd-map opts io on-cmd-resp))
                     (fn [rpc-resp]
                       (try
                         (when rpc-resp
                           (emit-json-line! rpc-resp))
                         (finally
                           (done-line!)))))))
                (maybe-exit!))))
          rl (.createInterface node-readline #js {:input (.-stdin js/process)
                                                  :terminal false})]
      (.on rl "line"
           (fn [line]
             (swap! pending-lines conj line)
             (process-next!)))
      (.on rl "close"
           (fn []
             (reset! closed? true)
             (maybe-exit!)))
      (init-mcp-context!
       opts
       (fn [ctx]
         (reset! ctx-cell ctx)
         (process-next!))))))

(defn run-light-node-cli!
  "Dispatches Node.js light-node CLI invocation based on parsed arguments."
  [args]
  (let [parsed (parse-light-node-args args)]
    (case (:mode parsed)
      :invalid-cli-flags
      (let [err (:cli-flag-error parsed)]
        (emit-json-line! err)
        (exit-after-stdout-drain! 1))
      :help
      (let [help-resp (cli/public-help-payload (:help-verb parsed))]
        (emit-json-line! help-resp)
        (exit-after-stdout-drain! (ln-shared/response->exit-code help-resp)))
      :mcp (run-mcp! parsed)
      :daemon (run-daemon! parsed)
      :ctl (run-ctl! parsed)
      :serve (run-serve! parsed)
      :wait-event (run-wait-event! parsed)
      :one-shot (run-one-shot! parsed))))

(defn -main
  "Entrypoint for `node dist/bitecho-light-node.cjs`."
  [& args]
  (run-light-node-cli! (vec args)))

(set! *main-cli-fn* -main)
