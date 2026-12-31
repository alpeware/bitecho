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
            [bitecho.core.bootstrap-codec :as boot-codec]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.p2p-ring :as p2p-ring]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.record :as core-record]
            [bitecho.core.storage :as core-storage]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.puzzle]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.kernel :as kernel]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.registry :as rpc-reg]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [bitecho.shell.driver :as kernel-exec]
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

(def ^:private cursor rt-adapter/make-atom-cursor)
(def ^:private inc0 (fnil inc 0))

(defn- node-err-json!
  [m]
  (.write (.-stderr js/process) (str (.stringify js/JSON (clj->js m)) "\n")))

(defn- env-pos-int
  [k default-v]
  (let [p (js/parseInt (or (aget (.-env js/process) k) "0") 10)]
    (if (and (not (js/isNaN p)) (> (long p) 0)) (long p) default-v)))

(defn- node-buf->u8
  [^js b]
  (js/Uint8Array. (.-buffer b) (.-byteOffset b) (.-byteLength b)))

(defn- cas!
  "Single-threaded JS compare-and-set! that works uniformly on atoms, cursors, and IO cells."
  [ref old-val new-val]
  (if (= @ref old-val)
    (do (reset! ref new-val) true)
    false))

;; BIP-074A: Single process-wide runtime root via `runtime/create-runtime`.
(defonce ^:private process-runtime-atom
  (:state-atom
   (runtime/create-runtime
    {} nil
    {:root-extras
     {:telemetry {:ab-baseline nil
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
      :mesh-chunk-handlers {}}})))

(def ^:private light-runtime-baseline-ab-atom (cursor process-runtime-atom [:telemetry :ab-baseline]))
(def ^:private light-post-gc-anchor-atom (cursor process-runtime-atom [:telemetry :post-gc-anchor]))
(def ^:private light-attr-gap-hysteresis-high-atom (cursor process-runtime-atom [:telemetry :attr-gap-hysteresis-high?]))

(defn- maybe-refresh-light-post-gc-anchor!
  "BIP-028 Phase 4 (Axiom L4): Periodic 30s post-GC anchor on light-node when `--expose-gc` is available."
  ([attributed-bytes] (maybe-refresh-light-post-gc-anchor! attributed-bytes nil))
  ([attributed-bytes current-ab]
   (rt-adapter/refresh-post-gc-anchor!
    #(deref light-post-gc-anchor-atom)
    #(reset! light-post-gc-anchor-atom {:last-post-gc-ab %1 :last-post-gc-attr %2 :last-gc-ms %3})
    #(swap! light-post-gc-anchor-atom assoc :last-post-gc-ab %1 :last-post-gc-attr %2)
    attributed-bytes current-ab (.now js/Date))))

(defn- sample-light-runtime-baseline-ab-bytes
  ([current-ab app-buckets-bytes] (sample-light-runtime-baseline-ab-bytes current-ab app-buckets-bytes false))
  ([current-ab app-buckets-bytes post-gc?]
   (rt-adapter/step-atom-pair!
    light-runtime-baseline-ab-atom
    #(status-core/sample-runtime-baseline-ab % current-ab app-buckets-bytes 393216 (.now js/Date) post-gc?))))

(defn- sample-light-heap-spaces [] (rt-adapter/sample-v8-heap-spaces node-v8 true))

(defn- measure-light-ab-bytes-dedup [seen-bufs roots] (rt-adapter/measure-ab-bytes-dedup seen-bufs roots 15000))

;; =============================================================================
;; 1. Fingerprints, ICE Credentials, & Bootstrap Descriptor Parsing
;; =============================================================================

(declare dial-p2p-peer! detect-lan-ipv4 fetch-keybox-bundle-node! handle-ctl-plugin-node! handle-ctl-service-node! emit-stderr-diagnose!)

(defn parse-bootstrap-edn
  "Parses a `bootstrap.edn` string or map into a validated descriptor map."
  [edn-or-map]
  (boot-codec/parse-bootstrap-edn edn-or-map {:default-bitecho-relay? true}))

(defn parse-bootstrap-txt
  "Parses a `bootstrap.txt` descriptor string into a validated descriptor map."
  [txt-str]
  (boot-codec/parse-bootstrap-txt txt-str {:default-bitecho-relay? true}))

(defn- destroy-quiet! [s] (when s (try (.destroy ^js s) (catch :default _ nil))))

(def ^:private node-http-pools
  (let [mk (fn [^js m ms] (let [A (.-Agent m)] (new A #js {:keepAlive true :maxSockets ms})))]
    {:control {:http (mk node-http 16) :https (mk node-https 16)}
     :bulk-replication {:http (mk node-http 2) :https (mk node-https 2)}}))

(defn- open-https-proxy-tls-socket!
  "Opens an HTTP CONNECT tunnel through `proxy-url-str` to `target-host`:`target-port`
   and upgrades the socket via `node:tls`, invoking `(cb tls-socket-or-nil err-or-nil)`."
  [proxy-url-str target-host target-port timeout-ms cb]
  (try
    (let [pu (js/URL. (if (re-find #"^https?://" proxy-url-str) proxy-url-str (str "http://" proxy-url-str)))
          hp (str target-host ":" target-port)
          u (not-empty (str (.-username pu))) p (not-empty (str (.-password pu)))
          hdrs #js {"Host" hp}
          _ (when (or u p)
              (gobj/set hdrs "Proxy-Authorization"
                        (str "Basic " (.toString (.from (.-Buffer js/globalThis)
                                                        (str (js/decodeURIComponent (or u "")) ":" (js/decodeURIComponent (or p ""))) "utf8") "base64"))))
          settled? (rt-adapter/make-io-cell false)
          to (or timeout-ms 5000)
          done! (fn [ts err] (if (cas! settled? false true) (cb ts err) (destroy-quiet! ts)))
          creq (.request node-http #js {:hostname (.-hostname pu) :port (int (or (not-empty (str (.-port pu))) 3128))
                                        :method "CONNECT" :path hp :headers hdrs :timeout to})]
      (.on creq "connect"
           (fn [res sock _]
             (cond
               @settled? (destroy-quiet! sock)
               (not= 200 (.-statusCode res)) (do (destroy-quiet! sock) (done! nil (str "proxy-connect-status-" (.-statusCode res))))
               :else (try
                       (let [ts (.connect node-tls #js {:socket sock :servername target-host})
                             fail! (fn [m] (destroy-quiet! ts) (destroy-quiet! sock) (done! nil m))]
                         (.setTimeout ts to #(fail! "proxy-tls-timeout"))
                         (.once ts "error" #(fail! (str %)))
                         (.once ts "secureConnect" #(do (ln-shared/try-nil (fn [] (.setTimeout ts 0)))
                                                        (ln-shared/try-nil (fn [] (.setTimeout sock 0)))
                                                        (done! ts nil))))
                       (catch :default e (destroy-quiet! sock) (done! nil (str e)))))))
      (.on creq "timeout" #(do (destroy-quiet! creq) (done! nil "proxy-connect-timeout")))
      (.on creq "error" #(do (destroy-quiet! creq) (done! nil (str %))))
      (.end creq))
    (catch :default e (cb nil (str e)))))

(defn- make-proxy-tls-agent [tls-sock]
  (let [A (.-Agent node-https) ag (new A #js {:keepAlive true :maxSockets 1})]
    (gobj/set ag "createConnection" (fn [_ _] tls-sock))
    ag))

(defn- coerce-node-buf [x]
  (let [Buf (.-Buffer js/globalThis)]
    (cond (.isBuffer Buf x) x
          (instance? js/Uint8Array x) (.from Buf (.-buffer x) (.-byteOffset x) (.-byteLength x))
          :else (.from Buf (str x) "utf8"))))

(defn- node-http-exec!
  "Unified Node.js HTTP/HTTPS request engine with partitioned `:control` / `:bulk-replication`
   pools, optional HTTPS CONNECT proxy tunnel, and once-only settlement."
  [{:keys [url method headers body timeout-ms total-timeout-ms proxy-url use-proxy? pool agent-false? on-res! on-err!]}]
  (let [cell (rt-adapter/make-io-cell {:settled? false :tls nil :timer nil :req nil})
        done! (fn [res]
                (when (kernel-exec/swap-transition! cell #(if (:settled? %) [% false] [(assoc % :settled? true) true]))
                  (when-let [t (:timer @cell)] (js/clearTimeout t) (swap! cell assoc :timer nil))
                  (when-let [ts (:tls @cell)] (swap! cell assoc :tls nil) (destroy-quiet! ts))
                  (on-err! :settled res)))
        fail! (fn [kind status err] (done! (on-err! kind {:status status :error err})))]
    (try
      (let [https? (str/starts-with? (str/lower-case (str url)) "https://")
            ^js u (js/URL. (str url))
            host (.-hostname u)
            port (int (or (not-empty (str (.-port u))) (if https? 443 80)))
            p-str (when (and use-proxy? https? (not= host "127.0.0.1") (not= host "localhost"))
                    (or proxy-url (light-args/resolve-proxy-url nil)))
            to (long (or timeout-ms 10000))
            run! (fn [ts]
                   (try
                     (let [^js cli (if https? node-https node-http)
                           hjs (clj->js (or headers {}))
                           opts #js {:protocol (.-protocol u) :hostname host :port port
                                     :path (str (.-pathname u) (.-search u))
                                     :method (or method "GET") :timeout to :headers hjs}
                           _ (cond
                               ts (do (gobj/set hjs "Connection" "keep-alive") (gobj/set opts "agent" (make-proxy-tls-agent ts)))
                               agent-false? (gobj/set opts "agent" false)
                               pool (gobj/set opts "agent" (get-in node-http-pools [pool (if https? :https :http)])))
                           ^js req (.request cli opts #(on-res! % cell done! fail!))]
                       (swap! cell assoc :req req)
                       (.on req "timeout" #(do (fail! :timeout 408 "timeout") (destroy-quiet! req)))
                       (.on req "error" #(fail! :error 500 %))
                       (.once req "socket" #(when % (.once % "error" (fn [e] (fail! :error 500 e)))))
                       (when body (.write req body))
                       (.end req))
                     (catch :default e (fail! :error 500 e))))]
        (when total-timeout-ms
          (swap! cell assoc :timer
                 (js/setTimeout #(do (fail! :total-timeout 408 "total-transfer-timeout") (destroy-quiet! (:req @cell)))
                                (long total-timeout-ms))))
        (if p-str
          (open-https-proxy-tls-socket!
           p-str host port to
           (fn [ts err]
             (if ts
               (if (:settled? @cell) (destroy-quiet! ts) (do (swap! cell assoc :tls ts) (run! ts)))
               (fail! :proxy 502 (or err "proxy-connect-failed")))))
          (run! nil)))
      (catch :default e (fail! :error 500 e)))))

(defn- collect-res-buf! [^js res on-end! on-err!]
  (let [chunks #js [] ended? (rt-adapter/make-io-cell false)]
    (.on res "data" #(.push chunks %))
    (.on res "end" #(do (reset! ended? true) (on-end! (.concat (.-Buffer js/globalThis) chunks))))
    (.on res "error" on-err!)
    ended?))

(defn http-get-string!
  "Fetches `url-str` over HTTP/HTTPS with a timeout and optional headers map, invoking `(cb body-or-nil)`."
  ([url-str timeout-ms cb] (http-get-string! url-str timeout-ms nil cb))
  ([url-str timeout-ms headers cb]
   (node-http-exec!
    {:url url-str :method "GET" :headers headers :timeout-ms (or timeout-ms 4000) :pool :control
     :on-err! (fn [k v] (if (= :settled k) (cb v) nil))
     :on-res! (fn [res _ done! _]
                (if (not= 200 (.-statusCode res))
                  (do (.resume res) (done! nil))
                  (collect-res-buf! res #(done! (.toString % "utf8")) (fn [_] (done! nil)))))})))

(defn- http-get-json!
  "Fetches `url-str` over HTTP/HTTPS (tunneling via HTTPS_PROXY when present), parsing JSON + `:status`."
  ([url-str timeout-ms cb] (http-get-json! url-str nil timeout-ms cb))
  ([url-str headers timeout-ms cb]
   (node-http-exec!
    {:url url-str :method "GET" :headers headers :timeout-ms (or timeout-ms 4000) :use-proxy? true :pool :control
     :on-err! (fn [k v] (if (= :settled k) (cb v) {:error (str (:error v)) :status (:status v)}))
     :on-res! (fn [res _ done! _]
                (let [sc (.-statusCode res) ra (some-> (.-headers res) (gobj/get "retry-after"))]
                  (collect-res-buf!
                   res
                   (fn [buf]
                     (let [txt (.toString buf "utf8")
                           p (try (js->clj (js/JSON.parse txt)) (catch :default _ nil))]
                       (done! (cond-> (if (map? p) (assoc p :status sc) {:status sc :raw-body txt})
                                ra (assoc :retry_after ra)))))
                   #(done! {:error (str %) :status sc}))))})))

(defn http-get-bytes!
  "Fetches raw bytes from `url-str` over HTTP/HTTPS (honoring `proxy-url` / `HTTPS_PROXY`),
   using a dedicated non-pooled connection (`agent: false`), explicit truncation detection,
   optional HTTP `Range: bytes=S-E`, and a hard total transfer deadline."
  ([url-str proxy-url timeout-ms cb] (http-get-bytes! url-str proxy-url timeout-ms nil cb))
  ([url-str proxy-url timeout-ms extra-opts cb]
   (let [max-b (when-let [mb (:max-bytes extra-opts)] (long mb))
         rv (:range extra-opts)]
     (if (and max-b (neg? max-b))
       (cb {:ok? false :status 400 :aborted-mid-body? false :received-bytes 0
            :total-bytes nil :bytes-limit max-b :etag nil :error "invalid-max-bytes"})
       (node-http-exec!
        {:url url-str :method "GET" :proxy-url proxy-url :use-proxy? true :agent-false? true
         :timeout-ms (min 15000 (long (or timeout-ms 15000)))
         :total-timeout-ms (long (or (:total-timeout-ms extra-opts) timeout-ms 30000))
         :headers (cond-> {"Accept-Encoding" "identity"}
                    (map? (:headers extra-opts)) (merge (into {} (for [[k v] (:headers extra-opts) :when (and (some? k) (some? v))] [(name k) (str v)])))
                    (and (vector? rv) (= 2 (count rv))) (assoc "Range" (str "bytes=" (first rv) "-" (second rv))))
         :on-err! (fn [k v] (if (= :settled k) (cb v) {:ok? false :status (:status v) :error (str (:error v))}))
         :on-res! (fn [res cell done! _]
                    (rt-adapter/attach-node-http-byte-response-handlers!
                     res {:settled?-fn #(:settled? @cell) :done! done!
                          :compact-chunks-fn #(crypto/compact-u8 (js/Buffer.concat %))
                          :max-bytes max-b :include-headers? true
                          :on-too-large! #(do (destroy-quiet! (:req @cell)) (destroy-quiet! res))}))})))))

(defn ^:no-doc http-post-bytes-detailed!
  "Posts raw `Buffer`/`Uint8Array` or UTF-8 string `body` to `url-str` over HTTP/HTTPS."
  [url-str body headers timeout-ms cb]
  (let [buf (coerce-node-buf body)
        err-m (fn [st e] {:status st :body nil :error (if (string? e) e (schema/err-msg e))})]
    (node-http-exec!
     {:url url-str :method "POST" :body buf :timeout-ms (or timeout-ms 30000) :use-proxy? true :pool :control
      :headers (merge {"Content-Type" "application/octet-stream" "Content-Length" (.-length buf)} (when (map? headers) headers))
      :on-err! (fn [k v] (if (= :settled k) (cb v) (err-m nil (:error v))))
      :on-res! (fn [res _ done! _]
                 (let [sc (.-statusCode res)
                       ended? (collect-res-buf! res #(done! {:status sc :body (.toString % "utf8") :error nil}) #(done! (err-m sc %)))]
                   (.on res "aborted" #(when-not @ended? (done! (err-m sc "response-aborted"))))
                   (.on res "close" #(when-not @ended? (done! (err-m sc "response-closed-early"))))))})))

(defn- http-post-json!
  ([url-str json-body-str timeout-ms cb] (http-post-json! url-str json-body-str nil timeout-ms cb))
  ([url-str json-body-str headers timeout-ms cb]
   (http-post-bytes-detailed! url-str json-body-str (merge {"Content-Type" "application/json"} (when (map? headers) headers)) (or timeout-ms 5000) #(cb (:body %)))))

(defn- node-http-request!
  "Low-level Node.js HTTP/HTTPS request helper returning `{:ok? :status :body-buf :error}` via `cb`."
  [url-str method headers body-buf timeout-ms cb]
  (node-http-exec!
   {:url url-str :method method :headers headers :body body-buf :timeout-ms (or timeout-ms 10000) :pool :control
    :on-err! (fn [k v] (if (= :settled k) (cb v) {:ok? false :status 0 :error (schema/err-msg (:error v))}))
    :on-res! (fn [res _ done! _]
               (let [sc (.-statusCode res)]
                 (collect-res-buf! res #(done! {:ok? (<= 200 sc 299) :status sc :body-buf %})
                                   #(done! {:ok? false :status 0 :error (schema/err-msg %)}))))}))

(defn- read-json-str
  [s]
  (try
    (js->clj (js/JSON.parse s) :keywordize-keys true)
    (catch :default _ nil)))

;; -----------------------------------------------------------------------------
;; HTTP Gateway Relay Client Helpers (/relay/v1/*)
;; -----------------------------------------------------------------------------

(defn- synced-poll-epoch-from-opts
  [opts]
  (or (:poll-epoch opts) (:poll_epoch opts)
      (when-let [sa (:state-atom opts)]
        (let [st @sa
              ep (long (or (get-in st [:account :finalized-epoch]) (:finalized-epoch st) (:epoch st) 0))]
          (when (pos? ep) ep)))))

(defn- fetch-cold-node-epoch!
  "Cold-boot safety: fetches synced consensus epoch from `<relay-base>/statusz?format=json`
   when local state has `synced-epoch == 0`."
  [relay-url state-atom on-ep]
  (let [base (relay/normalize-relay-base-url relay-url)]
    (if-not base
      (on-ep nil)
      (http-get-json!
       (str base "/statusz?format=json") {"Accept" "application/json"} 4000
       (fn [res]
         (let [ep (schema/long0 (when (map? res)
                                  (or (:finalized_epoch res) (:finalized-epoch res) (:epoch res)
                                      (get res "finalized_epoch") (get res "finalized-epoch") (get res "epoch"))))]
           (when (and (pos? ep) state-atom)
             (swap! state-atom assoc :epoch ep))
           (on-ep (when (pos? ep) ep))))))))

(defn- with-promise-or-cb
  [cb start!]
  (if (fn? cb)
    (do (start! cb) nil)
    (js/Promise. (fn [resolve _] (start! resolve)))))

(def submit-relay-envelope!
  "Submits an envelope (hex string, bytes, or map) to HTTP relay at `relay-url` via `ln-shared/submit-relay-envelope!`."
  (fn
    ([relay-url envelope] (submit-relay-envelope! relay-url envelope nil nil))
    ([relay-url envelope arg]
     (if (fn? arg)
       (submit-relay-envelope! relay-url envelope nil arg)
       (submit-relay-envelope! relay-url envelope arg nil)))
    ([relay-url envelope opts cb]
     (with-promise-or-cb cb
       (fn [done]
         (ln-shared/submit-relay-envelope!
          relay-url envelope opts
          {:bytes-pred fressian/bytes?
           :bytes->hex fressian/bytes->hex
           :encode-map env2/encode-agent-envelope-wire
           :post-json! (fn [spec timeout-ms on-res]
                         (http-post-json!
                          (:url spec) (js/JSON.stringify (clj->js (:body-map spec))) timeout-ms
                          (fn [res-str] (on-res (or (when res-str (read-json-str res-str)) {:ok false :error "network-or-timeout"})))))}
          done))))))

(defn- node-relay-opts-and-cbs
  [opts ep extra-cbs]
  [(cond-> (or opts {}) ep (assoc :poll-epoch ep))
   (merge {:bytes-pred fressian/bytes?
           :bytes->hex fressian/bytes->hex
           :now-ms #(.now js/Date)
           :gen-nonce #(fressian/bytes->hex (crypto/random-bytes 16))}
          extra-cbs)])

(def poll-relay-envelopes!
  "Polls HTTP relay at `relay-url` via `ln-shared/poll-relay-envelopes!` with strict v2 PoP auth."
  (fn
    ([relay-url pubkey privkey] (poll-relay-envelopes! relay-url pubkey privkey nil nil))
    ([relay-url pubkey privkey arg]
     (if (fn? arg)
       (poll-relay-envelopes! relay-url pubkey privkey nil arg)
       (poll-relay-envelopes! relay-url pubkey privkey arg nil)))
    ([relay-url pubkey privkey opts cb]
     (with-promise-or-cb cb
       (fn [done]
         (let [run! (fn [ep]
                      (let [[eff-opts cbs]
                            (node-relay-opts-and-cbs
                             opts ep
                             {:send-poll! (fn [spec headers timeout-ms on-res]
                                            (http-get-json! (:url spec) headers timeout-ms on-res))})]
                        (ln-shared/poll-relay-envelopes! relay-url pubkey privkey eff-opts cbs done)))]
           (if-let [ep (synced-poll-epoch-from-opts opts)]
             (run! ep)
             (fetch-cold-node-epoch! relay-url (:state-atom opts) run!))))))))

(def ack-relay-envelopes!
  "Acknowledges envelopes up to `up-to-seq` via `ln-shared/ack-relay-envelopes!` with strict v2 PoP auth."
  (fn
    ([relay-url pubkey privkey up-to-seq] (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil nil))
    ([relay-url pubkey privkey up-to-seq arg]
     (if (fn? arg)
       (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil arg)
       (ack-relay-envelopes! relay-url pubkey privkey up-to-seq arg nil)))
    ([relay-url pubkey privkey up-to-seq opts cb]
     (with-promise-or-cb cb
       (fn [done]
         (let [run! (fn [ep]
                      (let [[eff-opts cbs]
                            (node-relay-opts-and-cbs
                             opts ep
                             {:send-ack! (fn [spec timeout-ms on-res]
                                           (http-post-json!
                                            (:url spec) (js/JSON.stringify (clj->js (:body-map spec)))
                                            (dissoc (:headers spec) "Content-Type") timeout-ms
                                            (fn [res-str]
                                              (on-res (or (when res-str (read-json-str res-str)) {:ok false :error "network-or-timeout"})))))})]
                        (ln-shared/ack-relay-envelopes! relay-url pubkey privkey up-to-seq eff-opts cbs done)))]
           (if-let [ep (synced-poll-epoch-from-opts opts)]
             (run! ep)
             (fetch-cold-node-epoch! relay-url (:state-atom opts) run!))))))))

(def fetch-relay-chain-state!
  "Fetches chain-state and bootstrap info from `relay-url` via `ln-shared/fetch-relay-chain-state!`."
  (fn
    ([relay-url] (fetch-relay-chain-state! relay-url nil nil))
    ([relay-url arg]
     (if (fn? arg)
       (fetch-relay-chain-state! relay-url nil arg)
       (fetch-relay-chain-state! relay-url arg nil)))
    ([relay-url opts cb]
     (with-promise-or-cb cb
       (fn [done]
         (ln-shared/fetch-relay-chain-state!
          relay-url opts
          {:get-json! (fn [spec timeout-ms on-res] (http-get-json! (:url spec) timeout-ms on-res))}
          done))))))

(defn load-bootstrap-descriptor!
  "Loads and verifies a bootstrap descriptor from a local file or HTTP/HTTPS URL,
   invoking `(cb {:ok? true :descriptor desc})` or `(cb {:ok? false :error ...})`."
  [source-or-url opts cb]
  (let [finish-parse (fn [content remote-url?]
                       (try
                         (let [desc (boot-codec/parse-bootstrap-descriptor content {:default-bitecho-relay? true})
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

(defn- parse-json-safe
  [s]
  (cond
    (map? s) s
    (nil? s) nil
    :else
    (try
      (js->clj (js/JSON.parse s))
      (catch :default _ nil))))

(def build-one-shot-cmd-map
  "Constructs a JSON command map from parsed CLI arguments via shared `bitecho.light-node.args`."
  (fn [verb args]
    (light-args/build-one-shot-cmd-map
     verb args
     {:parse-json parse-json-safe
      :file-exists? #(.existsSync node-fs %)
      :read-utf8! #(try (.readFileSync node-fs % "utf8") (catch :default _ nil))
      :read-hex! #(try (.toString (.readFileSync node-fs %) "hex") (catch :default _ nil))})))

(def parse-light-node-args
  "Parses light-node command line arguments via shared `bitecho.light-node.args`."
  (fn
    ([args]
     (parse-light-node-args args #(aget (.-env js/process) %)))
    ([args getenv-fn]
     (light-args/parse-light-node-args
      args
      {:getenv getenv-fn
       :default-state-dir (.join node-path (.homedir node-os) ".bitecho" "light-node")
       :build-cmd-map-fn build-one-shot-cmd-map
       :default-verb "get"}))))

;; =============================================================================
;; 3. Atomic `state.fressian` & `node-identity.edn` Persistence (`0600`)
;; =============================================================================

(def ^:private light-state-writers-atom (cursor process-runtime-atom [:writers]))

(def ^{:doc "BIP-025 §5.3 / BIP-039 Wave A: Cursor into single-authority process-runtime-atom for Node.js light-node storage, cache index, and latency ring buffers."}
  light-runtime-telemetry-atom
  (cursor process-runtime-atom [:telemetry :runtime]))

(def ^:private inc-diag!
  (fn
    ([k] (ln-shared/inc-diag! light-runtime-telemetry-atom k))
    ([a k] (ln-shared/inc-diag! a k))))

(defn- start-light-event-loop-lag-sampler!
  "BIP-025 §5.3: Starts a lightweight 1s `.unref()`'d event-loop lag probe for light-node `serve`."
  [warn-ms]
  (when-not (:loop-sampler-started? @light-runtime-telemetry-atom)
    (swap! light-runtime-telemetry-atom assoc :loop-sampler-started? true :loop-expected-ms (+ (.now js/Date) 1000))
    (let [thr (schema/long0 warn-ms (:event-loop-lag-ms status-core/default-latency-thresholds))
          iv (js/setInterval
              (fn []
                (let [now (.now js/Date)
                      lag (max 0 (- now (or (:loop-expected-ms @light-runtime-telemetry-atom) now)))
                      [next-ring effs] (status-core/record-latency-sample
                                        (:event-loop-lag-ms @light-runtime-telemetry-atom)
                                        lag
                                        {:max-samples status-core/default-latency-ring-max
                                         :warn-ms thr
                                         :diag-reason :event-loop-lag-high})]
                  (swap! light-runtime-telemetry-atom
                         #(cond-> (assoc % :event-loop-lag-ms next-ring :loop-expected-ms (+ now 1000))
                            (seq effs) (fx/record-diag :event-loop-lag-high)))))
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

(def record-ctl-latency!
  "Delegates to canonical `bitecho.shell.light-node-shared/record-ctl-latency!`."
  (fn
    ([elapsed-ms] (ln-shared/record-ctl-latency! light-runtime-telemetry-atom elapsed-ms nil nil))
    ([elapsed-ms state-atom] (ln-shared/record-ctl-latency! light-runtime-telemetry-atom elapsed-ms state-atom nil))))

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
  "Evaluates live process FD utilization via `ln-shared/check-fd-pressure!`."
  [state-atom event-out]
  (ln-shared/check-fd-pressure! light-runtime-telemetry-atom [] state-atom event-out (sample-light-os-fd-telemetry)))

(def ^:private process-binary-sha256
  "BIP-059 Phase A Hygiene (Prism 145): Cached SHA-256 of the running Node.js bundle (`process.argv[1]`)
   computed once at first `ctl status` call (0 atoms, 0 per-request disk I/O)."
  (delay
    (try
      (let [entry (aget (.-argv js/process) 1)]
        (when (and (schema/non-blank-str? entry) (.existsSync node-fs entry))
          (.digest (.update (.createHash node-crypto "sha256") (.readFileSync node-fs entry)) "hex")))
      (catch :default _ nil))))

(def build-light-runtime-ctx
  "BIP-025 §5.3 (F3) / BIP-026 S6.1 (B11) / BIP-028 Phase 4: Builds the live `:storage`,
   `:latency`, `:memory`, and `:off-heap-attribution` runtime-ctx map for
   `bitecho.status.core/render-status` (`bitecho.status/v1`)."
  (fn
    ([] (build-light-runtime-ctx nil))
    ([live-state]
     (let [t @light-runtime-telemetry-atom
           idx (or (:cache-index t) (cache/init-cache-index))
           cs (cache/cache-storage-summary idx)
           state-dir (or (:state-dir t) ".")
           disk-idx-bytes (try
                            (let [idx-path (.join node-path (str state-dir) "cache" "index.fressian")]
                              (when (.existsSync node-fs idx-path)
                                (schema/long0 (.-size (.statSync node-fs idx-path)))))
                            (catch :default _ nil))
           host-free (try
                       (when (fn? (.-statfsSync node-fs))
                         (let [st (.statfsSync node-fs state-dir)]
                           (when st
                             (* (long (or (gobj/get st "bavail") (gobj/get st "bfree") 0))
                                (schema/long0 (gobj/get st "bsize"))))))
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
                          {:rss-bytes (schema/long0 (.-rss m))
                           :heap-used-bytes (schema/long0 (.-heapUsed m))
                           :heap-total-bytes (schema/long0 (.-heapTotal m))
                           :external-bytes (schema/long0 (.-external m))
                           :array-buffers-bytes (schema/long0 (.-arrayBuffers m))})
                        (catch :default _ nil)))
           mem-raw0 (read-mem)
           runtime-base-ab (sample-light-runtime-baseline-ab-bytes
                            (:array-buffers-bytes mem-raw0)
                            app-buckets-sum)
           runtime-base-ab-eff0 (if mem-raw0
                                  (min runtime-base-ab
                                       (max 0 (- (schema/long0 (:array-buffers-bytes mem-raw0)) app-buckets-sum)))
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
                                      (max 0 (- (schema/long0 (:array-buffers-bytes mem-raw)) app-buckets-sum)))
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
                   (inc-diag! :offheap-attribution-gap-high))))
           heap-spaces (sample-light-heap-spaces)
           os-fd (sample-light-os-fd-telemetry)
           base-ctx (ln-shared/build-base-storage-telemetry
                     t
                     {:cache-summary cs
                      :disk-idx-bytes disk-idx-bytes
                      :host-free-bytes host-free
                      :os-fd os-fd
                      :binary-sha256 @process-binary-sha256
                      :extra-storage {:cache-bytes hot-cache-bytes
                                      :cache-entries (schema/long0 (:cache-entries cs) (count (or (:entries idx) {})))
                                      :cache-evictions (schema/long0 (get-in t [:diagnostics :cache-blob-evicted]))}})]
       (cond-> base-ctx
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
         (map? (:auto-update t))
         (assoc :auto-update (:auto-update t)))))))

(defn save-light-state-async!
  "Coalesces and offloads runtime `state.fressian` persistence via `snap/transition-writer`
   and `node-shell/atomic-write-file-async!` (`fs.promises`). Refuses overwrite when `:migration-deferred?`."
  [state-file state]
  (when (schema/non-blank-str? (str state-file))
    (if (true? (:migration-deferred? state))
      (do (inc-diag! :state-save-deferred-pending-migration) false)
      (let [pk (str state-file)
            _ (when-not (contains? @light-state-writers-atom pk)
                (swap! light-state-writers-atom assoc pk (snap/init-writer-state {:node-id "light-node"})))
            wa (cursor process-runtime-atom [:writers pk])
            step! #(kernel-exec/swap-transition! wa (fn [w] (snap/transition-writer w %)))
            run! (fn run! [effs]
                   (kernel-exec/exec-writer-effects!
                    effs
                    {:write-snapshot!
                     (fn [{:keys [generation epoch payload]}]
                       (js/setImmediate
                        (fn []
                          (let [acq (kernel-exec/swap-transition! light-snapshot-scratch-guard-atom
                                                                  #(let [[g' r _] (state-root/transition-scratch-buffer-guard % {:type :acquire-scratch})] [g' r]))
                                use-s? (boolean (:acquired? acq)) sgen (:generation acq)
                                rel? (rt-adapter/make-io-cell false)
                                rel! (fn []
                                       (when (and use-s? (cas! rel? false true))
                                         (kernel-exec/exec-effects!
                                          (kernel-exec/swap-transition! light-snapshot-scratch-guard-atom
                                                                        #(state-root/transition-scratch-buffer-guard % {:type :release-scratch :generation sgen}))
                                          nil {:on-diagnose! emit-stderr-diagnose!})))
                                fail! (fn [e] (rel!) (run! (step! {:type :write-failed :generation generation :epoch epoch :error (schema/err-msg e)})))]
                            (try
                              (let [t0 (monotonic-now-ns)
                                    enc (hub-pers/encode-light-state
                                         (state-root/sanitize-state-root-for-persistence (kernel/light-state payload))
                                         (when use-s? {:reusable-writer light-snapshot-scratch-writer}))
                                    elen (fressian/count-bytes enc)]
                                (-> (node-shell/atomic-write-file-async! pk enc 0600)
                                    (.then (fn [_]
                                             (rel!)
                                             (let [ms (monotonic-elapsed-ms t0)
                                                   tel @light-runtime-telemetry-atom
                                                   wm (schema/long0 (get-in tel [:warn-thresholds :state-save-ms]) (:state-save-ms status-core/default-latency-thresholds))
                                                   [nr sf] (status-core/record-latency-sample (:state-save-ms tel) ms {:max-samples status-core/default-latency-ring-max :warn-ms wm :diag-reason :state-save-slow})]
                                               (swap! light-runtime-telemetry-atom #(cond-> (assoc % :state-save-ms nr :state-bytes elen) (seq sf) (fx/record-diag :state-save-slow)))
                                               (run! (step! {:type :write-succeeded :generation generation :epoch epoch})))))
                                    (.catch fail!)))
                              (catch :default e (fail! e)))))))}))]
        (run! (step! {:type :request-write :epoch (schema/long0 (:epoch state)) :payload state}))
        true))))

(def save-light-state!
  "Persists sanitized light-node state via cross-platform Fressian (`state.fressian`) (`0600`)."
  (fn [state-file state]
    (ln-shared/save-light-state-sync! state-file state
                                      {:on-deferred! #(inc-diag! :state-save-deferred-pending-migration)
                                       :write-atomic! #(node-shell/atomic-write-file! %1 %2 0600)})))

(def ^:private light-state-barrier-chains-atom (cursor process-runtime-atom [:barrier-chains]))

(defn save-light-state-barrier!
  "BIP-021 §2.4: Non-blocking generation-ordered async write-barrier (`write-temp` + `fh.sync()` + `rename`)."
  [state-file state]
  (if-not (schema/non-blank-str? (str state-file))
    (js/Promise.resolve false)
    (let [pk (str state-file)
          buf (coerce-node-buf (hub-pers/encode-light-state (state-root/sanitize-state-root-for-persistence (kernel/light-state state))))
          tmp (str pk ".barrier.tmp")
          next-p (-> (or (get @light-state-barrier-chains-atom pk) (js/Promise.resolve true))
                     (.catch (fn [_] nil))
                     (.then (fn [_]
                              (-> (.open node-fsp tmp "w" 0600)
                                  (.then (fn [fh]
                                           (-> (.writeFile fh buf)
                                               (.then #(.sync fh))
                                               (.then #(.close fh) (fn [err] (-> (.close fh) (.catch (fn [_] nil)) (.then #(throw err))))))))
                                  (.then #(.rename node-fsp tmp pk))
                                  (.then (constantly true))
                                  (.catch (fn [err] (ln-shared/try-nil #(.unlink node-fsp tmp)) (throw err)))))))]
      (swap! light-state-barrier-chains-atom assoc pk next-p)
      next-p)))

(def ^:private last-load-diagnostics-atom (cursor process-runtime-atom [:telemetry :last-load-diagnostics]))

(def ^:private diag-wire-fields
  [[:path "path" str] [:state-file "state_file" str] [:hint "hint" str]
   [:detail "detail" #(if (keyword? %) (name %) (str %))]
   [:migrated-count "migrated_count" identity] [:deduplicated-count "deduplicated_count" identity]
   [:reclaimed-bytes "reclaimed_bytes" identity] [:spilled-tier2-count "spilled_tier2_count" identity]
   [:corrupt-skipped-count "corrupt_skipped_count" identity]])

(defn- emit-stderr-diagnose!
  [d]
  (node-err-json!
   (reduce (fn [m [k wk f]] (if (some? (get d k)) (assoc m wk (f (get d k))) m))
           {"event" "diagnose" "reason" (if (keyword? (:reason d)) (name (:reason d)) (str (or (:reason d) "unknown")))}
           diag-wire-fields)))

(defn- apply-telemetry-cli-opts! [opts]
  (swap! light-runtime-telemetry-atom
         #(cond-> %
            (some? (:max-cache-bytes opts)) (assoc :cache-budget-bytes (long (:max-cache-bytes opts)))
            (some? (:max-events-log-bytes opts)) (assoc :events-log-max-bytes (long (:max-events-log-bytes opts))))))

(defn- apply-startup-identity-and-load-diagnostics! [state identity]
  (let [ld @last-load-diagnostics-atom
        _ (reset! last-load-diagnostics-atom [])
        all (into (vec (or (:diagnostics identity) [])) ld)
        st1 (reduce #(if-let [r (:reason %2)] (fx/record-diag %1 r) %1)
                    (assoc state :keystore-security-tier (or (:keystore-security-tier identity) (:keystore-security-tier state) :ephemeral-memory))
                    all)]
    (run! emit-stderr-diagnose! all)
    (cond-> st1 (some #(= :local-state-corrupt-fallback (:reason %)) ld) (assoc :pending-corrupt-auto-restore? true))))

(defn- query-host-free-disk-bytes [dir-path]
  (ln-shared/try-nil
   #(when (fn? (.-statfsSync node-fs))
      (when-let [st (.statfsSync node-fs (str dir-path))]
        (* (long (or (gobj/get st "bavail") (gobj/get st "bfree") 0)) (schema/long0 (gobj/get st "bsize")))))))

(def ^:private node-sync-cache-io
  {:join-blob-path #(.join node-path (str %1) "cache" "blobs" %2 %3)
   :join-index-path #(.join node-path (str %) "cache" "index.fressian")
   :exists? #(.existsSync node-fs %)
   :file-size #(.-size (.statSync node-fs %))
   :read-bytes! #(crypto/compact-u8 (.readFileSync node-fs %))
   :write-atomic! #(node-shell/atomic-write-file! (str %1) %2 0600)
   :delete-file! #(when (.existsSync node-fs %) (.unlinkSync node-fs %) true)
   :on-error! (fn [_] (inc-diag! :cache-blob-unlink-failed))})

(def write-cache-blob! "Atomically writes raw blob bytes to Tier-2 cache (`0600`)." (fn [sd cid bs] (ln-shared/write-cache-blob-sync! sd cid bs node-sync-cache-io)))
(def save-cache-index! "Atomically persists `<state-dir>/cache/index.fressian` (`0600`)." (fn [sd idx] (ln-shared/save-cache-index-sync! sd idx node-sync-cache-io)))
(def delete-cache-blob! "Unlinks a cached blob synchronously." (fn [sd cid] (when-let [r (ln-shared/delete-cache-blob-sync! sd cid node-sync-cache-io)] (if (:ok? r) (when (:deleted? r) true) false))))

(defn write-cache-blob-async! "Non-blocking async atomic write to Tier-2 cache (`0600`)." [state-dir cid bs]
  (if-let [[sh nc] (cache/cid-shard-relpath cid)]
    (let [dest (.join node-path (str state-dir) "cache" "blobs" sh nc)]
      (-> (node-shell/atomic-write-file-async! (str dest) bs 0600)
          (.then (constantly {:ok? true :cid nc :path dest}))
          (.catch #(do (inc-diag! :cache-blob-write-failed) {:ok? false :cid nc :error (schema/err-msg %)}))))
    (js/Promise.resolve {:ok? false :error "invalid-cid"})))

(defn save-cache-index-async! "Non-blocking async atomic persistence of `<state-dir>/cache/index.fressian`." [state-dir cache-index]
  (let [p (.join node-path (str state-dir) "cache" "index.fressian")
        enc (fressian/encode-wire-uncompressed cache-index)]
    (-> (node-shell/atomic-write-file-async! (str p) enc 0600)
        (.then (constantly {:ok? true :bytes (fressian/count-bytes enc) :path p}))
        (.catch #(do (inc-diag! :cache-index-write-failed) {:ok? false :error (schema/err-msg %)})))))

(defn delete-cache-blob-async! "Non-blocking async unlink of evicted cache blob." [state-dir cid]
  (if-let [[sh nc] (cache/cid-shard-relpath cid)]
    (-> (.unlink node-fsp (.join node-path (str state-dir) "cache" "blobs" sh nc))
        (.then (constantly true))
        (.catch #(do (when (not= "ENOENT" (.-code %)) (inc-diag! :cache-blob-unlink-failed)) false)))
    (js/Promise.resolve false)))

(defn execute-cache-effects!
  "BIP-025 §2.1-2.3 + BIP-061 Wave 4B: Drains `:cache-effects` through `NodeShell` `:fx/cas`."
  ([state-file state cache-effects] (execute-cache-effects! state-file state cache-effects nil))
  ([state-file state cache-effects opts]
   (if (or (str/blank? (str state-file)) (empty? cache-effects))
     state
     (let [max-hot (schema/long0 (:max-inline-hot-blobs opts))
           sync? (true? (:sync? opts))
           sa (:state-atom opts)
           ps #js []
           [put! del! save-idx!] (if sync?
                                   [write-cache-blob! delete-cache-blob! #(ln-shared/try-nil (fn [] (save-cache-index! %1 %2)))]
                                   [write-cache-blob-async! delete-cache-blob-async! save-cache-index-async!])
           sd (.dirname node-path (str state-file))
           nsh (node-shell/create-node-shell
                {:allow-memory-only? true
                 :on-cas #(case (:op %) :put-chunk (put! (:state-dir %) (:cid %) (:bytes %))
                                :delete-chunk (del! (:state-dir %) (:cid %)) nil)})
           ev-res (ln-shared/run-disk-cache-effects!
                   sd (:cache-index @light-runtime-telemetry-atom) cache-effects
                   {:pinned (set (or (:pinned-cids state) #{}))
                    :active (core-record/collect-state-pinned-cids state (:external-pinned-cids opts))
                    :max-bytes (long (or (:max-cache-bytes opts) (:cache-budget-bytes @light-runtime-telemetry-atom) cache/default-max-cache-bytes))}
                   (cond-> {:put-blob! #(node-shell/exec-node-cas! nsh {:op :put-chunk :state-dir %1 :cid %2 :bytes %3})
                            :delete-blob! #(node-shell/exec-node-cas! nsh {:op :delete-chunk :state-dir %1 :cid %2})
                            :save-index! save-idx! :on-evict! (fn [_] (inc-diag! :cache-blob-evicted)) :on-diag! inc-diag!}
                     (not sync?) (assoc :collect-promise! #(.push ps %))))
           _ (swap! light-runtime-telemetry-atom assoc :cache-index (:cache-index ev-res))
           st2 (reduce core-infra/bump-diagnostic-counter state (:diag-reasons ev-res))]
       (if (and (not sync?) sa (pos? (.-length ps)))
         (do (-> (.all js/Promise ps)
                 (.then #(when (every? :ok? (array-seq %)) (swap! sa cache/prune-inline-hot-blobs max-hot)))
                 (.catch (fn [_] (inc-diag! :cache-blob-write-failed))))
             st2)
         (cache/prune-inline-hot-blobs st2 max-hot))))))

(defn- run-cache-effects-node! [sf effs sa] (reset! sa (execute-cache-effects! sf @sa effs {:state-atom sa})))

(defn execute-cache-effects-sync!
  "Synchronous cache-effects drainer delegating to `execute-cache-effects!`."
  ([sf st effs] (execute-cache-effects! sf st effs {:sync? true}))
  ([sf st effs opts] (execute-cache-effects! sf st effs (assoc opts :sync? true))))

(def hydrate-cache-blob!
  "BIP-025 §2.1: Read-through Tier-2 cache hydration via `ln-shared/read-verified-disk-cache-blob`."
  (fn
    ([sf state cid] (hydrate-cache-blob! sf state cid nil))
    ([sf state cid opts]
     (if-let [hot (get-in state [:blobs cid])]
       {:hit? true :source :memory :bytes hot :state state}
       (let [sd (when (schema/non-blank-str? (str sf)) (.dirname node-path (str sf)))
             disk (ln-shared/read-verified-disk-cache-blob sd cid node-sync-cache-io)]
         (if (:ok? disk)
           (let [idx1 (cache/record-hit (or (:cache-index @light-runtime-telemetry-atom) (cache/init-cache-index)) (:cid disk))]
             (swap! light-runtime-telemetry-atom #(-> % (assoc :cache-index idx1) (fx/record-diag :cache-hydrate)))
             (if (true? (:sync? opts)) (ln-shared/try-nil #(save-cache-index! sd idx1)) (save-cache-index-async! sd idx1))
             {:hit? true :source :disk :bytes (:bytes disk) :state (fx/record-diag state :cache-hydrate)})
           (do (inc-diag! :cache-miss)
               {:hit? false :reason :cache-miss
                :state (fx/record-diag state :cache-miss)})))))))

(def maybe-hydrate-state-for-read!
  "BIP-025 F7 + BIP-035: Production read-through hydration wrapper for `storage-get` / `artifact-get`."
  (fn
    ([state-file state eff-verb cmd-map] (maybe-hydrate-state-for-read! state-file state eff-verb cmd-map nil))
    ([state-file state eff-verb cmd-map opts]
     (let [needed-cids (if state-file (cache/resolve-read-chain-cids state eff-verb cmd-map) [])]
       (if (seq needed-cids)
         (reduce (fn [cur-st target-cid]
                   (let [hyd (hydrate-cache-blob! state-file cur-st target-cid opts)]
                     (if (:hit? hyd)
                       (do
                         (when-let [sa (:state-atom opts)]
                           (inc-diag! sa :cache-hydrate))
                         (cache/inject-hydrated-blob (:state hyd) target-cid (:bytes hyd)))
                       (do
                         (when-let [sa (:state-atom opts)]
                           (inc-diag! sa :cache-miss))
                         (:state hyd)))))
                 state
                 needed-cids)
         state)))))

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
       (let [body-map (when (schema/non-blank-str? body) (parse-json-safe body))]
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
  "Signs strict v2 `X-Bitecho-Read-Epoch` + `X-Bitecho-Read-Sig` headers when signing credentials
   and a positive synced `epoch` are available."
  ([pubkey-hex privkey-or-provider method path subnet]
   (node-read-auth-headers pubkey-hex privkey-or-provider method path subnet nil))
  ([pubkey-hex privkey-or-provider method path subnet epoch]
   (when (and epoch (schema/non-blank-str? pubkey-hex) (some? privkey-or-provider))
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
           :epoch epoch
           :nonce nonce})
         (catch :default _ nil))))))

(defn- bytes->utf8-safe
  [bs]
  (when bs
    (try
      (.toString (.from (.-Buffer js/globalThis) bs) "utf8")
      (catch :default _ nil))))

(defn- node-http-get-bytes-signed!
  "Executes `http-get-bytes!` with strict v2 `X-Bitecho-Read-Epoch` auth (cold-boot fetches
   epoch from `/statusz?format=json` when unsynced)."
  [state-atom url proxy-url timeout-ms extra-opts {:keys [pk sk method path subnet]} cb]
  (let [m (or method "GET")
        has-creds? (and (schema/non-blank-str? pk) (some? sk))
        run! (fn [ep]
               (let [hdrs (when has-creds?
                            (node-read-auth-headers pk sk m path subnet ep))
                     merged-opts (cond-> (or extra-opts {})
                                   (seq hdrs) (update :headers #(merge (or % {}) hdrs)))]
                 (http-get-bytes! url proxy-url timeout-ms (when (seq merged-opts) merged-opts) cb)))]
    (if-let [ep (node-synced-epoch state-atom)]
      (run! ep)
      (if has-creds?
        (fetch-cold-node-epoch! url state-atom run!)
        (run! nil)))))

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
   Delegates to `ln-shared/hydrate-artifact-get!`."
  [state-file state-atom cmd-map relay-url opts cb]
  (ln-shared/hydrate-artifact-get!
   state-file state-atom cmd-map relay-url opts
   {:state-dir (when (and state-file (not (str/blank? (str state-file))))
                 (.dirname node-path (str state-file)))
    :url-encode js/encodeURIComponent
    :compact-bytes crypto/compact-u8
    :parse-json #(js->clj (js/JSON.parse %))
    :hydrate-cache-blob! hydrate-cache-blob!
    :write-cache-blob! write-cache-blob!
    :send-http-rpc! node-http-rpc-sender!
    :legacy-get-blob-bytes! (fn [url auth-ctx done]
                              (node-http-get-bytes-signed! state-atom url nil 15000 nil auth-ctx done))
    :legacy-get-pointer-str! (fn [url auth-ctx done]
                               (node-http-get-string-signed! state-atom url 10000 auth-ctx done))}
   cb))

(defn hydrate-pointer-readthrough-async!
  "D2 / BIP-037 Wave 4 (Node.js): Fail-closed HTTP pointer-layer read-through on local cache miss
   via `ln-shared/hydrate-pointer-readthrough!`."
  ([state-atom eff-verb cmd-map relay-url cb]
   (hydrate-pointer-readthrough-async! state-atom eff-verb cmd-map relay-url nil cb))
  ([state-atom eff-verb cmd-map relay-url opts cb]
   (let [id (:identity opts)
         rpc-pk (or (:pubkey-hex opts) (:pubkey opts) (:pubkey-hex id) (:pubkey id))
         rpc-sk (or (:privkey-bytes opts) (:privkey-bytes id) (:key-provider id))
         auth-ctx (fn [path sub] {:pk rpc-pk :sk rpc-sk :method "GET" :path path :subnet sub})]
     (ln-shared/hydrate-pointer-readthrough!
      state-atom eff-verb cmd-map (when relay-url [relay-url])
      {:url-encode js/encodeURIComponent
       :compact-bytes crypto/compact-u8
       :bytes-pred fressian/bytes?
       :parse-json #(js->clj (js/JSON.parse %))
       :get-string! (fn [url path sub timeout-ms on-str]
                      (node-http-get-string-signed! state-atom url timeout-ms (auth-ctx path sub) on-str))
       :get-bytes! (fn [url path sub timeout-ms on-bytes]
                     (node-http-get-bytes-signed! state-atom url nil timeout-ms nil (auth-ctx path sub) on-bytes))}
      cb))))

(defn replicate-published-pointer-async!
  "D2 / BIP-037 Wave 2 #1 + FIX-CAPABILITY-PUBLISH-STORAGE-RPC (Node.js):
   Replicates a locally published `anchor-subnet` or `capability-publish` signed pointer + blob
   via `ln-shared/replicate-published-pointer!`."
  [state-atom eff-verb res relay-url cb]
  (ln-shared/replicate-published-pointer!
   state-atom eff-verb res relay-url
   {:bytes-pred some?
    :send-http-rpc! node-http-rpc-sender!
    :synced-epoch-fn node-synced-epoch
    :on-legacy-fallback! (fn [reason]
                           (emit-stderr-diagnose! {:reason :capability-publish-legacy-http-fallback
                                                   :detail (str (or reason "legacy-http-fallback"))}))
    :post-legacy-blob! (fn [url bs hdrs on-b] (http-post-bytes-detailed! url bs hdrs 15000 on-b))
    :post-legacy-pointer! (fn [url edn on-p] (http-post-bytes-detailed! url edn {"Content-Type" "application/edn"} 15000 on-p))}
   cb))

(defn handle-node-faucet-claim!
  "BIP-038 onboarding DX (Node.js): Delegates to `ln-shared/handle-faucet-claim!`."
  [cmd-map state-atom identity on-done]
  (ln-shared/handle-faucet-claim!
   cmd-map state-atom identity
   {:post-json! (fn [url body-map done]
                  (http-post-bytes-detailed! url (.stringify js/JSON (clj->js body-map))
                                             {"Content-Type" "application/json"} 15000 done))
    :parse-json parse-json-safe}
   on-done))

(defn post-directory-register-async!
  "BIP-037 Wave 3 F4 (Node.js): Delegates to `ln-shared/post-directory-register!`."
  [eff relay-url cb]
  (ln-shared/post-directory-register!
   eff relay-url
   {:post-json! (fn [url body-map done]
                  (http-post-bytes-detailed! url (.stringify js/JSON (clj->js body-map))
                                             {"Content-Type" "application/json"} 15000 done))
    :parse-json parse-json-safe}
   cb))

(defn execute-planned-effects-async!
  "BIP-037 Wave 2 #1/#2 (Node.js): Delegates to `ln-shared/execute-planned-effects!`."
  [state-atom eff-domain-verb cmd-map res relay-url send-envs-fn done-cb]
  (ln-shared/execute-planned-effects!
   state-atom eff-domain-verb cmd-map res relay-url
   {:send-envs-fn send-envs-fn
    :replicate-pointer! replicate-published-pointer-async!
    :post-directory! post-directory-register-async!}
   done-cb))

(def migrate-legacy-state-file!
  "BIP-025 §2.4: Crash-safe, idempotent extract-before-compact migration of legacy bloated `state.fressian`,
   delegating to `ln-shared/migrate-legacy-state-file!`."
  (fn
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
       res))))

(def load-light-state!
  "Loads persisted light-node state from `state.fressian` via `ln-shared/decode-and-migrate-light-state!`."
  (fn
    ([state-file] (load-light-state! state-file nil))
    ([state-file opts]
     (when (and (some? state-file)
                (not (str/blank? (str state-file)))
                (.existsSync node-fs (str state-file)))
       (let [buf (.readFileSync node-fs (str state-file))
             u8 (crypto/compact-u8 buf)]
         (when (pos? (.-byteLength u8))
           (swap! light-runtime-telemetry-atom assoc :state-bytes (.-byteLength u8))
           (ln-shared/decode-and-migrate-light-state!
            state-file u8 opts
            {:on-corrupt! #(swap! last-load-diagnostics-atom conj %)
             :backup-v0238! (fn [bak-path _]
                              (when-not (.existsSync node-fs bak-path)
                                (try (node-shell/atomic-write-file! bak-path buf 0600) (catch :default _ nil))))
             :migrate-legacy! migrate-legacy-state-file!})))))))

(defn- resolve-node-keystore-passphrase!
  [{:keys [passphrase passphrase-file keystore-passphrase-file]}]
  (let [pw-file (or passphrase-file keystore-passphrase-file)]
    (cond
      (schema/non-blank-str? passphrase)
      {:passphrase passphrase :diagnostics []}

      (schema/non-blank-str? pw-file)
      (if-not (.existsSync node-fs pw-file)
        {:passphrase nil
         :diagnostics [{:fx/type :fx/diagnose
                        :reason :keystore-passphrase-file-not-found
                        :path pw-file}]}
        (let [st (.statSync node-fs pw-file)
              mode (bit-and (.-mode st) 0777)
              insecure? (pos? (bit-and mode 0077))
              pw (str/trim (.readFileSync node-fs pw-file "utf8"))]
          {:passphrase (when-not (str/blank? pw) pw)
           :diagnostics (if insecure?
                          [{:fx/type :fx/diagnose
                            :reason :keystore-passphrase-file-insecure-perms
                            :path pw-file}]
                          [])}))

      :else
      (let [env-pw (aget (.-env js/process) "BITECHO_KEYSTORE_PASSPHRASE")]
        {:passphrase (when (schema/non-blank-str? env-pw) env-pw)
         :diagnostics []}))))

(defn- write-sealed-keystore!
  [enc-file ks-opts verify?]
  (let [sealed-ks (kp/seal-keystore-edn ks-opts)]
    (node-shell/atomic-write-file! (str enc-file) (pr-str sealed-ks) 0600)
    (when verify?
      (kp/open-keystore-edn (fressian/read-edn-bounded (.readFileSync node-fs enc-file "utf8"))
                            (:passphrase ks-opts)))))

(defn- build-node-light-identity-map
  [provider tier raw-pub pub-hex priv-hex priv-bytes kp-map fp ice-creds cert-data pqc-live kem-live diagnostics extra]
  (merge {:node-id :light-node
          :key-provider provider
          :keystore-security-tier tier
          :raw-pubkey-hex raw-pub
          :pubkey-hex pub-hex
          :privkey-hex priv-hex
          :privkey-bytes priv-bytes
          :keypair kp-map
          :fingerprint fp
          :ice-creds ice-creds
          :cert-data cert-data
          :live-mldsa65-atom (rt-adapter/make-io-cell pqc-live)
          :live-kem-keys-atom (rt-adapter/make-io-cell kem-live)
          :diagnostics (vec diagnostics)}
         pqc-live
         kem-live
         extra))

(def load-or-create-light-identity!
  "Loads or creates persistent light-node identity in `<state-dir>/identity/` with `0600` permissions,
   delegating all 4 `kp/resolve-keystore-load-mode` branches to `rt-adapter/load-or-create-keystore-identity!`."
  (fn
    ([state-dir]
     (load-or-create-light-identity! state-dir {}))
    ([state-dir opts]
     (let [identity-dir (.join node-path (str state-dir) "identity")
           enc-file (.join node-path identity-dir "keystore.enc.edn")
           identity-file (.join node-path identity-dir "node-identity.edn")
           norm-opts (ln-shared/normalize-keystore-opts opts)
           {:keys [passphrase diagnostics]} (resolve-node-keystore-passphrase! norm-opts)
           has-enc? (.existsSync node-fs enc-file)
           has-leg? (.existsSync node-fs identity-file)
           read-edn (fn [p] (try (fressian/read-edn-bounded (.readFileSync node-fs p "utf8")) (catch :default _ nil)))
           res (rt-adapter/load-or-create-keystore-identity!
                {:has-encrypted? has-enc?
                 :has-legacy-plaintext? has-leg?
                 :passphrase passphrase
                 :ephemeral-keystore? (true? (:ephemeral-keystore? norm-opts))
                 :kdf-iterations (schema/long0 (:kdf-iterations norm-opts) kp/min-kdf-iterations)
                 :initial-diagnostics diagnostics
                 :enc-file-path enc-file
                 :legacy-file-path identity-file
                 :legacy-map (when (and (not has-enc?) has-leg?) (read-edn identity-file))
                 :require-legacy-dtls-ice? true
                 :generate-pqc-on-create? true
                 :now-ms (.now js/Date)}
                {:ensure-dir! #(.mkdirSync node-fs identity-dir #js {:recursive true})
                 :read-encrypted-keystore! #(read-edn enc-file)
                 :write-encrypted-keystore! #(node-shell/atomic-write-file! enc-file (pr-str %) 0600)
                 :normalize-fingerprint boot-codec/normalize-fingerprint
                 :generate-cert! dtls/generate-cert
                 :generate-ice-creds! #(crypto/generate-random-ice-creds :light-node %)})]
       (build-node-light-identity-map
        (:key-provider res) (:tier res) (:raw-pubkey-hex res)
        (:pubkey-hex res) (:privkey-hex res) (:privkey-bytes res) (:keypair res)
        (:fingerprint res) (:ice-creds res) (:cert-data res)
        (:pqc-live res) (:kem-live res) (:diagnostics res)
        (cond-> nil
          (:ephemeral-keystore? res) (assoc :ephemeral-keystore? true :mldsa65-keypair (:mldsa65-keypair res))
          (seq (:archival-keyboxes res)) (assoc :archival-keyboxes (:archival-keyboxes res))))))))

(declare pack-node-encrypted-backup restore-node-encrypted-backup)

(defn- node-artifact-base-url
  [relay-url]
  (-> (str (or relay-url "https://ns1.bitecho.org"))
      (str/replace #"/relay/v1/?$" "")
      (str/replace #"/+$" "")))

(defn- handle-node-stage-c-verb!
  "Handles Row 6 & Row 11 Phase 1 shell verbs (`backup-put`, `backup-restore`, `identity-migrate`,
   `rotate-principal`, `provision-kem-keys`, `rotate-kem-keys`) uniformly across Node.js Light CLI and `ctl`."
  [verb cmd-map state-atom identity state-dir state-file relay-url opts cb]
  (let [emit! (fn [ok? s r] (cb (assoc (hub-common/fx-res s {:reply r}) :ok? (boolean ok?))))
        save! #(when state-file (ln-shared/try-nil (fn [] (save-light-state-async! state-file %))))
        ks-err #(errors/canonical-error->wire (errors/canonical-error :keystore-unlock-failed {:detail %}))
        base-meta #(do {:cert-pem (get-in identity [:cert-data :cert]) :key-pem (get-in identity [:cert-data :key])
                        :fingerprint (:fingerprint identity) :ice-creds (:ice-creds identity)})
        ensure-enc! #(let [d (.join node-path (str state-dir) "identity")]
                       (.mkdirSync node-fs d #js {:recursive true})
                       (.join node-path d "keystore.enc.edn"))
        ks-io {:resolve-passphrase! resolve-node-keystore-passphrase!
               :on-diagnostics! #(run! emit-stderr-diagnose! %)
               :file-exists? #(.existsSync node-fs %) :read-utf8! #(.readFileSync node-fs % "utf8")}]
    (case verb
      "backup-put"
      (let [provider (:key-provider identity)
            {:keys [subnet-id slot voucher spend-dac-id] art-relay :relay-url}
            (light-rt/extract-stage-c-backup-opts cmd-map opts relay-url backup/default-backup-slot)
            base-url (node-artifact-base-url art-relay) own-pk (kp/public-key provider)]
        (ln-shared/publish-encrypted-backup!
         {:key-provider provider :identity identity :state @state-atom :subnet-id subnet-id :slot slot
          :node-role :nodejs :now-ms (.now js/Date) :relay-url art-relay :voucher voucher :spend-dac-id spend-dac-id
          :send-http-rpc! node-http-rpc-sender!
          :http-post-blob-fn
          (fn [blob done]
            (let [buf (.from js/Buffer (:blob/bytes blob))
                  post! (fn [ep]
                          (node-http-request!
                           (str base-url "/artifact/v1/blob") "POST"
                           (merge {"Content-Type" (or (:blob/media-type blob) "application/x-bitecho-e2ee-fressian")
                                   "X-Bitecho-Blob-Cid" (:blob/cid blob) "X-Bitecho-Pubkey" own-pk "Content-Length" (.-length buf)}
                                  (core-infra/sign-http-blob-auth #(kp/sign provider %) own-pk (:blob/cid blob) (.now js/Date) {:epoch ep}))
                           buf 10000 done))]
              (if-let [ep (node-synced-epoch state-atom)] (post! ep) (fetch-cold-node-epoch! base-url state-atom post!))))
          :http-post-pointer-fn
          (fn [ptr done]
            (let [buf (.from js/Buffer (.stringify js/JSON (clj->js {"subnet" (:pointer/subnet ptr) "path" (:pointer/path ptr)
                                                                     "authority" (:pointer/authority ptr) "seq" (:pointer/seq ptr)
                                                                     "leader_term" (:pointer/leader-term ptr) "target" (:pointer/target ptr)
                                                                     "proof" {"type" "self"} "sig" (:pointer/sig ptr)})) "utf8")]
              (node-http-request! (str base-url "/artifact/v1/pointer") "POST"
                                  {"Content-Type" "application/json; charset=utf-8" "X-Bitecho-Pubkey" own-pk "Content-Length" (.-length buf)}
                                  buf 10000 done)))}
         (fn [res]
           (let [st' (:state res)]
             (reset! state-atom st')
             (when (or (:ok? res) (:stage res)) (save! st'))
             (when (and (not (:ok? res)) (:stage res))
               (emit-stderr-diagnose! {:reason :backup-publish-failed
                                       :detail (if (:rpc-error res) (str "rpc-" (name (:rpc-error res)) "-" (:status res))
                                                   (str (name (:stage res)) "-http-" (:status res)))}))
             (emit! (:ok? res) st' (light-rt/format-backup-put-response res {:subnet-id subnet-id :canonical-error->wire-fn errors/canonical-error->wire}))))))

      "backup-restore"
      (let [provider (:key-provider identity) own-pk (kp/public-key provider)
            {:keys [subnet-id slot min-expected-seq observed-hwm] art-relay :relay-url}
            (light-rt/extract-stage-c-backup-opts cmd-map opts relay-url backup/default-backup-slot)
            path (backup/backup-pointer-path own-pk slot) base-url (node-artifact-base-url art-relay)]
        (ln-shared/fetch-backup-pointer-and-blob!
         {:relay-base base-url :subnet-id subnet-id :backup-path path :default-seq 1
          :url-encode js/encodeURIComponent :compact-bytes crypto/compact-u8
          :get-list! (fn [list-url done]
                       (node-http-get-bytes-signed!
                        state-atom list-url nil 10000 nil {:pk own-pk :sk provider :method "GET" :path "/artifact/v1/list" :subnet subnet-id}
                        #(done (if (:ok? %) (assoc % :parsed (ln-shared/try-nil (fn [] (parse-json-safe (bytes->utf8-safe (:bytes %)))))) %))))
          :get-blob! (fn [cid blob-url done]
                       (node-http-get-bytes-signed!
                        state-atom (str blob-url "?subnet=" (js/encodeURIComponent subnet-id)) nil 10000 nil
                        {:pk own-pk :sk provider :method "GET" :path (str "/artifact/v1/blob/" cid) :subnet subnet-id} done))}
         (fn [fetched]
           (if-not (:ok? fetched)
             (emit! false @state-atom (light-rt/format-backup-restore-fetch-error fetched path {:cmd-key? false}))
             (let [res (restore-node-encrypted-backup
                        {:key-provider provider :local-state @state-atom :blob (:blob fetched) :pointer (:pointer fetched)
                         :slot slot :min-expected-seq min-expected-seq :observed-hwm observed-hwm})]
               (if-not (:ok? res)
                 (emit! false @state-atom (light-rt/format-backup-restore-response res {:cmd-key? false}))
                 (let [st' (assoc (:state res) :keystore-security-tier (:keystore-security-tier identity))]
                   (kernel-exec/exec-effects! (:effects res) {:fx/diagnose emit-stderr-diagnose!} {:on-diagnose! emit-stderr-diagnose!})
                   (reset! state-atom st') (save! st')
                   (emit! true st' (light-rt/format-backup-restore-response res {:cmd-key? false :restored-flag? true})))))))))

      "identity-migrate"
      (let [{:keys [passphrase diagnostics]} (resolve-node-keystore-passphrase! (ln-shared/extract-cmd-passphrase-opts cmd-map opts))]
        (run! emit-stderr-diagnose! diagnostics)
        (if (str/blank? (str passphrase))
          (emit! false @state-atom (ks-err "missing-passphrase"))
          (let [enc-file (ensure-enc!)
                v (write-sealed-keystore! enc-file {:pubkey (:pubkey-hex identity) :seed-bytes (kp/extract-ed25519-seed (:privkey-bytes identity))
                                                    :passphrase passphrase :created-ms (.now js/Date) :metadata (base-meta)} true)]
            (if-not (:ok? v)
              (emit! false @state-atom (ks-err "migration-verify-failed"))
              (let [st' (-> @state-atom (assoc :keystore-security-tier :encrypted-keystore-0600) (fx/record-diag :keystore-migrated-to-encrypted))]
                (emit-stderr-diagnose! {:reason :keystore-migrated-to-encrypted :path enc-file})
                (reset! state-atom st') (save! st')
                (emit! true st' {"ok" true "migrated" true "keystore_security_tier" "encrypted-keystore-0600" "path" enc-file}))))))

      "rotate-principal"
      (ln-shared/handle-rotate-principal!
       cmd-map state-atom identity relay-url opts
       (assoc ks-io :ensure-enc-file! ensure-enc! :write-sealed-and-reopen! #(write-sealed-keystore! %1 %2 true)
              :submit-envelope! (fn [rurl env done] (submit-relay-envelope! rurl env {:timeout-ms 5000} #(done (boolean (and (map? %) (or (true? (:ok %)) (true? (get % "ok"))))))))
              :format-error ks-err :build-base-meta base-meta
              :on-rotated-commit! (fn [st' bundle ef]
                                    (emit-stderr-diagnose! {:reason :principal-rotated :principal-id (:principal-id bundle) :path ef})
                                    (reset! state-atom st') (save! st')))
       cb)

      ("provision-kem-keys" "rotate-kem-keys")
      (ln-shared/handle-provision-or-rotate-kem-keys!
       verb cmd-map state-atom identity opts
       (assoc ks-io :provision-kem-keys kp/provision-keystore-kem-keys
              :enc-file-path #(.join node-path (str (or state-dir (:state-dir opts) (.join node-path (.homedir node-os) ".bitecho-light"))) "identity" "keystore.enc.edn")
              :write-utf8-atomic! #(node-shell/atomic-write-file! (str %1) %2 0600) :on-committed! save!)
       cb)
      nil)))

(defn pack-node-encrypted-backup
  "Node.js Light encrypted backup packer backed by `bitecho.backup.core` (Row 6)."
  [{:keys [key-provider state subnet-id slot seq now-ms]}]
  (backup/pack-encrypted-backup {:key-provider key-provider
                                 :state state
                                 :subnet-id (or subnet-id "bitecho.org/infra")
                                 :slot slot
                                 :seq (or seq (inc (schema/long0 (:backup-seq state))))
                                 :node-role :nodejs
                                 :now-ms (or now-ms (.now js/Date))}))

(defn restore-node-encrypted-backup
  "Node.js Light encrypted backup restore via `ln-shared/restore-encrypted-backup` (Row 6)."
  [opts]
  (ln-shared/restore-encrypted-backup opts))

;; =============================================================================
;; 4. Single-Authority Shell Lifecycle State Machine (Rules 4 & 5)
;; =============================================================================

(def init-conn-state
  "Canonical alias for `ln-shared/init-conn-state` bound to `:node-light-node`."
  (partial ln-shared/init-conn-state :node-light-node))

(def apply-conn-event!
  "Canonical Node.js light-node `apply-conn-event!` with lifecycle handlers wired (`Vector 2356`)."
  (ln-shared/make-light-node-apply-conn-event! :node-light-node #(api/close! %)))

(def discover-peer-transports!
  "Canonical alias for `bitecho.shell.light-node-shared/discover-peer-transports!` (`BIP-042` Stage 1)."
  (partial ln-shared/discover-peer-transports! apply-conn-event!))

(defn fetch-and-discover-peer-transports!
  "BIP-042 Stage 1 (Node.js): Asynchronously fetches `bitecho.org/infra @ capability/<peer-pk>/transport`
   across seed `relay-urls` and dispatches responses into `discover-peer-transports!`."
  [conn-atom relay-urls peer-pk opts]
  (let [norm-path (str "capability/" peer-pk "/transport")]
    (doseq [rurl relay-urls]
      (when (schema/non-blank-str? rurl)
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
               (let [parsed (try (fressian/read-edn-bounded body-str) (catch :default _ nil))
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

(def conn-diagnostics-summary
  "Constructs diagnostic summary map from a connection state map via `ln-shared/conn-diagnostics-summary`."
  (fn [conn]
    (ln-shared/conn-diagnostics-summary
     conn
     (fn [eng]
       {:dtls-version (dtls/negotiated-version eng)
        :dtls-group (dtls/negotiated-group eng)}))))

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
       (let [decoded (try (hub-pers/thaw-payload payload) (catch :default _ nil))
             rpc-res (when has-rpc? (env2/extract-wire-rpc-res decoded))
             chunk-res (when (and has-chunk? (not rpc-res)) (env2/extract-wire-typed-reply decoded :artifact-blob-chunk-res))]
         (cond
           rpc-res
           (let [req-id (str (:req-id rpc-res))
                 handler (get-in @process-runtime-atom [:rpc-wire-callbacks req-id])]
             (when (fn? handler)
               (swap! process-runtime-atom update :rpc-wire-callbacks dissoc req-id)
               (try
                 (handler rpc-res)
                 (catch :default e
                   (let [msg (or (ex-message e) (str e))]
                     (when state-atom
                       (inc-diag! state-atom :wire-rpc-dispatch-error))
                     (when event-out
                       (event-out {"event" "diagnose"
                                   "reason" "wire-rpc-dispatch-error"
                                   "req_id" req-id
                                   "detail" msg})))))
               true))

           chunk-res
           (let [req-id (:req-id chunk-res)
                 cid (str (:cid chunk-res))
                 handler (when req-id (get @mesh-chunk-handlers-atom req-id))]
             (when (fn? handler)
               (try
                 (handler chunk-res)
                 (catch :default e
                   (let [msg (or (ex-message e) (str e))]
                     (when state-atom
                       (inc-diag! state-atom :mesh-chunk-dispatch-error))
                     (when event-out
                       (event-out {"event" "auto-update-diagnose"
                                   "reason" "mesh-chunk-dispatch-error"
                                   "cid" cid
                                   "detail" msg})))))
               true))))))))

(def ^:private sync-conn-diagnostics!
  (fn [state-atom conn-atom]
    (ln-shared/sync-conn-diagnostics!
     state-atom conn-atom
     {:runtime :nodejs
      :mesh-summary-fn (fn [c] (status-core/derive-node-mesh-summary {:conn c}))})))

;; =============================================================================
;; 5. Async DataChannel Dialing, Validator Quorum Sync, & Directory Fetching
;; =============================================================================

(def make-client-callbacks
  "Creates callback handlers for client DataChannel connection on Node.js, delegating to `ln-shared/make-client-callbacks`."
  (fn [client-node channel-id on-connected send-fn-atom ctx]
    (ln-shared/make-client-callbacks
     client-node channel-id on-connected send-fn-atom ctx
     {:apply-conn-event! apply-conn-event!
      :sync-conn-diagnostics! sync-conn-diagnostics!
      :create-data-channel! api/create-data-channel!
      :try-dispatch-chunk-res! try-dispatch-mesh-chunk-res!
      :with-state-lock! (fn [_c f] (f))
      :node-transport-ip ln-shared/node-transport-ip
      :execute-cache-effects! run-cache-effects-node!
      :save-state-async! save-light-state-async!
      :dial-p2p-peer! dial-p2p-peer!
      :send-routed-envelopes! ln-shared/send-routed-envelopes!
      :dispatch-auto-reply! (fn [envs sfa sa ca eo rfn copts]
                              (ln-shared/dispatch-auto-reply!
                               envs sfa sa ca eo rfn copts
                               {:apply-conn-event! apply-conn-event!
                                :sync-conn-diagnostics! sync-conn-diagnostics!
                                :reconnect-mode :cps}))
      :on-close-pre! #(on-connected :connect-failed)
      :proactive-reconnect! (fn [rfn _c] (rfn (fn [_] nil)))})))

(def dial-single-node!
  "Dials a single validator node via `datachannel.api` (UDP, TCP, or HTTP CONNECT proxy) on Node.js
   and invokes `(cb {:ok? true ...})` or `(cb {:ok? false :error ...})`."
  (fn [identity node opts cb]
    (let [client-node (api/create-node (light-rt/build-validator-node-config identity node opts nil))
          channel-id (rt-adapter/make-io-cell nil)
          send-fn-atom (rt-adapter/make-io-cell nil)
          dial-st (rt-adapter/make-io-cell {:settled? false :timer nil})
          send-fn (ln-shared/make-validator-send-fn
                   client-node channel-id (assoc opts :identity identity)
                   {:bytes-pred #(instance? js/Uint8Array %) :api-send! api/send!
                    :apply-conn-event! apply-conn-event! :sync-conn-diagnostics! sync-conn-diagnostics!})
          _ (reset! send-fn-atom send-fn)
          settle! (fn [res]
                    (when (kernel-exec/swap-transition!
                           dial-st #(if (:settled? %) [% false] [(assoc % :settled? true) true]))
                      (when-let [t (:timer @dial-st)] (js/clearTimeout t) (swap! dial-st assoc :timer nil))
                      (cb (ln-shared/dial-single-node-outcome res client-node channel-id send-fn api/close!))))
          callbacks (make-client-callbacks client-node channel-id settle! send-fn-atom (assoc opts :identity identity))
          transport (:transport opts)
          remote-sdp (light-rt/build-validator-remote-sdp node opts boot-codec/normalize-fingerprint #(light-args/resolve-proxy-url nil))]
      (swap! dial-st assoc :timer (js/setTimeout #(settle! :timeout) (schema/long0 (:timeout-ms opts) 8000)))
      (try
        (if (or (= transport :tcp) (= transport :connect))
          (api/start-tcp! client-node remote-sdp callbacks)
          (api/start! client-node remote-sdp callbacks))
        (api/set-max-message-size! client-node)
        (catch :default _ (settle! :connect-failed))))))

(def connect-validators!
  "Establishes WebRTC DataChannel connection to validators in `bootstrap-descriptor` on Node.js,
   delegating failover orchestration to `ln-shared/connect-validators!`."
  (fn [identity bootstrap-descriptor opts cb]
    (ln-shared/connect-validators!
     identity bootstrap-descriptor opts
     {:make-relay-send-fn
      (fn [relay-url o]
        (let [q-cell (rt-adapter/make-io-cell {:q #queue [] :in-flight? false})
              state-atom (:state-atom o)
              drain! (fn drain! []
                       (if-let [[env send-cb] (peek (:q @q-cell))]
                         (submit-relay-envelope!
                          relay-url env (assoc o :identity identity)
                          (fn [r]
                            (let [ok? (true? (or (get r "ok") (:ok r)))
                                  err (when-not ok? (or (get r "error") (:error r) "relay-send-failed"))]
                              (when-not ok?
                                (ln-shared/record-conn-diagnostic! state-atom :validator-relay-send-failed {:error err}))
                              (swap! q-cell update :q pop)
                              (when send-cb
                                (send-cb (if ok?
                                           {:ok? true}
                                           {:ok? false
                                            :error err
                                            :permanent? (hub-storage/permanent-relay-send-error? err)})))
                              (drain!))))
                         (swap! q-cell assoc :in-flight? false)))]
          (fn [env & [send-cb]]
            (when (kernel-exec/swap-transition!
                   q-cell
                   (fn [s]
                     (let [s1 (update s :q conj [env send-cb])]
                       (if (:in-flight? s1)
                         [s1 false]
                         [(assoc s1 :in-flight? true) true]))))
              (drain!))
            true)))
      :validate-node-fingerprints ln-shared/validate-node-fingerprints
      :invoke-custom-dialer! (fn [dialer id bs o on-res] (dialer id bs o on-res))
      :ordered-validator-candidates ln-shared/ordered-validator-candidates
      :dial-single-node! dial-single-node!}
     cb)))

(defn- node-oneshot-dc-io
  [make-callbacks-fn]
  {:build-node-config (fn [id n o] (light-rt/build-validator-node-config id n o (crypto/generate-random-ice-creds)))
   :create-node api/create-node
   :build-remote-sdp (fn [n o] (light-rt/build-validator-remote-sdp n o boot-codec/normalize-fingerprint #(light-args/resolve-proxy-url nil)))
   :make-callbacks make-callbacks-fn
   :start-tcp! api/start-tcp!
   :start-udp! api/start!
   :set-max-message-size! api/set-max-message-size!
   :close! api/close!
   :schedule-timeout! (fn [ms f] (js/setTimeout f ms))
   :clear-timeout! #(js/clearTimeout %)})

(def query-validator-chain-state!
  "Dials a single validator node over Port 5010/DTLS on Node.js via `ln-shared/dial-validator-oneshot-dc!`."
  (fn [identity node pubkey privkey-bytes opts cb]
    (let [nonce (or (:nonce opts) (str (js/Date.now) "-" (.toString (.randomBytes node-crypto 8) "hex")))]
      (ln-shared/dial-validator-oneshot-dc!
       identity node opts
       (node-oneshot-dc-io
        (fn [client-node settle!]
          (ln-shared/make-chain-state-query-callbacks
           client-node identity pubkey privkey-bytes nonce settle!
           {:api-send! api/send! :bytes-pred #(instance? js/Uint8Array %)
            :env2-wrap-opts (ln-shared/build-outbound-env2-opts
                             (:state-atom opts) identity opts
                             {:peer-id (or (:id node) (:peer-id opts) (:relay-url opts) (:http-url opts))})})))
       cb))))

(def fetch-inband-chain-state-quorum!
  "Queries all validator nodes in `bootstrap` in parallel via `ln-shared/fetch-inband-chain-state-quorum!`."
  (fn [identity bootstrap pubkey privkey-bytes opts cb]
    (ln-shared/fetch-inband-chain-state-quorum!
     identity bootstrap pubkey privkey-bytes opts
     {:resolve-from-fetcher ln-shared/resolve-inband-quorum-from-fetcher
      :gen-nonce! #(str (js/Date.now) "-" (.toString (.randomBytes node-crypto 8) "hex"))
      :default-timeout-ms 4000
      :query-all-nodes! (fn [nodes id pk sk q-opts on-snaps]
                          (let [acc (rt-adapter/make-io-cell {:remaining (count nodes) :results []})]
                            (doseq [node nodes]
                              (query-validator-chain-state!
                               id node pk sk q-opts
                               (fn [snap]
                                 (let [{:keys [remaining results]}
                                       (swap! acc #(-> %
                                                       (update :remaining dec)
                                                       (cond-> snap (update :results conj snap))))]
                                   (when (zero? remaining)
                                     (on-snaps results))))))))}
     cb)))

(def maybe-sync-account-state!
  "Wire-first chain-state 2f+1 quorum sync on Node.js delegating to `ln-shared/maybe-sync-account-state!`."
  (fn [state-atom bootstrap pubkey privkey-bytes opts cb]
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
                                             parsed (mapv #(if (string? %) (try (fressian/read-edn-bounded %) (catch :default _ %)) %) raw-snaps)]
                                         (on-res (assoc (or resp {}) "snapshots" parsed))))))
        :fetch-inband-quorum! fetch-inband-chain-state-quorum!}
       cb))))

(def query-validator-statusz!
  "Dials a single validator/relay node over Port 5010/DTLS on Node.js via `ln-shared/dial-validator-oneshot-dc!`."
  (fn [identity node req opts cb]
    (ln-shared/dial-validator-oneshot-dc!
     identity node opts
     (node-oneshot-dc-io
      (fn [client-node settle!]
        (ln-shared/make-statusz-query-callbacks
         client-node identity req settle!
         {:api-send! api/send! :bytes-pred #(instance? js/Uint8Array %)
          :env2-wrap-opts (ln-shared/build-outbound-env2-opts
                           (:state-atom opts) identity opts
                           {:peer-id (or (:id node) (:peer-id opts) (:relay-url opts) (:http-url opts))})})))
     cb)))

(def query-statusz!
  "Wire-first `:statusz` RPC query on Node.js delegating to `ln-shared/query-statusz-with-validator!`."
  (fn [state-atom opts cb]
    (ln-shared/query-statusz-with-validator!
     state-atom opts
     {:query-validator-statusz! query-validator-statusz!
      :http-get-json! (fn [url timeout-ms on-res]
                        (http-get-json!
                         url timeout-ms
                         (fn [resp]
                           (if (map? resp)
                             (on-res {:ok? true :data resp})
                             (on-res {:ok? false :error :statusz-http-failed})))))}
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
       (on-done (hub-common/fx-res @state-atom {:reply (hub-ops/format-statusz-response outcome)}))))))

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

(defn- wrap-v2-detailed-or-diag!
  [req pk priv sa ident opts]
  (let [r (hub-dispatch/wrap-agent-event-with-opts
           env2/wrap-agent-event-detailed req pk priv nil
           (ln-shared/build-outbound-env2-opts sa ident opts opts))]
    (when-not (:ok? r)
      (let [d (or (:diagnose r) {:fx/type :fx/diagnose :reason (or (:error r) :env2-sign-failed)})]
        (when sa (swap! sa fx/record-diag :env2-sign-failed))
        (if-let [od! (:on-diagnose! opts)]
          (od! d)
          (node-err-json! d))))
    r))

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
                         :relay-only? (boolean (:relay-only? opts))})
            record-send! (fn [route]
                           (let [sent-gen (schema/long0 (when runtime-atom (get-in @runtime-atom [:rpc :generation])) 1)]
                             (when runtime-atom
                               (kernel-exec/exec-effects!
                                (kernel-exec/swap-transition!
                                 runtime-atom
                                 (fn [rt]
                                   (let [[rpc' effs] (transport-rpc/reduce-rpc-client
                                                      (:rpc rt)
                                                      {:type :send-req :req-id (:req-id req) :op (:op req)
                                                       :route route :now-ms (.now js/Date) :timeout-ms (or (:timeout-ms opts) 15000)})]
                                     [(assoc rt :rpc rpc') effs])))
                                {:transmit-rpc (fn [_] nil)}
                                {:on-diagnose! emit-stderr-diagnose!}))
                             sent-gen))]
        (case (:route route-info)
          :none
          (cb (assoc (transport-rpc/make-rpc-res (:req-id req) false {} (:error route-info))
                     :diagnose (:diagnose route-info)))

          :wire
          (let [sent-gen (record-send! :wire)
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
          (let [sent-gen (record-send! :http)
                endpoint (:endpoint route-info)
                pub-hex (or (:pubkey opts)
                            (when runtime-atom (get-in @runtime-atom [:core :pubkey])))
                priv-bytes (:privkey-bytes opts)
                [signer-pub signer-priv] (if (and (string? pub-hex) priv-bytes)
                                           [pub-hex priv-bytes]
                                           (let [kp (crypto/generate-keypair)]
                                             [(basalt/bytes->hex (:public kp)) (:private kp)]))
                w-res (wrap-v2-detailed-or-diag! req signer-pub signer-priv (:state-atom opts) (:identity opts) opts)]
            (if-not (:ok? w-res)
              (let [final-res (transport-rpc/make-rpc-res (:req-id req) false {} (or (:error w-res) :env2-sign-failed))]
                (settle-rpc-on-runtime! runtime-atom sent-gen final-res)
                (cb final-res))
              (let [wire-bytes (env2/encode-agent-envelope-wire (:envelope w-res))
                    body-buf (.from (.-Buffer js/globalThis) wire-bytes)]
                (http-post-json!
                 endpoint body-buf {"Content-Type" "application/octet-stream"} (or (:timeout-ms opts) 15000)
                 (fn [resp-body]
                   (let [final-res (if (string? resp-body)
                                     (let [parsed (parse-json-safe resp-body)
                                           res-hex (when (map? parsed) (get parsed "rpc_res_hex"))
                                           decoded (when (string? res-hex)
                                                     (try (transport-rpc/decode-rpc-res-wire (basalt/hex->bytes res-hex))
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
                     (cb final-res))))))))))))

(def fetch-directory-descriptor!
  "Fetches and parses a directory descriptor for `nickname` under `domain`.
   Tries pluggable `send-rpc!` (`:directory-lookup` over `:wire` DataChannel or `POST /relay/v1/send`)
   first, falling back to `ln-shared/fetch-directory-descriptor-http-fallback!`."
  (fn [domain nickname opts cb]
    (if-let [custom-fetcher (:directory-fetcher opts)]
      (cb (ln-shared/resolve-custom-directory-fetcher custom-fetcher domain nickname))
      (let [{eff-domain :domain eff-nick :nickname} (ln-shared/resolve-directory-target domain nickname)
            dom (if (or (nil? eff-domain) (str/blank? eff-domain)) "bitecho.org" (str/trim eff-domain))
            net-uri (or (:network-uri opts) "bitecho.org")
            legacy-fallback!
            (fn []
              (ln-shared/fetch-directory-descriptor-http-fallback!
               dom eff-nick opts
               {:http-get-string! http-get-string!
                :read-local-file (fn [nick]
                                   (let [lp (.join node-path "devnet" "directory" (str nick ".json"))]
                                     (when (.existsSync node-fs lp)
                                       (.readFileSync node-fs lp "utf8"))))}
               cb))
            wire-open? (let [wo (:wire-open? opts)] (if (fn? wo) (boolean (wo)) (boolean wo)))
            rpc-pubkey (or (:pubkey opts) (get-in opts [:identity :pubkey-hex]) (get-in opts [:identity :pubkey]))
            rpc-privkey (or (:privkey-bytes opts) (get-in opts [:identity :privkey-bytes]))
            make-req (fn [prefix]
                       (transport-rpc/make-rpc-req
                        (str prefix (.now js/Date))
                        :directory-lookup
                        {:domain net-uri :nickname eff-nick :name (str net-uri "/" eff-nick)}))
            extract-desc (fn [r]
                           (when (:ok? r)
                             (let [d (or (get-in r [:data :descriptor]) (get-in r [:data "descriptor"]))]
                               (when (and (map? d) (seq d)) d))))
            base-rpc-opts {:http-url (str "https://" dom)
                           :pubkey rpc-pubkey
                           :privkey-bytes rpc-privkey
                           :timeout-ms 4000}]
        (send-rpc!
         (:runtime-atom opts)
         (make-req "dir-")
         (assoc base-rpc-opts
                :wire-open? wire-open?
                :wire-send! (:wire-send! opts)
                :relay-only? (boolean (:relay-only? opts)))
         (fn [rpc-res]
           (if-let [desc (extract-desc rpc-res)]
             (cb desc)
             (if wire-open?
               (send-rpc!
                (:runtime-atom opts)
                (make-req "dir-http-")
                (assoc base-rpc-opts :wire-open? false :relay-only? true)
                (fn [http-res]
                  (if-let [d2 (extract-desc http-res)]
                    (cb d2)
                    (legacy-fallback!))))
               (legacy-fallback!)))))))))

;; =============================================================================
;; 6. JSONL Output, `wait-event`, `serve`, & `one-shot` Execution Modes
;; =============================================================================

(defn- write-json-str
  [data]
  (js/JSON.stringify (clj->js data)))

(def ^:private log-sanitize-opts
  {:size-key "size_bytes" :cid-key "cid" :media-type-key "media_type"})

(def append-event-jsonl!
  "BIP-025 §5.2 (V1): Appends a single JSON object line to `events-out-path` with a `timestamp_ms` field
   via `ln-shared/enrich-event-jsonl-record`, enforcing bounded atomic rotate-1."
  (fn
    ([events-out-path data] (append-event-jsonl! events-out-path data nil))
    ([events-out-path data opts]
     (when (and (some? events-out-path) (not (str/blank? (str events-out-path))) (map? data))
       (let [p (str events-out-path)
             parent (.dirname node-path p)
             _ (when parent (.mkdirSync node-fs parent #js {:recursive true}))
             safe-data (status-core/sanitize-log-payload data log-sanitize-opts)
             enriched (ln-shared/enrich-event-jsonl-record safe-data (js/Date.now))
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
             (inc-diag! :events-log-rotated)
             (when-let [st-atom (:state-atom opts)]
               (inc-diag! st-atom :events-log-rotated))
             (try (emit-stderr-diagnose! {:reason :events-log-rotated :path rot-path})
                  (catch :default _ nil))))
         (.appendFileSync node-fs p line "utf8")
         (swap! light-runtime-telemetry-atom assoc
                :events-log-bytes (if (and (pos? cur-size) (> (+ cur-size line-bytes) max-bytes))
                                    line-bytes
                                    (+ cur-size line-bytes))
                :events-log-max-bytes max-bytes))))))

(def ^:private events-out-error-count-atom (cursor process-runtime-atom [:telemetry :events-out-errors]))

(def emit-json-line!
  "Writes `data` as a JSON line to `process.stdout` and optionally mirrors to `events-out-path`."
  (fn
    ([data] (emit-json-line! data nil nil))
    ([data events-out-path] (emit-json-line! data events-out-path nil))
    ([data events-out-path state-atom]
     (let [safe-data (status-core/sanitize-log-payload data log-sanitize-opts)]
       (.write (.-stdout js/process) (str (write-json-str safe-data) "\n"))
       (ln-shared/emit-events-out-with-diagnostics!
        events-out-path safe-data append-event-jsonl!
        #(swap! events-out-error-count-atom inc)
        state-atom
        (fn [err]
          (.write (.-stderr js/process)
                  (str "WARN: append-event-jsonl! failed for " events-out-path ": " err "\n"))))))))

(def read-new-cmd-file-lines!
  "Reads newly appended complete UTF-8 lines or balanced JSON objects from `cmd-file-path` starting at byte `offset`."
  (fn [cmd-file-path offset]
    (ln-shared/read-new-cmd-file-lines!
     cmd-file-path offset
     {:exists? #(.existsSync node-fs %)
      :file-size #(.-size (.statSync node-fs %))
      :parse-chunk ln-shared/parse-cmd-file-chunk
      :read-chunk! (fn [p safe-off rem]
                     (let [buf (js/Buffer.alloc rem)
                           fd (.openSync node-fs p "r")]
                       (try
                         {:read-n (.readSync node-fs fd buf 0 rem safe-off)
                          :byte-at #(.readUInt8 buf %)
                          :slice-utf8 #(.toString buf "utf8" %1 %2)
                          :utf8-len #(.-length (js/Buffer.from % "utf8"))}
                         (finally
                           (try (.closeSync node-fs fd) (catch :default _ nil))))))})))

(defn read-new-cmd-file-lines-with-ino!
  "BIP-025 §5.2 (V1): Inode-aware reader across atomic `<path> -> <path>.1` rotations."
  [cmd-file-path cursor]
  (cli/read-lines-with-ino-adapter!
   cmd-file-path cursor
   {:stat-meta (fn [p]
                 (when (.existsSync node-fs p)
                   (try (let [st (.statSync node-fs p)] {:ino (.-ino st) :size (.-size st)})
                        (catch :default _ nil))))
    :read-lines! read-new-cmd-file-lines!}))

(def run-wait-event!
  "Polls `--events-out` (or `<state-dir>/events.jsonl`) via `ln-shared/run-wait-event!`
   with inode-aware `{:offset :ino}` tailing and `.1` rotation drain."
  (fn [opts]
    (ln-shared/run-wait-event!
     opts
     {:default-state-dir #(.join node-path (.homedir node-os) ".bitecho" "light-node")
      :join-path (fn [d f] (.join node-path d f))
      :warn-events-out-mismatch!
      (fn [sd ep]
        (ln-shared/check-events-out-mismatch!
         sd ep
         {:read-control-json (fn [d]
                               (let [cf (.join node-path d "control.json")]
                                 (when (.existsSync node-fs cf)
                                   (try (parse-json-safe (.readFileSync node-fs cf "utf8"))
                                        (catch :default _ nil)))))
          :canonical-path #(.resolve node-path %)
          :warn! #(.write (.-stderr js/process) (str % "\n"))}))
      :init-cursor (fn [ep scan-from-start?]
                     (let [st (when (.existsSync node-fs ep)
                                (try (.statSync node-fs ep) (catch :default _ nil)))]
                       {:offset (if (and (not scan-from-start?) st) (.-size st) 0)
                        :ino (when st (.-ino st))}))
      :read-new-lines-with-cursor! read-new-cmd-file-lines-with-ino!
      :parse-json parse-json-safe
      :emit! emit-json-line!
      :schedule-next! (fn [ms f] (js/setTimeout f ms))}
     (fn [res] (.exit js/process (if (:ok? res) 0 1))))))

;; =============================================================================
;; P2P Direct Signaling & Transport Binding
;; =============================================================================

(def dial-p2p-peer!
  "Dials a remote P2P candidate peer via WebRTC DataChannel (TCP/UDP/mDNS) or HTTPS relay leg,
   delegating shared orchestration to `bitecho.shell.light-node-shared/dial-p2p-peer!`."
  (fn [state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info & [state-file]]
    (ln-shared/dial-p2p-peer!
     state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info state-file
     {:resolve-proxy-url #(light-args/resolve-proxy-url nil)
      :plan-dial-targets (fn [pk cands]
                           (let [ca (:conn-atom dial-info)
                                 relays (or (:relay-urls dial-info) (:relay-urls @state-atom))]
                             (when (and ca (nil? (get-in @ca [:disco :hwm pk])) (seq relays))
                               (fetch-and-discover-peer-transports! ca relays pk nil))
                             (ln-shared/plan-p2p-dial-targets!
                              (or (:disco dial-info) (when ca (:disco @ca)) (:disco @state-atom))
                              pk :node cands api/close!)))
      :save-state-async! save-light-state-async!
      :after-mdns-delay! (fn [queried? f] (if queried? (js/setTimeout f 50) (f)))
      :dial-https-leg!
      (fn [cand {:keys [peer-pk sid]} on-result]
        (let [initial-url (light-rt/normalize-p2p-https-relay-url cand)
              local-pub (or (:pubkey @state-atom) "")
              assigned-gen (rt-adapter/make-io-cell nil)
              on-close-fired? (rt-adapter/make-io-cell false)
              poll-st (rt-adapter/make-io-cell {:timer nil :since-mseq 0 :since-bseq 0 :consec-errs 0})
              on-close-fn (fn [ev]
                            (when-let [t (:timer @poll-st)] (js/clearTimeout t) (swap! poll-st assoc :timer nil))
                            ((ln-shared/make-p2p-on-close-fn
                              state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                              assigned-gen on-close-fired? state-file save-light-state-async!)
                             ev))
              poll-opts (fn [base]
                          (cond-> (assoc base :state-atom state-atom)
                            (node-synced-epoch state-atom) (assoc :poll-epoch (node-synced-epoch state-atom))))
              start-https!
              (fn [active-url]
                (let [peer-send! (fn [env]
                                   (if @on-close-fired?
                                     false
                                     (try (submit-relay-envelope! active-url env {:timeout-ms 5000} (fn [_] nil)) true
                                          (catch :default _ false))))
                      peer-close! #(try (on-close-fn {:type :on-close}) (catch :default _ nil))
                      my-gen (ln-shared/register-p2p-peer-and-bind!
                              state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                              peer-send! peer-close! {:transport "https" :relay-url active-url :env2-ctx (:env2-ctx dial-info)}
                              assigned-gen hub-msg/build-p2p-link-bind-envelope state-file save-light-state-async!)
                      poll-loop!
                      (fn poll-loop! []
                        (when (and (not @on-close-fired?) p2p-peers-atom
                                   (= my-gen (get-in @p2p-peers-atom [peer-pk :generation])))
                          (let [{:keys [since-mseq since-bseq]} @poll-st]
                            (poll-relay-envelopes!
                             active-url local-pub privkey-bytes
                             (poll-opts {:since-seq since-mseq :since-broadcast-seq since-bseq :timeout-ms 1500})
                             (fn [poll-res]
                               (when (and (not @on-close-fired?) p2p-peers-atom
                                          (= my-gen (get-in @p2p-peers-atom [peer-pk :generation])))
                                 (let [{:keys [since-mseq since-bseq consec-errs]} @poll-st
                                       b (ln-shared/ingest-p2p-https-poll-batch!
                                          state-atom poll-res active-url privkey-bytes emit-event!
                                          ln-shared/send-routed-envelopes! p2p-peers-atom ingress-peers-atom
                                          since-mseq since-bseq fressian/hex->bytes
                                          #(when state-file (try (save-light-state-async! state-file @state-atom) (catch :default _ nil)))
                                          (:env2-ctx dial-info))
                                       {:keys [delay-ms consecutive-errors]}
                                       (relay/compute-relay-poll-delay-ms
                                        {:poll-res poll-res :consecutive-errors consec-errs :base-delay-ms 250 :max-delay-ms 30000})]
                                   (swap! poll-st assoc
                                          :since-mseq (:since-mseq b)
                                          :since-bseq (:since-bseq b)
                                          :consec-errs consecutive-errors
                                          :timer (js/setTimeout poll-loop! delay-ms)))))))))]
                  (swap! poll-st assoc :timer (js/setTimeout poll-loop! 100))
                  (on-result true)))]
          (poll-relay-envelopes!
           initial-url local-pub privkey-bytes (poll-opts {:since-seq 0 :timeout-ms 0})
           (fn [probe-res]
             (if (ln-shared/p2p-https-probe-ok? probe-res)
               (start-https! initial-url)
               (if-let [loopback-fb (ln-shared/p2p-https-loopback-fallback-url initial-url (:host cand))]
                 (poll-relay-envelopes!
                  loopback-fb local-pub privkey-bytes (poll-opts {:since-seq 0 :timeout-ms 0})
                  (fn [fb-res] (if (ln-shared/p2p-https-probe-ok? fb-res) (start-https! loopback-fb) (on-result false))))
                 (on-result false)))))))
      :dial-datachannel-leg!
      (fn [cand {:keys [peer-pk sid proxy-url]} on-result]
        (let [transport (or (:transport cand) :tcp)
              client-node (api/create-node {:port 0 :setup "active"})
              assigned-gen (rt-adapter/make-io-cell nil)
              on-close-fired? (rt-adapter/make-io-cell false)
              dc-st (rt-adapter/make-io-cell {:channel-id nil :settled? false :timer nil})
              claim-settle! #(kernel-exec/swap-transition!
                              dc-st (fn [s] (if (:settled? s) [s false] [(assoc s :settled? true) true])))
              clear-t! #(when-let [t (:timer @dc-st)] (js/clearTimeout t) (swap! dc-st assoc :timer nil))
              settle! (fn [ok?]
                        (when (claim-settle!)
                          (clear-t!)
                          (when-not ok? (try (api/close! client-node) (catch :default _ nil)))
                          (on-result ok?)))
              {:keys [peer-send! on-close-fn peer-close! on-message remote-sdp]}
              (ln-shared/make-p2p-dc-peer-handlers
               {:state-atom state-atom :p2p-peers-atom p2p-peers-atom :ingress-peers-atom ingress-peers-atom
                :peer-pk peer-pk :sid sid :privkey-bytes privkey-bytes :emit-event! emit-event!
                :send-routed-envelopes! ln-shared/send-routed-envelopes! :state-file state-file :save-state-async! save-light-state-async!
                :cand cand :dial-info dial-info :normalize-fingerprint boot-codec/normalize-fingerprint :proxy-url proxy-url
                :client-node client-node :get-channel-id #(:channel-id @dc-st)
                :assigned-gen assigned-gen :on-close-fired? on-close-fired?
                :bytes-pred #(instance? js/Uint8Array %) :api-send! api/send! :api-close! api/close!})
              on-opened! (fn [evt]
                           (swap! dc-st assoc :channel-id (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0))
                           (when (claim-settle!)
                             (clear-t!)
                             (ln-shared/register-p2p-peer-and-bind!
                              state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                              peer-send! peer-close! {:transport (name transport) :env2-ctx (:env2-ctx dial-info)}
                              assigned-gen hub-msg/build-p2p-link-bind-envelope state-file save-light-state-async!)
                             (on-result true)))
              callbacks {:on-open on-opened!
                         :on-data-channel on-opened!
                         :on-message on-message
                         :on-close (fn [ev] (if (:settled? @dc-st) (on-close-fn ev) (settle! false)))}]
          (swap! dc-st assoc :timer (js/setTimeout #(settle! false) 3000))
          (try
            (api/set-callbacks! client-node callbacks)
            (if (or (= transport :tcp) (= transport :connect))
              (api/start-tcp! client-node remote-sdp callbacks)
              (api/start! client-node remote-sdp callbacks))
            (catch :default _ (settle! false)))))})))

(defn- node-send-routed-envelopes-async!
  [envs conn p2p-peers-atom ingress-peers-atom state-atom privkey-bytes cb]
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
    (cb (ln-shared/send-routed-envelopes! envs (:send-fn conn) p2p-peers-atom ingress-peers-atom state-atom privkey-bytes))))

(def start-ingress-tcp-listener!
  "Starts a passive RFC 4571 DTLS-over-TCP & UDP DataChannel ingress listener on Node.js,
   delegating peer connection and listener lifecycle to `ln-shared`."
  (fn [identity opts]
    (let [tcp-port (int (or (:ingress-tcp-port opts) 0))
          udp-port (int (or (:p2p-udp-port opts) tcp-port 0))]
      (when (or (pos? tcp-port) (pos? udp-port))
        (let [{:keys [state-atom]} opts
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
                :admit-bounded-peer! ln-shared/put-peer-entry!
                :verify-p2p-link-bind hub-msg/verify-p2p-link-bind
                :node-transport-ip ln-shared/node-transport-ip
                :execute-cache-effects! run-cache-effects-node!
                :fetch-keybox-bundle! (fn [eff id sa sf eo rurl] (fetch-keybox-bundle-node! eff id sa sf eo rurl))
                :save-state-async! save-light-state-async!
                :dial-p2p-peer! dial-p2p-peer!
                :send-routed-envelopes! ln-shared/send-routed-envelopes!
                :send-routed-envelopes-async! node-send-routed-envelopes-async!
                :connection-live? ln-shared/connection-live?})]
          (ln-shared/start-p2p-ingress-listeners!
           identity opts tcp-port udp-port ingress-peers-atom peer-ice-pwds on-conn-fn
           {:listen-tcp! api/listen-tcp!
            :listen-udp! api/listen!
            :on-udp-error! (fn [e]
                             (when state-atom
                               (ln-shared/record-conn-diagnostic! state-atom :udp-listen-failed {:port udp-port :error (or (ex-message e) (str e))})))
            :close! api/close!}))))))

(def probe-stun-srflx!
  "Asynchronously probes Bitecho bootstrap STUN servers (`[{:host :port}]`) with an RFC 5389
   Binding Request via `ln-shared/probe-stun-srflx!`."
  (fn [stun-servers opts cb]
    (let [state-atom (:state-atom opts)]
      (ln-shared/probe-stun-srflx!
       stun-servers opts
       {:probe-one!
        (fn [{:keys [host port]} timeout-ms on-one]
          (let [tx-buf (.randomBytes node-crypto 12)
                tx-u8 (node-buf->u8 tx-buf)
                req-u8 (stun-proto/encode-binding-request tx-u8)
                req-buf (.from js/Buffer (.-buffer req-u8) (.-byteOffset req-u8) (.-byteLength req-u8))
                sock (.createSocket node-dgram #js {:type "udp4"})
                stun-st (rt-adapter/make-io-cell {:done? false :timer-id nil})
                finish! (fn [res]
                          (when (kernel-exec/swap-transition!
                                 stun-st #(if (:done? %) [% false] [(assoc % :done? true) true]))
                            (when-let [t (:timer-id @stun-st)] (js/clearTimeout t))
                            (try (.close sock) (catch :default _ nil))
                            (on-one (if (:ok? res)
                                      (assoc res :server {:host host :port port})
                                      res))))]
            (.on sock "message"
                 (fn [msg _rinfo]
                   (let [dec-res (stun-proto/decode-binding-response (node-buf->u8 msg) tx-u8)]
                     (when (:ok? dec-res) (finish! dec-res)))))
            (.on sock "error" (fn [_] (finish! {:ok? false :error :stun-socket-error})))
            (swap! stun-st assoc :timer-id (js/setTimeout #(finish! {:ok? false :error :stun-timeout}) timeout-ms))
            (try (.send sock req-buf (int port) (str host))
                 (catch :default _ (finish! {:ok? false :error :stun-send-error})))))
        :on-all-failed!
        (fn [n]
          (when state-atom
            (ln-shared/record-conn-diagnostic! state-atom :stun-gather-failed {:servers n})))}
       cb))))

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
                                        avail (* (schema/long0 (gobj/get st "bavail"))
                                                 (schema/long0 (gobj/get st "bsize")))]
                                    (if (>= avail req-bytes)
                                      {:ok? true :free-bytes avail}
                                      {:ok? false :error :vcs-enospc :free-bytes avail :required-bytes req-bytes}))
                                  {:ok? true}))
                              (catch :default _ {:ok? true})))}))})

(def ^:private enrich-artifact-cmd-map
  (fn [verb cmd-map]
    (cli/enrich-artifact-cmd-map verb cmd-map nil node-artifact-io)))

(def maybe-write-artifact-out-file!
  "Delegates verified `--out` atomic file writing to `cli/maybe-write-artifact-out-file!`."
  (fn [verb cmd-map resp state-atom]
    (cli/maybe-write-artifact-out-file! verb cmd-map resp state-atom node-artifact-io)))

(def ^:private post-artifact-to-relay!
  "Uploads raw binary blob bytes and pointer to `raw-relay-url` via `ln-shared/post-artifact-to-relay!`."
  (fn [raw-relay-url verb resp cb]
    (ln-shared/post-artifact-to-relay!
     raw-relay-url verb resp
     {:require-resp-ok? true
      :require-blob-on-put? true
      :kp-sign-fn kp/sign
      :kp-pk-fn kp/public-key
      :send-http-rpc! node-http-rpc-sender!
      :missing-relay-res (fn [raw r]
                           {:ok? false :error "artifact-blob-upload-failed" :status nil
                            :detail "missing-relay-url" :relay-url raw :cid (or (get r "cid") (:cid r))})
      :format-rpc-error (fn [base-url rpc-res r]
                          (let [eff-rpc-err (or (:rpc-error rpc-res) (:error rpc-res) :payment-required)]
                            {:ok? false :error "artifact-storage-rpc-failed" :status (or (:status rpc-res) 402)
                             :detail (name eff-rpc-err) :rpc_error (name eff-rpc-err)
                             :relay-url base-url :cid (or (get r "cid") (:cid r))}))
      :legacy-upload!
      (fn [ctx on-done]
        (ln-shared/legacy-http-upload-artifact!
         (assoc ctx
                :resp-cid (or (get resp "cid") (:cid resp))
                :max-retries 2
                :parse-json #(js->clj (js/JSON.parse %))
                :schedule! (fn [ms f] (js/setTimeout f ms))
                :post-http! (fn [url body content-type timeout-ms extra-hdrs done]
                              (http-post-bytes-detailed!
                               url body (merge {"Content-Type" content-type} extra-hdrs) timeout-ms done)))
         on-done))}
     (fn [res] (when cb (cb res))))))

(defn- upload-blob-with-retry!
  ([base-url raw-buf content-type expected-cid max-retries on-done]
   (upload-blob-with-retry! base-url raw-buf content-type expected-cid max-retries nil nil on-done))
  ([base-url raw-buf content-type expected-cid max-retries signer owner-pk on-done]
   (ln-shared/upload-blob-with-retry!
    {:base-url base-url :raw-bytes raw-buf :content-type content-type
     :expected-cid expected-cid :max-retries max-retries :signer signer :owner-pk owner-pk
     :post-blob! (fn [url raw hdrs cb] (http-post-bytes-detailed! url raw hdrs 30000 cb))
     :parse-json #(js->clj (js/JSON.parse %))
     :schedule! (fn [ms f] (js/setTimeout f ms))}
    on-done)))

(defn run-bounded-workers!
  "BIP-048 §5.2: Runs `total-count` indexed async tasks with bounded concurrency `max-conc`.
   `start-item!` receives `(idx on-ok! on-fail! cancelled?)`; invokes `on-all-done!` once all complete.
   Guarantees once-only settlement per item, `max-conc >= 1` clamping, and clean cancellation if `start-item!` throws synchronously."
  [total-count max-conc start-item! on-all-done!]
  (if (<= total-count 0)
    (on-all-done!)
    (let [eff-conc (max 1 (schema/long0 max-conc 1))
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
  "BIP-044 / BIP-017a Node.js light-node handler for `artifact-put-chunked`
   via `ln-shared/handle-artifact-put-chunked!`."
  [cmd-map state-atom identity relay-url on-done]
  (ln-shared/handle-artifact-put-chunked!
   cmd-map state-atom identity relay-url
   {:send-http-rpc! node-http-rpc-sender!
    :resolve-pointer-seq chunk-const/resolve-chunked-pointer-seq
    :compact-bytes crypto/compact-u8
    :schedule-retry! (fn [ms f] (js/setTimeout f ms))
    :utf8->bytes #(.from js/Buffer % "utf8")
    :basename #(.basename node-path %)
    :format-plan-diags clj->js
    :include-diagnostics? true
    :distinguish-ptr-reject? true
    :file-info (fn [p]
                 (if (.existsSync node-fs p)
                   {:exists? true :total-bytes (long (.-size (.statSync node-fs p))) :basename (.basename node-path p)}
                   {:exists? false}))
    :upload-legacy-blob! (fn [base-url raw-buf ct cid max-r owner-pk cb]
                           (upload-blob-with-retry! base-url raw-buf ct cid max-r (:privkey-bytes identity) owner-pk cb))
    :post-legacy-pointer! (fn [base-url ptr on-ptr-done!]
                            (http-post-bytes-detailed!
                             (str base-url "/artifact/v1/pointer") (pr-str ptr) {"Content-Type" "application/edn"} 15000
                             (fn [{:keys [status body error]}]
                               (if (= 200 status)
                                 (on-ptr-done! {:ok? true})
                                 (on-ptr-done! {:ok? false :status status :detail (or error (str "http-" status ":" body))})))))
    :upload-chunks!
    (fn [{:keys [file-path slices max-conc upload-one!]} on-chunks-done!]
      (let [fd (.openSync node-fs file-path "r")
            close-fd! #(try (.closeSync node-fs fd) (catch :default _ nil))
            total-hasher (.createHash node-crypto "sha256")
            chunk-metas (try
                          (mapv (fn [{:keys [index offset size]}]
                                  (let [buf (.alloc js/Buffer size)
                                        nread (.readSync node-fs fd buf 0 size offset)]
                                    (when (not= nread size) (throw (js/Error. (str "short-read-at-chunk-" index))))
                                    (.update total-hasher buf)
                                    {:index index :offset offset :size size
                                     :cid (.digest (.update (.createHash node-crypto "sha256") buf) "hex")}))
                                slices)
                          (catch :default e (close-fd!) {:read-error (.-message e)}))]
        (if (and (map? chunk-metas) (:read-error chunk-metas))
          (on-chunks-done! {:ok? false :error "file-read-failed" :detail (:read-error chunk-metas)})
          (let [total-sha256 (.digest total-hasher "hex")]
            (run-bounded-workers!
             (count chunk-metas) max-conc
             (fn [idx on-ok! on-fail! cancelled?]
               (let [{:keys [offset size cid]} (nth chunk-metas idx)
                     buf (.alloc js/Buffer size)
                     nread (.readSync node-fs fd buf 0 size offset)]
                 (if (not= nread size)
                   (on-fail! #(do (close-fd!) (on-chunks-done! {:ok? false :error "file-read-failed" :detail (str "short-read-chunk-" idx)})))
                   (upload-one! buf "application/octet-stream" cid
                                (fn [cres]
                                  (when-not (cancelled?)
                                    (if (:ok? cres)
                                      (on-ok!)
                                      (on-fail! #(do (close-fd!)
                                                     (on-chunks-done! {:ok? false :error "chunk-upload-failed" :detail (:error cres)
                                                                       :extra {"chunk_index" idx "chunk_cid" cid}}))))))))))
             (fn []
               (close-fd!)
               (on-chunks-done! {:ok? true :total-sha256 total-sha256
                                 :chunks (mapv (fn [{:keys [index cid size]}] {"index" index "cid" cid "size" size}) chunk-metas)})))))))}
   on-done))

(defn- handle-node-artifact-get-chunked!
  "BIP-044 / BIP-017a Node.js light-node handler for `artifact-get-chunked`
   via `ln-shared/handle-artifact-get-chunked!`."
  [cmd-map state-atom identity relay-url on-done]
  (let [id-pk (or (:pubkey-hex identity) (:pubkey identity))
        id-sk (or (:privkey-bytes identity) (:key-provider identity))
        http-get! (fn [url path sub timeout-ms cb]
                    (node-http-get-bytes-signed!
                     state-atom url nil timeout-ms nil {:pk id-pk :sk id-sk :method "GET" :path path :subnet sub} cb))]
    (ln-shared/handle-artifact-get-chunked!
     cmd-map state-atom identity relay-url
     {:send-http-rpc! node-http-rpc-sender!
      :url-encode js/encodeURIComponent
      :http-get! http-get!
      :bytes->utf8 #(.toString (.from js/Buffer %) "utf8")
      :parse-json-bytes #(js->clj (js/JSON.parse (.toString (.from js/Buffer %) "utf8")))
      :fetch-and-assemble!
      (fn [{:keys [chunks expected-sha max-conc out-file fetch-blob!]} on-assembled!]
        (let [total-chunks (count chunks)
              results-arr (js/Array. total-chunks)
              finish! (fn []
                        (let [hasher (.createHash node-crypto "sha256")
                              tmp-out (when out-file (str out-file ".tmp." (.now js/Date)))
                              fd-box #js {:fd nil}
                              cleanup! (fn [del?]
                                         (when-let [fd (.-fd fd-box)]
                                           (try (.closeSync node-fs fd) (catch :default _ nil))
                                           (set! (.-fd fd-box) nil))
                                         (when (and del? tmp-out) (try (.unlinkSync node-fs tmp-out) (catch :default _ nil))))]
                          (try
                            (when tmp-out (set! (.-fd fd-box) (.openSync node-fs tmp-out "w")))
                            (dotimes [i total-chunks]
                              (let [buf (aget results-arr i)]
                                (.update hasher buf)
                                (when-let [fd (.-fd fd-box)] (.writeSync node-fs fd buf))))
                            (cleanup! false)
                            (let [got-sha (.digest hasher "hex")]
                              (if (not= got-sha expected-sha)
                                (do (cleanup! true) (on-assembled! {:ok? false :error "total-sha256-mismatch" :detail (str got-sha "!=" expected-sha)}))
                                (do (when tmp-out (.renameSync node-fs tmp-out out-file)) (on-assembled! {:ok? true :got-sha got-sha}))))
                            (catch :default e
                              (cleanup! true)
                              (on-assembled! {:ok? false :error "assemble-failed" :detail (.-message e)})))))]
          (letfn [(fetch-one! [idx attempt on-ok! on-fail! cancelled?]
                    (let [ch (nth chunks idx)
                          cid (get ch "cid")
                          exp-sz (long (get ch "size"))]
                      (fetch-blob!
                       cid
                       (fn [{:keys [ok? status bytes error]}]
                         (let [got-cid (when (and ok? bytes)
                                         (.digest (.update (.createHash node-crypto "sha256") bytes) "hex"))
                               valid? (and ok? bytes (= (.-length bytes) exp-sz) (= got-cid cid))]
                           (cond
                             (cancelled?) (on-ok!)
                             valid? (do (aset results-arr idx bytes) (on-ok!))
                             (and (not (contains? #{401 402 403} status))
                                  (< attempt chunk-const/default-max-retries-per-chunk))
                             (js/setTimeout #(fetch-one! idx (inc attempt) on-ok! on-fail! cancelled?) (* 250 (inc attempt)))
                             :else (on-fail! #(on-assembled! {:ok? false :error "chunk-fetch-failed"
                                                              :detail (or error (str "http-" status "-cid-" got-cid))
                                                              :extra {"chunk_index" idx "chunk_cid" cid "status" status}}))))))))]
            (run-bounded-workers! total-chunks max-conc #(fetch-one! %1 0 %2 %3 %4) finish!))))}
     on-done)))

(defn read-node-regular-nofollow-bounded
  "TOCTOU-hardened O_NOFOLLOW + fstatSync + bounded-read regular file reader for Node VCS IO (Axiom M2 + Carried L1).
   When O_NOFOLLOW is unavailable (0, e.g. Windows) or `:force-zero-nofollow?` is set, verifies via `lstatSync`
   before open and validates `(dev, ino)` continuity on `fstatSync` fail-closed."
  ([file-path rel-or-label max-bytes too-large-err not-reg-err]
   (read-node-regular-nofollow-bounded file-path rel-or-label max-bytes too-large-err not-reg-err nil))
  ([file-path rel-or-label max-bytes too-large-err not-reg-err opts]
   (let [p (str file-path)
         lbl (str rel-or-label)
         max-b (long max-bytes)
         cap (inc max-b)
         err! (fn [k & [extra]] {:ok? false :error k :detail (merge {:path lbl} extra)})
         c (.-constants node-fs)
         o-nf (if (:force-zero-nofollow? opts) 0 (or (when c (.-O_NOFOLLOW c)) 0))
         flags (bit-or (or (when c (.-O_RDONLY c)) 0) o-nf)
         pre (if (pos? o-nf)
               {:ok? true}
               (try
                 (let [lst (.lstatSync ^js node-fs p)]
                   (cond (.isSymbolicLink lst) (err! :vcs-symlink-not-supported)
                         (not (.isFile lst)) (err! not-reg-err)
                         :else {:ok? true :pre-lst lst}))
                 (catch :default e (err! not-reg-err {:message (schema/err-msg e)}))))
         opened (if-not (:ok? pre)
                  pre
                  (try {:ok? true :fd (.openSync ^js node-fs p flags) :pre-lst (:pre-lst pre)}
                       (catch :default e
                         (if (= "ELOOP" (.-code e))
                           (err! :vcs-symlink-not-supported)
                           (err! not-reg-err {:message (schema/err-msg e)})))))]
     (if-not (:ok? opened)
       opened
       (let [{:keys [fd pre-lst]} opened
             Buf (.-Buffer js/globalThis)]
         (try
           (let [fst (.fstatSync ^js node-fs fd)]
             (cond
               (not (.isFile fst)) (err! not-reg-err)
               (and pre-lst (or (not= (.-dev fst) (.-dev pre-lst)) (not= (.-ino fst) (.-ino pre-lst))))
               (err! :vcs-symlink-not-supported {:reason "inode-changed"})
               (> (long (.-size fst)) max-b) (err! too-large-err {:bytes (long (.-size fst)) :max-bytes max-b})
               :else
               (let [chunk (.alloc Buf (int (min 65536 cap)))]
                 (loop [acc [] total 0]
                   (let [rem (- cap total)]
                     (if (<= rem 0)
                       (err! too-large-err {:bytes total :max-bytes max-b})
                       (let [n (.readSync ^js node-fs fd chunk 0 (int (min 65536 rem)) nil)]
                         (if (<= n 0)
                           (let [buf (.concat Buf (into-array acc) total)]
                             {:ok? true :buf buf :bytes (crypto/compact-u8 buf) :size total
                              :mode (if (pos? (bit-and (.-mode fst) 0111)) "100755" "100644")})
                           (let [nt (+ total n)]
                             (if (> nt max-b)
                               (err! too-large-err {:bytes nt :max-bytes max-b})
                               (recur (conj acc (.from Buf (.subarray chunk 0 n))) nt)))))))))))
           (catch :default e (err! not-reg-err {:message (schema/err-msg e)}))
           (finally (ln-shared/try-nil #(.closeSync ^js node-fs fd)))))))))

(defn fetch-remote-pointer-seq-async!
  "FOLLOWUP-ARTIFACT-PUT-STALE-SEQ-SYNC r1 (Node.js): Delegates to `ln-shared/fetch-remote-pointer-seq!`."
  [state-atom identity rurl sub-id ptr-path cb]
  (ln-shared/fetch-remote-pointer-seq!
   state-atom identity rurl sub-id ptr-path
   {:send-http-rpc! node-http-rpc-sender!
    :url-encode js/encodeURIComponent
    :parse-json parse-json-safe
    :http-get-pointer!
    (fn [url {:keys [pk sk subnet]} done]
      (node-http-get-bytes-signed!
       state-atom url nil 5000 nil
       (when (and pk sk) {:pk pk :sk sk :method "GET" :path "/artifact/v1/pointer" :subnet subnet})
       (fn [res]
         (done (if (and (:ok? res) (:bytes res))
                 {:status (or (:status res) 200)
                  :body (.toString (.from (.-Buffer js/globalThis) (:bytes res)) "utf8")}
                 {:status (:status res) :error (or (:error res) "http-get-failed")})))))}
   cb))

(defn- make-node-vcs-io
  [state-file state-atom identity]
  (let [state-dir (when (schema/non-blank-str? (str state-file)) (.dirname node-path (str state-file)))
        rpc-pk (or (:pubkey-hex identity) (:pubkey identity))
        rpc-sk (:privkey-bytes identity)
        fetch-remote!
        (fn [urls cid sub-id max-bytes cb]
          (let [norm-cid (str/lower-case (str/trim (str cid)))
                max-b (when (some? max-bytes) (long max-bytes))
                blob-io {:send-http-rpc! node-http-rpc-sender! :url-encode js/encodeURIComponent :compact-bytes crypto/compact-u8
                         :legacy-get-blob! (fn [url {:keys [pk sk blob-path subnet max-bytes]} done]
                                             (node-http-get-bytes-signed!
                                              state-atom url nil 15000 (when max-bytes {:max-bytes max-bytes})
                                              (when (and pk sk) {:pk pk :sk sk :method "GET" :path blob-path :subnet subnet}) done))}]
            (letfn [(try-url [rem]
                      (if (empty? rem)
                        (cb {:ok? false :error-kw :vcs-missing-blob :detail {:cid norm-cid}})
                        (ln-shared/fetch-and-hydrate-artifact-blob!
                         nil state-atom (first rem) norm-cid
                         (cond-> {:identity identity :pubkey-hex rpc-pk :privkey-bytes rpc-sk :subnet sub-id}
                           max-b (assoc :max-bytes max-b))
                         blob-io
                         (fn [res]
                           (cond
                             (:ok? res) (cb {:ok? true :bytes (:bytes res)})
                             (or (= :vcs-checkout-too-large (:error-kw res)) (= "response-too-large" (:error res)))
                             (cb {:ok? false :error-kw :vcs-checkout-too-large
                                  :detail {:cid norm-cid :bytes (or (:bytes res) (:total-bytes res) (:received-bytes res)) :max-bytes max-b}})
                             (= "blob-cid-mismatch" (:error res))
                             (cb {:ok? false :error-kw :vcs-blob-hash-mismatch :detail {:cid norm-cid :actual (:actual-cid res)}})
                             :else (try-url (rest rem)))))))]
              (try-url (vec (distinct (keep relay/normalize-relay-base-url urls)))))))]
    {:read-cache-blob! #(if-let [r (when state-file (hydrate-cache-blob! state-file @state-atom % {:sync? true}))]
                          (if (:hit? r) {:ok? true :bytes (:bytes r)} {:ok? false})
                          {:ok? false})
     :write-cache-blob! #(when state-dir (write-cache-blob! state-dir %1 %2))
     :fetch-remote-blob! #(fetch-remote! %1 %2 %3 nil %4)
     :fetch-remote-blob-bounded! fetch-remote!
     :put-remote-artifact! (fn [rurl blob ptr sub-id id-map st-snap cb]
                             (post-artifact-to-relay!
                              rurl "artifact-put"
                              {"ok" true "blob" blob "pointer" ptr "subnet_id" sub-id :blob-auth-identity id-map
                               :storage-rpc-state-snapshot (select-keys st-snap ln-shared/env2-snapshot-keys)}
                              cb))
     :fetch-remote-pointer-seq! #(fetch-remote-pointer-seq-async! state-atom identity %1 %2 %3 %4)
     :walk-import-dir!
     (fn [in-dir limits]
       (let [sep (.-sep node-path)]
         (light-rt/walk-vcs-import-dir!
          in-dir limits
          {:init-root (fn [root-str]
                        (let [rs (when (.existsSync node-fs root-str) (.lstatSync node-fs root-str))]
                          (if (or (nil? rs) (.isSymbolicLink rs) (not (.isDirectory rs)))
                            {:ok? false}
                            (let [ar (.resolve node-path root-str)] {:ok? true :abs-root ar :real-root (.realpathSync node-fs ar)}))))
           :real-path #(.realpathSync node-fs %)
           :within-root? #(or (= %1 %2) (str/starts-with? %1 (if (str/ends-with? %2 sep) %2 (str %2 sep))))
           :list-children (fn [d] (mapv (fn [nm] {:name nm :path (.join node-path d nm)}) (.readdirSync node-fs d)))
           :rel-path #(.replace (.relative node-path %1 %2) (js/RegExp. "\\\\" "g") "/")
           :stat-child #(let [st (.lstatSync node-fs %)] {:symlink? (.isSymbolicLink st) :dir? (.isDirectory st) :file? (.isFile st)})
           :read-regular #(read-node-regular-nofollow-bounded %1 %2 %3 :vcs-file-too-large :vcs-invalid-source-dir)})))
     :read-patch-file!
     (fn [patch-file max-bytes]
       (try
         (let [p (str patch-file) st (when (.existsSync node-fs p) (.lstatSync node-fs p))]
           (if (or (nil? st) (.isSymbolicLink st) (not (.isFile st)))
             {:ok? false :error (if (and st (.isSymbolicLink st)) :vcs-symlink-not-supported :vcs-patch-read-failed) :detail {:patch-file p}}
             (let [rd (read-node-regular-nofollow-bounded p p max-bytes :vcs-patch-too-large :vcs-patch-read-failed)]
               (if (:ok? rd) {:ok? true :diff (.toString ^js (:buf rd) "utf8")} rd))))
         (catch :default e {:ok? false :error :vcs-patch-read-failed :detail {:message (schema/err-msg e)}})))}))

(defn handle-node-vcs!
  "BIP-052 Phase A Node.js light-node handler for `vcs` (`fetch`, `import`, `apply`, `checkout`, `export-git`)."
  [cmd-map state-atom identity state-file relay-url on-done]
  (light-rt/execute-vcs-async!
   cmd-map state-atom identity state-file relay-url
   (make-node-vcs-io state-file state-atom identity)
   on-done))

(defn- make-node-artifact-io-callbacks
  [get-identity-fn]
  {:handle-faucet-claim! handle-node-faucet-claim!
   :handle-statusz! handle-node-statusz!
   :handle-artifact-put-chunked! handle-node-artifact-put-chunked!
   :handle-artifact-get-chunked! handle-node-artifact-get-chunked!
   :handle-vcs! handle-node-vcs!
   :hydrate-state-for-read! (fn [sf sa verb m urls on-done]
                              (if (and (= verb "artifact-get") (seq urls))
                                (let [ident (get-identity-fn)]
                                  (hydrate-artifact-get-async!
                                   sf sa m (first urls)
                                   (merge {:state-atom sa :identity ident}
                                          (select-keys ident [:pubkey-hex :privkey-bytes]))
                                   on-done))
                                (on-done (maybe-hydrate-state-for-read! sf @sa verb m {:state-atom sa}))))
   :hydrate-pointer-readthrough! (fn [sa verb m urls on-done]
                                   (if-let [rurl (first urls)]
                                     (hydrate-pointer-readthrough-async! sa verb m rurl {:identity (get-identity-fn)} (fn [_] (on-done @sa)))
                                     (on-done @sa)))
   :post-artifact! (fn [rurl verb intent on-done]
                     (post-artifact-to-relay!
                      rurl verb
                      (if (contains? #{"storage-put" "artifact-put"} verb)
                        (assoc intent "ok" true)
                        intent)
                      on-done))
   :post-artifact-fire-and-forget! (fn [rurl verb resp]
                                     (post-artifact-to-relay! rurl verb resp (fn [_] nil)))
   :execute-cache-effects! run-cache-effects-node!
   :maybe-write-artifact-out-file! maybe-write-artifact-out-file!
   :execute-planned-effects! (fn [sa verb m res rurl on-done]
                               (execute-planned-effects-async! sa verb m res rurl nil on-done))})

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
     (merge
      (make-node-artifact-io-callbacks #(:identity ctx))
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
       :fetch-keybox-bundle! fetch-keybox-bundle-node!
       :dial-p2p-peer! dial-p2p-peer!
       :maybe-wait-open! (fn [resp sid wms sa copts rurl em done-cb]
                           (ln-shared/maybe-wait-open!
                            resp sid wms sa copts rurl em done-cb
                            {:delay! (fn [ms f] (js/setTimeout f ms))
                             :poll-relay! (fn [u pk sk] (poll-relay-envelopes! u pk sk nil nil))}))
       :connection-live? ln-shared/connection-live?
       :send-routed-envelopes! ln-shared/send-routed-envelopes!
       :send-routed-envelopes-async! node-send-routed-envelopes-async!
       :send-all-envelopes! ln-shared/send-all-envelopes!
       :send-all-envelopes-async! (fn [conn envs cb]
                                    (let [sfn (:send-fn conn)]
                                      (cond
                                        (or (nil? sfn) (empty? envs))
                                        (cb (boolean (ln-shared/send-all-envelopes! sfn envs)))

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
                                        (cb (boolean (ln-shared/send-all-envelopes! sfn envs))))))
       :reconnect-cps! (fn [rfn on-done] (rfn on-done))
       :connect-validators! connect-validators!
       :apply-conn-event! apply-conn-event!
       :sync-conn-diagnostics! sync-conn-diagnostics!
       :save-state-async! save-light-state-async!
       :mirror-to-relay! (fn [rurl catom sa envs on-done]
                           (ln-shared/mirror-envelopes-to-relay!
                            rurl catom sa envs submit-relay-envelope! on-done true))}))))

(defn- handle-ctl-wait!
  "Non-blocking wait handler for control server /ctl endpoint via `ln-shared/run-ctl-wait-async!`."
  [cmd-map ctx cb]
  (ln-shared/run-ctl-wait-async!
   cmd-map (:state-atom ctx)
   {:exec-cmd! #(handle-serve-line! %1 ctx %2)
    :schedule-next! (fn [ms f] (js/setTimeout f ms))}
   cb))

(def start-control-server!
  "Starts loopback-only (127.0.0.1) control HTTP server on control-port (default 5020 or ephemeral).
   Writes <state-dir>/control.json with 0600 permissions including canonical `events_out` (BIP-020 Catch 4)."
  (fn [state-dir ctx conn-opts]
    (let [req-port (int (or (:control-port conn-opts) 5020))
          raw-events-out (or (:events-out conn-opts) (:events-out ctx))
          canon-events-out (when (schema/non-blank-str? raw-events-out)
                             (.resolve node-path raw-events-out))
          _ (when-let [st-atom (:state-atom ctx)]
              (swap! st-atom assoc :events-out canon-events-out))
          token (.toString (.randomBytes node-crypto 32) "hex")
          pid (.-pid js/process)
          ctrl-file (.join node-path state-dir "control.json")
          record-ctl-sock-err! (fn [err]
                                 (when-let [st-atom (:state-atom ctx)]
                                   (inc-diag! st-atom :ctl-socket-error))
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
                      (let [v (ln-shared/validate-ctl-http-request
                               {:method (.-method req)
                                :path (.-pathname (js/URL. (str "http://127.0.0.1" (.-url req))))
                                :auth-hdr (aget (.-headers req) "authorization")
                                :expected-token token})]
                        (if-not (:ok? v)
                          (safe-send-json! res (:status v) (:body v))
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
                                           (contains? #{"wait" "wait-event"} cmd-name) (handle-ctl-wait! cmd-map ctx done-fn)
                                           (= "plugin" cmd-name) (handle-ctl-plugin-node! cmd-map ctx done-fn)
                                           (= "service" cmd-name) (handle-ctl-service-node! cmd-map ctx done-fn)
                                           :else (handle-serve-line! cmd-map ctx done-fn))))))))))
                      (catch :default _
                        (safe-send-json! res 500 {"ok" false "error" "internal-server-error"})))))]
      (try (set! (.-requestTimeout server) 0) (catch :default _ nil))
      (.on server "connection" (fn [sock] (when sock (.on sock "error" record-ctl-sock-err!))))
      (let [write-ctrl-file!
            (fn []
              (let [ctrl-info (ln-shared/build-control-json-info (.-port (.address server)) token pid canon-events-out)]
                (try
                  (node-shell/atomic-write-file! ctrl-file (write-json-str ctrl-info) 0600)
                  (catch :default _ nil))))]
        (.once server "error"
               (fn [err]
                 (let [code (.-code err)
                       st-atom (:state-atom ctx)]
                   (when (and st-atom (= code "EADDRINUSE"))
                     (inc-diag! st-atom :control-port-bind-failed))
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
                  (catch :default _ nil)))})))

(defn- exit-after-stdout-drain!
  "MATRIX-V3-21: Drains buffered non-blocking `process.stdout` pipe output (> 64 KiB)
   before terminating the Node.js CLI process."
  [code]
  (let [stdout (.-stdout js/process)]
    (set! (.-exitCode js/process) code)
    (if (and stdout (fn? (.-write stdout)))
      (.write stdout "" (fn [] (.exit js/process code)))
      (.exit js/process code))))

(defn- node-post-ctl-http!
  [port token cmd-map timeout-ms on-res]
  (let [buf (.from js/Buffer (write-json-str cmd-map) "utf8")]
    (node-http-exec!
     {:url (str "http://127.0.0.1:" (int port) "/ctl") :method "POST" :body buf
      :timeout-ms (int (min (long timeout-ms) 2147483647)) :pool :control
      :headers {"Authorization" (str "Bearer " token) "Content-Type" "application/json" "Content-Length" (.-length buf)}
      :on-err! (fn [k v] (if (= :settled k) (on-res v) {:ok? false :error (if (string? (:error v)) (:error v) (schema/err-msg (:error v)))}))
      :on-res! (fn [res _ done! _]
                 (collect-res-buf! res #(done! {:ok? true :status (.-statusCode res) :body (.toString % "utf8")})
                                   #(done! {:ok? false :error (schema/err-msg %)})))})))

(defn- node-read-control-json
  [sd]
  (let [cf (.join node-path sd "control.json")]
    (when (.existsSync node-fs cf)
      (try (parse-json-safe (.readFileSync node-fs cf "utf8"))
           (catch :default _ nil)))))

(def run-ctl!
  "Executes a CLI command against a running light-node daemon via loopback control socket on Node.js."
  (fn [opts]
    (ln-shared/run-ctl!
     opts
     {:emit! (fn [p] (emit-json-line! p))
      :emit-raw! (fn [s] (println s))
      :finish! (fn [_r code] (exit-after-stdout-drain! code))
      :write-utf8! (fn [p s]
                     (try
                       (node-shell/atomic-write-file! p s 0600)
                       {:ok? true}
                       (catch :default e {:ok? false :error (.-message e)})))
      :control-exists? (fn [sd] (.existsSync node-fs (.join node-path sd "control.json")))
      :read-control-json (fn [sd]
                           (try (parse-json-safe (.readFileSync node-fs (.join node-path sd "control.json") "utf8"))
                                (catch :default e {"error" (.-message e)})))
      :read-cmd-file-json (fn [cf]
                            (when (.existsSync node-fs cf)
                              (try (parse-json-safe (.readFileSync node-fs cf "utf8"))
                                   (catch :default _ nil))))
      :build-cmd-map build-one-shot-cmd-map
      :parse-json-or-raw (fn [s] (or (parse-json-safe s) s))
      :http-post-ctl! node-post-ctl-http!})))

(def run-auto-sync-tick!
  "Executes a single non-blocking background chain-state quorum sync tick on Node.js
   delegating shared orchestration to `bitecho.shell.light-node-shared/run-auto-sync-tick!`."
  (fn [state-atom bootstrap identity state-file conn-opts]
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
        :connection-live? ln-shared/connection-live?
        :send-all-envelopes! ln-shared/send-all-envelopes!
        :reconnect-cps! (fn [rfn on-reconn] (rfn on-reconn))
        :apply-conn-event! apply-conn-event!
        :sync-conn-diagnostics! sync-conn-diagnostics!
        :save-state-async! save-light-state-async!}))))

(def ^:private detect-lan-ipv4
  "Finds the first non-internal IPv4 address using node:os networkInterfaces, falling back to 127.0.0.1."
  (fn []
    (try
      (let [ifaces (.networkInterfaces node-os)
            addrs (for [k (js/Object.keys ifaces)
                        entry (aget ifaces k)
                        :when (and (not (.-internal entry))
                                   (= (.-family entry) "IPv4"))]
                    (.-address entry))]
        (or (first addrs) "127.0.0.1"))
      (catch :default _ "127.0.0.1"))))

(declare verify-node-boot-trusted-root!)

(defn- start-light-node-auto-updater!
  "P-UPD-1 / D40.1: Generation-tagged `state-root/reduce-light-update-tick` polling loop
   for Node.js light nodes (`serve` mode) backed by `node-shell/start-node-updater-loop!`."
  ([opts identity events-out stop-all! save-state-fn!]
   (start-light-node-auto-updater! opts identity events-out stop-all! save-state-fn! nil))
  ([opts identity events-out stop-all! save-state-fn! conn-atom]
   (if-not (:auto-update-pointer opts)
     (do (swap! light-runtime-telemetry-atom assoc :auto-update
                {:enabled? false :pointer nil :trusted-authorities-count 0 :last-check-ms nil :last-error nil :disabled-reason "opt-in-flags-not-set"})
         nil)
     (let [pointer-url (:auto-update-pointer opts)
           bundle-path (when (exists? js/__filename) js/__filename)
           current-cid (ln-shared/try-nil #(when (and bundle-path (.existsSync node-fs bundle-path))
                                             (.digest (.update (.createHash node-crypto "sha256") (.readFileSync node-fs bundle-path)) "hex")))
           poll-ms (max 5000 (schema/long0 (:auto-update-interval-ms opts) 60000))
           trusted-auths (if (contains? opts :trusted-deploy-authorities) (:trusted-deploy-authorities opts) config/default-trusted-deploy-authorities)
           policy-path (when (schema/non-blank-str? (:state-dir opts)) (.join node-path (:state-dir opts) "updater-policy.edn"))
           persisted-pol (when (and policy-path (.existsSync node-fs policy-path))
                           (state-root/parse-persisted-updater-policy-str (try (.readFileSync node-fs policy-path "utf8") (catch :default _ "{:unclosed"))))
           upd-diag! (fn [reason extra] (emit-json-line! (merge {"event" "auto-update-diagnose" "reason" reason} extra) events-out))
           _ (swap! light-runtime-telemetry-atom assoc :auto-update
                    {:enabled? true :pointer pointer-url :trusted-authorities-count (count (or trusted-auths []))
                     :last-check-ms (.now js/Date) :last-error nil :disabled-reason nil})
           init-cfg (state-root/build-updater-init-config-from-opts
                     opts (cond-> {:node-id (or (:peer-id identity) "light-node") :artifact-role :light-node
                                   :current-version config/version :current-cid current-cid :pointer-url pointer-url
                                   :trusted-deploy-authorities trusted-auths :proxy-url (light-args/resolve-proxy-url (:proxy opts))
                                   :poll-interval-ms poll-ms :persisted-policy persisted-pol}
                            (not (contains? opts :prefer-manifest-first?)) (assoc :prefer-manifest-first? true)))
           _ (swap! process-runtime-atom assoc :updater
                    {:state (state-root/init-light-updater-state init-cfg)
                     :stage {:bytes nil :path nil :write-promise nil :retry-timer nil}})
           stage-atom (cursor process-runtime-atom [:updater :stage])
           base-io
           {:pointer-url pointer-url :trusted-deploy-authorities trusted-auths
            :read-epoch #(let [ep (get-in @light-runtime-telemetry-atom [:sync :finalized-epoch])] (when (and (integer? ep) (pos? ep)) ep))
            :mesh-connected? #(boolean (and conn-atom (fn? (:send-fn @conn-atom))))
            :fetch-http! #(http-get-bytes! %1 (:proxy-url %2) (:timeout-ms %2) {:range (:range %2) :total-timeout-ms (:timeout-ms %2)} %3)
            :on-pointer-ok! (fn [{:keys [pointer verified-config-pointer?]}]
                              (let [now (.now js/Date)]
                                (swap! light-runtime-telemetry-atom update :auto-update status-core/record-auto-update-check now nil)
                                (when (and (:state-atom opts) verified-config-pointer?)
                                  (ln-shared/apply-config-pointer-env2-override! (:state-atom opts) pointer)
                                  (when-let [rurl (:relay-url opts)]
                                    (ln-shared/maybe-probe-relay-env2-cap!
                                     (:state-atom opts) opts rurl now
                                     #(query-statusz! (:state-atom opts) {:relay-url %1 :relay-only? (boolean (:relay-only? opts))} %2))))))
            :on-pointer-error! (fn [{:keys [reason error-str status error url]}]
                                 (swap! light-runtime-telemetry-atom update :auto-update status-core/record-auto-update-check (.now js/Date) error-str)
                                 (if (= :malformed-pointer-edn reason)
                                   (upd-diag! "malformed-pointer-edn" {"url" url})
                                   (upd-diag! "fetch-pointer-failed" {"status" status "error" error})))
            :on-crl-error! (fn [{:keys [reason url status error]}]
                             (if (= :malformed-crl-edn reason)
                               (upd-diag! "malformed-crl-edn" {"url" url})
                               (upd-diag! "fetch-crl-failed" {"url" url "status" status "error" error})))
            :fetch-mesh-chunks!
            (fn [{:keys [generation cid chunk-size-bytes probe-timeout-ms chunk-timeout-ms total-timeout-ms]} dispatch!]
              (let [cb (or chunk-size-bytes state-root/default-mesh-chunk-size-bytes)
                    cm (or chunk-timeout-ms 5000)
                    send-fn (when conn-atom (:send-fn @conn-atom))]
                (if-not (fn? send-fn)
                  (dispatch! {:type :mesh-fetch-failed :cid cid :reason :mesh-disconnected :generation generation})
                  (let [rid (str "mesh-upd-" generation "-" (subs (str cid) 0 (min 8 (count (str cid)))) "-" (.now js/Date))
                        ms (rt-adapter/make-io-cell {:asm (state-root/init-mesh-chunk-assembly cid cb) :settled? false :ct nil :tt nil})
                        claim! #(kernel-exec/swap-transition! ms (fn [s] (if (:settled? s) [s false] [(assoc s :settled? true) true])))
                        clean! #(do (swap! mesh-chunk-handlers-atom dissoc rid)
                                    (some-> (:ct @ms) js/clearTimeout) (some-> (:tt @ms) js/clearTimeout)
                                    (swap! ms assoc :ct nil :tt nil))
                        fail! #(when (claim!) (clean!) (dispatch! {:type :mesh-fetch-failed :cid cid :reason % :generation generation}))
                        send-c! (fn send-c! [off len tmo ret?]
                                  (some-> (:ct @ms) js/clearTimeout)
                                  (swap! ms assoc :ct (js/setTimeout #(if (and (not (:settled? @ms)) (not ret?)) (send-c! off len cm true) (fail! :mesh-chunk-timeout)) tmo))
                                  (try
                                    (let [w (wrap-v2-detailed-or-diag! (state-root/build-mesh-chunk-request cid off len rid)
                                                                       (or (:pubkey-hex identity) (:pubkey identity))
                                                                       (:privkey-bytes identity) (:state-atom opts) identity opts)]
                                      (if (:ok? w) (send-fn (:envelope w)) (fail! (or (:error w) :env2-sign-failed))))
                                    (catch :default _ (fail! :mesh-send-failed))))]
                    (swap! mesh-chunk-handlers-atom assoc rid
                           (fn [res]
                             (when (and (not (:settled? @ms)) (= rid (:req-id res)))
                               (let [step (state-root/reduce-mesh-chunk-response (:asm @ms) res)]
                                 (kernel-exec/exec-effects! (:effects step) nil {:on-diagnose! emit-stderr-diagnose!})
                                 (cond
                                   (not (:ok? step)) (fail! (or (:error step) :mesh-chunk-error))
                                   (:done? step) (when (claim!) (clean!) (swap! stage-atom assoc :bytes (:bytes step))
                                                       (dispatch! {:type :blob-fetched :cid cid :bytes (:bytes step) :source :mesh :generation generation}))
                                   :else (do (swap! ms assoc :asm (:state step))
                                             (send-c! (get-in step [:next-req :offset]) (get-in step [:next-req :length]) cm false)))))))
                    (swap! ms assoc :tt (js/setTimeout #(fail! :mesh-total-timeout) (or total-timeout-ms 15000)))
                    (send-c! 0 cb (or probe-timeout-ms 3000) false)))))
            :on-blob-error! #(upd-diag! "fetch-bundle-blob-failed" {"cid" (:cid %) "url" (:url %) "status" (:status %) "error" (:error %)})
            :on-diagnose! #(upd-diag! (name (or (:reason %) :unknown)) {"cause" (when (:cause %) (name (:cause %)))})
            :on-obs-record! #(emit-json-line! {"event" "auto-update-obs" "transition" (name (or (get-in % [:record :data :transition]) :unknown))} events-out)}]
       (node-shell/start-node-updater-loop!
        {:updater-atom (cursor process-runtime-atom [:updater :state]) :stage-atom stage-atom
         :policy-path policy-path :bundle-path bundle-path :stage-prefix ".bitecho-update-"
         :initial-delay-ms 15000 :poll-ms poll-ms :base-io base-io
         :on-persist-err! #(upd-diag! "persist-updater-policy-failed" {"error" (str %)})
         :on-stage-err! #(upd-diag! "stage-write-failed" {"detail" (.-message %)})
         :on-restore-lkg! #(emit-json-line! {"event" "auto-update-rolled-back" "lkg_version" (:lkg-version %) "lkg_cid" (:lkg-cid %)} events-out)
         :swap-opts-fn #(do {:active-tr (or (:manifest (verify-node-boot-trusted-root! opts)) state-root/bundled-trusted-root-manifest)
                             :check-args ["--help"] :check-timeout-ms 10000 :check-ok-fn (fn [err _ _] (nil? err))
                             :on-trust-fail! (fn [r] (inc-diag! r) (upd-diag! (name r) {"preserve_active" true "preserve_lkg" true}))
                             :on-applied! (fn [c] (when save-state-fn! (save-state-fn!)) (when stop-all! (stop-all!))
                                            (emit-json-line! {"event" "auto-update-applied" "cid" c "restarting" true} events-out))
                             :on-swap-fail! (fn [e] (upd-diag! "atomic-swap-failed" {"detail" (.-message e)}))})})))))

(defn- node-read-existing-lock-holder
  [lock-path ctrl-path]
  (ln-shared/read-existing-lock-holder
   (node-shell/read-edn-file lock-path)
   (when (.existsSync ^js node-fs ctrl-path)
     (try (js->clj (.parse js/JSON (.readFileSync ^js node-fs ctrl-path "utf8"))) (catch :default _ nil)))))

(def acquire-serve-lock!
  "OS-atomic single-instance `serve.lock` guard for Node.js delegating to `node-shell/acquire-node-serve-lock!`."
  (fn
    ([state-dir] (acquire-serve-lock! state-dir nil))
    ([state-dir opts]
     (node-shell/acquire-node-serve-lock!
      state-dir
      (merge {:runtime "nodejs" :timestamp-ms (.now js/Date)
              :check-control-json? true :read-lock-holder node-read-existing-lock-holder}
             opts)))))

(def release-serve-lock!
  "Releases `<state-dir>/serve.lock` only if on-disk `:pid` and `:token` match self."
  (fn
    ([state-dir] (release-serve-lock! state-dir nil nil))
    ([state-dir expected-pid] (release-serve-lock! state-dir expected-pid nil))
    ([state-dir expected-pid expected-token]
     (node-shell/release-node-serve-lock! state-dir expected-pid expected-token))))

(defn verify-node-boot-trusted-root!
  "Verifies `:trusted-root-anchors` at Node.js light-node boot (`W2.1`), failing closed with
   counted `:trusted-root-manifest-unavailable` / `:untrusted-witness-committee` and `.lkg` retention."
  ([] (verify-node-boot-trusted-root! {}))
  ([opts] (node-shell/verify-node-boot-trusted-root! opts "bitecho-light-node.cjs.lkg")))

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

(def reconcile-boot-mode-b-floors!
  "Reconciles durable `:mode-b-floors` at Node.js boot (`W2.3`, `Prism seq 51 L1/L2`) via
   canonical `ln-shared/reconcile-boot-mode-b-floors!`."
  (fn [state-file state-dir initial-state active-generation opts]
    (ln-shared/reconcile-boot-mode-b-floors!
     state-file state-dir initial-state active-generation opts
     {:inspect-marker! inspect-lkg-recovery-marker-node
      :file-exists? #(.existsSync ^js node-fs %)
      :save-state! save-light-state!
      :unlink-and-fsync-marker!
      (fn [mp]
        (.unlinkSync ^js node-fs mp)
        (try
          (let [dfd (.openSync ^js node-fs (.dirname ^js node-path mp) "r")]
            (try (.fsyncSync ^js node-fs dfd) (finally (.closeSync ^js node-fs dfd))))
          (catch :default _ nil)))})))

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

(defn- persist-plugin-pins-node!
  "Atomically persists non-secret durable plugin pins (`plugins-pins.edn`, `0600`) in `state-dir` (`Prism L2`)."
  [state-dir pins]
  (when (schema/non-blank-str? state-dir)
    (try
      (let [pfile (.join ^js node-path state-dir "plugins-pins.edn")]
        (node-shell/atomic-write-file! pfile (pr-str (or pins {})) 0600))
      (catch :default _ nil))))

(defn- persist-plugin-blob-node!
  "Persists content-addressed plugin manifest/source bytes under `<state-dir>/plugins/<cid>.blob` (`0600`)."
  [state-dir cid bytes-u8]
  (when (and (schema/non-blank-str? state-dir) (string? cid) bytes-u8)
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
  (if-not (and (schema/non-blank-str? state-dir) (map? record))
    {:ok? false :error :rpc-wal-write-failed :detail "invalid-state-dir-or-record"}
    (try
      (node-shell/append-service-gateway-wal-str! state-dir (str (pr-str (pipeline/hex-normalize-proof record)) "\n"))
      {:ok? true}
      (catch :default e
        {:ok? false :error :rpc-wal-write-failed :detail (or (when e (.-message e)) (str e))}))))

(defn- flush-gateway-wal-effects!
  "Flushes all `:wal-append-fsync` effects in `gw-fx` via `kernel-exec/exec-effects!`.
   Returns `{:ok? true}` if all succeeded, or the first `{:ok? false :error :rpc-wal-write-failed ...}`
   while counting `:rpc-wal-write-failed`."
  [runtime-atom state-dir gw-fx]
  (let [res (kernel-exec/exec-effects!
             (filterv #(= :wal-append-fsync (:op %)) (or gw-fx []))
             {:wal-append-fsync
              (fn [gf]
                (let [wres (append-gateway-wal-fsync! state-dir (:record gf))]
                  (when-not (:ok? wres)
                    (when runtime-atom
                      (swap! runtime-atom update :service-gateway #(fx/record-diag % :rpc-wal-write-failed)))
                    {:follow-up-events [wres]})))})]
    (or (first (:follow-up-events res)) {:ok? true})))

(defn- load-service-gateway-node!
  "BIP-057/063: Replays `0600` `<state-dir>/rpc-receipts.wal.edn` on boot via
   `pipeline/replay-wal-lines` (boot-expiring stale `:active-leases`, trimming torn tail,
   and halting paid admission fail-closed on interior corruption)."
  [state-dir provider-pk provider-sk]
  (let [init-opts {:provider-principal provider-pk
                   :signing-configured? (some? provider-sk)
                   :role :light-node}
        wfile (when (schema/non-blank-str? state-dir)
                (.join ^js node-path state-dir "rpc-receipts.wal.edn"))]
    (if-not (and wfile (.existsSync ^js node-fs wfile))
      (pipeline/init-pipeline-state init-opts)
      (try
        (:state (pipeline/replay-wal-lines init-opts (str/split-lines (.readFileSync ^js node-fs wfile "utf8")) (.now js/Date)))
        (catch :default _
          (-> (pipeline/init-pipeline-state init-opts)
              (assoc :paid-admission-halted? true)
              (fx/record-diag :rpc-receipts-load-failed)))))))

(defn- load-plugin-pins-node!
  "Reloads durable `plugins-pins.edn` + content-addressed plugin blobs on boot (`Lumen M1`).
   Every blob is re-verified `SHA-256 == cid` fail-closed via `plugin-rpc/reload-durable-pins`."
  [state-dir opts]
  (let [init-opts {:allow-describe? (true? (:plugin-allow-describe? opts))
                   :allow-paid-billing? true}
        pfile (when (schema/non-blank-str? state-dir)
                (.join ^js node-path state-dir "plugins-pins.edn"))]
    (if-not (and pfile (.existsSync ^js node-fs pfile))
      {:registry (plugin-rpc/init-plugin-registry init-opts) :sources {} :reply-routes {}}
      (try
        (let [pins (fressian/read-edn-bounded {:readers {}} (.readFileSync ^js node-fs pfile "utf8"))
              pdir (.join ^js node-path state-dir "plugins")
              lookup (fn [cid]
                       (let [bf (.join ^js node-path pdir (str cid ".blob"))]
                         (when (.existsSync ^js node-fs bf)
                           (js/Uint8Array. (.readFileSync ^js node-fs bf)))))
              reloaded (plugin-rpc/reload-durable-pins init-opts pins lookup (.now js/Date))]
          {:registry (:registry reloaded)
           :sources (:sources reloaded)
           :reply-routes {}})
        (catch :default e
          (emit-stderr-diagnose!
           {:reason :plugin-pins-reload-failed
            :path pfile
            :error (peer-rpc/sanitize-error-detail (or (when e (.-message e)) (str e)))})
          {:registry (-> (plugin-rpc/init-plugin-registry init-opts)
                         (fx/record-diag :plugin-pins-reload-failed)
                         (assoc-in [:diagnostics :last-error] :plugin-pins-reload-failed))
           :sources {}
           :reply-routes {}})))))

(defn- parse-caps-csv
  [raw]
  (if (schema/non-blank-str? raw)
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

(defn- err-fx?
  [e]
  (and (fx/diagnose? e) (not= :info (:severity e))))

(defn- core-cur-epoch [st] (long (or (:finalized-epoch st) (:epoch st) 0)))
(defn- core-pqc-req? [st] (boolean (or (:require-pqc-identity? st) (:require-pqc? st))))
(defn- core-blob-bytes [st cid] (get-in st [:artifact-blobs cid :blob/bytes] (get-in st [:blobs cid :blob/bytes])))
(defn- get-plug-reg [rt] (or (get-in rt [:plugin-rpc :registry]) (plugin-rpc/init-plugin-registry {:allow-paid-billing? true})))

(defn- handle-ctl-plugin-node!
  "Local operator-only `ctl plugin <install|enable|disable|rollback|remove|list|status>` handler
   for BIP-056 Wave 2. Uses single-authority `runtime-atom` (`[:plugin-rpc]`, 0 new top-level atoms)."
  [cmd-map ctx done-fn]
  (let [rt-atom (or (:runtime-atom ctx) (get-in ctx [:opts :runtime-atom]))
        state-dir (or (:state-dir ctx) (get-in ctx [:opts :state-dir]))
        sub (str/lower-case (str (or (get cmd-map "subcommand") "list")))
        svc (get cmd-map "service_id")
        now-ms (.now js/Date)
        err-done #(done-fn (merge {"ok" false "error" %1} %2))]
    (if-not rt-atom
      (err-done "plugin-runtime-unavailable" nil)
      (let [raw-price (get cmd-map "price_ech")
            parsed-price (when (some? raw-price)
                           (let [n (when (re-matches #"^\d+$" (str/trim (str raw-price))) (js/Number (str/trim (str raw-price))))]
                             (if (and n (schema/nat-int-val? n)) {:ok? true :val n} {:ok? false :error "plugin-invalid-price-ech"})))]
        (if (and parsed-price (not (:ok? parsed-price)))
          (err-done (:error parsed-price) nil)
          (let [pricing-ov (cond-> {}
                             (some? (:val parsed-price)) (assoc :price-ech (:val parsed-price))
                             (get cmd-map "settlement_mode") (assoc :settlement-mode (keyword (str/lower-case (str/trim (str (get cmd-map "settlement_mode"))))))
                             (get cmd-map "recipient_principal") (assoc :recipient-principal (get cmd-map "recipient_principal")))
                apply-ev!
                (fn [ev extra-src]
                  (let [ev' (if (and (= :install-plugin (:type ev)) (seq pricing-ov)) (assoc ev :pricing-override pricing-ov) ev)
                        [reg' fx gw-fx]
                        (kernel-exec/swap-transition!
                         rt-atom
                         (fn [rt]
                           (let [cur (get-plug-reg rt)
                                 [nxt fx] (plugin-rpc/transition-plugin-registry cur ev')
                                 ok-ev? (not (some err-fx? fx))
                                 srcs2 (prune-unreferenced-plugin-sources
                                        nxt (cond-> (or (get-in rt [:plugin-rpc :sources]) {})
                                              (and extra-src ok-ev?) (assoc (:source-cid extra-src) (:source-str extra-src))))
                                 routes' (plugin-rpc/prune-cancelled-reply-routes (get-in rt [:plugin-rpc :reply-routes]) fx)
                                 gw0 (or (:service-gateway rt) (pipeline/init-pipeline-state {:role :light-node}))
                                 inst-svc (or (:installed-service-id (first (filter #(= :persist-plugin-pins (:op %)) fx))) svc
                                              (first (remove (set (keys (:plugins cur))) (keys (:plugins nxt)))))
                                 ev-t (:type ev')
                                 rel-gw #(pipeline/release-service-leases gw0 svc :plugin-cancelled-by-lifecycle now-ms)
                                 [gw1 gw-fx]
                                 (cond
                                   (not ok-ev?) [gw0 []]
                                   (= :install-plugin ev-t)
                                   (if-let [ab (get-in nxt [:plugins inst-svc :active])]
                                     (pipeline/register-service gw0 (plugin-rpc/resolve-plugin-service-spec ab pricing-ov))
                                     [gw0 []])
                                   (= :enable-plugin ev-t) (plugin-rpc/register-plugin-entry-in-gateway gw0 (get-in nxt [:plugins svc]))
                                   (= :rollback-plugin ev-t)
                                   (let [[g1 f1] (rel-gw) [g2 f2] (plugin-rpc/register-plugin-entry-in-gateway g1 (get-in nxt [:plugins svc]))]
                                     [g2 (into f1 f2)])
                                   (#{:remove-plugin :disable-plugin} ev-t)
                                   (let [[g1 f1] (rel-gw) [ru f2] (rpc-reg/unregister-service (:registry g1) svc)]
                                     [(assoc g1 :registry ru) (into f1 f2)])
                                   :else [gw0 []])
                                 [rt' rec-fx]
                                 (if (and (#{:install-plugin :enable-plugin :rollback-plugin} ev-t) (some err-fx? gw-fx))
                                   [(assoc rt :service-gateway gw1) nil]
                                   (let [rt1 (-> rt (update :plugin-rpc assoc :registry nxt :sources srcs2 :reply-routes routes') (assoc :service-gateway gw1))
                                         pack-fn (:service-gateway-pack-cap-fn rt1) cap-pk (:provider-principal gw1) core (:core rt1)
                                         pack? (and ok-ev? (#{:enable-plugin :disable-plugin :rollback-plugin :remove-plugin} ev-t) (fn? pack-fn) cap-pk)
                                         meta-m (when pack? (pipeline/build-rpc-service-capability-metadata (vals (get-in gw1 [:registry :services]))))
                                         cap-sub (config/normalize-subnet-id (or (get cmd-map "subnet_id") (:subnet-id core)) (or (:network-uri core) config/default-network-uri))
                                         prev-cap (when pack? (core-record/state-resolve-capability core cap-sub (str "subnet/" cap-sub "/capability/" cap-pk "/rpc-services")))
                                         pr (when (and pack? (or (seq (:rpc-services meta-m)) prev-cap))
                                              (pack-fn {:pubkey cap-pk :subnet-id cap-sub :capability-id "rpc-services" :capability-type :capability/rpc-service
                                                        :metadata meta-m :seq (inc (schema/long0 (:pointer/seq prev-cap)))}))]
                                     (cond
                                       (:ok? pr) (let [{:keys [pointer cid blob]} pr r (core-record/apply-pointer-record core pointer {:capability? true})]
                                                   [(assoc rt1 :core (-> (:state r) (assoc-in [:capability-blobs cid] blob) (assoc-in [:blobs cid] blob))) (:effects r)])
                                       pr [(update-in rt1 [:service-gateway :diagnostics (or (:error pr) :capability-pack-failed)] inc0) nil]
                                       :else [rt1 nil])))]
                             [rt' [rt' fx (into (vec gw-fx) rec-fx)]])))
                        diag (or (first (filter err-fx? fx)) (first (filter err-fx? gw-fx)))]
                    (flush-gateway-wal-effects! rt-atom state-dir gw-fx)
                    (when-not diag
                      (when extra-src
                        (persist-plugin-blob-node! state-dir (:manifest-cid extra-src) (:manifest-bytes extra-src))
                        (persist-plugin-blob-node! state-dir (:source-cid extra-src) (:source-bytes extra-src)))
                      (kernel-exec/exec-effects! (filterv #(= :persist-plugin-pins (:op %)) fx)
                                                 {:persist-plugin-pins #(persist-plugin-pins-node! state-dir (:pins %))}))
                    (if diag
                      (err-done (name (or (:reason diag) (:code diag))) {"detail" (:detail diag)})
                      (done-fn {"ok" true "subcommand" sub
                                "service_id" (or (:installed-service-id (first (filter #(= :persist-plugin-pins (:op %)) fx))) svc)
                                "generation" (get-in reg' [:plugin-rpc :registry :generation])}))))]
            (case sub
              "list" (done-fn {"ok" true "plugins" (mapv (fn [[k p]]
                                                           (let [a (:active p)]
                                                             {"service_id" k "enabled" (boolean (:enabled? p)) "version" (get-in a [:manifest :version])
                                                              "manifest_cid" (:manifest-cid a) "source_cid" (:source-cid a) "lkg_version" (get-in p [:lkg :manifest :version])}))
                                                         (get-in @rt-atom [:plugin-rpc :registry :plugins] {}))})
              "status" (let [reg (get-in @rt-atom [:plugin-rpc :registry] (plugin-rpc/init-plugin-registry))]
                         (done-fn {"ok" true "generation" (:generation reg) "plugins_count" (count (:plugins reg)) "diagnostics" (:diagnostics reg)}))
              "install"
              (let [{mfile "manifest_file" sfile "source_file" mcid "manifest_cid" auth "authority" ptr-path "pointer_path" req-sub "subnet_id" raw-local "local_only" raw-caps "grant_caps"} cmd-map
                    caps (parse-caps-csv raw-caps) core-st (:core @rt-atom)
                    do-install! #(apply-ev! {:type :install-plugin :manifest-bytes %1 :expected-manifest-cid mcid :source-bytes %2
                                             :expected-authority auth :actual-authority %5 :operator-policy %6 :now-ms now-ms}
                                            {:manifest-cid mcid :manifest-bytes %1 :source-cid %3 :source-bytes %2 :source-str %4})]
                (cond
                  (and (string? ptr-path) (string? mcid) (string? auth) (string? req-sub))
                  (let [vptr (plugin-rpc/verify-signed-pointer-for-plugin-install
                              (core-record/state-resolve-pointer core-st req-sub ptr-path) mcid req-sub ptr-path
                              {:rotation-registry (:rotation-registry core-st) :require-pqc? (boolean (:require-pqc? core-st))
                               :require-pqc-identity? (core-pqc-req? core-st) :now-epoch (core-cur-epoch core-st) :now-ms now-ms})]
                    (if-not (:ok? vptr)
                      (err-done (name (:error vptr)) {"detail" (:detail vptr)})
                      (let [mbytes (core-blob-bytes core-st mcid)
                            scid (:source-cid (when mbytes (ln-shared/try-nil #(fressian/read-edn-bounded {:readers {}} (fressian/bytes->utf8 mbytes)))))
                            sbytes (when scid (core-blob-bytes core-st scid))]
                        (if-not (and mbytes sbytes)
                          (err-done "plugin-artifact-blobs-not-hydrated" {"manifest_cid" mcid "source_cid" scid})
                          (do-install! mbytes sbytes scid (fressian/bytes->utf8 sbytes) (:actual-authority vptr)
                                       {:granted-capabilities caps :caller-policy {:required-subnet req-sub :allow-dac-scope? true}})))))
                  (and (true? raw-local) (string? mfile) (string? sfile) (string? mcid) (string? auth))
                  (try
                    (let [mb (js/Uint8Array. (.readFileSync ^js node-fs mfile)) sb (js/Uint8Array. (.readFileSync ^js node-fs sfile))]
                      (do-install! mb sb (crypto/sha256-hex sb) (fressian/bytes->utf8 sb) auth
                                   (cond-> {:granted-capabilities caps} req-sub (assoc :caller-policy {:required-subnet req-sub :allow-dac-scope? true}))))
                    (catch :default e (err-done "plugin-file-read-failed" {"detail" (peer-rpc/sanitize-error-detail (schema/err-msg e))})))
                  :else (err-done "missing-install-args" {"required" "either (--path --subnet-id --cid --authority) or (--local-only --file --in --cid --authority)"})))
              "enable" (apply-ev! (cond-> {:type :enable-plugin :service-id svc :now-ms now-ms} (contains? cmd-map "advertise") (assoc :advertise? (boolean (get cmd-map "advertise")))) nil)
              "disable" (apply-ev! {:type :disable-plugin :service-id svc :now-ms now-ms} nil)
              "rollback" (apply-ev! {:type :rollback-plugin :service-id svc :now-ms now-ms} nil)
              "remove" (apply-ev! {:type :remove-plugin :service-id svc :now-ms now-ms} nil)
              (err-done "unknown-plugin-subcommand" {"subcommand" sub}))))))))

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
            remote-peer? (and (schema/non-blank-str? peer)
                              (not= (str/lower-case (str/trim peer))
                                    (str/lower-case (str/trim (str (or self-pk ""))))))
            cur-ep (long (or (:finalized-epoch core-st) (:epoch core-st) 0))]
        (case sub
          "list"
          (let [svcs (if remote-peer?
                       (hub-common/resolve-remote-rpc-services core-st {:peer peer :subnet-id sub-filter})
                       (pipeline/list-registered-services gw {:include-private? (boolean (get cmd-map "all"))}))]
            (done-fn {"ok" true "count" (count svcs)
                      "services" (mapv hub-common/format-service-wire svcs)}))

          "quote"
          (let [sid (get cmd-map "service_id")
                op (get cmd-map "op")
                q-res (if remote-peer?
                        (hub-common/dry-run-quote-remote-service
                         core-st {:peer peer :service-id sid :op op :subnet-id sub-filter
                                  :current-epoch cur-ep :ttl-epochs hub-common/max-quote-ttl-epochs})
                        (pipeline/dry-run-quote-service
                         gw {:service-id sid :op op :current-epoch cur-ep
                             :ttl-epochs hub-common/max-quote-ttl-epochs :include-private? (boolean (get cmd-map "all"))}))]
            (done-fn (hub-common/format-quote-response-wire q-res sid)))

          (done-fn {"ok" false "error" "unknown-service-subcommand" "subcommand" sub}))))))

(defn- handle-plugin-rpc-exec-request!
  "Opt-in Node shell executor for `:plugin.<service-id>/<op>` & `:plugin/describe`
   `peer-rpc-exec-request` events (`BIP-056` Wave 2). Strictly gated behind
   `(:enable-plugin-rpc? opts)` (default OFF) and single-authority `runtime-atom` (`[:plugin-rpc]`)."
  [runtime-atom opts send-reply-fn! req-evt]
  (when (true? (:enable-plugin-rpc? opts))
    (let [{raw-op "op" sid-wire "session_id" sender "from" req-id "req_id" raw-p "payload"} req-evt
          op-str (str (or raw-op ""))
          op-kw (peer-rpc/normalize-op op-str)
          raw-payload (if (map? raw-p) raw-p {})
          now-ms (.now js/Date)
          core-st (:core @runtime-atom)
          member-subs (set (hub-ops/verified-member-subnets-for-peer core-st sender))
          revoked-ids (into #{} (concat (:revoked-principals core-st)
                                        (get-in core-st [:grant-revocations :revoked-ids])
                                        (:revoked-dacs core-st)
                                        (:revoked-ids core-st)))
          reply-for! (fn [target-sid target-req-id target-op-str ok? data err-kw rcpt]
                       (send-reply-fn!
                        (cond-> {"cmd" "rpc-respond" "session_id" target-sid "req_id" target-req-id
                                 "op" target-op-str "ok" (boolean ok?) "now_ms" (.now js/Date)}
                          ok? (assoc "result" (or data {}))
                          (map? rcpt) (assoc "settlement_receipt" rcpt)
                          (not ok?) (assoc "error" (if (keyword? err-kw) (name err-kw) (str (or err-kw "plugin-rpc-error")))))))
          fail-req! #(reply-for! sid-wire req-id op-str false nil % nil)
          step-pipe! #(rt-adapter/step-atom-in! runtime-atom [:service-gateway]
                                                (fn [p] (% (or p (pipeline/init-pipeline-state {:role :light-node})))))
          ack-wal! (fn [lid k res]
                     (step-pipe! #(pipeline/complete-wal-write % {:lease-id lid :kind k :ok? (:ok? res) :error (:error res)})))
          first-fx (fn [fxs eff] (first (filter (if (= :diagnose eff) err-fx? #(= eff (:op %))) fxs)))
          first-t (fn [fxs t] (first (filter #(= t (:fx/type %)) fxs)))]
      (if (= op-kw :plugin/describe)
        (let [fx (rt-adapter/step-atom-in!
                  runtime-atom [:plugin-rpc :registry]
                  #(plugin-rpc/transition-plugin-registry
                    (or % (plugin-rpc/init-plugin-registry))
                    {:type :describe-plugins :sender sender :member-subnets member-subs
                     :rotation-registry (:rotation-registry core-st) :revoked-ids revoked-ids :now-ms now-ms}))
              desc-fx (first-fx fx :send-plugin-describe)]
          (if desc-fx
            (reply-for! sid-wire req-id op-str true {:plugins (:plugins desc-fx)} nil nil)
            (reply-for! sid-wire req-id op-str false nil (or (:reason (first-fx fx :diagnose)) :plugin-describe-disabled) nil)))
        (let [state-dir (:state-dir opts)
              svc-name (when (and (keyword? op-kw) (namespace op-kw) (str/starts-with? (namespace op-kw) "plugin."))
                         (subs (namespace op-kw) 7))
              rt-init-snap @runtime-atom
              gw-svc (when svc-name (rpc-reg/lookup-service (get-in rt-init-snap [:service-gateway :registry]) svc-name))
              manifest-price (when svc-name
                               (let [p-entry (get-in rt-init-snap [:plugin-rpc :registry :plugins svc-name])]
                                 (long (or (get-in p-entry [:pricing-override :price-ech])
                                           (get-in p-entry [:active :manifest :price-ech]) 0))))
              unregistered-paid? (and (nil? gw-svc) (pos? (schema/long0 manifest-price)))
              paid-svc? (and (map? gw-svc) (not= :free (:settlement-mode gw-svc)))
              wire-payment (let [p (or (get req-evt "payment") (:payment req-evt))] (when (map? p) p))
              cur-ep (core-cur-epoch core-st)
              local-ch-id (when (map? wire-payment)
                            (or (:dac-id wire-payment) (get wire-payment "dac_id") (get wire-payment "dac-id")))
              rot-reg (:rotation-registry core-st)
              ch-meta (when paid-svc?
                        (pipeline/resolve-local-channel-meta
                         core-st local-ch-id cur-ep {:sender sender :settlement-mode (:settlement-mode gw-svc)
                                                     :rotation-registry rot-reg}))
              pipe-admit-fx (when gw-svc
                              (step-pipe!
                               #(pipeline/admit-call
                                 % (cond-> {:sender sender :service-id svc-name :op op-kw
                                            :req-id req-id :payload raw-payload :current-epoch cur-ep :now-ms now-ms}
                                     paid-svc?
                                     (merge {:channel-id local-ch-id :channel-cap (:channel-cap ch-meta)
                                             :channel-expiry-epoch (:channel-expiry-epoch ch-meta)
                                             :faucet-dac? (:faucet-dac? ch-meta) :payment wire-payment
                                             :require-pqc-identity? (core-pqc-req? core-st)}
                                            (select-keys ch-meta [:channel-raw-cap :channel-spent])))
                                 {:rotation-registry rot-reg})))
              res-wal-fx (first-fx pipe-admit-fx :wal-append-fsync)
              wal-admit-res (if res-wal-fx (flush-gateway-wal-effects! runtime-atom state-dir pipe-admit-fx) {:ok? true})
              res-ack-fx (when res-wal-fx (ack-wal! (:lease-id res-wal-fx) :reserve wal-admit-res))
              pipe-cached-fx (let [s (first-t pipe-admit-fx :fx/send)] (when (true? (:idempotent-replay? s)) s))
              pipe-exec-fx (or (first-t pipe-admit-fx :fx/exec) (first-t res-ack-fx :fx/exec))
              pipe-diag-fx (first-fx pipe-admit-fx :diagnose)
              release-pipe! (fn [err-kw flush?]
                              (when-let [lid (:lease-id pipe-exec-fx)]
                                (let [rfx (step-pipe!
                                           #(pipeline/complete-execution
                                             % (assoc (select-keys pipe-exec-fx [:lease-generation :service-generation])
                                                      :lease-id lid :ok? false :error err-kw :now-ms (.now js/Date) :current-epoch cur-ep)))]
                                  (when flush? (flush-gateway-wal-effects! runtime-atom state-dir rfx)))))]
          (cond
            unregistered-paid? (fail-req! :rpc-service-not-registered)
            (not (:ok? wal-admit-res)) (fail-req! :rpc-wal-write-failed)
            pipe-cached-fx (reply-for! sid-wire req-id op-str true (:result pipe-cached-fx) nil (:settlement-receipt pipe-cached-fx))
            pipe-diag-fx (fail-req! (or (:code pipe-diag-fx) (:reason pipe-diag-fx)))
            :else
            (let [route-key [(peer-rpc/normalize-pubkey sender) op-kw req-id]
                  [fx wire-dac-diag]
                  (kernel-exec/swap-transition!
                   runtime-atom
                   (fn [rt]
                     (let [reg (get-plug-reg rt)
                           dac-res (plugin-rpc/verify-wire-dac-for-plugin-invoke
                                    (or (get req-evt "dac") (:dac req-evt))
                                    {:sender sender :trust-anchors (or (:trusted-dac-anchors core-st) #{})
                                     :current-epoch cur-ep :revoked-dac-ids (or (:revoked-dacs core-st) #{})
                                     :revoked-ids revoked-ids :rotation-registry (:rotation-registry core-st)
                                     :require-pqc-identity? (core-pqc-req? core-st)
                                     :network-uri (or (:network-uri core-st) (get-in core-st [:bootstrap :network-uri]) (:subnet-id core-st) "devnet.bitecho.org")
                                     :genesis-cid (:network-genesis-cid core-st) :op op-kw :return-result? true})
                           verified-dac (:dac dac-res)
                           dg (:diagnose dac-res)
                           reg-pre (if dg
                                     (-> reg
                                         (fx/record-diag (:reason dg))
                                         (assoc-in [:diagnostics :last-error] (:reason dg)))
                                     reg)
                           [reg' fx] (plugin-rpc/transition-plugin-registry
                                      reg-pre {:type :admit-invoke :sender sender :member-subnets member-subs
                                               :rotation-registry (:rotation-registry core-st) :revoked-ids revoked-ids
                                               :dac verified-dac :op op-kw :req-id req-id
                                               :payload raw-payload :now-ms now-ms})
                           queued-or-exec? (not (first-fx fx :diagnose))]
                       [(cond-> (assoc-in rt [:plugin-rpc :registry] reg')
                          queued-or-exec?
                          (assoc-in [:plugin-rpc :reply-routes route-key]
                                    (cond-> (merge {:session-id sid-wire :op-str op-str}
                                                   (select-keys pipe-exec-fx [:lease-id :lease-generation :service-generation]))
                                      (and pipe-exec-fx ch-meta)
                                      (assoc :claim-deadline-epoch (max cur-ep (dec (:channel-expiry-epoch ch-meta)))))))
                        [fx dg]])))]
              (when wire-dac-diag
                (emit-stderr-diagnose! wire-dac-diag))
              (let [exec-fx (first-fx fx :execute-plugin-invoke)
                    diag-fx (first-fx fx :diagnose)]
                (cond
                  exec-fx
                  ;; Drain initial + any promoted queued `:execute-plugin-invoke` effects (`Lumen H1`, `Axiom L2`)
                  (loop [cur-exec exec-fx initial? true]
                    (when cur-exec
                      (let [{svc :service-id e-sender :sender e-op :rpc-op e-req :req-id e-seq :service-seq
                             e-gen :generation e-sgen :service-generation e-caps :capabilities} cur-exec
                            rkey [e-sender e-op e-req]
                            rt-snap @runtime-atom
                            lease-id (get-in rt-snap [:plugin-rpc :reply-routes rkey :lease-id])
                            ;; Re-verify reserve liveness before executing promoted queued calls (`Twin B H2`)
                            lease-alive? (or (nil? lease-id)
                                             (pipeline/lease-alive? (:service-gateway rt-snap) lease-id (.now js/Date)))
                            cur-core (:core rt-snap)
                            active-plug (get-in rt-snap [:plugin-rpc :registry :plugins svc :active])
                            src-str (get-in rt-snap [:plugin-rpc :sources (:source-cid active-plug)])
                            eval-res (cond
                                       (not lease-alive?) {:ok? false :error :rpc-reserve-expired :steps 0 :alloc-bytes 0 :duration-ms 0}
                                       (not (string? src-str)) {:ok? false :error :plugin-source-not-loaded :steps 0 :alloc-bytes 0 :duration-ms 0}
                                       :else
                                       (sci-plugin/eval-plugin-invocation
                                        {:source src-str
                                         :handler-symbol (get-in active-plug [:manifest :handler-symbol])
                                         :ctx {:sender e-sender :service-id svc :op e-op :req-id e-req
                                               :service-seq e-seq :ts-ms (.now js/Date) :state (:state cur-exec)}
                                         :payload (:payload cur-exec) :capabilities e-caps :bounds (:bounds cur-exec)
                                         :artifact-ro-fn (fn [{:keys [subnet cid path max-bytes]}]
                                                           (let [t (or cid (:pointer/target (core-record/state-resolve-pointer cur-core subnet path)))
                                                                 bs (when t (core-blob-bytes cur-core t))]
                                                             (cond (nil? bs) {:ok? false :error :artifact-not-found}
                                                                   (> (fressian/count-bytes bs) max-bytes) {:ok? false :error :artifact-too-large}
                                                                   :else {:ok? true :text (ln-shared/try-nil fressian/bytes->utf8 bs)})))
                                         :operator-artifact-policy {:allowed-subnets (set (keep identity [(get-in active-plug [:effective-caller-policy :required-subnet])]))
                                                                    :allowed-prefixes (or (get-in cur-core [:peer-rpc-state :policy :plugin-artifact-ro-prefixes])
                                                                                          (:plugin-artifact-ro-prefixes opts)
                                                                                          ["plans/" "docs/"])}
                                         :caller-authorized-subnets (set (hub-ops/verified-member-subnets-for-peer cur-core e-sender))
                                         :snapshot (when (contains? e-caps :cap/snapshot-ro)
                                                     {:status {:finalized-epoch (:finalized-epoch cur-core) :version (or (:version cur-core) "unknown")}
                                                      :peers (:sessions cur-core)})}))
                            [cfx rt-info gcfx]
                            (kernel-exec/swap-transition!
                             runtime-atom
                             (fn [rt]
                               (let [reg (get-plug-reg rt)
                                     [reg' cfx] (plugin-rpc/transition-plugin-registry
                                                 reg (merge {:type :complete-invoke :service-id svc :sender e-sender
                                                             :req-id e-req :generation e-gen
                                                             :service-generation e-sgen :now-ms (.now js/Date)}
                                                            eval-res))
                                     res-fx (first-fx cfx :send-peer-rpc-res)
                                     res-accepted? (boolean res-fx)
                                     resp (:response res-fx)
                                     rinfo (get-in rt [:plugin-rpc :reply-routes rkey])
                                     [gw' gcfx] (if (and res-accepted? (:lease-id rinfo))
                                                  (pipeline/complete-execution
                                                   (:service-gateway rt)
                                                   (cond-> (assoc (select-keys rinfo [:lease-id :lease-generation :service-generation :claim-deadline-epoch])
                                                                  :ok? (boolean (:ok? resp)) :result (:data resp) :error (:error resp)
                                                                  :now-ms (.now js/Date)
                                                                  :current-epoch (core-cur-epoch (:core rt)))
                                                     (fn? (:service-gateway-sign-fn rt)) (assoc :provider-sign-fn (:service-gateway-sign-fn rt))))
                                                  [(:service-gateway rt) nil])]
                                 [(cond-> (-> rt (assoc-in [:plugin-rpc :registry] reg') (assoc :service-gateway gw'))
                                    res-accepted? (update-in [:plugin-rpc :reply-routes] dissoc rkey))
                                  [cfx rinfo gcfx]])))
                            wal-comp-res (if (seq gcfx) (flush-gateway-wal-effects! runtime-atom state-dir gcfx) {:ok? true})
                            com-ack-fx (when (= :commit (get-in (first-fx gcfx :wal-append-fsync) [:record :kind]))
                                         (ack-wal! (:lease-id rt-info) :commit wal-comp-res))
                            gw-send-fx (or (first-t com-ack-fx :fx/send) (first-t gcfx :fx/send))
                            resp (:response (first-fx cfx :send-peer-rpc-res))
                            target-sid (or (:session-id rt-info) (when initial? sid-wire))]
                        (when (and resp (not-any? #(= :rpc-late-commit-dropped (:code %)) gcfx))
                          (if-not target-sid
                            (swap! runtime-atom update-in [:plugin-rpc :registry :diagnostics :plugin-missing-reply-route] inc0)
                            (apply reply-for! target-sid e-req (or (:op-str rt-info) op-str)
                                   (if (and (:ok? wal-comp-res) (not= false (:ok? gw-send-fx)))
                                     [(boolean (:ok? resp)) (:data resp) (:error resp) (:settlement-receipt gw-send-fx)]
                                     [false nil (or (:error gw-send-fx) :rpc-wal-write-failed) nil]))))
                        (recur (first-fx cfx :execute-plugin-invoke) false))))

                  diag-fx
                  (do
                    ;; If plugin-rpc rejected after pipeline reserved, release the lease cleanly
                    (release-pipe! (:reason diag-fx) true)
                    (reply-for! sid-wire req-id op-str false nil (:reason diag-fx) nil))

                  :else nil)))))))))

(defn- handle-mealy-rpc-exec-request!
  "Opt-in Node shell executor for `:mealy/*` `peer-rpc-exec-request` events (BIP-054 PR 2).
   Uses single-authority `runtime-atom` (`[:mealy-rpc]`), shell-minted CSPRNG session IDs,
   `fs.realpathSync` workspace containment checks, allowlist-scrubbed child env, `shell: false`,
   and detached process-group cleanup."
  [runtime-atom identity send-reply-fn! req-evt]
  (let [op-kw (keyword (str (or (get req-evt "op") "")))
        sid-wire (get req-evt "session_id")
        req-id (get req-evt "req_id")
        raw-payload (let [p (get req-evt "payload")] (if (map? p) p {}))
        pget (fn [k & ks] (some #(get raw-payload %) (cons k ks)))
        ;; Shell-minted CSPRNG session-id + realpathSync check on :mealy/launch (Axiom M1/L2, Lumen L3)
        launch-prep
        (if (= op-kw :mealy/launch)
          (let [raw-ws (pget :workspace-dir "workspace_dir" "workspace-dir")
                real-ws (when (schema/non-blank-str? raw-ws)
                          (try (let [rp (.realpathSync node-fs (str/trim raw-ws))]
                                 (when (.isDirectory (.statSync node-fs rp)) rp))
                               (catch :default _ nil)))]
            {:session-id (.toString (.randomBytes node-crypto 16) "hex")
             :harness (or (pget :harness "harness") :mock)
             :model (pget :model "model")
             :workspace-dir (or real-ws "")
             :ttl-ms (pget :ttl-ms "ttl_ms" "ttl-ms")})
          (into {}
                (keep (fn [[k ks]] (when-some [v (apply pget k ks)] [k v]))
                      [[:session-id ["session_id" "session-id"]] [:message ["message"]]
                       [:timeout-ms ["timeout_ms" "timeout-ms"]] [:since-seq ["since_seq" "since-seq"]]
                       [:limit ["limit"]]])))
        init-fxs (rt-adapter/step-atom-in!
                  runtime-atom [:mealy-rpc :state]
                  #(mealy-rpc/transition
                    (or % (mealy-rpc/init-state {}))
                    {:type :mealy-rpc-request :req-id req-id :authenticated-sender (get req-evt "from")
                     :member-subnets (vec (or (get req-evt "member_subnets") []))
                     :op op-kw :now-ms (.now js/Date) :payload launch-prep}))
        exec-fx!
        (fn exec-fx! [fxs]
          (kernel-exec/exec-effects!
           fxs
           {:mealy-rpc-reply
            (fn [fx]
              (send-reply-fn!
               (cond-> {"cmd" "rpc-respond" "session_id" sid-wire "req_id" (:req-id fx)
                        "op" (str (namespace (:rpc-op fx)) "/" (name (:rpc-op fx)))
                        "ok" (boolean (:ok? fx)) "now_ms" (.now js/Date)}
                 (:ok? fx) (assoc "result" (:result fx))
                 (not (:ok? fx)) (assoc "error" (when (:error fx) (name (:error fx)))))))
            :kill-mealy-process
            (fn [fx]
              (let [pid (get-in @runtime-atom [:mealy-rpc :procs (:session-id fx)])]
                (swap! runtime-atom update-in [:mealy-rpc :procs] dissoc (:session-id fx))
                (kill-mealy-proc-group! pid)))
            :execute-mealy-turn
            (fn [{:keys [session-id generation turn-id harness model workspace-dir argv timeout-ms] :as fx}]
              (let [start-ms (.now js/Date)
                    finish-turn!
                    (fn [ok? reply err trace]
                      (let [rfxs (rt-adapter/step-atom-in!
                                  runtime-atom [:mealy-rpc :state]
                                  #(mealy-rpc/transition
                                    (or % (mealy-rpc/init-state {}))
                                    {:type :mealy-turn-completed :session-id session-id :generation generation
                                     :turn-id turn-id :now-ms (.now js/Date) :ok? ok? :reply reply
                                     :error err :trace trace :duration-ms (- (.now js/Date) start-ms)}))]
                        (swap! runtime-atom update-in [:mealy-rpc :procs] dissoc session-id)
                        (exec-fx! rfxs)))]
                (if (= :mock harness)
                  (finish-turn! true (str "[mock:" model "] " (:message fx)) nil
                                {:harness :mock :model model :workspace workspace-dir :turn-seq (:turn-seq fx)})
                  (let [roots (get-in @runtime-atom [:mealy-rpc :state :workspace-roots] [])
                        real-cwd (ln-shared/try-nil #(.realpathSync node-fs workspace-dir))
                        ws-chk (when real-cwd (mealy-rpc/validate-workspace-dir real-cwd roots))]
                    (if-not (and (:ok? ws-chk) (:ok? argv))
                      (finish-turn! false nil :mealy-workspace-outside-roots {:reason :realpath-check-failed})
                      (let [clean-env (mealy-rpc/scrub-child-env
                                       (into {} (map (fn [k] [k (gobj/get (.-env js/process) k)]) (js/Object.keys (.-env js/process)))))
                            proc (.spawn node-child-process (:bin argv) (clj->js (:args argv))
                                         #js {:cwd real-cwd :env (clj->js clean-env) :shell false
                                              :detached true :stdio #js ["ignore" "pipe" "pipe"]})
                            pid (.-pid proc)
                            proc-st (volatile! {:out "" :err "" :settled? false})
                            settle! (fn [f]
                                      (when-not (:settled? @proc-st)
                                        (vswap! proc-st assoc :settled? true)
                                        (some-> (:tmo @proc-st) js/clearTimeout)
                                        (f)))
                            attach! (fn [stream k max-n]
                                      (.on stream "data"
                                           (fn [chunk]
                                             (let [cur (get @proc-st k)]
                                               (when (< (count cur) max-n)
                                                 (let [s (str cur (.toString chunk "utf8"))]
                                                   (vswap! proc-st assoc k (if (> (count s) max-n) (subs s 0 max-n) s))))))))]
                        (vswap! proc-st assoc :tmo (js/setTimeout #(settle! (fn [] (kill-mealy-proc-group! pid) (finish-turn! false nil :mealy-turn-timeout {:timeout-ms timeout-ms}))) timeout-ms))
                        (swap! runtime-atom assoc-in [:mealy-rpc :procs session-id] pid)
                        (attach! (.-stdout proc) :out 65536)
                        (attach! (.-stderr proc) :err 16384)
                        (.on proc "error" #(settle! (fn [] (finish-turn! false nil :mealy-spawn-failed {:detail (.-message %)}))))
                        (.on proc "close" #(settle! (fn [] (if (zero? (or % 0))
                                                             (finish-turn! true (:out @proc-st) nil {:harness harness :model model :exit-code 0})
                                                             (finish-turn! false nil :mealy-turn-failed {:exit-code % :stderr (:err @proc-st)})))))))))))}
           {:on-diagnose! emit-stderr-diagnose!}))]
    (exec-fx! init-fxs)
    identity))

(defn run-serve!
  "Runs the Node.js light node in continuous JSONL `serve` mode reading STDIN (and optional `--cmd-file`)
   and writing STDOUT (and optional `--events-out`). Enforces OS-atomic `serve.lock` (Row 10),
   backed by `shell/driver.cljc`, `NodeShell`, `bitecho.light-node.runtime`, and `bitecho.shell.light-node-shared`."
  [opts]
  (let [state-dir (:state-dir opts)
        events-out (:events-out opts)
        tr-boot (verify-node-boot-trusted-root! opts)
        lock-res (when (:ok? tr-boot)
                   (if (:skip-single-instance-lock? opts)
                     {:ok? true :locked-pid (.-pid js/process)
                      :lock-state (assoc (lock-core/init-lock-state {:mode :pid-file :lock-id (.join ^js node-path state-dir "serve.lock")
                                                                     :self-id (.-pid js/process) :runtime "nodejs"})
                                         :role :single :holder-pid (.-pid js/process))}
                     (acquire-serve-lock! state-dir opts)))]
    (cond
      (not (:ok? tr-boot))
      (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
        (inc-diag! err-k)
        (emit-json-line! (ln-shared/trusted-root-boot-error-payload err-k tr-boot) events-out)
        (if (:embedded? opts) {:ok? false :error err-k} (.exit js/process 1)))

      (not (:ok? lock-res))
      (do (emit-json-line! (light-rt/build-duplicate-serve-error-event lock-res (.join ^js node-path state-dir "serve.lock")) events-out)
          (.exit js/process 1))

      :else
      (let [{my-lock-pid :locked-pid my-lock-token :token :keys [lock-state]} lock-res
            _ (when (:reclaimed-stale-lock? lock-res)
                (emit-json-line! {"event" "stale-serve-lock-reclaimed" "stale_pid" (:stale-pid lock-res) "pid" my-lock-pid} events-out))
            state-file (.join node-path state-dir "state.fressian")
            _ (ln-shared/try-nil
               #(let [orphans (state-root/classify-orphan-state-tmps "state.fressian" (js->clj (.readdirSync node-fs state-dir)))
                      reclaimed (reduce (fn [acc f]
                                          (let [fp (.join node-path state-dir f)
                                                sz (or (ln-shared/try-nil (fn [] (schema/long0 (.-size (.statSync node-fs fp))))) 0)]
                                            (try (.unlinkSync node-fs fp) (+ acc sz) (catch :default _ acc))))
                                        0 orphans)]
                  (when (seq orphans)
                    (swap! light-runtime-telemetry-atom fx/record-diag :state-orphan-tmp-cleaned (count orphans))
                    (emit-json-line! {"event" "diagnose" "reason" "state-orphan-tmp-cleaned" "count" (count orphans) "reclaimed_bytes" reclaimed} events-out))))
            cmd-file (:cmd-file opts)
            identity (load-or-create-light-identity! state-dir opts)]
        (load-bootstrap-descriptor!
         (:bootstrap opts) (ln-shared/bootstrap-load-opts opts)
         (fn [b-res]
           (if-not (:ok? b-res)
             (do (release-serve-lock! state-dir my-lock-pid my-lock-token)
                 (emit-json-line! {"event" "connection-failed" "connected" false "error" (:error b-res)} events-out)
                 (.exit js/process 1))
             (let [_ (apply-telemetry-cli-opts! opts)
                   bootstrap (:descriptor b-res)
                   loaded-state (load-light-state! state-file (when (some? (:min-free-disk-bytes opts)) {:min-free-disk-bytes (:min-free-disk-bytes opts)}))
                   hyd (light-rt/hydrate-startup-state loaded-state identity bootstrap opts {:reset-network-state? (boolean (:reset-network-state? opts))})]
               (if-not (:ok? hyd)
                 (do (emit-json-line! (:blocked-event hyd) events-out) (.exit js/process 1))
                 (let [_ (run! #(emit-json-line! % events-out) (hub-common/fx-stdout-events hyd))
                       initial-state0 (apply-startup-identity-and-load-diagnostics! (:state hyd) identity)
                       _ (node-err-json! (:security-flags-event hyd))
                       active-gen (long (or (:release-generation tr-boot) (:release-generation state-root/bundled-trusted-root-manifest) 1))
                       floor-rec (reconcile-boot-mode-b-floors! state-file state-dir initial-state0 active-gen opts)
                       _ (when-not (:ok? floor-rec)
                           (let [ferr (or (:error floor-rec) :mode-b-floor-release-generation-mismatch)]
                             (inc-diag! ferr)
                             (emit-json-line! {"ok" false "event" "diagnose" "reason" (name ferr) "halt_crash_loop" true "recovery_required" true} events-out)
                             (release-serve-lock! state-dir my-lock-pid my-lock-token)
                             (.exit js/process 1)))
                       initial-state (:state (ln-shared/reconcile-archival-startup! (:state floor-rec) identity {}))
                       _ (when (or (:needs-save? hyd) (not= (:state floor-rec) initial-state))
                           (ln-shared/try-nil #(save-light-state! state-file initial-state)))
                       mdns-host (mdns/generate-mdns-hostname)
                       lan-ip (detect-lan-ipv4)
                       ingress-port (int (or (:ingress-tcp-port opts) 0))
                       p2p-udp-port (int (or (:p2p-udp-port opts) ingress-port 0))
                       stun-servers (or (stun-proto/parse-stun-server-list (:stun-servers opts)) (stun-proto/extract-bootstrap-stun-servers bootstrap))
                       sync-interval-ms (max 1000 (schema/long0 (:sync-interval-ms opts) sync-core/default-sync-interval-ms))
                       init-sync (sync-core/init-sync-state {:interval-ms sync-interval-ms
                                                             :stall-threshold-ms (or (:stall-threshold-ms opts) sync-core/default-stall-threshold-ms)
                                                             :enabled? (boolean (:auto-sync? opts true))})
                       nsh (node-shell/create-node-shell
                            {:allow-memory-only? true
                             :key-provider (rt-adapter/resolve-key-provider identity)
                             :on-cas #(case (:op %) :put-chunk (write-cache-blob-async! (or (:state-dir %) state-dir) (:cid %) (:bytes %))
                                            :delete-chunk (delete-cache-blob-async! (or (:state-dir %) state-dir) (:cid %)) nil)
                             :on-telemetry #(when-let [c (or (get-in % [:diagnostic :code]) (:op %))] (inc-diag! c))})
                       drv (kernel-exec/create-driver initial-state nsh kernel/step-one {:state-atom process-runtime-atom})
                       step-runtime! #(kernel-exec/dispatch-driver-event! drv %)
                       sk (:privkey-bytes identity)
                       _ (swap! process-runtime-atom assoc :serve
                                (assoc (light-rt/init-node-runtime
                                        {:core (assoc initial-state :mdns-hostname mdns-host :lan-ip lan-ip
                                                      :default-p2p-candidates (stun-proto/build-light-node-p2p-candidates
                                                                               {:mdns-host mdns-host :lan-ip lan-ip :udp-port p2p-udp-port :tcp-port ingress-port})
                                                      :runtime-ctx {:runtime :nodejs :lock-state lock-state :sync-state init-sync})
                                         :conn (init-conn-state) :sync init-sync :rpc (transport-rpc/init-rpc-client-state)
                                         :mealy-rpc {:state (mealy-rpc/init-state {:enabled? (boolean (:enable-mealy-rpc? opts))
                                                                                   :workspace-roots (resolve-mealy-workspace-roots! (:mealy-workspace-roots opts))
                                                                                   :sandbox-mode :none :allow-unsandboxed? (boolean (:mealy-allow-unsandboxed? opts))})
                                                     :procs {}}
                                         :plugin-rpc (load-plugin-pins-node! state-dir opts)
                                         :service-gateway (load-service-gateway-node! state-dir (or (:principal-id identity) (:pubkey-hex identity))
                                                                                      (or (rt-adapter/identity->server-mldsa65-signer identity) sk))
                                         :service-gateway-sign-fn (when sk (comp :sig-bytes (partial principal/prove sk)))
                                         :service-gateway-pack-cap-fn (when sk #(core-storage/pack-capability-descriptor (assoc % :privkey sk)))
                                         :p2p {:peers {} :ingress {} :mdns (mdns/init-mdns-table)}
                                         :control {:queue [] :processing? false :shutting-down? false :maint-timer nil :stop-updater nil :conn-opts nil
                                                   :since-mseq (schema/long0 (:relay-since-seq initial-state))
                                                   :since-bseq (schema/long0 (:relay-since-broadcast-seq initial-state))
                                                   :polling? false :cmd-offset 0}})
                                       :node-shell nsh :driver drv :step-runtime! step-runtime!))
                       runtime-atom (cursor process-runtime-atom [:serve])
                       _ (swap! runtime-atom
                                #(assoc % :service-gateway (:gateway (plugin-rpc/register-reloaded-plugins-in-gateway (:service-gateway %) (get-in % [:plugin-rpc :registry])))
                                        :state-root (ln-shared/init-light-state-root (:pubkey-hex identity) :light-node nil)))
                       state-atom (cursor runtime-atom [:core])
                       conn-atom (cursor runtime-atom [:conn])
                       p2p-peers-atom (cursor runtime-atom [:p2p :peers])
                       ingress-peers-atom (cursor runtime-atom [:p2p :ingress])
                       _ (swap! state-atom #(cond-> (-> % (hub-ops/enable-peer-devops-admin-policy (true? (:enable-peer-devops-admin? opts)))
                                                        (hub-ops/enable-plugin-rpc-policy (true? (:enable-plugin-rpc? opts)) (true? (:plugin-allow-describe? opts))))
                                              (:enable-mealy-rpc? opts) (hub-ops/seed-mealy-rpc-policy (:mealy-dev-members opts))))
                       _ (ln-shared/load-transport-floor! conn-atom state-dir nil
                                                          {:apply-conn-event! apply-conn-event! :floor-file-path #(.join node-path % "transport-floor.edn")
                                                           :file-exists? #(.existsSync node-fs %) :read-utf8! #(.readFileSync node-fs % "utf8")})
                       _ (ln-shared/maybe-auto-restore-corrupt-state!
                          state-atom bootstrap opts
                          {:emit-stderr-diagnose! emit-stderr-diagnose!
                           :save-state-async! #(save-light-state-async! state-file %)
                           :backup-restore! #(handle-node-stage-c-verb! "backup-restore" {"cmd" "backup-restore" "relay_url" %1}
                                                                        state-atom identity state-dir state-file %1 opts %2)})
                       mealy-reply-fn! (light-rt/make-serve-rpc-reply-fn
                                        {:state-atom state-atom :conn-atom conn-atom :identity identity :state-file state-file :opts opts
                                         :handle-cmd-fn hub-dispatch/handle-command :build-cmd-opts-fn ln-shared/build-cmd-opts
                                         :step-atom-pair! rt-adapter/step-atom-pair! :send-routed! ln-shared/send-routed-envelopes!
                                         :p2p-peers-atom p2p-peers-atom :ingress-peers-atom ingress-peers-atom :save-state-async! save-light-state-async!})
                       event-out (fn [ev]
                                   (emit-json-line! ev events-out)
                                   (when (and (map? ev) (= "peer-rpc-exec-request" (get ev "event")))
                                     (let [op-s (str (or (get ev "op") ""))]
                                       (cond
                                         (and (:enable-mealy-rpc? opts) (str/starts-with? op-s "mealy/"))
                                         (handle-mealy-rpc-exec-request! runtime-atom identity mealy-reply-fn! ev)
                                         (and (true? (:enable-plugin-rpc? opts)) (or (= op-s "plugin/describe") (str/starts-with? op-s "plugin.")))
                                         (handle-plugin-rpc-exec-request! runtime-atom opts mealy-reply-fn! ev)
                                         (and (true? (:enable-peer-devops-admin? opts)) (str/starts-with? op-s "devops/"))
                                         (let [op-kw (peer-rpc/normalize-op op-s)
                                               plan (peer-rpc/build-structured-devops-plan
                                                     op-kw (let [p (get ev "payload")] (if (map? p) p {}))
                                                     {:enable-peer-devops-admin? true :req-id (get ev "req_id") :idempotency-key (get ev "idempotency_key")})
                                               reply! #(mealy-reply-fn! (ln-shared/format-devops-rpc-reply (get ev "session_id") (get ev "req_id") op-s op-kw (get ev "idempotency_key") %))]
                                           (if-not (:ok? plan)
                                             (reply! plan)
                                             (.execFile node-child-process (:bin plan) (clj->js (:argv plan))
                                                        #js {"encoding" "utf8" "timeout" (:timeout-ms plan) "maxBuffer" (:max-bytes plan)
                                                             "shell" false "env" (clj->js (peer-rpc/scrub-subprocess-env (js->clj (.-env js/process))))}
                                                        (fn [err stdout stderr]
                                                          (reply! (ln-shared/finalize-devops-plan-result
                                                                   plan (if err
                                                                          {:ok? false :timed-out? (boolean (or (.-killed err) (= "ETIMEDOUT" (.-code err))))
                                                                           :exit-code (when (number? (.-code err)) (long (.-code err)))
                                                                           :output (str (or stdout "") (when (seq stderr) (str "\n" stderr)))
                                                                           :detail (or (.-message err) (str err))}
                                                                          {:ok? true :output (str (or stdout ""))})))))))))))
                       conn-opts-atom (cursor runtime-atom [:control :conn-opts])
                       reconnect-fn (fn [cb]
                                      (ln-shared/run-serve-reconnect!
                                       state-atom conn-atom conn-opts-atom identity bootstrap
                                       {:apply-conn-event! apply-conn-event! :connect-validators! connect-validators!
                                        :sync-conn-diagnostics! sync-conn-diagnostics!
                                        :build-recovery-envelopes ln-shared/build-reconnect-recovery-envelopes
                                        :send-all-envelopes! ln-shared/send-all-envelopes!}
                                       #(when cb (cb %))))
                       mdns-svc (ln-shared/try-nil mdns/start-mdns-service! {:initial-hosts {mdns-host lan-ip}})
                       mdns-atom (or mdns-svc (cursor runtime-atom [:p2p :mdns]))
                       state-root-atom (cursor runtime-atom [:state-root])
                       wire-send-fn (fn [req done!]
                                      (let [{:keys [ok? send-fn]} @conn-atom rid (str (:req-id req))]
                                        (if-not (and ok? (fn? send-fn))
                                          (done! (transport-rpc/make-rpc-res rid false {} :wire-not-open))
                                          (let [settled (rt-adapter/make-io-cell false)
                                                t-cell (rt-adapter/make-io-cell nil)
                                                fail-w! (fn [err]
                                                          (when (cas! settled false true)
                                                            (some-> @t-cell js/clearTimeout)
                                                            (swap! process-runtime-atom update :rpc-wire-callbacks dissoc rid)
                                                            (done! (transport-rpc/make-rpc-res rid false {} err))))]
                                            (reset! t-cell (js/setTimeout #(fail-w! :wire-rpc-timeout) 4000))
                                            (swap! process-runtime-atom assoc-in [:rpc-wire-callbacks rid]
                                                   #(when (cas! settled false true) (some-> @t-cell js/clearTimeout) (done! %)))
                                            (try
                                              (let [w (wrap-v2-detailed-or-diag! req (or (:pubkey-hex identity) (:pubkey identity)) sk state-atom identity opts)]
                                                (if (:ok? w) (send-fn (env2/encode-agent-envelope-wire (:envelope w))) (fail-w! (or (:error w) :env2-sign-failed))))
                                              (catch :default _ (fail-w! :wire-send-failed)))))))
                       probe-relay-cap-async! #(query-statusz! state-atom (assoc opts :identity identity :relay-url %1 :relay-only? (boolean (:relay-only? opts))) %2)
                       _ (when-let [rurl (or (:relay-url opts) (:relay-url @state-atom))]
                           (ln-shared/maybe-probe-relay-env2-cap! state-atom opts rurl (.now js/Date) probe-relay-cap-async!))
                       conn-opts (assoc opts :runtime-atom runtime-atom
                                        :wire-open? #(let [c @conn-atom] (boolean (and (:ok? c) (fn? (:send-fn c)) (not (:relay-only? opts)))))
                                        :wire-send! wire-send-fn :probe-relay-env2-cap! probe-relay-cap-async!
                                        :state-atom state-atom :state-root-atom state-root-atom :conn-atom conn-atom
                                        :sync-atom (cursor runtime-atom [:sync]) :event-out event-out :reconnect-fn reconnect-fn
                                        :ingress-peers-atom ingress-peers-atom :p2p-peers-atom p2p-peers-atom
                                        :mdns-atom mdns-atom :mdns-svc mdns-svc :state-file state-file)
                       _ (reset! conn-opts-atom conn-opts)
                       ingress-listener (start-ingress-tcp-listener! identity conn-opts)
                       _ (when (and (pos? p2p-udp-port) (seq stun-servers))
                           (probe-stun-srflx!
                            stun-servers {:state-atom state-atom :timeout-ms 1500}
                            #(when (:ok? %)
                               (let [ip (:ip %) pt (or (:port %) p2p-udp-port)]
                                 (swap! state-atom assoc :srflx-address (str ip ":" pt)
                                        :default-p2p-candidates (stun-proto/build-light-node-p2p-candidates
                                                                 {:mdns-host mdns-host :lan-ip lan-ip :udp-port p2p-udp-port :srflx-ip ip :srflx-port pt :tcp-port ingress-port}))))))
                       ctx {:runtime-atom runtime-atom :state-atom state-atom :state-root-atom state-root-atom :conn-atom conn-atom
                            :events-out events-out :state-dir state-dir :state-file state-file :identity identity :bootstrap bootstrap
                            :ingress-peers-atom ingress-peers-atom :p2p-peers-atom p2p-peers-atom :mdns-atom mdns-atom :conn-opts conn-opts}
                       ctrl-svc (ln-shared/try-nil #(start-control-server! state-dir ctx opts))
                       maint-timer (cursor runtime-atom [:control :maint-timer])
                       stop-updater-atom (cursor runtime-atom [:control :stop-updater])
                       stop-all! (fn []
                                   (some-> @stop-updater-atom ln-shared/try-nil)
                                   (reset-rpc-transport! runtime-atom :shutdown)
                                   (when-let [mt @maint-timer] (ln-shared/try-nil js/clearInterval mt))
                                   (ln-shared/cleanup-serve-resources!
                                    {:release-lock! #(release-serve-lock! state-dir my-lock-pid my-lock-token)
                                     :p2p-peers-atom p2p-peers-atom :ingress-peers-atom ingress-peers-atom :ctrl-svc ctrl-svc
                                     :stop-mdns! (when mdns-svc #(mdns/stop-mdns-service! mdns-svc)) :ingress-listener ingress-listener}))
                       _ (when-let [su (start-light-node-auto-updater! (assoc opts :state-atom state-atom) identity events-out stop-all! #(save-light-state! state-file @state-atom) conn-atom)]
                           (reset! stop-updater-atom su))
                       _ (start-light-event-loop-lag-sampler! (:event-loop-lag-warn-ms opts))
                       watchdog-ms (env-pos-int "BITECHO_SHUTDOWN_WATCHDOG_MS" 5000)
                       hang-ms (env-pos-int "BITECHO_TEST_HANG_SHUTDOWN_MS" 0)
                       graceful-shutdown!
                       (fn []
                         (when (kernel-exec/swap-transition! runtime-atom light-rt/step-shutdown-once)
                           (step-runtime! (runtime/conn-close-event (kernel-exec/driver-state drv) (:genesis-cid @state-atom) "serve"))
                           (let [wd (js/setTimeout #(do (ln-shared/try-nil node-err-json! {:event "diagnose" :reason "shutdown-watchdog-forced-exit" :timeout_ms watchdog-ms}) (.exit js/process 124)) watchdog-ms)]
                             (-> (if (pos? hang-ms) (js/Promise. (fn [r _] (js/setTimeout #(r true) hang-ms))) (js/Promise.resolve true))
                                 (.then #(if (and state-file (not (true? (:migration-deferred? @state-atom)))) (save-light-state-barrier! state-file @state-atom) (js/Promise.resolve false)))
                                 (.catch (fn [_] nil))
                                 (.then (fn [_]
                                          (ln-shared/save-transport-floor! conn-atom state-dir
                                                                           {:floor-file-path #(.join node-path % "transport-floor.edn")
                                                                            :write-utf8! #(.writeFileSync node-fs %1 %2 "utf8")})
                                          (stop-all!) (js/clearTimeout wd) (.exit js/process 0)))))))
                       _ (do (.on js/process "exit" (fn [_] (stop-all!))) (.on js/process "beforeExit" (fn [_] (stop-all!)))
                             (.on js/process "SIGINT" graceful-shutdown!) (.on js/process "SIGTERM" graceful-shutdown!))
                       drain-queue! (fn drain! []
                                      (when-let [line (kernel-exec/swap-transition! runtime-atom light-rt/step-control-complete)]
                                        (handle-serve-line! line ctx (fn [_] (drain!)))))
                       enqueue-line! (fn [line]
                                       (when-not (str/blank? line)
                                         (when-let [nl (kernel-exec/swap-transition! runtime-atom #(light-rt/step-control-enqueue % line))]
                                           (handle-serve-line! nl ctx (fn [_] (drain-queue!))))))
                       _ (reset! maint-timer
                                 (js/setInterval
                                  (fn []
                                    (tick-rpc-timeouts! runtime-atom (.now js/Date))
                                    (ln-shared/run-serve-maintenance-tick!
                                     state-atom conn-atom p2p-peers-atom ingress-peers-atom identity state-file opts
                                     {:save-state-async! save-light-state-async! :send-routed-envelopes! ln-shared/send-routed-envelopes!
                                      :send-routed-envelopes-async! node-send-routed-envelopes-async! :emit! event-out
                                      :dispatch-cmd! #(enqueue-line! (write-json-str %))}))
                                  5000))]
                   (reconnect-fn
                    (fn [conn-res]
                      (emit-json-line! (light-rt/build-serve-ready-event conn-res opts) events-out)
                      (when-let [rurl (when-not (:no-poll? opts) (light-rt/resolve-effective-relay-url opts bootstrap nil))]
                        (when (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys) (:kem-member-keys identity))
                          (let [effs (kernel-exec/swap-transition! state-atom #(let [p (hub-msg/plan-keybox-boot-hydration % {:now-ms (.now js/Date)})] [(:state p) (:effects p)]))]
                            (kernel-exec/exec-effects! (filterv #(= :http/fetch-keybox-bundle (:op %)) effs)
                                                       {:http/fetch-keybox-bundle #(ln-shared/try-nil (fn [] (fetch-keybox-bundle-node! % identity state-atom state-file event-out rurl)))})))
                        (let [sm (cursor runtime-atom [:control :since-mseq]) sb (cursor runtime-atom [:control :since-bseq])
                              pg (cursor runtime-atom [:control :polling?]) pe (cursor runtime-atom [:control :poll-consec-errs])
                              pk (or (:pubkey-hex identity) (:pubkey identity))
                              poll-tick!
                              (fn poll-tick! []
                                (when (cas! pg false true)
                                  (let [subs (or (:subnets opts) (vec (sort (hub-common/effective-subscribed-subnets @state-atom))))
                                        ep (node-synced-epoch state-atom)]
                                    (poll-relay-envelopes!
                                     rurl pk sk (cond-> {:since-seq @sm :since-broadcast-seq @sb :timeout-ms 2000 :state-atom state-atom} ep (assoc :poll-epoch ep) subs (assoc :subnets subs))
                                     (fn [pr]
                                       (let [nd! (fn [p b] (let [{:keys [delay-ms consecutive-errors]} (relay/compute-relay-poll-delay-ms {:poll-res p :consecutive-errors (or @pe 0) :base-delay-ms b :max-delay-ms 30000})] (reset! pe consecutive-errors) delay-ms))]
                                         (js/setTimeout
                                          poll-tick!
                                          (try
                                            (let [{:keys [new-mseq new-bseq had-items?]}
                                                  (ln-shared/ingest-relay-poll-batch!
                                                   pr @sm @sb state-atom state-file identity p2p-peers-atom ingress-peers-atom mdns-atom conn-res rurl
                                                   {:hex->bytes basalt/hex->bytes :opts opts :execute-cache-effects! run-cache-effects-node!
                                                    :fetch-keybox-bundle! fetch-keybox-bundle-node! :save-state-async! save-light-state-async! :event-out event-out
                                                    :dial-p2p-peer! #(dial-p2p-peer! %1 %2 %3 %4 %5 %6 (assoc %7 :conn-atom conn-atom :disco (:disco @conn-atom)) %8)
                                                    :send-routed-envelopes! ln-shared/send-routed-envelopes! :send-routed-envelopes-async! node-send-routed-envelopes-async!
                                                    :submit-relay! #(submit-relay-envelope! %1 %2 {:timeout-ms 5000} (fn [_] nil))})]
                                              (reset! sm new-mseq) (reset! sb new-bseq)
                                              (when had-items?
                                                (let [aep (node-synced-epoch state-atom)]
                                                  (ack-relay-envelopes! rurl pk sk new-mseq (cond-> {:ack-broadcast-seq new-bseq :state-atom state-atom} aep (assoc :poll-epoch aep)))))
                                              (nd! pr (if had-items? 250 1000)))
                                            (catch :default _ (nd! nil 1000))
                                            (finally (reset! pg false))))))))))]
                          (poll-tick!)))
                      (when (boolean (:auto-sync? opts true))
                        (run-auto-sync-tick! state-atom bootstrap identity state-file conn-opts)
                        (js/setInterval #(run-auto-sync-tick! state-atom bootstrap identity state-file conn-opts) sync-interval-ms))
                      (let [rp (p2p-ring/normalize-ring-peers (:p2p-ring-peers opts) (:pubkey-hex identity))]
                        (swap! state-atom update :runtime-ctx merge
                               {:p2p-ring-peers rp :kem-keys-present? (boolean (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys seq) (seq (:kem-member-keys identity))))})
                        (when (seq rp)
                          (js/setInterval #(ln-shared/run-p2p-ring-tick! state-atom rp opts bootstrap p2p-ring/plan-p2p-ring-maintenance
                                                                         (fn [cmd] (enqueue-line! (js/JSON.stringify (clj->js cmd)))))
                                          p2p-ring/default-ring-backoff-base-ms)))
                      (when (schema/non-blank-str? (str cmd-file))
                        (let [cf (str cmd-file) oa (cursor runtime-atom [:control :cmd-offset])]
                          (when-let [p (.dirname node-path cf)] (.mkdirSync node-fs p #js {:recursive true}))
                          (when-not (.existsSync node-fs cf) (.writeFileSync node-fs cf "" "utf8"))
                          (reset! oa (.-size (.statSync node-fs cf)))
                          (js/setInterval #(let [{:keys [lines next-offset]} (try (read-new-cmd-file-lines! cf @oa) (catch :default _ {:lines [] :next-offset @oa}))]
                                             (reset! oa next-offset) (run! enqueue-line! lines)) 50)))
                      (when-not (:no-stdio? opts)
                        (let [rl (.createInterface node-readline #js {:input (.-stdin js/process) :terminal false})]
                          (.on rl "line" enqueue-line!)
                          (.on rl "close" #(when-not (light-args/keep-alive-on-stdin-eof? opts) (js/setTimeout (fn [] (.exit js/process 0)) 100)))))))))))))))))

(defn- fetch-keybox-bundle-node!
  "Bounded runtime executor for `:http/fetch-keybox-bundle` on Node.js when unlocked `:kem-member-keys` exist."
  [eff identity state-atom state-file event-out relay-url]
  (let [mkeys (ln-shared/extract-unlocked-kem-member-keys identity)
        base (when (and (map? mkeys) relay-url (not (str/blank? (str relay-url))))
               (relay/normalize-relay-base-url relay-url))
        sub (:subnet-id eff)
        path (:path eff)
        id-pk (or (:pubkey-hex identity) (:pubkey identity))
        id-sk (or (:privkey-bytes identity) (:key-provider identity))]
    (when (and base (string? sub) (string? path))
      (let [commit! #(ln-shared/commit-keybox-bundle-outcome!
                      state-atom eff % event-out state-file save-light-state-async!)]
        (node-http-get-string-signed!
         state-atom
         (str base "/artifact/v1/pointer?subnet=" (js/encodeURIComponent (str sub))
              "&path=" (js/encodeURIComponent (str path)))
         10000
         {:pk id-pk :sk id-sk :method "GET" :path "/artifact/v1/pointer" :subnet sub}
         (fn [body]
           (let [parsed (when (schema/non-blank-str? body)
                          (or (ln-shared/try-nil fressian/read-edn-bounded body) (parse-json-safe body)))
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
                            actual-cid (ln-shared/try-nil data/compute-cid u8)]
                        (if (not= actual-cid cid)
                          (commit! {:ok? false :error :keybox-bundle-cid-mismatch})
                          (commit! {:ok? true
                                    :body-bytes u8
                                    :member-keys mkeys
                                    :verify-opts (cond-> {:subnet-id sub}
                                                   (seq (get-in @state-atom [:bootstrap :stewards]))
                                                   (assoc :trusted-stewards (get-in @state-atom [:bootstrap :stewards])))})))))))))))))))

(def poll-and-ingest-relay-once!
  "Polls the relay once on Node.js via `ln-shared/poll-and-ingest-relay-once!`."
  (fn [relay-url identity state-atom state-file opts cb]
    (ln-shared/poll-and-ingest-relay-once!
     relay-url identity state-atom state-file opts
     {:poll-relay! poll-relay-envelopes!
      :hex->bytes basalt/hex->bytes
      :execute-cache-effects! run-cache-effects-node!
      :fetch-keybox-bundle! fetch-keybox-bundle-node!
      :dial-p2p-peer! dial-p2p-peer!
      :save-state-async! save-light-state-async!
      :ack-relay! ack-relay-envelopes!}
     cb)))

(defn- build-light-node-io
  "Builds shared Node.js IO adapter map used across `run-one-shot!`, `run-mcp!`, and `run-mcp-http!`."
  [opts]
  (let [submit-envs! (fn [rurl envs cb]
                       (ln-shared/submit-relay-envelopes-sequential! rurl envs submit-relay-envelope! cb))
        delegate-fn! (fn [sd cm o cb]
                       (ln-shared/try-delegate-one-shot-to-daemon!
                        sd cm o
                        {:read-control-json node-read-control-json
                         :prepare-delegation ln-shared/prepare-daemon-delegation
                         :pid-alive? node-shell/pid-alive?
                         :post-ctl-http! node-post-ctl-http!
                         :parse-json parse-json-safe}
                        cb))
        active-cell (rt-adapter/make-io-cell {:id nil :state nil})]
    (merge
     (make-node-artifact-io-callbacks #(:id @active-cell))
     {:emit! emit-json-line!
      :emit-stderr! node-err-json!
      :on-diagnose! node-err-json!
      :finish-exit! (fn [_ code] (exit-after-stdout-drain! code))
      :try-delegate! delegate-fn!
      :try-delegate-to-daemon! delegate-fn!
      :state-file-path #(.join node-path % "state.fressian")
      :load-identity! #(let [id (load-or-create-light-identity! %1 %2)] (swap! active-cell assoc :id id) id)
      :load-bootstrap! #(load-bootstrap-descriptor! %1 (ln-shared/bootstrap-load-opts opts) %2)
      :apply-telemetry! apply-telemetry-cli-opts!
      :load-state! #(load-light-state! %1 (cond-> {} (some? (:min-free-disk-bytes %2)) (assoc :min-free-disk-bytes (:min-free-disk-bytes %2))))
      :on-subnet-blocked! (fn [_] (.exit js/process 1))
      :apply-startup-diagnostics! #(do (when %2 (swap! active-cell assoc :id %2))
                                       (apply-startup-identity-and-load-diagnostics! %1 %2))
      :save-state! save-light-state!
      :send-http-rpc! node-http-rpc-sender!
      :save-state-async! save-light-state-async!
      :make-state-atom #(do (swap! process-runtime-atom assoc :one-shot-core %)
                            (let [a (cursor process-runtime-atom [:one-shot-core])]
                              (swap! active-cell assoc :state a) a))
      :resolve-relay-url #(light-rt/resolve-effective-relay-url %1 %2 (light-args/resolve-relay-url nil))
      :enrich-artifact-cmd-map (fn ([v m] (enrich-artifact-cmd-map v m)) ([v m _] (enrich-artifact-cmd-map v m)))
      :fetch-remote-pointer-seq! #(let [{:keys [id state]} @active-cell]
                                    (fetch-remote-pointer-seq-async! state id %1 %2 %3 %4))
      :fetch-directory-descriptor! fetch-directory-descriptor!
      :sync-account! maybe-sync-account-state!
      :poll-relay-once! poll-and-ingest-relay-once!
      :handle-stage-c-verb! (fn [v m sa id sf rurl o on-done]
                              (handle-node-stage-c-verb! (str v) m sa id (when sf (.dirname node-path (str sf))) sf rurl o on-done))
      :connect-validators! connect-validators!
      :send-and-close! (fn [conn-res envs on-done]
                         (let [close-and-done! (fn [sent?]
                                                 (when-let [n (:node conn-res)] (ln-shared/try-nil api/close! n))
                                                 (on-done sent?))]
                           (if (= :http-relay (:transport conn-res))
                             (ln-shared/send-all-envelopes! (:send-fn conn-res) envs close-and-done!)
                             (let [sent? (ln-shared/send-all-envelopes! (:send-fn conn-res) envs)]
                               (js/setTimeout #(close-and-done! sent?) 50)))))
      :submit-relay-envelopes-async! submit-envs!
      :delay! #(js/setTimeout %2 %1)})))

(def run-one-shot!
  "Executes a single one-shot light-node command on Node.js via `ln-shared/run-one-shot!`."
  (fn [opts]
    (ln-shared/run-one-shot! opts (build-light-node-io opts))))

(def run-daemon!
  "Zero-glue process supervisor managing the Node.js light-node serve daemon,
   delegating shared orchestration to `ln-shared/run-daemon!`."
  (fn [opts]
    (let [tr-boot (verify-node-boot-trusted-root! opts)]
      (if-not (:ok? tr-boot)
        (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
          (inc-diag! err-k)
          (emit-json-line! (ln-shared/trusted-root-boot-error-payload err-k tr-boot))
          (if (:embedded? opts)
            {:ok? false :error err-k}
            (.exit js/process 1)))
        (ln-shared/run-daemon!
         opts
         {:ensure-dir! (fn [sd] (when-not (.existsSync node-fs sd) (.mkdirSync node-fs sd #js {:recursive true})))
          :emit! (fn [m] (emit-json-line! m))
          :check-status! (fn [sd on-st]
                           (ln-shared/check-daemon-status!
                            sd
                            {:read-control-json node-read-control-json
                             :post-ctl-http! node-post-ctl-http!
                             :parse-json parse-json-safe}
                            on-st))
          :read-daemon-pid (fn [sd]
                             (let [pf (.join node-path sd "daemon.pid") cf (.join node-path sd "control.json")]
                               (or (when (.existsSync node-fs pf) (ln-shared/try-nil #(js/parseInt (str/trim (.readFileSync node-fs pf "utf8")) 10)))
                                   (when (.existsSync node-fs cf) (ln-shared/try-nil #(get (parse-json-safe (.readFileSync node-fs cf "utf8")) "pid"))))))
          :kill-pid-and-clean! (fn [sd pid on-done]
                                 (ln-shared/try-nil #(.kill js/process (long pid) "SIGTERM"))
                                 (doseq [f [(.join node-path sd "daemon.pid") (.join node-path sd "control.json")]]
                                   (when (.existsSync node-fs f) (ln-shared/try-nil #(.unlinkSync node-fs f))))
                                 (on-done))
          :spawn-serve! (fn [sd serve-args]
                          (let [pf (.join node-path sd "daemon.pid")
                                lf (.join node-path sd "daemon.log")
                                out-fd (.openSync node-fs lf "a")
                                script (aget (.-argv js/process) 1)
                                child (.spawn node-child-process (.-execPath js/process)
                                              (clj->js (rt-adapter/build-node-spawn-args
                                                        (array-seq (.-execArgv js/process))
                                                        script
                                                        (into ["light-node"] serve-args)))
                                              #js {:detached true :stdio #js ["ignore" out-fd out-fd]})
                                pid (.-pid child)]
                            (.unref child)
                            (.writeFileSync node-fs pf (str pid "\n") "utf8")
                            {:pid pid :alive? #(node-shell/pid-alive? pid)
                             :log-tail-fn #(try (.readFileSync node-fs lf "utf8") (catch :default _ ""))}))
          :delay! (fn [ms f] (js/setTimeout f ms))}
         (fn [res] (.exit js/process (if (false? (get res "ok")) 1 0))))))))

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
     (ln-shared/bootstrap-load-opts opts)
     (fn [b-res]
       (when (and (not (:ok? b-res)) (true? (:require-pqc-identity? opts)))
         (throw (ex-info (str "Bootstrap descriptor verification failed: " (:error b-res))
                         {:type :UntrustedBootstrapDescriptor :error (:error b-res)})))
       (let [bootstrap (when (:ok? b-res) (:descriptor b-res))
             _ (when-not (:ok? b-res)
                 (node-err-json! {"event" "diagnose" "reason" "mcp-bootstrap-load-failed" "error" (str (:error b-res))}))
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
             _ (swap! process-runtime-atom assoc :mcp-core base-state)
             state-atom (cursor process-runtime-atom [:mcp-core])
             effective-relay-url (light-rt/resolve-effective-relay-url opts bootstrap (light-args/resolve-relay-url nil))
             io (build-light-node-io opts)]
         (on-ready {:state-dir state-dir
                    :identity identity
                    :state-atom state-atom
                    :bootstrap bootstrap
                    :effective-relay-url effective-relay-url
                    :io io}))))))

(defn run-mcp-http!
  "Runs the standalone localhost Streamable HTTP Bitecho MCP JSON-RPC 2.0 server via `mcp/handle-mcp-http-request!`."
  [opts]
  (let [bind-res (mcp/validate-mcp-http-bind (:mcp-host opts) (:mcp-port opts))]
    (if-not (:ok? bind-res)
      (do (node-err-json! {"event" "diagnose" "reason" (name (:error bind-res)) "effects" (:effects bind-res)})
          (.exit js/process 1))
      (let [{:keys [host port]} bind-res]
        (init-mcp-context!
         opts
         (fn [{:keys [state-dir identity state-atom bootstrap effective-relay-url io]}]
           (let [mcp-io (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
                 send-json! (fn [^js res status payload origin]
                              (.writeHead res status (clj->js (mcp/mcp-http-response-headers origin)))
                              (.end res (if (some? payload) (write-json-str payload) "")))
                 server
                 (.createServer
                  node-http
                  (fn [^js req ^js res]
                    (let [hdrs (.-headers req)]
                      (mcp/handle-mcp-http-request!
                       {:method (str (or (.-method req) ""))
                        :path (str (or (.-url req) ""))
                        :origin (when hdrs (aget hdrs "origin"))
                        :content-length (mcp/parse-mcp-content-length (when hdrs (aget hdrs "content-length")))}
                       {:host host
                        :port-fn #(when-let [^js srv (:mcp-http-server @process-runtime-atom)] (.-port (.address srv)))
                        :pubkey (:pubkey-hex identity)
                        :subnet-id-fn #(:subnet-id @state-atom)
                        :emit-diag! node-err-json!
                        :send-json! (fn [status payload origin] (send-json! res status payload origin))
                        :send-cors-preflight! (fn [origin]
                                                (.writeHead res 204 (clj->js (mcp/mcp-http-cors-preflight-headers origin)))
                                                (.end res))
                        :send-empty! (fn [status] (.writeHead res status #js {"Content-Length" "0"}) (.end res))
                        :handle-jsonrpc-body-async mcp/handle-mcp-http-jsonrpc-body-async
                        :parse-json parse-json-safe
                        :write-json write-json-str
                        :exec-cmd-async! (fn [cmd-map on-cmd-resp]
                                           (mcp/execute-mcp-command-async!
                                            state-dir state-atom identity bootstrap effective-relay-url
                                            cmd-map opts mcp-io on-cmd-resp))
                        :read-body-async!
                        (fn [max-bytes on-body]
                          (let [chunks (array)
                                body-st (rt-adapter/make-io-cell {:total-bytes 0 :aborted? false})]
                            (.on req "data"
                                 (fn [chunk]
                                   (let [{:keys [total-bytes aborted?]} @body-st]
                                     (when-not aborted?
                                       (let [next-sz (+ total-bytes (.-length chunk))]
                                         (if (> next-sz max-bytes)
                                           (do (swap! body-st assoc :aborted? true)
                                               (.destroy req)
                                               (on-body {:ok? false :bytes next-sz}))
                                           (do (swap! body-st assoc :total-bytes next-sz) (.push chunks chunk))))))))
                            (.on req "end"
                                 (fn []
                                   (when-not (:aborted? @body-st)
                                     (on-body {:ok? true :body (.toString (.concat js/Buffer chunks) "utf8")}))))))}))))]
             (swap! process-runtime-atom assoc :mcp-http-server server)
             (.on server "error"
                  (fn [err]
                    (node-err-json! {"event" "diagnose" "reason" "mcp-http-listen-failed" "error" (.-message err)})
                    (.exit js/process 1)))
             (.listen server port host
                      (fn []
                        (let [actual-port (.-port (.address server))
                              snip (mcp/build-claude-mcp-config-snippet {:host host :port actual-port :state-dir state-dir})]
                          (node-err-json! (mcp/mcp-http-ready-event
                                           {:host host :port actual-port :pubkey (:pubkey-hex identity)
                                            :url (:url snip) :http-config (:http-config snip)}))))))))))))

(def run-mcp!
  "Runs the Node.js Bitecho MCP JSON-RPC 2.0 server over stdio or delegates to `run-mcp-http!`."
  (fn [opts]
    (if (some? (:mcp-port opts))
      (run-mcp-http! opts)
      (let [mcp-st (rt-adapter/make-io-cell {:ctx nil :pending-lines [] :processing? false :closed? false})
            maybe-exit! (fn []
                          (let [{:keys [closed? processing? pending-lines]} @mcp-st]
                            (when (and closed? (not processing?) (empty? pending-lines))
                              (js/setTimeout #(let [s @mcp-st]
                                                (when (and (not (:processing? s)) (empty? (:pending-lines s)))
                                                  (.exit js/process 0)))
                                             20))))
            process-next!
            (fn step! []
              (let [{:keys [ctx processing? pending-lines]} @mcp-st]
                (when (and ctx (not processing?))
                  (if-let [next-line (first pending-lines)]
                    (do
                      (swap! mcp-st #(assoc % :pending-lines (subvec (vec (:pending-lines %)) 1) :processing? true))
                      (let [done-line! (fn [] (swap! mcp-st assoc :processing? false) (step!) (maybe-exit!))
                            {:keys [state-dir identity state-atom bootstrap effective-relay-url io]} ctx
                            mcp-io (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)]
                        (mcp/handle-mcp-jsonrpc-line-async!
                         next-line parse-json-safe write-json-str
                         (fn [cmd-map on-cmd-resp]
                           (mcp/execute-mcp-command-async!
                            state-dir state-atom identity bootstrap effective-relay-url cmd-map opts mcp-io on-cmd-resp))
                         (fn [rpc-resp]
                           (try (when rpc-resp (emit-json-line! rpc-resp))
                                (finally (done-line!)))))))
                    (maybe-exit!)))))
            rl (.createInterface node-readline #js {:input (.-stdin js/process) :terminal false})]
        (.on rl "line" (fn [line] (swap! mcp-st update :pending-lines conj line) (process-next!)))
        (.on rl "close" (fn [] (swap! mcp-st assoc :closed? true) (maybe-exit!)))
        (init-mcp-context! opts (fn [ctx] (swap! mcp-st assoc :ctx ctx) (process-next!)))))))

(def run-light-node-cli!
  "Dispatches Node.js light-node CLI invocation via `ln-shared/run-light-node-cli!`."
  (fn [args]
    (ln-shared/run-light-node-cli!
     args
     {:parse-args parse-light-node-args
      :on-invalid-flags (fn [err] (emit-json-line! err) (exit-after-stdout-drain! 1))
      :on-help (fn [help-resp] (emit-json-line! help-resp) (exit-after-stdout-drain! (ln-shared/response->exit-code help-resp)))
      :mcp run-mcp!
      :daemon run-daemon!
      :ctl run-ctl!
      :serve run-serve!
      :wait-event run-wait-event!
      :one-shot run-one-shot!})))

(defn -main
  "Entrypoint for `node dist/bitecho-light-node.cjs`."
  [& args]
  (run-light-node-cli! (vec args)))

(set! *main-cli-fn* -main)
