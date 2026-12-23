(ns bitecho.shell.light-node
  "Light-node boundary shell for Bitecho.
   Handles CLI invocation, JSONL STDIN/STDOUT serve loop, state persistence
   with atomic rename (0600 permissions), and WebRTC DataChannel agent connections."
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
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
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
            [bitecho.shell.discovery :as discovery]
            [bitecho.shell.identity :as identity]
            [bitecho.shell.jvm :as jvm-shell]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.shell.updater :as updater]
            [bitecho.snapshot.core :as snap]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.sci-repl]
            [bitecho.vcs.checkout :as vcs-checkout]
            [bitecho.vcs.patch :as vcs-patch]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [datachannel.api :as api]
            [datachannel.dtls :as dtls]
            [datachannel.mdns :as mdns])
  (:import [com.sun.net.httpserver HttpHandler HttpServer]
           [java.io BufferedReader ByteArrayOutputStream InputStreamReader PrintWriter RandomAccessFile]
           [java.lang ProcessHandle ProcessBuilder ProcessBuilder$Redirect]
           [java.net DatagramPacket DatagramSocket InetAddress InetSocketAddress StandardSocketOptions URI]
           [java.net.http HttpClient HttpClient$Redirect HttpClient$Version HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.nio ByteBuffer]
           [java.nio.channels DatagramChannel FileChannel]
           [java.nio.charset StandardCharsets]
           [java.nio.file FileAlreadyExistsException FileSystemLoopException Files LinkOption OpenOption StandardCopyOption StandardOpenOption]
           [java.nio.file.attribute BasicFileAttributes PosixFilePermission PosixFilePermissions]
           [java.security SecureRandom]
           [java.time Duration]
           [java.util Arrays]
           [java.util.concurrent Executors LinkedBlockingQueue ThreadFactory TimeUnit]))

(defn execute-structured-devops-plan!
  "BIP-053 M1 structured host-ops executor for JVM light-node shell.
   Strictly gated behind `:enable-peer-devops-admin? true` (default OFF).
   Re-validates via `peer-rpc/build-structured-devops-plan`, spawns directly via
   `ProcessBuilder` (zero shell), bounded timeout & max-bytes, and redacts secrets."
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
        (let [^java.util.List cmd-list (into [(:bin plan)] (:argv plan))
              pb (doto (ProcessBuilder. cmd-list)
                   (.redirectErrorStream true))
              proc (.start pb)
              max-bytes (long (or (:max-bytes plan) 65536))
              timeout-ms (long (or (:timeout-ms plan) 10000))
              finished? (.waitFor proc timeout-ms TimeUnit/MILLISECONDS)]
          (if-not finished?
            (do
              (.destroyForcibly proc)
              {:ok? false
               :op (:op plan)
               :error :devops-admin-exec-timeout})
            (let [raw-bytes (with-open [is (.getInputStream proc)]
                              (.readNBytes is (int (min max-bytes 65536))))
                  out (String. ^bytes raw-bytes StandardCharsets/UTF_8)
                  exit-code (.exitValue proc)]
              (if (zero? exit-code)
                {:ok? true
                 :op (:op plan)
                 :idempotency-key (:idempotency-key plan)
                 :output (peer-rpc/redact-string-secrets out)}
                {:ok? false
                 :op (:op plan)
                 :error :devops-admin-exec-failed
                 :exit-code exit-code
                 :detail (peer-rpc/sanitize-error-detail (peer-rpc/redact-string-secrets out))}))))
        (catch Exception e
          {:ok? false
           :op (:op plan)
           :error :devops-admin-exec-failed
           :detail (peer-rpc/sanitize-error-detail
                    (peer-rpc/redact-string-secrets (or (.getMessage e) (str e))))})))))

(defn- handle-devops-rpc-exec-request!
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
                "now_ms" (System/currentTimeMillis)}
         idem-key (assoc "idempotency_key" idem-key)
         (:ok? res) (assoc "result" (peer-rpc/redact-devops-response
                                     {:op op-kw
                                      :idempotency-key (:idempotency-key res)
                                      :output (:output res)}))
         (not (:ok? res)) (assoc "error" (if (keyword? (:error res))
                                           (name (:error res))
                                           (str (or (:error res) "devops-admin-exec-failed")))))))))

(declare dial-p2p-peer! send-routed-envelopes! fetch-keybox-bundle-jvm! save-light-state-async!)

(defonce ^{:doc "BIP-048 §5.2 Slice B1: Single-authority JVM light-node process runtime root atom
  consolidating mesh-chunk handlers, async snapshot writers, storage/latency telemetry,
  state-load diagnostics, and events-out error counts (5 top-level atoms -> 1)."}
  jvm-light-runtime-atom
  (atom {:mesh-chunk-handlers {}
         :state-writers {}
         :telemetry {:state-save-ms []
                     :ctl-ms []
                     :event-loop-lag-ms []
                     :state-bytes 0
                     :cache-index (cache/init-cache-index)
                     :cache-budget-bytes cache/default-max-cache-bytes
                     :events-log-bytes 0
                     :events-log-max-bytes cli/default-max-events-log-bytes
                     :warn-thresholds status-core/default-latency-thresholds
                     :diagnostics {}}
         :load-diagnostics {}
         :events-out-error-count 0}))

(defn- call-sync-cb! [f]
  (let [box (volatile! nil)] (f #(vreset! box %)) @box))

(defn- try-dispatch-jvm-mesh-chunk-res!
  "Intercepts inbound `:artifact-blob-chunk-res` frames strictly by `:req-id` (BIP-022 Stage D.1)."
  [payload]
  (let [handlers (:mesh-chunk-handlers @jvm-light-runtime-atom)]
    (when (seq handlers)
      (let [decoded (try (hub-pers/thaw-payload payload) (catch Exception _ nil))]
        (when (and (map? decoded) (= :artifact-blob-chunk-res (:type decoded)))
          (when-let [req-id (:req-id decoded)]
            (when-let [^LinkedBlockingQueue q (get handlers req-id)]
              (.offer q decoded)
              true)))))))

(defn- fetch-mesh-chunks-jvm!
  "Executes the bounded synchronous BIP-017a mesh chunk pull over the active JVM DataChannel."
  [conn-atom identity cid eff]
  (let [send-fn (when conn-atom (:send-fn @conn-atom))]
    (if-not (fn? send-fn)
      {:ok? false :reason :mesh-disconnected}
      (let [gen (long (or (:generation eff) 1))
            chunk-bytes (long (or (:chunk-size-bytes eff) deploy/default-mesh-chunk-size-bytes))
            probe-ms (long (or (:probe-timeout-ms eff) deploy/default-mesh-probe-timeout-ms))
            chunk-ms (long (or (:chunk-timeout-ms eff) deploy/default-mesh-chunk-timeout-ms))
            total-ms (long (or (:total-timeout-ms eff) (deploy/compute-mesh-fetch-ceiling-ms 0)))
            req-id (str "jvm-mesh-upd-" gen "-" (subs (str cid) 0 (min 8 (count (str cid)))) "-" (System/currentTimeMillis))
            q (LinkedBlockingQueue.)
            deadline-ms (+ (System/currentTimeMillis) total-ms)
            pk-hex (or (:pubkey-hex identity) (:pubkey identity))
            priv-bs (:privkey-bytes identity)]
        (swap! jvm-light-runtime-atom assoc-in [:mesh-chunk-handlers req-id] q)
        (try
          (loop [asm (deploy/init-mesh-chunk-assembly cid chunk-bytes)
                 offset 0
                 length chunk-bytes
                 wait-ms probe-ms
                 retried? false]
            (let [remaining (- deadline-ms (System/currentTimeMillis))]
              (if (<= remaining 0)
                {:ok? false :reason :mesh-total-timeout}
                (let [req (deploy/build-mesh-chunk-request cid offset length req-id)
                      wire (hub-dispatch/wrap-agent-event-with-opts core-mesh/wrap-agent-event req pk-hex priv-bs nil (select-keys eff [:envelope-v2-emit? :env2-state :peer-id :subnet-subscriber-ids :subnet-min-version :net-uri :mldsa65-signer :to :epoch]))
                      sent-ok? (try (send-fn wire) true (catch Exception _ false))]
                  (if-not sent-ok?
                    {:ok? false :reason :mesh-send-failed}
                    (let [resp (.poll q (min wait-ms remaining) TimeUnit/MILLISECONDS)]
                      (if (nil? resp)
                        (if-not retried?
                          (recur asm offset length chunk-ms true)
                          {:ok? false :reason :mesh-chunk-timeout})
                        (let [step (deploy/reduce-mesh-chunk-response asm resp)]
                          (cond
                            (not (:ok? step))
                            {:ok? false :reason (or (:error step) :mesh-chunk-error)}

                            (:done? step)
                            {:ok? true :bytes (:bytes step)}

                            :else
                            (recur (:state step)
                                   (long (get-in step [:next-req :offset]))
                                   (long (get-in step [:next-req :length]))
                                   chunk-ms
                                   false))))))))))
          (finally
            (swap! jvm-light-runtime-atom update :mesh-chunk-handlers dissoc req-id)))))))

;; -----------------------------------------------------------------------------
;; Shared Process-Wide HTTP Client & UDP Socket Buffer Helpers (P-SOAK-1, P-SOAK-4)
;; -----------------------------------------------------------------------------

(def ^:private shared-http-executor
  (delay
    (Executors/newCachedThreadPool
     (reify ThreadFactory
       (newThread [_ r]
         (doto (Thread. ^Runnable r)
           (.setName "bitecho-shared-http-client")
           (.setDaemon true)))))))

(def ^:private shared-http-client
  (delay
    (-> (HttpClient/newBuilder)
        (.connectTimeout (Duration/ofMillis 5000))
        (.followRedirects HttpClient$Redirect/NORMAL)
        (.executor @shared-http-executor)
        (.build))))

(def ^:private shared-http11-client
  (delay
    (-> (HttpClient/newBuilder)
        (.version HttpClient$Version/HTTP_1_1)
        (.connectTimeout (Duration/ofMillis 5000))
        (.followRedirects HttpClient$Redirect/NORMAL)
        (.executor @shared-http-executor)
        (.build))))

(defn default-http-client
  "Returns the process-wide shared `java.net.http.HttpClient` instance (`BUG-SOAK-01`)."
  ^HttpClient []
  @shared-http-client)

(defn default-http11-client
  "Returns the process-wide shared HTTP/1.1 `java.net.http.HttpClient` instance (`BUG-SOAK-01`)."
  ^HttpClient []
  @shared-http11-client)

(def default-udp-rcvbuf-bytes
  "Default 4 MB UDP socket receive buffer size (`DIAG-SOAK-03`)."
  4194304)

(defn configure-udp-receive-buffer!
  "Configures `SO_RCVBUF` on a `DatagramChannel`, `DatagramSocket`, or `clj-datachannel` node map
   to `buf-bytes` (default 4 MB / `4194304` bytes, `DIAG-SOAK-03`). Never throws."
  ([target]
   (configure-udp-receive-buffer! target default-udp-rcvbuf-bytes))
  ([target ^long buf-bytes]
   (let [sz (int (max 65536 buf-bytes))]
     (try
       (cond
         (instance? DatagramChannel target)
         (do (.setOption ^DatagramChannel target StandardSocketOptions/SO_RCVBUF (Integer/valueOf sz))
             true)

         (instance? java.net.DatagramSocket target)
         (do (.setReceiveBufferSize ^java.net.DatagramSocket target sz)
             true)

         (and (map? target) (instance? clojure.lang.IDeref (:channel target)) @(:channel target))
         (configure-udp-receive-buffer! @(:channel target) sz)

         (and (map? target) (:channel target))
         (configure-udp-receive-buffer! (:channel target) sz)

         :else false)
       (catch Throwable _ false)))))

;; -----------------------------------------------------------------------------
;; Pure State Sanitization & Argument Parsing
;; -----------------------------------------------------------------------------

(defn strip-sensitive-keys
  "Pure helper to remove single-use ECDH `:ephemeral-priv` keys from session state prior to persistence,
   and dissoc transient runtime connection liveness keys so `state.fressian` never persists them.
   Active session `:tx-key` and `:rx-key` are retained under the `0600` POSIX permission boundary of
   `state.fressian` (matching `identity/node-identity.edn`) to support one-shot CLI session resumption (`M2a-1`)."
  [state]
  (hub-pers/strip-sensitive-keys state))

(defn build-one-shot-cmd-map
  "Constructs a JSON command map from parsed CLI arguments via shared `bitecho.light-node.args`."
  [verb args]
  (light-args/build-one-shot-cmd-map
   verb args
   {:parse-json #(try (json/read-str %) (catch Exception _ nil))
    :file-exists? #(.exists (io/file %))
    :read-utf8! #(try (slurp %) (catch Exception _ nil))
    :read-hex! #(try (basalt/bytes->hex (Files/readAllBytes (.toPath (io/file %)))) (catch Exception _ nil))}))

(defn resolve-proxy-url
  "Pure helper resolving proxy URL via shared `bitecho.light-node.args`."
  ([explicit-proxy]
   (resolve-proxy-url explicit-proxy #(System/getenv %)))
  ([explicit-proxy getenv-fn]
   (light-args/resolve-proxy-url explicit-proxy getenv-fn)))

(defn resolve-relay-url
  "Pure helper resolving relay URL via shared `bitecho.light-node.args`."
  ([explicit-relay]
   (resolve-relay-url explicit-relay #(System/getenv %)))
  ([explicit-relay getenv-fn]
   (light-args/resolve-relay-url explicit-relay getenv-fn)))

(defn extract-subverb-and-args
  "Delegates to shared pure `.cljc` `bitecho.light-node.cli/extract-subverb-and-args` (`BIP-037` Wave 2 #2)."
  [tokens]
  (cli/extract-subverb-and-args tokens))

(defn parse-light-node-args
  "Parses light-node command line arguments via shared `bitecho.light-node.args`."
  ([args]
   (parse-light-node-args args #(System/getenv %)))
  ([args getenv-fn]
   (light-args/parse-light-node-args
    args
    {:getenv getenv-fn
     :default-state-dir (str (System/getProperty "user.home") "/.bitecho/light-node")
     :build-cmd-map-fn build-one-shot-cmd-map
     :default-verb nil})))

;; -----------------------------------------------------------------------------
;; State Persistence & Identity Loading
;; -----------------------------------------------------------------------------

(defonce ^:private light-state-save-lock (Object.))

(def ^:private light-state-async-executor
  (delay
    (Executors/newSingleThreadExecutor
     (reify ThreadFactory
       (newThread [_ r]
         (doto (Thread. ^Runnable r)
           (.setName "bitecho-light-state-async-io")
           (.setDaemon true)))))))

(defn record-state-save-latency!
  "BIP-025 §5.3 / F3: Records `save-ms` and `state-bytes` into `jvm-light-runtime-atom` `:telemetry`,
   emitting counted `:state-save-slow` diagnostic when exceeding threshold."
  ([save-ms state-bytes] (record-state-save-latency! save-ms state-bytes nil))
  ([save-ms state-bytes state-atom]
   (let [tm (:telemetry @jvm-light-runtime-atom)
         warn-ms (long (or (get-in tm [:warn-thresholds :state-save-ms])
                           (:state-save-ms status-core/default-latency-thresholds)))
         [next-ring effs] (status-core/record-latency-sample
                           (:state-save-ms tm)
                           save-ms
                           {:max-samples status-core/default-latency-ring-max
                            :warn-ms warn-ms
                            :diag-reason :state-save-slow})]
     (swap! jvm-light-runtime-atom
            update :telemetry
            (fn [m]
              (cond-> (assoc m :state-save-ms next-ring :state-bytes (long (or state-bytes 0)))
                (seq effs) (update-in [:diagnostics :state-save-slow] (fnil inc 0)))))
     (when (and state-atom (seq effs))
       (swap! state-atom update-in [:diagnostics :state-save-slow] (fnil inc 0)))
     effs)))

(defn record-ctl-latency!
  "BIP-025 §5.3 / F3: Records `ctl-ms` into `jvm-light-runtime-atom` `:telemetry`, emitting counted
   `:ctl-latency-high` diagnostic when exceeding threshold."
  ([ctl-ms] (record-ctl-latency! ctl-ms nil nil))
  ([ctl-ms state-atom] (record-ctl-latency! ctl-ms state-atom nil))
  ([ctl-ms state-atom warn-ms-override]
   (let [tm (:telemetry @jvm-light-runtime-atom)
         warn-ms (long (or warn-ms-override
                           (get-in tm [:warn-thresholds :ctl-ms])
                           (:ctl-ms status-core/default-latency-thresholds)))
         [next-ring effs] (status-core/record-latency-sample
                           (:ctl-ms tm)
                           ctl-ms
                           {:max-samples status-core/default-latency-ring-max
                            :warn-ms warn-ms
                            :diag-reason :ctl-latency-high})]
     (swap! jvm-light-runtime-atom
            update :telemetry
            (fn [m]
              (cond-> (assoc m :ctl-ms next-ring)
                (seq effs) (update-in [:diagnostics :ctl-latency-high] (fnil inc 0)))))
     (when (and state-atom (seq effs))
       (swap! state-atom update-in [:diagnostics :ctl-latency-high] (fnil inc 0)))
     effs)))

(defn sample-jvm-os-fd-telemetry
  "Samples current process open FD count (`/proc/self/fd`) and soft NOFILE limit
   (`/proc/self/limits`) on Linux, returning `{:open_fds n :fd_limit_soft m :fd_utilization_pct pct}`
   or `nil` when unavailable."
  []
  (let [open-fds (try
                   (let [f (io/file "/proc/self/fd")]
                     (when (.isDirectory f)
                       (let [entries (.list f)]
                         (when entries (alength entries)))))
                   (catch Exception _ nil))
        limits-txt (try
                     (let [f (io/file "/proc/self/limits")]
                       (when (.exists f) (slurp f)))
                     (catch Exception _ nil))
        fd-limit-soft (:soft (status-core/parse-proc-self-limits-nofile limits-txt))
        fd-util (status-core/compute-fd-utilization-pct open-fds fd-limit-soft)]
    (when (or (number? open-fds) (number? fd-limit-soft))
      {:open_fds open-fds
       :fd_limit_soft fd-limit-soft
       :fd_utilization_pct fd-util})))

(defn check-jvm-fd-pressure!
  "Evaluates live process FD utilization via pure `status-core/evaluate-os-thresholds`.
   On rising-edge `>= 75%` pressure (latched until `< 60%`), increments `:diagnostics :fd-pressure-high`
   in `jvm-light-runtime-atom` and `state-atom` (Rule 5) and emits a structured `fd-pressure-high`
   event to `event-out`. Pure inside `swap!` (CAS-retry safe)."
  [state-atom event-out]
  (when-let [os-fd (sample-jvm-os-fd-telemetry)]
    (let [next-m (:telemetry
                  (swap! jvm-light-runtime-atom
                         update :telemetry
                         (fn [m]
                           (let [[t-st effs] (status-core/evaluate-os-thresholds
                                              (:os-threshold-state m)
                                              os-fd)
                                 fp? (boolean (some #(= :fd-pressure-high (:reason %)) effs))]
                             (cond-> (assoc m
                                            :os-threshold-state t-st
                                            :last-fd-pressure-fire? fp?)
                               fp? (update-in [:diagnostics :fd-pressure-high] (fnil inc 0)))))))]
      (when (:last-fd-pressure-fire? next-m)
        (when state-atom
          (swap! state-atom update-in [:diagnostics :fd-pressure-high] (fnil inc 0)))
        (when event-out
          (when-let [ev (status-core/build-fd-pressure-event os-fd)]
            (event-out ev))))
      os-fd)))

(def ^:private process-binary-sha256
  "BIP-059 Phase A Hygiene (Prism 145): Cached SHA-256 of the running JVM uberjar file
   computed once on first `ctl status` call (0 atoms, 0 per-request disk I/O)."
  (delay
    (try
      (when-let [loc (some-> (class (fn [])) .getProtectionDomain .getCodeSource .getLocation)]
        (let [f (io/file (.toURI loc))]
          (when (and (.exists f) (.isFile f))
            (let [md (java.security.MessageDigest/getInstance "SHA-256")
                  buf (byte-array 65536)]
              (with-open [in (io/input-stream f)]
                (loop []
                  (let [n (.read in buf)]
                    (when (pos? n)
                      (.update md buf 0 n)
                      (recur)))))
              (basalt/bytes->hex (.digest md))))))
      (catch Exception _ nil))))

(defn build-light-runtime-ctx
  "BIP-025 F3 / BIP-026 S6.1: Projects live `jvm-light-runtime-atom` `:telemetry` into
   `runtime-ctx` for `status-core/render-status` (`bitecho.status/v1`), including live host usable disk bytes
   and disk-hydrated `:cache-index-bytes`."
  []
  (let [tm (:telemetry @jvm-light-runtime-atom)
        cs (cache/cache-storage-summary (:cache-index tm))
        state-dir (or (:state-dir tm) ".")
        disk-idx-bytes (try
                         (let [f (io/file (str state-dir) "cache" "index.fressian")]
                           (when (.exists f)
                             (.length f)))
                         (catch Exception _ nil))
        host-free (try
                    (.getUsableSpace (io/file state-dir))
                    (catch Exception _ nil))
        os-fd (sample-jvm-os-fd-telemetry)]
    (cond-> {:storage (cond-> (merge cs
                                     {:state-bytes (long (:state-bytes tm 0))
                                      :cache-index-bytes (long (or disk-idx-bytes (:cache-index-bytes tm) (:cache-index-bytes cs) 0))
                                      :cache-budget-bytes (long (:cache-budget-bytes tm cache/default-max-cache-bytes))
                                      :events-log-bytes (long (:events-log-bytes tm 0))
                                      :events-log-max-bytes (long (:events-log-max-bytes tm cli/default-max-events-log-bytes))})
                        (integer? host-free) (assoc :host-free-disk-bytes (long host-free)))
             :latency {:state-save-ms (:state-save-ms tm)
                       :ctl-ms (:ctl-ms tm)
                       :event-loop-lag-ms (:event-loop-lag-ms tm)}
             :runtime-root {:runtime :jvm
                            :phase (or (:conn-phase tm) :idle)
                            :generation (long (or (:conn-generation tm) 1))
                            :pending_rpc_count (long (or (:pending-rpc-count tm) 0))}}
      os-fd (assoc :os (cond-> os-fd
                         (map? (get-in tm [:os-threshold-state :active]))
                         (assoc :thresholds (get-in tm [:os-threshold-state :active]))))
      @process-binary-sha256 (assoc :binary-sha256 @process-binary-sha256))))

(declare write-cache-blob!)

(defn jvm-http-rpc-sender!
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b: JVM HTTP sender for signed binary Fressian
   storage RPC envelopes to `POST /relay/v1/send`, decoding via shared
   `ln-shared/decode-http-rpc-response`."
  [relay-endpoint ^bytes wire-bytes _rpc-req on-done]
  (try
    (let [req (-> (HttpRequest/newBuilder (URI/create relay-endpoint))
                  (.timeout (Duration/ofMillis 30000))
                  (.header "Content-Type" "application/octet-stream")
                  (.POST (HttpRequest$BodyPublishers/ofByteArray wire-bytes))
                  (.build))
          resp (.send ^HttpClient @shared-http11-client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))
          st (.statusCode resp)
          body-map (try (json/read-str (.body resp)) (catch Exception _ nil))]
      (on-done (ln-shared/decode-http-rpc-response {:status st :body-map body-map})))
    (catch Exception e
      (on-done (ln-shared/decode-http-rpc-response {:error (.getMessage e)})))))

(defn- synced-epoch-from-state
  "Returns positive synced consensus epoch from a light-node state map or atom, else nil."
  [state-or-atom]
  (when state-or-atom
    (let [st (if (instance? clojure.lang.IDeref state-or-atom) @state-or-atom state-or-atom)
          ep (or (get-in st [:account :finalized-epoch]) (:finalized-epoch st) (:epoch st) 0)]
      (when (and (integer? ep) (pos? ep))
        (long ep)))))

(defn- apply-jvm-read-auth-headers
  "Signs BIP A Wave 2 (U5) / Wave 10B `X-Bitecho-Read-Sig` headers onto a `HttpRequest$Builder`
   when `rpc-pk` and `rpc-sk` are available. Emits v2 `X-Bitecho-Read-Epoch` when synced
   `epoch > 0` (unless `force-v1?`), falling back to legacy v1 `X-Bitecho-Read-Ts` on cold boot."
  ([^java.net.http.HttpRequest$Builder bldr rpc-pk rpc-sk method path subnet]
   (apply-jvm-read-auth-headers bldr rpc-pk rpc-sk method path subnet nil false))
  ([^java.net.http.HttpRequest$Builder bldr rpc-pk rpc-sk method path subnet epoch]
   (apply-jvm-read-auth-headers bldr rpc-pk rpc-sk method path subnet epoch false))
  ([^java.net.http.HttpRequest$Builder bldr rpc-pk rpc-sk method path subnet epoch force-v1?]
   (when (and (string? rpc-pk) (not (str/blank? rpc-pk)) (bytes? rpc-sk))
     (let [ts (System/currentTimeMillis)
           nonce (str ts "-" (java.util.UUID/randomUUID))
           hdrs (core-infra/sign-http-read-auth
                 rpc-sk rpc-pk
                 {:method method
                  :path path
                  :subnet subnet
                  :timestamp-ms ts
                  :epoch epoch
                  :nonce nonce
                  :force-v1? (boolean force-v1?)})]
       (doseq [[k v] hdrs]
         (.header bldr (str k) (str v)))))
   bldr))

(defn- jvm-resp-error-body-str
  [resp]
  (try
    (let [b (.body resp)]
      (cond
        (string? b) b
        (bytes? b) (String. ^bytes b StandardCharsets/UTF_8)
        (instance? java.io.InputStream b)
        (with-open [^java.io.InputStream is b]
          (String. (.readAllBytes is) StandardCharsets/UTF_8))
        :else nil))
    (catch Exception _ nil)))

(defn- send-jvm-signed-get!
  "Wave 10B-r2: Sends a signed HTTP GET with v2 `X-Bitecho-Read-Epoch` when synced; if an N-1
   Wave 9 relay returns an exact legacy 403 rejection (`should-fallback-http-auth-v1?`), records
   counted Rule 5 `:http-auth-v1-n1-fallback` and retries ONCE with legacy v1."
  [^HttpClient client state-atom url rpc-pk rpc-sk path subnet timeout-ms body-handler]
  (let [ep (synced-epoch-from-state state-atom)
        has-creds? (and (string? rpc-pk) (not (str/blank? rpc-pk)) (bytes? rpc-sk))
        send-once (fn [force-v1?]
                    (let [bldr (-> (HttpRequest/newBuilder (URI/create url))
                                   (.timeout (Duration/ofMillis (long timeout-ms)))
                                   (.GET))]
                      (apply-jvm-read-auth-headers bldr rpc-pk rpc-sk "GET" path subnet ep force-v1?)
                      (.send client (.build bldr) body-handler)))
        resp (send-once false)]
    (if (and has-creds? ep (= 403 (.statusCode resp)))
      (let [err-body (jvm-resp-error-body-str resp)]
        (if (core-infra/should-fallback-http-auth-v1?
             {:kind :read :status 403 :body-str err-body})
          (do
            (when state-atom
              (swap! state-atom core-infra/bump-diagnostic-counter :http-auth-v1-n1-fallback))
            (send-once true))
          resp))
      resp)))

(defn fetch-and-hydrate-artifact-blob!
  "BIP-026 S3.1 + BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b: Fail-closed read-through fetch
   for `artifact-get --cid` / `storage-get` on local cache miss. When signing credentials
   are supplied in `rpc-opts`, prefers signed `:blob-get-chunk` storage RPC (wire-first
   with `/relay/v1/send` fallback) and falls back to legacy HTTP `GET /artifact/v1/blob/<cid>`
   during the shadow soak window. Always verifies `data/compute-cid` against `cid`, and
   enforces optional `:max-bytes` before full allocation or disk caching."
  ([state-dir state-atom relay-url cid]
   (fetch-and-hydrate-artifact-blob! state-dir state-atom relay-url cid nil))
  ([state-dir state-atom relay-url cid rpc-opts]
   (let [base (when (and (string? relay-url) (not (str/blank? relay-url)))
                (or (relay/normalize-relay-base-url relay-url)
                    (str/replace (str/trim relay-url) #"/+$" "")))
         rpc-pk (or (:pubkey-hex rpc-opts) (:pubkey rpc-opts))
         rpc-sk (:privkey-bytes rpc-opts)
         max-b (when-let [mb (:max-bytes rpc-opts)] (long mb))]
     (if-not (and base (string? cid) (not (str/blank? cid)))
       {:ok? false :error "missing-artifact" :attempted (if base [base] [])}
       (let [rpc-hit (when (and (string? rpc-pk) (bytes? rpc-sk))
                       (call-sync-cb!
                        #(ln-shared/storage-rpc-get-blob!
                          state-atom
                          {:cid cid
                           :subnet (:subnet rpc-opts)
                           :voucher (:voucher rpc-opts)
                           :spend-dac-id (:spend-dac-id rpc-opts)
                           :max-bytes max-b}
                          {:pubkey-hex rpc-pk
                           :privkey-bytes rpc-sk
                           :relay-url base
                           :relay-only? true
                           :wire-available? false}
                          {:send-http-rpc! jvm-http-rpc-sender!}
                          %)))]
         (cond
           (:ok? rpc-hit)
           (let [^bytes bs (:bytes rpc-hit)]
             (if (and max-b (> (alength bs) max-b))
               {:ok? false :error "vcs-checkout-too-large" :error-kw :vcs-checkout-too-large
                :bytes (alength bs) :max-bytes max-b :attempted [(str base "/relay/v1/send")]}
               (let [blob (data/make-blob bs (or (:media-type rpc-hit) "application/octet-stream"))]
                 (when state-dir
                   (try (write-cache-blob! state-dir cid bs) (catch Exception _ nil)))
                 (when state-atom
                   (swap! state-atom assoc-in [:artifact-blobs cid] blob))
                 {:ok? true :cid cid :bytes bs :blob blob :source (str base "/relay/v1/send") :transport (:transport rpc-hit)})))

           (= :vcs-checkout-too-large (:error rpc-hit))
           {:ok? false
            :error "vcs-checkout-too-large"
            :error-kw :vcs-checkout-too-large
            :bytes (:bytes rpc-hit)
            :max-bytes max-b
            :attempted [(str base "/relay/v1/send")]}

           (= :blob-cid-mismatch (:error rpc-hit))
           {:ok? false
            :error "blob-cid-mismatch"
            :expected-cid cid
            :actual-cid (:actual-cid rpc-hit)
            :attempted [(str base "/relay/v1/send")]}

           :else
           (try
             (let [sub-for-auth (or (:subnet rpc-opts) (when state-atom (:subnet-id @state-atom)))
                   blob-path (str "/artifact/v1/blob/" cid)
                   url (str base blob-path
                            (when (and (string? sub-for-auth) (not (str/blank? sub-for-auth)))
                              (str "?subnet=" (java.net.URLEncoder/encode sub-for-auth "UTF-8"))))
                   resp (send-jvm-signed-get! @shared-http11-client state-atom url rpc-pk rpc-sk blob-path sub-for-auth 15000
                                              (HttpResponse$BodyHandlers/ofInputStream))
                   status (.statusCode resp)]
               (with-open [^java.io.InputStream is (.body resp)]
                 (if (not= 200 status)
                   {:ok? false :error "missing-artifact" :status status :attempted [url]}
                   (let [cl-opt (.firstValueAsLong (.headers resp) "content-length")]
                     (if (and max-b (.isPresent cl-opt) (> (.getAsLong cl-opt) max-b))
                       {:ok? false
                        :error "vcs-checkout-too-large"
                        :error-kw :vcs-checkout-too-large
                        :bytes (.getAsLong cl-opt)
                        :max-bytes max-b
                        :attempted [url]}
                       (let [buf (byte-array (int (min 65536 (if max-b (max 1 (inc max-b)) 65536))))
                             baos (ByteArrayOutputStream.)]
                         (loop [total 0]
                           (let [n (.read is buf)]
                             (if (neg? n)
                               (let [^bytes bs (.toByteArray baos)
                                     actual-cid (data/compute-cid bs)]
                                 (if (not= actual-cid cid)
                                   (do
                                     (when state-atom
                                       (swap! state-atom update-in [:diagnostics :remote-blob-cid-mismatch] (fnil inc 0)))
                                     {:ok? false
                                      :error "blob-cid-mismatch"
                                      :expected-cid cid
                                      :actual-cid actual-cid
                                      :attempted [url]})
                                   (let [blob (data/make-blob bs)]
                                     (when state-dir
                                       (try (write-cache-blob! state-dir cid bs) (catch Exception _ nil)))
                                     (when state-atom
                                       (swap! state-atom assoc-in [:artifact-blobs cid] blob))
                                     {:ok? true :cid cid :bytes bs :blob blob :source url})))
                               (let [nt (+ total (long n))]
                                 (if (and max-b (> nt max-b))
                                   {:ok? false
                                    :error "vcs-checkout-too-large"
                                    :error-kw :vcs-checkout-too-large
                                    :bytes nt
                                    :max-bytes max-b
                                    :attempted [url]}
                                   (do
                                     (.write baos buf 0 n)
                                     (recur nt)))))))))))))
             (catch Exception e
               {:ok? false :error "missing-artifact" :detail (.getMessage e) :attempted [base]}))))))))

(defn fetch-and-hydrate-artifact-pointer!
  "P0 Pointer-Layer Read-Through + BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b:
   Fetches a signed pointer across `relay-urls` (preferring signed `:pointer-get` RPC
   when `rpc-opts` supplies signing credentials, falling back to legacy HTTP
   `GET <base>/artifact/v1/pointer`), verifies signature + subnet + path fail-closed via
   `core-infra/verify-fetched-artifact-pointer`, and hydrates `[:artifact-pointers [subnet norm-path]]`."
  ([state-atom relay-urls subnet path]
   (fetch-and-hydrate-artifact-pointer! state-atom relay-urls subnet path nil))
  ([state-atom relay-urls subnet path rpc-opts]
   (let [norm-path (when (string? path) (str/replace (str/trim path) #"^/+" ""))
         norm-sub (when (and (string? subnet) (not (str/blank? subnet))) (str/trim subnet))
         urls (remove str/blank? (map #(when (string? %)
                                         (or (relay/normalize-relay-base-url %)
                                             (str/replace (str/trim %) #"/+$" "")))
                                      relay-urls))
         rpc-pk (or (:pubkey-hex rpc-opts) (:pubkey rpc-opts))
         rpc-sk (:privkey-bytes rpc-opts)]
     (if-not (and (not (str/blank? (str norm-path))) (seq urls))
       {:ok? false :error :missing-pointer-params}
       (loop [rem urls]
         (if (empty? rem)
           {:ok? false :error :pointer-not-found}
           (let [base (first rem)
                 rpc-res (when (and (string? rpc-pk) (bytes? rpc-sk))
                           (let [res (call-sync-cb!
                                      #(ln-shared/storage-rpc-pointer-get!
                                        state-atom
                                        {:subnet (or norm-sub config/default-network-uri)
                                         :path norm-path
                                         :voucher (:voucher rpc-opts)
                                         :spend-dac-id (:spend-dac-id rpc-opts)}
                                        {:pubkey-hex rpc-pk
                                         :privkey-bytes rpc-sk
                                         :relay-url base
                                         :relay-only? true
                                         :wire-available? false}
                                        {:send-http-rpc! jvm-http-rpc-sender!}
                                        %))]
                             (when (:ok? res)
                               (let [raw-ptr (or (get-in res [:data :pointer]) (:data res))
                                     hyd (if state-atom
                                           (let [hb (volatile! nil)]
                                             (swap! state-atom
                                                    (fn [st]
                                                      (let [h (hub-storage/hydrate-fetched-artifact-pointer st norm-sub norm-path raw-ptr)]
                                                        (vreset! hb h)
                                                        (:state h))))
                                             @hb)
                                           (hub-storage/hydrate-fetched-artifact-pointer
                                            (hub-pers/init-light-state {:pubkey (or rpc-pk "")} {})
                                            norm-sub norm-path raw-ptr))]
                                 (cond
                                   (:ok? hyd)
                                   {:ok? true :pointer (:pointer hyd) :source (str base "/relay/v1/send") :transport (:transport res)}
                                   (= :stale-remote-pointer (:error hyd))
                                   {:ok? false :stale? true :pointer (:pointer hyd) :source (str base "/relay/v1/send") :transport (:transport res)}
                                   :else nil)))))
                 res (or rpc-res
                         (let [eff-sub (or norm-sub config/default-network-uri)
                               q-sub (java.net.URLEncoder/encode eff-sub "UTF-8")
                               q-path (java.net.URLEncoder/encode norm-path "UTF-8")
                               url (str base "/artifact/v1/pointer?subnet=" q-sub "&path=" q-path)]
                           (try
                             (let [resp (send-jvm-signed-get! @shared-http11-client state-atom url rpc-pk rpc-sk "/artifact/v1/pointer" eff-sub 15000
                                                              (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))
                                   status (.statusCode resp)]
                               (when (= 200 status)
                                 (let [body (.body resp)
                                       parsed (or (try (edn/read-string body) (catch Exception _ nil))
                                                  (try (json/read-str body) (catch Exception _ nil)))
                                       raw-ptr (when (map? parsed) (or (:pointer parsed) (get parsed "pointer") parsed))
                                       hyd (if state-atom
                                             (let [hb (volatile! nil)]
                                               (swap! state-atom
                                                      (fn [st]
                                                        (let [h (hub-storage/hydrate-fetched-artifact-pointer st norm-sub norm-path raw-ptr)]
                                                          (vreset! hb h)
                                                          (:state h))))
                                               @hb)
                                             (hub-storage/hydrate-fetched-artifact-pointer
                                              (hub-pers/init-light-state {:pubkey (or rpc-pk "")} {})
                                              norm-sub norm-path raw-ptr))]
                                   (cond
                                     (:ok? hyd) {:ok? true :pointer (:pointer hyd) :source url}
                                     (= :stale-remote-pointer (:error hyd)) {:ok? false :stale? true :pointer (:pointer hyd) :source url}
                                     :else nil))))
                             (catch Exception _ nil))))]
             (cond
               (:ok? res) res
               (:stale? res) res
               :else (recur (rest rem))))))))))

(defn- fetch-keybox-bundle-jvm!
  "Bounded runtime executor for `:http/fetch-keybox-bundle` on JVM when unlocked `:kem-member-keys` exist."
  [eff identity state-atom state-file event-out relay-url]
  (when-let [mkeys (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys)
                       (:kem-member-keys identity))]
    (when (and (map? mkeys) relay-url (not (str/blank? (str relay-url))))
      (let [sub (:subnet-id eff)
            path (:path eff)
            state-dir (when (string? state-file) (.getParent (io/file state-file)))
            rpc-opts (cond-> {:pubkey-hex (or (:pubkey-hex identity) (:pubkey identity))
                              :privkey-bytes (:privkey-bytes identity)}
                       (string? sub) (assoc :subnet sub))
            ptr-res (when (and (string? sub) (string? path))
                      (fetch-and-hydrate-artifact-pointer! state-atom [relay-url] sub path rpc-opts))
            blob-res (when (:ok? ptr-res)
                       (fetch-and-hydrate-artifact-blob! state-dir state-atom relay-url (get-in ptr-res [:pointer :pointer/target]) rpc-opts))
            outcome (if (:ok? blob-res)
                      {:ok? true
                       :body-bytes (:bytes blob-res)
                       :member-keys mkeys
                       :verify-opts (cond-> {:subnet-id sub}
                                      (seq (get-in @state-atom [:bootstrap :stewards]))
                                      (assoc :trusted-stewards (get-in @state-atom [:bootstrap :stewards])))}
                      {:ok? false
                       :error (keyword (or (:error blob-res) (:error ptr-res) :keybox-bundle-fetch-failed))})
            res-atom (volatile! nil)]
        (swap! state-atom
               (fn [st]
                 (let [c (hub-dispatch/commit-keybox-bundle-fetch-outcome st eff outcome)]
                   (vreset! res-atom c)
                   (:state c))))
        (when-let [c @res-atom]
          (doseq [ev (:stdout-events c)]
            (when event-out (event-out ev)))
          (when state-file
            (try (save-light-state-async! state-file @state-atom)
                 (catch Exception _ nil))))))))

(defn save-light-state!
  "Persists sanitized light-node state via cross-platform Fressian (`state.fressian`)
   with atomic move and 0600 permissions (`M2a-2`: writes strictly to `state-file` without
   dual-writing Fressian bytes into legacy `state.nippy`).
   BIP-025 F2: Refuses to overwrite legacy `state.fressian` when `:migration-deferred?` is true,
   preserving unmigrated blobs and the restart retry path with zero silent data loss.
   Synchronous entry point reserved for one-shot CLI commands and graceful shutdown flushes."
  [state-file state]
  (when (and (some? state-file) (not (str/blank? (str state-file))))
    (if (true? (:migration-deferred? state))
      (do
        (swap! jvm-light-runtime-atom update-in [:telemetry :diagnostics :state-save-deferred-pending-migration] (fnil inc 0))
        false)
      (locking light-state-save-lock
        (let [t0 (System/currentTimeMillis)
              f (io/file state-file)
              sanitized (state-root/sanitize-state-root-for-persistence state)
              encoded (hub-pers/encode-light-state sanitized)]
          (jvm-shell/write-atomic-fsync! (.getAbsolutePath f) encoded)
          (record-state-save-latency! (max 0 (- (System/currentTimeMillis) t0)) (alength ^bytes encoded))
          true)))))

(defn- dispatch-light-writer-effects!
  [path-key effects]
  (doseq [eff effects]
    (when (= :write-snapshot (:effect eff))
      (let [gen (:generation eff)
            ep (:epoch eff)
            st-to-save (:payload eff)]
        (.execute ^java.util.concurrent.ExecutorService @light-state-async-executor
                  ^Runnable (fn []
                              (let [ok? (try
                                          (save-light-state! path-key st-to-save)
                                          true
                                          (catch Exception _ false))
                                    next-effs (volatile! [])]
                                (swap! jvm-light-runtime-atom
                                       update-in [:state-writers path-key]
                                       (fn [wst]
                                         (let [[wst' effs] (snap/transition-writer
                                                            (or wst (snap/init-writer-state {:node-id "light-node"}))
                                                            (if ok?
                                                              {:type :write-succeeded :generation gen :epoch ep}
                                                              {:type :write-failed :generation gen :epoch ep :error :io-error}))]
                                           (vreset! next-effs effs)
                                           wst')))
                                (dispatch-light-writer-effects! path-key @next-effs))))))))

(defn save-light-state-async!
  "Coalesces and offloads runtime `state.fressian` writes onto a dedicated daemon I/O thread
   using `bitecho.snapshot.core/transition-writer` so Netty/WebRTC/relay threads never block on disk I/O
   (BIP-014 / P-ASYNC-3)."
  [state-file state]
  (when (and (some? state-file) (not (str/blank? (str state-file))))
    (let [path-key (str state-file)
          ep (long (or (:epoch state) 0))
          effs-box (volatile! [])]
      (swap! jvm-light-runtime-atom
             update-in [:state-writers path-key]
             (fn [wst]
               (let [[wst' effs] (snap/transition-writer
                                  (or wst (snap/init-writer-state {:node-id "light-node"}))
                                  {:type :request-write
                                   :epoch ep
                                   :payload state})]
                 (vreset! effs-box effs)
                 wst')))
      (dispatch-light-writer-effects! path-key @effs-box)
      true)))

(declare execute-conn-effects! apply-conn-event!)

(defn get-light-state-load-diagnostics
  "Returns counted diagnostic counters recorded during light-node state loading."
  []
  (:load-diagnostics @jvm-light-runtime-atom))

(defn- cache-blobs-root
  [state-dir]
  (io/file (str state-dir) "cache" "blobs"))

(defn- cache-index-file
  [state-dir]
  (io/file (str state-dir) "cache" "index.fressian"))

(defn write-cache-blob!
  "BIP-025 §2.1: Atomically writes raw blob bytes to `<state-dir>/cache/blobs/<2>/<cid>` (`0600`).
   Skips rewrite if an identical verified blob already exists on disk (crash-restart idempotency)."
  [state-dir cid ^bytes bs]
  (when-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (io/file (cache-blobs-root state-dir) shard norm-cid)]
      (if (and (.exists dest)
               (= (.length dest) (long (alength bs)))
               (try
                 (= norm-cid (data/compute-cid (Files/readAllBytes (.toPath dest))))
                 (catch Exception _ false)))
        {:ok? true :cid norm-cid :skipped? true :path (.getAbsolutePath dest)}
        (do
          (jvm-shell/write-atomic-fsync! (.getAbsolutePath dest) bs)
          {:ok? true :cid norm-cid :skipped? false :path (.getAbsolutePath dest)})))))

(defn save-cache-index!
  "BIP-025 §2.2 (Axiom A2): Atomically persists `<state-dir>/cache/index.fressian` (`0600`)."
  [state-dir cache-index]
  (let [idx-f (cache-index-file state-dir)
        encoded (fressian/encode-wire-uncompressed cache-index)]
    (jvm-shell/write-atomic-fsync! (.getAbsolutePath idx-f) encoded)
    {:ok? true :bytes (alength ^bytes encoded) :path (.getAbsolutePath idx-f)}))

(defn delete-cache-blob!
  "BIP-025 F1: Unlinks an evicted CID from `<state-dir>/cache/blobs/<2>/<cid>`."
  [state-dir cid]
  (when-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [f (io/file (cache-blobs-root state-dir) shard norm-cid)]
      (when (.exists f)
        (io/delete-file f true))
      {:ok? true :cid norm-cid})))

(defn execute-cache-effects!
  "BIP-025 F1: Drains pure `:cache-effects` (`:cache-put`) emitted by `light_node/core` reducers:
   1. Writes each blob atomically to `<state-dir>/cache/blobs/<2>/<cid>` (`0600`).
   2. Records entry in `jvm-light-runtime-atom` `:telemetry :cache-index` via `cache/record-put`.
   3. Runs `cache/plan-evictions`, unlinks evicted files from disk, and emits counted `:diagnose` events.
   4. Persists `<state-dir>/cache/index.fressian`.
   5. Bounds/drops live `:blobs` in `state-atom` (`cache/prune-inline-hot-blobs`) so RSS stays flat."
  ([state-dir cache-effects state-atom]
   (execute-cache-effects! state-dir cache-effects state-atom nil))
  ([state-dir cache-effects state-atom opts]
   (when (and (some? state-dir) (seq cache-effects))
     (let [max-budget (long (or (:max-cache-bytes opts)
                                (get-in @jvm-light-runtime-atom [:telemetry :cache-budget-bytes])
                                cache/default-max-cache-bytes))
           max-hot (long (or (:max-hot-blobs opts) 0))
           st-snap (when state-atom @state-atom)
           pinned (set (or (:pinned-cids opts) (:pinned-cids st-snap) #{}))
           active (core-record/collect-state-pinned-cids st-snap (:external-pinned-cids opts))]
       (doseq [eff cache-effects]
         (when (= :cache-put (:effect eff))
           (let [cid (cache/normalize-cid (:cid eff))
                 blob (:blob eff)
                 bs (or (:blob/bytes blob) (:bytes eff))
                 sz (long (or (:size-bytes eff) (when bs (fressian/count-bytes bs)) 0))
                 mt (or (:media-type eff) (:blob/media-type blob) "application/octet-stream")
                 tier (or (:tier eff) (cache/classify-tier cid pinned active))]
             (when (and cid bs)
               (write-cache-blob! state-dir cid bs)
               (swap! jvm-light-runtime-atom update-in [:telemetry :cache-index] cache/record-put
                      {:cid cid :size-bytes sz :media-type mt :tier tier})))))
       (let [host-free (if (contains? opts :host-free-bytes)
                         (:host-free-bytes opts)
                         (try (.getUsableSpace (io/file state-dir)) (catch Exception _ nil)))
             ev-res (cache/plan-evictions (get-in @jvm-light-runtime-atom [:telemetry :cache-index])
                                          {:max-cache-bytes max-budget
                                           :host-free-bytes host-free
                                           :min-free-disk-bytes (or (:min-free-disk-bytes opts) 0)
                                           :pinned-cids pinned
                                           :active-pointer-cids active})]
         (swap! jvm-light-runtime-atom assoc-in [:telemetry :cache-index] (:cache-index ev-res))
         (doseq [eff (:effects ev-res)]
           (case (:effect eff)
             :cache-delete (delete-cache-blob! state-dir (:cid eff))
             :diagnose (let [r (:reason eff)]
                         (swap! jvm-light-runtime-atom update-in [:telemetry :diagnostics r] (fnil inc 0))
                         (when state-atom
                           (swap! state-atom update-in [:diagnostics r] (fnil inc 0))))
             nil))
         (try (save-cache-index! state-dir (:cache-index ev-res)) (catch Exception _ nil))
         (when state-atom
           (swap! state-atom cache/prune-inline-hot-blobs max-hot))
         {:ok? true
          :evicted (:evicted ev-res)
          :cache-index (:cache-index ev-res)
          :effects (:effects ev-res)})))))

(defn hydrate-cache-blob!
  "BIP-025 F1: Read-through hydration for JVM local blob cache.
   Checks hot `(:blobs @state-atom)` first; on miss, reads `<state-dir>/cache/blobs/<2>/<cid>`,
   verifies `sha256 == cid`, increments GDSF hit count (`cache/record-hit`) and persists index,
   or emits counted `:cache-miss` diagnostic on miss."
  [state-dir cid state-atom]
  (let [norm-cid (cache/normalize-cid cid)
        hot-blob (when (and norm-cid state-atom) (get-in @state-atom [:blobs norm-cid]))]
    (cond
      (nil? norm-cid)
      (do
        (swap! jvm-light-runtime-atom update-in [:telemetry :diagnostics :cache-miss] (fnil inc 0))
        (when state-atom (swap! state-atom update-in [:diagnostics :cache-miss] (fnil inc 0)))
        {:ok? false :error :cache-miss :cid cid})

      (some? hot-blob)
      (do
        (swap! jvm-light-runtime-atom update-in [:telemetry :cache-index] cache/record-hit norm-cid)
        {:ok? true :blob hot-blob :hydrated? false :cid norm-cid})

      :else
      (let [[shard _] (cache/cid-shard-relpath norm-cid)
            f (io/file (cache-blobs-root state-dir) shard norm-cid)]
        (if-let [bs (when (.exists f)
                      (try
                        (let [raw (Files/readAllBytes (.toPath f))]
                          (when (= norm-cid (data/compute-cid raw)) raw))
                        (catch Exception _ nil)))]
          (let [mt (or (get-in @jvm-light-runtime-atom [:telemetry :cache-index :entries norm-cid :media-type])
                       "application/octet-stream")
                blob {:blob/cid norm-cid :blob/bytes bs :blob/media-type mt}]
            (swap! jvm-light-runtime-atom update-in [:telemetry :cache-index] cache/record-hit norm-cid)
            (try (save-cache-index! state-dir (get-in @jvm-light-runtime-atom [:telemetry :cache-index])) (catch Exception _ nil))
            {:ok? true :blob blob :hydrated? true :cid norm-cid})
          (do
            (swap! jvm-light-runtime-atom update-in [:telemetry :diagnostics :cache-miss] (fnil inc 0))
            (when state-atom (swap! state-atom update-in [:diagnostics :cache-miss] (fnil inc 0)))
            {:ok? false :error :cache-miss :cid norm-cid}))))))

(defn maybe-hydrate-state-for-read!
  "BIP-025 F7 + BIP-026 S3: Production read-through hydration for JVM `storage-get` / `artifact-get`.
   If the target CID is absent from hot `:blobs`/`:storage-blobs`/`:artifact-blobs`, hydrates
   it from `<state-dir>/cache/blobs/<2>/<cid>`, updates GDSF hit count (`cache/record-hit`),
   and on local cache miss for `artifact-get` with `relay-urls`, performs fail-closed HTTP
   read-through (`fetch-and-hydrate-artifact-blob!`) verifying `data/compute-cid`."
  ([state-dir state-atom eff-verb cmd-map]
   (maybe-hydrate-state-for-read! state-dir state-atom eff-verb cmd-map nil nil))
  ([state-dir state-atom eff-verb cmd-map relay-urls]
   (maybe-hydrate-state-for-read! state-dir state-atom eff-verb cmd-map relay-urls nil))
  ([state-dir state-atom eff-verb cmd-map relay-urls rpc-opts]
   (let [urls (or (seq relay-urls)
                  (seq (remove str/blank? [(get cmd-map "relay_url") (get cmd-map "relay")])))
         raw-cid (or (get cmd-map "cid") (:cid cmd-map))
         explicit-cid (when (and (some? raw-cid) (not (str/blank? (str raw-cid))))
                        (str/lower-case (str/trim (str raw-cid))))
         local-only? (boolean (or (true? (get cmd-map "local_only"))
                                  (true? (get cmd-map "local-only"))
                                  (true? (:local-only cmd-map))
                                  (true? (:local-only? cmd-map))))
         sync-plan (when (= eff-verb "artifact-get")
                     (hub-storage/plan-artifact-get-pointer-sync @state-atom cmd-map (boolean (seq urls))))
         req-path (or (get cmd-map "path") (:path cmd-map))
         norm-path (when (and (some? req-path) (not (str/blank? (str req-path))))
                     (let [p (str/replace (str/trim (str req-path)) #"^/+" "")]
                       (when-not (str/blank? p) p)))
         req-sub (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id")
                          (:subnet-id cmd-map) (:subnet-id @state-atom) config/default-network-uri))
         cached-ptr-cid (when (and (= eff-verb "artifact-get") (nil? explicit-cid))
                          (or (when norm-path
                                (get-in @state-atom [:artifact-pointers [req-sub norm-path] :pointer/target]))
                              (cache/resolve-read-target-cid @state-atom eff-verb cmd-map)))
         sync-attempted? (volatile! false)]
     (when (and (= eff-verb "artifact-get")
                (:sync-pointer? sync-plan)
                norm-path)
       (let [ptr-res (fetch-and-hydrate-artifact-pointer! state-atom urls req-sub norm-path rpc-opts)]
         (cond
           (or (:ok? ptr-res) (:stale? ptr-res))
           (vreset! sync-attempted? true)

           (and (not (:fail-closed? sync-plan)) cached-ptr-cid)
           (do
             (swap! state-atom update-in [:diagnostics :artifact-get-pointer-sync-fallback] (fnil inc 0))
             (vreset! sync-attempted? true))

           :else
           nil)))
     (let [st @state-atom
           chain-cids (if state-dir (cache/resolve-read-chain-cids st eff-verb cmd-map) [])
           hydrate-manifest-if-needed
           (fn [cur-st blob-or-bytes]
             (let [raw-bs (if (map? blob-or-bytes) (:blob/bytes blob-or-bytes) blob-or-bytes)
                   mval (when raw-bs (chunk-const/try-parse-chunk-manifest-bytes raw-bs))]
               (if-not mval
                 cur-st
                 (let [total-sha (get-in mval [:manifest "total_sha256"])]
                   (if (or (get-in cur-st [:artifact-blobs total-sha])
                           (get-in cur-st [:blobs total-sha]))
                     cur-st
                     (let [disk-a (when state-dir (hydrate-cache-blob! state-dir total-sha state-atom))]
                       (if (:ok? disk-a)
                         (cache/inject-hydrated-blob cur-st total-sha (:blob disk-a))
                         (if (and (= eff-verb "artifact-get") (not local-only?) (seq urls))
                           (let [rres (call-sync-cb!
                                       #(ln-shared/storage-rpc-reassemble-chunk-manifest!
                                         state-atom
                                         mval
                                         {:subnet (:subnet rpc-opts)
                                          :voucher (:voucher rpc-opts)
                                          :spend-dac-id (:spend-dac-id rpc-opts)}
                                         rpc-opts
                                         {:fetch-chunk!
                                          (fn [ch-cid cb]
                                            (let [hit (some (fn [u]
                                                              (let [r (fetch-and-hydrate-artifact-blob! state-dir state-atom u ch-cid rpc-opts)]
                                                                (when (:ok? r) r)))
                                                            urls)]
                                              (if (:ok? hit)
                                                (cb {:ok? true :bytes (:bytes hit) :transport (:transport hit)})
                                                (cb {:ok? false :error :chunk-fetch-failed}))))}
                                         %))]
                             (if (:ok? rres)
                               (let [^bytes assembled (:bytes rres)
                                     ablob (data/make-blob assembled)]
                                 (when state-dir
                                   (try (write-cache-blob! state-dir total-sha assembled) (catch Exception _ nil)))
                                 (when state-atom
                                   (swap! state-atom assoc-in [:artifact-blobs total-sha] ablob))
                                 (cache/inject-hydrated-blob cur-st total-sha ablob))
                               cur-st))
                           cur-st))))))))
           hyd-st (if (seq chain-cids)
                    (reduce (fn [cur-st target-cid]
                              (if-let [hot (or (get-in cur-st [:artifact-blobs target-cid])
                                               (get-in cur-st [:blobs target-cid]))]
                                (hydrate-manifest-if-needed cur-st hot)
                                (let [hyd (hydrate-cache-blob! state-dir target-cid state-atom)]
                                  (if (:ok? hyd)
                                    (-> cur-st
                                        (cache/inject-hydrated-blob target-cid (:blob hyd))
                                        (hydrate-manifest-if-needed (:blob hyd)))
                                    (if (and (= eff-verb "artifact-get") (not local-only?) (seq urls))
                                      (let [rem (some (fn [u]
                                                        (let [r (fetch-and-hydrate-artifact-blob! state-dir state-atom u target-cid rpc-opts)]
                                                          (when (:ok? r) r)))
                                                      urls)]
                                        (if (:ok? rem)
                                          (-> cur-st
                                              (cache/inject-hydrated-blob target-cid (:blob rem))
                                              (hydrate-manifest-if-needed (:blob rem)))
                                          cur-st))
                                      cur-st)))))
                            st
                            chain-cids)
                    st)]
       (if (and @sync-attempted?
                (let [req-path (or (get cmd-map "path") (:path cmd-map))
                      norm-path (when req-path (str/replace (str/trim (str req-path)) #"^/+" ""))
                      req-sub (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id")
                                       (:subnet-id cmd-map) (:subnet-id hyd-st) config/default-network-uri))
                      tcid (when norm-path (get-in hyd-st [:artifact-pointers [req-sub norm-path] :pointer/target]))]
                  (and tcid (or (get-in hyd-st [:artifact-blobs tcid])
                                (get-in hyd-st [:blobs tcid])))))
         (vary-meta hyd-st assoc :bitecho/sync-completed? true)
         hyd-st)))))

(defn hydrate-pointer-readthrough!
  "D2 / FOLLOWUP-MATRIX-V3-07 (JVM): Fail-closed HTTP pointer-layer read-through on local
   cache miss for `verify-subnet-anchor`, `capability-resolve`, `capability-list`,
   `artifact-list`, and `artifact-get --cid`. Mirrors Node.js `hydrate-pointer-readthrough-async!`
   using pure `hub-storage/plan-pointer-readthrough`, `hub-storage/plan-capability-list-readthrough-entries`,
   `hub-storage/matching-capability-entry?`, and `hub-storage/hydrate-fetched-pointer-and-blob`,
   counting all failures in `:diagnostics` (Rule 5).
   Attaches BIP A Wave 2 (U5) `X-Bitecho-Read-Sig` headers when `rpc-opts` supplies signing credentials."
  ([state-atom eff-verb cmd-map relay-urls]
   (hydrate-pointer-readthrough! state-atom eff-verb cmd-map relay-urls nil))
  ([state-atom eff-verb cmd-map relay-urls rpc-opts]
   (let [plan (hub-storage/plan-pointer-readthrough @state-atom eff-verb cmd-map)
         urls (vec (remove #(or (nil? %) (str/blank? (str %))) relay-urls))
         id (:identity rpc-opts)
         rpc-pk (or (:pubkey-hex rpc-opts) (:pubkey rpc-opts) (:pubkey-hex id) (:pubkey id))
         rpc-sk (or (:privkey-bytes rpc-opts) (:privkey-bytes id))
         send-get (fn [url path sub timeout-ms handler]
                    (send-jvm-signed-get! @shared-http11-client state-atom url rpc-pk rpc-sk path sub timeout-ms handler))]
     (if-not (and (:needed? plan) (seq urls))
       @state-atom
       (let [kind (:kind plan)
             sub (:subnet plan)
             primary-path (:path plan)
             fallback-path (:fallback-path plan)]
         (or (some (fn [u]
                     (let [base (or (relay/normalize-relay-base-url u)
                                    (str/replace (str/trim (str u)) #"/+$" ""))]
                       (try
                         (cond
                           (or (= :capability-list kind) (= :capability-resolve kind))
                           (let [subs (vec (distinct (remove str/blank? (or (:subnets plan) (when sub [(str sub)]) []))))
                                 prefixes (vec (distinct (remove str/blank? (or (:prefixes plan) (when-let [p (:prefix plan)] [p]) ["capability/"]))))
                                 queries (vec (for [s subs p prefixes] [s p]))
                                 cap-id (:capability-id plan)
                                 req-provider (:provider plan)
                                 any-list-ok? (volatile! false)]
                             (doseq [[q-sub q-prefix] queries]
                               (let [list-url (str base "/artifact/v1/list?subnet="
                                                   (java.net.URLEncoder/encode (str q-sub) "UTF-8")
                                                   "&prefix="
                                                   (java.net.URLEncoder/encode (str q-prefix) "UTF-8"))
                                     resp (try
                                            (send-get list-url "/artifact/v1/list" (str q-sub) 10000 (HttpResponse$BodyHandlers/ofString))
                                            (catch Exception _ nil))
                                     body (when (and resp (= 200 (.statusCode resp))) (.body resp))
                                     parsed (when (and (string? body) (not (str/blank? body)))
                                              (or (try (json/read-str body) (catch Exception _ nil))
                                                  (try (edn/read-string body) (catch Exception _ nil))))]
                                 (if-not (or (map? parsed) (sequential? parsed))
                                   (swap! state-atom update-in [:diagnostics :remote-capability-list-failed] (fnil inc 0))
                                   (let [_ (vreset! any-list-ok? true)
                                         raw-entries (or (when (map? parsed)
                                                           (or (get parsed "pointers") (:pointers parsed)
                                                               (get parsed "entries") (:entries parsed)))
                                                         (when (sequential? parsed) parsed)
                                                         [])
                                         planned (hub-storage/plan-capability-list-readthrough-entries @state-atom q-sub raw-entries)
                                         _ (reset! state-atom (:state planned))
                                         entries (:entries planned)]
                                     (doseq [e entries]
                                       (let [raw-ptr (or (get e "pointer") (:pointer e) e)
                                             norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
                                             p-path (when norm-ptr (:pointer/path norm-ptr))
                                             cid (when norm-ptr (:pointer/target norm-ptr))
                                             matches? (and cid p-path
                                                           (or (= :capability-list kind)
                                                               (hub-storage/matching-capability-entry? norm-ptr cap-id req-provider)))]
                                         (when matches?
                                           (let [cached-ptr (get-in @state-atom [:capabilities [q-sub p-path]])
                                                 cached-blob (get-in @state-atom [:capability-blobs cid])]
                                             (cond
                                               (and cached-ptr cached-blob
                                                    (>= (long (or (:pointer/seq cached-ptr) 0))
                                                        (long (or (:pointer/seq norm-ptr) 0))))
                                               nil

                                               (and cached-blob (bytes? (:blob/bytes cached-blob)))
                                               (let [hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                                          @state-atom :capability q-sub p-path raw-ptr (:blob/bytes cached-blob))]
                                                 (if (:ok? hyd)
                                                   (reset! state-atom (:state hyd))
                                                   (let [reason (or (get-in hyd [:diagnose :reason]) :remote-pointer-verify-failed)]
                                                     (swap! state-atom update-in [:diagnostics reason] (fnil inc 0)))))

                                               :else
                                               (let [b-path (str "/artifact/v1/blob/" cid)
                                                     b-url (str base b-path "?subnet=" (java.net.URLEncoder/encode (str q-sub) "UTF-8"))
                                                     b-resp (try
                                                              (send-get b-url b-path (str q-sub) 15000 (HttpResponse$BodyHandlers/ofByteArray))
                                                              (catch Exception _ nil))]
                                                 (if-not (and b-resp (= 200 (.statusCode b-resp)))
                                                   (swap! state-atom update-in [:diagnostics :remote-capability-blob-failed] (fnil inc 0))
                                                   (let [^bytes bs (.body b-resp)
                                                         hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                                              @state-atom :capability q-sub p-path raw-ptr bs)]
                                                     (if (:ok? hyd)
                                                       (reset! state-atom (:state hyd))
                                                       (let [reason (or (get-in hyd [:diagnose :reason]) :remote-pointer-verify-failed)]
                                                         (swap! state-atom update-in [:diagnostics reason] (fnil inc 0))))))))))))))))
                             (when @any-list-ok?
                               @state-atom))

                           (or (= :artifact-list kind) (= :storage-list kind))
                           (let [prefix (str (or (:prefix plan) ""))
                                 list-url (str base "/artifact/v1/list?subnet="
                                               (java.net.URLEncoder/encode (str sub) "UTF-8")
                                               "&prefix="
                                               (java.net.URLEncoder/encode prefix "UTF-8"))
                                 resp (send-get list-url "/artifact/v1/list" (str sub) 10000 (HttpResponse$BodyHandlers/ofString))]
                             (when (= 200 (.statusCode resp))
                               (let [body (.body resp)
                                     parsed (or (try (json/read-str body) (catch Exception _ nil))
                                                (try (edn/read-string body) (catch Exception _ nil)))
                                     raw-entries (or (when (map? parsed) (or (get parsed "pointers") (:pointers parsed) (get parsed "entries") (:entries parsed)))
                                                     (when (sequential? parsed) parsed)
                                                     [])
                                     new-st (swap! state-atom
                                                   (fn [st]
                                                     (:state (if (= :storage-list kind)
                                                               (hub-storage/hydrate-fetched-storage-list st sub raw-entries)
                                                               (hub-storage/hydrate-fetched-artifact-list st sub raw-entries)))))]
                                 new-st)))

                           (= :artifact-cid kind)
                           (let [cid (:cid plan)
                                 b-path (str "/artifact/v1/blob/" cid)
                                 b-url (str base b-path (when (and sub (not (str/blank? (str sub))))
                                                          (str "?subnet=" (java.net.URLEncoder/encode (str sub) "UTF-8"))))
                                 b-resp (send-get b-url b-path (str (or sub "")) 15000 (HttpResponse$BodyHandlers/ofByteArray))]
                             (when (= 200 (.statusCode b-resp))
                               (let [^bytes bs (.body b-resp)
                                     hyd (hub-storage/hydrate-fetched-artifact-blob @state-atom cid bs)]
                                 (if (:ok? hyd)
                                   (do
                                     (reset! state-atom (:state hyd))
                                     @state-atom)
                                   (do
                                     (swap! state-atom update-in [:diagnostics :remote-blob-cid-mismatch] (fnil inc 0))
                                     nil)))))

                           :else
                           (letfn [(fetch-pointer-path! [target-path try-fallback?]
                                     (let [ptr-url (str base "/artifact/v1/pointer?subnet="
                                                        (java.net.URLEncoder/encode (str sub) "UTF-8")
                                                        "&path="
                                                        (java.net.URLEncoder/encode (str target-path) "UTF-8"))
                                           resp (send-get ptr-url "/artifact/v1/pointer" (str sub) 10000 (HttpResponse$BodyHandlers/ofString))]
                                       (if-not (= 200 (.statusCode resp))
                                         (if (and try-fallback? (string? fallback-path) (not (str/blank? fallback-path)))
                                           (fetch-pointer-path! fallback-path false)
                                           (do
                                             (swap! state-atom update-in [:diagnostics :remote-pointer-verify-failed] (fnil inc 0))
                                             nil))
                                         (let [body (.body resp)
                                               parsed (or (try (edn/read-string body) (catch Exception _ nil))
                                                          (try (json/read-str body) (catch Exception _ nil)))
                                               raw-ptr (when (map? parsed) (or (:pointer parsed) (get parsed "pointer") parsed))
                                               norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
                                               cid (when norm-ptr (:pointer/target norm-ptr))]
                                           (if-not (and cid (string? cid) (not (str/blank? cid)))
                                             (if (and try-fallback? (string? fallback-path) (not (str/blank? fallback-path)))
                                               (fetch-pointer-path! fallback-path false)
                                               (do
                                                 (swap! state-atom update-in [:diagnostics :remote-pointer-verify-failed] (fnil inc 0))
                                                 nil))
                                             (let [b-path (str "/artifact/v1/blob/" cid)
                                                   b-url (str base b-path "?subnet=" (java.net.URLEncoder/encode (str sub) "UTF-8"))
                                                   b-resp (send-get b-url b-path (str sub) 15000 (HttpResponse$BodyHandlers/ofByteArray))]
                                               (if-not (= 200 (.statusCode b-resp))
                                                 (do
                                                   (swap! state-atom update-in [:diagnostics :remote-capability-blob-failed] (fnil inc 0))
                                                   nil)
                                                 (let [^bytes bs (.body b-resp)
                                                       hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                                            @state-atom kind sub target-path raw-ptr bs)]
                                                   (if (:ok? hyd)
                                                     (do
                                                       (reset! state-atom (:state hyd))
                                                       @state-atom)
                                                     (let [reason (or (get-in hyd [:diagnose :reason]) :remote-pointer-verify-failed)]
                                                       (swap! state-atom update-in [:diagnostics reason] (fnil inc 0))
                                                       nil))))))))))]
                             (fetch-pointer-path! primary-path true)))
                         (catch Exception _ nil))))
                   urls)
             @state-atom))))))

(defn replicate-published-pointer!
  "D2 / BIP-037 Wave 2 #1 + FIX-JVM-REPLICATE-PUBLISHED-POINTER-STORAGE-RPC (JVM):
   Replicates a locally published `anchor-subnet` or `capability-publish` signed
   pointer + blob via signed Storage RPC (`ln-shared/storage-rpc-put-artifact!`)
   when signing credentials are available, failing closed loudly on HTTP 402 or
   other enforcement/semantic errors without falling back to raw HTTP
   `/artifact/v1/blob`. Falls back to legacy HTTP only when signing credentials
   are absent or on non-enforcement/non-semantic transport errors (emitting a
   counted `:capability-publish-legacy-http-fallback` diagnostic per Rule 5).
   Returns explicit `{:ok? bool :status int :stage kw}`."
  [state-atom eff-verb res relay-url]
  (let [pub-art (hub-storage/extract-publishable-pointer-artifact @state-atom eff-verb res)
        base (relay/normalize-relay-base-url relay-url)]
    (if-not (and pub-art base)
      {:ok? true :skipped? true}
      (let [^bytes bs (:blob-bytes pub-art)
            id-map (:blob-auth-identity res)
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
                          (bytes? rpc-sk))
            legacy-replicate!
            (fn []
              (swap! state-atom update-in [:diagnostics :capability-publish-legacy-http-fallback] (fnil inc 0))
              (try
                (let [ep (synced-epoch-from-state state-atom)
                      send-blob (fn [force-v1?]
                                  (let [auth-hdrs (when (and blob-signer blob-pk blob-cid)
                                                    (core-infra/sign-http-blob-auth
                                                     blob-signer blob-pk blob-cid (System/currentTimeMillis)
                                                     (cond-> {:epoch ep} force-v1? (assoc :force-v1? true))))
                                        b-bldr (-> (HttpRequest/newBuilder (URI/create (str base "/artifact/v1/blob")))
                                                   (.timeout (Duration/ofMillis 15000))
                                                   (.header "Content-Type" (or (:media-type pub-art) "application/octet-stream")))
                                        _ (when blob-cid (.header b-bldr "X-Bitecho-Blob-Cid" (str blob-cid)))
                                        _ (doseq [[k v] auth-hdrs] (.header b-bldr k v))
                                        b-req (-> b-bldr
                                                  (.POST (HttpRequest$BodyPublishers/ofByteArray bs))
                                                  (.build))]
                                    (.send ^HttpClient @shared-http11-client b-req (HttpResponse$BodyHandlers/ofString))))
                      b-resp0 (send-blob false)
                      b-resp (if (and ep blob-signer blob-pk blob-cid
                                      (core-infra/should-fallback-http-auth-v1?
                                       {:kind :blob :status (.statusCode b-resp0) :body-str (.body b-resp0)}))
                               (do
                                 (when state-atom
                                   (swap! state-atom core-infra/bump-diagnostic-counter :http-auth-v1-n1-fallback))
                                 (send-blob true))
                               b-resp0)]
                  (if-not (<= 200 (.statusCode b-resp) 299)
                    (do
                      (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
                      {:ok? false :status (.statusCode b-resp) :stage :put-blob :body (.body b-resp)})
                    (let [p-req (-> (HttpRequest/newBuilder (URI/create (str base "/artifact/v1/pointer")))
                                    (.timeout (Duration/ofMillis 15000))
                                    (.header "Content-Type" "application/edn")
                                    (.POST (HttpRequest$BodyPublishers/ofString (pr-str (:pointer pub-art))))
                                    (.build))
                          p-resp (.send ^HttpClient @shared-http11-client p-req (HttpResponse$BodyHandlers/ofString))]
                      (if-not (<= 200 (.statusCode p-resp) 299)
                        (do
                          (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
                          {:ok? false :status (.statusCode p-resp) :stage :publish-pointer :body (.body p-resp)})
                        {:ok? true :status (.statusCode p-resp) :stage :publish-pointer}))))
                (catch Exception e
                  (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
                  {:ok? false :stage :put-blob :body (.getMessage e)})))]
        (if can-rpc?
          (let [st @state-atom
                blob-map {:blob/cid blob-cid
                          :blob/bytes bs
                          :blob/media-type (or (:media-type pub-art) "application/octet-stream")}
                resp (:response res)
                rpc-res (call-sync-cb!
                         #(ln-shared/storage-rpc-put-artifact!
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
                           {:send-http-rpc! jvm-http-rpc-sender!}
                           %))]
            (cond
              (:ok? rpc-res)
              {:ok? true
               :status 200
               :stage :publish-pointer
               :transport (:transport rpc-res)
               :storage-rpc? true}

              (ln-shared/storage-rpc-payment-or-enforce-error? rpc-res)
              (let [eff-rpc-err (or (:rpc-error rpc-res) (:error rpc-res) :payment-required)]
                (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
                {:ok? false
                 :status (or (:status rpc-res) 402)
                 :stage (or (:stage rpc-res) :storage-rpc)
                 :error (name eff-rpc-err)
                 :body (or (:detail rpc-res) (name eff-rpc-err))})

              :else
              (legacy-replicate!)))
          (legacy-replicate!))))))

(defn handle-jvm-faucet-claim!
  "BIP-038 onboarding DX (JVM): Executes native `faucet-claim` (`POST /faucet/v1/challenge` ->
   sign canonical v2 Fressian holder PoP -> `POST /faucet/v1/spend-dac`) and commits the outcome
   through pure `hub-sync/commit-faucet-claim-outcome`."
  [cmd-map state-atom identity]
  (let [prep (hub-sync/prepare-faucet-claim @state-atom cmd-map)]
    (if-not (:ok? prep)
      (do
        (reset! state-atom (:state prep))
        (dissoc prep :ok?))
      (let [commit! (fn [outcome]
                      (let [committed (hub-sync/commit-faucet-claim-outcome @state-atom prep outcome)]
                        (when (:state committed) (reset! state-atom (:state committed)))
                        committed))]
        (try
          (let [ch-req (-> (HttpRequest/newBuilder (URI/create (:challenge-url prep)))
                           (.timeout (Duration/ofMillis 15000))
                           (.header "Content-Type" "application/json")
                           (.POST (HttpRequest$BodyPublishers/ofString
                                   (json/write-str {"network_uri" (:network-uri prep)})))
                           (.build))
                ch-resp (.send ^HttpClient @shared-http11-client ch-req (HttpResponse$BodyHandlers/ofString))
                ch-status (.statusCode ch-resp)
                ch-parsed (try (json/read-str (.body ch-resp)) (catch Exception _ nil))
                nonce (when (<= 200 ch-status 299)
                        (faucet/extract-challenge-nonce ch-parsed))]
            (if-not nonce
              (commit! {:ok? false
                        :stage :challenge
                        :status ch-status
                        :parsed ch-parsed
                        :error (or (when (map? ch-parsed) (get ch-parsed "error"))
                                   "faucet-challenge-failed")})
              (let [req-res (faucet/build-spend-dac-claim-request
                             {:holder-privkey (:privkey-bytes identity)
                              :holder-pubkey (:holder-pubkey prep)
                              :network-uri (:network-uri prep)
                              :nonce nonce
                              :invite-code (:invite-code prep)})]
                (if-not (:ok? req-res)
                  (commit! {:ok? false
                            :stage :sign-pop
                            :error (name (or (:error req-res) :faucet-pop-sign-failed))})
                  (let [sd-req (-> (HttpRequest/newBuilder (URI/create (:spend-dac-url prep)))
                                   (.timeout (Duration/ofMillis 15000))
                                   (.header "Content-Type" "application/json")
                                   (.POST (HttpRequest$BodyPublishers/ofString
                                           (json/write-str (:body req-res))))
                                   (.build))
                        sd-resp (.send ^HttpClient @shared-http11-client sd-req (HttpResponse$BodyHandlers/ofString))
                        sd-status (.statusCode sd-resp)
                        sd-parsed (try (json/read-str (.body sd-resp)) (catch Exception _ nil))]
                    (if (and (<= 200 sd-status 299)
                             (map? sd-parsed)
                             (true? (get sd-parsed "ok")))
                      (commit! {:ok? true :status sd-status :parsed sd-parsed})
                      (commit! {:ok? false
                                :stage :spend-dac
                                :status sd-status
                                :parsed sd-parsed
                                :error (or (when (map? sd-parsed) (get sd-parsed "error"))
                                           "faucet-spend-dac-failed")})))))))
          (catch Exception e
            (commit! {:ok? false :stage :http :error (or (.getMessage e) "faucet-http-error")})))))))

(defn post-directory-register!
  "BIP-037 Wave 3 F4 (JVM): Executes `:http/post-directory` against `POST /directory/v1/<domain>/<nickname>`."
  [eff relay-url]
  (let [base (relay/normalize-relay-base-url relay-url)
        path (or (:path eff) (str "/directory/v1/" (:domain eff) "/" (:nickname eff)))
        pop-map (:pop eff)]
    (if-not (and base pop-map)
      {:ok? false :error "missing-relay-url-or-pop"}
      (try
        (let [req (-> (HttpRequest/newBuilder (URI/create (str base path)))
                      (.timeout (Duration/ofMillis 15000))
                      (.header "Content-Type" "application/json")
                      (.POST (HttpRequest$BodyPublishers/ofString (json/write-str {"pop" pop-map})))
                      (.build))
              resp (.send ^HttpClient @shared-http11-client req (HttpResponse$BodyHandlers/ofString))
              status (.statusCode resp)
              parsed (try (json/read-str (.body resp)) (catch Exception _ nil))]
          (if (<= 200 status 299)
            {:ok? true :status status :descriptor (when (map? parsed) (or (get parsed "descriptor") (:descriptor parsed)))}
            {:ok? false :status status :error (or (when (map? parsed) (get parsed "error")) "directory-register-failed")}))
        (catch Exception e
          {:ok? false :error (.getMessage e)})))))

(defn execute-planned-effects!
  "BIP-037 Wave 2 #1/#2 (JVM): Mechanical effect runner over pure `hub-ops/plan-command-effects`."
  [state-atom eff-domain-verb cmd-map res relay-url]
  (let [effects (hub-ops/plan-command-effects @state-atom eff-domain-verb cmd-map res)
        rep-eff (first (filter #(= :http/replicate-pointer (:effect %)) effects))
        dir-eff (first (filter #(= :http/post-directory (:effect %)) effects))]
    (cond
      rep-eff
      (let [outcome (replicate-published-pointer! state-atom eff-domain-verb res relay-url)]
        (if (:skipped? outcome)
          res
          (let [committed (hub-storage/commit-pointer-replication-outcome @state-atom res outcome)]
            (when (:state committed) (reset! state-atom (:state committed)))
            (merge res committed))))

      dir-eff
      (let [outcome (post-directory-register! dir-eff relay-url)
            committed (hub-identity/commit-directory-register-outcome @state-atom res outcome)]
        (when (:state committed) (reset! state-atom (:state committed)))
        (merge res committed))

      :else res)))

(defn load-or-rebuild-cache-index!
  "BIP-025 §2.2 (Axiom A2): Loads `<state-dir>/cache/index.fressian` or, if missing/corrupt,
   scans `<state-dir>/cache/blobs/<2>/<cid>`, invokes pure `cache/rebuild-index-from-disk`,
   writes a fresh `cache/index.fressian`, and returns `{:cache-index idx :effects [...]}`."
  ([state-dir core-state] (load-or-rebuild-cache-index! state-dir core-state nil))
  ([state-dir core-state _opts]
   (let [idx-f (cache-index-file state-dir)
         pinned (set (or (:pinned-cids core-state) #{}))
         active (core-record/collect-state-pinned-cids core-state)
         loaded (when (.exists idx-f)
                  (try
                    (let [raw (Files/readAllBytes (.toPath idx-f))
                          dec-idx (when (pos? (alength raw)) (fressian/decode-wire raw))]
                      (when (and (map? dec-idx)
                                 (= cache/cache-index-schema-version (:schema dec-idx))
                                 (map? (:entries dec-idx)))
                        dec-idx))
                    (catch Exception _ nil)))]
     (if loaded
       {:cache-index (cache/reclassify-tiers loaded pinned active) :effects []}
       (let [root (cache-blobs-root state-dir)
             disk-entries (if (.exists root)
                            (for [^java.io.File f (file-seq root)
                                  :when (.isFile f)
                                  :when (not (str/ends-with? (.getName f) ".tmp"))]
                              {:cid (.getName f)
                               :size-bytes (.length f)
                               :mtime-ms (.lastModified f)})
                            [])
             rebuilt (cache/rebuild-index-from-disk (vec disk-entries)
                                                    {:pinned-cids pinned
                                                     :active-pointer-cids active})]
         (try (save-cache-index! state-dir (:cache-index rebuilt)) (catch Exception _ nil))
         rebuilt)))))

(defn migrate-legacy-state-file!
  "BIP-025 §2.4: Crash-safe, idempotent extract-before-compact migration of legacy bloated `state.fressian`,
   delegating to `ln-shared/migrate-legacy-state-file!`."
  ([state-file decoded-state] (migrate-legacy-state-file! state-file decoded-state nil))
  ([state-file decoded-state opts]
   (ln-shared/migrate-legacy-state-file!
    state-file decoded-state opts
    {:parent-dir #(or (.getParent (io/file %)) ".")
     :host-free-bytes #(try (.getUsableSpace (io/file %)) (catch Exception _ nil))
     :bytes-length (fn [^bytes bs] (alength bs))
     :file-size (fn [sf] (let [f (io/file sf)] (if (.exists f) (.length f) 0)))
     :write-cache-blob! write-cache-blob!
     :save-cache-index! save-cache-index!
     :write-state-atomic! (fn [sf bs] (jvm-shell/write-atomic-fsync! (str sf) bs))
     :inc-diag! (fn [k] (swap! jvm-light-runtime-atom update-in [:load-diagnostics k] (fnil inc 0)))})))

(defn load-light-state!
  "Loads persisted light-node state strictly from `state.fressian`.
   Rejects legacy Nippy ('NPY') bytes fail-closed with a counted :diagnose
   :legacy-nippy-snapshot-rejected effect, returning nil."
  ([state-file]
   (load-light-state! state-file nil))
  ([state-file opts]
   (when (and (some? state-file) (not (str/blank? (str state-file))))
     (let [f (io/file state-file)]
       (when (.exists f)
         (let [b (Files/readAllBytes (.toPath f))]
           (when (pos? (alength b))
             (if (fressian/nippy-payload? b)
               (let [eff {:effect :diagnose
                          :reason :legacy-nippy-snapshot-rejected
                          :error "legacy-nippy-snapshot-rejected"
                          :state-file (str f)}]
                 (swap! jvm-light-runtime-atom update-in [:load-diagnostics :legacy-nippy-snapshot-rejected] (fnil inc 0))
                 (when-let [st-atom (:state-atom opts)]
                   (when (instance? clojure.lang.IAtom st-atom)
                     (swap! st-atom update-in [:diagnostics :legacy-nippy-snapshot-rejected] (fnil inc 0))))
                 (if-let [c-atom (:conn-atom opts)]
                   (apply-conn-event! c-atom {:type :legacy-nippy-snapshot-rejected
                                              :error "legacy-nippy-snapshot-rejected"}
                                      opts)
                   (execute-conn-effects! [eff] opts))
                 nil)
               (let [decoded (try
                               (hub-pers/decode-light-state b)
                               (catch Exception e
                                 {:__corrupt_error__ (.getMessage e)}))]
                 (if (or (not (map? decoded)) (contains? decoded :__corrupt_error__))
                   (let [eff {:effect :diagnose
                              :reason :local-state-corrupt-fallback
                              :error "local-state-corrupt-fallback"
                              :state-file (str f)
                              :detail (if (map? decoded) (:__corrupt_error__ decoded) "non-map-fressian-root")}]
                     (swap! jvm-light-runtime-atom update-in [:load-diagnostics :local-state-corrupt-fallback] (fnil inc 0))
                     (when-let [d-atom (:diagnostics-atom opts)]
                       (when (instance? clojure.lang.IAtom d-atom)
                         (swap! d-atom conj eff)))
                     (when-let [st-atom (:state-atom opts)]
                       (when (instance? clojure.lang.IAtom st-atom)
                         (swap! st-atom update-in [:diagnostics :local-state-corrupt-fallback] (fnil inc 0))))
                     (binding [*out* *err*]
                       (println (json/write-str {"event" "diagnose"
                                                 "reason" "local-state-corrupt-fallback"
                                                 "state_file" (str f)
                                                 "detail" (:detail eff)})))
                     nil)
                   (do
                     (when (hub-pers/legacy-v0238-state? decoded)
                       (let [bak-f (io/file (str (.getAbsolutePath f) ".v0238.bak"))]
                         (when-not (.exists bak-f)
                           (try (jvm-shell/write-atomic-fsync! (.getAbsolutePath bak-f) b) (catch Exception _ nil)))))
                     (let [migrated-v0238 (hub-pers/migrate-light-state decoded)
                           mig-res (migrate-legacy-state-file! (str f) migrated-v0238 opts)]
                       (if (:ok? mig-res)
                         (:state mig-res)
                         ;; BIP-025 F2 (A1): Preserve original unmigrated blobs & retry path; never strip/clobber on failure!
                         (-> (:state mig-res)
                             (assoc :migration-deferred? true)
                             (update-in [:diagnostics :migration-insufficient-disk-space] (fnil inc 0))))))))))))))))

(defn load-or-create-light-identity!
  "Loads or creates persistent light-node identity in state-dir (supporting Row 11 Phase 1
   encrypted `keystore.enc.edn` and seamless legacy `node-identity.edn` read-migration).
   Throws descriptive exception on corrupt identity file or fail-closed unlock error."
  ([state-dir]
   (load-or-create-light-identity! state-dir {}))
  ([state-dir opts]
   (let [node-id :light-node
         kp-opts (cond-> {}
                   (:passphrase opts) (assoc :passphrase (:passphrase opts))
                   (:keystore-passphrase-file opts) (assoc :passphrase-file (:keystore-passphrase-file opts))
                   (:passphrase-file opts) (assoc :passphrase-file (:passphrase-file opts))
                   (:kdf-iterations opts) (assoc :kdf-iterations (:kdf-iterations opts)))
         id-data (identity/load-key-provider-identity! state-dir node-id kp-opts)]
     (when (false? (:ok? id-data))
       (throw (ex-info (str "Keystore unlock failed: " (name (or (:error id-data) :keystore-unlock-failed)))
                       {:error (:error id-data)
                        :diagnostics (:diagnostics id-data)})))
     (let [priv-bytes (if-let [kp-m (:keypair id-data)]
                        (:private kp-m)
                        (basalt/hex->bytes (:privkey-hex id-data)))]
       (assoc id-data :privkey-bytes priv-bytes)))))

;; -----------------------------------------------------------------------------
;; Row 6: Fail-Closed Encrypted On-Network State Backup & Restore (`:bitecho.backup/v1`)
;; -----------------------------------------------------------------------------

(defn- jvm-artifact-base-url
  [relay-base-url]
  (-> (str (or relay-base-url "https://ns1.bitecho.org"))
      (str/replace #"/relay/v1/?$" "")
      (str/replace #"/+$" "")))

(defn- default-http-post-blob!
  ([relay-base-url pubkey blob]
   (default-http-post-blob! relay-base-url pubkey blob nil nil))
  ([relay-base-url pubkey blob signer]
   (default-http-post-blob! relay-base-url pubkey blob signer nil))
  ([relay-base-url pubkey blob signer opts]
   (try
     (let [client (default-http-client)
           url (str (jvm-artifact-base-url relay-base-url) "/artifact/v1/blob")
           send-once (fn [eff-opts]
                       (let [auth-hdrs (when (and signer pubkey (:blob/cid blob))
                                         (core-infra/sign-http-blob-auth signer pubkey (:blob/cid blob) (System/currentTimeMillis) eff-opts))
                             bldr (-> (HttpRequest/newBuilder (URI/create url))
                                      (.timeout (Duration/ofSeconds 10))
                                      (.header "Content-Type" (or (:blob/media-type blob) "application/x-bitecho-e2ee-fressian"))
                                      (.header "X-Bitecho-Blob-Cid" (:blob/cid blob))
                                      (.header "X-Bitecho-Pubkey" (str (or (get auth-hdrs "X-Bitecho-Pubkey") pubkey))))
                             _ (doseq [[k v] auth-hdrs
                                       :when (and (not= k "X-Bitecho-Pubkey") (some? v))]
                                 (.header bldr (str k) (str v)))
                             req (-> bldr
                                     (.POST (HttpRequest$BodyPublishers/ofByteArray ^bytes (:blob/bytes blob)))
                                     (.build))]
                         (.send client req (HttpResponse$BodyHandlers/ofString))))
           resp0 (send-once opts)
           resp (if (and (:epoch opts) (not (:force-v1? opts)) signer pubkey (:blob/cid blob)
                         (core-infra/should-fallback-http-auth-v1?
                          {:kind :blob :status (.statusCode resp0) :body-str (.body resp0)}))
                  (send-once (assoc (or opts {}) :force-v1? true))
                  resp0)
           code (.statusCode resp)]
       (if (<= 200 code 299)
         {:ok? true :status code :body (.body resp)}
         {:ok? false :status code :error (str "http-" code) :body (.body resp)}))
     (catch Exception e
       {:ok? false :status 0 :error (.getMessage e)}))))

(defn- default-http-post-pointer!
  [relay-base-url pubkey pointer]
  (try
    (let [client (default-http-client)
          url (str (jvm-artifact-base-url relay-base-url) "/artifact/v1/pointer")
          body-json (json/write-str
                     {"subnet" (:pointer/subnet pointer)
                      "path" (:pointer/path pointer)
                      "authority" (:pointer/authority pointer)
                      "seq" (:pointer/seq pointer)
                      "leader_term" (:pointer/leader-term pointer)
                      "target" (:pointer/target pointer)
                      "proof" {"type" (name (or (get-in pointer [:pointer/proof :proof/type]) :self))}
                      "sig" (:pointer/sig pointer)})
          req (-> (HttpRequest/newBuilder (URI/create url))
                  (.timeout (Duration/ofSeconds 10))
                  (.header "Content-Type" "application/json; charset=utf-8")
                  (.header "X-Bitecho-Pubkey" (str pubkey))
                  (.POST (HttpRequest$BodyPublishers/ofString body-json StandardCharsets/UTF_8))
                  (.build))
          resp (.send client req (HttpResponse$BodyHandlers/ofString))
          code (.statusCode resp)]
      (if (<= 200 code 299)
        {:ok? true :status code :body (.body resp)}
        {:ok? false :status code :error (str "http-" code) :body (.body resp)}))
    (catch Exception e
      {:ok? false :status 0 :error (.getMessage e)})))

(defn publish-encrypted-backup!
  "Row 6 fail-closed 2-step encrypted state backup publisher:
   1. Packs encrypted `:bitecho.backup/v1` blob + signed monotonic pointer via `backup/pack-encrypted-backup`.
   2. Publishes `POST /artifact/v1/blob` FIRST.
   3. ONLY after verified HTTP 2xx blob ack publishes `POST /artifact/v1/pointer`.
   On ANY failure (e.g. HTTP 503), fails closed with canonical `:storage-publish-failed` + counted
   `:backup-publish-failed` `:diagnose`, ZERO partial pointer commit, and unchanged local `:backup-seq`."
  [{:keys [key-provider identity state subnet-id slot node-role now-ms relay-url
           voucher spend-dac-id storage-rpc-state-snapshot storage-rpc-put-fn
           http-post-blob-fn http-post-pointer-fn]}]
  (let [prev-seq (long (or (:backup-seq state) 0))
        next-seq (inc prev-seq)
        packed (backup/pack-encrypted-backup {:key-provider key-provider
                                              :state state
                                              :subnet-id (or subnet-id "bitecho.org/infra")
                                              :slot slot
                                              :seq next-seq
                                              :node-role (or node-role :jvm)
                                              :now-ms (or now-ms (System/currentTimeMillis))})]
    (if-not (:ok? packed)
      (let [err (errors/canonical-error (:error packed) {:stage "backup-pack"})
            st' (errors/record-error-diagnostic state err)]
        {:ok? false
         :error (:error err)
         :state st'
         :effects (vec (:effects packed))})
      (let [own-pk (kp/public-key key-provider)
            blob (:blob packed)
            ptr (:pointer packed)
            raw-bytes (:blob/bytes blob)
            rpc-sk (:privkey-bytes identity)
            base-url (when relay-url (ln-shared/artifact-endpoint-base-url relay-url))
            can-default-rpc? (and (nil? http-post-blob-fn)
                                  (nil? http-post-pointer-fn)
                                  (string? base-url)
                                  (string? own-pk)
                                  (not (str/blank? own-pk))
                                  (bytes? rpc-sk)
                                  (bytes? raw-bytes))
            rpc-res (cond
                      (fn? storage-rpc-put-fn)
                      (storage-rpc-put-fn {:blob blob
                                           :pointer ptr
                                           :subnet (or (:pointer/subnet ptr) subnet-id "bitecho.org/infra")
                                           :voucher voucher
                                           :spend-dac-id spend-dac-id})

                      can-default-rpc?
                      (call-sync-cb!
                       #(ln-shared/storage-rpc-put-artifact!
                         nil
                         {:blob blob
                          :pointer ptr
                          :subnet (or (:pointer/subnet ptr) subnet-id "bitecho.org/infra")
                          :voucher voucher
                          :spend-dac-id spend-dac-id}
                         {:pubkey-hex own-pk
                          :privkey-bytes rpc-sk
                          :relay-url base-url
                          :relay-only? true
                          :wire-available? false
                          :state-snapshot (or storage-rpc-state-snapshot
                                              (select-keys state [:epoch :spend-dacs :faucet-spend-dacs]))}
                         {:send-http-rpc! jvm-http-rpc-sender!}
                         %))

                      :else nil)
            finish-ok (fn [transport]
                        (let [st' (assoc state
                                         :backup-seq next-seq
                                         :backup-last-cid (:cid packed)
                                         :backup-path (:path packed))]
                          (cond-> {:ok? true
                                   :seq next-seq
                                   :cid (:cid packed)
                                   :path (:path packed)
                                   :blob blob
                                   :pointer ptr
                                   :state st'
                                   :effects []}
                            transport (assoc :transport transport))))]
        (cond
          (:ok? rpc-res)
          (finish-ok (:transport rpc-res))

          (ln-shared/storage-rpc-payment-or-enforce-error? rpc-res)
          (let [stage (or (:stage rpc-res) :storage-rpc)
                status (or (:status rpc-res) 402)
                eff-rpc-err (or (:rpc-error rpc-res) (:error rpc-res))
                diag {:effect :diagnose
                      :reason :backup-publish-failed
                      :stage stage
                      :status status
                      :error eff-rpc-err}
                err (errors/canonical-error :storage-publish-failed {:stage (name stage) :status status})
                st' (-> (errors/record-error-diagnostic state err)
                        (update-in [:diagnostics :backup-publish-failed] (fnil inc 0)))]
            {:ok? false
             :error :storage-publish-failed
             :rpc-error eff-rpc-err
             :stage stage
             :status status
             :state st'
             :effects [diag (errors/diagnose-effect err)]})

          :else
          (let [blob-signer #(kp/sign key-provider %)
                post-blob! (or http-post-blob-fn #(default-http-post-blob! relay-url own-pk % blob-signer))
                post-ptr! (or http-post-pointer-fn #(default-http-post-pointer! relay-url own-pk %))
                blob-res (post-blob! blob)]
            (if-not (:ok? blob-res)
              (let [diag {:effect :diagnose
                          :reason :backup-publish-failed
                          :stage :blob
                          :status (or (:status blob-res) 0)
                          :error (:error blob-res)}
                    err (errors/canonical-error :storage-publish-failed {:stage "blob" :status (:status blob-res)})
                    st' (-> (errors/record-error-diagnostic state err)
                            (update-in [:diagnostics :backup-publish-failed] (fnil inc 0)))]
                {:ok? false
                 :error :storage-publish-failed
                 :stage :blob
                 :status (:status blob-res)
                 :state st'
                 :effects [diag (errors/diagnose-effect err)]})
              (let [ptr-res (post-ptr! ptr)]
                (if-not (:ok? ptr-res)
                  (let [diag {:effect :diagnose
                              :reason :backup-publish-failed
                              :stage :pointer
                              :status (or (:status ptr-res) 0)
                              :error (:error ptr-res)}
                        err (errors/canonical-error :storage-publish-failed {:stage "pointer" :status (:status ptr-res)})
                        st' (-> (errors/record-error-diagnostic state err)
                                (update-in [:diagnostics :backup-publish-failed] (fnil inc 0)))]
                    {:ok? false
                     :error :storage-publish-failed
                     :stage :pointer
                     :status (:status ptr-res)
                     :state st'
                     :effects [diag (errors/diagnose-effect err)]})
                  (finish-ok nil))))))))))

(defn restore-encrypted-backup!
  "Row 6 encrypted backup restore helper: verifies & decrypts backup via `backup/unpack-encrypted-backup`
   and merges into `local-state` via `backup/merge-restored-state` (honoring BIP-016 tombstones and
   Lumen `seq 7` per-session auto-quarantine)."
  [{:keys [key-provider local-state blob pointer slot min-expected-seq observed-hwm]}]
  (let [unpacked (backup/unpack-encrypted-backup {:key-provider key-provider
                                                  :blob blob
                                                  :pointer pointer
                                                  :slot slot
                                                  :min-expected-seq min-expected-seq})]
    (if-not (:ok? unpacked)
      {:ok? false
       :error (:error unpacked)
       :state local-state
       :effects (:effects unpacked)}
      (let [merged (backup/merge-restored-state local-state (:payload unpacked) observed-hwm)]
        {:ok? true
         :seq (:seq unpacked)
         :cid (:cid unpacked)
         :path (:path unpacked)
         :summary (:summary merged)
         :state (:state merged)
         :effects (:effects merged)}))))

(defn- default-http-fetch-backup-pointer-and-blob!
  ([relay-base-url backup-path]
   (default-http-fetch-backup-pointer-and-blob! relay-base-url backup-path "bitecho.org/infra"))
  ([relay-base-url backup-path subnet-id]
   (try
     (let [client (default-http-client)
           base (jvm-artifact-base-url relay-base-url)
           eff-sub (or (when (and (string? subnet-id) (not (str/blank? subnet-id))) subnet-id)
                       "bitecho.org/infra")
           list-url (str base "/artifact/v1/list?subnet="
                         (java.net.URLEncoder/encode eff-sub "UTF-8")
                         "&prefix="
                         (java.net.URLEncoder/encode (str backup-path) "UTF-8"))
           list-req (-> (HttpRequest/newBuilder (URI/create list-url))
                        (.timeout (Duration/ofSeconds 10))
                        (.GET)
                        (.build))
           list-resp (.send client list-req (HttpResponse$BodyHandlers/ofString))
           list-code (.statusCode list-resp)]
       (if-not (<= 200 list-code 299)
         {:ok? false :error :backup-fetch-failed :stage :pointer :status list-code}
         (let [parsed (json/read-str (.body list-resp))
               items (or (get parsed "pointers") (get parsed "items") [])
               item (first (filter #(= backup-path (get % "path")) items))]
           (if-not (map? item)
             {:ok? false :error :backup-not-found :stage :pointer}
             (let [cid (or (get item "cid") (get item "target"))
                   blob-url (str base "/artifact/v1/blob/"
                                 (java.net.URLEncoder/encode (str cid) "UTF-8"))
                   blob-req (-> (HttpRequest/newBuilder (URI/create blob-url))
                                (.timeout (Duration/ofSeconds 10))
                                (.GET)
                                (.build))
                   blob-resp (.send client blob-req (HttpResponse$BodyHandlers/ofByteArray))
                   blob-code (.statusCode blob-resp)]
               (if-not (<= 200 blob-code 299)
                 {:ok? false :error :backup-fetch-failed :stage :blob :status blob-code}
                 {:ok? true
                  :pointer {:pointer/subnet (or (get item "subnet") "bitecho.org/infra")
                            :pointer/path (get item "path")
                            :pointer/authority (get item "authority")
                            :pointer/seq (long (or (get item "seq") 0))
                            :pointer/leader-term (long (or (get item "leader_term") 0))
                            :pointer/target cid
                            :pointer/proof {:proof/type :self}
                            :pointer/sig (get item "sig")}
                  :blob {:blob/cid cid
                         :blob/bytes (.body blob-resp)
                         :blob/media-type "application/x-bitecho-e2ee-fressian"}}))))))
     (catch Exception e
       {:ok? false :error :backup-fetch-failed :detail (.getMessage e)}))))

(declare submit-relay-envelope!)

(defn- handle-jvm-stage-c-verb!
  "Handles Stage C verbs (`backup-put`, `backup-restore`, `identity-migrate`, `rotate-principal`) on JVM."
  [verb cmd-map state-atom identity relay-url opts]
  (let [state @state-atom
        kp (or (:key-provider identity)
               (when (:privkey-bytes identity)
                 (kp/make-memory-key-provider
                  (:privkey-bytes identity)
                  (or (:keystore-security-tier identity) :legacy-file-0600))))
        art-relay (or (get cmd-map "relay_url")
                      (get cmd-map "relay-url")
                      (:relay-url cmd-map)
                      (:relay-url opts)
                      relay-url
                      "https://ns1.bitecho.org")
        sub-id (or (get cmd-map "subnet_id")
                   (get cmd-map "subnet-id")
                   (:subnet-id cmd-map)
                   (:subnet-id opts)
                   "bitecho.org/infra")
        slot (or (get cmd-map "slot") (:slot cmd-map) (:slot opts) "state-backup-v1")]
    (case verb
      "backup-put"
      (let [res (publish-encrypted-backup! {:key-provider kp
                                            :identity identity
                                            :state state
                                            :subnet-id sub-id
                                            :slot slot
                                            :node-role :jvm
                                            :relay-url art-relay
                                            :voucher (or (get cmd-map "voucher") (:voucher cmd-map))
                                            :spend-dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))
                                            :storage-rpc-state-snapshot (select-keys state [:epoch :spend-dacs :faucet-spend-dacs])})]
        (if (:ok? res)
          {:state (:state res)
           :response (cond-> {"ok" true
                              "cmd" "backup-put"
                              "seq" (:seq res)
                              "cid" (:cid res)
                              "path" (:path res)
                              "relay_url" art-relay}
                       (:transport res) (assoc "transport" (name (:transport res))))
           :effects (:effects res)}
          {:state (:state res)
           :response (cond-> {"ok" false
                              "cmd" "backup-put"
                              "error" (name (or (:error res) :storage-publish-failed))
                              "stage" (when (:stage res) (name (:stage res)))
                              "status" (or (:status res) 0)}
                       (:rpc-error res) (assoc "rpc_error" (name (:rpc-error res))))
           :effects (:effects res)}))

      "backup-restore"
      (let [own-pk (kp/public-key kp)
            backup-path (backup/backup-pointer-path own-pk slot)
            fetched (default-http-fetch-backup-pointer-and-blob! art-relay backup-path)]
        (if-not (:ok? fetched)
          {:state state
           :response {"ok" false
                      "cmd" "backup-restore"
                      "error" (name (or (:error fetched) :backup-fetch-failed))
                      "path" backup-path}}
          (let [res (restore-encrypted-backup! {:key-provider kp
                                                :local-state state
                                                :blob (:blob fetched)
                                                :pointer (:pointer fetched)
                                                :slot slot})]
            (if (:ok? res)
              {:state (:state res)
               :response {"ok" true
                          "cmd" "backup-restore"
                          "seq" (:seq res)
                          "cid" (:cid res)
                          "path" (:path res)
                          "summary" (:summary res)}
               :effects (:effects res)}
              {:state (:state res)
               :response {"ok" false
                          "cmd" "backup-restore"
                          "error" (name (or (:error res) :backup-restore-failed))}
               :effects (:effects res)}))))

      "identity-migrate"
      (let [state-dir (or (:state-dir opts) (str (io/file (System/getProperty "user.home") ".bitecho-light")))
            passphrase (or (get cmd-map "passphrase")
                           (:passphrase cmd-map)
                           (:passphrase opts))
            passphrase-file (or (get cmd-map "passphrase_file")
                                (get cmd-map "passphrase-file")
                                (get cmd-map "keystore_passphrase_file")
                                (get cmd-map "keystore-passphrase-file")
                                (:passphrase-file cmd-map)
                                (:keystore-passphrase-file cmd-map)
                                (:keystore-passphrase-file opts)
                                (:passphrase-file opts))
            mig (identity/load-key-provider-identity!
                 state-dir :light-node
                 (cond-> {}
                   passphrase (assoc :passphrase passphrase)
                   passphrase-file (assoc :passphrase-file passphrase-file)))
            migrated? (boolean (some #(= :keystore-migrated-to-encrypted (:reason %)) (:diagnostics mig)))]
        (if (and (not= false (:ok? mig))
                 (= :encrypted-keystore-0600 (:keystore-security-tier mig)))
          (let [st' (cond-> (assoc state :keystore-security-tier :encrypted-keystore-0600)
                      migrated? (update-in [:diagnostics :keystore-migrated-to-encrypted] (fnil inc 0)))]
            {:state st'
             :response {"ok" true
                        "cmd" "identity-migrate"
                        "migrated" migrated?
                        "pubkey" (or (:pubkey-hex mig) (kp/public-key (:key-provider mig)))
                        "keystore_path" (str (io/file state-dir "identity" "keystore.enc.edn"))
                        "keystore_security_tier" "encrypted-keystore-0600"}})
          {:state state
           :response {"ok" false
                      "cmd" "identity-migrate"
                      "error" (name (or (:error mig) :passphrase-required))}}))

      "rotate-principal"
      (let [state-dir (or (:state-dir opts) (str (io/file (System/getProperty "user.home") ".bitecho-light")))
            pw-file (or (get cmd-map "keystore_passphrase_file")
                        (get cmd-map "keystore-passphrase-file")
                        (get cmd-map "passphrase_file")
                        (get cmd-map "passphrase-file")
                        (:keystore-passphrase-file opts)
                        (:passphrase-file opts))
            {:keys [passphrase]} (identity/resolve-keystore-passphrase!
                                  {:passphrase (or (get cmd-map "passphrase") (:passphrase cmd-map) (:passphrase opts))
                                   :passphrase-file pw-file})]
        (if (str/blank? (str passphrase))
          {:state state
           :response {"ok" false
                      "cmd" "rotate-principal"
                      "error" "keystore-unlock-failed"
                      "detail" "missing-passphrase"}}
          (let [identity-dir (io/file state-dir "identity")
                _ (.mkdirs identity-dir)
                enc-file (io/file identity-dir "keystore.enc.edn")
                existing-open (when (.exists enc-file)
                                (try (kp/open-keystore-edn (edn/read-string (slurp enc-file)) passphrase)
                                     (catch Exception _ nil)))
                existing-meta (when (:ok? existing-open) (:metadata existing-open))
                existing-mldsa (when (:ok? existing-open) (kp/open-keystore-mldsa65 existing-open))
                ed-pub (or (:pubkey-hex identity) (kp/public-key kp))
                ed-priv (or (:privkey-bytes identity) (get-in identity [:keypair :private]))
                epoch (long (or (get cmd-map "epoch") (:epoch cmd-map) (:epoch state) 0))
                sub-target (or (:subnet-id state) "devnet.bitecho.org")]
            (cond
              (and (.exists enc-file) (not (:ok? existing-open)))
              {:state state
               :response {"ok" false
                          "cmd" "rotate-principal"
                          "error" "keystore-unlock-failed"
                          "detail" "existing-keystore-unlock-failed"}}

              (and (some? existing-mldsa) (not (:ok? existing-mldsa)))
              {:state state
               :response {"ok" false
                          "cmd" "rotate-principal"
                          "error" "keystore-unlock-failed"
                          "detail" (name (or (:error existing-mldsa) :invalid-mldsa65-seed))}}

              (and (:ok? existing-mldsa) (:present? existing-mldsa))
              (let [rebuilt (kp/rebuild-v0-to-mldsa65-rotation-bundle-from-keystore
                             existing-open
                             {:ed25519-pubkey-hex ed-pub
                              :ed25519-privkey-bytes ed-priv
                              :epoch epoch})]
                (if-not (:ok? rebuilt)
                  {:state state
                   :response {"ok" false
                              "cmd" "rotate-principal"
                              "error" (name (or (:error rebuilt) :principal-rotation-resubmit-failed))
                              "principal_id" (:principal-id existing-mldsa)}}
                  (let [rot-env (hub-dispatch/build-principal-rotate-envelope
                                 ed-pub ed-priv sub-target (:record rebuilt))
                        submitted? (boolean
                                    (when (and (string? relay-url) (not (str/blank? relay-url)))
                                      (let [r (try (submit-relay-envelope! relay-url rot-env {:timeout-ms 5000})
                                                   (catch Exception _ nil))]
                                        (and (map? r) (or (true? (:ok r)) (true? (get r "ok")))))))]
                    (when-let [la (:live-mldsa65-atom identity)]
                      (reset! la {:principal-id (:principal-id existing-mldsa)
                                  :sig-alg (:sig-alg existing-mldsa)
                                  :mldsa65-pk-hex (:pk-hex existing-mldsa)
                                  :mldsa65-privkey-bytes (:private-key existing-mldsa)}))
                    {:state (assoc state
                                   :principal-id (:principal-id rebuilt)
                                   :sig-alg (:sig-alg rebuilt)
                                   :keystore-security-tier :encrypted-keystore-0600)
                     :response {"ok" true
                                "cmd" "rotate-principal"
                                "already_rotated" true
                                "resubmitted" submitted?
                                "prev_principal_id" (:prev-principal-id rebuilt)
                                "principal_id" (:principal-id rebuilt)
                                "sig_alg" (:sig-alg rebuilt)
                                "epoch" epoch
                                "mesh_submitted" submitted?
                                "keystore_security_tier" "encrypted-keystore-0600"
                                "path" (.getAbsolutePath enc-file)}})))

              :else
              (let [bundle (kp/build-v0-to-mldsa65-rotation-bundle
                            {:ed25519-pubkey-hex ed-pub
                             :ed25519-privkey-bytes ed-priv
                             :epoch epoch})]
                (if-not (:ok? bundle)
                  {:state state
                   :response {"ok" false
                              "cmd" "rotate-principal"
                              "error" (name (or (:error bundle) :principal-rotation-failed))}}
                  (let [seed (or (:seed-bytes existing-open)
                                 (kp/extract-ed25519-seed ed-priv))
                        new-meta (merge (or existing-meta {}) (:metadata-patch bundle))
                        sealed-ks (kp/seal-keystore-edn
                                   {:pubkey ed-pub
                                    :seed-bytes seed
                                    :passphrase passphrase
                                    :iterations (long (or (:kdf-iterations opts) kp/min-kdf-iterations))
                                    :created-ms (long (or (:created-ms existing-open) (System/currentTimeMillis)))
                                    :metadata new-meta})
                        _ (jvm-shell/write-atomic-fsync! (.getAbsolutePath enc-file) (.getBytes (pr-str sealed-ks) "UTF-8"))
                        verify-open (try (kp/open-keystore-edn (edn/read-string (slurp enc-file)) passphrase)
                                         (catch Exception _ nil))
                        verify-mldsa (when (:ok? verify-open) (kp/open-keystore-mldsa65 verify-open))]
                    (if-not (and (:ok? verify-open)
                                 (:ok? verify-mldsa)
                                 (:present? verify-mldsa)
                                 (= (:principal-id bundle) (:principal-id verify-mldsa)))
                      {:state state
                       :response {"ok" false
                                  "cmd" "rotate-principal"
                                  "error" "keystore-rotation-verify-failed"}}
                      (let [rot-env (hub-dispatch/build-principal-rotate-envelope
                                     ed-pub ed-priv sub-target (:record bundle))
                            submitted? (boolean
                                        (when (and (string? relay-url) (not (str/blank? relay-url)))
                                          (let [r (try (submit-relay-envelope! relay-url rot-env {:timeout-ms 5000})
                                                       (catch Exception _ nil))]
                                            (and (map? r) (or (true? (:ok r)) (true? (get r "ok")))))))]
                        (when-let [la (:live-mldsa65-atom identity)]
                          (reset! la {:principal-id (:principal-id verify-mldsa)
                                      :sig-alg (:sig-alg verify-mldsa)
                                      :mldsa65-pk-hex (:pk-hex verify-mldsa)
                                      :mldsa65-privkey-bytes (:private-key verify-mldsa)}))
                        {:state (assoc state
                                       :principal-id (:principal-id bundle)
                                       :sig-alg (:sig-alg bundle)
                                       :keystore-security-tier :encrypted-keystore-0600)
                         :response {"ok" true
                                    "cmd" "rotate-principal"
                                    "already_rotated" false
                                    "prev_principal_id" (:prev-principal-id bundle)
                                    "principal_id" (:principal-id bundle)
                                    "sig_alg" (:sig-alg bundle)
                                    "epoch" epoch
                                    "mesh_submitted" submitted?
                                    "keystore_security_tier" "encrypted-keystore-0600"
                                    "path" (.getAbsolutePath enc-file)}})))))))))

      ("provision-kem-keys" "rotate-kem-keys")
      (let [rotate? (boolean (or (= verb "rotate-kem-keys")
                                 (true? (get cmd-map "rotate"))
                                 (true? (:rotate cmd-map))))
            state-dir (or (:state-dir opts) (str (io/file (System/getProperty "user.home") ".bitecho-light")))
            identity-dir (io/file state-dir "identity")
            enc-file (io/file identity-dir "keystore.enc.edn")
            pw-file (or (get cmd-map "keystore_passphrase_file")
                        (get cmd-map "keystore-passphrase-file")
                        (get cmd-map "passphrase_file")
                        (get cmd-map "passphrase-file")
                        (:keystore-passphrase-file opts)
                        (:passphrase-file opts))
            {:keys [passphrase]} (identity/resolve-keystore-passphrase!
                                  {:passphrase (or (get cmd-map "passphrase") (:passphrase cmd-map) (:passphrase opts))
                                   :passphrase-file pw-file})]
        (cond
          (not (.exists enc-file))
          {:state state
           :response {"ok" false
                      "cmd" verb
                      "error" "encrypted-keystore-required"
                      "detail" "keystore.enc.edn does not exist; run identity-migrate first"
                      "path" (.getAbsolutePath enc-file)}}

          (str/blank? (str passphrase))
          {:state state
           :response {"ok" false
                      "cmd" verb
                      "error" "keystore-unlock-failed"
                      "detail" "missing-passphrase"}}

          :else
          (let [existing-ks (try (edn/read-string (slurp enc-file))
                                 (catch Exception _ nil))
                kem-seq-raw (or (get cmd-map "kem_seq")
                                (get cmd-map "kem-seq")
                                (:kem-seq cmd-map)
                                (:kem_seq cmd-map))
                kem-seq-num (when (some? kem-seq-raw)
                              (try (let [n (Long/parseLong (str/trim (str kem-seq-raw)))]
                                     (if (pos? n) n :invalid))
                                   (catch Exception _ :invalid)))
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
                                 :now-ms (System/currentTimeMillis)}
                          (some? kem-seq-num) (assoc :kem-seq kem-seq-num))))]
            (if-not (:ok? prov)
              {:state state
               :response {"ok" false
                          "cmd" verb
                          "error" (name (or (:error prov) :kem-provision-failed))}}
              (let [persist-ok?
                    (if-not (:modified? prov)
                      true
                      (do
                        (jvm-shell/write-atomic-fsync! (.getAbsolutePath enc-file) (.getBytes (pr-str (:keystore-map prov)) "UTF-8"))
                        (let [reopen (try (kp/open-keystore-edn (edn/read-string (slurp enc-file)) passphrase)
                                          (catch Exception _ nil))
                              rekem (when (:ok? reopen) (kp/open-keystore-kem-keys reopen))]
                          (boolean (and (:ok? reopen)
                                        (:ok? rekem)
                                        (:present? rekem)
                                        (= (:kem-keys prov) (:kem-keys rekem)))))))]
                (if-not persist-ok?
                  {:state state
                   :response {"ok" false
                              "cmd" verb
                              "error" "keystore-kem-verify-failed"}}
                  (let [kem-pub (:kem-keys prov)
                        mkeys (:member-keys prov)
                        st' (assoc state
                                   :kem-keys kem-pub
                                   :keystore-security-tier :encrypted-keystore-0600)]
                    (when-let [ka (:live-kem-keys-atom identity)]
                      (reset! ka {:kem-keys kem-pub
                                  :kem-member-keys mkeys}))
                    (when state-atom
                      (reset! state-atom st'))
                    {:state st'
                     :response {"ok" true
                                "cmd" verb
                                "provisioned" true
                                "modified" (boolean (:modified? prov))
                                "already_provisioned" (boolean (:already-provisioned? prov))
                                "rotated" (boolean (and (:modified? prov) rotate?))
                                "kem_keys" (sb/kem-keys->wire-map kem-pub)
                                "keystore_security_tier" "encrypted-keystore-0600"
                                "path" (.getAbsolutePath enc-file)}})))))))
      nil)))

(defn- apply-jvm-startup-diagnostics!
  [initial-state identity load-diags]
  (let [id-diags (vec (or (:diagnostics identity) []))
        all-diags (into id-diags (or load-diags []))
        corrupt-fallback? (boolean (some #(= :local-state-corrupt-fallback (:reason %)) load-diags))
        st-with-diags (reduce (fn [acc d]
                                (if-let [r (:reason d)]
                                  (update-in acc [:diagnostics r] (fnil inc 0))
                                  acc))
                              initial-state
                              all-diags)]
    (doseq [d all-diags]
      (binding [*out* *err*]
        (println (json/write-str {"event" "diagnostic"
                                  "reason" (name (or (:reason d) :unknown))
                                  "detail" (or (:detail d) (:path d) "")}))))
    (cond-> (assoc st-with-diags
                   :keystore-security-tier
                   (or (:keystore-security-tier identity)
                       (:keystore-security-tier st-with-diags)
                       :legacy-file-0600))
      corrupt-fallback? (assoc :pending-corrupt-auto-restore? true))))

(defn maybe-auto-restore-corrupt-state!
  "BIP-022 Stage C §3.2.2 (F3b): when `state-atom` has `:pending-corrupt-auto-restore? true`
   after a corrupt `state.fressian` fallback, automatically attempts on-network `backup-restore`
   for `storage/<64-hex-pubkey>/state-backup-v1`. Emits counted `:local-state-corrupt-auto-restored`,
   `:local-state-corrupt-no-backup`, or `:local-state-corrupt-auto-restore-failed` loudly (Rule 5)
   without ever crashing startup."
  [state-atom identity state-file relay-url opts]
  (when (:pending-corrupt-auto-restore? @state-atom)
    (let [state @state-atom
          kp (or (:key-provider identity)
                 (when (:privkey-bytes identity)
                   (kp/make-memory-key-provider
                    (:privkey-bytes identity)
                    (or (:keystore-security-tier identity) :legacy-file-0600))))
          slot (or (:slot opts) "state-backup-v1")
          fetch-fn (or (:fetch-backup-fn opts) default-http-fetch-backup-pointer-and-blob!)
          emit-diag! (fn [reason detail]
                       (binding [*out* *err*]
                         (println (json/write-str {"event" "diagnose"
                                                   "reason" (name reason)
                                                   "detail" (str (or detail ""))}))))]
      (if (or (nil? kp) (str/blank? (str relay-url)))
        (do
          (swap! state-atom #(-> (dissoc % :pending-corrupt-auto-restore?)
                                 (update-in [:diagnostics :local-state-corrupt-auto-restore-failed] (fnil inc 0))))
          (emit-diag! :local-state-corrupt-auto-restore-failed "missing-relay-or-key-provider")
          {:ok? false :reason :local-state-corrupt-auto-restore-failed})
        (let [own-pk (kp/public-key kp)
              backup-path (backup/backup-pointer-path own-pk slot)
              fetched (try (fetch-fn relay-url backup-path)
                           (catch Exception e
                             {:ok? false :error :backup-fetch-failed :detail (.getMessage e)}))]
          (if-not (:ok? fetched)
            (let [reason (if (= :backup-not-found (:error fetched))
                           :local-state-corrupt-no-backup
                           :local-state-corrupt-auto-restore-failed)]
              (swap! state-atom #(-> (dissoc % :pending-corrupt-auto-restore?)
                                     (update-in [:diagnostics reason] (fnil inc 0))))
              (emit-diag! reason (or (:detail fetched) (name (or (:error fetched) :backup-fetch-failed))))
              {:ok? false :reason reason})
            (let [res (restore-encrypted-backup! {:key-provider kp
                                                  :local-state (dissoc state :pending-corrupt-auto-restore?)
                                                  :blob (:blob fetched)
                                                  :pointer (:pointer fetched)
                                                  :slot slot})]
              (if (:ok? res)
                (let [st' (-> (:state res)
                              (dissoc :pending-corrupt-auto-restore?)
                              (update-in [:diagnostics :local-state-corrupt-auto-restored] (fnil inc 0)))]
                  (reset! state-atom st')
                  (when state-file
                    (try (save-light-state-async! state-file st') (catch Exception _ nil)))
                  (emit-diag! :local-state-corrupt-auto-restored (:cid res))
                  {:ok? true :reason :local-state-corrupt-auto-restored :seq (:seq res) :cid (:cid res) :summary (:summary res)})
                (do
                  (swap! state-atom #(-> (dissoc % :pending-corrupt-auto-restore?)
                                         (update-in [:diagnostics :local-state-corrupt-auto-restore-failed] (fnil inc 0))))
                  (emit-diag! :local-state-corrupt-auto-restore-failed (name (or (:error res) :backup-restore-failed)))
                  {:ok? false :reason :local-state-corrupt-auto-restore-failed :error (:error res)})))))))))

;; -----------------------------------------------------------------------------
;; Validator Connection Manager
;; -----------------------------------------------------------------------------

(defn ordered-validator-candidates
  "Builds a deterministic, failover-prioritized list of validator candidate nodes.
   Prioritizes active home-set candidates, followed by the remaining bootstrap nodes
   sorted deterministically by name, and rotates the candidate list by validator-cursor."
  [bootstrap-descriptor home-set validator-cursor]
  (ln-shared/ordered-validator-candidates bootstrap-descriptor home-set validator-cursor))

(defn fetch-validator-accountz!
  "Fetches accountz info from a validator node via HTTP GET or :accountz-fetcher.
   Returns parsed EDN map or nil if unreachable."
  [bootstrap pubkey opts]
  (if-let [fetcher (:accountz-fetcher opts)]
    (fetcher pubkey)
    (let [candidates (ordered-validator-candidates bootstrap nil 0)
          client (or (:http-client opts) (default-http-client))]
      (some (fn [cand]
              (let [ip (:ip cand)
                    http-port (or (:http-port cand) (:http_port cand) 8080)
                    url-str (str "http://" ip ":" http-port "/accountz?pubkey=" pubkey)]
                (try
                  (let [req (-> (HttpRequest/newBuilder)
                                (.uri (URI/create url-str))
                                (.timeout (Duration/ofMillis 1500))
                                (.GET)
                                (.build))
                        resp (.send client req (HttpResponse$BodyHandlers/ofString))]
                    (when (= 200 (.statusCode resp))
                      (let [body (.body resp)]
                        (try
                          (edn/read-string body)
                          (catch Exception _ nil)))))
                  (catch Exception _ nil))))
            candidates))))

;; -----------------------------------------------------------------------------
;; HTTP Gateway Relay Client Helpers (/relay/v1/*)
;; -----------------------------------------------------------------------------

(defn submit-relay-envelope!
  "Submits an envelope (hex string, bytes, or map) to the HTTP relay at `relay-url`.
   Returns parsed response map or {:ok false :error ...}."
  ([relay-url envelope]
   (submit-relay-envelope! relay-url envelope nil))
  ([relay-url envelope opts]
   (let [client (or (:http-client opts) (default-http-client))
         url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/send")
         wire-hex (cond
                    (string? envelope) envelope
                    (bytes? envelope) (basalt/bytes->hex envelope)
                    (map? envelope) (try (basalt/bytes->hex (fressian/encode-canonical envelope))
                                         (catch Exception _ (basalt/bytes->hex (fressian/encode-wire envelope))))
                    :else (str envelope))
         payload (json/write-str {"envelope_hex" wire-hex})
         req (-> (HttpRequest/newBuilder)
                 (.uri (URI/create url))
                 (.header "Content-Type" "application/json")
                 (.timeout (Duration/ofMillis (long (or (:timeout-ms opts) 5000))))
                 (.POST (HttpRequest$BodyPublishers/ofString payload StandardCharsets/UTF_8))
                 (.build))]
     (try
       (let [resp (.send client req (HttpResponse$BodyHandlers/ofString))
             st (.statusCode resp)]
         (try
           (let [parsed (json/read-str (.body resp))]
             (if (map? parsed)
               (cond-> parsed
                 (not (contains? parsed "status")) (assoc "status" st)
                 (and (not (<= 200 st 299)) (not (contains? parsed "ok"))) (assoc "ok" false))
               {"ok" (<= 200 st 299) "status" st "body" parsed}))
           (catch Exception _
             {"ok" false "error" "invalid-json-response" "status" st})))
       (catch Exception e
         {"ok" false "error" (.getMessage e)})))))

(defn poll-relay-envelopes!
  "Polls the HTTP relay for envelopes addressed to `pubkey` (or broadcast).
   Wave 11A: Signs epoch-bound `poll-v2` (`X-Bitecho-Poll-Epoch`) when synced `:poll-epoch > 0`
   (strictly omitted when unsynced/nil/0), with single-shot narrow N-1 v1 retry & Rule 5 counter."
  ([relay-url pubkey privkey]
   (poll-relay-envelopes! relay-url pubkey privkey nil))
  ([relay-url pubkey privkey opts]
   (let [client (or (:http-client opts) (default-http-client))
         base-url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/poll")
         pk-hex (if (bytes? pubkey) (basalt/bytes->hex pubkey) (str pubkey))
         since-seq (long (or (:since-seq opts) (:seq-gte opts) 0))
         bseq (long (or (:since-broadcast-seq opts) 0))
         wait-ms (or (:timeout-ms opts) (:wait-ms opts))
         sub-param (when-let [s (:subnets opts)]
                     (if (coll? s) (str/join "," s) (str s)))
         params (cond-> {"pubkey" pk-hex
                         "since_seq" (str since-seq)}
                  (:since-broadcast-seq opts) (assoc "since_broadcast_seq" (str (:since-broadcast-seq opts)))
                  (:limit opts) (assoc "limit" (str (:limit opts)))
                  (:timeout-ms opts) (assoc "timeout_ms" (str (:timeout-ms opts)))
                  (:since-ms opts) (assoc "since_ms" (str (:since-ms opts)))
                  sub-param (assoc "subnets" sub-param))
         q-str (str/join "&" (map (fn [[k v]] (str (java.net.URLEncoder/encode (name k) StandardCharsets/UTF_8)
                                                   "="
                                                   (java.net.URLEncoder/encode (str v) StandardCharsets/UTF_8)))
                                  params))
         sa (:state-atom opts)
         poll-ep (or (:poll-epoch opts) (:poll_epoch opts) (when sa (synced-epoch-from-state sa)))
         send-once
         (fn [force-v1?]
           (let [now-ms (System/currentTimeMillis)
                 nonce (if (and (not force-v1?) (:nonce opts))
                         (:nonce opts)
                         (basalt/bytes->hex (crypto/random-bytes 16)))
                 auth (relay/build-poll-auth-fields
                       privkey
                       (cond-> {:pubkey pk-hex
                                :since-seq since-seq
                                :timestamp-ms now-ms
                                :nonce nonce
                                :force-v1? (boolean force-v1?)}
                         poll-ep (assoc :poll-epoch poll-ep)))
                 ep-used (:poll-epoch auth)
                 req (cond-> (HttpRequest/newBuilder)
                       true (.uri (URI/create (str base-url "?" q-str)))
                       true (.header "X-Bitecho-Pubkey" pk-hex)
                       true (.header "X-Bitecho-Since-Seq" (str since-seq))
                       true (.header "X-Bitecho-Since-Broadcast-Seq" (str bseq))
                       true (.header "X-Bitecho-Timestamp-Ms" (str now-ms))
                       true (.header "X-Bitecho-Nonce" nonce)
                       true (.header "X-Bitecho-Signature" (:sig auth))
                       ep-used (.header "X-Bitecho-Poll-Epoch" (str ep-used))
                       (some? wait-ms) (.header "X-Bitecho-Wait-Ms" (str wait-ms))
                       sub-param (.header "X-Bitecho-Subnets" sub-param)
                       true (.timeout (Duration/ofMillis (long (+ (or (:timeout-ms opts) 0) 5000))))
                       true (.GET)
                       true (.build))]
             (try
               (let [resp (.send client req (HttpResponse$BodyHandlers/ofString))
                     st (.statusCode resp)
                     parsed (try
                              (let [p (json/read-str (.body resp))]
                                (if (map? p)
                                  (cond-> p
                                    (not (contains? p "status")) (assoc "status" st)
                                    (and (not (<= 200 st 299)) (not (contains? p "ok"))) (assoc "ok" false))
                                  {"ok" (<= 200 st 299) "status" st "body" p}))
                              (catch Exception _
                                {"ok" false "error" "invalid-json-response" "status" st}))]
                 {:res parsed :status st :ep-used ep-used})
               (catch Exception e
                 {:res {"ok" false "error" (.getMessage e)} :status nil :ep-used ep-used}))))
         r0 (send-once false)]
     (if (and (:ep-used r0)
              (false? (get (:res r0) "ok"))
              (relay/should-fallback-poll-auth-v1?
               {:status (:status r0)
                :error (get (:res r0) "error")
                :reason (get (:res r0) "reason")
                :auth-v2? (boolean (get (:res r0) "auth_v2"))}))
       (do
         (when sa
           (swap! sa core-infra/bump-diagnostic-counter :poll-auth-v1-n1-fallback))
         (:res (send-once true)))
       (:res r0)))))

(defn ack-relay-envelopes!
  "Acknowledges envelopes processed up to `up-to-seq` at `relay-url`.
   Wave 11A: Signs epoch-bound `poll-v2` (`poll_epoch` / `X-Bitecho-Poll-Epoch`) when synced
   `:poll-epoch > 0` (strictly omitted when unsynced/nil/0), with single-shot narrow N-1 v1 retry."
  ([relay-url pubkey privkey up-to-seq]
   (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil))
  ([relay-url pubkey privkey up-to-seq opts]
   (let [client (or (:http-client opts) (default-http-client))
         url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/ack")
         pk-hex (if (bytes? pubkey) (basalt/bytes->hex pubkey) (str pubkey))
         ack-seq (long (or up-to-seq 0))
         ack-bseq (or (:ack-broadcast-seq opts) (:ack_broadcast_seq opts))
         sa (:state-atom opts)
         poll-ep (or (:poll-epoch opts) (:poll_epoch opts) (when sa (synced-epoch-from-state sa)))
         send-once
         (fn [force-v1?]
           (let [now-ms (System/currentTimeMillis)
                 nonce (if (and (not force-v1?) (:nonce opts))
                         (:nonce opts)
                         (basalt/bytes->hex (crypto/random-bytes 16)))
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
                 payload (json/write-str payload-map)
                 req (cond-> (HttpRequest/newBuilder)
                       true (.uri (URI/create url))
                       true (.header "Content-Type" "application/json")
                       true (.header "X-Bitecho-Pubkey" pk-hex)
                       true (.header "X-Bitecho-Ack-Seq" (str ack-seq))
                       true (.header "X-Bitecho-Timestamp-Ms" (str now-ms))
                       true (.header "X-Bitecho-Nonce" nonce)
                       true (.header "X-Bitecho-Signature" sig)
                       ep-used (.header "X-Bitecho-Poll-Epoch" (str ep-used))
                       ack-bseq (.header "X-Bitecho-Ack-Broadcast-Seq" (str ack-bseq))
                       true (.timeout (Duration/ofMillis (long (or (:timeout-ms opts) 5000))))
                       true (.POST (HttpRequest$BodyPublishers/ofString payload StandardCharsets/UTF_8))
                       true (.build))]
             (try
               (let [resp (.send client req (HttpResponse$BodyHandlers/ofString))
                     st (.statusCode resp)
                     parsed (try
                              (let [p (json/read-str (.body resp))]
                                (if (map? p)
                                  (cond-> p
                                    (not (contains? p "status")) (assoc "status" st)
                                    (and (not (<= 200 st 299)) (not (contains? p "ok"))) (assoc "ok" false))
                                  {"ok" (<= 200 st 299) "status" st "body" p}))
                              (catch Exception _
                                {"ok" false "error" "invalid-json-response" "status" st}))]
                 {:res parsed :status st :ep-used ep-used})
               (catch Exception e
                 {:res {"ok" false "error" (.getMessage e)} :status nil :ep-used ep-used}))))
         r0 (send-once false)]
     (if (and (:ep-used r0)
              (false? (get (:res r0) "ok"))
              (relay/should-fallback-poll-auth-v1?
               {:status (:status r0)
                :error (get (:res r0) "error")
                :reason (get (:res r0) "reason")
                :auth-v2? (boolean (get (:res r0) "auth_v2"))}))
       (do
         (when sa
           (swap! sa core-infra/bump-diagnostic-counter :poll-auth-v1-n1-fallback))
         (:res (send-once true)))
       (:res r0)))))

(defn fetch-relay-chain-state!
  "Fetches chain-state and bootstrap info from `relay-url`."
  ([relay-url]
   (fetch-relay-chain-state! relay-url nil))
  ([relay-url opts]
   (let [client (or (:http-client opts) (default-http-client))
         base-url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/chain-state")
         q-parts (cond-> []
                   (:pubkey opts) (conj (str "pubkey=" (java.net.URLEncoder/encode (str (:pubkey opts)) StandardCharsets/UTF_8)))
                   (:nonce opts) (conj (str "nonce=" (java.net.URLEncoder/encode (str (:nonce opts)) StandardCharsets/UTF_8))))
         url (if (seq q-parts)
               (str base-url "?" (str/join "&" q-parts))
               base-url)
         req (-> (HttpRequest/newBuilder)
                 (.uri (URI/create url))
                 (.timeout (Duration/ofMillis (long (or (:timeout-ms opts) 12000))))
                 (.GET)
                 (.build))]
     (try
       (let [resp (.send client req (HttpResponse$BodyHandlers/ofString))
             st (.statusCode resp)]
         (try
           (let [parsed (json/read-str (.body resp))]
             (if (map? parsed)
               (cond-> parsed
                 (not (contains? parsed "status")) (assoc "status" st)
                 (and (not (<= 200 st 299)) (not (contains? parsed "ok"))) (assoc "ok" false))
               {"ok" (<= 200 st 299) "status" st "body" parsed}))
           (catch Exception _
             {"ok" false "error" "invalid-json-response" "status" st})))
       (catch Exception e
         {"ok" false "error" (.getMessage e)})))))

(defn query-validator-chain-state!
  "Dials a single validator node over Port 5010/DTLS, sends :query-chain-state,
   awaits and returns the signed :chain-state-snapshot map (or nil on timeout/error)."
  [identity node pubkey privkey-bytes opts]
  (let [client-node (api/create-node (light-rt/build-validator-node-config identity node opts (identity/generate-random-ice-creds)))
        snapshot-promise (promise)
        nonce (or (:nonce opts) (str (System/currentTimeMillis) "-" (java.util.UUID/randomUUID)))
        transport (or (:transport opts) :datachannel)
        remote-sdp (light-rt/build-validator-remote-sdp node opts identity/normalize-fingerprint #(resolve-proxy-url nil))
        callbacks (ln-shared/make-chain-state-query-callbacks
                   client-node identity pubkey privkey-bytes nonce #(deliver snapshot-promise %)
                   {:api-send! api/send! :bytes-pred bytes?})]
    (try
      (if (or (= transport :tcp) (= transport :connect))
        (api/start-tcp! client-node remote-sdp callbacks)
        (do (api/start! client-node remote-sdp callbacks) (configure-udp-receive-buffer! client-node)))
      (api/set-max-message-size! client-node)
      (try (deref snapshot-promise (long (or (:timeout-ms opts) 4000)) nil)
           (catch InterruptedException _ nil))
      (catch Exception _ nil)
      (finally (try (api/close! client-node) (catch Exception _ nil))))))

(defn fetch-directory-descriptor!
  "Fetches and parses a directory descriptor for nickname under domain.
   Supports qualified `<domain>/<nickname>` strings (`P-SOAK-2`).
   Supports injectable (:directory-fetcher opts) (fn [domain nickname] ...) for deterministic testing.
   Over HTTP/HTTPS, fetches https://<domain>/directory/<nickname>.json (falling back to https://<domain>/<nickname>),
   and parses via hub-identity/parse-directory-descriptor-text."
  ([domain nickname] (fetch-directory-descriptor! domain nickname nil))
  ([domain nickname opts]
   (let [raw-nick (str/trim (str (or nickname "")))
         slash-idx (.lastIndexOf raw-nick "/")
         [eff-domain eff-nick] (if (pos? slash-idx)
                                 [(subs raw-nick 0 slash-idx)
                                  (subs raw-nick (inc slash-idx))]
                                 [domain raw-nick])]
     (if-let [custom-fetcher (:directory-fetcher opts)]
       (try
         (let [res (or (custom-fetcher eff-domain eff-nick)
                       (when (not= raw-nick eff-nick)
                         (custom-fetcher domain raw-nick)))]
           (cond
             (map? res) res
             (string? res) (hub-identity/parse-directory-descriptor-text res)
             :else nil))
         (catch Exception _ nil))
       (let [dom (if (or (nil? eff-domain) (str/blank? eff-domain)) "bitecho.org" (str/trim eff-domain))
             net-uri (or (:network-uri opts) "bitecho.org")
             url-v1 (str "https://" dom "/directory/v1/" net-uri "/" eff-nick)
             url1 (str "https://" dom "/directory/" eff-nick ".json")
             url2 (str "https://" dom "/" eff-nick)
             local-f1 (io/file "devnet/directory" (str eff-nick ".json"))
             client (or (:http-client opts) (default-http-client))
             fetch-url (fn [^String u]
                         (try
                           (let [req (-> (HttpRequest/newBuilder)
                                         (.uri (URI/create u))
                                         (.timeout (Duration/ofMillis 4000))
                                         (.GET)
                                         (.build))
                                 resp (.send client req (HttpResponse$BodyHandlers/ofString))]
                             (when (= 200 (.statusCode resp))
                               (.body resp)))
                           (catch Exception _ nil)))]
         (or (if-let [body-v1 (fetch-url url-v1)]
               (hub-identity/parse-directory-descriptor-text body-v1)
               (if-let [body1 (fetch-url url1)]
                 (hub-identity/parse-directory-descriptor-text body1)
                 (when-let [body2 (fetch-url url2)]
                   (hub-identity/parse-directory-descriptor-text body2))))
             (when (.exists local-f1)
               (hub-identity/parse-directory-descriptor-text (slurp local-f1)))))))))

(defn fetch-inband-chain-state-quorum!
  "Fetches chain state snapshots from validators in parallel, cross-checking via verify-chain-state-quorum.
   Supports injectable (:inband-snapshot-fetcher opts) for deterministic testing.
   Returns {:ok? true :snapshot agreed-snap :quorum-count n :validators [...]} or {:ok? false :error <reason>}."
  [identity bootstrap pubkey privkey-bytes opts]
  (if-let [fetcher (:inband-snapshot-fetcher opts)]
    (let [res (fetcher pubkey)]
      (if (and (map? res) (contains? res :ok?) (false? (:ok? res)))
        res
        (let [snaps (if (map? res) (or (:snapshots res) [res]) res)
              snap-ep (reduce max 0 (map #(long (or (:finalized-epoch %) (get % "finalized-epoch") (get % "finalized_epoch") 0)) snaps))
              trusted (hub-sync/trusted-validators-for-epoch (or (:state opts) {:bootstrap bootstrap}) snap-ep)
              q-opts (assoc opts
                            :expected-pubkey pubkey
                            :trusted-validators trusted
                            :min-finalized-epoch (long (or (:min-finalized-epoch opts) 0)))]
          (if (empty? snaps)
            {:ok? false :error "no-inband-snapshots-returned"}
            (hub-sync/verify-chain-state-quorum snaps q-opts)))))
    (let [nodes (vals (:nodes bootstrap))]
      (if (empty? nodes)
        {:ok? false :error "empty-bootstrap-nodes"}
        (let [timeout-ms (long (or (:timeout-ms opts) 2500))
              nonce (str (System/currentTimeMillis) "-" (java.util.UUID/randomUUID))
              q-opts (assoc opts :timeout-ms timeout-ms :nonce nonce)
              snaps (->> nodes
                         (pmap (fn [node]
                                 (try
                                   (query-validator-chain-state! identity node pubkey privkey-bytes q-opts)
                                   (catch Exception _ nil))))
                         (filterv some?))
              snap-ep (reduce max 0 (map #(long (or (:finalized-epoch %) (get % "finalized-epoch") (get % "finalized_epoch") 0)) snaps))
              trusted (hub-sync/trusted-validators-for-epoch (or (:state opts) {:bootstrap bootstrap}) snap-ep)
              verify-opts (assoc opts
                                 :expected-pubkey pubkey
                                 :expected-nonce nonce
                                 :trusted-validators trusted
                                 :min-finalized-epoch (long (or (:min-finalized-epoch opts) 0)))]
          (if (empty? snaps)
            {:ok? false :error "no-inband-snapshots-returned"}
            (hub-sync/verify-chain-state-quorum snaps verify-opts)))))))

(defn- infer-bootstrap-relay-url
  [bootstrap opts]
  (when (and (nil? (:inband-snapshot-fetcher opts))
             (nil? (:accountz-fetcher opts))
             (not (false? (:use-relay-fast-path? opts))))
    (let [u (or (:relay-url bootstrap)
                (get-in bootstrap [:relay :url])
                (first (:https-relay-urls bootstrap))
                (when (some #(contains? #{"35.212.172.159" "35.209.253.119" "35.211.30.106"} (:ip %))
                            (vals (:nodes bootstrap)))
                  "https://ns1.bitecho.org"))]
      (when (and (string? u) (not (str/blank? u)))
        u))))

(defn maybe-sync-account-state!
  "Wire-first chain-state 2f+1 quorum sync on JVM (tries in-band validator quorum over
   Port 5010/DTLS first, falling back to HTTPS `/relay/v1/chain-state` with counted
   `:chain-state-http-fallback` unless explicit `--relay-only` is set). Delegates to
   `ln-shared/maybe-sync-account-state!`."
  [state-atom bootstrap pubkey privkey-bytes opts]
  (ln-shared/maybe-sync-account-state!
   state-atom bootstrap pubkey privkey-bytes opts
   {:gen-nonce! #(str (System/currentTimeMillis) "-" (java.util.UUID/randomUUID))
    :infer-bootstrap-relay-url infer-bootstrap-relay-url
    :fetch-relay-chain-state! (fn [url ropts on-res]
                                (on-res (try (fetch-relay-chain-state! url ropts) (catch Exception _ nil))))
    :fetch-inband-quorum! (fn [id bs pk sk iopts on-res]
                            (on-res (fetch-inband-chain-state-quorum! id bs pk sk iopts)))}
   clojure.core/identity))

(defn query-validator-statusz!
  "Dials a single validator/relay node over Port 5010/DTLS on JVM, sends a signed
   `:rpc-req` `:statusz` frame, and awaits the matching `:rpc-res` (or nil on timeout/error)."
  [identity node req opts]
  (let [client-node (api/create-node (light-rt/build-validator-node-config identity node opts (identity/generate-random-ice-creds)))
        res-promise (promise)
        transport (or (:transport opts) :datachannel)
        remote-sdp (light-rt/build-validator-remote-sdp node opts identity/normalize-fingerprint #(resolve-proxy-url nil))
        callbacks (ln-shared/make-statusz-query-callbacks
                   client-node identity req #(deliver res-promise %)
                   {:api-send! api/send! :bytes-pred bytes?})]
    (try
      (if (or (= transport :tcp) (= transport :connect))
        (api/start-tcp! client-node remote-sdp callbacks)
        (do (api/start! client-node remote-sdp callbacks) (configure-udp-receive-buffer! client-node)))
      (api/set-max-message-size! client-node)
      (try (deref res-promise (long (or (:timeout-ms opts) 4000)) nil)
           (catch InterruptedException _ nil))
      (catch Exception _ nil)
      (finally (try (api/close! client-node) (catch Exception _ nil))))))

(defn query-statusz!
  "Wire-first `:statusz` RPC query on JVM: prefers wire `:rpc-req :statusz` (via `:wire-send!`
   or `query-validator-statusz!`), falling back to HTTP `GET <url>/statusz` with counted
   `:statusz-http-fallback` (honoring explicit `--relay-only`). Delegates to
   `ln-shared/query-statusz-wire-first!`."
  [state-atom opts]
  (let [wire-fn (or (:wire-send! opts)
                    (when (and (:identity opts) (:node opts))
                      (fn [req cb]
                        (let [res (query-validator-statusz! (:identity opts) (:node opts) req opts)]
                          (if (and (map? res) (:ok? res))
                            (cb {:ok? true :data (:data res)})
                            (cb {:ok? false :error (or (:error res) :statusz-wire-timeout)}))))))]
    (ln-shared/query-statusz-wire-first!
     state-atom
     (assoc opts :wire-available? (boolean (and (not (:relay-only? opts))
                                                (fn? wire-fn))))
     {:query-wire-statusz! (fn [req on-res]
                             (if (fn? wire-fn)
                               (wire-fn req on-res)
                               (on-res {:ok? false :error :wire-adapter-not-configured})))
      :fetch-http-statusz! (fn [base-url on-res]
                             (let [clean (relay/normalize-relay-base-url base-url)]
                               (if-not clean
                                 (on-res {:ok? false :error :invalid-http-statusz-url})
                                 (try
                                   (let [req (-> (HttpRequest/newBuilder (URI/create (str clean "/statusz")))
                                                 (.timeout (Duration/ofMillis (long (or (:timeout-ms opts) 5000))))
                                                 (.GET)
                                                 (.build))
                                         resp (.send ^HttpClient @shared-http11-client req (HttpResponse$BodyHandlers/ofString))
                                         status (.statusCode resp)
                                         parsed (try (json/read-str (.body resp)) (catch Exception _ nil))]
                                     (if (and (<= 200 status 299) (map? parsed))
                                       (on-res {:ok? true :data parsed})
                                       (on-res {:ok? false :error :statusz-http-failed :status status})))
                                   (catch Exception e
                                     (on-res {:ok? false :error (or (.getMessage e) :statusz-http-error)}))))))}
     clojure.core/identity)))

(defn handle-jvm-statusz!
  "Production CLI handler for `ctl statusz` / one-shot `statusz` on JVM."
  [cmd-map state-atom identity relay-url opts]
  (let [st @state-atom
        prep (hub-ops/prepare-statusz-query st cmd-map (assoc opts :relay-url (or (:relay-url opts) relay-url)))
        target-node (hub-ops/resolve-statusz-target-node st prep opts)
        q-opts (cond-> (merge opts prep {:identity identity})
                 (map? target-node) (assoc :node target-node))
        outcome (query-statusz! state-atom q-opts)]
    {:state @state-atom
     :response (hub-ops/format-statusz-response outcome)
     :effects []
     :net-envelopes []
     :stdout-events []}))

(defn init-conn-state
  "Delegates to shared pure `.cljc` `bitecho.light-node.conn/init-conn-state` (`BIP-037` Wave 4 §A4)
   and attaches the live single-authority `runtime-adapter` shell lifecycle slot (`BIP-059-S6-5a`)."
  []
  (assoc (conn-core/init-conn-state)
         :shell-lifecycle (rt-adapter/init-shell-lifecycle {:peer-id :jvm-light-node})))

(defn transition-conn
  "Delegates to shared pure `.cljc` `bitecho.light-node.conn/transition-conn` (`BIP-037` Wave 4 §A4)."
  [conn event]
  (conn-core/transition-conn conn event))

(defn execute-conn-effects!
  "Executes boundary side-effects resulting from connection state machine transitions.
   Handles :close-node, :diagnose, and :ignore-stale effects."
  ([effects]
   (execute-conn-effects! effects nil))
  ([effects opts]
   (doseq [eff effects]
     (case (:effect eff)
       :close-node
       (when-let [n (:node eff)]
         (try (api/close! n) (catch Exception _ nil)))

       (:diagnose :ignore-stale)
       (do
         (when-let [dfn (:diagnose-fn opts)]
           (when (fn? dfn)
             (try (dfn eff) (catch Exception _ nil))))
         (when-let [datom (:diagnostics-atom opts)]
           (when (instance? clojure.lang.IAtom datom)
             (swap! datom (fn [curr] (vec (take-last 64 (conj (vec curr) eff))))))))

       nil))))

(defn apply-conn-event!
  "Atomically transitions conn-atom via transition-conn, executes effects outside the swap,
   drives the live `runtime-adapter` lifecycle slot, and returns @conn-atom."
  ([conn-atom event]
   (apply-conn-event! conn-atom event nil))
  ([conn-atom event opts]
   (let [effects-ref (volatile! [])]
     (swap! conn-atom (fn [conn]
                        (let [[new-conn effects] (transition-conn conn event)]
                          (vreset! effects-ref effects)
                          new-conn)))
     (execute-conn-effects! @effects-ref opts)
     (ln-shared/apply-shell-lifecycle-event! conn-atom :jvm-light-node event)
     @conn-atom)))

(defn load-transport-floor!
  "BIP-042 §2.4: Loads persisted generation-tagged anti-rollback floor snapshot
   (`transport-floor.edn`) into `conn-atom` via `:disco/floor-loaded` (never liveness)."
  [conn-atom state-dir opts]
  (ln-shared/load-transport-floor!
   conn-atom state-dir opts
   {:apply-conn-event! apply-conn-event!
    :floor-file-path #(.getPath (io/file % "transport-floor.edn"))
    :file-exists? #(.exists (io/file %))
    :read-utf8! slurp}))

(defn save-transport-floor!
  "BIP-042 §2.4: Persists ONLY the generation-tagged anti-rollback floor snapshot
   (`disco/build-floor-snapshot`) to `transport-floor.edn`."
  [conn-atom state-dir]
  (ln-shared/save-transport-floor!
   conn-atom state-dir
   {:floor-file-path #(.getPath (io/file % "transport-floor.edn"))
    :write-utf8! (fn [p s]
                   (let [f (io/file p)]
                     (.mkdirs (.getParentFile f))
                     (spit f s)))}))

(defn select-jvm-transports
  "BIP-042 §2.4: Selects peer transports for the JVM runtime via pure `disco/select-transports`."
  [conn-atom peer-pk opts]
  (let [{:keys [transports effects]} (disco/select-transports (:disco @conn-atom) peer-pk :jvm)]
    (execute-conn-effects! effects opts)
    transports))

(defn fetch-transport-descriptors-from-relays!
  "BIP-042 Stage 1: Fetches `bitecho.org/infra @ capability/<peer-pk>/transport` signed pointer
   and blob bytes from each relay URL in `relay-urls` (bounded `timeout-ms`) for ingestion into
   `discover-peer-transports!`."
  [relay-urls peer-pk timeout-ms]
  (let [t-ms (long (or timeout-ms 1500))
        norm-path (str "capability/" peer-pk "/transport")
        q-sub (java.net.URLEncoder/encode "bitecho.org/infra" "UTF-8")
        q-path (java.net.URLEncoder/encode norm-path "UTF-8")]
    (vec
     (keep (fn [rurl]
             (when (and (string? rurl) (not (str/blank? rurl)))
               (let [base (str/replace (str/trim rurl) #"/+$" "")
                     base (if (str/ends-with? base "/relay/v1")
                            (subs base 0 (- (count base) (count "/relay/v1")))
                            base)
                     ptr-url (str base "/artifact/v1/pointer?subnet=" q-sub "&path=" q-path)]
                 (try
                   (let [req (-> (HttpRequest/newBuilder (URI/create ptr-url))
                                 (.timeout (Duration/ofMillis t-ms))
                                 (.GET)
                                 (.build))
                         resp (.send ^HttpClient @shared-http11-client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
                     (when (= 200 (.statusCode resp))
                       (let [parsed (edn/read-string (.body resp))
                             ptr (:pointer parsed)
                             cid (or (:cid parsed) (:pointer/target ptr))]
                         (when (and (map? ptr) (string? cid))
                           (let [b-req (-> (HttpRequest/newBuilder (URI/create (str base "/artifact/v1/blob/" cid)))
                                           (.timeout (Duration/ofMillis t-ms))
                                           (.GET)
                                           (.build))
                                 b-resp (.send ^HttpClient @shared-http11-client b-req (HttpResponse$BodyHandlers/ofByteArray))]
                             (when (= 200 (.statusCode b-resp))
                               {:pointer ptr
                                :blob {:blob/cid cid :blob/bytes (.body b-resp)}
                                :seed-id base}))))))
                   (catch Throwable _ nil)))))
           relay-urls))))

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

(defn conn-diagnostics-summary
  "Constructs diagnostic summary map from a connection state map."
  [conn]
  (ln-shared/conn-diagnostics-summary
   conn
   (fn [eng]
     {:dtls-version (dtls/negotiated-version eng)
      :dtls-group (dtls/negotiated-group eng)})))

(defn record-jvm-runtime-root-telemetry!
  "BIP-039 Wave D (L1): Records live JVM connection phase, generation, and in-flight
   RPC count into `jvm-light-runtime-atom` `:telemetry` so `build-light-runtime-ctx` projects live
   `:runtime-root` state instead of idle defaults."
  [{:keys [conn-phase conn-generation pending-rpc-count]}]
  (swap! jvm-light-runtime-atom
         update :telemetry
         (fn [tm]
           (cond-> (or tm {})
             (some? conn-phase) (assoc :conn-phase conn-phase)
             (some? conn-generation) (assoc :conn-generation (long conn-generation))
             (some? pending-rpc-count) (assoc :pending-rpc-count (long pending-rpc-count))))))

(defn- sync-conn-diagnostics!
  "Updates state-atom with connection liveness, conn-diagnostics summary, and live :runtime-ctx."
  [state-atom conn-atom]
  (when (and state-atom conn-atom)
    (let [c @conn-atom
          diag (conn-diagnostics-summary c)]
      (record-jvm-runtime-root-telemetry!
       {:conn-phase (or (:phase c) (if (:ok? c) :open :closed))
        :conn-generation (long (or (:generation c) 1))})
      (swap! state-atom (fn [st]
                          (-> st
                              (assoc :connected? (boolean (:ok? c))
                                     :connection-error (:error c)
                                     :conn-diagnostics diag)
                              (update :runtime-ctx merge
                                      {:runtime :jvm
                                       :conn (assoc c :diagnostics diag)
                                       :connected? (boolean (:ok? c))})))))))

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
         (if (instance? clojure.lang.IDeref cid)
           (some? @cid)
           (some? cid))
         true)))

(defn send-all-envelopes!
  "Transmits all envelopes using send-fn and returns true only if all succeeded."
  [send-fn envelopes]
  (if (empty? envelopes)
    true
    (and (fn? send-fn)
         (every? true? (mapv #(boolean (send-fn %)) envelopes)))))

(defn- send-all-envelopes-async!
  "CPS-compatible envelope sender for `handle-serve-line!` (`BUG-JVM-CTL-PUT-RELAY-SEND-FAILED`).
   For `:http-relay` connections, preserves structured classification maps
   (`{:ok? false :permanent? true :error ... :status ...}`) so semantic 4xx rejections
   surface the upstream error without tearing down a healthy relay transport."
  [conn envs cb]
  (let [sfn (:send-fn conn)]
    (cond
      (or (nil? sfn) (empty? envs))
      (cb (boolean (send-all-envelopes! sfn envs)))

      (or (= :http-relay (:transport conn))
          (= :http-relay (:validator-id conn)))
      (loop [rem (vec envs)
             all-ok? true
             first-err nil]
        (if (empty? rem)
          (cb (if all-ok?
                true
                (or first-err false)))
          (let [res-box (volatile! nil)
                _ (try
                    (sfn (first rem) #(vreset! res-box %))
                    (catch clojure.lang.ArityException _
                      (vreset! res-box {:ok? (boolean (sfn (first rem)))})))
                res @res-box
                ok? (if (map? res) (true? (:ok? res)) (true? res))
                perm? (and (map? res) (true? (:permanent? res)))]
            (if (and (not ok?) perm?)
              (cb res)
              (recur (rest rem)
                     (and all-ok? ok?)
                     (or first-err (when (and (not ok?) (map? res)) res)))))))

      :else
      (cb (boolean (send-all-envelopes! sfn envs))))))

(defn- dispatch-auto-reply!
  "Sends auto-reply envelopes, attempting reconnect if connection is lost, or failing closed."
  [envelopes send-fn-atom state-atom conn-atom event-out reconnect-fn conn-opts]
  (let [live? (and @send-fn-atom (not (false? (:connected? @state-atom))))
        sent? (when live?
                (send-all-envelopes! @send-fn-atom envelopes))]
    (when-not sent?
      (if reconnect-fn
        (let [reconn (reconnect-fn)]
          (when-not (and (:ok? reconn)
                         (send-all-envelopes! (:send-fn reconn) envelopes))
            (let [err (or (:error reconn) "connection-closed")]
              (when conn-atom
                (apply-conn-event! conn-atom {:type :send-failed :error err} conn-opts))
              (when state-atom
                (swap! state-atom assoc :connected? false :connection-error err))
              (sync-conn-diagnostics! state-atom conn-atom)
              (when event-out
                (event-out {"event" "connection-failed" "connected" false "error" err})))))
        (let [err "connection-closed"]
          (when conn-atom
            (apply-conn-event! conn-atom {:type :send-failed :error err} conn-opts))
          (when state-atom
            (swap! state-atom assoc :connected? false :connection-error err))
          (sync-conn-diagnostics! state-atom conn-atom)
          (when event-out
            (event-out {"event" "connection-failed" "connected" false "error" err})))))))

(defn build-reconnect-recovery-envelopes
  "Pure helper to build recovery envelopes upon reconnection: re-registers home-set
   if present and replays unacknowledged session outbox gossip envelopes."
  [state privkey-bytes]
  (ln-shared/build-reconnect-recovery-envelopes state privkey-bytes))

(defn attempt-proactive-reconnect!
  "Attempts reconnect-fn up to max-attempts times with bounded exponential backoff until successful or exhausted."
  [reconnect-fn opts]
  (let [max-attempts (long (or (:reconnect-max-attempts opts) 3))
        backoff-ms (long (or (:reconnect-backoff-ms opts) 0))]
    (loop [attempt 0]
      (let [res (reconnect-fn)]
        (if (or (:ok? res) (>= (inc attempt) max-attempts))
          res
          (do
            (when (pos? backoff-ms)
              (let [sleep-ms (min (* backoff-ms (long (Math/pow 2 attempt))) 10000)]
                (try (Thread/sleep sleep-ms) (catch Exception _ nil))))
            (recur (inc attempt))))))))

(defn- node-transport-ip
  [dc-node]
  (let [raw (or (when-let [ra (:remote-addr dc-node)]
                  (if (instance? clojure.lang.IDeref ra) @ra ra))
                (:routing-key dc-node))
        addr (if (instance? java.net.InetSocketAddress raw)
               (or (some-> ^java.net.InetSocketAddress raw .getAddress .getHostAddress)
                   (.getHostString ^java.net.InetSocketAddress raw))
               raw)]
    (defense/extract-transport-ip addr)))

(defn make-client-callbacks
  "Creates callback handlers for client DataChannel connection, delegating to `ln-shared/make-client-callbacks`."
  [client-node channel-id connected? send-fn-atom ctx]
  (ln-shared/make-client-callbacks
   client-node channel-id #(deliver connected? %) send-fn-atom ctx
   {:apply-conn-event! apply-conn-event!
    :sync-conn-diagnostics! sync-conn-diagnostics!
    :create-data-channel! api/create-data-channel!
    :try-dispatch-chunk-res! try-dispatch-jvm-mesh-chunk-res!
    :with-state-lock! (fn [c f]
                        (let [lock-obj (or (:cmd-lock c) (:state-atom c))]
                          (locking lock-obj (f))))
    :node-transport-ip node-transport-ip
    :execute-cache-effects! (fn [sf effs sa] (execute-cache-effects! (.getParent (io/file sf)) effs sa))
    :save-state-async! save-light-state-async!
    :dial-p2p-peer! dial-p2p-peer!
    :send-routed-envelopes! send-routed-envelopes!
    :dispatch-auto-reply! dispatch-auto-reply!
    :proactive-reconnect! (fn [rfn c]
                            (if (:async-reconnect? c)
                              (future (attempt-proactive-reconnect! rfn c))
                              (attempt-proactive-reconnect! rfn c)))}))

(defn- dial-single-node!
  "Dials a single validator node via WebRTC DataChannel (UDP, TCP, or HTTP CONNECT proxy)."
  [identity node opts]
  (let [client-node (api/create-node (light-rt/build-validator-node-config identity node opts nil))
        channel-id (atom nil)
        connected? (promise)
        send-fn-atom (atom nil)
        send-fn (ln-shared/make-validator-send-fn
                 client-node channel-id opts
                 {:bytes-pred bytes? :api-send! api/send!
                  :apply-conn-event! apply-conn-event! :sync-conn-diagnostics! sync-conn-diagnostics!})
        _ (reset! send-fn-atom send-fn)
        callbacks (make-client-callbacks client-node channel-id connected? send-fn-atom (assoc opts :identity identity))
        transport (:transport opts)
        remote-sdp (light-rt/build-validator-remote-sdp node opts identity/normalize-fingerprint #(resolve-proxy-url nil))]
    (if (or (= transport :tcp) (= transport :connect))
      (try (api/start-tcp! client-node remote-sdp callbacks)
           (api/set-max-message-size! client-node)
           (catch Exception _ (deliver connected? :connect-failed)))
      (do (api/start! client-node remote-sdp callbacks)
          (configure-udp-receive-buffer! client-node)
          (api/set-max-message-size! client-node)))
    (Thread/interrupted)
    (let [res (try (deref connected? (long (or (:timeout-ms opts) 8000)) :timeout)
                   (catch InterruptedException _ :connect-failed))]
      (ln-shared/dial-single-node-outcome res client-node channel-id send-fn api/close!))))

(defn connect-validators!
  "Establishes WebRTC DataChannel connections to validators in bootstrap-descriptor,
   delegating failover orchestration to `ln-shared/connect-validators!`."
  [identity bootstrap-descriptor opts]
  (ln-shared/connect-validators!
   identity bootstrap-descriptor opts
   {:make-relay-send-fn (fn [rurl o]
                          (let [sa (:state-atom o)]
                            (fn
                              ([env]
                               (true? (:ok? (hub-storage/classify-relay-send-result
                                             (submit-relay-envelope! rurl env o)))))
                              ([env send-cb]
                               (let [res (submit-relay-envelope! rurl env o)
                                     classified (hub-storage/classify-relay-send-result res)]
                                 (when (and (not (:ok? classified)) sa)
                                   (swap! sa update-in [:diagnostics :validator-relay-send-failed] (fnil inc 0)))
                                 (when send-cb (send-cb classified))
                                 (:ok? classified))))))
    :validate-node-fingerprints ln-shared/validate-node-fingerprints
    :invoke-custom-dialer! (fn [dialer id bs o on-res] (on-res (dialer id bs o)))
    :ordered-validator-candidates ordered-validator-candidates
    :dial-single-node! (fn [id node o on-res] (on-res (dial-single-node! id node o)))}
   clojure.core/identity))

(defonce ^:private events-out-write-lock (Object.))

(def waitable-event-types
  "Set of incoming asynchronous event types eligible to wake `wait-event`."
  hub-ops/waitable-event-types)

(defn event-matches-wait-filter?
  "Delegates to unified pure `.cljc` core `hub-ops/event-matches-wait-filter?`
   (supporting `broadcast_seq` and `config/equivalent-subnet-id?`)."
  [evt opts]
  (hub-ops/event-matches-wait-filter? evt opts))

(defn append-event-jsonl!
  "Appends a single JSON object line to events-out-path with a monotonic timestamp_ms field."
  [events-out-path data]
  (when (and (some? events-out-path) (not (str/blank? (str events-out-path))) (map? data))
    (locking events-out-write-lock
      (let [f (io/file events-out-path)
            parent (.getParentFile f)
            _ (when parent (.mkdirs parent))
            enriched (if (or (contains? data "timestamp_ms") (contains? data :timestamp-ms))
                       data
                       (assoc data "timestamp_ms" (System/currentTimeMillis)))]
        (spit f (str (json/write-str enriched) "\n") :append true)))))

(defn- emit-json-line!
  "Writes a data object as a JSON line to the dedicated print writer, and optionally mirrors to events-out-path.
   Never swallows `append-event-jsonl!` I/O errors silently (Rule 5 / BIP-020 Catch 4)."
  ([^PrintWriter writer data]
   (emit-json-line! writer data nil nil))
  ([^PrintWriter writer data events-out-path]
   (emit-json-line! writer data events-out-path nil))
  ([^PrintWriter writer data events-out-path state-atom]
   (when writer
     (.println writer ^String (json/write-str data))
     (.flush writer))
   (when events-out-path
     (try
       (append-event-jsonl! events-out-path data)
       (catch Exception e
         (swap! jvm-light-runtime-atom update :events-out-error-count (fnil inc 0))
         (when state-atom
           (swap! state-atom (fn [st]
                               (-> st
                                   (update-in [:diagnostics :events-out-write-failed] (fnil inc 0))
                                   (update-in [:diagnostics :dropped] (fnil inc 0))))))
         (binding [*out* *err*]
           (println (str "WARN: append-event-jsonl! failed for " events-out-path ": " (.getMessage e)))))))))

(defn read-new-cmd-file-lines!
  "Reads newly appended complete UTF-8 lines or balanced JSON objects from cmd-file-path
   starting at byte offset. Returns {:lines [...] :next-offset <long>}."
  [cmd-file-path ^long offset]
  (let [f (io/file cmd-file-path)]
    (if-not (.exists f)
      {:lines [] :next-offset offset}
      (let [len (.length f)
            safe-off (if (< len offset) 0 offset)]
        (if (<= len safe-off)
          {:lines [] :next-offset safe-off}
          (with-open [raf (RandomAccessFile. f "r")]
            (.seek raf safe-off)
            (let [rem (int (- len safe-off))
                  buf (byte-array rem)
                  read-n (.read raf buf 0 rem)]
              (if (<= read-n 0)
                {:lines [] :next-offset safe-off}
                (let [last-nl (loop [idx (dec read-n)]
                                (cond
                                  (neg? idx) -1
                                  (= (aget buf idx) (byte 10)) idx
                                  :else (recur (dec idx))))
                      nl-consumed (if (neg? last-nl) 0 (inc last-nl))
                      nl-text (when (pos? nl-consumed)
                                (String. buf 0 nl-consumed StandardCharsets/UTF_8))
                      nl-lines (if nl-text
                                 (mapcat cli/split-jsonl-commands (str/split-lines nl-text))
                                 [])
                      trailing-len (- read-n nl-consumed)
                      trailing-text (when (pos? trailing-len)
                                      (String. buf nl-consumed trailing-len StandardCharsets/UTF_8))
                      trailing-cmds (when (seq trailing-text)
                                      (cli/split-jsonl-commands trailing-text))
                      trailing-consumed (if (seq trailing-cmds)
                                          (let [last-cmd (last trailing-cmds)
                                                last-idx (.lastIndexOf ^String trailing-text ^String last-cmd)]
                                            (if (>= last-idx 0)
                                              (let [sub (subs trailing-text 0 (+ last-idx (count last-cmd)))]
                                                (alength (.getBytes sub StandardCharsets/UTF_8)))
                                              0))
                                          0)
                      total-consumed (+ nl-consumed trailing-consumed)
                      all-lines (vec (concat nl-lines (when (pos? trailing-consumed) trailing-cmds)))]
                  (if (zero? total-consumed)
                    {:lines [] :next-offset safe-off}
                    {:lines (->> all-lines (map str/trim) (remove str/blank?) vec)
                     :next-offset (+ safe-off total-consumed)}))))))))))

(defn run-wait-event!
  "Blocks until a matching incoming event appears in --events-out (or <state-dir>/events.jsonl),
   delegating to `ln-shared/run-wait-event!`."
  [opts]
  (let [out-writer (or (:out-writer opts) (PrintWriter. System/out true))]
    (ln-shared/run-wait-event!
     opts
     {:default-state-dir #(str (System/getProperty "user.home") "/.bitecho/light-node")
      :join-path (fn [d f] (str (io/file d f)))
      :warn-events-out-mismatch!
      (fn [sd ep]
        (let [cf (io/file sd "control.json")]
          (when (.exists cf)
            (when-let [ctrl (try (json/read-str (slurp cf)) (catch Exception _ nil))]
              (when (contains? ctrl "events_out")
                (let [daemon-ev (get ctrl "events_out")
                      ct (.getCanonicalPath (io/file ep))
                      cd (when (and (string? daemon-ev) (not (str/blank? daemon-ev)))
                           (.getCanonicalPath (io/file daemon-ev)))]
                  (when (not= ct cd)
                    (binding [*out* *err*]
                      (println (str "WARN: events-out-mismatch: wait-event targeting " ct
                                    " but daemon control.json has events_out=" (pr-str cd)))))))))))
      :file-size (fn [p] (let [f (io/file p)] (if (.exists f) (.length f) 0)))
      :read-new-lines! read-new-cmd-file-lines!
      :parse-json (fn [s] (try (json/read-str s) (catch Exception _ nil)))
      :emit! (fn [m] (emit-json-line! out-writer m))
      :schedule-next! (fn [ms f]
                        (try (Thread/sleep (long ms)) (catch InterruptedException _ nil))
                        (f))}
     clojure.core/identity)))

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
        (let [pub-bytes (try (basalt/hex->bytes sender) (catch Exception _ nil))
              sig-bytes (try (basalt/hex->bytes sig-hex) (catch Exception _ nil))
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

(defn dial-p2p-peer!
  "Dials a remote P2P candidate peer via WebRTC DataChannel (TCP/UDP/mDNS) or HTTPS relay leg,
   delegating shared orchestration to `bitecho.shell.light-node-shared/dial-p2p-peer!`."
  [state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info]
  (ln-shared/dial-p2p-peer!
   state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info nil
   {:resolve-proxy-url #(resolve-proxy-url nil)
    :plan-dial-targets (fn [pk cands]
                         (let [ca (:conn-atom (meta state-atom))
                               relays (or (:relay-urls dial-info) (:relay-urls @state-atom))
                               _ (when (and ca (nil? (get-in @ca [:disco :hwm pk])) (seq relays))
                                   (let [resps (fetch-transport-descriptors-from-relays! relays pk 1500)]
                                     (when (seq resps)
                                       (discover-peer-transports! ca pk resps (System/currentTimeMillis) nil))))
                               disco-st (or (:disco dial-info)
                                            (when ca (:disco @ca))
                                            (:disco @state-atom))
                               plan (disco/plan-dial-targets disco-st pk :jvm cands)]
                           (when (seq (:effects plan))
                             (execute-conn-effects! (:effects plan) nil))
                           plan))
    :after-mdns-delay! (fn [queried? f]
                         (when queried? (try (Thread/sleep 50) (catch Throwable _ nil)))
                         (f))
    :dial-https-leg!
    (fn [cand {:keys [peer-pk sid]} on-result]
      (let [ok? (try
                  (let [host (:host cand)
                        initial-relay-url (light-rt/normalize-p2p-https-relay-url cand)
                        local-pub (or (:pubkey @state-atom) "")
                        probe-fn (fn [u]
                                   (let [r (try (poll-relay-envelopes! u local-pub privkey-bytes {:since-seq 0 :timeout-ms 0})
                                                (catch Throwable _ nil))]
                                     (and (map? r)
                                          (or (true? (get r "ok")) (true? (:ok r))
                                              (vector? (get r "messages")) (vector? (:messages r))))))
                        loopback-url (relay/normalize-relay-base-url "http://127.0.0.1:18080/relay/v1")
                        relay-base-url (cond
                                         (probe-fn initial-relay-url) initial-relay-url
                                         (and (not= initial-relay-url loopback-url)
                                              (not (contains? #{"127.0.0.1" "localhost" "::1"} (str/lower-case (str host))))
                                              (probe-fn loopback-url))
                                         loopback-url
                                         :else nil)]
                    (if-not relay-base-url
                      false
                      (let [assigned-gen (atom nil)
                            on-close-fired? (atom false)
                            on-close-fn (ln-shared/make-p2p-on-close-fn
                                         state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                                         assigned-gen on-close-fired? nil nil)
                            peer-send! (fn [env]
                                         (if @on-close-fired?
                                           false
                                           (try
                                             (let [r (submit-relay-envelope! relay-base-url env {:timeout-ms 5000})]
                                               (boolean (or (true? (get r "ok")) (true? (:ok r)))))
                                             (catch Throwable _ false))))
                            peer-close! #(try (on-close-fn {:type :on-close}) (catch Throwable _ nil))
                            my-gen (ln-shared/register-p2p-peer-and-bind!
                                    state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                                    peer-send! peer-close! {:transport "https" :relay-url relay-base-url}
                                    assigned-gen build-p2p-link-bind-envelope nil nil)]
                        (doto (Thread.
                               ^Runnable
                               (fn []
                                 (loop [since-mseq 0 since-bseq 0]
                                   (when (and (not @on-close-fired?)
                                              p2p-peers-atom
                                              (= my-gen (get-in @p2p-peers-atom [peer-pk :generation])))
                                     (let [poll-res (try (poll-relay-envelopes! relay-base-url local-pub privkey-bytes
                                                                                (cond-> {:since-seq since-mseq :since-broadcast-seq since-bseq :wait-ms 2000 :state-atom state-atom}
                                                                                  (synced-epoch-from-state state-atom) (assoc :poll-epoch (synced-epoch-from-state state-atom))))
                                                         (catch Throwable _ nil))
                                           msgs (or (get poll-res "messages") (get poll-res :messages) [])
                                           bcasts (or (get poll-res "broadcasts") (get poll-res :broadcasts) [])
                                           new-mseq (long (or (get (last msgs) "relay_seq") (get (last msgs) "relay-seq") since-mseq))
                                           new-bseq (long (or (get poll-res "last_broadcast_seq") (get poll-res :last_broadcast_seq) since-bseq))]
                                       (doseq [item (concat msgs bcasts)]
                                         (let [env-raw (or (get item "envelope_hex") (get item "envelope") (get item :envelope_hex) (get item :envelope))
                                               wire-bytes (when env-raw (try (basalt/hex->bytes (str env-raw)) (catch Throwable _ nil)))]
                                           (ln-shared/ingest-p2p-wire-payload!
                                            state-atom wire-bytes privkey-bytes (str "relay:" relay-base-url)
                                            emit-event! send-routed-envelopes! p2p-peers-atom ingress-peers-atom)))
                                       (try (Thread/sleep 250) (catch InterruptedException _ (reset! on-close-fired? true)))
                                       (recur new-mseq new-bseq))))))
                          (.setDaemon true)
                          (.setName (str "bitecho-https-p2p-" (subs (str sid) 0 (min 8 (count (str sid))))))
                          (.start))
                        true)))
                  (catch Throwable _ false))]
        (on-result ok?)))
    :dial-datachannel-leg!
    (fn [cand {:keys [peer-pk sid proxy-url]} on-result]
      (let [host (:host cand)
            transport (or (:transport cand) :tcp)
            client-node (api/create-node {:port 0 :setup "active"})
            ok? (try
                  (let [connected-prom (promise)
                        channel-id (volatile! nil)
                        assigned-gen (atom nil)
                        on-close-fired? (atom false)
                        peer-send! (fn [env]
                                     (if-let [cid @channel-id]
                                       (if-let [payload (try (if (bytes? env) env (fressian/encode-wire env)) (catch Throwable _ nil))]
                                         (try (api/send! client-node payload cid) true (catch Throwable _ false))
                                         false)
                                       false))
                        on-close-fn (ln-shared/make-p2p-on-close-fn
                                     state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                                     assigned-gen on-close-fired? nil nil)
                        peer-close! #(try (api/close! client-node) (on-close-fn {:type :on-close}) (catch Throwable _ nil))
                        remote-sdp (light-rt/build-p2p-remote-sdp cand dial-info identity/normalize-fingerprint proxy-url)
                        on-ch (fn [evt]
                                (vreset! channel-id (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0))
                                (deliver connected-prom true))
                        callbacks {:on-open on-ch
                                   :on-data-channel on-ch
                                   :on-message (fn [evt]
                                                 (let [nip (node-transport-ip client-node)
                                                       eff-ip (if (= "unknown-transport" nip) (defense/extract-transport-ip host) nip)]
                                                   (ln-shared/ingest-p2p-wire-payload!
                                                    state-atom (:payload evt) privkey-bytes eff-ip
                                                    emit-event! send-routed-envelopes! p2p-peers-atom ingress-peers-atom)))
                                   :on-close on-close-fn}]
                    (api/set-callbacks! client-node callbacks)
                    (if (or (= transport :tcp) (= transport :connect))
                      (api/start-tcp! client-node remote-sdp callbacks)
                      (do (api/start! client-node remote-sdp callbacks)
                          (configure-udp-receive-buffer! client-node)))
                    (if (= true (deref connected-prom 3000 :timeout))
                      (do (ln-shared/register-p2p-peer-and-bind!
                           state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                           peer-send! peer-close! {:transport (name transport)} assigned-gen build-p2p-link-bind-envelope nil nil)
                          true)
                      (do (try (api/close! client-node) (catch Throwable _ nil)) false)))
                  (catch Throwable _
                    (try (api/close! client-node) (catch Throwable _ nil))
                    false))]
        (on-result ok?)))}))

(defn admit-bounded-peer-entry!
  "BIP-028 Phase 3: Admits a peer entry into `peers-atom` via pure `state-root/admit-bounded-peer`,
   preserving flat `{peer-id entry}` map shape via `::order` metadata, executing `:close-peer`
   cleanup outside the `swap!`, and counting `:diagnose` effects in `state-atom`."
  [peers-atom peer-id entry max-peers registry-name state-atom]
  (when peers-atom
    (let [effs-ref (volatile! [])]
      (swap! peers-atom
             (fn [cur]
               (let [cur-map (or cur {})
                     reg {:entries cur-map
                          :order (or (::order (meta cur-map))
                                     (vec (keys cur-map)))}
                     [next-reg effs]
                     (state-root/admit-bounded-peer
                      reg peer-id entry
                      {:max-peers max-peers
                       :registry-name registry-name})]
                 (vreset! effs-ref effs)
                 (with-meta (:entries next-reg) {::order (:order next-reg)}))))
      (doseq [eff @effs-ref]
        (case (:effect eff)
          :close-peer
          (when-let [close-fn (get-in eff [:entry :close-fn])]
            (when (fn? close-fn)
              (try (close-fn) (catch Exception _ nil))))

          :diagnose
          (when (and state-atom (:reason eff))
            (swap! state-atom update-in [:diagnostics (:reason eff)] (fnil inc 0)))

          nil)))))

(defn put-bounded-light-ice-pwd!
  "BIP-028 Phase 3: Bounded FIFO (max 512) admission into light-node `peer-ice-pwds`."
  [pwds-atom ufrag pwd owner state-atom]
  (when pwds-atom
    (let [diags-ref (volatile! [])]
      (swap! pwds-atom
             (fn [cur]
               (let [[pwds' effs]
                     (core-infra/put-bounded-peer-ice-pwd cur ufrag pwd owner 512)]
                 (vreset! diags-ref effs)
                 pwds')))
      (doseq [d @diags-ref]
        (when (and state-atom (:reason d))
          (swap! state-atom update-in [:diagnostics (:reason d)] (fnil inc 0)))))))

(defn sanitize-p2p-diagnostic-info
  "Pure Wave 14A sanitizer ensuring zero raw IPv4/IPv6 addresses enter JVM P2P/STUN diagnostics."
  [info]
  (let [redact-str (fn [s]
                     (-> (str s)
                         (str/replace #"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b" "[redacted-ip]")
                         (str/replace #"\[[0-9a-fA-F:]{2,}\](?::\d{1,5})?" "[redacted-ip]")
                         (str/replace #"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b" "[redacted-ip]")))]
    (if-not (map? info)
      {}
      (reduce-kv
       (fn [acc k v]
         (if (contains? #{:host :ip :address :remote-ip :transport-ip :srflx-ip :lan-ip} k)
           acc
           (assoc acc k (if (string? v) (redact-str v) v))))
       {}
       info))))

(defn resolve-p2p-ingress-ports
  "Pure Wave 14A port resolver (`GAP-JVM-P2P-UDP-ICE-LITE-PARITY`):
   Decouples `:p2p-udp-port` from `:ingress-tcp-port` (falling back to valid TCP port ONLY when
   `:p2p-udp-port` is nil), validates `[0..65535]`, and prevents collisions with `:reserved-udp-ports`
   / `:mesh-udp-port`. Returns `{:tcp-port int :udp-port int :diagnostics [...]}`."
  [opts]
  (let [raw-tcp (:ingress-tcp-port opts)
        raw-udp (:p2p-udp-port opts)
        reserved (into #{}
                       (filter #(and (integer? %) (pos? (long %))))
                       (concat (or (:reserved-udp-ports opts) [])
                               (when (some? (:mesh-udp-port opts)) [(:mesh-udp-port opts)])))
        [tcp-port tcp-diags]
        (cond
          (nil? raw-tcp) [0 []]
          (and (integer? raw-tcp) (<= 0 (long raw-tcp) 65535)) [(int raw-tcp) []]
          :else [0 [{:effect :diagnose :reason :tcp-port-invalid :port raw-tcp}]])
        effective-raw-udp (if (some? raw-udp) raw-udp tcp-port)
        [udp-port udp-diags]
        (cond
          (nil? effective-raw-udp) [0 []]
          (not (and (integer? effective-raw-udp) (<= 0 (long effective-raw-udp) 65535)))
          [0 [{:effect :diagnose :reason :udp-port-invalid :port effective-raw-udp}]]
          (and (pos? (long effective-raw-udp)) (contains? reserved (int effective-raw-udp)))
          [0 [{:effect :diagnose :reason :udp-port-collision :port (int effective-raw-udp)}]]
          :else [(int effective-raw-udp) []])]
    {:tcp-port tcp-port
     :udp-port udp-port
     :diagnostics (into tcp-diags udp-diags)}))

(defn start-ingress-tcp-listener!
  "Starts passive RFC 4571 DTLS-over-TCP and/or decoupled UDP ICE-lite DataChannel ingress
   listeners on `:ingress-tcp-port` and `:p2p-udp-port` (`Wave 14A` parity with Node.js),
   delegating peer connection lifecycle to `ln-shared/make-ingress-on-connection-fn`."
  [identity opts]
  (let [{:keys [state-atom p2p-peers-atom]} opts
        {:keys [tcp-port udp-port diagnostics]} (resolve-p2p-ingress-ports opts)]
    (doseq [d diagnostics]
      (when (and state-atom (:reason d))
        (record-conn-diagnostic! state-atom (:reason d) (sanitize-p2p-diagnostic-info (dissoc d :effect :reason)))))
    (when (or (pos? tcp-port) (pos? udp-port))
      (let [ingress-peers-atom (or (:ingress-peers-atom opts) (atom {}))
            peer-ice-pwds (or (:peer-ice-pwds opts) (atom {:order []}))
            on-conn-fn
            (ln-shared/make-ingress-on-connection-fn
             identity opts ingress-peers-atom
             {:prepare-peer-node! (fn [pn]
                                    (when (and (map? pn)
                                               (instance? clojure.lang.IAtom (:loop-future pn))
                                               (nil? @(:loop-future pn))
                                               (instance? clojure.lang.IAtom (:selector pn)))
                                      (reset! (:selector pn) nil)))
              :set-max-message-size! api/set-max-message-size!
              :peer-node-key #(System/identityHashCode %)
              :bytes-pred bytes?
              :api-send! api/send!
              :api-close! api/close!
              :api-set-callbacks! api/set-callbacks!
              :close-peer-extra! (fn [pn]
                                   (when-let [ch @(:channel pn)]
                                     (when (instance? java.io.Closeable ch) (.close ^java.io.Closeable ch))))
              :admit-bounded-peer! admit-bounded-peer-entry!
              :verify-p2p-link-bind verify-p2p-link-bind
              :node-transport-ip node-transport-ip
              :execute-cache-effects! (fn [sf effs sa] (execute-cache-effects! (.getParent (io/file sf)) effs sa))
              :fetch-keybox-bundle! (fn [eff id sa sf eo rurl] (fetch-keybox-bundle-jvm! eff id sa sf eo rurl))
              :save-state-async! save-light-state-async!
              :dial-p2p-peer! dial-p2p-peer!
              :send-routed-envelopes! send-routed-envelopes!
              :connection-live? connection-live?})
            tcp-listen-opts {:port tcp-port :cert-data (:cert-data identity) :ice-creds (:ice-creds identity) :peer-ice-pwds peer-ice-pwds}
            udp-listen-opts {:port udp-port :cert-data (:cert-data identity) :ice-creds (:ice-creds identity) :peer-ice-pwds peer-ice-pwds}
            listener (when (pos? tcp-port)
                       (api/listen-tcp! tcp-listen-opts {:on-connection on-conn-fn}))
            udp-listener (when (pos? udp-port)
                           (try
                             (let [ul (api/listen! udp-listen-opts {:on-connection on-conn-fn})]
                               (configure-udp-receive-buffer! ul)
                               ul)
                             (catch Exception e
                               (when state-atom
                                 (record-conn-diagnostic! state-atom :udp-listen-failed
                                                          (sanitize-p2p-diagnostic-info {:port udp-port :error (or (.getMessage e) (str e))})))
                               nil)))]
        {:listener listener
         :udp-listener udp-listener
         :tcp-port tcp-port
         :udp-port udp-port
         :ingress-peers-atom ingress-peers-atom
         :p2p-peers-atom p2p-peers-atom
         :stop! (fn []
                  (when listener (try (api/close! listener) (catch Exception _ nil)))
                  (when udp-listener (try (api/close! udp-listener) (catch Exception _ nil))))}))))

(defn probe-stun-srflx!
  "Probes Bitecho bootstrap STUN servers (`[{:host :port}]`) over UDP with an RFC 5389
   Binding Request to discover a server-reflexive (`srflx`) UDP address (`Wave 14A` parity
   with Node.js). Always closes sockets, fails closed with counted `:stun-gather-failed`
   diagnostic (zero raw IPs), and invokes optional `cb`."
  ([stun-servers opts]
   (probe-stun-srflx! stun-servers opts nil))
  ([stun-servers opts cb]
   (let [servers (vec (or stun-servers []))
         timeout-ms (int (max 50 (long (or (:timeout-ms opts) 1500))))
         state-atom (:state-atom opts)
         finish! (fn [res]
                   (when cb (cb res))
                   res)]
     (if (empty? servers)
       (finish! {:ok? false :error :no-stun-servers})
       (let [rng (SecureRandom.)
             result (loop [idx 0]
                      (if (>= idx (count servers))
                        (do
                          (when state-atom
                            (record-conn-diagnostic! state-atom :stun-gather-failed
                                                     (sanitize-p2p-diagnostic-info {:servers (count servers)})))
                          {:ok? false :error :stun-gather-failed})
                        (let [{:keys [host port]} (nth servers idx)
                              probe-res (try
                                          (let [tx-id (byte-array 12)
                                                _ (.nextBytes rng tx-id)
                                                req-bytes ^bytes (stun-proto/encode-binding-request tx-id)]
                                            (with-open [sock (DatagramSocket.)]
                                              (.setSoTimeout sock timeout-ms)
                                              (let [addr (InetAddress/getByName (str host))
                                                    send-pkt (DatagramPacket. req-bytes (alength req-bytes) addr (int port))
                                                    recv-buf (byte-array 512)
                                                    recv-pkt (DatagramPacket. recv-buf (alength recv-buf))]
                                                (.send sock send-pkt)
                                                (.receive sock recv-pkt)
                                                (let [resp-bytes (Arrays/copyOf (.getData recv-pkt) (.getLength recv-pkt))
                                                      dec-res (stun-proto/decode-binding-response resp-bytes tx-id)]
                                                  (if (:ok? dec-res)
                                                    (assoc dec-res :server {:port (int port)})
                                                    {:ok? false :error (or (:error dec-res) :stun-invalid-response)})))))
                                          (catch Exception _
                                            {:ok? false :error :stun-timeout}))]
                          (if (:ok? probe-res)
                            probe-res
                            (recur (inc idx))))))]
         (finish! result))))))

(defn- maybe-wait-open!
  [resp sid wait-ms state-atom conn-opts relay-url emit!]
  (if (and resp (true? (or (get resp "ok") (get resp :ok))) (string? sid) (pos? wait-ms))
    (let [deadline (+ (System/currentTimeMillis) wait-ms)]
      (loop []
        (let [st (get-in @state-atom [:sessions sid :state])]
          (cond
            (= st "open")
            (let [final-resp (assoc resp "state" "open")]
              (when emit! (emit! final-resp))
              final-resp)

            (>= (System/currentTimeMillis) deadline)
            (let [final-resp (assoc resp "state" (or st "offered") "wait_timed_out" true)]
              (when emit! (emit! final-resp))
              final-resp)

            :else
            (do
              (Thread/sleep 50)
              (when relay-url
                (try
                  (let [pk (or (:pubkey-hex (:identity conn-opts)) (:pubkey @state-atom))
                        sk (or (:privkey-bytes (:identity conn-opts)) (:privkey @state-atom))]
                    (when (and pk sk)
                      (poll-relay-envelopes! relay-url pk sk nil)))
                  (catch Exception _ nil)))
              (recur))))))
    (do
      (when (and resp emit!) (emit! resp))
      resp)))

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

(defn- fetch-relay-pointer-seq-result
  ([raw-relay-url raw-path]
   (fetch-relay-pointer-seq-result raw-relay-url raw-path "bitecho.org/infra" nil))
  ([raw-relay-url raw-path subnet-id]
   (fetch-relay-pointer-seq-result raw-relay-url raw-path subnet-id nil))
  ([raw-relay-url raw-path subnet-id opts]
   (let [base-url (ln-shared/artifact-endpoint-base-url raw-relay-url)
         clean-path (when (string? raw-path)
                      (str/replace (str/trim raw-path) #"^/+" ""))]
     (if-not (and base-url (string? clean-path) (not (str/blank? clean-path)))
       {:ok? false
        :error-kw :vcs-pointer-seq-lookup-failed
        :detail {:reason "invalid-endpoint-or-path" :path raw-path}}
       (let [eff-sub (or (when (and (string? subnet-id) (not (str/blank? subnet-id)))
                           (str/trim subnet-id))
                         "bitecho.org/infra")
             id (:identity opts)
             rpc-pk (or (:pubkey-hex opts) (:pubkey opts) (:pubkey-hex id) (:pubkey id))
             rpc-sk (or (:privkey-bytes opts) (:privkey-bytes id))
             has-creds? (and (string? rpc-pk) (not (str/blank? rpc-pk)) (bytes? rpc-sk))
             st-atom (:state-atom opts)
             rpc-attempt
             (when has-creds?
               (try
                 (let [rpc-res (call-sync-cb!
                                #(ln-shared/storage-rpc-pointer-get!
                                  st-atom
                                  {:subnet eff-sub
                                   :path clean-path
                                   :voucher (:voucher opts)
                                   :spend-dac-id (:spend-dac-id opts)}
                                  {:pubkey-hex rpc-pk
                                   :privkey-bytes rpc-sk
                                   :relay-url base-url
                                   :relay-only? true
                                   :wire-available? false}
                                  {:send-http-rpc! jvm-http-rpc-sender!}
                                  %))]
                   (cond
                     (:ok? rpc-res)
                     (let [raw-ptr (or (get-in rpc-res [:data :pointer]) (:data rpc-res))
                           v (hub-storage/extract-verified-remote-pointer-seq raw-ptr eff-sub clean-path)]
                       (if (:ok? v)
                         (assoc v :transport (:transport rpc-res))
                         {:ok? false
                          :error-kw :vcs-pointer-seq-lookup-failed
                          :error (:error v)
                          :detail {:reason "invalid-pointer-signature"
                                   :verify-error (:error v)
                                   :path clean-path}}))

                     (pointer-not-found-rpc-res? rpc-res)
                     {:ok? true :seq 0 :found? false :transport (:transport rpc-res)}

                     (pointer-seq-rpc-semantic-rejection? rpc-res)
                     (cond-> {:ok? false
                              :error-kw :vcs-pointer-seq-lookup-failed
                              :error (or (:rpc-error rpc-res) (:error rpc-res) :rpc-rejected)
                              :detail {:reason "rpc-rejected"
                                       :error (or (:rpc-error rpc-res) (:error rpc-res))
                                       :path clean-path}}
                       (some? (:status rpc-res)) (assoc :status (:status rpc-res)))

                     :else nil))
                 (catch Exception _ nil)))]
         (or rpc-attempt
             (try
               (let [client (default-http-client)
                     enc-sub (java.net.URLEncoder/encode eff-sub StandardCharsets/UTF_8)
                     enc-path (java.net.URLEncoder/encode clean-path StandardCharsets/UTF_8)
                     ptr-url (str base-url "/artifact/v1/pointer?subnet=" enc-sub "&path=" enc-path)
                     r (send-jvm-signed-get! client st-atom ptr-url
                                             (when has-creds? rpc-pk) (when has-creds? rpc-sk)
                                             "/artifact/v1/pointer" eff-sub 5000
                                             (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))
                     status (.statusCode r)]
                 (cond
                   (= 404 status)
                   {:ok? true :seq 0 :found? false}

                   (not= 200 status)
                   {:ok? false
                    :error-kw :vcs-pointer-seq-lookup-failed
                    :status status
                    :detail {:reason "http-error" :status status :path clean-path}}

                   :else
                   (let [body (.body r)
                         parsed (or (try (edn/read-string body) (catch Exception _ nil))
                                    (try (json/read-str body) (catch Exception _ nil)))
                         raw-ptr (when (map? parsed)
                                   (or (:pointer parsed) (get parsed "pointer") parsed))
                         v (hub-storage/extract-verified-remote-pointer-seq raw-ptr eff-sub clean-path)]
                     (if (:ok? v)
                       v
                       {:ok? false
                        :error-kw :vcs-pointer-seq-lookup-failed
                        :error (:error v)
                        :status status
                        :detail {:reason "invalid-pointer-signature"
                                 :verify-error (:error v)
                                 :path clean-path}}))))
               (catch Exception e
                 {:ok? false
                  :error-kw :vcs-pointer-seq-lookup-failed
                  :detail {:reason "request-failed" :message (.getMessage e) :path clean-path}}))))))))

(defn- fetch-relay-pointer-seq
  ([raw-relay-url raw-path]
   (fetch-relay-pointer-seq raw-relay-url raw-path "bitecho.org/infra" nil))
  ([raw-relay-url raw-path subnet-id]
   (fetch-relay-pointer-seq raw-relay-url raw-path subnet-id nil))
  ([raw-relay-url raw-path subnet-id opts]
   (let [res (fetch-relay-pointer-seq-result raw-relay-url raw-path subnet-id opts)]
     (when (and (:ok? res) (:found? res))
       (:seq res)))))

(def ^:private jvm-artifact-io
  {:file-exists? #(.exists (io/file %))
   :read-hex! #(basalt/bytes->hex (Files/readAllBytes (.toPath (io/file %))))
   :read-utf8! slurp
   :fetch-relay-pointer-seq fetch-relay-pointer-seq
   :hex->bytes basalt/hex->bytes
   :sha256-hex #(str/lower-case (basalt/bytes->hex (crypto/sha256 %)))
   :write-bytes-atomic! (fn [out-file ^bytes raw-bytes]
                          (let [f (io/file out-file)]
                            (when (.isDirectory f)
                              (throw (ex-info "Target --out path is a directory" {:out-file out-file})))
                            (jvm-shell/write-atomic-fsync! (.getAbsolutePath f) raw-bytes)))
   :materialize-vcs-checkout!
   (fn [plan dest-dir]
     (vcs-checkout/materialize-checkout!
      plan
      (str dest-dir)
      {:mkdir! (fn [d _mode]
                 (try
                   (let [f (io/file (str d))]
                     (.mkdirs f)
                     {:ok? true})
                   (catch Exception e
                     {:ok? false :error :vcs-mkdir-failed :detail (.getMessage e)})))
       :write-file! (fn [p ^bytes bs mode]
                      (try
                        (let [f (io/file (str p))]
                          (jvm-shell/write-atomic-fsync! (.getAbsolutePath f) bs)
                          (when (= mode "100755")
                            (.setExecutable f true false))
                          {:ok? true})
                        (catch Exception e
                          {:ok? false :error :vcs-write-failed :detail (.getMessage e)})))
       :check-free-space! (fn [d req-bytes]
                            (try
                              (let [f (io/file (str d))
                                    probe (if (.exists f) f (or (.getParentFile f) (io/file ".")))
                                    avail (.getUsableSpace probe)]
                                (if (or (zero? avail) (>= avail (long req-bytes)))
                                  {:ok? true :free-bytes avail}
                                  {:ok? false :error :vcs-enospc :free-bytes avail :required-bytes req-bytes}))
                              (catch Exception _ {:ok? true})))}))})

(defn- enrich-artifact-cmd-map
  ([verb cmd-map]
   (enrich-artifact-cmd-map verb cmd-map nil))
  ([verb cmd-map default-relay-url]
   (ln-shared/enrich-artifact-cmd-map verb cmd-map default-relay-url jvm-artifact-io)))

(defn- post-artifact-to-relay!
  "Uploads blob + pointer to `raw-relay-url` and returns a structured receipt
   `{:ok? true :endpoints [base-url]}` on HTTP 2xx or `{:ok? false :status ... :error ...}`
   on failure (fail-closed, Rule 5)."
  [raw-relay-url verb resp]
  (let [base-url (ln-shared/artifact-endpoint-base-url raw-relay-url)]
    (cond
      (nil? base-url)
      {:ok? false :error "missing-relay-url" :detail {:relay-url raw-relay-url}}

      (not (map? resp))
      {:ok? false :error "invalid-artifact-payload"}

      :else
      (try
        (let [client (default-http-client)
              post-req! (fn [subpath payload-str content-type timeout-ms extra-hdrs]
                          (let [bldr (-> (HttpRequest/newBuilder)
                                         (.uri (URI/create (str base-url subpath)))
                                         (.timeout (Duration/ofMillis (long timeout-ms)))
                                         (.header "Content-Type" content-type))
                                _ (doseq [[k v] extra-hdrs] (.header bldr k v))
                                req (-> bldr
                                        (.POST (HttpRequest$BodyPublishers/ofString payload-str StandardCharsets/UTF_8))
                                        (.build))
                                r (.send client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))
                                st (.statusCode r)]
                            {:ok? (<= 200 st 299)
                             :status st
                             :body (.body r)}))
              post-bytes-req! (fn [subpath ^bytes payload-bytes content-type timeout-ms extra-hdrs]
                                (let [bldr (-> (HttpRequest/newBuilder)
                                               (.uri (URI/create (str base-url subpath)))
                                               (.timeout (Duration/ofMillis (long timeout-ms)))
                                               (.header "Content-Type" content-type))
                                      _ (doseq [[k v] extra-hdrs] (.header bldr k v))
                                      req (-> bldr
                                              (.POST (HttpRequest$BodyPublishers/ofByteArray payload-bytes))
                                              (.build))
                                      r (.send client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))
                                      st (.statusCode r)]
                                  {:ok? (<= 200 st 299)
                                   :status st
                                   :body (.body r)}))
              needs-blob? (contains? #{"artifact-put" "put" "storage-put"} (str verb))
              blob (or (get resp "blob") (:blob resp))
              ptr (or (get resp "pointer") (:pointer resp))
              id-map (:blob-auth-identity resp)
              blob-signer (or (:privkey-bytes id-map)
                              (when-let [kprov (:key-provider id-map)]
                                #(kp/sign kprov %)))
              blob-pk (or (:pubkey-hex id-map)
                          (when-let [kprov (:key-provider id-map)]
                            (kp/public-key kprov)))
              rpc-sk (:privkey-bytes id-map)
              rpc-try (when (and (string? blob-pk)
                                 (bytes? rpc-sk)
                                 (or (not (and needs-blob? blob))
                                     (bytes? (:blob/bytes blob))))
                        (call-sync-cb!
                         #(ln-shared/storage-rpc-put-artifact!
                           nil
                           {:blob (when needs-blob? blob)
                            :pointer ptr
                            :subnet (or (:pointer/subnet ptr) (get resp "subnet_id"))
                            :voucher (:voucher resp)
                            :spend-dac-id (:spend-dac-id resp)}
                           {:pubkey-hex blob-pk
                            :privkey-bytes rpc-sk
                            :relay-url base-url
                            :relay-only? true
                            :wire-available? false
                            :state-snapshot (:storage-rpc-state-snapshot resp)}
                           {:send-http-rpc! jvm-http-rpc-sender!}
                           %)))]
          (cond
            (:ok? rpc-try)
            (merge {:ok? true :endpoints [base-url] :confirmed-replicas [base-url] :transport (:transport rpc-try)}
                   (when (:chunked? rpc-try)
                     (select-keys rpc-try [:chunked? :cid :manifest-cid :total-sha256 :chunks-count :pointer :manifest-blob])))

            (ln-shared/storage-rpc-payment-or-enforce-error? rpc-try)
            {:ok? false
             :status (or (:status rpc-try) 402)
             :error "artifact-storage-rpc-failed"
             :detail {:endpoint base-url
                      :stage (:stage rpc-try)
                      :rpc_error (when-let [re (or (:rpc-error rpc-try) (:error rpc-try))] (name re))}}

            :else
            (let [parse-json-safe (fn [s]
                                    (when (and (string? s) (not (str/blank? s)))
                                      (try (json/read-str s) (catch Exception _ nil))))
                  blob-ep (synced-epoch-from-state (:storage-rpc-state-snapshot resp))
                  sign-blob-hdrs (fn [force-v1?]
                                   (when (and needs-blob? blob blob-signer blob-pk (:blob/cid blob))
                                     (core-infra/sign-http-blob-auth
                                      blob-signer blob-pk (:blob/cid blob) (System/currentTimeMillis)
                                      (cond-> {:epoch blob-ep} force-v1? (assoc :force-v1? true)))))
                  blob-eval (if (and needs-blob? blob)
                              (let [br0 (post-bytes-req! "/artifact/v1/blob"
                                                         ^bytes (:blob/bytes blob)
                                                         (or (:blob/media-type blob) "application/octet-stream")
                                                         30000
                                                         (merge (when (:blob/cid blob) {"X-Bitecho-Blob-Cid" (:blob/cid blob)})
                                                                (sign-blob-hdrs false)))
                                    br (if (and blob-ep blob-signer blob-pk (:blob/cid blob)
                                                (core-infra/should-fallback-http-auth-v1?
                                                 {:kind :blob :status (:status br0) :body-str (:body br0)}))
                                         (post-bytes-req! "/artifact/v1/blob"
                                                          ^bytes (:blob/bytes blob)
                                                          (or (:blob/media-type blob) "application/octet-stream")
                                                          30000
                                                          (merge (when (:blob/cid blob) {"X-Bitecho-Blob-Cid" (:blob/cid blob)})
                                                                 (sign-blob-hdrs true)))
                                         br0)
                                    parsed (parse-json-safe (:body br))]
                                (if (map? parsed)
                                  (core-infra/evaluate-artifact-blob-upload-response
                                   {:status (:status br)
                                    :parsed-body parsed
                                    :expected-cid (:blob/cid blob)})
                                  (if (:ok? br)
                                    {:ok? true :status (:status br)}
                                    {:ok? false
                                     :status (:status br)
                                     :detail (or (when (and (string? (:body br)) (not (str/blank? (:body br))))
                                                   (:body br))
                                                 (str "http-" (:status br)))})))
                              {:ok? true :status 200})]
              (if-not (:ok? blob-eval)
                {:ok? false
                 :status (:status blob-eval)
                 :error "artifact-blob-upload-failed"
                 :detail (or (:detail blob-eval) {:endpoint base-url :status (:status blob-eval)})}
                (let [ptr-eval (if ptr
                                 (let [pr (post-req! "/artifact/v1/pointer"
                                                     (pr-str ptr)
                                                     "application/edn"
                                                     15000
                                                     nil)
                                       parsed (parse-json-safe (:body pr))]
                                   (if (map? parsed)
                                     (core-infra/evaluate-artifact-pointer-upload-response
                                      {:status (:status pr)
                                       :parsed-body parsed})
                                     (if (:ok? pr)
                                       {:ok? true :status (:status pr)}
                                       {:ok? false
                                        :status (:status pr)
                                        :detail (or (when (and (string? (:body pr)) (not (str/blank? (:body pr))))
                                                      (:body pr))
                                                    (str "http-" (:status pr)))})))
                                 {:ok? true :status 200})]
                  (if (:ok? ptr-eval)
                    {:ok? true :endpoints [base-url] :confirmed-replicas [base-url]}
                    {:ok? false
                     :status (:status ptr-eval)
                     :error "artifact-pointer-upload-failed"
                     :detail (or (:detail ptr-eval) {:endpoint base-url :status (:status ptr-eval)})}))))))
        (catch Exception e
          {:ok? false
           :error "relay-upload-exception"
           :detail {:endpoint base-url :message (.getMessage e)}})))))

(defn- maybe-write-artifact-out-file!
  "When `artifact-get` has `out_file` (`--out <file>`), writes verified raw bytes atomically
   (`0600` + `fsync` + `.tmp` rename via `jvm-shell/write-atomic-fsync!`) and returns
   `{:applied? true :ok? true :response <compact-receipt>}`.
   On any write or verification error, fails closed with canonical `:artifact-out-write-failed`
   and counted Rule 5 `:diagnose` (zero silent catch)."
  [verb cmd-map resp state-atom]
  (ln-shared/maybe-write-artifact-out-file! verb cmd-map resp state-atom jvm-artifact-io))

(defn- jvm-upload-blob-with-retry!
  ([^HttpClient client base-url ^bytes raw-bytes content-type expected-cid max-retries]
   (jvm-upload-blob-with-retry! client base-url raw-bytes content-type expected-cid max-retries nil nil))
  ([^HttpClient client base-url ^bytes raw-bytes content-type expected-cid max-retries signer owner-pk]
   (loop [n 0]
     (let [res (try
                 (let [auth-hdrs (when (and signer owner-pk expected-cid)
                                   (core-infra/sign-http-blob-auth signer owner-pk expected-cid (System/currentTimeMillis)))
                       bldr (-> (HttpRequest/newBuilder (URI/create (str base-url "/artifact/v1/blob")))
                                (.timeout (Duration/ofSeconds 30))
                                (.header "Content-Type" content-type))
                       _ (when expected-cid
                           (.header bldr "X-Bitecho-Blob-Cid" expected-cid))
                       _ (doseq [[k v] auth-hdrs]
                           (.header bldr k v))
                       req (-> bldr
                               (.POST (HttpRequest$BodyPublishers/ofByteArray raw-bytes))
                               (.build))
                       resp (.send client req (HttpResponse$BodyHandlers/ofString))
                       status (.statusCode resp)
                       retry-after-hdr (some-> (.firstValue (.headers resp) "Retry-After")
                                               (.orElse nil))
                       body (.body resp)
                       parsed (try (json/read-str body) (catch Exception _ nil))
                       got-cid (some-> (get parsed "cid") str str/lower-case)]
                   (cond
                     (and (= 200 status) (or (nil? expected-cid) (= got-cid expected-cid)))
                     {:ok? true :cid (or got-cid expected-cid)}

                     (and (= 200 status) expected-cid (not= got-cid expected-cid))
                     {:ok? false :status status :error "cid-mismatch" :detail (str got-cid "!=" expected-cid)}

                     :else
                     {:ok? false :status status :retry-after retry-after-hdr :error (str "http-" status) :detail body}))
                 (catch Exception e
                   {:ok? false :error (.getMessage e)}))]
       (cond
         (:ok? res) res
         (< n max-retries)
         (do
           (Thread/sleep (core-infra/compute-retry-after-delay-ms (:retry-after res) n))
           (recur (inc n)))
         :else res)))))

(defn handle-jvm-artifact-put-chunked!
  "BIP-044 / BIP-017a + FIX-STORAGE-RPC-MULTICHUNK-PUT JVM light-node handler for
   `artifact-put-chunked`. Routes chunk uploads, manifest upload, and pointer publish
   over signed `:blob-put-chunk` + `:pointer-put` Storage RPC whenever signing credentials
   are present (clamping chunk size to `<= 192 KiB` via `chunk-const/plan-rpc-chunk-slices`)."
  [cmd-map state-atom identity relay-url]
  (let [file-path (or (get cmd-map "file") (:file cmd-map))
        sub-str (str (or (get cmd-map "subnet_id") (:subnet-id @state-atom) "devnet.bitecho.org"))
        path-str (or (get cmd-map "path") (:path cmd-map))
        req-chunk (or (get cmd-map "chunk_size") (:chunk-size cmd-map))
        grace-epochs (or (get cmd-map "grace_epochs") (:grace-epochs cmd-map) chunk-const/min-grace-epochs)
        max-bytes (or (get cmd-map "max_bytes") (:max-bytes cmd-map))
        req-seq (or (get cmd-map "seq") (:seq cmd-map))
        art-relay (light-rt/extract-cmd-relay-url cmd-map relay-url)
        base-url (when art-relay (str/replace (relay/normalize-relay-base-url art-relay) #"/+$" ""))
        owner-pk (str/lower-case (str (or (get cmd-map "owner_pubkey") (:pubkey-hex identity) "")))
        rpc-sk (:privkey-bytes identity)
        can-rpc? (and (string? owner-pk) (not (str/blank? owner-pk)) (bytes? rpc-sk))
        voucher (or (get cmd-map "voucher") (:voucher cmd-map))
        spend-dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))
        rpc-opts (when can-rpc?
                   {:pubkey-hex owner-pk
                    :privkey-bytes rpc-sk
                    :relay-url base-url
                    :relay-only? true
                    :wire-available? false
                    :state-snapshot (select-keys @state-atom [:epoch :spend-dacs :faucet-spend-dacs])})
        rpc-io {:send-http-rpc! jvm-http-rpc-sender!}
        upload-chunk-rpc-with-retry!
        (fn [^bytes raw-bytes content-type expected-cid max-retries]
          (loop [n 0]
            (let [res (call-sync-cb!
                       #(ln-shared/storage-rpc-put-chunk!
                         state-atom
                         {:cid expected-cid
                          :bytes raw-bytes
                          :media-type content-type
                          :subnet sub-str
                          :voucher voucher
                          :spend-dac-id spend-dac-id}
                         rpc-opts
                         rpc-io
                         %))]
              (cond
                (:ok? res) {:ok? true :cid expected-cid :transport (:transport res)}
                (ln-shared/storage-rpc-payment-or-enforce-error? res)
                {:ok? false :status (:status res)
                 :error (name (or (:rpc-error res) (:error res) :storage-rpc-failed))}
                (< n max-retries)
                (do (Thread/sleep (core-infra/compute-retry-after-delay-ms nil n))
                    (recur (inc n)))
                :else
                {:ok? false :status (:status res)
                 :error (name (or (:rpc-error res) (:error res) :chunk-upload-failed))}))))
        f (when (and (string? file-path) (not (str/blank? file-path))) (io/file file-path))]
    (cond
      (or (nil? f) (not (.exists f)))
      {:response {"ok" false "error" "missing-file" "detail" (str "file-not-found:" file-path)}}

      (nil? base-url)
      {:response {"ok" false "error" "no-relay-configured" "detail" "missing-relay-url"}}

      :else
      (let [total-bytes (.length f)
            plan (if can-rpc?
                   (chunk-const/plan-rpc-chunk-slices total-bytes req-chunk)
                   (chunk-const/plan-chunk-slices total-bytes req-chunk))]
        (if-not (:ok? plan)
          {:response {"ok" false "error" (name (:error plan)) "detail" (:reason plan)}}
          (let [client (-> (HttpClient/newBuilder) (.connectTimeout (Duration/ofSeconds 15)) (.build))
                total-md (java.security.MessageDigest/getInstance "SHA-256")
                eff-cs (:chunk-size plan)
                slices (:slices plan)]
            (with-open [raf (RandomAccessFile. f "r")]
              (let [upload-res
                    (try
                      (loop [remaining slices acc []]
                        (if (empty? remaining)
                          {:ok? true :chunks acc}
                          (let [{:keys [index offset size]} (first remaining)
                                buf (byte-array size)]
                            (.seek raf offset)
                            (.readFully raf buf)
                            (.update total-md buf)
                            (let [ch-cid (fressian/bytes->hex (crypto/sha256 buf))
                                  ures (if can-rpc?
                                         (upload-chunk-rpc-with-retry!
                                          buf "application/octet-stream" ch-cid
                                          chunk-const/default-max-retries-per-chunk)
                                         (let [blob-signer (or (:privkey-bytes identity)
                                                               (when-let [kprov (:key-provider identity)]
                                                                 #(kp/sign kprov %)))]
                                           (jvm-upload-blob-with-retry!
                                            client base-url buf "application/octet-stream" ch-cid
                                            chunk-const/default-max-retries-per-chunk
                                            blob-signer owner-pk)))]
                              (if-not (:ok? ures)
                                {:ok? false :error "chunk-upload-failed" :detail (:error ures) :chunk-index index :chunk-cid ch-cid}
                                (recur (rest remaining) (conj acc {"index" index "cid" ch-cid "size" size})))))))
                      (catch Exception e
                        {:ok? false :error "file-read-failed" :detail (.getMessage e)}))]
                (if-not (:ok? upload-res)
                  {:response {"ok" false "error" (:error upload-res) "detail" (:detail upload-res)
                              "chunk_index" (:chunk-index upload-res) "chunk_cid" (:chunk-cid upload-res)}}
                  (let [total-sha256 (fressian/bytes->hex (.digest total-md))
                        art-name (if (and (string? path-str) (not (str/blank? path-str)))
                                   (.getName (io/file path-str))
                                   (.getName f))
                        built (chunk-const/build-chunk-manifest
                               {:artifact-name art-name
                                :content-type "application/octet-stream"
                                :chunk-size eff-cs
                                :total-bytes total-bytes
                                :total-sha256 total-sha256
                                :state-owner owner-pk
                                :grace-epochs grace-epochs
                                :max-bytes max-bytes
                                :chunks (:chunks upload-res)})]
                    (if-not (:ok? built)
                      {:response {"ok" false "error" (name (:error built)) "detail" (:reason built)}}
                      (let [jcs-bytes (fressian/utf8->bytes (:jcs-json built))
                            blob-cid (:blob-cid built)
                            mcid (:manifest-cid built)
                            mres (if can-rpc?
                                   (upload-chunk-rpc-with-retry!
                                    jcs-bytes "application/json" blob-cid
                                    chunk-const/default-max-retries-per-chunk)
                                   (let [blob-signer (or (:privkey-bytes identity)
                                                         (when-let [kprov (:key-provider identity)]
                                                           #(kp/sign kprov %)))]
                                     (jvm-upload-blob-with-retry!
                                      client base-url jcs-bytes "application/json" blob-cid
                                      chunk-const/default-max-retries-per-chunk
                                      blob-signer owner-pk)))]
                        (if-not (:ok? mres)
                          {:response {"ok" false "error" "manifest-blob-upload-failed" "detail" (:error mres)}}
                          (if (or (nil? path-str) (str/blank? (str path-str)))
                            {:response {"ok" true "subnet_id" sub-str "cid" blob-cid "manifest_cid" mcid
                                        "total_bytes" total-bytes "total_sha256" total-sha256
                                        "chunk_size" eff-cs "chunks_count" (count slices)}}
                            (let [seq-res (chunk-const/resolve-chunked-pointer-seq
                                           @state-atom sub-str path-str req-seq)]
                              (if-not (:ok? seq-res)
                                {:response {"ok" false "error" (name (:error seq-res)) "detail" (:reason seq-res)
                                            "seq" (:seq seq-res) "current_seq" (:current-seq seq-res)
                                            "cid" blob-cid "manifest_cid" mcid}}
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
                                    {:response {"ok" false "error" (name (:error ptr-res))
                                                "cid" blob-cid "manifest_cid" mcid}}
                                    (let [ptr (:pointer ptr-res)
                                          ptr-outcome
                                          (if can-rpc?
                                            (let [pres (call-sync-cb!
                                                        #(ln-shared/storage-rpc-pointer-put!
                                                          state-atom
                                                          {:pointer ptr
                                                           :subnet sub-str
                                                           :path clean-path
                                                           :voucher voucher
                                                           :spend-dac-id spend-dac-id}
                                                          rpc-opts
                                                          rpc-io
                                                          %))]
                                              (if (:ok? pres)
                                                {:ok? true :transport (:transport pres)}
                                                {:ok? false
                                                 :status (:status pres)
                                                 :detail (name (or (:rpc-error pres) (:error pres) :pointer-upload-failed))}))
                                            (let [preq (-> (HttpRequest/newBuilder (URI/create (str base-url "/artifact/v1/pointer")))
                                                           (.timeout (Duration/ofSeconds 15))
                                                           (.header "Content-Type" "application/edn")
                                                           (.POST (HttpRequest$BodyPublishers/ofString (pr-str ptr)))
                                                           (.build))
                                                  pres (.send client preq (HttpResponse$BodyHandlers/ofString))]
                                              (if (= 200 (.statusCode pres))
                                                {:ok? true}
                                                {:ok? false :status (.statusCode pres) :detail (.body pres)})))]
                                      (if (:ok? ptr-outcome)
                                        (do
                                          (swap! state-atom
                                                 (fn [st]
                                                   (-> st
                                                       (assoc-in [:artifact-min-seqs [sub-str clean-path]] seq-num)
                                                       (assoc-in [:artifact-pointers [sub-str clean-path]] ptr))))
                                          {:response (cond-> {"ok" true "subnet_id" sub-str "path" clean-path "seq" seq-num
                                                              "cid" blob-cid "manifest_cid" mcid
                                                              "total_bytes" total-bytes "total_sha256" total-sha256
                                                              "chunk_size" eff-cs "chunks_count" (count slices)
                                                              "confirmed_replicas" [base-url]}
                                                       (:transport ptr-outcome) (assoc "transport" (name (:transport ptr-outcome))))})
                                        {:response {"ok" false "error" "artifact-pointer-upload-failed"
                                                    "status" (:status ptr-outcome) "detail" (:detail ptr-outcome)
                                                    "cid" blob-cid "manifest_cid" mcid}}))))))))))))))))))))

(defn handle-jvm-artifact-get-chunked!
  "BIP-044 / BIP-017a JVM light-node handler for `artifact-get-chunked`."
  [cmd-map state-atom identity relay-url]
  (let [raw-cid (or (get cmd-map "cid") (:cid cmd-map))
        sub-str (str (or (get cmd-map "subnet_id") (:subnet-id @state-atom) "devnet.bitecho.org"))
        path-str (or (get cmd-map "path") (:path cmd-map))
        out-file (or (get cmd-map "out_file") (:out-file cmd-map) (get cmd-map "out"))
        max-bytes (or (get cmd-map "max_bytes") (:max-bytes cmd-map))
        art-relay (light-rt/extract-cmd-relay-url cmd-map relay-url)
        base-url (when art-relay (str/replace (relay/normalize-relay-base-url art-relay) #"/+$" ""))
        id-pk (or (:pubkey-hex identity) (:pubkey identity))
        id-sk (:privkey-bytes identity)
        send-get (fn [client url path sub timeout-s handler]
                   (send-jvm-signed-get! client state-atom url id-pk id-sk path sub (* 1000 (long timeout-s)) handler))]
    (cond
      (nil? base-url)
      {:response {"ok" false "error" "no-relay-configured" "detail" "missing-relay-url"}}

      (and (some? raw-cid) (not (str/blank? (str raw-cid)))
           (some? path-str) (not (str/blank? (str path-str))))
      {:response {"ok" false
                  "error" "conflicting-artifact-targets"
                  "detail" "Pass either --cid <cid> or --path <path>, not both."}}

      :else
      (let [client (-> (HttpClient/newBuilder) (.connectTimeout (Duration/ofSeconds 15)) (.build))
            manifest-blob-cid
            (cond
              (and (string? raw-cid) (re-matches #"^[0-9a-fA-F]{64}$" (str/trim raw-cid)))
              (str/lower-case (str/trim raw-cid))

              (and (string? path-str) (not (str/blank? path-str)))
              (try
                (let [url (str base-url "/artifact/v1/pointer?subnet=" (java.net.URLEncoder/encode sub-str "UTF-8")
                               "&path=" (java.net.URLEncoder/encode (str path-str) "UTF-8"))
                      resp (send-get client url "/artifact/v1/pointer" sub-str 15 (HttpResponse$BodyHandlers/ofString))
                      parsed (when (= 200 (.statusCode resp)) (edn/read-string (.body resp)))]
                  (some-> (or (:cid parsed) (get-in parsed [:pointer :pointer/target])) str str/lower-case))
                (catch Exception _ nil))

              :else nil)]
        (if-not (and (string? manifest-blob-cid) (re-matches #"^[0-9a-f]{64}$" manifest-blob-cid))
          {:response {"ok" false "error" "pointer-not-found" "detail" (str sub-str "/" path-str)}}
          (try
            (let [m-path (str "/artifact/v1/blob/" manifest-blob-cid)
                  m-url (str base-url m-path "?subnet=" (java.net.URLEncoder/encode sub-str "UTF-8"))
                  mresp (send-get client m-url m-path sub-str 30 (HttpResponse$BodyHandlers/ofString))
                  parsed (when (= 200 (.statusCode mresp)) (json/read-str (.body mresp)))
                  val-res (chunk-const/validate-manifest
                           parsed (cond-> {} (some? max-bytes) (assoc :max-bytes max-bytes)))]
              (if-not (:ok? val-res)
                {:response {"ok" false "error" (name (:error val-res)) "detail" (:reason val-res)}}
                (let [manifest (:manifest val-res)
                      chunks (get manifest "chunks")
                      expected-sha (get manifest "total_sha256")
                      total-bytes (long (get manifest "total_bytes"))
                      md (java.security.MessageDigest/getInstance "SHA-256")
                      write-out? (and (string? out-file) (not (str/blank? out-file)))
                      tmp-file (when write-out? (io/file (str out-file ".tmp." (System/currentTimeMillis))))
                      fos-ref (volatile! nil)]
                  (try
                    (when tmp-file (vreset! fos-ref (java.io.FileOutputStream. tmp-file)))
                    (let [err (loop [rem chunks]
                                (when (seq rem)
                                  (let [ch (first rem)
                                        cid (get ch "cid")
                                        exp-sz (long (get ch "size"))
                                        c-path (str "/artifact/v1/blob/" cid)
                                        c-url (str base-url c-path "?subnet=" (java.net.URLEncoder/encode sub-str "UTF-8"))
                                        cresp (send-get client c-url c-path sub-str 30 (HttpResponse$BodyHandlers/ofByteArray))
                                        ^bytes bs (.body cresp)
                                        got-cid (when (= 200 (.statusCode cresp)) (fressian/bytes->hex (crypto/sha256 bs)))]
                                    (if (and (= 200 (.statusCode cresp)) (= (alength bs) exp-sz) (= got-cid cid))
                                      (do
                                        (.update md bs)
                                        (when-let [^java.io.FileOutputStream fos @fos-ref] (.write fos bs))
                                        (recur (rest rem)))
                                      {:error "chunk-fetch-failed" :chunk-cid cid :status (.statusCode cresp)}))))]
                      (when-let [^java.io.FileOutputStream fos @fos-ref]
                        (.close fos)
                        (vreset! fos-ref nil))
                      (if err
                        (do
                          (when tmp-file (.delete tmp-file))
                          {:response {"ok" false "error" (:error err) "chunk_cid" (:chunk-cid err) "status" (:status err)}})
                        (let [got-sha (fressian/bytes->hex (.digest md))]
                          (if (not= got-sha expected-sha)
                            (do
                              (when tmp-file (.delete tmp-file))
                              {:response {"ok" false "error" "total-sha256-mismatch" "detail" (str got-sha "!=" expected-sha)}})
                            (do
                              (when tmp-file
                                (Files/move (.toPath tmp-file) (.toPath (io/file out-file))
                                            (into-array StandardCopyOption [StandardCopyOption/REPLACE_EXISTING])))
                              {:response (cond-> {"ok" true "cid" manifest-blob-cid "manifest_cid" (:manifest-cid val-res)
                                                  "total_bytes" total-bytes "total_sha256" got-sha
                                                  "chunks_count" (count chunks)}
                                           write-out? (assoc "out_file" out-file))})))))
                    (catch Exception e
                      (when-let [^java.io.FileOutputStream fos @fos-ref] (try (.close fos) (catch Exception _ nil)))
                      (when tmp-file (try (.delete tmp-file) (catch Exception _ nil)))
                      {:response {"ok" false "error" "assemble-failed" "detail" (.getMessage e)}})))))
            (catch Exception e
              {:response {"ok" false "error" "manifest-fetch-failed" "detail" (.getMessage e)}})))))))

(defn- read-jvm-regular-path-nofollow-bounded
  "TOCTOU-hardened FileChannel/open(O_NOFOLLOW) + BasicFileAttributes + bounded read for JVM VCS IO (Axiom M2)."
  [^java.nio.file.Path p rel-or-label max-bytes too-large-err not-reg-err]
  (let [max-b (long max-bytes)
        cap (inc max-b)
        nofollow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS])
        open-opts (into-array OpenOption [StandardOpenOption/READ LinkOption/NOFOLLOW_LINKS])]
    (try
      (let [attrs (Files/readAttributes p BasicFileAttributes nofollow)]
        (cond
          (Files/isSymbolicLink p)
          {:ok? false :error :vcs-symlink-not-supported :detail {:path (str rel-or-label)}}

          (not (.isRegularFile attrs))
          {:ok? false :error not-reg-err :detail {:path (str rel-or-label)}}

          (> (.size attrs) max-b)
          {:ok? false :error too-large-err :detail {:path (str rel-or-label) :bytes (.size attrs) :max-bytes max-b}}

          :else
          (with-open [ch (FileChannel/open p open-opts)]
            (let [ch-sz (.size ch)]
              (if (> ch-sz max-b)
                {:ok? false :error too-large-err :detail {:path (str rel-or-label) :bytes ch-sz :max-bytes max-b}}
                (let [buf (ByteBuffer/allocate (int (min 65536 cap)))
                      baos (ByteArrayOutputStream.)]
                  (loop [total 0]
                    (.clear buf)
                    (let [n (.read ch buf)]
                      (if (neg? n)
                        (let [bs (.toByteArray baos)
                              mode (try
                                     (let [perms (Files/getPosixFilePermissions p nofollow)]
                                       (if (or (.contains perms PosixFilePermission/OWNER_EXECUTE)
                                               (.contains perms PosixFilePermission/GROUP_EXECUTE)
                                               (.contains perms PosixFilePermission/OTHERS_EXECUTE))
                                         "100755"
                                         "100644"))
                                     (catch Exception _
                                       (if (.canExecute (.toFile p)) "100755" "100644")))]
                          {:ok? true :bytes bs :size total :mode mode})
                        (let [nt (+ total (long n))]
                          (if (> nt max-b)
                            {:ok? false :error too-large-err :detail {:path (str rel-or-label) :bytes nt :max-bytes max-b}}
                            (do
                              (.write baos (.array buf) 0 n)
                              (recur nt)))))))))))))
      (catch FileSystemLoopException _
        {:ok? false :error :vcs-symlink-not-supported :detail {:path (str rel-or-label)}})
      (catch Exception e
        (let [msg (some-> (.getMessage e) str/lower-case)]
          (if (or (Files/isSymbolicLink p)
                  (and msg (or (str/includes? msg "symbolic link") (str/includes? msg "eloop"))))
            {:ok? false :error :vcs-symlink-not-supported :detail {:path (str rel-or-label)}}
            {:ok? false :error not-reg-err :detail {:path (str rel-or-label) :message (.getMessage e)}}))))))

(defn- make-jvm-vcs-io
  [state-file state-atom identity]
  (let [state-dir (when (and state-file (not (str/blank? (str state-file))))
                    (or (.getParent (io/file (str state-file))) "."))
        rpc-pk (or (:pubkey-hex identity) (:pubkey identity))
        rpc-sk (:privkey-bytes identity)
        rpc-opts {:pubkey-hex rpc-pk :privkey-bytes rpc-sk}]
    {:read-cache-blob!
     (fn [cid]
       (if state-dir
         (let [r (hydrate-cache-blob! state-dir cid state-atom)]
           (if (:ok? r)
             {:ok? true :bytes (get-in r [:blob :blob/bytes])}
             {:ok? false}))
         {:ok? false}))
     :write-cache-blob!
     (fn [cid bs]
       (when state-dir
         (write-cache-blob! state-dir cid bs)))
     :fetch-remote-blob!
     (fn [urls cid sub-id cb]
       (let [norm-cid (str/lower-case (str/trim (str cid)))
             clean-urls (vec (distinct (keep relay/normalize-relay-base-url urls)))
             eff-opts (assoc rpc-opts :subnet sub-id)]
         (loop [rem clean-urls]
           (if (empty? rem)
             (cb {:ok? false :error-kw :vcs-missing-blob :detail {:cid norm-cid}})
             (let [res (fetch-and-hydrate-artifact-blob! state-dir state-atom (first rem) norm-cid eff-opts)]
               (cond
                 (:ok? res)
                 (cb {:ok? true :bytes (:bytes res)})

                 (= "blob-cid-mismatch" (:error res))
                 (cb {:ok? false :error-kw :vcs-blob-hash-mismatch
                      :detail {:cid norm-cid :actual (:actual-cid res)}})

                 :else
                 (recur (rest rem))))))))
     :fetch-remote-blob-bounded!
     (fn [urls cid sub-id max-bytes cb]
       (let [norm-cid (str/lower-case (str/trim (str cid)))
             clean-urls (vec (distinct (keep relay/normalize-relay-base-url urls)))
             eff-opts (cond-> (assoc rpc-opts :subnet sub-id)
                        (some? max-bytes) (assoc :max-bytes (long max-bytes)))]
         (loop [rem clean-urls]
           (if (empty? rem)
             (cb {:ok? false :error-kw :vcs-missing-blob :detail {:cid norm-cid}})
             (let [res (fetch-and-hydrate-artifact-blob! state-dir state-atom (first rem) norm-cid eff-opts)]
               (cond
                 (:ok? res)
                 (cb {:ok? true :bytes (:bytes res)})

                 (= "vcs-checkout-too-large" (:error res))
                 (cb {:ok? false :error-kw :vcs-checkout-too-large
                      :detail {:cid norm-cid :bytes (:bytes res) :max-bytes max-bytes}})

                 (= "blob-cid-mismatch" (:error res))
                 (cb {:ok? false :error-kw :vcs-blob-hash-mismatch
                      :detail {:cid norm-cid :actual (:actual-cid res)}})

                 :else
                 (recur (rest rem))))))))
     :put-remote-artifact!
     (fn [rurl blob ptr sub-id id-map st-snap cb]
       (cb (post-artifact-to-relay!
            rurl "artifact-put"
            {"ok" true
             "blob" blob
             "pointer" ptr
             "subnet_id" sub-id
             :blob-auth-identity id-map
             :storage-rpc-state-snapshot (select-keys st-snap [:epoch :spend-dacs :faucet-spend-dacs])})))
     :fetch-remote-pointer-seq!
     (fn [rurl sub-id ptr-path cb]
       (cb (fetch-relay-pointer-seq-result rurl ptr-path sub-id {:state-atom state-atom :identity identity})))
     :walk-import-dir!
     (fn [in-dir {:keys [max-checkout-bytes max-file-bytes max-tree-entries]}]
       (try
         (let [root-f (io/file (str in-dir))
               root-p (.toPath root-f)
               nofollow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS])
               empty-link-opts (into-array LinkOption [])]
           (if (or (not (Files/exists root-p nofollow))
                   (Files/isSymbolicLink root-p)
                   (not (Files/isDirectory root-p nofollow)))
             {:ok? false :error :vcs-invalid-source-dir :detail {:in-dir (str in-dir)}}
             (let [abs-root (.toAbsolutePath (.normalize root-p))
                   real-root (.toRealPath root-p empty-link-opts)]
               (loop [stack [abs-root]
                      entries []
                      total-bytes 0]
                 (if (empty? stack)
                   {:ok? true :entries entries}
                   (let [^java.nio.file.Path cur (peek stack)
                         rem-stack (pop stack)
                         cur-real (try (.toRealPath cur empty-link-opts) (catch Exception _ nil))]
                     (if-not (and cur-real (.startsWith cur-real real-root))
                       {:ok? false :error :vcs-symlink-not-supported :detail {:path (str cur)}}
                       (let [^java.io.File cur-f (.toFile cur)
                             children (vec (sort-by #(.getName ^java.io.File %) (or (.listFiles cur-f) [])))
                             step-res
                             (loop [cs children
                                    sub-dirs []
                                    acc-entries entries
                                    acc-bytes total-bytes]
                               (if (empty? cs)
                                 {:ok? true :dirs sub-dirs :entries acc-entries :total-bytes acc-bytes}
                                 (let [^java.io.File cf (first cs)
                                       nm (.getName cf)]
                                   (if (= ".git" nm)
                                     (recur (rest cs) sub-dirs acc-entries acc-bytes)
                                     (let [cp (.normalize (.toPath cf))
                                           rel (str/replace (str (.relativize abs-root (.toAbsolutePath cp))) "\\" "/")]
                                       (cond
                                         (Files/isSymbolicLink cp)
                                         {:ok? false :error :vcs-symlink-not-supported :detail {:path rel}}

                                         (Files/isDirectory cp nofollow)
                                         (let [sub-real (try (.toRealPath cp empty-link-opts) (catch Exception _ nil))]
                                           (if-not (and sub-real (.startsWith sub-real real-root))
                                             {:ok? false :error :vcs-symlink-not-supported :detail {:path rel}}
                                             (recur (rest cs) (conj sub-dirs (.toAbsolutePath cp)) acc-entries acc-bytes)))

                                         (not (Files/isRegularFile cp nofollow))
                                         {:ok? false :error :vcs-invalid-source-dir :detail {:path rel}}

                                         (not (vcs-patch/valid-vcs-path? rel))
                                         {:ok? false :error :vcs-invalid-path :detail {:path rel}}

                                         (>= (count acc-entries) (long max-tree-entries))
                                         {:ok? false :error :vcs-tree-too-large
                                          :detail {:max-tree-entries max-tree-entries}}

                                         :else
                                         (let [rd (read-jvm-regular-path-nofollow-bounded
                                                   cp rel max-file-bytes :vcs-file-too-large :vcs-invalid-source-dir)]
                                           (if-not (:ok? rd)
                                             rd
                                             (let [bs (:bytes rd)
                                                   sz (long (:size rd))
                                                   next-tot (+ acc-bytes sz)]
                                               (if (> next-tot (long max-checkout-bytes))
                                                 {:ok? false :error :vcs-checkout-too-large
                                                  :detail {:total-bytes next-tot :max-checkout-bytes max-checkout-bytes}}
                                                 (recur (rest cs)
                                                        sub-dirs
                                                        (conj acc-entries {:path rel :bytes bs :mode (:mode rd)})
                                                        next-tot)))))))))))]
                         (if-not (:ok? step-res)
                           step-res
                           (recur (into rem-stack (rseq (:dirs step-res)))
                                  (:entries step-res)
                                  (:total-bytes step-res)))))))))))
         (catch Exception e
           {:ok? false :error :vcs-invalid-source-dir :detail {:message (.getMessage e)}})))
     :read-patch-file!
     (fn [patch-file max-bytes]
       (try
         (let [f (io/file (str patch-file))
               p (.toPath f)
               rd (read-jvm-regular-path-nofollow-bounded
                   p (str patch-file) max-bytes :vcs-patch-too-large :vcs-patch-read-failed)]
           (if-not (:ok? rd)
             rd
             {:ok? true :diff (String. ^bytes (:bytes rd) StandardCharsets/UTF_8)}))
         (catch Exception e
           {:ok? false :error :vcs-patch-read-failed :detail {:message (.getMessage e)}})))}))

(defn handle-jvm-vcs!
  "BIP-052 Phase A JVM light-node handler for `vcs` (`fetch`, `import`, `apply`, `checkout`, `export-git`)."
  [cmd-map state-atom identity state-file relay-url]
  (let [p (promise)]
    (ln-shared/execute-vcs-async!
     cmd-map state-atom identity state-file relay-url
     (make-jvm-vcs-io state-file state-atom identity)
     #(deliver p %))
    @p))

(defn handle-serve-line!
  "Processes a single STDIN, --cmd-file JSON line, or control-socket command map in serve mode,
   delegating shared orchestration to `bitecho.shell.light-node-shared/handle-serve-line!`."
  [cmd-or-line ctx]
  (let [{:keys [out-writer events-out]} ctx
        conn-atom (or (:conn-atom ctx) (atom nil))
        emit! (fn [payload] (emit-json-line! out-writer payload events-out))]
    (ln-shared/handle-serve-line!
     cmd-or-line
     (assoc ctx :conn-atom conn-atom)
     {:emit! emit!
      :parse-json (fn [s] (try (json/read-str s) (catch Exception _ nil)))
      :resolve-relay-url (fn [bs copts]
                           (light-rt/resolve-effective-relay-url
                            copts bs (infer-bootstrap-relay-url bs copts)))
      :send-http-rpc! jvm-http-rpc-sender!
      :sync-account! (fn [sa bs pk sk sopts on-done]
                       (on-done (maybe-sync-account-state! sa bs pk sk sopts)))
      :fetch-directory-descriptor! (fn [dom nick copts on-done]
                                     (on-done (fetch-directory-descriptor! dom nick copts)))
      :enrich-artifact-cmd-map (fn [verb m default-relay-url]
                                 (let [eff-v (ln-shared/effective-artifact-domain-verb verb m)
                                       art-io (if (= eff-v "artifact-put")
                                                (dissoc jvm-artifact-io :fetch-relay-pointer-seq)
                                                (assoc jvm-artifact-io
                                                       :fetch-relay-pointer-seq
                                                       (fn [r p & [s]]
                                                         (fetch-relay-pointer-seq r p s {:state-atom (:state-atom ctx)
                                                                                         :identity (:identity ctx)}))))]
                                   (ln-shared/enrich-artifact-cmd-map verb m default-relay-url art-io)))
      :fetch-remote-pointer-seq! (fn [rurl sub-id ptr-path cb]
                                   (cb (fetch-relay-pointer-seq-result rurl ptr-path sub-id {:state-atom (:state-atom ctx)
                                                                                             :identity (:identity ctx)})))
      :handle-stage-c-verb! (fn [v m sa id rurl copts on-done]
                              (on-done (handle-jvm-stage-c-verb! v m sa id rurl copts)))
      :handle-faucet-claim! (fn [m sa id on-done]
                              (on-done (handle-jvm-faucet-claim! m sa id)))
      :handle-statusz! (fn [m sa id rurl copts on-done]
                         (on-done (handle-jvm-statusz! m sa id rurl copts)))
      :handle-artifact-put-chunked! (fn [m sa id rurl on-done]
                                      (on-done (handle-jvm-artifact-put-chunked! m sa id rurl)))
      :handle-artifact-get-chunked! (fn [m sa id rurl on-done]
                                      (on-done (handle-jvm-artifact-get-chunked! m sa id rurl)))
      :handle-vcs! (fn [m sa id sf rurl on-done]
                     (on-done (handle-jvm-vcs! m sa id sf rurl)))
      :hydrate-state-for-read! (fn [sf sa verb m urls on-done]
                                 (on-done (maybe-hydrate-state-for-read! (or (.getParent (io/file sf)) ".") sa verb m urls (:identity ctx))))
      :hydrate-pointer-readthrough! (fn [sa verb m urls on-done]
                                      (on-done (hydrate-pointer-readthrough! sa verb m urls {:identity (:identity ctx)})))
      :build-runtime-ctx build-light-runtime-ctx
      :post-artifact! (fn [rurl verb intent on-done]
                        (on-done (post-artifact-to-relay! rurl verb intent)))
      :post-artifact-fire-and-forget! post-artifact-to-relay!
      :execute-cache-effects! (fn [sf effs sa]
                                (execute-cache-effects! (or (.getParent (io/file sf)) ".") effs sa))
      :fetch-keybox-bundle! fetch-keybox-bundle-jvm!
      :maybe-write-artifact-out-file! maybe-write-artifact-out-file!
      :execute-planned-effects! (fn [sa verb m res rurl on-done]
                                  (on-done (execute-planned-effects! sa verb m res rurl)))
      :dial-p2p-peer! dial-p2p-peer!
      :maybe-wait-open! (fn [resp sid wms sa copts rurl em on-done]
                          (on-done (maybe-wait-open! resp sid wms sa copts rurl em)))
      :connection-live? connection-live?
      :send-routed-envelopes! send-routed-envelopes!
      :send-all-envelopes! send-all-envelopes!
      :send-all-envelopes-async! send-all-envelopes-async!
      :reconnect-cps! (fn [rfn on-done] (on-done (try (rfn) (catch Exception _ nil))))
      :connect-validators! (fn [id bs copts on-done] (on-done (connect-validators! id bs copts)))
      :apply-conn-event! apply-conn-event!
      :sync-conn-diagnostics! sync-conn-diagnostics!
      :save-state-async! save-light-state-async!
      :mirror-to-relay! (fn [rurl catom sa envs on-done]
                          (on-done
                           (if (and (string? rurl)
                                    (not (str/blank? rurl))
                                    (not= :http-relay (:transport @catom)))
                             (let [non-direct (remove :p2p-direct? envs)]
                               (if (empty? non-direct)
                                 false
                                 (boolean
                                  (some (fn [env]
                                          (try
                                            (let [r (submit-relay-envelope! rurl env {:timeout-ms 5000})
                                                  ok? (boolean (or (true? (get r "ok")) (true? (:ok r))))]
                                              (when-not ok?
                                                (swap! sa update-in [:diagnostics :relay-mirror-failed] (fnil inc 0)))
                                              ok?)
                                            (catch Exception _
                                              (swap! sa update-in [:diagnostics :relay-mirror-failed] (fnil inc 0))
                                              false)))
                                        non-direct))))
                             false)))})))

(defn- extract-pid []
  (try
    (let [ph-cls (Class/forName "java.lang.ProcessHandle")
          curr-m (.getMethod ph-cls "current" (into-array Class []))
          ph (.invoke curr-m nil (into-array Object []))
          pid-m (.getMethod ph-cls "pid" (into-array Class []))]
      (.invoke pid-m ph (into-array Object [])))
    (catch Exception _ 0)))

(defn- normalize-ctl-request-map
  "Normalizes a control server request map, translating {\"argv\": [...]} into a command map."
  [req-map]
  (if (and (map? req-map) (sequential? (or (get req-map "argv") (:argv req-map))))
    (let [raw-tokens (mapv str (or (get req-map "argv") (:argv req-map)))
          global-valued #{"--state-dir" "--bootstrap" "--port" "--control-port"
                          "--ice-ufrag" "--ice-pwd" "--events-out" "--cmd-file" "--transport"}
          global-bool #{"--auto-sync" "--no-auto-sync" "--autonomous"
                        "--auto-register-home-set" "--no-auto-register-home-set"}
          cleaned (loop [in (vec raw-tokens)
                         out []]
                    (if (empty? in)
                      out
                      (let [t (first in)]
                        (cond
                          (and (empty? out) (contains? #{"light-node" "ctl"} t))
                          (recur (vec (rest in)) out)

                          (contains? global-valued t)
                          (recur (vec (drop 2 in)) out)

                          (contains? global-bool t)
                          (recur (vec (rest in)) out)

                          :else
                          (recur (vec (rest in)) (conj out t))))))
          subverb (first cleaned)
          subargs (vec (rest cleaned))]
      (cond
        (or (nil? subverb) (str/blank? subverb))
        {"error" "missing-subverb"}

        (= subverb "wait-event")
        (build-one-shot-cmd-map "wait" subargs)

        :else
        (let [sync-flag? (or (light-args/has-bool-flag? raw-tokens "--sync")
                             (light-args/has-bool-flag? raw-tokens "--auto-sync"))
              m (build-one-shot-cmd-map subverb subargs)]
          (if (and sync-flag?
                   (not (contains? m "sync"))
                   (not (contains? m :sync))
                   (contains? #{"account" "escrows"} (get m "cmd")))
            (assoc m "sync" true)
            m))))
    req-map))

(defn post-control-request!
  "Sends a JSON command map or {\"argv\": [...]} payload to http://127.0.0.1:<port>/ctl."
  [port token payload-map timeout-ms]
  (let [body-json (json/write-str payload-map)
        client (default-http11-client)
        req (-> (HttpRequest/newBuilder)
                (.uri (URI/create (str "http://127.0.0.1:" port "/ctl")))
                (.timeout (Duration/ofMillis (max 1000 (long (or timeout-ms 10000)))))
                (.header "Authorization" (str "Bearer " token))
                (.header "Content-Type" "application/json")
                (.POST (HttpRequest$BodyPublishers/ofString body-json StandardCharsets/UTF_8))
                (.build))
        resp (.send client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))
        status-code (.statusCode resp)
        resp-body (.body resp)]
    (if (= status-code 200)
      (try (json/read-str resp-body) (catch Exception _ {"ok" false "error" "invalid-json" "raw" resp-body}))
      {"ok" false "status" status-code "error" resp-body})))

(defn start-control-server!
  "Starts loopback-only (127.0.0.1) control HTTP server on control-port (default 5020 or ephemeral).
   Writes <state-dir>/control.json with 0600 permissions."
  [state-dir ctx conn-opts]
  (let [req-port (int (or (:control-port conn-opts) 5020))
        server (try
                 (HttpServer/create (InetSocketAddress. "127.0.0.1" req-port) 0)
                 (catch Exception e
                   (binding [*out* *err*]
                     (println (str "WARN: Failed to bind control server to 127.0.0.1:" req-port " (" (.getMessage e) "). Falling back to ephemeral port.")))
                   (when-let [st (:state-atom ctx)]
                     (swap! st update-in [:diagnostics :control-port-bind-failed] (fnil inc 0)))
                   (try
                     (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
                     (catch Exception e2
                       (binding [*out* *err*]
                         (println (str "ERROR: Failed to bind control server to ephemeral port: " (.getMessage e2))))
                       (when-let [st (:state-atom ctx)]
                         (swap! st update-in [:diagnostics :control-server-bind-fatal] (fnil inc 0)))
                       (throw e2)))))
        actual-port (.getPort (.getAddress server))
        token (basalt/bytes->hex (crypto/random-bytes 32))
        pid (extract-pid)
        ctrl-file (io/file state-dir "control.json")
        raw-events-out (or (:events-out conn-opts) (:events-out ctx))
        canon-events-out (when (and (string? raw-events-out) (not (str/blank? raw-events-out)))
                           (.getCanonicalPath (io/file raw-events-out)))
        state-atom (:state-atom ctx)
        _ (when state-atom
            (swap! state-atom assoc :events-out canon-events-out))
        ctrl-info {"port" actual-port
                   "token" token
                   "pid" (or pid 0)
                   "events_out" canon-events-out}
        executor (Executors/newCachedThreadPool
                  (reify ThreadFactory
                    (newThread [_ r]
                      (doto (Thread. ^Runnable r)
                        (.setName "bitecho-control-http")
                        (.setDaemon true)))))
        handler (reify HttpHandler
                  (handle [_ exchange]
                    (try
                      (let [path (.getPath (.getRequestURI exchange))
                            method (.getRequestMethod exchange)
                            auth-hdr (.getFirst (.getRequestHeaders exchange) "Authorization")
                            expected-auth (str "Bearer " token)]
                        (cond
                          (not= auth-hdr expected-auth)
                          (let [resp-bytes (.getBytes (json/write-str {"ok" false "error" "unauthorized"}) "UTF-8")]
                            (.sendResponseHeaders exchange 401 (alength resp-bytes))
                            (with-open [os (.getResponseBody exchange)]
                              (.write os resp-bytes)))

                          (and (= method "POST") (= path "/ctl"))
                          (let [body-str (with-open [is (.getRequestBody exchange)]
                                           (slurp is :encoding "UTF-8"))
                                raw-req (try (json/read-str body-str) (catch Exception _ nil))
                                cmd-map (normalize-ctl-request-map raw-req)]
                            (if-not (and (map? cmd-map) (contains? cmd-map "cmd"))
                              (let [resp-bytes (.getBytes (json/write-str {"ok" false "error" "malformed-command"}) "UTF-8")]
                                (.sendResponseHeaders exchange 400 (alength resp-bytes))
                                (with-open [os (.getResponseBody exchange)]
                                  (.write os resp-bytes)))
                              (let [ctl-t0 (System/currentTimeMillis)
                                    cmd-lock (or (:cmd-lock ctx) (:serve-cmd-lock ctx) (Object.))
                                    res (if (contains? #{"wait" "wait-event"} (get cmd-map "cmd"))
                                          (let [peek? (or (true? (get cmd-map "peek"))
                                                          (true? (:peek cmd-map))
                                                          (= (get cmd-map "peek") "true"))]
                                            (if peek?
                                              (locking cmd-lock (handle-serve-line! cmd-map ctx))
                                              (let [timeout-ms (ln-shared/compute-ctl-wait-server-timeout-ms cmd-map)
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
                                                    deadline (+ (System/currentTimeMillis) timeout-ms)]
                                                (loop []
                                                  (let [popped (locking cmd-lock
                                                                 (let [st @state-atom
                                                                       q (if (some? cursor)
                                                                           (let [h (:event-history st)] (if (seq h) h (:event-queue st)))
                                                                           (:event-queue st))
                                                                       has-events? (if has-filter?
                                                                                     (some #(hub-ops/event-matches-wait-filter? % filter-opts) q)
                                                                                     (seq q))]
                                                                   (if has-events?
                                                                     (handle-serve-line! cmd-map ctx)
                                                                     nil)))]
                                                    (if popped
                                                      popped
                                                      (if (and (:daemon-running? ctx) (false? @(:daemon-running? ctx)))
                                                        {"ok" false "error" "daemon-shutting-down"}
                                                        (let [rem (- deadline (System/currentTimeMillis))]
                                                          (if (<= rem 0)
                                                            (locking cmd-lock (handle-serve-line! cmd-map ctx))
                                                            (do
                                                              (Thread/sleep (min 50 (max 10 rem)))
                                                              (recur)))))))))))
                                          (let [raw-res (locking cmd-lock
                                                          (handle-serve-line! cmd-map ctx))
                                                sid (when (map? raw-res) (or (get raw-res "session_id") (:session-id raw-res)))
                                                explicit-wait (or (get cmd-map "wait_open_ms")
                                                                  (get cmd-map "wait-open-ms")
                                                                  (:wait-open-ms cmd-map))
                                                live-net? (and (:conn-atom ctx)
                                                               (connection-live? @(:conn-atom ctx) @state-atom))
                                                wait-ms (long (or explicit-wait (if live-net? 3000 0)))]
                                            (if (and (= (get cmd-map "cmd") "offer")
                                                     (true? (get raw-res "ok"))
                                                     (string? sid))
                                              (do
                                                (when (and (pos? wait-ms) live-net?)
                                                  (let [deadline (+ (System/currentTimeMillis) wait-ms)]
                                                    (loop []
                                                      (let [st-phase (get-in @state-atom [:sessions sid :state])]
                                                        (when (and (not= st-phase "open")
                                                                   (< (System/currentTimeMillis) deadline))
                                                          (try (Thread/sleep 25) (catch InterruptedException _ nil))
                                                          (recur))))))
                                                (assoc raw-res
                                                       "session_phase"
                                                       (or (get-in @state-atom [:sessions sid :state]) "initiating")))
                                              raw-res)))
                                    _ (record-ctl-latency! (max 0 (- (System/currentTimeMillis) ctl-t0))
                                                           state-atom
                                                           (:ctl-warn-ms conn-opts))
                                    resp-bytes (.getBytes (json/write-str res) "UTF-8")]
                                (.sendResponseHeaders exchange 200 (alength resp-bytes))
                                (with-open [os (.getResponseBody exchange)]
                                  (.write os resp-bytes)))))

                          :else
                          (let [resp-bytes (.getBytes (json/write-str {"ok" false "error" "not-found"}) "UTF-8")]
                            (.sendResponseHeaders exchange 404 (alength resp-bytes))
                            (with-open [os (.getResponseBody exchange)]
                              (.write os resp-bytes)))))
                      (catch Exception e
                        (when state-atom
                          (swap! state-atom update-in [:diagnostics :control-server-error] (fnil inc 0)))
                        (try
                          (let [err-map {"ok" false "error" "internal-server-error" "message" (or (.getMessage e) (str (class e)))}
                                err-bytes (.getBytes (json/write-str err-map) "UTF-8")]
                            (.sendResponseHeaders exchange 500 (alength err-bytes))
                            (with-open [os (.getResponseBody exchange)]
                              (.write os err-bytes)))
                          (catch Exception _ nil))))))]
    (.createContext server "/ctl" handler)
    (.setExecutor server executor)
    (.start server)
    (let [tmp-file (java.io.File/createTempFile "control-" ".tmp" (io/file state-dir))]
      (try
        (Files/write (.toPath tmp-file) (.getBytes (json/write-str ctrl-info) "UTF-8") (into-array java.nio.file.OpenOption []))
        (try (Files/setPosixFilePermissions (.toPath tmp-file) (PosixFilePermissions/fromString "rw-------")) (catch Exception _ nil))
        (Files/move (.toPath tmp-file) (.toPath ctrl-file) (into-array java.nio.file.CopyOption [StandardCopyOption/ATOMIC_MOVE StandardCopyOption/REPLACE_EXISTING]))
        (catch Exception _
          (Files/move (.toPath tmp-file) (.toPath ctrl-file) (into-array java.nio.file.CopyOption [StandardCopyOption/REPLACE_EXISTING])))))
    {:server server
     :port actual-port
     :token token
     :control-file ctrl-file
     :stop! (fn []
              (try (.stop server 0) (catch Exception _ nil))
              (try (.shutdownNow executor) (catch Exception _ nil))
              (when (.exists ctrl-file)
                (try (.delete ctrl-file) (catch Exception _ nil))))}))

(defn run-ctl!
  "Executes a CLI command against a running light-node daemon via loopback control socket.
   BIP-039 Wave B (Lumen L4 / M3): supports `--cmd-file <json>` without a positional subverb."
  [opts]
  (let [out-writer (PrintWriter. System/out true)
        eff-opts (if (and (nil? (:ctl-subverb opts))
                          (nil? (:ctl-cmd-map opts))
                          (string? (:cmd-file opts))
                          (.exists (io/file (:cmd-file opts))))
                   (if-let [m (try (json/read-str (slurp (:cmd-file opts)))
                                   (catch Exception _ nil))]
                     (if (map? m) (assoc opts :ctl-cmd-map m) opts)
                     opts)
                   opts)]
    (ln-shared/run-ctl!
     eff-opts
     {:emit! (fn [p] (emit-json-line! out-writer p))
      :emit-raw! (fn [s] (.println out-writer s))
      :finish! (fn [r _code] r)
      :write-utf8! (fn [path content]
                     (try
                       (let [f (io/file path)
                             tmp (io/file (str path ".tmp." (System/nanoTime)))]
                         (spit tmp content)
                         (try
                           (Files/move (.toPath tmp) (.toPath f)
                                       (into-array java.nio.file.CopyOption
                                                   [StandardCopyOption/REPLACE_EXISTING
                                                    StandardCopyOption/ATOMIC_MOVE]))
                           (catch Exception _
                             (Files/move (.toPath tmp) (.toPath f)
                                         (into-array java.nio.file.CopyOption
                                                     [StandardCopyOption/REPLACE_EXISTING]))))
                         {:ok? true})
                       (catch Exception e
                         {:ok? false :error (.getMessage e)})))
      :control-exists? (fn [sd] (.exists (io/file sd "control.json")))
      :read-control-json (fn [sd]
                           (try (json/read-str (slurp (io/file sd "control.json")))
                                (catch Exception e {"error" (.getMessage e)})))
      :build-cmd-map build-one-shot-cmd-map
      :parse-json-or-raw (fn [s] (try (json/read-str s) (catch Exception _ s)))
      :http-post-ctl! (fn [port token cmd-map timeout-ms on-res]
                        (try
                          (let [req (-> (HttpRequest/newBuilder)
                                        (.uri (URI/create (str "http://127.0.0.1:" port "/ctl")))
                                        (.timeout (Duration/ofMillis (long timeout-ms)))
                                        (.header "Authorization" (str "Bearer " token))
                                        (.header "Content-Type" "application/json")
                                        (.POST (HttpRequest$BodyPublishers/ofString (json/write-str cmd-map) StandardCharsets/UTF_8))
                                        (.build))
                                resp (.send (default-http11-client) req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
                            (on-res {:ok? true :status (.statusCode resp) :body (.body resp)}))
                          (catch Exception e
                            (on-res {:ok? false :error (.getMessage e)}))))})))

(defn run-auto-sync-tick!
  "Executes a single non-blocking background chain-state quorum sync tick driven by
   `bitecho.shell.light-node-shared/run-auto-sync-tick!`."
  [state-atom bootstrap identity state-file conn-opts]
  (let [sync-atom (or (:sync-atom conn-opts)
                      (atom (sync-core/init-sync-state
                             {:interval-ms (or (:sync-interval-ms conn-opts) sync-core/default-sync-interval-ms)
                              :stall-threshold-ms (or (:stall-threshold-ms conn-opts) sync-core/default-stall-threshold-ms)})))]
    (ln-shared/run-auto-sync-tick!
     state-atom bootstrap identity state-file conn-opts sync-atom
     {:check-fd-pressure! check-jvm-fd-pressure!
      :sync-account! (fn [sa bs pk sk opts on-res]
                       (on-res (try
                                 (maybe-sync-account-state! sa bs pk sk opts)
                                 (catch Exception e
                                   {:ok? false :error (or (.getMessage e) "auto-sync-tick-failed")}))))
      :connection-live? connection-live?
      :send-all-envelopes! send-all-envelopes!
      :send-all-envelopes-async! send-all-envelopes-async!
      :reconnect-cps! (fn [rfn on-reconn] (on-reconn (rfn)))
      :apply-conn-event! apply-conn-event!
      :sync-conn-diagnostics! sync-conn-diagnostics!
      :save-state-async! save-light-state-async!})))

(defn- detect-lan-ipv4
  "Finds the first up, non-loopback IPv4 host address, preferring site-local addresses,
   falling back to 127.0.0.1 on exception or if none found."
  []
  (try
    (let [ifaces (enumeration-seq (java.net.NetworkInterface/getNetworkInterfaces))
          valid-addrs (for [iface ifaces
                            :when (and (.isUp iface)
                                       (not (.isLoopback iface)))
                            addr (enumeration-seq (.getInetAddresses iface))
                            :when (and (instance? java.net.Inet4Address addr)
                                       (not (.isLoopbackAddress addr)))]
                        addr)
          site-local (first (filter #(.isSiteLocalAddress ^java.net.InetAddress %) valid-addrs))
          chosen (or site-local (first valid-addrs))]
      (if chosen
        (.getHostAddress ^java.net.InetAddress chosen)
        "127.0.0.1"))
    (catch Exception _
      "127.0.0.1")))

(defonce ^:private single-instance-lock-guard (Object.))

(defn- default-pid-alive?
  [pid]
  (try
    (when (and pid (pos? (long pid)))
      (let [ph (ProcessHandle/of (long pid))]
        (and (.isPresent ph) (.isAlive ^ProcessHandle (.get ph)))))
    (catch Exception _ false)))

(defn- current-jvm-pid
  ^long []
  (try
    (.pid (ProcessHandle/current))
    (catch Exception _ 1)))

(defn- generate-lock-token
  []
  (let [bytes (byte-array 8)]
    (.nextBytes (java.security.SecureRandom.) bytes)
    (apply str (map #(format "%02x" (bit-and % 0xff)) bytes))))

(defn- write-lock-exclusive!
  "OS-atomic CREATE_NEW write with POSIX 0600 permissions and fsync (`force(true)`).
   Returns `:created` or `:exists`."
  [^java.io.File lock-file payload-map]
  (let [path (.toPath lock-file)
        bytes (.getBytes (pr-str payload-map) StandardCharsets/UTF_8)]
    (try
      (with-open [ch (FileChannel/open path
                                       (into-array java.nio.file.OpenOption
                                                   [StandardOpenOption/CREATE_NEW
                                                    StandardOpenOption/WRITE]))]
        (try
          (Files/setPosixFilePermissions path (PosixFilePermissions/fromString "rw-------"))
          (catch UnsupportedOperationException _ nil))
        (let [buf (ByteBuffer/wrap bytes)]
          (while (.hasRemaining buf)
            (.write ch buf)))
        (.force ch true))
      :created
      (catch FileAlreadyExistsException _
        :exists))))

(defn- read-existing-lock-holder
  [^java.io.File lock-file ^java.io.File ctrl-file]
  (let [lock-info (when (.exists lock-file)
                    (try (edn/read-string (slurp lock-file)) (catch Exception _ nil)))
        ctrl-info (when (.exists ctrl-file)
                    (try (json/read-str (slurp ctrl-file)) (catch Exception _ nil)))
        raw-pid (or (when (map? lock-info) (:pid lock-info))
                    (when (map? ctrl-info) (or (get ctrl-info "pid") (:pid ctrl-info))))
        pid-long (when (some? raw-pid)
                   (try (Long/parseLong (str raw-pid)) (catch Exception _ nil)))]
    (when (or (map? lock-info) (some? pid-long))
      {:pid pid-long
       :token (when (map? lock-info) (:token lock-info))
       :timestamp-ms (when (map? lock-info) (:timestamp-ms lock-info))})))

(defn check-single-instance-lock
  "OS-atomic single-instance serve/driver guard (`BIP-022` Row 10 / `BIP-010` / `P-OPS-3`, Rules 4 & 5):
   Uses `FileChannel.open(CREATE_NEW, WRITE)` with POSIX `0600` + `force(true)` driven by
   `bitecho.lifecycle.lock-core/transition-lock`.
   - If `serve.lock` (or `control.json`) is held by a live PID (`!= current-pid`), fails fast
     without touching `control.json`, returning canonical `:duplicate-instance` error + counted
     `:diagnose {:reason :duplicate-serve-instance-rejected}`.
   - If held by a dead PID (or corrupt lock), unlinks and retries atomic `CREATE_NEW` (bounded
     by `lock-core/default-max-reclaim-retries`), emitting counted `:stale-serve-lock-reclaimed`."
  ([state-dir]
   (check-single-instance-lock state-dir nil))
  ([state-dir {:keys [current-pid pid-alive-fn timestamp-ms state token]}]
   (locking single-instance-lock-guard
     (let [dir (io/file (or state-dir "."))
           _ (when-not (.exists dir) (.mkdirs dir))
           lock-file (io/file dir "serve.lock")
           ctrl-file (io/file dir "control.json")
           my-pid (long (or current-pid (current-jvm-pid)))
           my-tok (or token (generate-lock-token))
           alive-fn (or pid-alive-fn default-pid-alive?)
           now-ms (long (or timestamp-ms (System/currentTimeMillis)))
           ;; Upgrade compatibility: if serve.lock does not exist yet, check live control.json PID
           ctrl-holder (when (and (not (.exists lock-file)) (.exists ctrl-file))
                         (read-existing-lock-holder lock-file ctrl-file))
           init-st (lock-core/init-lock-state {:mode :pid-file
                                               :lock-id (.getAbsolutePath lock-file)
                                               :self-id my-pid
                                               :token my-tok
                                               :runtime "jvm"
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
                                (write-lock-exclusive! lock-file (:payload action-eff)))]
               (if (= :created create-res)
                 (let [[st' effs'] (lock-core/transition-lock cur-st {:type :create-exclusive-ok
                                                                      :generation (:generation action-eff)
                                                                      :now-ms now-ms})]
                   (recur st' effs' next-diags))
                 (let [holder (or (read-existing-lock-holder lock-file ctrl-file) ctrl-holder)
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
               (when (.exists lock-file)
                 (try (.delete lock-file) (catch Exception _ nil)))
               (let [recreate-res (write-lock-exclusive! lock-file (:payload action-eff))]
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
                        :lock-file (.getAbsolutePath lock-file)
                        :reclaimed-stale-lock? reclaimed?
                        :lock-state cur-st
                        :effects next-diags}
                 reclaimed? (assoc :stale-pid stale-pid)))

             :reject-duplicate
             (let [canon-err (:error action-eff)
                   locked-pid (:holder-pid cur-st)
                   diag (or (first (filter #(= :duplicate-serve-instance-rejected (:reason %)) next-diags))
                            {:effect :diagnose
                             :type :diagnose
                             :reason :duplicate-serve-instance-rejected
                             :locked-pid locked-pid
                             :attempted-pid my-pid
                             :state-dir (.getAbsolutePath dir)})
                   st' (update-in (or state {:diagnostics {}})
                                  [:diagnostics :duplicate-serve-instance-rejected]
                                  (fnil inc 0))]
               {:ok? false
                :error "already-running"
                :canonical-error canon-err
                :locked-pid locked-pid
                :attempted-pid my-pid
                :lock-state cur-st
                :diagnose diag
                :diagnostics (:diagnostics st')
                :state st'
                :effects next-diags})

             {:ok? false
              :error "lock-acquisition-failed"
              :lock-state cur-st
              :effects next-diags})))))))

(defn acquire-serve-lock!
  "Acquires the OS-atomic single-instance lock for `state-dir`."
  ([state-dir]
   (check-single-instance-lock state-dir nil))
  ([state-dir opts]
   (check-single-instance-lock state-dir opts)))

(defn release-serve-lock!
  "Releases `<state-dir>/serve.lock` only if owned by `expected-pid` (and `expected-token` when provided)."
  ([state-dir]
   (release-serve-lock! state-dir nil nil))
  ([state-dir expected-pid]
   (release-serve-lock! state-dir expected-pid nil))
  ([state-dir expected-pid expected-token]
   (locking single-instance-lock-guard
     (when state-dir
       (let [lock-file (io/file state-dir "serve.lock")]
         (when (.exists lock-file)
           (let [info (try (edn/read-string (slurp lock-file)) (catch Exception _ nil))
                 owner-pid (when (map? info) (:pid info))
                 owner-tok (when (map? info) (:token info))
                 pid-ok? (or (nil? expected-pid)
                             (nil? owner-pid)
                             (= (long expected-pid) (long owner-pid)))
                 tok-ok? (or (nil? expected-token)
                             (nil? owner-tok)
                             (= (str expected-token) (str owner-tok)))]
             (when (and pid-ok? tok-ok?)
               (try (.delete lock-file) (catch Exception _ false))))))))))

(defn- bootstrap-load-opts
  "Builds options map for `discovery/load-bootstrap-descriptor!` from CLI `opts`,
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

(defn inspect-lkg-recovery-marker-jvm
  "Verifies `<state-dir>/lkg-recovery.marker` hygiene (`Prism seq 51 L2`): non-symlink regular file,
   strict POSIX `0600` (`rw-------`), and syncable file descriptor + parent directory."
  [state-dir]
  (let [marker-file (io/file state-dir (:marker-filename state-root/lkg-recovery-marker-spec))
        marker-path (.toPath marker-file)
        nofollow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS])]
    (if-not (Files/exists marker-path nofollow)
      {:present? false :marker-mode nil :marker-fsynced? false :marker-file marker-file}
      (let [regular? (Files/isRegularFile marker-path nofollow)
            symlink? (Files/isSymbolicLink marker-path)
            perms (try (Files/getPosixFilePermissions marker-path nofollow)
                       (catch Exception _ nil))
            mode-ok? (and regular?
                          (not symlink?)
                          (= perms #{PosixFilePermission/OWNER_READ PosixFilePermission/OWNER_WRITE}))
            fsync-ok? (try
                        (when mode-ok?
                          (with-open [ch (FileChannel/open marker-path
                                                           (into-array StandardOpenOption
                                                                       [StandardOpenOption/READ StandardOpenOption/WRITE]))]
                            (.force ch true))
                          true)
                        (catch Exception _ false))]
        {:present? true
         :marker-mode (if mode-ok? "0600" (if perms (PosixFilePermissions/toString perms) "non-regular"))
         :marker-fsynced? (boolean fsync-ok?)
         :marker-file marker-file}))))

(defn reconcile-archival-startup!
  "BIP-050 Wave 2 (`W2.5`, `Prism seq 43 L3`): Non-blocking archival startup recovery.
   Scans `:archival-entitlement-receipts` against unlocked `identity` `:archival-keyboxes`,
   enqueueing free refetches or reconciling missing receipts without blocking boot or
   incurring double-charges."
  [state identity opts]
  (tarchive/reconcile-archival-startup state (:archival-keyboxes identity) (or opts {})))

(defn reconcile-boot-mode-b-floors!
  "Reconciles durable `:mode-b-floors` at JVM boot (`W2.3`, `Prism seq 51 L1/L2`):
   - Pre-W2 missing floors seed safely without bricking live upgrades.
   - Flagged rollback writes updated `state.fressian` via `write-atomic-fsync!` STRICTLY BEFORE
     unlinking `lkg-recovery.marker` + parent-dir fsync.
   - Unflagged rollback (`persisted-gen > active-gen`) fails closed loudly without crash-looping."
  [state-file state-dir initial-state active-generation opts]
  (let [lkg-flag? (boolean (:lkg-recovery? opts))
        marker-info (when (and state-dir lkg-flag?) (inspect-lkg-recovery-marker-jvm state-dir))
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
                                              (.exists (io/file (str state-file))))
                                         (not= persisted-floors next-floors))))]
        (when must-save?
          (when-let [f (:on-save-state! opts)] (f state-file))
          (save-light-state! state-file st'))
        (when (and (:consume-marker? chk)
                   marker-info
                   (:present? marker-info))
          (let [^java.io.File mf (:marker-file marker-info)]
            (when-let [f (:on-unlink-marker! opts)] (f mf))
            (Files/deleteIfExists (.toPath mf))
            (when-let [p (.getParent (.toPath mf))]
              (try
                (with-open [dch (FileChannel/open p (into-array StandardOpenOption [StandardOpenOption/READ]))]
                  (.force dch true))
                (catch Exception _ nil)))))
        {:ok? true
         :action (:action chk)
         :state st'
         :effects (:effects chk)}))))

(defn run-serve!
  "Runs the light node in continuous JSONL serve mode reading STDIN (and optional --cmd-file) and writing STDOUT (and optional --events-out).
   Enforces the atomic single-instance serve lock (`BIP-010` / `P-OPS-3`, Rule 5),
   delegating shared startup/reconnect/poll/maintenance/teardown to `bitecho.light-node.runtime` & `bitecho.shell.light-node-shared`."
  [opts]
  (let [state-dir (:state-dir opts)
        out-writer (or (:out-writer opts)
                       (if (:embedded? opts)
                         (PrintWriter. (java.io.StringWriter.) true)
                         (PrintWriter. System/out true)))
        events-out (:events-out opts)
        tr-boot (updater/verify-boot-trusted-root! opts)
        lock-res (when (:ok? tr-boot)
                   (if (:skip-single-instance-lock? opts)
                     {:ok? true :locked-pid (current-jvm-pid)}
                     (acquire-serve-lock! state-dir opts)))]
    (cond
      (not (:ok? tr-boot))
      (let [err-code (or (:error tr-boot) :trusted-root-manifest-unavailable)]
        (swap! jvm-light-runtime-atom update-in [:state-load-diagnostics err-code] (fnil inc 0))
        (emit-json-line! out-writer
                         {"ok" false
                          "event" "diagnose"
                          "reason" (name err-code)
                          "lkg_recovery_action" (name (or (:lkg-recovery-action tr-boot) :fail-closed))
                          "lkg_available" (boolean (:lkg-available? tr-boot))}
                         events-out)
        {:ok? false
         :error err-code
         :lkg-recovery-action (:lkg-recovery-action tr-boot)
         :lkg-available? (boolean (:lkg-available? tr-boot))
         :effects (:effects tr-boot)})

      (not (:ok? lock-res))
      (do
        (emit-json-line! out-writer
                         (light-rt/build-duplicate-serve-error-event lock-res (str (io/file state-dir "serve.lock")))
                         events-out)
        lock-res)

      :else
      (let [my-lock-pid (:locked-pid lock-res)
            my-lock-token (:token lock-res)
            lock-state (:lock-state lock-res)
            _ (when (:reclaimed-stale-lock? lock-res)
                (emit-json-line! out-writer
                                 {"event" "stale-serve-lock-reclaimed" "stale_pid" (:stale-pid lock-res) "pid" my-lock-pid}
                                 events-out))
            state-file (str (io/file state-dir "state.fressian"))
            cmd-file (:cmd-file opts)
            identity (load-or-create-light-identity! state-dir opts)
            bootstrap (discovery/load-bootstrap-descriptor!
                       (:bootstrap opts)
                       (bootstrap-load-opts opts))
            load-diags-atom (atom [])
            loaded-state (load-light-state! state-file
                                            (cond-> {:diagnostics-atom load-diags-atom}
                                              (some? (:min-free-disk-bytes opts)) (assoc :min-free-disk-bytes (:min-free-disk-bytes opts))))
            hyd (light-rt/hydrate-startup-state loaded-state identity bootstrap opts
                                                {:reset-network-state? (boolean (:reset-network-state? opts))})
            _ (when-not (:ok? hyd)
                (emit-json-line! out-writer (:blocked-event hyd) events-out)
                (throw (ex-info "Cross-network subnet switch blocked (pass --reset-network-state to override)"
                                {:error :cross-network-subnet-switch-blocked})))
            _ (doseq [ev (:stdout-events hyd)] (emit-json-line! out-writer ev events-out))
            initial-state0 (apply-jvm-startup-diagnostics! (:state hyd) identity @load-diags-atom)
            _ (binding [*out* *err*] (println (json/write-str (:security-flags-event hyd))))
            active-gen (long (or (:release-generation tr-boot)
                                 (:release-generation state-root/bundled-trusted-root-manifest)
                                 1))
            floor-rec (reconcile-boot-mode-b-floors! state-file state-dir initial-state0 active-gen opts)
            _ (when-not (:ok? floor-rec)
                (let [ferr (or (:error floor-rec) :mode-b-floor-release-generation-mismatch)]
                  (swap! jvm-light-runtime-atom update-in [:state-load-diagnostics ferr] (fnil inc 0))
                  (emit-json-line! out-writer
                                   {"ok" false
                                    "event" "diagnose"
                                    "reason" (name ferr)
                                    "halt_crash_loop" true
                                    "recovery_required" true}
                                   events-out)
                  (throw (ex-info "Mode B release-generation rollback blocked without --lkg-recovery"
                                  {:error ferr :halt-crash-loop? true}))))
            arch-rec (reconcile-archival-startup! (:state floor-rec) identity {})
            initial-state (:state arch-rec)
            _ (when (or (:needs-save? hyd)
                        (not= (:state floor-rec) initial-state))
                (try (save-light-state! state-file initial-state) (catch Exception _ nil)))
            state-atom (atom initial-state)
            _ (when (true? (:enable-peer-devops-admin? opts))
                (swap! state-atom hub-ops/enable-peer-devops-admin-policy))
            _ (when (and (:pending-corrupt-auto-restore? @state-atom) (not= (:connect? opts) false))
                (maybe-auto-restore-corrupt-state!
                 state-atom identity state-file
                 (light-rt/resolve-effective-relay-url opts bootstrap (infer-bootstrap-relay-url bootstrap opts))
                 opts))
            conn-atom (atom (init-conn-state))
            _ (alter-meta! state-atom assoc :conn-atom conn-atom)
            _ (load-transport-floor! conn-atom state-dir nil)
            devops-reply-fn! (fn [cmd-map]
                               (let [skey (or (:privkey-bytes identity) (:key-provider identity))
                                     res-ref (volatile! nil)]
                                 (swap! state-atom
                                        (fn [st]
                                          (let [r (hub-dispatch/handle-command st cmd-map skey)]
                                            (vreset! res-ref r)
                                            (:state r))))
                                 (when-let [r @res-ref]
                                   (let [envs (:net-envelopes r)
                                         conn @conn-atom]
                                     (when (seq envs)
                                       (send-routed-envelopes! envs (:send-fn conn) nil nil state-atom skey))
                                     (when state-file
                                       (try (save-light-state-async! state-file @state-atom)
                                            (catch Exception _ nil)))))))
            event-out (fn [ev]
                        (emit-json-line! out-writer ev events-out)
                        (when (and (true? (:enable-peer-devops-admin? opts))
                                   (map? ev)
                                   (= "peer-rpc-exec-request" (get ev "event"))
                                   (str/starts-with? (str (get ev "op")) "devops/"))
                          (handle-devops-rpc-exec-request! opts devops-reply-fn! ev)))
            serve-cmd-lock (Object.)
            conn-opts-atom (volatile! nil)
            reconnect-fn (fn []
                           (ln-shared/run-serve-reconnect!
                            state-atom conn-atom conn-opts-atom identity bootstrap
                            {:apply-conn-event! apply-conn-event!
                             :connect-validators! (fn [id bs copts on-done] (on-done (connect-validators! id bs copts)))
                             :sync-conn-diagnostics! sync-conn-diagnostics!
                             :build-recovery-envelopes build-reconnect-recovery-envelopes
                             :send-all-envelopes! send-all-envelopes!
                             :send-all-envelopes-async! send-all-envelopes-async!}
                            clojure.core/identity))
            mdns-host (mdns/generate-mdns-hostname)
            lan-ip (detect-lan-ipv4)
            {:keys [tcp-port udp-port]} (resolve-p2p-ingress-ports opts)
            stun-servers (or (stun-proto/parse-stun-server-list (:stun-servers opts))
                             (stun-proto/extract-bootstrap-stun-servers bootstrap))
            default-cands (stun-proto/build-light-node-p2p-candidates
                           {:mdns-host mdns-host :lan-ip lan-ip :udp-port udp-port :tcp-port tcp-port})
            sync-interval-ms (max 1000 (long (or (:sync-interval-ms opts) sync-core/default-sync-interval-ms)))
            sync-atom (atom (sync-core/init-sync-state {:interval-ms sync-interval-ms
                                                        :stall-threshold-ms (or (:stall-threshold-ms opts) sync-core/default-stall-threshold-ms)
                                                        :enabled? (boolean (:auto-sync? opts true))}))
            _ (swap! state-atom assoc
                     :mdns-hostname mdns-host :lan-ip lan-ip :default-p2p-candidates default-cands
                     :runtime-ctx {:runtime :jvm :lock-state lock-state :sync-state @sync-atom})
            mdns-svc (try (mdns/start-mdns-service! {:initial-hosts {mdns-host lan-ip}}) (catch Exception _ nil))
            stop-updater! (when (:auto-update-pointer opts)
                            (updater/start-jvm-auto-updater!
                             (cond-> {:node-id (or (:peer-id identity) "jvm-light-node")
                                      :pointer-url (:auto-update-pointer opts)
                                      :poll-interval-ms (:auto-update-interval-ms opts)
                                      :pinned-version (:pin-version opts)
                                      :force-http? (boolean (:auto-update-force-http? opts))
                                      :prefer-manifest-first? true
                                      :mesh-connected-fn (fn [] (fn? (:send-fn @conn-atom)))
                                      :mesh-chunk-fetch-fn (fn [cid eff] (fetch-mesh-chunks-jvm! conn-atom identity cid eff))
                                      :state-dir state-dir
                                      :current-epoch-fn (fn [] (:finalized-epoch @state-atom))
                                      :on-event event-out
                                      :stop-node-fn! (fn [] (try (save-light-state! state-file @state-atom) (catch Exception _ nil)))}
                               (contains? opts :trusted-deploy-authorities)
                               (assoc :trusted-deploy-authorities (:trusted-deploy-authorities opts))
                               (some? (:deploy-crl-url opts))
                               (assoc :crl-url (:deploy-crl-url opts))
                               (some? (:require-pqc-identity? opts))
                               (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
                               (some? (:enforce-deploy-quorum? opts))
                               (assoc :enforce-deploy-quorum? (boolean (:enforce-deploy-quorum? opts)))
                               (some? (:deploy-channel opts))
                               (assoc :deploy-channel (:deploy-channel opts))
                               (some? (:deploy-grace-until-epoch opts))
                               (assoc :deploy-grace-until-epoch (:deploy-grace-until-epoch opts))
                               (some? (:max-config-seq-floor-jump opts))
                               (assoc :max-config-seq-floor-jump (:max-config-seq-floor-jump opts))
                               (seq (:revoked-deploy-authorities opts))
                               (assoc :revoked-deploy-authorities (set (:revoked-deploy-authorities opts)))
                               (some? (:min-config-seq-floor opts))
                               (assoc :min-config-seq-floor (:min-config-seq-floor opts)))))
            _ (when stop-updater! (.addShutdownHook (Runtime/getRuntime) (Thread. ^Runnable stop-updater!)))
            mdns-atom (or mdns-svc (atom (mdns/init-mdns-table)))
            p2p-peers-atom (atom {})
            ingress-peers-atom (atom {})
            peer-ice-pwds (atom {:order []})
            cas-retry-atom (atom (state-root/init-cas-retry-window))
            state-root-atom (atom (ln-shared/init-light-state-root (:pubkey-hex identity) :jvm-light-node peer-ice-pwds))
            conn-opts (assoc opts
                             :state-atom state-atom :state-root-atom state-root-atom :cas-retry-atom cas-retry-atom
                             :conn-atom conn-atom :sync-atom sync-atom :event-out event-out :reconnect-fn reconnect-fn
                             :state-file state-file :ingress-peers-atom ingress-peers-atom :p2p-peers-atom p2p-peers-atom
                             :peer-ice-pwds peer-ice-pwds :mdns-atom mdns-atom :mdns-svc mdns-svc
                             :cmd-lock serve-cmd-lock :async-reconnect? true)
            _ (vreset! conn-opts-atom conn-opts)
            ingress-listener (start-ingress-tcp-listener! identity conn-opts)
            conn-res (reconnect-fn)
            daemon-running? (atom true)
            ctx {:state-atom state-atom :conn-atom conn-atom :out-writer out-writer :events-out events-out
                 :state-file state-file :identity identity :bootstrap bootstrap :ingress-peers-atom ingress-peers-atom
                 :p2p-peers-atom p2p-peers-atom :mdns-atom mdns-atom :conn-opts conn-opts
                 :cmd-lock serve-cmd-lock :serve-cmd-lock serve-cmd-lock :daemon-running? daemon-running?}
            start-daemon-thread! (fn [tname f]
                                   (doto (Thread. ^Runnable f) (.setDaemon true) (.setName tname) (.start)))
            _ (when (and (pos? udp-port) (seq stun-servers))
                (start-daemon-thread!
                 "bitecho-light-node-stun-probe"
                 (fn []
                   (probe-stun-srflx!
                    stun-servers {:state-atom state-atom :timeout-ms 1500}
                    (fn [res]
                      (when (:ok? res)
                        (let [srflx-ip (:ip res)
                              srflx-port (or (:port res) udp-port)]
                          (swap! state-atom assoc
                                 :srflx-address (str srflx-ip ":" srflx-port)
                                 :default-p2p-candidates (stun-proto/build-light-node-p2p-candidates
                                                          {:mdns-host mdns-host :lan-ip lan-ip :udp-port udp-port
                                                           :srflx-ip srflx-ip :srflx-port srflx-port :tcp-port tcp-port})))))))))
            _ (when (boolean (:auto-sync? opts true))
                (start-daemon-thread!
                 "bitecho-light-node-auto-sync"
                 (fn []
                   (while @daemon-running?
                     (run-auto-sync-tick! state-atom bootstrap identity state-file conn-opts)
                     (try (Thread/sleep sync-interval-ms) (catch InterruptedException _ (reset! daemon-running? false)))))))
            ring-peers (p2p-ring/normalize-ring-peers (:p2p-ring-peers opts) (:pubkey-hex identity))
            _ (swap! state-atom update :runtime-ctx merge
                     {:p2p-ring-peers ring-peers
                      :kem-keys-present? (boolean (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys seq)
                                                      (seq (:kem-member-keys identity))))})
            _ (when (seq ring-peers)
                (start-daemon-thread!
                 "bitecho-light-node-p2p-ring"
                 (fn []
                   (while @daemon-running?
                     (try (Thread/sleep p2p-ring/default-ring-backoff-base-ms)
                          (catch InterruptedException _ (reset! daemon-running? false)))
                     (when @daemon-running?
                       (try
                         (let [st @state-atom
                               now-ms (System/currentTimeMillis)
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
                                   (locking serve-cmd-lock
                                     (binding [*out* *err*]
                                       (handle-serve-line!
                                        (json/write-str {"cmd" "p2p-offer"
                                                         "session_id" (:session-id act)
                                                         "candidates" (vec cands)})
                                        ctx))))))))
                         (catch Exception _
                           (swap! state-atom core-infra/bump-diagnostic-counter :p2p-ring-tick-error))))))))
            _ (when (and cmd-file (not (str/blank? (str cmd-file))))
                (let [cf (io/file cmd-file)
                      _ (when-let [p (.getParentFile cf)] (.mkdirs p))
                      _ (when-not (.exists cf) (spit cf ""))
                      start-offset (.length cf)]
                  (start-daemon-thread!
                   "bitecho-light-node-cmd-file"
                   (fn []
                     (loop [offset start-offset]
                       (when @daemon-running?
                         (let [{:keys [lines next-offset]} (try (read-new-cmd-file-lines! cmd-file offset)
                                                                (catch Exception _ {:lines [] :next-offset offset}))]
                           (doseq [line lines]
                             (locking serve-cmd-lock (binding [*out* *err*] (handle-serve-line! line ctx))))
                           (try (Thread/sleep 50) (catch InterruptedException _ (reset! daemon-running? false)))
                           (recur next-offset))))))))
            effective-relay-url (when-not (:no-poll? opts)
                                  (light-rt/resolve-effective-relay-url opts bootstrap nil))
            _ (when effective-relay-url
                (start-daemon-thread!
                 "bitecho-light-node-relay-poll"
                 (fn []
                   (loop [since-mseq (long (or (:relay-since-seq @state-atom) 0))
                          since-bseq (long (or (:relay-since-broadcast-seq @state-atom) 0))]
                     (when @daemon-running?
                       (let [subnets (or (:subnets opts) (vec (sort (hub-dispatch/effective-subscribed-subnets @state-atom))))
                             poll-ep (synced-epoch-from-state state-atom)
                             poll-res (try (poll-relay-envelopes! effective-relay-url (:pubkey-hex identity) (:privkey-bytes identity)
                                                                  (cond-> {:since-seq since-mseq :since-broadcast-seq since-bseq :wait-ms 5000 :state-atom state-atom}
                                                                    poll-ep (assoc :poll-epoch poll-ep)
                                                                    subnets (assoc :subnets subnets)))
                                           (catch Exception _ nil))
                             {:keys [new-mseq new-bseq had-items?]}
                             (ln-shared/ingest-relay-poll-batch!
                              poll-res since-mseq since-bseq state-atom state-file identity
                              p2p-peers-atom ingress-peers-atom mdns-atom conn-res effective-relay-url
                              {:hex->bytes basalt/hex->bytes
                               :execute-cache-effects! (fn [sf effs sa] (execute-cache-effects! (.getParent (io/file sf)) effs sa))
                               :fetch-keybox-bundle! fetch-keybox-bundle-jvm!
                               :save-state-async! save-light-state-async!
                               :event-out event-out
                               :dial-p2p-peer! dial-p2p-peer!
                               :send-routed-envelopes! send-routed-envelopes!
                               :submit-relay! (fn [rurl env] (submit-relay-envelope! rurl env {:timeout-ms 5000}))})]
                         (when had-items?
                           (try (ack-relay-envelopes! effective-relay-url (:pubkey-hex identity) (:privkey-bytes identity)
                                                      new-mseq
                                                      (cond-> {:ack-broadcast-seq new-bseq :state-atom state-atom}
                                                        (synced-epoch-from-state state-atom) (assoc :poll-epoch (synced-epoch-from-state state-atom))))
                                (catch Exception _ nil)))
                         (recur new-mseq new-bseq)))))))
            ctrl-svc (try (start-control-server! state-dir ctx conn-opts)
                          (catch Exception e
                            (binding [*out* *err*] (println (str "ERROR: Could not start control server: " (.getMessage e))))
                            (swap! state-atom update-in [:diagnostics :control-server-fatal] (fnil inc 0))
                            nil))
            _ (when (and effective-relay-url
                         (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys)
                             (:kem-member-keys identity)))
                (future
                  (try
                    (let [plan-atom (volatile! nil)]
                      (swap! state-atom
                             (fn [st]
                               (let [p (hub-msg/plan-keybox-boot-hydration st {:now-ms (System/currentTimeMillis)})]
                                 (vreset! plan-atom p)
                                 (:state p))))
                      (doseq [eff (:effects @plan-atom)]
                        (when (= :http/fetch-keybox-bundle (:effect eff))
                          (try (fetch-keybox-bundle-jvm! eff identity state-atom state-file event-out effective-relay-url)
                               (catch Exception _ nil)))))
                    (catch Exception _ nil))))
            cleanup! (fn []
                       (save-transport-floor! conn-atom state-dir)
                       (ln-shared/cleanup-serve-resources!
                        {:daemon-running? daemon-running?
                         :release-lock! #(release-serve-lock! state-dir my-lock-pid my-lock-token)
                         :p2p-peers-atom p2p-peers-atom :ingress-peers-atom ingress-peers-atom
                         :peer-ice-pwds peer-ice-pwds :conn-atom conn-atom :conn-opts conn-opts
                         :apply-conn-event! apply-conn-event! :ctrl-svc ctrl-svc
                         :stop-mdns! (when mdns-svc #(mdns/stop-mdns-service! mdns-svc))
                         :ingress-listener ingress-listener}))
            _ (.addShutdownHook (Runtime/getRuntime) (Thread. ^Runnable (fn []
                                                                          (release-serve-lock! state-dir my-lock-pid my-lock-token)
                                                                          (when ctrl-svc (try ((:stop! ctrl-svc)) (catch Exception _ nil))))))
            _ (start-daemon-thread!
               "bitecho-light-node-maintenance"
               (fn []
                 (while @daemon-running?
                   (ln-shared/run-serve-maintenance-tick!
                    state-atom conn-atom p2p-peers-atom ingress-peers-atom identity state-file opts
                    {:save-state-async! save-light-state-async!
                     :send-routed-envelopes! send-routed-envelopes!
                     :emit! event-out
                     :dispatch-cmd! (fn [cmd] (locking serve-cmd-lock (handle-serve-line! cmd ctx)))})
                   (try (Thread/sleep 5000) (catch InterruptedException _ (reset! daemon-running? false))))))]
        (emit-json-line! out-writer (light-rt/build-serve-ready-event conn-res opts) events-out)
        (if (:embedded? opts)
          {:state-atom state-atom :state-root-atom state-root-atom :cas-retry-atom cas-retry-atom
           :conn-atom conn-atom :control-server ctrl-svc :port (:port ctrl-svc) :token (:token ctrl-svc)
           :daemon-running? daemon-running? :stop! cleanup!}
          (try
            (binding [*out* *err*]
              (let [reader (BufferedReader. (InputStreamReader. System/in "UTF-8"))]
                (loop []
                  (if-let [line (.readLine reader)]
                    (do (when-not (str/blank? line) (locking serve-cmd-lock (handle-serve-line! line ctx)))
                        (recur))
                    (when (light-args/keep-alive-on-stdin-eof? opts)
                      (while @daemon-running?
                        (try (Thread/sleep 1000) (catch InterruptedException _ (reset! daemon-running? false)))))))))
            (finally (cleanup!))))))))

(defn- pid-alive? [pid]
  (try
    (when-let [p (ProcessHandle/of (long pid))]
      (.isPresent p))
    (catch Exception _ false)))

(defn- try-delegate-one-shot-to-daemon!
  "If <state-dir>/control.json exists and the daemon's /ctl socket is reachable,
   delegates the one-shot command map to the running serve daemon (Rule 4).
   If unreachable and the daemon process is alive, fails closed with daemon-control-unreachable (F-D25-1)."
  [state-dir cmd-map opts]
  (let [ctrl-file (when state-dir (io/file state-dir "control.json"))]
    (when (and ctrl-file (.exists ctrl-file) (map? cmd-map) (contains? cmd-map "cmd"))
      (try
        (let [info (json/read-str (slurp ctrl-file))
              pid (or (get info "pid") (:pid info))
              port (or (:control-port opts) (get info "port") (:port info))
              token (or (get info "token") (:token info))
              eff-cmd (if (and (not (contains? cmd-map "sync"))
                               (not (contains? cmd-map :sync))
                               (or (true? (:sync? opts))
                                   (and (:auto-sync? opts) (contains? #{"account" "escrows"} (get cmd-map "cmd")))))
                        (assoc cmd-map "sync" true)
                        cmd-map)
              timeout-ms (or (:timeout-ms opts)
                             (if (contains? #{"put" "artifact-put"} (get cmd-map "cmd")) 60000 15000))]
          (if (and port token)
            (let [res (try (post-control-request! port token eff-cmd timeout-ms) (catch Exception _ nil))]
              (cond
                res res
                (and pid (pid-alive? pid))
                {"ok" false
                 "error" "daemon-control-unreachable"
                 "pid" pid
                 "port" port
                 "status" "rejected"}
                :else nil))
            (when (and pid (pid-alive? pid))
              {"ok" false
               "error" "daemon-control-unreachable"
               "pid" pid
               "port" port
               "status" "rejected"})))
        (catch Exception _ nil)))))

(defn poll-and-ingest-relay-once!
  "Polls the relay once, ingests incoming messages/broadcasts, saves state, and acks."
  [relay-url identity state-atom state-file opts]
  (ln-shared/poll-and-ingest-relay-once!
   relay-url identity state-atom state-file opts
   {:poll-relay! (fn [u pk sk popts on-res]
                   (on-res (try (poll-relay-envelopes! u pk sk popts) (catch Exception _ nil))))
    :hex->bytes basalt/hex->bytes
    :execute-cache-effects! (fn [sf effs sa] (execute-cache-effects! (.getParent (io/file sf)) effs sa))
    :fetch-keybox-bundle! fetch-keybox-bundle-jvm!
    :dial-p2p-peer! dial-p2p-peer!
    :save-state-async! save-light-state-async!
    :ack-relay! ack-relay-envelopes!}
   clojure.core/identity))

(defn- build-light-node-io
  "Builds shared JVM IO adapter map used across `run-one-shot!`, `run-mcp!`, and `run-mcp-http!`."
  [opts {:keys [out-writer load-diags-atom]}]
  (let [writer (or out-writer (PrintWriter. System/out true))
        submit-envs! (fn [rurl envs cb]
                       (loop [rem envs]
                         (if (empty? rem)
                           (cb {:ok? true})
                           (let [res (try (submit-relay-envelope! rurl (first rem) {:timeout-ms 5000})
                                          (catch Exception e {:ok false :error (or (ex-message e) "relay-send-failed")}))
                                 ok? (and (map? res)
                                          (or (true? (:ok res)) (true? (get res "ok"))))]
                             (if ok?
                               (recur (rest rem))
                               (cb {:ok? false
                                    :error (or (:error res) (get res "error") "relay-send-failed")}))))))
        active-ctx-atom (atom {:id nil :state-atom nil})]
    {:emit! (fn [p] (emit-json-line! writer p (:events-out opts)))
     :emit-stderr! (fn [p] (binding [*out* *err*] (println (json/write-str p))))
     :on-diagnose! (fn [d] (binding [*out* *err*] (println (json/write-str d))))
     :finish-exit! (fn [resp _code] resp)
     :try-delegate! (fn [sd rcm o on-done] (on-done (try-delegate-one-shot-to-daemon! sd rcm o)))
     :try-delegate-to-daemon! (fn [sd cm o cb] (cb (try-delegate-one-shot-to-daemon! sd cm o)))
     :state-file-path (fn [sd] (str (io/file sd "state.fressian")))
     :load-identity! (fn [sd o]
                       (let [id (load-or-create-light-identity! sd o)]
                         (swap! active-ctx-atom assoc :id id)
                         id))
     :load-bootstrap! (fn [bpath on-done]
                        (try
                          (on-done {:ok? true
                                    :descriptor (discovery/load-bootstrap-descriptor!
                                                 bpath
                                                 (bootstrap-load-opts opts))})
                          (catch Exception e
                            (if (true? (:require-pqc-identity? opts))
                              (on-done {:ok? false
                                        :error (or (:error (ex-data e)) (ex-message e) :bootstrap-verification-failed)})
                              (throw e)))))
     :load-state! (fn [sf o]
                    (load-light-state! sf (cond-> (if load-diags-atom {:diagnostics-atom load-diags-atom} {})
                                            (some? (:min-free-disk-bytes o)) (assoc :min-free-disk-bytes (:min-free-disk-bytes o)))))
     :on-subnet-blocked! (fn [_]
                           (throw (ex-info "Cross-network subnet switch blocked (pass --reset-network-state to override)"
                                           {:error :cross-network-subnet-switch-blocked})))
     :apply-startup-diagnostics! (fn [st id]
                                   (when id (swap! active-ctx-atom assoc :id id))
                                   (apply-jvm-startup-diagnostics! st id (if load-diags-atom @load-diags-atom [])))
     :save-state! save-light-state!
     :save-state-async! save-light-state-async!
     :send-http-rpc! jvm-http-rpc-sender!
     :make-state-atom (fn [s]
                        (let [a (atom s)]
                          (swap! active-ctx-atom assoc :state-atom a)
                          a))
     :resolve-relay-url (fn [o bs]
                          (light-rt/resolve-effective-relay-url
                           o bs (or (resolve-relay-url nil #(System/getenv %))
                                    (infer-bootstrap-relay-url bs o))))
     :enrich-artifact-cmd-map (fn
                                ([verb m] (enrich-artifact-cmd-map verb m))
                                ([verb m rurl]
                                 (let [eff-v (ln-shared/effective-artifact-domain-verb verb m)
                                       art-io (if (= eff-v "artifact-put")
                                                (dissoc jvm-artifact-io :fetch-relay-pointer-seq)
                                                (assoc jvm-artifact-io
                                                       :fetch-relay-pointer-seq
                                                       (fn [r p & [s]]
                                                         (let [{:keys [id state-atom]} @active-ctx-atom]
                                                           (fetch-relay-pointer-seq r p s {:state-atom state-atom
                                                                                           :identity id})))))]
                                   (ln-shared/enrich-artifact-cmd-map verb m rurl art-io))))
     :fetch-remote-pointer-seq! (fn [rurl sub-id ptr-path cb]
                                  (let [{:keys [id state-atom]} @active-ctx-atom]
                                    (cb (fetch-relay-pointer-seq-result rurl ptr-path sub-id {:state-atom state-atom
                                                                                              :identity id}))))
     :fetch-directory-descriptor! (fn [dom nick o on-done] (on-done (fetch-directory-descriptor! dom nick o)))
     :sync-account! (fn [sa bs pk sk sopts on-done] (on-done (maybe-sync-account-state! sa bs pk sk sopts)))
     :poll-relay-once! (fn [rurl id sa sf o on-done] (on-done (poll-and-ingest-relay-once! rurl id sa sf o)))
     :handle-stage-c-verb! (fn [v m sa id _sf rurl o on-done]
                             (binding [*out* *err*] (on-done (handle-jvm-stage-c-verb! v m sa id rurl o))))
     :handle-faucet-claim! (fn [m sa id on-done]
                             (binding [*out* *err*] (on-done (handle-jvm-faucet-claim! m sa id))))
     :handle-statusz! (fn [m sa id rurl o on-done]
                        (binding [*out* *err*] (on-done (handle-jvm-statusz! m sa id rurl o))))
     :handle-artifact-put-chunked! (fn [m sa id rurl on-done]
                                     (binding [*out* *err*] (on-done (handle-jvm-artifact-put-chunked! m sa id rurl))))
     :handle-artifact-get-chunked! (fn [m sa id rurl on-done]
                                     (binding [*out* *err*] (on-done (handle-jvm-artifact-get-chunked! m sa id rurl))))
     :handle-vcs! (fn [m sa id sf rurl on-done]
                    (binding [*out* *err*] (on-done (handle-jvm-vcs! m sa id sf rurl))))
     :hydrate-state-for-read! (fn [sf sa verb m urls on-done]
                                (on-done (maybe-hydrate-state-for-read!
                                          (or (.getParent (io/file sf)) ".") sa verb m urls
                                          (select-keys (:id @active-ctx-atom) [:pubkey-hex :privkey-bytes]))))
     :hydrate-pointer-readthrough! (fn [sa verb m urls on-done]
                                     (on-done (hydrate-pointer-readthrough! sa verb m urls {:identity (:id @active-ctx-atom)})))
     :post-artifact! (fn [rurl verb intent on-done] (on-done (post-artifact-to-relay! rurl verb intent)))
     :post-artifact-fire-and-forget! post-artifact-to-relay!
     :execute-cache-effects! (fn [sf effs sa] (execute-cache-effects! (or (.getParent (io/file sf)) ".") effs sa))
     :maybe-write-artifact-out-file! maybe-write-artifact-out-file!
     :execute-planned-effects! (fn [sa verb m res rurl on-done]
                                 (on-done (execute-planned-effects! sa verb m res rurl)))
     :connect-validators! (fn [id bs o on-done] (binding [*out* *err*] (on-done (connect-validators! id bs o))))
     :send-and-close! (fn [conn-res envs on-done]
                        (let [sent? (send-all-envelopes! (:send-fn conn-res) envs)]
                          (when-let [n (:node conn-res)] (try (api/close! n) (catch Exception _ nil)))
                          (on-done sent?)))
     :submit-relay-envelopes-async! submit-envs!
     :delay! (fn [ms f] (Thread/sleep (long ms)) (f))}))

(defn run-one-shot!
  "Executes a single one-shot light-node command and outputs JSON response,
   delegating shared orchestration to `bitecho.shell.light-node-shared/run-one-shot!`."
  [opts]
  (let [out-writer (PrintWriter. System/out true)
        load-diags-atom (atom [])]
    (ln-shared/run-one-shot!
     opts
     (build-light-node-io opts {:out-writer out-writer :load-diags-atom load-diags-atom}))))

(defn- check-daemon-status
  "Checks if a daemon is running and responsive via control.json. Returns parsed status map or nil."
  [state-dir]
  (let [ctrl-file (io/file state-dir "control.json")]
    (when (.exists ctrl-file)
      (try
        (let [info (json/read-str (slurp ctrl-file))
              port (get info "port")
              token (get info "token")
              pid (get info "pid")]
          (when (and port token)
            (let [client (default-http11-client)
                  req (-> (HttpRequest/newBuilder)
                          (.uri (URI/create (str "http://127.0.0.1:" port "/ctl")))
                          (.header "Authorization" (str "Bearer " token))
                          (.header "Content-Type" "application/json")
                          (.timeout (Duration/ofMillis 2000))
                          (.POST (HttpRequest$BodyPublishers/ofString (json/write-str {"cmd" "get"}) StandardCharsets/UTF_8))
                          (.build))
                  resp (.send client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
              (when (= 200 (.statusCode resp))
                (let [st (try (json/read-str (.body resp)) (catch Exception _ nil))]
                  (when (and (map? st) (get st "ok"))
                    (assoc st "running" true "pid" pid "control_port" port)))))))
        (catch Exception _ nil)))))

(defn run-daemon!
  "Zero-glue process supervisor managing the light-node serve daemon,
   delegating shared orchestration to `ln-shared/run-daemon!`."
  [opts]
  (let [out-writer (PrintWriter. System/out true)
        tr-boot (updater/verify-boot-trusted-root! opts)]
    (if-not (:ok? tr-boot)
      (let [err-code (or (:error tr-boot) :trusted-root-manifest-unavailable)
            res {:ok? false
                 :error err-code
                 :lkg-recovery-action (:lkg-recovery-action tr-boot)
                 :lkg-available? (boolean (:lkg-available? tr-boot))
                 :effects (:effects tr-boot)}]
        (swap! jvm-light-runtime-atom update-in [:state-load-diagnostics err-code] (fnil inc 0))
        (emit-json-line! out-writer
                         {"ok" false
                          "event" "diagnose"
                          "reason" (name err-code)
                          "lkg_recovery_action" (name (or (:lkg-recovery-action tr-boot) :fail-closed))
                          "lkg_available" (boolean (:lkg-available? tr-boot))})
        res)
      (ln-shared/run-daemon!
       opts
       {:ensure-dir! (fn [sd] (let [d (io/file sd)] (when-not (.exists d) (.mkdirs d))))
        :emit! (fn [m] (emit-json-line! out-writer m))
        :check-status! (fn [sd on-st] (on-st (check-daemon-status sd)))
        :read-daemon-pid (fn [sd]
                           (let [pf (io/file sd "daemon.pid") cf (io/file sd "control.json")]
                             (or (when (.exists pf) (try (Long/parseLong (str/trim (slurp pf))) (catch Exception _ nil)))
                                 (when (.exists cf) (try (get (json/read-str (slurp cf)) "pid") (catch Exception _ nil))))))
        :kill-pid-and-clean! (fn [sd pid on-done]
                               (try
                                 (let [ph-opt (ProcessHandle/of (long pid))]
                                   (when (.isPresent ph-opt)
                                     (let [ph (.get ph-opt)]
                                       (.destroy ph)
                                       (try (.get (.onExit ph) 3 TimeUnit/SECONDS)
                                            (catch Exception _ (.destroyForcibly ph))))))
                                 (catch Exception _ nil))
                               (doseq [f [(io/file sd "daemon.pid") (io/file sd "control.json")]]
                                 (when (.exists f) (try (.delete f) (catch Exception _ nil))))
                               (on-done))
        :spawn-serve! (fn [sd serve-args]
                        (let [pf (io/file sd "daemon.pid")
                              lf (io/file sd "daemon.log")
                              cmd (into [(str (System/getProperty "java.home") "/bin/java")
                                         "--enable-native-access=ALL-UNNAMED"
                                         "--add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED"
                                         "--add-exports=java.base/sun.security.x509=ALL-UNNAMED"
                                         "-cp" (System/getProperty "java.class.path")
                                         "clojure.main" "-m" "bitecho.main" "light-node"]
                                        serve-args)
                              proc (.start (doto (ProcessBuilder. (into-array String cmd))
                                             (.redirectErrorStream true)
                                             (.redirectOutput (ProcessBuilder$Redirect/appendTo lf))))
                              pid (.pid proc)]
                          (spit pf (str pid "\n"))
                          {:pid pid :alive? #(.isAlive proc) :exit-code-fn #(.exitValue proc)
                           :log-tail-fn #(try (slurp lf) (catch Exception _ ""))}))
        :delay! (fn [ms f] (Thread/sleep (long ms)) (f))}
       clojure.core/identity))))

(defn- init-jvm-mcp-context
  "Initializes shared identity, bootstrap, state-atom, relay URL, and IO adapters for JVM MCP modes."
  [opts]
  (let [state-dir (:state-dir opts)
        state-file (str (io/file state-dir "state.fressian"))
        identity (load-or-create-light-identity! state-dir)
        bootstrap (try (discovery/load-bootstrap-descriptor!
                        (:bootstrap opts)
                        (bootstrap-load-opts opts))
                       (catch Exception e
                         (when (true? (:require-pqc-identity? opts))
                           (throw e))
                         nil))
        loaded-state (load-light-state! state-file (cond-> {} (some? (:min-free-disk-bytes opts)) (assoc :min-free-disk-bytes (:min-free-disk-bytes opts))))
        hyd (light-rt/hydrate-startup-state loaded-state identity bootstrap opts)
        base-state (apply-jvm-startup-diagnostics!
                    (or (:state hyd)
                        loaded-state
                        (hub-pers/init-light-state identity (cond-> {:bootstrap bootstrap}
                                                              (:subnet-id opts) (assoc :subnet-id (:subnet-id opts))
                                                              (:principal-id opts) (assoc :principal-id (:principal-id opts))
                                                              (:sig-alg opts) (assoc :sig-alg (:sig-alg opts))
                                                              (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
                                                              (contains? opts :require-pqc?) (assoc :require-pqc? (boolean (:require-pqc? opts))))))
                    identity [])
        state-atom (atom base-state)
        io-map (build-light-node-io opts {:load-diags-atom (atom [])})
        effective-relay-url ((:resolve-relay-url io-map) opts bootstrap)]
    {:state-dir state-dir
     :identity identity
     :state-atom state-atom
     :bootstrap bootstrap
     :effective-relay-url effective-relay-url
     :io io-map}))

(defn- read-bounded-http-body
  "Reads UTF-8 HTTP request body up to `max-bytes`. Returns `{:ok? true :body str}` or `{:ok? false :bytes n}`."
  [^java.io.InputStream is max-bytes]
  (let [buf (byte-array 8192)
        baos (java.io.ByteArrayOutputStream.)]
    (loop [total 0]
      (let [n (.read is buf)]
        (cond
          (neg? n)
          {:ok? true :body (String. (.toByteArray baos) StandardCharsets/UTF_8)}

          (> (+ total n) max-bytes)
          {:ok? false :bytes (+ total n)}

          :else
          (do
            (.write baos buf 0 n)
            (recur (+ total n))))))))

(defn run-mcp-http!
  "Runs the standalone localhost Streamable HTTP Bitecho MCP JSON-RPC 2.0 server
   (`--mcp-port <port>`). Strictly loopback-only with Origin DNS-rebinding guard and 1 MiB ceiling."
  [opts]
  (let [bind-res (mcp/validate-mcp-http-bind (:mcp-host opts) (:mcp-port opts))]
    (if-not (:ok? bind-res)
      (do
        (binding [*out* *err*]
          (println (json/write-str {"event" "diagnose"
                                    "reason" (name (:error bind-res))
                                    "effects" (:effects bind-res)})))
        {:ok? false :error (:error bind-res)})
      (let [{:keys [host port]} bind-res
            ctx (binding [*out* *err*] (init-jvm-mcp-context opts))
            {:keys [state-dir identity state-atom bootstrap effective-relay-url io]} ctx
            server (HttpServer/create (InetSocketAddress. ^String host (int port)) 0)
            actual-port (.getPort (.getAddress server))
            executor (Executors/newSingleThreadExecutor
                      (reify ThreadFactory
                        (newThread [_ r]
                          (doto (Thread. ^Runnable r)
                            (.setName "bitecho-mcp-http")
                            (.setDaemon true)))))
            send-json! (fn [^com.sun.net.httpserver.HttpExchange exchange status payload origin]
                         (let [resp-headers (.getResponseHeaders exchange)]
                           (.set resp-headers "Content-Type" "application/json; charset=utf-8")
                           (.set resp-headers "Cache-Control" "no-store")
                           (when (and (string? origin) (not (str/blank? origin)))
                             (.set resp-headers "Access-Control-Allow-Origin" origin)
                             (.set resp-headers "Access-Control-Allow-Methods" "POST, GET, OPTIONS")
                             (.set resp-headers "Access-Control-Allow-Headers" "Content-Type, Accept, Mcp-Session-Id"))
                           (if (some? payload)
                             (let [bytes (.getBytes (json/write-str payload) StandardCharsets/UTF_8)]
                               (.sendResponseHeaders exchange (int status) (alength bytes))
                               (with-open [os (.getResponseBody exchange)]
                                 (.write os bytes)))
                             (.sendResponseHeaders exchange (int status) -1))))
            exec-cmd-async! (fn [cmd-map on-cmd-resp]
                              (binding [*out* *err*]
                                (ln-shared/execute-mcp-command-async!
                                 state-dir state-atom identity bootstrap effective-relay-url
                                 cmd-map opts io on-cmd-resp)))
            handler (reify HttpHandler
                      (handle [_ exchange]
                        (try
                          (let [req-headers (.getRequestHeaders exchange)
                                method (str (or (.getRequestMethod exchange) ""))
                                uri (.getRequestURI exchange)
                                url-path (str (or (.getRawPath uri) (.getPath uri) ""))
                                origin (.getFirst req-headers "Origin")
                                cl-raw (.getFirst req-headers "Content-Length")
                                cl-num (mcp/parse-mcp-content-length cl-raw)
                                pre (mcp/validate-mcp-http-request
                                     {:method method :path url-path :origin origin :body-bytes cl-num})]
                            (if-not (:ok? pre)
                              (do
                                (when (seq (:effects pre))
                                  (binding [*out* *err*]
                                    (println (json/write-str {"event" "diagnose"
                                                              "reason" (name (:error pre))
                                                              "status" (:status pre)}))))
                                (send-json! exchange (:status pre) {"ok" false "error" (name (:error pre))} nil))
                              (case (:route pre)
                                :healthz
                                (send-json! exchange 200
                                            {"ok" true
                                             "mode" "mcp-http"
                                             "host" host
                                             "port" actual-port
                                             "pubkey" (:pubkey-hex identity)
                                             "subnet_id" (:subnet-id @state-atom)}
                                            origin)

                                :cors-preflight
                                (let [resp-headers (.getResponseHeaders exchange)]
                                  (.set resp-headers "Access-Control-Allow-Origin" (or origin "*"))
                                  (.set resp-headers "Access-Control-Allow-Methods" "POST, GET, OPTIONS")
                                  (.set resp-headers "Access-Control-Allow-Headers" "Content-Type, Accept, Mcp-Session-Id")
                                  (.sendResponseHeaders exchange 204 -1))

                                :mcp-rpc
                                (let [body-res (with-open [is (.getRequestBody exchange)]
                                                 (read-bounded-http-body is mcp/max-mcp-http-body-bytes))]
                                  (if-not (:ok? body-res)
                                    (do
                                      (binding [*out* *err*]
                                        (println (json/write-str {"event" "diagnose"
                                                                  "reason" "mcp-http-body-too-large"
                                                                  "bytes" (:bytes body-res)})))
                                      (send-json! exchange 413 {"ok" false "error" "mcp-http-body-too-large"} origin))
                                    (let [p (promise)]
                                      (mcp/handle-mcp-http-jsonrpc-body-async
                                       (:body body-res)
                                       #(try (json/read-str %) (catch Exception _ nil))
                                       exec-cmd-async!
                                       json/write-str
                                       #(deliver p %))
                                      (let [{:keys [status body]} @p]
                                        (send-json! exchange status body origin))))))))
                          (catch Exception e
                            (binding [*out* *err*]
                              (println (json/write-str {"event" "diagnose"
                                                        "reason" "mcp-http-handler-error"
                                                        "error" (or (.getMessage e) "internal-error")})))
                            (try
                              (send-json! exchange 500 {"ok" false "error" "internal-error"} nil)
                              (catch Exception _ nil))))))
            snip (mcp/build-claude-mcp-config-snippet {:host host :port actual-port :state-dir state-dir})]
        (.createContext server "/" handler)
        (.setExecutor server executor)
        (.start server)
        (binding [*out* *err*]
          (println (json/write-str {"event" "mcp-http-ready"
                                    "ok" true
                                    "url" (:url snip)
                                    "healthz" (str "http://" (if (= host "::1") "[::1]" host) ":" actual-port "/healthz")
                                    "host" host
                                    "port" actual-port
                                    "pubkey" (:pubkey-hex identity)
                                    "claude_http_config" (:http-config snip)})))
        (let [stop-fn (fn []
                        (.stop server 0)
                        (.shutdownNow executor))]
          (if (:non-blocking? opts)
            {:ok? true
             :host host
             :port actual-port
             :url (:url snip)
             :server server
             :stop! stop-fn}
            (do
              @(or (:stop-promise opts) (promise))
              (stop-fn)
              {:ok? true :host host :port actual-port})))))))

(defn run-mcp!
  "Runs the Bitecho MCP JSON-RPC 2.0 server over stdio (`--mcp` / `mcp` mode),
   or delegates to `run-mcp-http!` when `--mcp-port` is provided."
  [opts]
  (if (some? (:mcp-port opts))
    (run-mcp-http! opts)
    (let [out-writer (or (:out-writer opts) (PrintWriter. System/out true))
          in-reader (or (:in-reader opts) (BufferedReader. (InputStreamReader. System/in StandardCharsets/UTF_8)))]
      (binding [*out* *err*]
        (let [{:keys [state-dir identity state-atom bootstrap effective-relay-url io]}
              (init-jvm-mcp-context opts)
              exec-cmd-async! (fn [cmd-map on-done]
                                (ln-shared/execute-mcp-command-async!
                                 state-dir state-atom identity bootstrap effective-relay-url
                                 cmd-map opts io on-done))]
          (loop []
            (when-let [line (.readLine ^BufferedReader in-reader)]
              (let [p (promise)]
                (ln-shared/handle-mcp-jsonrpc-line-async!
                 line
                 #(try (json/read-str %) (catch Exception _ nil))
                 json/write-str
                 exec-cmd-async!
                 #(deliver p %))
                (when-let [rpc-resp @p]
                  (.println ^PrintWriter out-writer (json/write-str rpc-resp))
                  (.flush ^PrintWriter out-writer)))
              (recur))))))))

(defn run-light-node-cli!
  "Dispatches light-node CLI invocation based on parsed arguments."
  [args]
  (let [parsed (parse-light-node-args args)]
    (case (:mode parsed)
      :invalid-cli-flags
      (let [err (:cli-flag-error parsed)]
        (println (json/write-str err))
        err)
      :help
      (let [res (cli/public-help-payload (:help-verb parsed))]
        (println (json/write-str res))
        res)
      :mcp (run-mcp! parsed)
      :daemon (run-daemon! parsed)
      :ctl (run-ctl! parsed)
      :serve (run-serve! parsed)
      :wait-event (run-wait-event! parsed)
      :one-shot (run-one-shot! parsed))))
