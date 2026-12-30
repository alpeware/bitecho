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
            [bitecho.core.p2p-ring :as p2p-ring]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.record :as core-record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [bitecho.shell.discovery :as discovery]
            [bitecho.shell.identity :as identity]
            [bitecho.shell.jvm :as jvm-shell]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.shell.updater :as updater]
            [bitecho.snapshot.core :as snap]
            [bitecho.state.root :as state-root]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.sci-repl]
            [bitecho.vcs.checkout :as vcs-checkout]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [datachannel.api :as api]
            [datachannel.mdns :as mdns])
  (:import [com.sun.net.httpserver HttpHandler HttpServer]
           [java.io BufferedReader ByteArrayOutputStream InputStreamReader PrintWriter RandomAccessFile]
           [java.lang ProcessHandle ProcessBuilder ProcessBuilder$Redirect]
           [java.net InetSocketAddress]
           [java.net.http HttpClient HttpResponse$BodyHandlers]
           [java.nio ByteBuffer]
           [java.nio.channels FileChannel]
           [java.nio.charset StandardCharsets]
           [java.nio.file FileSystemLoopException Files LinkOption OpenOption StandardCopyOption StandardOpenOption]
           [java.nio.file.attribute BasicFileAttributes PosixFilePermission]
           [java.time Duration]
           [java.util.concurrent Executors LinkedBlockingQueue TimeUnit]))

(declare dial-p2p-peer! fetch-keybox-bundle-jvm! save-light-state-async!)

(defn- fetch-mesh-chunks-jvm!
  "Executes the bounded synchronous BIP-017a mesh chunk pull over the active JVM DataChannel."
  [conn-atom identity cid eff]
  (let [send-fn (when conn-atom (:send-fn @conn-atom))]
    (if-not (fn? send-fn)
      {:ok? false :reason :mesh-disconnected}
      (let [gen (schema/long0 (:generation eff) 1)
            chunk-bytes (schema/long0 (:chunk-size-bytes eff) state-root/default-mesh-chunk-size-bytes)
            probe-ms (schema/long0 (:probe-timeout-ms eff) state-root/default-mesh-probe-timeout-ms)
            chunk-ms (schema/long0 (:chunk-timeout-ms eff) state-root/default-mesh-chunk-timeout-ms)
            total-ms (schema/long0 (:total-timeout-ms eff) (state-root/compute-mesh-fetch-ceiling-ms 0))
            req-id (str "jvm-mesh-upd-" gen "-" (subs (str cid) 0 (min 8 (count (str cid)))) "-" (System/currentTimeMillis))
            q (LinkedBlockingQueue.)
            deadline-ms (+ (System/currentTimeMillis) total-ms)
            pk-hex (or (:pubkey-hex identity) (:pubkey identity))
            priv-bs (:privkey-bytes identity)]
        (swap! jvm-shell/jvm-light-runtime-atom assoc-in [:mesh-chunk-handlers req-id] q)
        (try
          (loop [asm (state-root/init-mesh-chunk-assembly cid chunk-bytes)
                 offset 0
                 length chunk-bytes
                 wait-ms probe-ms
                 retried? false]
            (let [remaining (- deadline-ms (System/currentTimeMillis))]
              (if (<= remaining 0)
                {:ok? false :reason :mesh-total-timeout}
                (let [req (state-root/build-mesh-chunk-request cid offset length req-id)
                      w-res (hub-dispatch/wrap-agent-event-with-opts
                             env2/wrap-agent-event-detailed req pk-hex priv-bs nil
                             (conn-core/build-outbound-env2-opts (:state-atom eff) (:identity eff) eff eff))]
                  (if-not (:ok? w-res)
                    (let [err (or (:error w-res) :env2-sign-failed)
                          diag (or (:diagnose w-res)
                                   {:fx/type :fx/diagnose :reason err})]
                      (when-let [sa (:state-atom eff)]
                        (swap! sa fx/record-diag :env2-sign-failed))
                      (if-let [od! (:on-diagnose! eff)]
                        (od! diag)
                        (jvm-shell/err-json! diag))
                      {:ok? false :reason err :diagnose diag})
                    (let [wire (env2/encode-agent-envelope-wire (:envelope w-res))
                          sent-ok? (try (send-fn wire) true (catch Exception _ false))]
                      (if-not sent-ok?
                        {:ok? false :reason :mesh-send-failed}
                        (let [resp (.poll q (min wait-ms remaining) TimeUnit/MILLISECONDS)]
                          (if (nil? resp)
                            (if-not retried?
                              (recur asm offset length chunk-ms true)
                              {:ok? false :reason :mesh-chunk-timeout})
                            (let [step (state-root/reduce-mesh-chunk-response asm resp)]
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
                                       false))))))))))))
          (finally
            (swap! jvm-shell/jvm-light-runtime-atom update :mesh-chunk-handlers dissoc req-id)))))))

;; -----------------------------------------------------------------------------
;; Shared Process-Wide HTTP Client & UDP Socket Buffer Helpers (P-SOAK-1, P-SOAK-4)
;; -----------------------------------------------------------------------------

;; -----------------------------------------------------------------------------
;; Pure State Sanitization & Argument Parsing
;; -----------------------------------------------------------------------------

;; -----------------------------------------------------------------------------
;; State Persistence & Identity Loading
;; -----------------------------------------------------------------------------

(defn fetch-and-hydrate-artifact-blob!
  "BIP-026 S3.1 + BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b: Delegates to `conn-core/fetch-and-hydrate-artifact-blob!`."
  ([state-dir state-atom relay-url cid]
   (fetch-and-hydrate-artifact-blob! state-dir state-atom relay-url cid nil))
  ([state-dir state-atom relay-url cid rpc-opts]
   (jvm-shell/call-sync-cb!
    #(conn-core/fetch-and-hydrate-artifact-blob!
      state-dir state-atom relay-url cid rpc-opts
      {:bytes-pred bytes?
       :byte-len (fn [^bytes bs] (alength bs))
       :send-http-rpc! jvm-shell/jvm-http-rpc-sender!
       :url-encode (fn [s] (java.net.URLEncoder/encode (str s) "UTF-8"))
       :write-cache-blob! jvm-shell/write-cache-blob!
       :legacy-get-blob!
       (fn [url {:keys [pk sk blob-path subnet max-bytes]} done]
         (done
          (try
            (let [resp (jvm-shell/send-jvm-signed-get! @jvm-shell/shared-http11-client state-atom url pk sk blob-path subnet 15000
                                                       (HttpResponse$BodyHandlers/ofInputStream))
                  status (.statusCode resp)]
              (with-open [^java.io.InputStream is (.body resp)]
                (if (not= 200 status)
                  (let [err-buf (byte-array 1024)
                        n (.read is err-buf)
                        err-body (when (pos? n) (String. err-buf 0 n java.nio.charset.StandardCharsets/UTF_8))
                        parsed-err (when (and err-body (str/starts-with? (str/trim err-body) "{"))
                                     (try (get (json/read-str err-body) "error") (catch Exception _ nil)))]
                    {:ok? false
                     :error (or (when (schema/non-blank-str? parsed-err) parsed-err)
                                (str "http-" status))
                     :status status
                     :attempted [url]})
                  (let [cl-opt (.firstValueAsLong (.headers resp) "content-length")]
                    (if (and max-bytes (.isPresent cl-opt) (> (.getAsLong cl-opt) max-bytes))
                      {:ok? false :error "vcs-checkout-too-large" :error-kw :vcs-checkout-too-large
                       :bytes (.getAsLong cl-opt) :max-bytes max-bytes :attempted [url]}
                      (let [buf (byte-array (int (min 65536 (if max-bytes (max 1 (inc max-bytes)) 65536))))
                            baos (ByteArrayOutputStream.)]
                        (loop [total 0]
                          (let [n (.read is buf)]
                            (if (neg? n)
                              {:ok? true :bytes (.toByteArray baos) :source url}
                              (let [nt (+ total (long n))]
                                (if (and max-bytes (> nt max-bytes))
                                  {:ok? false :error "vcs-checkout-too-large" :error-kw :vcs-checkout-too-large
                                   :bytes nt :max-bytes max-bytes :attempted [url]}
                                  (do (.write baos buf 0 n) (recur nt)))))))))))))
            (catch Exception e
              {:ok? false :error "missing-artifact" :detail (.getMessage e) :attempted [url]}))))}
      %))))

(defn fetch-and-hydrate-artifact-pointer!
  "P0 Pointer-Layer Read-Through: Delegates to `conn-core/fetch-and-hydrate-artifact-pointer!` (verifies fail-closed via `core-infra/verify-fetched-artifact-pointer`)."
  ([state-atom relay-urls subnet path]
   (fetch-and-hydrate-artifact-pointer! state-atom relay-urls subnet path nil))
  ([state-atom relay-urls subnet path rpc-opts]
   (jvm-shell/call-sync-cb!
    #(conn-core/fetch-and-hydrate-artifact-pointer!
      state-atom relay-urls subnet path rpc-opts
      {:bytes-pred bytes?
       :send-http-rpc! jvm-shell/jvm-http-rpc-sender!
       :url-encode (fn [s] (java.net.URLEncoder/encode (str s) "UTF-8"))
       :parse-json json/read-str
       :legacy-get-pointer!
       (fn [url {:keys [pk sk subnet]} done]
         (done
          (try
            (let [resp (jvm-shell/send-jvm-signed-get! @jvm-shell/shared-http11-client state-atom url pk sk "/artifact/v1/pointer" subnet 15000
                                                       (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
              (when (= 200 (.statusCode resp)) (.body resp)))
            (catch Exception _ nil))))}
      %))))

(defn- fetch-keybox-bundle-jvm!
  "Bounded runtime executor for `:http/fetch-keybox-bundle` on JVM when unlocked `:kem-member-keys` exist."
  [eff identity state-atom state-file event-out relay-url]
  (when-let [mkeys (light-rt/extract-unlocked-kem-member-keys identity)]
    (when (and (map? mkeys) relay-url (not (str/blank? (str relay-url))))
      (let [sub (:subnet-id eff)
            path (:path eff)
            state-dir (when (string? state-file) (.getParent (io/file state-file)))
            rpc-opts (cond-> {:identity identity
                              :pubkey-hex (or (:pubkey-hex identity) (:pubkey identity))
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
                       :error (keyword (or (:error blob-res) (:error ptr-res) :keybox-bundle-fetch-failed))})]
        (ln-shared/commit-keybox-bundle-outcome!
         state-atom eff outcome event-out state-file save-light-state-async!)))))

(defn save-light-state-async!
  "Coalesces and offloads runtime `state.fressian` writes onto a dedicated daemon I/O thread
   using `bitecho.snapshot.core/transition-writer` so Netty/WebRTC/relay threads never block on disk I/O
   (BIP-014 / P-ASYNC-3)."
  [state-file state]
  (when (not (str/blank? (str state-file)))
    (let [path-key (str state-file)
          step-writer!
          (fn [ev]
            (kernel-exec/swap-transition!
             jvm-shell/jvm-light-runtime-atom
             (fn [rt]
               (let [[wst' effs] (snap/transition-writer
                                  (or (get-in rt [:state-writers path-key])
                                      (snap/init-writer-state {:node-id "light-node"}))
                                  ev)]
                 [(assoc-in rt [:state-writers path-key] wst') effs]))))
          run-writer!
          (fn run-writer! [effects]
            (kernel-exec/exec-writer-effects!
             effects
             {:write-snapshot!
              (fn [{:keys [generation epoch payload]}]
                (.execute ^java.util.concurrent.ExecutorService @jvm-shell/light-state-async-executor
                          ^Runnable (fn []
                                      (let [ok? (try (jvm-shell/save-light-state! path-key payload) true (catch Exception _ false))]
                                        (run-writer!
                                         (step-writer! (if ok?
                                                         {:type :write-succeeded :generation generation :epoch epoch}
                                                         {:type :write-failed :generation generation :epoch epoch :error :io-error})))))))}))]
      (run-writer! (step-writer! {:type :request-write :epoch (schema/long0 (:epoch state)) :payload state}))
      true)))

(defn execute-cache-effects!
  "BIP-025 F1 + BIP-061 Wave 4A: Drains pure `:cache-effects` (`:cache-put`) emitted by
   `light_node/core` reducers, routing disk CAS writes/deletes through `JvmShell` `:fx/cas`."
  ([state-dir cache-effects state-atom]
   (execute-cache-effects! state-dir cache-effects state-atom nil))
  ([state-dir cache-effects state-atom opts]
   (when (and (some? state-dir) (seq cache-effects))
     (let [st-snap (when state-atom @state-atom)
           cas-jsh (jvm-shell/create-jvm-shell
                    {:allow-memory-only? true
                     :on-cas #(jvm-shell/exec-jvm-cas! state-dir %)})
           ev-res (conn-core/run-disk-cache-effects!
                   state-dir
                   (get-in @jvm-shell/jvm-light-runtime-atom [:telemetry :cache-index])
                   cache-effects
                   {:pinned (set (or (:pinned-cids opts) (:pinned-cids st-snap) #{}))
                    :active (core-record/collect-state-pinned-cids st-snap (:external-pinned-cids opts))
                    :max-bytes (long (or (:max-cache-bytes opts)
                                         (get-in @jvm-shell/jvm-light-runtime-atom [:telemetry :cache-budget-bytes])
                                         cache/default-max-cache-bytes))
                    :host-free (if (contains? opts :host-free-bytes)
                                 (:host-free-bytes opts)
                                 (try (.getUsableSpace (io/file state-dir)) (catch Exception _ nil)))
                    :min-free (or (:min-free-disk-bytes opts) 0)}
                   {:put-blob! (fn [sd cid bs]
                                 (jvm-shell/exec-cas-op! cas-jsh {:op :put-chunk :state-dir sd :cid cid :bytes bs}))
                    :delete-blob! (fn [sd cid]
                                    (jvm-shell/exec-cas-op! cas-jsh {:op :delete-chunk :state-dir sd :cid cid}))
                    :save-index! (fn [sd idx] (try (jvm-shell/save-cache-index! sd idx) (catch Exception _ nil)))
                    :on-diag! (fn [r]
                                (swap! jvm-shell/jvm-light-runtime-atom update-in [:telemetry :diagnostics r] jvm-shell/inc0)
                                (when state-atom (conn-core/inc-diag! state-atom r)))})]
       (swap! jvm-shell/jvm-light-runtime-atom assoc-in [:telemetry :cache-index] (:cache-index ev-res))
       (when state-atom
         (swap! state-atom cache/prune-inline-hot-blobs (schema/long0 (:max-hot-blobs opts))))
       {:ok? true :evicted (:evicted ev-res) :cache-index (:cache-index ev-res) :effects (:effects ev-res)}))))

(def hydrate-cache-blob!
  "BIP-025 F1: Read-through hydration for JVM local blob cache via `light-rt/read-verified-disk-cache-blob`."
  (fn [state-dir cid state-atom]
    (let [norm-cid (schema/normalize-cid64 cid)
          hot-blob (when (and norm-cid state-atom) (get-in @state-atom [:blobs norm-cid]))
          miss! (fn [c]
                  (swap! jvm-shell/jvm-light-runtime-atom update-in [:telemetry :diagnostics :cache-miss] jvm-shell/inc0)
                  (when state-atom (conn-core/inc-diag! state-atom :cache-miss))
                  {:ok? false :error :cache-miss :cid c})]
      (cond
        (nil? norm-cid) (miss! cid)
        (some? hot-blob)
        (do
          (swap! jvm-shell/jvm-light-runtime-atom update-in [:telemetry :cache-index] cache/record-hit norm-cid)
          {:ok? true :blob hot-blob :hydrated? false :cid norm-cid})
        :else
        (let [disk (light-rt/read-verified-disk-cache-blob
                    state-dir norm-cid
                    {:join-blob-path (fn [sd s c] (io/file (jvm-shell/cache-blobs-root sd) s c))
                     :exists? #(.exists ^java.io.File %)
                     :read-bytes! #(Files/readAllBytes (.toPath ^java.io.File %))})]
          (if (:ok? disk)
            (let [mt (or (get-in @jvm-shell/jvm-light-runtime-atom [:telemetry :cache-index :entries norm-cid :media-type])
                         "application/octet-stream")
                  blob {:blob/cid norm-cid :blob/bytes (:bytes disk) :blob/media-type mt}]
              (swap! jvm-shell/jvm-light-runtime-atom update-in [:telemetry :cache-index] cache/record-hit norm-cid)
              (try (jvm-shell/save-cache-index! state-dir (get-in @jvm-shell/jvm-light-runtime-atom [:telemetry :cache-index])) (catch Exception _ nil))
              {:ok? true :blob blob :hydrated? true :cid norm-cid})
            (miss! norm-cid)))))))

(def maybe-hydrate-state-for-read!
  "BIP-025 F7 + BIP-026 S3: Production read-through hydration for JVM `storage-get` / `artifact-get`."
  (fn
    ([state-dir state-atom eff-verb cmd-map]
     (maybe-hydrate-state-for-read! state-dir state-atom eff-verb cmd-map nil nil))
    ([state-dir state-atom eff-verb cmd-map relay-urls]
     (maybe-hydrate-state-for-read! state-dir state-atom eff-verb cmd-map relay-urls nil))
    ([state-dir state-atom eff-verb cmd-map relay-urls rpc-opts]
     (let [urls (or (seq relay-urls)
                    (seq (remove str/blank? [(get cmd-map "relay_url") (get cmd-map "relay")])))
           raw-cid (schema/kget cmd-map "cid" :cid)
           explicit-cid (when (not (str/blank? (str raw-cid)))
                          (str/lower-case (str/trim (str raw-cid))))
           local-only? (true? (schema/kget cmd-map "local_only" "local-only" :local-only :local-only?))
           sync-plan (when (= eff-verb "artifact-get")
                       (hub-storage/plan-artifact-get-pointer-sync @state-atom cmd-map (boolean (seq urls))))
           req-path (schema/kget cmd-map "path" :path)
           norm-path (when (not (str/blank? (str req-path)))
                       (let [p (str/replace (str/trim (str req-path)) #"^/+" "")]
                         (when-not (str/blank? p) p)))
           req-sub (str (or (schema/kget cmd-map "subnet_id" "subnet-id" :subnet-id)
                            (:subnet-id @state-atom) config/default-network-uri))
           cached-ptr-cid (when (and (= eff-verb "artifact-get") (nil? explicit-cid))
                            (or (when norm-path
                                  (:pointer/target (core-record/state-resolve-pointer @state-atom req-sub norm-path)))
                                (cache/resolve-read-target-cid @state-atom eff-verb cmd-map)))
           [sync-attempted? ptr-fail]
           (if (and (= eff-verb "artifact-get")
                    (:sync-pointer? sync-plan)
                    norm-path)
             (let [ptr-res (fetch-and-hydrate-artifact-pointer! state-atom urls req-sub norm-path rpc-opts)]
               (cond
                 (or (:ok? ptr-res) (:stale? ptr-res))
                 [true nil]

                 (and (not (:fail-closed? sync-plan)) cached-ptr-cid)
                 (do
                   (conn-core/inc-diag! state-atom :artifact-get-pointer-sync-fallback)
                   [true nil])

                 :else
                 [false (when (map? ptr-res) (assoc ptr-res :stage :pointer))]))
             [false nil])
           st @state-atom
           chain-cids (cache/resolve-read-chain-cids st eff-verb cmd-map)
           hydrate-manifest-if-needed
           (fn [cur-st blob-or-bytes]
             (jvm-shell/call-sync-cb!
              #(conn-core/hydrate-chunk-manifest-blob!
                state-atom cur-st blob-or-bytes
                {:hydrate-disk! (when state-dir
                                  (fn [_st sha]
                                    (let [d (hydrate-cache-blob! state-dir sha state-atom)]
                                      (when (:ok? d) {:hit? true :val (:blob d)}))))
                 :can-fetch? (boolean (and (= eff-verb "artifact-get") (not local-only?) (seq urls)))
                 :req-ctx {:subnet (:subnet rpc-opts) :voucher (:voucher rpc-opts)
                           :spend-dac-id (:spend-dac-id rpc-opts)}
                 :rpc-opts rpc-opts
                 :fetch-chunk! (fn [ch-cid cb]
                                 (let [hit (some (fn [u]
                                                   (let [r (fetch-and-hydrate-artifact-blob! state-dir state-atom u ch-cid rpc-opts)]
                                                     (when (:ok? r) r)))
                                                 urls)]
                                   (if (:ok? hit)
                                     (cb {:ok? true :bytes (:bytes hit) :transport (:transport hit)})
                                     (cb {:ok? false :error :chunk-fetch-failed}))))
                 :write-cache-blob! (when state-dir (fn [sha bs] (jvm-shell/write-cache-blob! state-dir sha bs)))
                 :on-assembled! (fn [sha ^bytes assembled]
                                  (let [ablob (data/make-blob assembled)]
                                    (when state-atom (swap! state-atom assoc-in [:artifact-blobs sha] ablob))
                                    ablob))}
                %)))
           hyd-st (if (seq chain-cids)
                    (reduce (fn [cur-st target-cid]
                              (if-let [hot (or (get-in cur-st [:artifact-blobs target-cid])
                                               (get-in cur-st [:blobs target-cid]))]
                                (hydrate-manifest-if-needed cur-st hot)
                                (let [hyd (if state-dir (hydrate-cache-blob! state-dir target-cid state-atom) {:ok? false})]
                                  (if (:ok? hyd)
                                    (-> cur-st
                                        (cache/inject-hydrated-blob target-cid (:blob hyd))
                                        (hydrate-manifest-if-needed (:blob hyd)))
                                    (if (and (= eff-verb "artifact-get") (not local-only?) (seq urls))
                                      (let [attempts (mapv #(fetch-and-hydrate-artifact-blob! state-dir state-atom % target-cid rpc-opts) urls)
                                            rem (some #(when (:ok? %) %) attempts)]
                                        (if (:ok? rem)
                                          (-> cur-st
                                              (cache/inject-hydrated-blob target-cid (:blob rem))
                                              (hydrate-manifest-if-needed (:blob rem)))
                                          (if-let [fail-res (last (filter map? attempts))]
                                            (vary-meta cur-st assoc :bitecho/last-fetch-error (assoc fail-res :stage :blob))
                                            cur-st)))
                                      cur-st)))))
                            st
                            chain-cids)
                    (cond-> st
                      ptr-fail (vary-meta assoc :bitecho/last-fetch-error ptr-fail)))]
       (if (and sync-attempted?
                norm-path
                (let [tcid (:pointer/target (core-record/state-resolve-pointer hyd-st req-sub norm-path))]
                  (and tcid (or (get-in hyd-st [:artifact-blobs tcid])
                                (get-in hyd-st [:blobs tcid])))))
         (vary-meta hyd-st assoc :bitecho/sync-completed? true)
         hyd-st)))))

(defn hydrate-pointer-readthrough!
  "D2 / FOLLOWUP-MATRIX-V3-07 (JVM): Fail-closed HTTP pointer-layer read-through on local
   cache miss via `conn-core/hydrate-pointer-readthrough!`."
  ([state-atom eff-verb cmd-map relay-urls]
   (hydrate-pointer-readthrough! state-atom eff-verb cmd-map relay-urls nil))
  ([state-atom eff-verb cmd-map relay-urls rpc-opts]
   (let [id (:identity rpc-opts)
         rpc-pk (or (:pubkey-hex rpc-opts) (:pubkey rpc-opts) (:pubkey-hex id) (:pubkey id))
         rpc-sk (or (:privkey-bytes rpc-opts) (:privkey-bytes id))]
     (jvm-shell/call-sync-cb!
      (fn [done]
        (conn-core/hydrate-pointer-readthrough!
         state-atom eff-verb cmd-map relay-urls
         {:url-encode #(java.net.URLEncoder/encode (str %) "UTF-8")
          :bytes-pred bytes?
          :parse-json json/read-str
          :get-string! (fn [url path sub timeout-ms on-str]
                         (let [resp (try (jvm-shell/send-jvm-signed-get! @jvm-shell/shared-http11-client state-atom url rpc-pk rpc-sk path sub timeout-ms (HttpResponse$BodyHandlers/ofString))
                                         (catch Exception _ nil))]
                           (on-str (when (and resp (= 200 (.statusCode resp))) (.body resp)))))
          :get-bytes! (fn [url path sub timeout-ms on-bytes]
                        (let [resp (try (jvm-shell/send-jvm-signed-get! @jvm-shell/shared-http11-client state-atom url rpc-pk rpc-sk path sub timeout-ms (HttpResponse$BodyHandlers/ofByteArray))
                                        (catch Exception _ nil))]
                          (on-bytes (if (and resp (= 200 (.statusCode resp)))
                                      {:ok? true :bytes (.body resp)}
                                      {:ok? false}))))}
         done))))))

(defn replicate-published-pointer!
  "D2 / BIP-037 Wave 2 #1 + FIX-JVM-REPLICATE-PUBLISHED-POINTER-STORAGE-RPC (JVM):
   Replicates a locally published `anchor-subnet` or `capability-publish` signed pointer + blob
   via `conn-core/replicate-published-pointer!`."
  [state-atom eff-verb res relay-url]
  (jvm-shell/call-sync-cb!
   (fn [done]
     (conn-core/replicate-published-pointer!
      state-atom eff-verb res relay-url
      {:bytes-pred bytes?
       :send-http-rpc! jvm-shell/jvm-http-rpc-sender!
       :synced-epoch-fn jvm-shell/synced-epoch-from-state
       :post-legacy-blob!
       (fn [url ^bytes bs hdrs on-b]
         (on-b (try
                 (let [resp (jvm-shell/http-send! {:client @jvm-shell/shared-http11-client :url url :method :post :headers hdrs :body bs})]
                   {:status (.statusCode resp) :body (.body resp)})
                 (catch Exception e {:status nil :body (.getMessage e)}))))
       :post-legacy-pointer!
       (fn [url ptr-edn on-p]
         (on-p (try
                 (let [resp (jvm-shell/http-send! {:client @jvm-shell/shared-http11-client :url url :method :post
                                                   :headers {"Content-Type" "application/edn"} :body ptr-edn})]
                   {:status (.statusCode resp) :body (.body resp)})
                 (catch Exception e {:status nil :body (.getMessage e)}))))}
      done))))

(def load-light-state!
  "Loads persisted light-node state strictly from `state.fressian`, rejecting legacy Nippy
   fail-closed and delegating decode/backup/migration to `conn-core/decode-and-migrate-light-state!`."
  (fn
    ([state-file] (load-light-state! state-file nil))
    ([state-file opts]
     (when (not (str/blank? (str state-file)))
       (let [f (io/file state-file)]
         (when (.exists f)
           (let [b (Files/readAllBytes (.toPath f))]
             (when (pos? (alength b))
               (if (fressian/nippy-payload? b)
                 (let [eff {:fx/type :fx/diagnose
                            :reason :legacy-nippy-snapshot-rejected
                            :error "legacy-nippy-snapshot-rejected"
                            :state-file (str f)}]
                   (swap! jvm-shell/jvm-light-runtime-atom update-in [:load-diagnostics :legacy-nippy-snapshot-rejected] jvm-shell/inc0)
                   (when-let [st-atom (:state-atom opts)]
                     (when (instance? clojure.lang.IAtom st-atom)
                       (conn-core/inc-diag! st-atom :legacy-nippy-snapshot-rejected)))
                   (if-let [c-atom (:conn-atom opts)]
                     (jvm-shell/apply-conn-event! c-atom {:type :legacy-nippy-snapshot-rejected :error "legacy-nippy-snapshot-rejected"} opts)
                     (kernel-exec/exec-conn-effects! [eff] (assoc (or opts {}) :close-node! api/close!)))
                   nil)
                 (conn-core/decode-and-migrate-light-state!
                  (.getAbsolutePath f) b opts
                  {:on-corrupt! (fn [eff]
                                  (swap! jvm-shell/jvm-light-runtime-atom update-in [:load-diagnostics :local-state-corrupt-fallback] jvm-shell/inc0)
                                  (when-let [d-atom (:diagnostics-atom opts)]
                                    (when (instance? clojure.lang.IAtom d-atom) (swap! d-atom conj eff)))
                                  (when-let [st-atom (:state-atom opts)]
                                    (when (instance? clojure.lang.IAtom st-atom)
                                      (conn-core/inc-diag! st-atom :local-state-corrupt-fallback)))
                                  (binding [*out* *err*]
                                    (println (json/write-str {"event" "diagnose"
                                                              "reason" "local-state-corrupt-fallback"
                                                              "state_file" (str f)
                                                              "detail" (:detail eff)}))))
                   :backup-v0238! (fn [bak-path raw-b]
                                    (let [bak-f (io/file bak-path)]
                                      (when-not (.exists bak-f)
                                        (try (jvm-shell/write-atomic-fsync! (.getAbsolutePath bak-f) raw-b) (catch Exception _ nil)))))
                   :migrate-legacy! jvm-shell/migrate-legacy-state-file!}))))))))))

;; -----------------------------------------------------------------------------
;; Row 6: Fail-Closed Encrypted On-Network State Backup & Restore (`:bitecho.backup/v1`)
;; -----------------------------------------------------------------------------

(defn- default-http-post-blob!
  ([relay-base-url pubkey blob]
   (default-http-post-blob! relay-base-url pubkey blob nil nil))
  ([relay-base-url pubkey blob signer]
   (default-http-post-blob! relay-base-url pubkey blob signer nil))
  ([relay-base-url pubkey blob signer opts]
   (try
     (let [client (jvm-shell/default-http-client)
           url (str (jvm-shell/jvm-artifact-base-url relay-base-url) "/artifact/v1/blob")
           eff-ep (or (:epoch opts) (jvm-shell/cold-epoch! client (:state-atom opts) url))
           auth-hdrs (when (and signer pubkey (:blob/cid blob))
                       (core-infra/sign-http-blob-auth signer pubkey (:blob/cid blob) (System/currentTimeMillis)
                                                       (cond-> (or opts {}) eff-ep (assoc :epoch eff-ep))))
           hdrs (merge {"Content-Type" (or (:blob/media-type blob) "application/x-bitecho-e2ee-fressian")
                        "X-Bitecho-Blob-Cid" (:blob/cid blob)
                        "X-Bitecho-Pubkey" (str (or (get auth-hdrs "X-Bitecho-Pubkey") pubkey))}
                       (dissoc auth-hdrs "X-Bitecho-Pubkey"))
           resp (jvm-shell/http-send! {:client client :url url :method :post :timeout-ms 10000 :headers hdrs :body (:blob/bytes blob)})
           code (.statusCode resp)]
       (if (<= 200 code 299)
         {:ok? true :status code :body (.body resp)}
         {:ok? false :status code :error (str "http-" code) :body (.body resp)}))
     (catch Exception e
       {:ok? false :status 0 :error (.getMessage e)}))))

(defn- default-http-post-pointer!
  [relay-base-url pubkey pointer]
  (try
    (let [url (str (jvm-shell/jvm-artifact-base-url relay-base-url) "/artifact/v1/pointer")
          body-json (json/write-str
                     {"subnet" (:pointer/subnet pointer)
                      "path" (:pointer/path pointer)
                      "authority" (:pointer/authority pointer)
                      "seq" (:pointer/seq pointer)
                      "leader_term" (:pointer/leader-term pointer)
                      "target" (:pointer/target pointer)
                      "proof" {"type" (name (or (get-in pointer [:pointer/proof :proof/type]) :self))}
                      "sig" (:pointer/sig pointer)})
          resp (jvm-shell/http-send! {:url url :method :post :timeout-ms 10000
                                      :headers {"Content-Type" "application/json; charset=utf-8" "X-Bitecho-Pubkey" (str pubkey)}
                                      :body body-json})
          code (.statusCode resp)]
      (if (<= 200 code 299)
        {:ok? true :status code :body (.body resp)}
        {:ok? false :status code :error (str "http-" code) :body (.body resp)}))
    (catch Exception e
      {:ok? false :status 0 :error (.getMessage e)})))

(defn publish-encrypted-backup!
  "Row 6 fail-closed 2-step encrypted state backup publisher via `conn-core/publish-encrypted-backup!`."
  [{:keys [key-provider relay-url storage-rpc-put-fn http-post-blob-fn http-post-pointer-fn] :as opts}]
  (let [own-pk (kp/public-key key-provider)
        blob-signer #(kp/sign key-provider %)
        post-blob! (or http-post-blob-fn #(default-http-post-blob! relay-url own-pk % blob-signer))
        post-ptr! (or http-post-pointer-fn #(default-http-post-pointer! relay-url own-pk %))]
    (jvm-shell/call-sync-cb!
     #(conn-core/publish-encrypted-backup!
       (assoc opts
              :bytes-pred bytes?
              :send-http-rpc! jvm-shell/jvm-http-rpc-sender!
              :allow-default-rpc? (and (nil? http-post-blob-fn) (nil? http-post-pointer-fn))
              :storage-rpc-put-fn (when (fn? storage-rpc-put-fn)
                                    (fn [req done] (done (storage-rpc-put-fn req))))
              :http-post-blob-fn (fn [blob done] (done (post-blob! blob)))
              :http-post-pointer-fn (fn [ptr done] (done (post-ptr! ptr))))
       %))))

(defn- default-http-fetch-backup-pointer-and-blob!
  ([relay-base-url backup-path]
   (default-http-fetch-backup-pointer-and-blob! relay-base-url backup-path "bitecho.org/infra"))
  ([relay-base-url backup-path subnet-id]
   (try
     (jvm-shell/call-sync-cb!
      #(conn-core/fetch-backup-pointer-and-blob!
        {:relay-base (jvm-shell/jvm-artifact-base-url relay-base-url)
         :subnet-id subnet-id
         :backup-path backup-path
         :url-encode (fn [s] (java.net.URLEncoder/encode (str s) "UTF-8"))
         :get-list! (fn [list-url done]
                      (let [r (jvm-shell/http-send! {:url list-url :timeout-ms 10000})
                            c (.statusCode r)]
                        (done (if (<= 200 c 299)
                                {:ok? true :status c :parsed (json/read-str (.body r))}
                                {:ok? false :status c}))))
         :get-blob! (fn [_cid blob-url done]
                      (let [r (jvm-shell/http-send! {:url blob-url :timeout-ms 10000 :as :bytes})
                            c (.statusCode r)]
                        (done (if (<= 200 c 299)
                                {:ok? true :status c :bytes (.body r)}
                                {:ok? false :status c}))))}
        %))
     (catch Exception e
       {:ok? false :error :backup-fetch-failed :detail (.getMessage e)}))))

(declare submit-relay-envelope!)

(defn- handle-jvm-stage-c-verb!
  "Handles Stage C verbs (`backup-put`, `backup-restore`, `identity-migrate`, `rotate-principal`) on JVM."
  [verb cmd-map state-atom identity relay-url opts]
  (let [state @state-atom
        kp (rt-adapter/resolve-key-provider identity)
        {:keys [subnet-id slot voucher spend-dac-id] parsed-relay :relay-url}
        (light-rt/extract-stage-c-backup-opts cmd-map opts (or (:relay-url opts) relay-url "https://ns1.bitecho.org") "state-backup-v1")
        art-relay (or parsed-relay "https://ns1.bitecho.org")
        sub-id subnet-id
        state-dir (or (:state-dir opts) (str (io/file (System/getProperty "user.home") ".bitecho-light")))
        ks-path (str (io/file state-dir "identity" "keystore.enc.edn"))
        base-ks-io {:resolve-passphrase! identity/resolve-keystore-passphrase!
                    :file-exists? #(.exists (io/file %))
                    :read-utf8! #(slurp (io/file %))}
        mk (fn [st resp & [effs]]
             (cond-> (select-keys (hub-common/native->compat (hub-common/hub-fx st {:reply resp :extra effs}))
                                  [:state :response])
               (some? effs) (assoc :effects effs)))]
    (case verb
      "backup-put"
      (let [res (publish-encrypted-backup! {:key-provider kp :identity identity :state state
                                            :subnet-id sub-id :slot slot :node-role :jvm :relay-url art-relay
                                            :voucher voucher :spend-dac-id spend-dac-id
                                            :storage-rpc-state-snapshot (select-keys state conn-core/env2-snapshot-keys)})]
        (mk (:state res)
            (light-rt/format-backup-put-response res {:cmd-key? true :relay-url art-relay})
            (:effects res)))

      "backup-restore"
      (let [backup-path (backup/backup-pointer-path (kp/public-key kp) slot)
            fetched (default-http-fetch-backup-pointer-and-blob! art-relay backup-path)]
        (if-not (:ok? fetched)
          (mk state (light-rt/format-backup-restore-fetch-error fetched backup-path {:cmd-key? true}))
          (let [res (jvm-shell/restore-encrypted-backup! {:key-provider kp :local-state state
                                                          :blob (:blob fetched) :pointer (:pointer fetched) :slot slot})]
            (mk (:state res)
                (light-rt/format-backup-restore-response res {:cmd-key? true})
                (:effects res)))))

      "identity-migrate"
      (let [{:keys [passphrase passphrase-file]} (conn-core/extract-cmd-passphrase-opts cmd-map opts)
            mig (identity/load-key-provider-identity!
                 state-dir :light-node
                 (cond-> {} passphrase (assoc :passphrase passphrase) passphrase-file (assoc :passphrase-file passphrase-file)))
            migrated? (boolean (some #(= :keystore-migrated-to-encrypted (:reason %)) (:diagnostics mig)))]
        (if (and (not= false (:ok? mig)) (= :encrypted-keystore-0600 (:keystore-security-tier mig)))
          (mk (cond-> (assoc state :keystore-security-tier :encrypted-keystore-0600)
                migrated? (fx/record-diag :keystore-migrated-to-encrypted))
              {"ok" true "cmd" "identity-migrate" "migrated" migrated?
               "pubkey" (or (:pubkey-hex mig) (kp/public-key (:key-provider mig)))
               "keystore_path" ks-path "keystore_security_tier" "encrypted-keystore-0600"})
          (mk state {"ok" false "cmd" "identity-migrate" "error" (name (or (:error mig) :passphrase-required))})))

      "rotate-principal"
      (select-keys
       (jvm-shell/call-sync-cb!
        #(conn-core/handle-rotate-principal!
          cmd-map state-atom (assoc identity :key-provider kp) relay-url opts
          (assoc base-ks-io
                 :ensure-enc-file! (fn [] (.mkdirs (io/file state-dir "identity")) (.getAbsolutePath (io/file ks-path)))
                 :write-sealed-and-reopen! (fn [enc-path ks-opts]
                                             (jvm-shell/write-atomic-fsync! enc-path (.getBytes (pr-str (kp/seal-keystore-edn ks-opts)) "UTF-8"))
                                             (try (kp/open-keystore-edn (edn/read-string (slurp (io/file enc-path))) (:passphrase ks-opts))
                                                  (catch Exception _ nil)))
                 :submit-envelope! (fn [rurl env done-sub]
                                     (let [r (try (submit-relay-envelope! rurl env {:timeout-ms 5000}) (catch Exception _ nil))]
                                       (done-sub (boolean (and (map? r) (or (true? (:ok r)) (true? (get r "ok"))))))))
                 :format-error (fn [detail] {"ok" false "cmd" "rotate-principal" "error" "keystore-unlock-failed" "detail" detail})
                 :jvm-cmd-format? true)
          %))
       [:state :response])

      ("provision-kem-keys" "rotate-kem-keys")
      (select-keys
       (jvm-shell/call-sync-cb!
        (fn [done]
          (conn-core/handle-provision-or-rotate-kem-keys!
           verb cmd-map state-atom identity opts
           (assoc base-ks-io
                  :enc-file-path (fn [] (.getAbsolutePath (io/file ks-path)))
                  :write-utf8-atomic! #(jvm-shell/write-atomic-fsync! (str %1) (.getBytes ^String %2 "UTF-8")))
           done)))
       [:state :response])
      nil)))

(defn maybe-auto-restore-corrupt-state!
  "BIP-022 Stage C §3.2.2 (F3b): Delegates to `ln-shared/maybe-auto-restore-corrupt-state!`."
  [state-atom identity state-file relay-url opts]
  (when (:pending-corrupt-auto-restore? @state-atom)
    (let [kp (rt-adapter/resolve-key-provider identity)
          slot (or (:slot opts) "state-backup-v1")
          fetch-fn (or (:fetch-backup-fn opts) default-http-fetch-backup-pointer-and-blob!)
          emit-diag! (fn [{:keys [reason detail]}]
                       (jvm-shell/err-json! {"event" "diagnose" "reason" (name reason) "detail" (str (or detail ""))}))]
      (ln-shared/maybe-auto-restore-corrupt-state!
       state-atom {} (assoc opts :relay-url (when kp relay-url))
       {:emit-stderr-diagnose! emit-diag!
        :save-state-async! (when state-file #(save-light-state-async! state-file %))
        :backup-restore!
        (fn [rurl on-res]
          (let [fetched (try (fetch-fn rurl (backup/backup-pointer-path (kp/public-key kp) slot))
                             (catch Exception e {:ok? false :error :backup-fetch-failed :detail (.getMessage e)}))]
            (if-not (:ok? fetched)
              (on-res fetched)
              (let [res (jvm-shell/restore-encrypted-backup! {:key-provider kp
                                                              :local-state (dissoc @state-atom :pending-corrupt-auto-restore?)
                                                              :blob (:blob fetched) :pointer (:pointer fetched) :slot slot})]
                (when (:ok? res) (reset! state-atom (:state res)))
                (on-res res)))))}))))

;; -----------------------------------------------------------------------------
;; Validator Connection Manager
;; -----------------------------------------------------------------------------

;; -----------------------------------------------------------------------------
;; HTTP Gateway Relay Client Helpers (/relay/v1/*)
;; -----------------------------------------------------------------------------

(defn- run-cache-effects-for-file!
  [sf effs sa]
  (execute-cache-effects! (or (.getParent (io/file sf)) ".") effs sa))

(defn- send-relay-http-json!
  [client {:keys [method url headers body-str body-map timeout-ms]}]
  (try
    (let [resp (jvm-shell/http-send! {:client client :url url
                                      :method (if (= "POST" method) :post :get)
                                      :headers headers
                                      :body (or body-str (when body-map (json/write-str body-map)))
                                      :timeout-ms timeout-ms})
          st (.statusCode resp)
          ra-hdr (some-> (.firstValue (.headers resp) "retry-after") (.orElse nil))
          parsed (try
                   (let [p (json/read-str (.body resp))]
                     (if (map? p)
                       (cond-> p
                         (not (contains? p "status")) (assoc "status" st)
                         (and ra-hdr (not (contains? p "retry_after"))) (assoc "retry_after" ra-hdr)
                         (and (not (<= 200 st 299)) (not (contains? p "ok"))) (assoc "ok" false))
                       {"ok" (<= 200 st 299) "status" st "body" p}))
                   (catch Exception _
                     (cond-> {"ok" false "error" "invalid-json-response" "status" st}
                       ra-hdr (assoc "retry_after" ra-hdr))))]
      {:res parsed :status st})
    (catch Exception e
      {:res {"ok" false "error" (.getMessage e)} :status nil})))

(def submit-relay-envelope!
  "Submits an envelope (hex string, bytes, or map) to the HTTP relay via `light-rt/submit-relay-envelope!`."
  (fn
    ([relay-url envelope] (submit-relay-envelope! relay-url envelope nil))
    ([relay-url envelope opts]
     (let [client (or (:http-client opts) (jvm-shell/default-http-client))]
       (light-rt/submit-relay-envelope!
        relay-url envelope opts
        {:bytes-pred bytes?
         :bytes->hex basalt/bytes->hex
         :encode-map env2/encode-agent-envelope-wire
         :post-json! (fn [spec timeout-ms on-res]
                       (on-res (:res (send-relay-http-json! client (assoc spec :timeout-ms timeout-ms)))))}
        clojure.core/identity)))))

(def poll-relay-envelopes!
  "Polls the HTTP relay via `light-rt/poll-relay-envelopes!` with strict v2 PoP auth."
  (fn
    ([relay-url pubkey privkey] (poll-relay-envelopes! relay-url pubkey privkey nil))
    ([relay-url pubkey privkey opts]
     (let [client (or (:http-client opts) (jvm-shell/default-http-client))
           [eff-opts cbs]
           (jvm-shell/jvm-relay-opts-and-cbs
            client relay-url opts
            {:send-poll! (fn [spec headers timeout-ms on-res]
                           (let [url (cond-> (:url spec)
                                       (some? (:since-ms opts))
                                       (str "&since_ms=" (java.net.URLEncoder/encode (str (:since-ms opts)) StandardCharsets/UTF_8)))]
                             (on-res (:res (send-relay-http-json! client {:method (:method spec) :url url :headers headers :timeout-ms timeout-ms})))))})]
       (light-rt/poll-relay-envelopes! relay-url pubkey privkey eff-opts cbs clojure.core/identity)))))

(def ack-relay-envelopes!
  "Acknowledges envelopes up to `up-to-seq` via `light-rt/ack-relay-envelopes!` with strict v2 PoP auth."
  (fn
    ([relay-url pubkey privkey up-to-seq] (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil))
    ([relay-url pubkey privkey up-to-seq opts]
     (let [client (or (:http-client opts) (jvm-shell/default-http-client))
           [eff-opts cbs]
           (jvm-shell/jvm-relay-opts-and-cbs
            client relay-url opts
            {:send-ack! (fn [spec timeout-ms on-res]
                          (on-res (:res (send-relay-http-json! client (assoc spec :timeout-ms timeout-ms)))))})]
       (light-rt/ack-relay-envelopes! relay-url pubkey privkey up-to-seq eff-opts cbs clojure.core/identity)))))

(def fetch-relay-chain-state!
  "Fetches chain-state and bootstrap info from `relay-url` via `light-rt/fetch-relay-chain-state!`."
  (fn
    ([relay-url] (fetch-relay-chain-state! relay-url nil))
    ([relay-url opts]
     (let [client (or (:http-client opts) (jvm-shell/default-http-client))]
       (light-rt/fetch-relay-chain-state!
        relay-url opts
        {:get-json! (fn [spec timeout-ms on-res]
                      (on-res (:res (send-relay-http-json! client (assoc spec :timeout-ms timeout-ms)))))}
        clojure.core/identity)))))

(def fetch-inband-chain-state-quorum!
  "Fetches chain state snapshots from validators in parallel via `light-rt/fetch-inband-chain-state-quorum!`."
  (fn [identity bootstrap pubkey privkey-bytes opts]
    (light-rt/fetch-inband-chain-state-quorum!
     identity bootstrap pubkey privkey-bytes opts
     {:resolve-from-fetcher light-rt/resolve-inband-quorum-from-fetcher
      :gen-nonce! #(str (System/currentTimeMillis) "-" (java.util.UUID/randomUUID))
      :default-timeout-ms 2500
      :query-all-nodes! (fn [nodes id pk sk q-opts on-snaps]
                          (on-snaps (->> nodes
                                         (pmap (fn [node]
                                                 (try (jvm-shell/query-validator-chain-state! id node pk sk q-opts)
                                                      (catch Exception _ nil))))
                                         (filterv some?))))}
     clojure.core/identity)))

(def maybe-sync-account-state!
  "Wire-first chain-state 2f+1 quorum sync on JVM delegating to `ln-shared/maybe-sync-account-state!`."
  (fn [state-atom bootstrap pubkey privkey-bytes opts]
    (ln-shared/maybe-sync-account-state!
     state-atom bootstrap pubkey privkey-bytes opts
     {:gen-nonce! #(str (System/currentTimeMillis) "-" (java.util.UUID/randomUUID))
      :infer-bootstrap-relay-url jvm-shell/infer-bootstrap-relay-url
      :fetch-relay-chain-state! (fn [url ropts on-res]
                                  (on-res (try (fetch-relay-chain-state! url ropts) (catch Exception _ nil))))
      :fetch-inband-quorum! (fn [id bs pk sk iopts on-res]
                              (on-res (fetch-inband-chain-state-quorum! id bs pk sk iopts)))}
     clojure.core/identity)))

(def query-statusz!
  "Wire-first `:statusz` RPC query on JVM delegating to `ln-shared/query-statusz-with-validator!`."
  (fn [state-atom opts]
    (ln-shared/query-statusz-with-validator!
     state-atom opts
     {:query-validator-statusz! (fn [id node req o cb]
                                  (cb (jvm-shell/query-validator-statusz! id node req o)))
      :http-get-json! (fn [url timeout-ms on-res]
                        (try
                          (let [resp (jvm-shell/http-send! {:client @jvm-shell/shared-http11-client :url url :timeout-ms timeout-ms})
                                status (.statusCode resp)
                                parsed (jvm-shell/parse-json-safe (.body resp))]
                            (if (and (<= 200 status 299) (map? parsed))
                              (on-res {:ok? true :data parsed})
                              (on-res {:ok? false :error :statusz-http-failed :status status})))
                          (catch Exception e
                            (on-res {:ok? false :error (or (.getMessage e) :statusz-http-error)}))))}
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
    (assoc (hub-common/native->compat
            (hub-common/hub-fx @state-atom {:reply (hub-ops/format-statusz-response outcome)}))
           :effects [])))

(defn fetch-transport-descriptors-from-relays!
  "BIP-042 Stage 1: Fetches `bitecho.org/infra @ capability/<peer-pk>/transport` signed pointer
   and blob bytes from each relay URL in `relay-urls` (bounded `timeout-ms`) for ingestion into
   `discover-peer-transports!`."
  [relay-urls peer-pk timeout-ms]
  (let [t-ms (schema/long0 timeout-ms 1500)
        norm-path (str "capability/" peer-pk "/transport")
        q-sub (java.net.URLEncoder/encode "bitecho.org/infra" "UTF-8")
        q-path (java.net.URLEncoder/encode norm-path "UTF-8")]
    (vec
     (keep (fn [rurl]
             (when (schema/non-blank-str? rurl)
               (let [base (str/replace (str/trim rurl) #"/+$" "")
                     base (if (str/ends-with? base "/relay/v1")
                            (subs base 0 (- (count base) (count "/relay/v1")))
                            base)
                     ptr-url (str base "/artifact/v1/pointer?subnet=" q-sub "&path=" q-path)]
                 (try
                   (let [resp (jvm-shell/http-send! {:client @jvm-shell/shared-http11-client :url ptr-url :timeout-ms t-ms})]
                     (when (= 200 (.statusCode resp))
                       (let [parsed (edn/read-string (.body resp))
                             ptr (:pointer parsed)
                             cid (or (:cid parsed) (:pointer/target ptr))]
                         (when (and (map? ptr) (string? cid))
                           (let [b-resp (jvm-shell/http-send! {:client @jvm-shell/shared-http11-client
                                                               :url (str base "/artifact/v1/blob/" cid)
                                                               :timeout-ms t-ms :as :bytes})]
                             (when (= 200 (.statusCode b-resp))
                               {:pointer ptr
                                :blob {:blob/cid cid :blob/bytes (.body b-resp)}
                                :seed-id base}))))))
                   (catch Throwable _ nil)))))
           relay-urls))))

(def make-client-callbacks
  "Creates callback handlers for client DataChannel connection, delegating to `ln-shared/make-client-callbacks`."
  (fn [client-node channel-id connected? send-fn-atom ctx]
    (ln-shared/make-client-callbacks
     client-node channel-id #(deliver connected? %) send-fn-atom ctx
     {:apply-conn-event! jvm-shell/apply-conn-event!
      :sync-conn-diagnostics! jvm-shell/sync-conn-diagnostics!
      :create-data-channel! api/create-data-channel!
      :try-dispatch-chunk-res! jvm-shell/try-dispatch-jvm-mesh-chunk-res!
      :with-state-lock! (fn [c f]
                          (let [lock-obj (or (:cmd-lock c) (:state-atom c))]
                            (locking lock-obj (f))))
      :node-transport-ip light-rt/node-transport-ip
      :execute-cache-effects! run-cache-effects-for-file!
      :save-state-async! save-light-state-async!
      :dial-p2p-peer! dial-p2p-peer!
      :send-routed-envelopes! ln-shared/send-routed-envelopes!
      :dispatch-auto-reply! (fn [envs sfa sa ca eo rfn copts]
                              (ln-shared/dispatch-auto-reply!
                               envs sfa sa ca eo rfn copts
                               {:apply-conn-event! jvm-shell/apply-conn-event!
                                :sync-conn-diagnostics! jvm-shell/sync-conn-diagnostics!
                                :reconnect-mode :sync}))
      :proactive-reconnect! (fn [rfn c]
                              (if (:async-reconnect? c)
                                (future (jvm-shell/attempt-proactive-reconnect! rfn c))
                                (jvm-shell/attempt-proactive-reconnect! rfn c)))})))

(def ^:private dial-single-node!
  "Dials a single validator node via WebRTC DataChannel (UDP, TCP, or HTTP CONNECT proxy)."
  (fn [identity node opts]
    (let [client-node (api/create-node (light-rt/build-validator-node-config identity node opts nil))
          dial-root (rt-adapter/make-io-cell {:channel-id nil :send-fn nil})
          dial-cur #(rt-adapter/make-atom-cursor dial-root [%])
          channel-id (dial-cur :channel-id)
          connected? (promise)
          send-fn-atom (dial-cur :send-fn)
          send-fn (light-rt/make-validator-send-fn
                   client-node channel-id (assoc opts :identity identity)
                   {:bytes-pred bytes? :api-send! api/send!
                    :apply-conn-event! jvm-shell/apply-conn-event! :sync-conn-diagnostics! jvm-shell/sync-conn-diagnostics!})
          _ (reset! send-fn-atom send-fn)
          callbacks (make-client-callbacks client-node channel-id connected? send-fn-atom (assoc opts :identity identity))
          transport (:transport opts)
          remote-sdp (light-rt/build-validator-remote-sdp node opts identity/normalize-fingerprint #(light-args/resolve-proxy-url nil))]
      (if (or (= transport :tcp) (= transport :connect))
        (try (api/start-tcp! client-node remote-sdp callbacks)
             (api/set-max-message-size! client-node)
             (catch Exception _ (deliver connected? :connect-failed)))
        (do (api/start! client-node remote-sdp callbacks)
            (jvm-shell/configure-udp-receive-buffer! client-node)
            (api/set-max-message-size! client-node)))
      (Thread/interrupted)
      (let [res (try (deref connected? (schema/long0 (:timeout-ms opts) 8000) :timeout)
                     (catch InterruptedException _ :connect-failed))]
        (ln-shared/dial-single-node-outcome res client-node channel-id send-fn api/close!)))))

(def connect-validators!
  "Establishes WebRTC DataChannel connections to validators in bootstrap-descriptor,
   delegating failover orchestration to `conn-core/connect-validators!`."
  (fn [identity bootstrap-descriptor opts]
    (conn-core/connect-validators!
     identity bootstrap-descriptor opts
     {:make-relay-send-fn (fn [rurl o]
                            (let [sa (:state-atom o)
                                  ro (assoc o :identity identity)]
                              (fn
                                ([env]
                                 (true? (:ok? (hub-storage/classify-relay-send-result
                                               (submit-relay-envelope! rurl env ro)))))
                                ([env send-cb]
                                 (let [res (submit-relay-envelope! rurl env ro)
                                       classified (hub-storage/classify-relay-send-result res)]
                                   (when (and (not (:ok? classified)) sa)
                                     (conn-core/inc-diag! sa :validator-relay-send-failed))
                                   (when send-cb (send-cb classified))
                                   (:ok? classified))))))
      :validate-node-fingerprints light-rt/validate-node-fingerprints
      :invoke-custom-dialer! (fn [dialer id bs o on-res] (on-res (dialer id bs o)))
      :ordered-validator-candidates light-rt/ordered-validator-candidates
      :dial-single-node! (fn [id node o on-res] (on-res (dial-single-node! id node o)))}
     clojure.core/identity)))

(def run-wait-event!
  "Blocks until a matching incoming event appears in --events-out (or <state-dir>/events.jsonl)
   with inode-aware `{:offset :ino}` tailing and `.1` rotation drain via `ln-shared/run-wait-event!`."
  (fn [opts]
    (let [out-writer (or (:out-writer opts) (PrintWriter. System/out true))]
      (ln-shared/run-wait-event!
       opts
       {:default-state-dir #(str (System/getProperty "user.home") "/.bitecho/light-node")
        :join-path (fn [d f] (str (io/file d f)))
        :warn-events-out-mismatch!
        (fn [sd ep]
          (ln-shared/check-events-out-mismatch!
           sd ep
           {:read-control-json (fn [d]
                                 (let [cf (io/file d "control.json")]
                                   (when (.exists cf)
                                     (jvm-shell/slurp-json-safe cf))))
            :canonical-path #(.getCanonicalPath (io/file %))
            :warn! (fn [msg] (binding [*out* *err*] (println msg)))}))
        :init-cursor (fn [ep scan-from-start?]
                       (let [meta-m (jvm-shell/jvm-file-key-and-size ep)]
                         {:offset (if (and (not scan-from-start?) meta-m) (long (:size meta-m)) 0)
                          :ino (:ino meta-m)}))
        :read-new-lines-with-cursor! jvm-shell/jvm-read-cmd-file-lines-with-ino!
        :parse-json jvm-shell/parse-json-safe
        :emit! (fn [m] (jvm-shell/emit-json-line! out-writer m))
        :schedule-next! (fn [ms f]
                          (try (Thread/sleep (long ms)) (catch InterruptedException _ nil))
                          (f))}
       clojure.core/identity))))

(def dial-p2p-peer!
  "Dials a remote P2P candidate peer via WebRTC DataChannel (TCP/UDP/mDNS) or HTTPS relay leg,
   delegating shared orchestration to `bitecho.shell.light-node-shared/dial-p2p-peer!`."
  (fn [state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info]
    (ln-shared/dial-p2p-peer!
     state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info nil
     {:resolve-proxy-url #(light-args/resolve-proxy-url nil)
      :plan-dial-targets (fn [pk cands]
                           (let [ca (or (:conn-atom dial-info)
                                        (:conn-atom (meta state-atom))
                                        (get-in @jvm-shell/jvm-light-runtime-atom [:serve-conn-atoms state-atom]))
                                 relays (or (:relay-urls dial-info) (:relay-urls @state-atom))]
                             (when (and ca (nil? (get-in @ca [:disco :hwm pk])) (seq relays))
                               (when-let [resps (seq (fetch-transport-descriptors-from-relays! relays pk 1500))]
                                 (jvm-shell/discover-peer-transports! ca pk resps (System/currentTimeMillis) nil)))
                             (light-rt/plan-p2p-dial-targets!
                              (or (:disco dial-info) (when ca (:disco @ca)) (:disco @state-atom))
                              pk :jvm cands api/close!)))
      :after-mdns-delay! (fn [queried? f]
                           (when queried? (try (Thread/sleep 50) (catch Throwable _ nil)))
                           (f))
      :dial-https-leg!
      (fn [cand {:keys [peer-pk sid]} on-result]
        (let [ok? (try
                    (let [initial-url (light-rt/normalize-p2p-https-relay-url cand)
                          local-pub (or (:pubkey @state-atom) "")
                          probe-fn (fn [u]
                                     (light-rt/p2p-https-probe-ok?
                                      (try (poll-relay-envelopes! u local-pub privkey-bytes {:since-seq 0 :timeout-ms 0})
                                           (catch Throwable _ nil))))
                          loopback-fb (light-rt/p2p-https-loopback-fallback-url initial-url (:host cand))
                          relay-base-url (cond
                                           (probe-fn initial-url) initial-url
                                           (and loopback-fb (probe-fn loopback-fb)) loopback-fb
                                           :else nil)]
                      (if-not relay-base-url
                        false
                        (let [[assigned-gen on-close-fired?] (jvm-shell/init-p2p-dial-cells!)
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
                                      peer-send! peer-close! {:transport "https" :relay-url relay-base-url :env2-ctx (:env2-ctx dial-info)}
                                      assigned-gen jvm-shell/build-p2p-link-bind-envelope nil nil)]
                          (doto (Thread.
                                 ^Runnable
                                 (fn []
                                   (loop [since-mseq 0 since-bseq 0 consec-errs 0]
                                     (when (and (not @on-close-fired?) p2p-peers-atom
                                                (= my-gen (get-in @p2p-peers-atom [peer-pk :generation])))
                                       (let [poll-res (try (poll-relay-envelopes!
                                                            relay-base-url local-pub privkey-bytes
                                                            (cond-> {:since-seq since-mseq :since-broadcast-seq since-bseq :timeout-ms 2000 :state-atom state-atom}
                                                              (jvm-shell/synced-epoch-from-state state-atom) (assoc :poll-epoch (jvm-shell/synced-epoch-from-state state-atom))))
                                                           (catch Throwable _ nil))
                                             b (ln-shared/ingest-p2p-https-poll-batch!
                                                state-atom poll-res relay-base-url privkey-bytes emit-event!
                                                ln-shared/send-routed-envelopes! p2p-peers-atom ingress-peers-atom
                                                since-mseq since-bseq basalt/hex->bytes nil (:env2-ctx dial-info))
                                             {:keys [delay-ms consecutive-errors]}
                                             (relay/compute-relay-poll-delay-ms
                                              {:poll-res poll-res :consecutive-errors consec-errs :base-delay-ms 250 :max-delay-ms 30000})]
                                         (try (Thread/sleep (long delay-ms)) (catch InterruptedException _ (reset! on-close-fired? true)))
                                         (recur (:since-mseq b) (:since-bseq b) consecutive-errors))))))
                            (.setDaemon true)
                            (.setName (str "bitecho-https-p2p-" (subs (str sid) 0 (min 8 (count (str sid))))))
                            (.start))
                          true)))
                    (catch Throwable _ false))]
          (on-result ok?)))
      :dial-datachannel-leg!
      (fn [cand {:keys [peer-pk sid proxy-url]} on-result]
        (let [transport (or (:transport cand) :tcp)
              client-node (api/create-node {:port 0 :setup "active"})
              ok? (try
                    (let [connected-prom (promise)
                          channel-id (volatile! nil)
                          [assigned-gen on-close-fired?] (jvm-shell/init-p2p-dial-cells!)
                          {:keys [peer-send! on-close-fn peer-close! on-message remote-sdp]}
                          (ln-shared/make-p2p-dc-peer-handlers
                           {:state-atom state-atom :p2p-peers-atom p2p-peers-atom :ingress-peers-atom ingress-peers-atom
                            :peer-pk peer-pk :sid sid :privkey-bytes privkey-bytes :emit-event! emit-event!
                            :send-routed-envelopes! ln-shared/send-routed-envelopes! :cand cand :dial-info dial-info
                            :normalize-fingerprint identity/normalize-fingerprint :proxy-url proxy-url
                            :client-node client-node :get-channel-id #(deref channel-id)
                            :assigned-gen assigned-gen :on-close-fired? on-close-fired?
                            :bytes-pred bytes? :api-send! api/send! :api-close! api/close!})
                          on-ch (fn [evt]
                                  (vreset! channel-id (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0))
                                  (deliver connected-prom true))
                          callbacks {:on-open on-ch :on-data-channel on-ch :on-message on-message :on-close on-close-fn}]
                      (api/set-callbacks! client-node callbacks)
                      (if (or (= transport :tcp) (= transport :connect))
                        (api/start-tcp! client-node remote-sdp callbacks)
                        (do (api/start! client-node remote-sdp callbacks)
                            (jvm-shell/configure-udp-receive-buffer! client-node)))
                      (if (= true (deref connected-prom 3000 :timeout))
                        (do (ln-shared/register-p2p-peer-and-bind!
                             state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                             peer-send! peer-close! {:transport (name transport) :env2-ctx (:env2-ctx dial-info)} assigned-gen jvm-shell/build-p2p-link-bind-envelope nil nil)
                            true)
                        (do (try (api/close! client-node) (catch Throwable _ nil)) false)))
                    (catch Throwable _
                      (try (api/close! client-node) (catch Throwable _ nil))
                      false))]
          (on-result ok?)))})))

(def start-ingress-tcp-listener!
  "Starts passive RFC 4571 DTLS-over-TCP and/or decoupled UDP ICE-lite DataChannel ingress
   listeners on `:ingress-tcp-port` and `:p2p-udp-port`, delegating to `ln-shared`."
  (fn [identity opts]
    (let [{:keys [state-atom]} opts
          {:keys [tcp-port udp-port diagnostics]} (jvm-shell/resolve-p2p-ingress-ports opts)]
      (doseq [d diagnostics]
        (when (and state-atom (:reason d))
          (light-rt/record-conn-diagnostic! state-atom (:reason d) (jvm-shell/sanitize-p2p-diagnostic-info (dissoc d :effect :reason)))))
      (when (or (pos? tcp-port) (pos? udp-port))
        (let [fb-cur (fn [k v]
                       (swap! jvm-shell/jvm-light-runtime-atom assoc-in [:ingress-fallback k] v)
                       (rt-adapter/make-atom-cursor jvm-shell/jvm-light-runtime-atom [:ingress-fallback k]))
              ingress-peers-atom (or (:ingress-peers-atom opts) (fb-cur :peers {}))
              peer-ice-pwds (or (:peer-ice-pwds opts) (fb-cur :ice-pwds {:order []}))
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
                :admit-bounded-peer! ln-shared/admit-bounded-peer-entry!
                :verify-p2p-link-bind hub-msg/verify-p2p-link-bind
                :node-transport-ip light-rt/node-transport-ip
                :execute-cache-effects! run-cache-effects-for-file!
                :fetch-keybox-bundle! (fn [eff id sa sf eo rurl] (fetch-keybox-bundle-jvm! eff id sa sf eo rurl))
                :save-state-async! save-light-state-async!
                :dial-p2p-peer! dial-p2p-peer!
                :send-routed-envelopes! ln-shared/send-routed-envelopes!
                :connection-live? light-rt/connection-live?})]
          (ln-shared/start-p2p-ingress-listeners!
           identity opts tcp-port udp-port ingress-peers-atom peer-ice-pwds on-conn-fn
           {:listen-tcp! api/listen-tcp!
            :listen-udp! (fn [uopts cbs]
                           (let [ul (api/listen! uopts cbs)]
                             (jvm-shell/configure-udp-receive-buffer! ul)
                             ul))
            :on-udp-error! (fn [^Exception e]
                             (when state-atom
                               (light-rt/record-conn-diagnostic! state-atom :udp-listen-failed
                                                                 (jvm-shell/sanitize-p2p-diagnostic-info {:port udp-port :error (schema/err-msg e)}))))
            :close! api/close!}))))))

(defn- fetch-relay-pointer-seq-result
  ([raw-relay-url raw-path]
   (fetch-relay-pointer-seq-result raw-relay-url raw-path "bitecho.org/infra" nil))
  ([raw-relay-url raw-path subnet-id]
   (fetch-relay-pointer-seq-result raw-relay-url raw-path subnet-id nil))
  ([raw-relay-url raw-path subnet-id opts]
   (let [id (merge (:identity opts) (select-keys opts [:pubkey-hex :pubkey :privkey-bytes]))
         st-atom (:state-atom opts)]
     (jvm-shell/call-sync-cb!
      #(conn-core/fetch-remote-pointer-seq!
        st-atom id raw-relay-url subnet-id raw-path
        {:bytes-pred bytes?
         :conn-opts opts
         :voucher (:voucher opts)
         :spend-dac-id (:spend-dac-id opts)
         :send-http-rpc! jvm-shell/jvm-http-rpc-sender!
         :url-encode (fn [s] (java.net.URLEncoder/encode (str s) StandardCharsets/UTF_8))
         :parse-json json/read-str
         :http-get-pointer!
         (fn [url {:keys [pk sk subnet]} done]
           (done
            (try
              (let [r (jvm-shell/send-jvm-signed-get! (jvm-shell/default-http-client) st-atom url pk sk "/artifact/v1/pointer" subnet 5000
                                                      (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
                {:status (.statusCode r) :body (.body r)})
              (catch Exception e {:status 0 :error (.getMessage e)}))))}
        %)))))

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

(def ^:private enrich-artifact-cmd-map
  (fn
    ([verb cmd-map] (cli/enrich-artifact-cmd-map verb cmd-map nil jvm-artifact-io))
    ([verb cmd-map default-relay-url]
     (cli/enrich-artifact-cmd-map verb cmd-map default-relay-url jvm-artifact-io))))

(def ^:private post-artifact-to-relay!
  "Uploads blob + pointer to `raw-relay-url` via `ln-shared/post-artifact-to-relay!` (fail-closed, Rule 5)."
  (fn
    ([raw-relay-url verb resp] (post-artifact-to-relay! raw-relay-url verb resp nil))
    ([raw-relay-url verb resp extra-io]
     (try
       (jvm-shell/call-sync-cb!
        (fn [on-final]
          (ln-shared/post-artifact-to-relay!
           raw-relay-url verb resp
           (merge {:bytes-pred bytes?
                   :include-confirmed-replicas? true
                   :kp-sign-fn kp/sign
                   :kp-pk-fn kp/public-key
                   :send-http-rpc! jvm-shell/jvm-http-rpc-sender!
                   :format-rpc-error (fn [base-url rpc-res _r]
                                       {:ok? false :status (or (:status rpc-res) 402) :error "artifact-storage-rpc-failed"
                                        :detail {:endpoint base-url :stage (:stage rpc-res)
                                                 :rpc_error (when-let [re (or (:rpc-error rpc-res) (:error rpc-res))] (name re))}})
                   :legacy-upload!
                   (fn [ctx on-done]
                     (let [client (jvm-shell/default-http-client)]
                       (conn-core/legacy-http-upload-artifact!
                        (assoc ctx
                               :blob-epoch (jvm-shell/synced-epoch-from-state (:storage-rpc-state-snapshot resp))
                               :include-confirmed-replicas? true
                               :parse-json json/read-str
                               :post-http!
                               (fn [url body content-type timeout-ms extra-hdrs done]
                                 (let [r (jvm-shell/http-send! {:client client :url url :method :post :timeout-ms timeout-ms
                                                                :headers (assoc extra-hdrs "Content-Type" content-type)
                                                                :body (if (bytes? body) body (str body))})]
                                   (done {:status (.statusCode r) :body (.body r)}))))
                        on-done)))}
                  extra-io)
           on-final)))
       (catch Exception e
         {:ok? false :error "relay-upload-exception"
          :detail {:endpoint (conn-core/artifact-endpoint-base-url raw-relay-url) :message (.getMessage e)}})))))

(def ^:private maybe-write-artifact-out-file!
  (fn [verb cmd-map resp state-atom]
    (cli/maybe-write-artifact-out-file! verb cmd-map resp state-atom jvm-artifact-io)))

(defn- jvm-upload-blob-with-retry!
  ([^HttpClient client base-url ^bytes raw-bytes content-type expected-cid max-retries]
   (jvm-upload-blob-with-retry! client base-url raw-bytes content-type expected-cid max-retries nil nil))
  ([^HttpClient client base-url ^bytes raw-bytes content-type expected-cid max-retries signer owner-pk]
   (jvm-shell/call-sync-cb!
    #(conn-core/upload-blob-with-retry!
      {:base-url base-url :raw-bytes raw-bytes :content-type content-type
       :expected-cid expected-cid :max-retries max-retries :signer signer :owner-pk owner-pk
       :parse-json json/read-str
       :schedule! (fn [ms f] (Thread/sleep (long ms)) (f))
       :post-blob!
       (fn [url ^bytes bs hdrs done]
         (done
          (try
            (let [resp (jvm-shell/http-send! {:client client :url url :method :post :timeout-ms 30000 :headers hdrs :body bs})]
              {:status (.statusCode resp)
               :body (.body resp)
               :retry-after (some-> (.firstValue (.headers resp) "Retry-After") (.orElse nil))})
            (catch Exception e {:error (.getMessage e)}))))}
      %))))

(defn handle-jvm-artifact-put-chunked!
  "BIP-044 / BIP-017a JVM light-node handler for `artifact-put-chunked`
   via `conn-core/handle-artifact-put-chunked!`."
  [cmd-map state-atom identity relay-url]
  (let [client (-> (HttpClient/newBuilder) (.connectTimeout (Duration/ofSeconds 15)) (.build))
        blob-signer (or (:privkey-bytes identity)
                        (when-let [kprov (:key-provider identity)] #(kp/sign kprov %)))]
    (jvm-shell/call-sync-cb!
     (fn [done]
       (conn-core/handle-artifact-put-chunked!
        cmd-map state-atom identity relay-url
        {:bytes-pred bytes?
         :send-http-rpc! jvm-shell/jvm-http-rpc-sender!
         :resolve-pointer-seq chunk-const/resolve-chunked-pointer-seq
         :schedule-retry! (fn [ms f] (Thread/sleep (long ms)) (f))
         :utf8->bytes fressian/utf8->bytes
         :basename #(.getName (io/file %))
         :file-info (fn [p]
                      (let [f (io/file p)]
                        (if (.exists f)
                          {:exists? true :total-bytes (.length f) :basename (.getName f)}
                          {:exists? false})))
         :upload-legacy-blob! (fn [base-url ^bytes raw-bytes ct cid max-r owner-pk cb]
                                (cb (jvm-upload-blob-with-retry! client base-url raw-bytes ct cid max-r blob-signer owner-pk)))
         :post-legacy-pointer! (fn [base-url ptr on-ptr-done!]
                                 (let [pres (jvm-shell/http-send! {:client client :url (str base-url "/artifact/v1/pointer")
                                                                   :method :post :timeout-ms 15000
                                                                   :headers {"Content-Type" "application/edn"} :body (pr-str ptr)})]
                                   (if (= 200 (.statusCode pres))
                                     (on-ptr-done! {:ok? true})
                                     (on-ptr-done! {:ok? false :status (.statusCode pres) :detail (.body pres)}))))
         :upload-chunks!
         (fn [{:keys [file-path slices upload-one!]} on-chunks-done!]
           (let [total-md (java.security.MessageDigest/getInstance "SHA-256")]
             (with-open [raf (RandomAccessFile. (io/file file-path) "r")]
               (let [up-res
                     (try
                       (loop [remaining slices acc []]
                         (if (empty? remaining)
                           {:ok? true :total-sha256 (fressian/bytes->hex (.digest total-md)) :chunks acc}
                           (let [{:keys [index offset size]} (first remaining)
                                 buf (byte-array size)]
                             (.seek raf offset)
                             (.readFully raf buf)
                             (.update total-md buf)
                             (let [ch-cid (fressian/bytes->hex (crypto/sha256 buf))
                                   ures (jvm-shell/call-sync-cb! #(upload-one! buf "application/octet-stream" ch-cid %))]
                               (if-not (:ok? ures)
                                 {:ok? false :error "chunk-upload-failed" :detail (:error ures)
                                  :extra {"chunk_index" index "chunk_cid" ch-cid}}
                                 (recur (rest remaining) (conj acc {"index" index "cid" ch-cid "size" size})))))))
                       (catch Exception e {:ok? false :error "file-read-failed" :detail (.getMessage e)}))]
                 (on-chunks-done! up-res)))))}
        done)))))

(defn handle-jvm-artifact-get-chunked!
  "BIP-044 / BIP-017a JVM light-node handler for `artifact-get-chunked`
   via `conn-core/handle-artifact-get-chunked!`."
  [cmd-map state-atom identity relay-url]
  (let [client (-> (HttpClient/newBuilder) (.connectTimeout (Duration/ofSeconds 15)) (.build))
        id-pk (or (:pubkey-hex identity) (:pubkey identity))
        id-sk (:privkey-bytes identity)
        http-get! (fn [url path sub timeout-ms cb]
                    (cb (try
                          (let [resp (jvm-shell/send-jvm-signed-get! client state-atom url id-pk id-sk path sub timeout-ms
                                                                     (HttpResponse$BodyHandlers/ofByteArray))]
                            {:status (.statusCode resp) :bytes (.body resp)})
                          (catch Exception e {:status 0 :error (.getMessage e)}))))]
    (jvm-shell/call-sync-cb!
     (fn [done]
       (conn-core/handle-artifact-get-chunked!
        cmd-map state-atom identity relay-url
        {:bytes-pred bytes?
         :send-http-rpc! jvm-shell/jvm-http-rpc-sender!
         :url-encode #(java.net.URLEncoder/encode (str %) "UTF-8")
         :http-get! http-get!
         :bytes->utf8 #(String. ^bytes % StandardCharsets/UTF_8)
         :parse-json-bytes #(json/read-str (String. ^bytes % StandardCharsets/UTF_8))
         :pointer-lookup-err "pointer-not-found"
         :missing-target-err "pointer-not-found"
         :fetch-and-assemble!
         (fn [{:keys [chunks expected-sha out-file fetch-blob!]} on-assembled!]
           (let [md (java.security.MessageDigest/getInstance "SHA-256")
                 tmp-file (when out-file (io/file (str out-file ".tmp." (System/currentTimeMillis))))
                 fos-ref (volatile! nil)
                 cleanup! (fn [del?]
                            (when-let [^java.io.FileOutputStream fos @fos-ref]
                              (try (.close fos) (catch Exception _ nil))
                              (vreset! fos-ref nil))
                            (when (and del? tmp-file) (try (.delete tmp-file) (catch Exception _ nil))))]
             (on-assembled!
              (try
                (when tmp-file (vreset! fos-ref (java.io.FileOutputStream. tmp-file)))
                (let [err (loop [rem chunks]
                            (when (seq rem)
                              (let [ch (first rem)
                                    cid (get ch "cid")
                                    {:keys [ok? status bytes error]} (jvm-shell/call-sync-cb! #(fetch-blob! cid %))]
                                (if (and ok? bytes (= (alength ^bytes bytes) (long (get ch "size")))
                                         (= (fressian/bytes->hex (crypto/sha256 bytes)) cid))
                                  (do (.update md ^bytes bytes)
                                      (when-let [^java.io.FileOutputStream fos @fos-ref] (.write fos ^bytes bytes))
                                      (recur (rest rem)))
                                  {:ok? false :error "chunk-fetch-failed" :detail error :extra {"chunk_cid" cid "status" status}}))))]
                  (cleanup! (boolean err))
                  (if err
                    err
                    (let [got-sha (fressian/bytes->hex (.digest md))]
                      (if (not= got-sha expected-sha)
                        (do (cleanup! true) {:ok? false :error "total-sha256-mismatch" :detail (str got-sha "!=" expected-sha)})
                        (do (when tmp-file
                              (Files/move (.toPath tmp-file) (.toPath (io/file out-file))
                                          (into-array StandardCopyOption [StandardCopyOption/REPLACE_EXISTING])))
                            {:ok? true :got-sha got-sha})))))
                (catch Exception e
                  (cleanup! true)
                  {:ok? false :error "assemble-failed" :detail (.getMessage e)})))))}
        done)))))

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
        rpc-opts {:identity identity
                  :pubkey-hex (or (:pubkey-hex identity) (:pubkey identity))
                  :privkey-bytes (:privkey-bytes identity)}
        fetch-remote!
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
                    (:ok? res) (cb {:ok? true :bytes (:bytes res)})
                    (and (some? max-bytes) (= "vcs-checkout-too-large" (:error res)))
                    (cb {:ok? false :error-kw :vcs-checkout-too-large :detail {:cid norm-cid :bytes (:bytes res) :max-bytes max-bytes}})
                    (= "blob-cid-mismatch" (:error res))
                    (cb {:ok? false :error-kw :vcs-blob-hash-mismatch :detail {:cid norm-cid :actual (:actual-cid res)}})
                    :else (recur (rest rem))))))))]
    {:read-cache-blob!
     (fn [cid]
       (if-let [r (when state-dir (hydrate-cache-blob! state-dir cid state-atom))]
         (if (:ok? r) {:ok? true :bytes (get-in r [:blob :blob/bytes])} {:ok? false})
         {:ok? false}))
     :write-cache-blob! (fn [cid bs] (when state-dir (jvm-shell/write-cache-blob! state-dir cid bs)))
     :fetch-remote-blob! (fn [urls cid sub-id cb] (fetch-remote! urls cid sub-id nil cb))
     :fetch-remote-blob-bounded! fetch-remote!
     :put-remote-artifact!
     (fn [rurl blob ptr sub-id id-map st-snap cb]
       (cb (post-artifact-to-relay!
            rurl "artifact-put"
            {"ok" true "blob" blob "pointer" ptr "subnet_id" sub-id
             :blob-auth-identity id-map
             :storage-rpc-state-snapshot (select-keys st-snap conn-core/env2-snapshot-keys)})))
     :fetch-remote-pointer-seq!
     (fn [rurl sub-id ptr-path cb]
       (cb (fetch-relay-pointer-seq-result rurl ptr-path sub-id {:state-atom state-atom :identity identity})))
     :walk-import-dir!
     (fn [in-dir limits]
       (let [nofollow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS])
             empty-link-opts (into-array LinkOption [])]
         (light-rt/walk-vcs-import-dir!
          in-dir limits
          {:init-root (fn [dir-str]
                        (let [root-p (.toPath (io/file dir-str))]
                          (if (or (not (Files/exists root-p nofollow))
                                  (Files/isSymbolicLink root-p)
                                  (not (Files/isDirectory root-p nofollow)))
                            {:ok? false}
                            {:ok? true
                             :abs-root (.toAbsolutePath (.normalize root-p))
                             :real-root (.toRealPath root-p empty-link-opts)})))
           :real-path (fn [^java.nio.file.Path p] (try (.toRealPath p empty-link-opts) (catch Exception _ nil)))
           :within-root? (fn [^java.nio.file.Path rp ^java.nio.file.Path rr] (.startsWith rp rr))
           :list-children (fn [^java.nio.file.Path cur]
                            (mapv (fn [^java.io.File cf] {:name (.getName cf) :path (.normalize (.toPath cf))})
                                  (or (.listFiles (.toFile cur)) [])))
           :rel-path (fn [^java.nio.file.Path abs-root ^java.nio.file.Path cp]
                       (str/replace (str (.relativize abs-root (.toAbsolutePath cp))) "\\" "/"))
           :stat-child (fn [^java.nio.file.Path cp]
                         {:symlink? (Files/isSymbolicLink cp)
                          :dir? (Files/isDirectory cp nofollow)
                          :file? (Files/isRegularFile cp nofollow)
                          :abs-dir (.toAbsolutePath cp)})
           :read-regular (fn [cp rel max-file]
                           (read-jvm-regular-path-nofollow-bounded
                            cp rel max-file :vcs-file-too-large :vcs-invalid-source-dir))})))
     :read-patch-file!
     (fn [patch-file max-bytes]
       (try
         (let [rd (read-jvm-regular-path-nofollow-bounded
                   (.toPath (io/file (str patch-file))) (str patch-file) max-bytes :vcs-patch-too-large :vcs-patch-read-failed)]
           (if-not (:ok? rd) rd {:ok? true :diff (String. ^bytes (:bytes rd) StandardCharsets/UTF_8)}))
         (catch Exception e
           {:ok? false :error :vcs-patch-read-failed :detail {:message (.getMessage e)}})))}))

(defn handle-jvm-vcs!
  "BIP-052 Phase A JVM light-node handler for `vcs` (`fetch`, `import`, `apply`, `checkout`, `export-git`)."
  [cmd-map state-atom identity state-file relay-url]
  (let [p (promise)]
    (light-rt/execute-vcs-async!
     cmd-map state-atom identity state-file relay-url
     (make-jvm-vcs-io state-file state-atom identity)
     #(deliver p %))
    @p))

(defn- make-jvm-artifact-io-callbacks
  [get-ctx-fn]
  {:enrich-artifact-cmd-map
   (fn
     ([verb m] (enrich-artifact-cmd-map verb m))
     ([verb m rurl]
      (let [eff-v (cli/effective-artifact-domain-verb verb m)
            art-io (if (= eff-v "artifact-put")
                     (dissoc jvm-artifact-io :fetch-relay-pointer-seq)
                     (assoc jvm-artifact-io
                            :fetch-relay-pointer-seq
                            (fn [r p & [s]]
                              (let [{:keys [id state-atom]} (get-ctx-fn)]
                                (fetch-relay-pointer-seq r p s {:state-atom state-atom :identity id})))))]
        (cli/enrich-artifact-cmd-map verb m rurl art-io))))
   :fetch-remote-pointer-seq! (fn [rurl sub-id ptr-path cb]
                                (let [{:keys [id state-atom]} (get-ctx-fn)]
                                  (cb (fetch-relay-pointer-seq-result rurl ptr-path sub-id {:state-atom state-atom :identity id}))))
   :hydrate-state-for-read! (fn [sf sa verb m urls on-done]
                              (let [ident (:id (get-ctx-fn))]
                                (on-done (maybe-hydrate-state-for-read!
                                          (or (.getParent (io/file sf)) ".") sa verb m urls
                                          (merge {:identity ident} (select-keys ident [:pubkey-hex :privkey-bytes]))))))
   :hydrate-pointer-readthrough! (fn [sa verb m urls on-done]
                                   (on-done (hydrate-pointer-readthrough! sa verb m urls {:identity (:id (get-ctx-fn))})))
   :post-artifact! #(let [o {:state-atom (:state-atom (get-ctx-fn))}] (%4 (post-artifact-to-relay! %1 %2 %3 o)))
   :post-artifact-fire-and-forget! #(post-artifact-to-relay! %1 %2 %3 {:state-atom (:state-atom (get-ctx-fn))})
   :execute-cache-effects! run-cache-effects-for-file!
   :maybe-write-artifact-out-file! maybe-write-artifact-out-file!
   :execute-planned-effects! (fn [sa verb m res rurl on-done]
                               (conn-core/execute-planned-effects!
                                sa verb m res rurl
                                {:replicate-pointer! (fn [sa' v r ru done] (done (replicate-published-pointer! sa' v r ru)))
                                 :post-directory! (fn [eff ru done] (done (jvm-shell/post-directory-register! eff ru)))
                                 :merge-and-commit? true}
                                on-done))})

(defn handle-serve-line!
  "Processes a single STDIN, --cmd-file JSON line, or control-socket command map in serve mode,
   delegating shared orchestration to `bitecho.shell.light-node-shared/handle-serve-line!`."
  [cmd-or-line ctx]
  (let [{:keys [out-writer events-out]} ctx
        emit! (fn [payload] (jvm-shell/emit-json-line! out-writer payload events-out))]
    (ln-shared/handle-serve-line!
     cmd-or-line
     ctx
     (merge
      (make-jvm-artifact-io-callbacks #(hash-map :id (:identity ctx) :state-atom (:state-atom ctx)))
      {:emit! emit!
       :parse-json jvm-shell/parse-json-safe
       :resolve-relay-url #(light-rt/resolve-effective-relay-url %2 %1 (jvm-shell/infer-bootstrap-relay-url %1 %2))
       :send-http-rpc! jvm-shell/jvm-http-rpc-sender!
       :sync-account! (jvm-shell/cps maybe-sync-account-state!)
       :fetch-directory-descriptor! (jvm-shell/cps jvm-shell/fetch-directory-descriptor!)
       :handle-stage-c-verb! (jvm-shell/cps handle-jvm-stage-c-verb!)
       :handle-faucet-claim! (jvm-shell/cps jvm-shell/handle-jvm-faucet-claim!)
       :handle-statusz! (jvm-shell/cps handle-jvm-statusz!)
       :handle-artifact-put-chunked! (jvm-shell/cps handle-jvm-artifact-put-chunked!)
       :handle-artifact-get-chunked! (jvm-shell/cps handle-jvm-artifact-get-chunked!)
       :handle-vcs! (jvm-shell/cps handle-jvm-vcs!)
       :build-runtime-ctx jvm-shell/build-light-runtime-ctx
       :fetch-keybox-bundle! fetch-keybox-bundle-jvm!
       :dial-p2p-peer! dial-p2p-peer!
       :maybe-wait-open! (fn [resp sid wms sa copts rurl em on-done]
                           (ln-shared/maybe-wait-open!
                            resp sid wms sa copts rurl em on-done
                            {:sleep-ms! #(Thread/sleep (long %))
                             :poll-relay! #(poll-relay-envelopes! %1 %2 %3 nil)}))
       :connection-live? light-rt/connection-live?
       :send-routed-envelopes! ln-shared/send-routed-envelopes!
       :send-all-envelopes! light-rt/send-all-envelopes!
       :send-all-envelopes-async! jvm-shell/send-all-envelopes-async!
       :reconnect-cps! #(%2 (try (%1) (catch Exception _ nil)))
       :connect-validators! (jvm-shell/cps connect-validators!)
       :apply-conn-event! jvm-shell/apply-conn-event!
       :sync-conn-diagnostics! jvm-shell/sync-conn-diagnostics!
       :save-state-async! save-light-state-async!
       :mirror-to-relay! (fn [rurl catom sa envs on-done]
                           (ln-shared/mirror-envelopes-to-relay!
                            rurl catom sa envs
                            (fn [u env o cb] (cb (submit-relay-envelope! u env o)))
                            on-done))}))))

(defn post-control-request!
  "Sends a JSON command map or {\"argv\": [...]} payload to http://127.0.0.1:<port>/ctl."
  [port token payload-map timeout-ms]
  (jvm-shell/jvm-post-ctl-http!
   port token payload-map timeout-ms
   (fn [{:keys [ok? status body error]}]
     (if-not ok?
       (throw (ex-info (or error "control-request-failed") {:port port}))
       (if (= status 200)
         (try (json/read-str body) (catch Exception _ {"ok" false "error" "invalid-json" "raw" body}))
         {"ok" false "status" status "error" body})))))

(def start-control-server!
  "Starts loopback-only (127.0.0.1) control HTTP server on control-port (default 5020 or ephemeral).
   Writes <state-dir>/control.json with 0600 permissions."
  (fn [state-dir ctx conn-opts]
    (let [req-port (int (or (:control-port conn-opts) 5020))
          server (try
                   (HttpServer/create (InetSocketAddress. "127.0.0.1" req-port) 0)
                   (catch Exception e
                     (binding [*out* *err*]
                       (println (str "WARN: Failed to bind control server to 127.0.0.1:" req-port " (" (.getMessage e) "). Falling back to ephemeral port.")))
                     (when-let [st (:state-atom ctx)]
                       (conn-core/inc-diag! st :control-port-bind-failed))
                     (try
                       (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
                       (catch Exception e2
                         (binding [*out* *err*]
                           (println (str "ERROR: Failed to bind control server to ephemeral port: " (.getMessage e2))))
                         (when-let [st (:state-atom ctx)]
                           (conn-core/inc-diag! st :control-server-bind-fatal))
                         (throw e2)))))
          actual-port (.getPort (.getAddress server))
          token (basalt/bytes->hex (crypto/random-bytes 32))
          ctrl-file (io/file state-dir "control.json")
          raw-events-out (or (:events-out conn-opts) (:events-out ctx))
          canon-events-out (when (schema/non-blank-str? raw-events-out)
                             (.getCanonicalPath (io/file raw-events-out)))
          state-atom (:state-atom ctx)
          _ (when state-atom (swap! state-atom assoc :events-out canon-events-out))
          ctrl-info (light-rt/build-control-json-info actual-port token (jvm-shell/extract-pid) canon-events-out)
          send-resp! (fn [exchange status payload]
                       (let [resp-bytes (.getBytes (json/write-str payload) "UTF-8")]
                         (.sendResponseHeaders exchange (int status) (alength resp-bytes))
                         (with-open [os (.getResponseBody exchange)]
                           (.write os resp-bytes))))
          executor (Executors/newCachedThreadPool (jvm-shell/daemon-thread-factory "bitecho-control-http"))
          handler (reify HttpHandler
                    (handle [_ exchange]
                      (try
                        (let [v (light-rt/validate-ctl-http-request
                                 {:method (.getRequestMethod exchange)
                                  :path (.getPath (.getRequestURI exchange))
                                  :auth-hdr (.getFirst (.getRequestHeaders exchange) "Authorization")
                                  :expected-token token})]
                          (if-not (:ok? v)
                            (send-resp! exchange (:status v) (:body v))
                            (let [body-str (with-open [is (.getRequestBody exchange)] (slurp is :encoding "UTF-8"))
                                  cmd-map (jvm-shell/normalize-ctl-request-map (jvm-shell/parse-json-safe body-str))]
                              (if-not (and (map? cmd-map) (contains? cmd-map "cmd"))
                                (send-resp! exchange 400 {"ok" false "error" "malformed-command"})
                                (let [ctl-t0 (System/currentTimeMillis)
                                      cmd-lock (or (:cmd-lock ctx) (:serve-cmd-lock ctx) (Object.))
                                      res (cond
                                            (contains? #{"wait" "wait-event"} (get cmd-map "cmd"))
                                            (ln-shared/run-ctl-wait-sync!
                                             cmd-map state-atom
                                             {:try-pop-ready! (fn [wait-req]
                                                                (locking cmd-lock
                                                                  (when (light-rt/ctl-wait-has-matching-event? @state-atom wait-req)
                                                                    (handle-serve-line! cmd-map ctx))))
                                              :exec-cmd! (fn [cm] (locking cmd-lock (handle-serve-line! cm ctx)))
                                              :daemon-running? (when-let [dr (:daemon-running? ctx)] #(deref dr))
                                              :sleep! #(Thread/sleep (long %))})

                                            (light-rt/off-lock-ctl-cmd? cmd-map)
                                            (handle-serve-line! cmd-map ctx)

                                            :else
                                            (let [raw-res (locking cmd-lock (handle-serve-line! cmd-map ctx))
                                                  sid (schema/kget raw-res "session_id" :session-id)
                                                  explicit-wait (schema/kget cmd-map "wait_open_ms" "wait-open-ms" :wait-open-ms)
                                                  live-net? (and (:conn-atom ctx) (light-rt/connection-live? @(:conn-atom ctx) @state-atom))
                                                  wait-ms (schema/long0 explicit-wait (if live-net? 3000 0))]
                                              (if (and (= (get cmd-map "cmd") "offer") (true? (get raw-res "ok")) (string? sid))
                                                (do
                                                  (when (and (pos? wait-ms) live-net?)
                                                    (let [deadline (+ (System/currentTimeMillis) wait-ms)]
                                                      (loop []
                                                        (when (and (not= (get-in @state-atom [:sessions sid :state]) "open")
                                                                   (< (System/currentTimeMillis) deadline))
                                                          (try (Thread/sleep 25) (catch InterruptedException _ nil))
                                                          (recur)))))
                                                  (assoc raw-res "session_phase" (or (get-in @state-atom [:sessions sid :state]) "initiating")))
                                                raw-res)))]
                                  (jvm-shell/record-ctl-latency! (max 0 (- (System/currentTimeMillis) ctl-t0)) state-atom (:ctl-warn-ms conn-opts))
                                  (send-resp! exchange 200 res))))))
                        (catch Exception e
                          (when state-atom
                            (conn-core/inc-diag! state-atom :control-server-error))
                          (try
                            (send-resp! exchange 500 {"ok" false "error" "internal-server-error" "message" (or (.getMessage e) (str (class e)))})
                            (catch Exception _ nil))))))]
      (.createContext server "/ctl" handler)
      (.setExecutor server executor)
      (.start server)
      (jvm-shell/write-atomic-fsync! (.getPath ctrl-file) (.getBytes (json/write-str ctrl-info) StandardCharsets/UTF_8))
      {:server server
       :port actual-port
       :token token
       :control-file ctrl-file
       :stop! (fn []
                (try (.stop server 0) (catch Exception _ nil))
                (try (.shutdownNow executor) (catch Exception _ nil))
                (when (.exists ctrl-file)
                  (try (.delete ctrl-file) (catch Exception _ nil))))})))

(def run-ctl!
  "Executes a CLI command against a running light-node daemon via loopback control socket."
  (fn [opts]
    (let [out-writer (PrintWriter. System/out true)]
      (light-rt/run-ctl!
       opts
       {:emit! (fn [p] (jvm-shell/emit-json-line! out-writer p))
        :emit-raw! (fn [s] (.println out-writer s))
        :finish! (fn [r _code] r)
        :write-utf8! (fn [path content]
                       (try
                         (jvm-shell/write-atomic-fsync! (str path) (.getBytes (str content) StandardCharsets/UTF_8))
                         {:ok? true}
                         (catch Exception e {:ok? false :error (.getMessage e)})))
        :control-exists? (fn [sd] (.exists (io/file sd "control.json")))
        :read-control-json (fn [sd]
                             (try (json/read-str (slurp (io/file sd "control.json")))
                                  (catch Exception e {"error" (.getMessage e)})))
        :read-cmd-file-json (fn [cf]
                              (let [f (io/file cf)]
                                (when (.exists f)
                                  (try (json/read-str (slurp f)) (catch Exception _ nil)))))
        :build-cmd-map jvm-shell/build-one-shot-cmd-map
        :parse-json-or-raw (fn [s] (try (json/read-str s) (catch Exception _ s)))
        :http-post-ctl! jvm-shell/jvm-post-ctl-http!}))))

(def run-auto-sync-tick!
  "Executes a single non-blocking background chain-state quorum sync tick driven by
   `bitecho.shell.light-node-shared/run-auto-sync-tick!`."
  (fn [state-atom bootstrap identity state-file conn-opts]
    (let [sync-atom (or (:sync-atom conn-opts)
                        (rt-adapter/init-atom-cursor!
                         jvm-shell/jvm-light-runtime-atom [:auto-sync-fallback]
                         (sync-core/init-sync-state
                          {:interval-ms (or (:sync-interval-ms conn-opts) sync-core/default-sync-interval-ms)
                           :stall-threshold-ms (or (:stall-threshold-ms conn-opts) sync-core/default-stall-threshold-ms)})))]
      (ln-shared/run-auto-sync-tick!
       state-atom bootstrap identity state-file conn-opts sync-atom
       {:check-fd-pressure! jvm-shell/check-jvm-fd-pressure!
        :sync-account! (fn [sa bs pk sk opts on-res]
                         (on-res (try
                                   (maybe-sync-account-state! sa bs pk sk opts)
                                   (catch Exception e
                                     {:ok? false :error (or (.getMessage e) "auto-sync-tick-failed")}))))
        :connection-live? light-rt/connection-live?
        :send-all-envelopes! light-rt/send-all-envelopes!
        :send-all-envelopes-async! jvm-shell/send-all-envelopes-async!
        :reconnect-cps! (fn [rfn on-reconn] (on-reconn (rfn)))
        :apply-conn-event! jvm-shell/apply-conn-event!
        :sync-conn-diagnostics! jvm-shell/sync-conn-diagnostics!
        :save-state-async! save-light-state-async!}))))

(defn check-single-instance-lock
  "OS-atomic single-instance serve/driver guard (`BIP-022` Row 10 / `BIP-010` / `P-OPS-3`, Rules 4 & 5),
   delegating state-machine orchestration to `ln-shared/acquire-serve-lock!`."
  ([state-dir]
   (check-single-instance-lock state-dir nil))
  ([state-dir {:keys [current-pid pid-alive-fn timestamp-ms state token]}]
   (locking jvm-shell/single-instance-lock-guard
     (let [dir (io/file (or state-dir "."))]
       (ln-shared/acquire-serve-lock!
        state-dir
        {:current-pid (schema/long0 current-pid (jvm-shell/current-jvm-pid))
         :token (or token (jvm-shell/generate-lock-token))
         :pid-alive-fn (or pid-alive-fn jvm-shell/default-pid-alive?)
         :timestamp-ms (schema/long0 timestamp-ms (System/currentTimeMillis))
         :runtime "jvm"
         :duplicate-error "already-running"
         :include-fallback-diag? true
         :track-state-diags? true
         :state state
         :state-dir-abs (.getAbsolutePath dir)}
        jvm-shell/jvm-serve-lock-io)))))

(def acquire-serve-lock!
  "Acquires the OS-atomic single-instance lock for `state-dir`."
  (fn
    ([state-dir] (check-single-instance-lock state-dir nil))
    ([state-dir opts] (check-single-instance-lock state-dir opts))))

(def reconcile-boot-mode-b-floors!
  "Reconciles durable `:mode-b-floors` at JVM boot (`W2.3`, `Prism seq 51 L1/L2`) via
   canonical `light-rt/reconcile-boot-mode-b-floors!`."
  (fn [state-file state-dir initial-state active-generation opts]
    (light-rt/reconcile-boot-mode-b-floors!
     state-file state-dir initial-state active-generation opts
     {:inspect-marker! jvm-shell/inspect-lkg-recovery-marker-jvm
      :file-exists? #(.exists (io/file %))
      :save-state! jvm-shell/save-light-state!
      :unlink-and-fsync-marker!
      (fn [^java.io.File mf]
        (Files/deleteIfExists (.toPath mf))
        (when-let [p (.getParent (.toPath mf))]
          (try
            (with-open [dch (FileChannel/open p (into-array StandardOpenOption [StandardOpenOption/READ]))]
              (.force dch true))
            (catch Exception _ nil))))})))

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
                     {:ok? true :locked-pid (jvm-shell/current-jvm-pid)}
                     (acquire-serve-lock! state-dir opts)))]
    (cond
      (not (:ok? tr-boot))
      (let [err-code (or (:error tr-boot) :trusted-root-manifest-unavailable)]
        (swap! jvm-shell/jvm-light-runtime-atom update-in [:state-load-diagnostics err-code] jvm-shell/inc0)
        (jvm-shell/emit-json-line! out-writer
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
        (jvm-shell/emit-json-line! out-writer
                                   (light-rt/build-duplicate-serve-error-event lock-res (str (io/file state-dir "serve.lock")))
                                   events-out)
        lock-res)

      :else
      (let [my-lock-pid (:locked-pid lock-res)
            my-lock-token (:token lock-res)
            lock-state (:lock-state lock-res)
            _ (when (:reclaimed-stale-lock? lock-res)
                (jvm-shell/emit-json-line! out-writer
                                           {"event" "stale-serve-lock-reclaimed" "stale_pid" (:stale-pid lock-res) "pid" my-lock-pid}
                                           events-out))
            state-file (str (io/file state-dir "state.fressian"))
            cmd-file (:cmd-file opts)
            identity (jvm-shell/load-or-create-light-identity! state-dir opts)
            bootstrap (discovery/load-bootstrap-descriptor!
                       (:bootstrap opts)
                       (light-rt/bootstrap-load-opts opts))
            _ (swap! jvm-shell/jvm-light-runtime-atom assoc :serve
                     {:load-diags []
                      :state nil
                      :conn (jvm-shell/init-conn-state)
                      :conn-opts nil
                      :sync nil
                      :mdns nil
                      :p2p-peers {}
                      :ingress-peers {}
                      :peer-ice-pwds {:order []}
                      :cas-retry (state-root/init-cas-retry-window)
                      :state-root nil
                      :cleaned-flag false
                      :started-res {}
                      :daemon-running? true})
            cursor #(rt-adapter/make-atom-cursor jvm-shell/jvm-light-runtime-atom [:serve %])
            load-diags-atom (cursor :load-diags)
            loaded-state (load-light-state! state-file
                                            (cond-> {:diagnostics-atom load-diags-atom}
                                              (some? (:min-free-disk-bytes opts)) (assoc :min-free-disk-bytes (:min-free-disk-bytes opts))))
            hyd (light-rt/hydrate-startup-state loaded-state identity bootstrap opts
                                                {:reset-network-state? (boolean (:reset-network-state? opts))})
            _ (when-not (:ok? hyd)
                (jvm-shell/emit-json-line! out-writer (:blocked-event hyd) events-out)
                (throw (ex-info "Cross-network subnet switch blocked (pass --reset-network-state to override)"
                                {:error :cross-network-subnet-switch-blocked})))
            _ (doseq [ev (:stdout-events hyd)] (jvm-shell/emit-json-line! out-writer ev events-out))
            initial-state0 (jvm-shell/apply-jvm-startup-diagnostics! (:state hyd) identity @load-diags-atom)
            _ (jvm-shell/err-json! (:security-flags-event hyd))
            active-gen (long (or (:release-generation tr-boot)
                                 (:release-generation state-root/bundled-trusted-root-manifest)
                                 1))
            floor-rec (reconcile-boot-mode-b-floors! state-file state-dir initial-state0 active-gen opts)
            _ (when-not (:ok? floor-rec)
                (let [ferr (or (:error floor-rec) :mode-b-floor-release-generation-mismatch)]
                  (swap! jvm-shell/jvm-light-runtime-atom update-in [:state-load-diagnostics ferr] jvm-shell/inc0)
                  (jvm-shell/emit-json-line! out-writer
                                             {"ok" false
                                              "event" "diagnose"
                                              "reason" (name ferr)
                                              "halt_crash_loop" true
                                              "recovery_required" true}
                                             events-out)
                  (throw (ex-info "Mode B release-generation rollback blocked without --lkg-recovery"
                                  {:error ferr :halt-crash-loop? true}))))
            arch-rec (light-rt/reconcile-archival-startup! (:state floor-rec) identity {})
            initial-state (:state arch-rec)
            _ (when (or (:needs-save? hyd) (not= (:state floor-rec) initial-state))
                (try (jvm-shell/save-light-state! state-file initial-state) (catch Exception _)))
            key-provider (rt-adapter/resolve-key-provider identity)
            jsh (jvm-shell/create-jvm-shell
                 {:state-file state-file
                  :allow-memory-only? (boolean (:embedded? opts))
                  :key-provider key-provider
                  :on-cas #(jvm-shell/exec-jvm-cas! state-dir %)
                  :on-telemetry (fn [item]
                                  (when-let [c (or (get-in item [:diagnostic :code]) (:op item))]
                                    (swap! jvm-shell/jvm-light-runtime-atom update :telemetry fx/record-diag c)))})
            rt (runtime/create-runtime initial-state jsh)
            jsh-handlers (kernel-exec/make-shell-exec-handlers jsh)
            step-runtime! (fn [ev]
                            (kernel-exec/step-and-exec!
                             (:state-atom rt) kernel/step-one ev jsh-handlers
                             {:on-diagnose! #(swap! jvm-shell/jvm-light-runtime-atom update :telemetry fx/record-diag (or (:code %) :diagnose))}))
            _ (swap! jvm-shell/jvm-light-runtime-atom update :serve assoc :state initial-state :jvm-shell jsh :runtime rt)
            state-atom (cursor :state)
            _ (swap! state-atom hub-ops/enable-peer-devops-admin-policy (:enable-peer-devops-admin? opts))
            _ (swap! state-atom hub-ops/enable-plugin-rpc-policy (:enable-plugin-rpc? opts) (:plugin-allow-describe? opts))
            _ (when (and (:pending-corrupt-auto-restore? @state-atom) (not= (:connect? opts) false))
                (maybe-auto-restore-corrupt-state!
                 state-atom identity state-file
                 (light-rt/resolve-effective-relay-url opts bootstrap (jvm-shell/infer-bootstrap-relay-url bootstrap opts))
                 opts))
            conn-atom (cursor :conn)
            daemon-running? (cursor :daemon-running?)
            p2p-peers-atom (cursor :p2p-peers)
            ingress-peers-atom (cursor :ingress-peers)
            peer-ice-pwds (cursor :peer-ice-pwds)
            cleaned-flag (cursor :cleaned-flag)
            started-res (cursor :started-res)
            _ (reset! started-res
                      {:cleaned-flag cleaned-flag
                       :daemon-running? daemon-running?
                       :release-lock! #(jvm-shell/release-serve-lock! state-dir my-lock-pid my-lock-token)
                       :p2p-peers-atom p2p-peers-atom
                       :ingress-peers-atom ingress-peers-atom
                       :peer-ice-pwds peer-ice-pwds
                       :conn-atom conn-atom
                       :apply-conn-event! jvm-shell/apply-conn-event!
                       :on-dissoc-serve-conn! #(swap! jvm-shell/jvm-light-runtime-atom update :serve-conn-atoms dissoc state-atom)})]
        (swap! jvm-shell/jvm-light-runtime-atom assoc-in [:serve-conn-atoms state-atom] conn-atom)
        (try
          (let [_ (ln-shared/load-transport-floor!
                   conn-atom state-dir nil
                   {:apply-conn-event! jvm-shell/apply-conn-event!
                    :floor-file-path #(.getPath (io/file % "transport-floor.edn"))
                    :file-exists? #(.exists (io/file %))
                    :read-utf8! slurp})
                devops-reply-fn! (light-rt/make-serve-rpc-reply-fn
                                  {:state-atom state-atom :conn-atom conn-atom :identity identity
                                   :state-file state-file :opts opts
                                   :handle-cmd-fn hub-dispatch/handle-command
                                   :build-cmd-opts-fn ln-shared/build-cmd-opts
                                   :send-routed! ln-shared/send-routed-envelopes!
                                   :save-state-async! save-light-state-async!})
                event-out (fn [ev]
                            (jvm-shell/emit-json-line! out-writer ev events-out)
                            (when (and (:enable-peer-devops-admin? opts)
                                       (= "peer-rpc-exec-request" (get ev "event"))
                                       (str/starts-with? (str (get ev "op")) "devops/"))
                              (ln-shared/handle-devops-rpc-exec-request!
                               opts devops-reply-fn! ev
                               #(light-rt/execute-structured-devops-plan!
                                 %1 %2 %3 %4 %5 jvm-shell/run-bounded-devops-process!))))
                serve-cmd-lock (Object.)
                conn-opts-atom (cursor :conn-opts)
                reconnect-fn #(ln-shared/run-serve-reconnect!
                               state-atom conn-atom conn-opts-atom identity bootstrap
                               {:apply-conn-event! jvm-shell/apply-conn-event!
                                :connect-validators! (fn [id bs copts on-done] (on-done (connect-validators! id bs copts)))
                                :sync-conn-diagnostics! jvm-shell/sync-conn-diagnostics!
                                :build-recovery-envelopes light-rt/build-reconnect-recovery-envelopes
                                :send-all-envelopes! light-rt/send-all-envelopes!
                                :send-all-envelopes-async! jvm-shell/send-all-envelopes-async!}
                               clojure.core/identity)
                mdns-host (mdns/generate-mdns-hostname)
                lan-ip (jvm-shell/detect-lan-ipv4)
                {:keys [tcp-port udp-port]} (jvm-shell/resolve-p2p-ingress-ports opts)
                stun-servers (or (stun-proto/parse-stun-server-list (:stun-servers opts))
                                 (stun-proto/extract-bootstrap-stun-servers bootstrap))
                default-cands (stun-proto/build-light-node-p2p-candidates
                               {:mdns-host mdns-host :lan-ip lan-ip :udp-port udp-port :tcp-port tcp-port})
                sync-interval-ms (max 1000 (schema/long0 (:sync-interval-ms opts) sync-core/default-sync-interval-ms))
                sync-atom (cursor :sync)
                _ (reset! sync-atom (sync-core/init-sync-state
                                     {:interval-ms sync-interval-ms
                                      :stall-threshold-ms (or (:stall-threshold-ms opts) sync-core/default-stall-threshold-ms)
                                      :enabled? (boolean (:auto-sync? opts true))}))
                _ (swap! state-atom assoc
                         :mdns-hostname mdns-host :lan-ip lan-ip :default-p2p-candidates default-cands
                         :runtime-ctx {:runtime :jvm :lock-state lock-state :sync-state @sync-atom})
                mdns-svc (try (mdns/start-mdns-service! {:initial-hosts {mdns-host lan-ip}}) (catch Exception _ nil))
                _ (when mdns-svc (swap! started-res assoc :stop-mdns! #(mdns/stop-mdns-service! mdns-svc)))
                probe-relay-cap-async! (fn [probe-url cb]
                                         (future
                                           (try
                                             (cb (query-statusz!
                                                  state-atom
                                                  (assoc opts
                                                         :identity identity
                                                         :relay-url probe-url
                                                         :relay-only? (boolean (:relay-only? opts)))))
                                             (catch Exception _ (cb {:ok? false})))))
                _ (when-let [rurl (or (:relay-url opts) (:relay-url @state-atom))]
                    (ln-shared/maybe-probe-relay-env2-cap!
                     state-atom opts rurl (System/currentTimeMillis) probe-relay-cap-async!))
                stop-updater! (when (:auto-update-pointer opts)
                                (updater/start-jvm-auto-updater!
                                 (merge opts
                                        {:node-id (or (:peer-id identity) "jvm-light-node")
                                         :pointer-url (:auto-update-pointer opts)
                                         :poll-interval-ms (:auto-update-interval-ms opts)
                                         :prefer-manifest-first? true
                                         :mesh-connected-fn #(fn? (:send-fn @conn-atom))
                                         :mesh-chunk-fetch-fn #(fetch-mesh-chunks-jvm! conn-atom identity %1 (merge opts %2 {:state-atom state-atom :identity identity}))
                                         :state-dir state-dir
                                         :current-epoch-fn #(:finalized-epoch @state-atom)
                                         :on-event event-out
                                         :on-verified-pointer (fn [ptr]
                                                                (ln-shared/apply-config-pointer-env2-override! state-atom ptr)
                                                                (when-let [rurl (or (:relay-url opts) (:relay-url @state-atom))]
                                                                  (ln-shared/maybe-probe-relay-env2-cap!
                                                                   state-atom opts rurl (System/currentTimeMillis) probe-relay-cap-async!)))
                                         :stop-node-fn! #(try (jvm-shell/save-light-state! state-file @state-atom) (catch Exception _ nil))})))
                _ (when stop-updater!
                    (swap! started-res assoc :stop-updater! stop-updater!)
                    (.addShutdownHook (Runtime/getRuntime) (Thread. ^Runnable stop-updater!)))
                mdns-atom (or mdns-svc (do (swap! jvm-shell/jvm-light-runtime-atom assoc-in [:serve :mdns] (mdns/init-mdns-table))
                                           (cursor :mdns)))
                cas-retry-atom (cursor :cas-retry)
                state-root-atom (cursor :state-root)
                _ (reset! state-root-atom (ln-shared/init-light-state-root (:pubkey-hex identity) :jvm-light-node peer-ice-pwds))
                conn-opts (assoc opts
                                 :state-atom state-atom :state-root-atom state-root-atom :cas-retry-atom cas-retry-atom
                                 :conn-atom conn-atom :sync-atom sync-atom :event-out event-out :reconnect-fn reconnect-fn
                                 :state-file state-file :ingress-peers-atom ingress-peers-atom :p2p-peers-atom p2p-peers-atom
                                 :peer-ice-pwds peer-ice-pwds :mdns-atom mdns-atom :mdns-svc mdns-svc
                                 :jvm-shell jsh :runtime rt :step-runtime! step-runtime!
                                 :probe-relay-env2-cap! probe-relay-cap-async!
                                 :cmd-lock serve-cmd-lock :async-reconnect? true)
                _ (reset! conn-opts-atom conn-opts)
                _ (swap! started-res assoc :conn-opts conn-opts)
                ingress-listener (start-ingress-tcp-listener! identity conn-opts)
                _ (when ingress-listener (swap! started-res assoc :ingress-listener ingress-listener))
                conn-res (reconnect-fn)
                ctx {:state-atom state-atom :conn-atom conn-atom :out-writer out-writer :events-out events-out
                     :state-file state-file :identity identity :bootstrap bootstrap :ingress-peers-atom ingress-peers-atom
                     :p2p-peers-atom p2p-peers-atom :mdns-atom mdns-atom :conn-opts conn-opts
                     :jvm-shell jsh :runtime rt :step-runtime! step-runtime!
                     :cmd-lock serve-cmd-lock :serve-cmd-lock serve-cmd-lock :daemon-running? daemon-running?}
                start-daemon-thread! (fn [tname f]
                                       (doto (Thread. ^Runnable f) (.setDaemon true) (.setName tname) (.start)))
                sleep-or-stop! (fn [ms]
                                 (try (Thread/sleep (long ms))
                                      (catch InterruptedException _ (reset! daemon-running? false))))
                _ (when (and (pos? udp-port) (seq stun-servers))
                    (start-daemon-thread!
                     "bitecho-light-node-stun-probe"
                     (fn []
                       (jvm-shell/probe-stun-srflx!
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
                         (sleep-or-stop! sync-interval-ms)))))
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
                         (sleep-or-stop! p2p-ring/default-ring-backoff-base-ms)
                         (when @daemon-running?
                           (ln-shared/run-p2p-ring-tick!
                            state-atom ring-peers opts bootstrap p2p-ring/plan-p2p-ring-maintenance
                            (fn [cmd]
                              (locking serve-cmd-lock
                                (binding [*out* *err*]
                                  (handle-serve-line! (json/write-str cmd) ctx))))))))))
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
                             (let [{:keys [lines next-offset]} (try (jvm-shell/read-new-cmd-file-lines! cmd-file offset)
                                                                    (catch Exception _ {:lines [] :next-offset offset}))]
                               (doseq [line lines]
                                 (let [parsed-cmd (jvm-shell/parse-json-safe line)]
                                   (if (light-rt/off-lock-ctl-cmd? parsed-cmd)
                                     (start-daemon-thread!
                                      "bitecho-light-node-chunked-cmd"
                                      #(binding [*out* *err*] (handle-serve-line! parsed-cmd ctx)))
                                     (locking serve-cmd-lock (binding [*out* *err*] (handle-serve-line! line ctx))))))
                               (sleep-or-stop! 50)
                               (recur next-offset))))))))
                effective-relay-url (when-not (:no-poll? opts)
                                      (light-rt/resolve-effective-relay-url opts bootstrap nil))
                _ (when effective-relay-url
                    (start-daemon-thread!
                     "bitecho-light-node-relay-poll"
                     (fn []
                       (loop [since-mseq (schema/long0 (:relay-since-seq @state-atom))
                              since-bseq (schema/long0 (:relay-since-broadcast-seq @state-atom))
                              consec-errs 0]
                         (when @daemon-running?
                           (let [subnets (or (:subnets opts) (vec (sort (hub-common/effective-subscribed-subnets @state-atom))))
                                 poll-ep (jvm-shell/synced-epoch-from-state state-atom)
                                 poll-res (try (poll-relay-envelopes! effective-relay-url (:pubkey-hex identity) (:privkey-bytes identity)
                                                                      (cond-> {:since-seq since-mseq :since-broadcast-seq since-bseq :timeout-ms 5000 :state-atom state-atom}
                                                                        poll-ep (assoc :poll-epoch poll-ep)
                                                                        subnets (assoc :subnets subnets)))
                                               (catch Exception _ nil))
                                 {:keys [new-mseq new-bseq had-items?]}
                                 (ln-shared/ingest-relay-poll-batch!
                                  poll-res since-mseq since-bseq state-atom state-file identity
                                  p2p-peers-atom ingress-peers-atom mdns-atom conn-res effective-relay-url
                                  {:hex->bytes basalt/hex->bytes
                                   :opts opts
                                   :execute-cache-effects! run-cache-effects-for-file!
                                   :fetch-keybox-bundle! fetch-keybox-bundle-jvm!
                                   :save-state-async! save-light-state-async!
                                   :event-out event-out
                                   :dial-p2p-peer! dial-p2p-peer!
                                   :send-routed-envelopes! ln-shared/send-routed-envelopes!
                                   :submit-relay! (fn [rurl env] (submit-relay-envelope! rurl env {:timeout-ms 5000}))})
                                 {:keys [delay-ms consecutive-errors]}
                                 (relay/compute-relay-poll-delay-ms
                                  {:poll-res poll-res
                                   :consecutive-errors consec-errs
                                   :base-delay-ms (if had-items? 250 1000)
                                   :max-delay-ms 30000})]
                             (when had-items?
                               (try (ack-relay-envelopes! effective-relay-url (:pubkey-hex identity) (:privkey-bytes identity)
                                                          new-mseq
                                                          (cond-> {:ack-broadcast-seq new-bseq :state-atom state-atom}
                                                            (jvm-shell/synced-epoch-from-state state-atom) (assoc :poll-epoch (jvm-shell/synced-epoch-from-state state-atom))))
                                    (catch Exception _ nil)))
                             (try (Thread/sleep (long delay-ms)) (catch InterruptedException _ nil))
                             (recur new-mseq new-bseq consecutive-errors)))))))
                ctrl-svc (try (start-control-server! state-dir ctx conn-opts)
                              (catch Exception e
                                (binding [*out* *err*] (println (str "ERROR: Could not start control server: " (.getMessage e))))
                                (conn-core/inc-diag! state-atom :control-server-fatal)
                                nil))
                _ (when ctrl-svc (swap! started-res assoc :ctrl-svc ctrl-svc))
                _ (when (and effective-relay-url
                             (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys)
                                 (:kem-member-keys identity)))
                    (future
                      (try
                        (let [plan (kernel-exec/swap-transition!
                                    state-atom
                                    (fn [st]
                                      (let [p (hub-msg/plan-keybox-boot-hydration st {:now-ms (System/currentTimeMillis)})]
                                        [(:state p) p])))]
                          (kernel-exec/exec-effects!
                           (filterv #(= :http/fetch-keybox-bundle (:op %)) (:effects plan))
                           {:http/fetch-keybox-bundle
                            (fn [item]
                              (try (fetch-keybox-bundle-jvm! item identity state-atom state-file event-out effective-relay-url)
                                   (catch Exception _ nil)))}))
                        (catch Exception _ nil))))
                cleanup! (fn []
                           (ln-shared/cleanup-partial-serve-startup!
                            (assoc @started-res
                                   :save-floor!
                                   #(light-rt/save-transport-floor!
                                     conn-atom state-dir
                                     {:floor-file-path (fn [d] (.getPath (io/file d "transport-floor.edn")))
                                      :write-utf8! (fn [p s]
                                                     (let [f (io/file p)]
                                                       (.mkdirs (.getParentFile f))
                                                       (spit f s)))}))))
                _ (.addShutdownHook (Runtime/getRuntime) (Thread. ^Runnable (fn []
                                                                              (jvm-shell/release-serve-lock! state-dir my-lock-pid my-lock-token)
                                                                              (when ctrl-svc (try ((:stop! ctrl-svc)) (catch Exception _ nil))))))
                _ (start-daemon-thread!
                   "bitecho-light-node-maintenance"
                   (fn []
                     (while @daemon-running?
                       (ln-shared/run-serve-maintenance-tick!
                        state-atom conn-atom p2p-peers-atom ingress-peers-atom identity state-file opts
                        {:save-state-async! save-light-state-async!
                         :send-routed-envelopes! ln-shared/send-routed-envelopes!
                         :emit! event-out
                         :dispatch-cmd! (fn [cmd] (locking serve-cmd-lock (handle-serve-line! cmd ctx)))})
                       (sleep-or-stop! 5000))))]
            (jvm-shell/emit-json-line! out-writer (light-rt/build-serve-ready-event conn-res opts) events-out)
            (if (:embedded? opts)
              {:state-atom state-atom :state-root-atom state-root-atom :cas-retry-atom cas-retry-atom
               :conn-atom conn-atom :control-server ctrl-svc :port (:port ctrl-svc) :token (:token ctrl-svc)
               :jvm-shell jsh :runtime rt :step-runtime! step-runtime!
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
                            (sleep-or-stop! 1000)))))))
                (finally (cleanup!)))))
          (catch Throwable t
            (ln-shared/cleanup-partial-serve-startup! @started-res)
            (throw t)))))))

(def poll-and-ingest-relay-once!
  "Polls the relay once on JVM via `ln-shared/poll-and-ingest-relay-once!`."
  (fn [relay-url identity state-atom state-file opts]
    (ln-shared/poll-and-ingest-relay-once!
     relay-url identity state-atom state-file opts
     {:poll-relay! (fn [u pk sk popts on-res]
                     (on-res (try (poll-relay-envelopes! u pk sk popts) (catch Exception _ nil))))
      :hex->bytes basalt/hex->bytes
      :execute-cache-effects! run-cache-effects-for-file!
      :fetch-keybox-bundle! fetch-keybox-bundle-jvm!
      :dial-p2p-peer! dial-p2p-peer!
      :save-state-async! save-light-state-async!
      :ack-relay! ack-relay-envelopes!}
     clojure.core/identity)))

(defn- build-light-node-io
  "Builds shared JVM IO adapter map used across `run-one-shot!`, `run-mcp!`, and `run-mcp-http!`."
  [opts {:keys [out-writer load-diags-atom]}]
  (let [writer (or out-writer (PrintWriter. System/out true))
        submit-envs! (fn [rurl envs cb]
                       (light-rt/submit-relay-envelopes-sequential!
                        rurl envs
                        (fn [u env o on-r]
                          (on-r (try (submit-relay-envelope! u env o)
                                     (catch Exception e {:ok false :error (or (ex-message e) "relay-send-failed")}))))
                        cb))
        delegate-fn! (fn [sd cm o cb]
                       (light-rt/try-delegate-one-shot-to-daemon!
                        sd cm o
                        {:read-control-json jvm-shell/jvm-read-control-json
                         :prepare-delegation light-rt/prepare-daemon-delegation
                         :pid-alive? jvm-shell/default-pid-alive?
                         :post-ctl-http! jvm-shell/jvm-post-ctl-http!
                         :parse-json jvm-shell/parse-json-safe}
                        cb))
        io-root-atom (rt-adapter/make-io-cell
                      {:active-ctx {:id nil :state-atom nil}
                       :load-diags []
                       :state nil})
        io-cursor #(rt-adapter/make-atom-cursor io-root-atom [%])
        eff-load-diags-atom (or load-diags-atom (io-cursor :load-diags))]
    (merge
     (make-jvm-artifact-io-callbacks #(:active-ctx @io-root-atom))
     {:emit! #(jvm-shell/emit-json-line! writer % (:events-out opts))
      :emit-stderr! jvm-shell/err-json!
      :on-diagnose! jvm-shell/err-json!
      :finish-exit! (fn [resp _] resp)
      :try-delegate! delegate-fn!
      :try-delegate-to-daemon! delegate-fn!
      :state-file-path #(str (io/file % "state.fressian"))
      :load-identity! #(let [id (jvm-shell/load-or-create-light-identity! %1 %2)] (swap! io-root-atom assoc-in [:active-ctx :id] id) id)
      :load-bootstrap! (fn [bpath on-done]
                         (try
                           (on-done {:ok? true :descriptor (discovery/load-bootstrap-descriptor! bpath (light-rt/bootstrap-load-opts opts))})
                           (catch Exception e
                             (if (true? (:require-pqc-identity? opts))
                               (on-done {:ok? false :error (or (:error (ex-data e)) (ex-message e) :bootstrap-verification-failed)})
                               (throw e)))))
      :load-state! #(load-light-state! %1 (cond-> {:diagnostics-atom eff-load-diags-atom}
                                            (some? (:min-free-disk-bytes %2)) (assoc :min-free-disk-bytes (:min-free-disk-bytes %2))))
      :on-subnet-blocked! (fn [_]
                            (throw (ex-info "Cross-network subnet switch blocked (pass --reset-network-state to override)"
                                            {:error :cross-network-subnet-switch-blocked})))
      :apply-startup-diagnostics! #(do (when %2 (swap! io-root-atom assoc-in [:active-ctx :id] %2))
                                       (jvm-shell/apply-jvm-startup-diagnostics! %1 %2 @eff-load-diags-atom))
      :save-state! jvm-shell/save-light-state!
      :save-state-async! save-light-state-async!
      :send-http-rpc! jvm-shell/jvm-http-rpc-sender!
      :make-state-atom #(do (swap! io-root-atom assoc :state %)
                            (let [a (io-cursor :state)]
                              (swap! io-root-atom assoc-in [:active-ctx :state-atom] a)
                              a))
      :resolve-relay-url #(light-rt/resolve-effective-relay-url
                           %1 %2 (or (light-args/resolve-relay-url nil (fn [k] (System/getenv k)))
                                     (jvm-shell/infer-bootstrap-relay-url %2 %1)))
      :fetch-directory-descriptor! (jvm-shell/cps jvm-shell/fetch-directory-descriptor!)
      :sync-account! (jvm-shell/cps maybe-sync-account-state!)
      :poll-relay-once! (jvm-shell/cps poll-and-ingest-relay-once!)
      :handle-stage-c-verb! (fn [v m sa id _sf rurl o on-done]
                              (binding [*out* *err*] (on-done (handle-jvm-stage-c-verb! v m sa id rurl o))))
      :handle-faucet-claim! (jvm-shell/err-cps jvm-shell/handle-jvm-faucet-claim!)
      :handle-statusz! (jvm-shell/err-cps handle-jvm-statusz!)
      :handle-artifact-put-chunked! (jvm-shell/err-cps handle-jvm-artifact-put-chunked!)
      :handle-artifact-get-chunked! (jvm-shell/err-cps handle-jvm-artifact-get-chunked!)
      :handle-vcs! (jvm-shell/err-cps handle-jvm-vcs!)
      :connect-validators! (jvm-shell/err-cps connect-validators!)
      :send-and-close! (fn [conn-res envs on-done]
                         (let [sent? (light-rt/send-all-envelopes! (:send-fn conn-res) envs)]
                           (when-let [n (:node conn-res)] (try (api/close! n) (catch Exception _ nil)))
                           (on-done sent?)))
      :submit-relay-envelopes-async! submit-envs!
      :delay! (fn [ms f] (Thread/sleep (long ms)) (f))})))

(def run-one-shot!
  "Executes a single one-shot light-node command on JVM via `ln-shared/run-one-shot!`."
  (fn [opts]
    (let [out-writer (PrintWriter. System/out true)]
      (ln-shared/run-one-shot!
       opts
       (build-light-node-io opts {:out-writer out-writer})))))

(def run-daemon!
  "Zero-glue process supervisor managing the light-node serve daemon,
   delegating shared orchestration to `light-rt/run-daemon!`."
  (fn [opts]
    (let [out-writer (PrintWriter. System/out true)
          tr-boot (updater/verify-boot-trusted-root! opts)]
      (if-not (:ok? tr-boot)
        (let [err-code (or (:error tr-boot) :trusted-root-manifest-unavailable)
              res {:ok? false
                   :error err-code
                   :lkg-recovery-action (:lkg-recovery-action tr-boot)
                   :lkg-available? (boolean (:lkg-available? tr-boot))
                   :effects (:effects tr-boot)}]
          (swap! jvm-shell/jvm-light-runtime-atom update-in [:state-load-diagnostics err-code] jvm-shell/inc0)
          (jvm-shell/emit-json-line! out-writer (light-rt/trusted-root-boot-error-payload err-code tr-boot))
          res)
        (light-rt/run-daemon!
         opts
         {:ensure-dir! (fn [sd] (let [d (io/file sd)] (when-not (.exists d) (.mkdirs d))))
          :emit! (fn [m] (jvm-shell/emit-json-line! out-writer m))
          :check-status! (fn [sd on-st]
                           (light-rt/check-daemon-status!
                            sd
                            {:read-control-json jvm-shell/jvm-read-control-json
                             :post-ctl-http! jvm-shell/jvm-post-ctl-http!
                             :parse-json jvm-shell/parse-json-safe}
                            on-st))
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
         clojure.core/identity)))))

(defn- init-jvm-mcp-context
  "Initializes shared identity, bootstrap, state-atom, relay URL, and IO adapters for JVM MCP modes."
  [opts]
  (let [state-dir (:state-dir opts)
        state-file (str (io/file state-dir "state.fressian"))
        identity (jvm-shell/load-or-create-light-identity! state-dir opts)
        bootstrap (try (discovery/load-bootstrap-descriptor!
                        (:bootstrap opts)
                        (light-rt/bootstrap-load-opts opts))
                       (catch Exception e
                         (when (true? (:require-pqc-identity? opts))
                           (throw e))
                         nil))
        loaded-state (load-light-state! state-file (cond-> {} (some? (:min-free-disk-bytes opts)) (assoc :min-free-disk-bytes (:min-free-disk-bytes opts))))
        hyd (light-rt/hydrate-startup-state loaded-state identity bootstrap opts)
        base-state (jvm-shell/apply-jvm-startup-diagnostics!
                    (or (:state hyd)
                        loaded-state
                        (hub-pers/init-light-state identity (cond-> {:bootstrap bootstrap}
                                                              (:subnet-id opts) (assoc :subnet-id (:subnet-id opts))
                                                              (:principal-id opts) (assoc :principal-id (:principal-id opts))
                                                              (:sig-alg opts) (assoc :sig-alg (:sig-alg opts))
                                                              (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
                                                              (contains? opts :require-pqc?) (assoc :require-pqc? (boolean (:require-pqc? opts))))))
                    identity [])
        io-map (build-light-node-io opts {})
        state-atom ((:make-state-atom io-map) base-state)
        effective-relay-url ((:resolve-relay-url io-map) opts bootstrap)]
    {:state-dir state-dir
     :identity identity
     :state-atom state-atom
     :bootstrap bootstrap
     :effective-relay-url effective-relay-url
     :io io-map}))

(defn run-mcp-http!
  "Runs the standalone localhost Streamable HTTP Bitecho MCP JSON-RPC 2.0 server via `mcp/handle-mcp-http-request!`."
  [opts]
  (let [bind-res (mcp/validate-mcp-http-bind (:mcp-host opts) (:mcp-port opts))]
    (if-not (:ok? bind-res)
      (do (jvm-shell/err-json! {"event" "diagnose" "reason" (name (:error bind-res)) "effects" (:effects bind-res)})
          {:ok? false :error (:error bind-res)})
      (let [{:keys [host port]} bind-res
            {:keys [state-dir identity state-atom bootstrap effective-relay-url io]}
            (binding [*out* *err*] (init-jvm-mcp-context opts))
            mcp-io (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
            server (HttpServer/create (InetSocketAddress. ^String host (int port)) 0)
            actual-port (.getPort (.getAddress server))
            executor (Executors/newSingleThreadExecutor (jvm-shell/daemon-thread-factory "bitecho-mcp-http"))
            set-hdrs! (fn [^com.sun.net.httpserver.HttpExchange ex hdrs]
                        (let [rh (.getResponseHeaders ex)]
                          (doseq [[k v] hdrs] (.set rh ^String k ^String v))))
            send-json! (fn [^com.sun.net.httpserver.HttpExchange exchange status payload origin]
                         (set-hdrs! exchange (mcp/mcp-http-response-headers origin))
                         (if (some? payload)
                           (let [bytes (.getBytes (json/write-str payload) StandardCharsets/UTF_8)]
                             (.sendResponseHeaders exchange (int status) (alength bytes))
                             (with-open [os (.getResponseBody exchange)] (.write os bytes)))
                           (.sendResponseHeaders exchange (int status) -1)))
            exec-cmd-sync! (fn [cmd-map on-cmd-resp]
                             (let [p (promise)]
                               (binding [*out* *err*]
                                 (mcp/execute-mcp-command-async!
                                  state-dir state-atom identity bootstrap effective-relay-url
                                  cmd-map opts mcp-io #(deliver p %)))
                               (on-cmd-resp @p)))
            handler (reify HttpHandler
                      (handle [_ exchange]
                        (try
                          (let [req-headers (.getRequestHeaders exchange)
                                uri (.getRequestURI exchange)]
                            (mcp/handle-mcp-http-request!
                             {:method (str (or (.getRequestMethod exchange) ""))
                              :path (str (or (.getRawPath uri) (.getPath uri) ""))
                              :origin (.getFirst req-headers "Origin")
                              :content-length (mcp/parse-mcp-content-length (.getFirst req-headers "Content-Length"))}
                             {:host host
                              :port-fn (constantly actual-port)
                              :pubkey (:pubkey-hex identity)
                              :subnet-id-fn #(:subnet-id @state-atom)
                              :emit-diag! jvm-shell/err-json!
                              :send-json! (fn [status payload origin] (send-json! exchange status payload origin))
                              :send-cors-preflight! (fn [origin]
                                                      (set-hdrs! exchange (mcp/mcp-http-cors-preflight-headers origin))
                                                      (.sendResponseHeaders exchange 204 -1))
                              :send-empty! (fn [status] (.sendResponseHeaders exchange (int status) -1))
                              :handle-jsonrpc-body-async mcp/handle-mcp-http-jsonrpc-body-async
                              :parse-json jvm-shell/parse-json-safe
                              :write-json json/write-str
                              :exec-cmd-async! exec-cmd-sync!
                              :read-body-async! (fn [max-bytes on-body]
                                                  (on-body (with-open [is (.getRequestBody exchange)]
                                                             (jvm-shell/read-bounded-http-body is max-bytes))))}))
                          (catch Exception e
                            (jvm-shell/err-json! {"event" "diagnose" "reason" "mcp-http-handler-error"
                                                  "error" (or (.getMessage e) "internal-error")})
                            (try (send-json! exchange 500 {"ok" false "error" "internal-error"} nil)
                                 (catch Exception _ nil))))))
            snip (mcp/build-claude-mcp-config-snippet {:host host :port actual-port :state-dir state-dir})]
        (.createContext server "/" handler)
        (.setExecutor server executor)
        (.start server)
        (jvm-shell/err-json! (mcp/mcp-http-ready-event
                              {:host host :port actual-port :pubkey (:pubkey-hex identity)
                               :url (:url snip) :http-config (:http-config snip)}))
        (let [stop-fn (fn [] (.stop server 0) (.shutdownNow executor))]
          (if (:non-blocking? opts)
            {:ok? true :host host :port actual-port :url (:url snip) :server server :stop! stop-fn}
            (do @(or (:stop-promise opts) (promise))
                (stop-fn)
                {:ok? true :host host :port actual-port})))))))

(def run-mcp!
  "Runs the Bitecho MCP JSON-RPC 2.0 server over stdio or delegates to `run-mcp-http!`."
  (fn [opts]
    (if (some? (:mcp-port opts))
      (run-mcp-http! opts)
      (let [out-writer (or (:out-writer opts) (PrintWriter. System/out true))
            in-reader (or (:in-reader opts) (BufferedReader. (InputStreamReader. System/in StandardCharsets/UTF_8)))]
        (binding [*out* *err*]
          (let [{:keys [state-dir identity state-atom bootstrap effective-relay-url io]}
                (init-jvm-mcp-context opts)
                mcp-io (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
                exec-cmd-async! (fn [cmd-map on-done]
                                  (mcp/execute-mcp-command-async!
                                   state-dir state-atom identity bootstrap effective-relay-url
                                   cmd-map opts mcp-io on-done))]
            (loop []
              (when-let [line (.readLine ^BufferedReader in-reader)]
                (let [p (promise)]
                  (mcp/handle-mcp-jsonrpc-line-async!
                   line jvm-shell/parse-json-safe json/write-str
                   exec-cmd-async! #(deliver p %))
                  (when-let [rpc-resp @p]
                    (.println ^PrintWriter out-writer (json/write-str rpc-resp))
                    (.flush ^PrintWriter out-writer)))
                (recur)))))))))

(def run-light-node-cli!
  "Dispatches light-node CLI invocation based on parsed arguments via `light-rt/run-light-node-cli!`."
  (fn [args]
    (light-rt/run-light-node-cli!
     args
     {:parse-args jvm-shell/parse-light-node-args
      :on-invalid-flags (fn [err] (println (json/write-str err)) err)
      :on-help (fn [res] (println (json/write-str res)) res)
      :mcp run-mcp!
      :daemon run-daemon!
      :ctl run-ctl!
      :serve run-serve!
      :wait-event run-wait-event!
      :one-shot run-one-shot!})))
