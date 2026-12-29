(ns bitecho.shell.mesh
  "DataChannel mesh and boundary layer for Bitecho nodes.
   Provides WebRTC DataChannel full-mesh networking, mutual DTLS fingerprint
   authentication, transparent in-memory and datachannel transports,
   embedded HTTP /healthz & /statusz diagnostics, and node lifecycle management."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [bitecho.memento.constants :as mc]
            [bitecho.memento.memory-chain :as memory-chain]
            [bitecho.memento.rolodex :as rolodex]
            [bitecho.runtime :as bip048-rt]
            [bitecho.schema :as schema]
            [bitecho.shell.identity :as identity]
            [bitecho.shell.infra :as blob-fs]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.snapshot.core :as snap]
            [bitecho.state-machine :as sm]
            [bitecho.state.root :as state-root]
            [clojure.core.async :as async]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [datachannel.api :as api]
            [datachannel.dtls :as dtls])
  (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
           [java.lang.management BufferPoolMXBean ManagementFactory]
           [java.net InetSocketAddress]
           [java.nio ByteBuffer]
           [java.nio.channels FileChannel]
           [java.nio.charset StandardCharsets]
           [java.io File]
           [java.nio.file Files OpenOption StandardCopyOption StandardOpenOption]
           [java.nio.file.attribute PosixFilePermissions]
           [java.security SecureRandom]
           [java.util.concurrent Executors LinkedBlockingQueue Semaphore TimeUnit]))

(def ^:private inc0 (fnil inc 0))
(defn- safe-close-dc! [x] (try (api/close! x) (catch Exception _ nil)))

(defn log-mesh-error
  "Logs an error message and exception with context for mesh operations."
  [context ^Throwable e]
  (binding [*out* *err*]
    (println (format "[mesh-error] %s: %s" context (or (when e (.getMessage e)) "unknown")))))

;; ---------------------------------------------------------------------------
;; Shared In-Memory Bus for Fast Test Transport
;; ---------------------------------------------------------------------------

(defonce ^:private jvm-mesh-runtime-atom
  (atom {:in-memory-bus {}
         :peer-mesh-chunk-handlers {}
         :active-subnet-policies {}
         :last-saved-snapshots {}}))

;; ---------------------------------------------------------------------------
;; Snapshot Persistence (Merged from bitecho.shell.persistence in BIP-060 W8-B)
;; ---------------------------------------------------------------------------

(def default-snapshot-filename
  "The default filename used for saving and loading the state snapshot."
  "snapshot.bin")

(defonce ^:private snapshot-save-lock (Object.))

(defn persistence-stats
  "Returns snapshot persistence metrics `{:saved-count <n> :skipped-clean <m>}` for `filepath` (`P-SOAK-5` / `B7`)."
  [filepath]
  (let [entry (get-in @jvm-mesh-runtime-atom [:last-saved-snapshots (str filepath)])]
    {:saved-count (long (or (:saved-count entry) 0))
     :skipped-clean (long (or (:skipped-clean entry) 0))}))

(defn strip-unserializable-state
  "Transforms the pure state map into a serializable format.
   Routes through `state-root/sanitize-state-root-for-persistence` (BIP-028 Phase 3)
   so `:shell/*` runtime keys are never persisted alongside core state,
   and strips raw java.util.Random instances, clojure.core.async channels,
   private key material, and converts the :murmur-cache :queue into a standard vector."
  [state]
  (-> state
      state-root/sanitize-state-root-for-persistence
      core-mesh/strip-unserializable-state))

(defn restore-unserializable-state
  "Reconstitutes a Fressian-serialized state map back into its fully functional form.
   Restores domain defrecords (AccountState, Block, Vote, DeliveryAck, Peer),
   set-typed state fields, and converts the :murmur-cache :queue vector back into a PersistentQueue."
  [state]
  (core-mesh/restore-unserializable-state state))

(defn save-state-to-disk
  "Serializes the provided state map using non-canonical fast Fressian (`P-SOAK-5` / `B7`)
   and atomically writes it to the specified filepath using a temporary file rename to prevent corruption.
   Skips redundant disk writes when the stripped state is identical to the last saved snapshot for `filepath`.
   Sets 0600 (rw-------) POSIX file permissions.
   Returns true if successful, or throws an exception on failure."
  [filepath state]
  (locking snapshot-save-lock
    (let [path-key (str filepath)
          file (io/file filepath)
          safe-state (strip-unserializable-state state)
          prev-state (get-in @jvm-mesh-runtime-atom [:last-saved-snapshots path-key :state])]
      (if (and (.exists file)
               (pos? (.length file))
               (some? prev-state)
               (= safe-state prev-state))
        (do
          (swap! jvm-mesh-runtime-atom update-in [:last-saved-snapshots path-key :skipped-clean] (fnil inc 0))
          true)
        (let [encoded-bytes ^bytes (fressian/write-standard-fressian (fressian/normalize-for-wire safe-state))
              parent (or (.getParentFile file) (io/file "."))
              _ (.mkdirs parent)
              temp-file (java.io.File/createTempFile "snapshot-" ".tmp" parent)]
          (try
            (Files/write (.toPath temp-file)
                         encoded-bytes
                         (into-array java.nio.file.OpenOption []))
            (try
              (Files/setPosixFilePermissions (.toPath temp-file) (PosixFilePermissions/fromString "rw-------"))
              (catch UnsupportedOperationException _ nil))
            ;; Atomic rename using java.nio.file.Files/move
            (try
              (Files/move (.toPath temp-file)
                          (.toPath file)
                          (into-array java.nio.file.CopyOption
                                      [StandardCopyOption/REPLACE_EXISTING
                                       StandardCopyOption/ATOMIC_MOVE]))
              (catch Exception _
                (Files/move (.toPath temp-file)
                            (.toPath file)
                            (into-array java.nio.file.CopyOption
                                        [StandardCopyOption/REPLACE_EXISTING]))))
            (swap! jvm-mesh-runtime-atom
                   (fn [m]
                     (-> m
                         (assoc-in [:last-saved-snapshots path-key :state] safe-state)
                         (update-in [:last-saved-snapshots path-key :saved-count] (fnil inc 0)))))
            true
            (finally
              (when (.exists temp-file)
                (try (.delete temp-file) (catch Exception _ nil))))))))))

(defn load-state-from-disk
  "Reads a Fressian-serialized state map (standard or canonical) from the specified filepath and restores domain records and collection types.
   Rejects legacy Nippy ('NPY') payloads fail-closed (returns nil).
   Returns the reconstituted state map, or nil if the file does not exist or fails decoding."
  [filepath]
  (let [file (io/file filepath)]
    (when (.exists file)
      (let [raw-bytes (Files/readAllBytes (.toPath file))]
        (when (and (pos? (alength raw-bytes))
                   (not (fressian/nippy-payload? raw-bytes)))
          (when-let [raw-state (or (try (fressian/decode raw-bytes) (catch Exception _ nil))
                                   (try (fressian/decode-wire raw-bytes) (catch Exception _ nil)))]
            (restore-unserializable-state raw-state)))))))

(defn prune-epoch-snapshots!
  "Prunes old immutable epoch snapshots in `state-dir` for `node-id` according to
   `bitecho.snapshot.core/plan-snapshot-retention` (`keep-epochs` default 360, `min-keep >= 2`).
   Never deletes foreign snapshots, `.tmp` files, or legacy `snapshot-<node>.edn`."
  ([state-dir node-id current-epoch]
   (prune-epoch-snapshots! state-dir node-id current-epoch nil))
  ([state-dir node-id current-epoch opts]
   (let [dir (io/file state-dir)]
     (if-not (.isDirectory dir)
       {:ok? true :kept 0 :deleted 0 :errors []}
       (let [filenames (mapv #(.getName ^File %) (or (.listFiles dir) []))
             {:keys [keep delete]} (snap/plan-snapshot-retention node-id filenames current-epoch opts)
             {:keys [deleted errors]}
             (reduce
              (fn [acc fname]
                (try
                  (let [f (io/file dir fname)]
                    (if (.exists f)
                      (if (.delete f)
                        (update acc :deleted inc)
                        (update acc :errors conj {:file fname :error :delete-returned-false}))
                      acc))
                  (catch Exception e
                    (update acc :errors conj {:file fname :error (.getMessage e)}))))
              {:deleted 0 :errors []}
              delete)]
         {:ok? (empty? errors)
          :kept (count keep)
          :deleted deleted
          :errors errors})))))

(defn save-epoch-snapshot!
  "Saves `state` to an immutable epoch-addressed snapshot file
   `snapshot-<sanitized>-epoch-<012d>.fressian` inside `state-dir` via atomic temp-file move,
   and prunes expired epoch snapshots ONLY after the write succeeds (BIP-014 / P-ASYNC-3)."
  ([state-dir node-id state]
   (save-epoch-snapshot! state-dir node-id state nil))
  ([state-dir node-id state opts]
   (let [ep (long (or (:epoch opts)
                      (:last-executed-finalized-epoch state)
                      (:epoch state)
                      0))
         fname (snap/snapshot-filename node-id ep)
         dir (io/file state-dir)
         _ (.mkdirs dir)
         dest (io/file dir fname)]
     (try
       (save-state-to-disk (.getAbsolutePath dest) state)
       (let [prune-res (prune-epoch-snapshots! state-dir node-id ep opts)]
         {:ok? true
          :epoch ep
          :filename fname
          :path (.getAbsolutePath dest)
          :prune prune-res})
       (catch Exception e
         {:ok? false
          :epoch ep
          :filename fname
          :error (.getMessage e)})))))

(defn load-latest-epoch-snapshot
  "Selects and loads the highest-epoch immutable snapshot for `node-id` in `state-dir`
   via `bitecho.snapshot.core/select-latest-snapshot`, falling back seamlessly to
   `legacy-filename` (e.g. `snapshot-<node>.edn`) when present and no epoch snapshots exist."
  ([state-dir node-id]
   (load-latest-epoch-snapshot state-dir node-id (str "snapshot-" (snap/sanitize-node-id node-id) ".edn")))
  ([state-dir node-id legacy-filename]
   (let [dir (io/file state-dir)]
     (when (.isDirectory dir)
       (let [filenames (mapv #(.getName ^File %) (or (.listFiles dir) []))]
         (when-let [selected (snap/select-latest-snapshot node-id filenames legacy-filename)]
           (load-state-from-disk (.getAbsolutePath (io/file dir selected)))))))))

(def ^:private max-concurrent-mesh-chunk-reads 2)
(defonce ^:private mesh-chunk-read-semaphore (Semaphore. max-concurrent-mesh-chunk-reads true))

(defn has-open-mesh-peers?
  "Returns true ONLY when at least one peer DataChannel in `mesh-node` is `:open` (BIP-022 Stage D.1 F1/F6)."
  [mesh-node]
  (let [pc (:peer-conns mesh-node)]
    (boolean
     (and pc
          (some (fn [[_ c]] (and (= :open (:phase c)) (some? (:node c))))
                @pc)))))

(defn fetch-mesh-chunks-from-peers!
  "Queries connected open DataChannel peers in `mesh-node` with real `:artifact-blob-chunk-req`
   frames using `deploy/init-mesh-chunk-assembly` -> `deploy/reduce-mesh-chunk-response`,
   scoped strictly by `:req-id`, with 1 per-chunk retry and peer failover (BIP-022 Stage D.1 F1)."
  [mesh-node cid eff]
  (let [pc (:peer-conns mesh-node)
        open-peers (if pc
                     (->> @pc
                          (filter (fn [[_ c]] (and (= :open (:phase c)) (some? (:node c)))))
                          vec)
                     [])]
    (if (empty? open-peers)
      {:ok? false :reason :mesh-disconnected}
      (let [gen (schema/long0 (:generation eff) 1)
            chunk-bytes (schema/long0 (:chunk-size-bytes eff) deploy/default-mesh-chunk-size-bytes)
            probe-ms (schema/long0 (:probe-timeout-ms eff) deploy/default-mesh-probe-timeout-ms)
            chunk-ms (schema/long0 (:chunk-timeout-ms eff) deploy/default-mesh-chunk-timeout-ms)
            total-ms (schema/long0 (:total-timeout-ms eff) (deploy/compute-mesh-fetch-ceiling-ms 0))
            deadline-ms (+ (System/currentTimeMillis) total-ms)]
        (loop [rem-peers open-peers
               last-err :not-found]
          (if (empty? rem-peers)
            {:ok? false :reason last-err}
            (let [[peer-hex conn] (first rem-peers)
                  peer-node (:node conn)
                  ch-id (or (:channel-id conn) 0)
                  req-id (str "jvm-peer-upd-" gen "-" (subs (str cid) 0 (min 8 (count (str cid)))) "-" (System/nanoTime))
                  q (LinkedBlockingQueue.)]
              (swap! jvm-mesh-runtime-atom assoc-in [:peer-mesh-chunk-handlers req-id] q)
              (let [peer-res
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
                                  sent-ok? (try
                                             (api/send! peer-node (fressian/encode-wire req) ch-id)
                                             true
                                             (catch Exception _ false))]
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
                                        {:ok? true :bytes (:bytes step) :source :mesh :peer peer-hex}

                                        :else
                                        (recur (:state step)
                                               (long (get-in step [:next-req :offset]))
                                               (long (get-in step [:next-req :length]))
                                               chunk-ms
                                               false))))))))))
                      (finally
                        (swap! jvm-mesh-runtime-atom update :peer-mesh-chunk-handlers dissoc req-id)))]
                (if (:ok? peer-res)
                  peer-res
                  (recur (rest rem-peers) (or (:reason peer-res) last-err)))))))))))

(defn read-disk-blob-chunk-positional
  "Bounded positional `FileChannel` read of `[offset, offset + min(length, 192 KiB))` from disk CAS
   (`<store-dir>/blobs/<2-char>/<cid>`), gated by a `max=2` concurrency semaphore (zero full-file
   heap allocation; BIP-022 Stage D.1)."
  [state-dir cid offset length]
  (let [off (schema/long0 offset)
        req-len (max 1 (min deploy/default-mesh-chunk-size-bytes (schema/long0 length deploy/default-mesh-chunk-size-bytes)))
        f (when (and state-dir cid) (blob-fs/blob-file state-dir cid))]
    (cond
      (or (nil? f) (not (.exists f)))
      {:ok? false :error :not-found}

      (not (.tryAcquire ^Semaphore mesh-chunk-read-semaphore))
      {:ok? false :error :busy}

      :else
      (try
        (with-open [^FileChannel fc (FileChannel/open (.toPath f)
                                                      (into-array OpenOption [StandardOpenOption/READ]))]
          (let [total-len (.size fc)]
            (if (or (neg? off) (and (pos? total-len) (>= off total-len)))
              {:ok? false :error :offset-out-of-range :total-bytes total-len}
              (let [actual-len (int (min req-len (max 0 (- total-len off))))
                    buf (byte-array actual-len)
                    bb (ByteBuffer/wrap buf)]
                (loop [pos off]
                  (when (.hasRemaining bb)
                    (let [n (.read fc bb pos)]
                      (when (pos? n)
                        (recur (+ pos n))))))
                {:ok? true
                 :bytes buf
                 :offset off
                 :length actual-len
                 :total-bytes total-len
                 :eof? (>= (+ off actual-len) total-len)}))))
        (catch Exception e
          (log-mesh-error "Positional disk blob chunk read failed" e)
          {:ok? false :error :io-error})
        (finally
          (.release ^Semaphore mesh-chunk-read-semaphore))))))

(defn- serve-disk-blob-chunk-req
  [state-dir unwrapped]
  (let [req-cid (str (:cid unwrapped))]
    (server-shared/build-disk-blob-chunk-res
     req-cid (:req-id unwrapped)
     (read-disk-blob-chunk-positional state-dir req-cid (:offset unwrapped) (:length unwrapped)))))

;; ---------------------------------------------------------------------------
;; Pure Mesh Protocol, Connection SM & Initialization Aliases (-> core/mesh.cljc)
;; ---------------------------------------------------------------------------

(def command->network-event "Alias for `core-mesh/command->network-event`." core-mesh/command->network-event)
(def extract-command-target-hexes "Alias for `core-mesh/extract-command-target-hexes`." core-mesh/extract-command-target-hexes)
(def allowed-agent-events "Alias for `core-mesh/allowed-agent-events`." core-mesh/allowed-agent-events)
(def canonicalize-for-signing "Alias for `core-mesh/canonicalize-for-signing`." core-mesh/canonicalize-for-signing)
(def agent-event-signing-bytes "Alias for `core-mesh/agent-event-signing-bytes`." core-mesh/agent-event-signing-bytes)
(def current-wire-version "Alias for `core-mesh/current-wire-version`." core-mesh/current-wire-version)
(def min-supported-wire-version "Alias for `core-mesh/min-supported-wire-version`." core-mesh/min-supported-wire-version)
(def max-supported-wire-version "Alias for `core-mesh/max-supported-wire-version`." core-mesh/max-supported-wire-version)
(def rolling-upgrade-compatible? "Alias for `core-mesh/rolling-upgrade-compatible?`." core-mesh/rolling-upgrade-compatible?)
(def valid-agent-envelope-version? "Alias for `core-mesh/valid-agent-envelope-version?`." core-mesh/valid-agent-envelope-version?)
(def current-wire-format "Alias for `core-mesh/current-wire-format`." core-mesh/current-wire-format)
(def supported-wire-formats "Alias for `core-mesh/supported-wire-formats`." core-mesh/supported-wire-formats)
(def reserved-wire-formats "Alias for `core-mesh/reserved-wire-formats`." core-mesh/reserved-wire-formats)
(def valid-agent-envelope-format? "Alias for `core-mesh/valid-agent-envelope-format?`." core-mesh/valid-agent-envelope-format?)
(def wrap-agent-event "Alias for `core-mesh/wrap-agent-event`." core-mesh/wrap-agent-event)
(def unwrap-authenticated-agent-event "Alias for `core-mesh/unwrap-authenticated-agent-event`." core-mesh/unwrap-authenticated-agent-event)
(def build-initial-node-state "Alias for `core-mesh/build-initial-node-state`." core-mesh/build-initial-node-state)
(def rebind-restored-state "Alias for `core-mesh/rebind-restored-state`." core-mesh/rebind-restored-state)
(def validate-contagion-config "Alias for `core-mesh/validate-contagion-config`." core-mesh/validate-contagion-config)
(def validate-node-config "Alias for `core-mesh/validate-node-config`." core-mesh/validate-node-config)
(def conn-channel-id "Alias for `core-mesh/conn-channel-id`." core-mesh/conn-channel-id)
(def conn-last-rx-at "Alias for `core-mesh/conn-last-rx-at`." core-mesh/conn-last-rx-at)
(def conn-sent-msg-ids "Alias for `core-mesh/conn-sent-msg-ids`." core-mesh/conn-sent-msg-ids)
(def init-mesh-conn-state "Alias for `core-mesh/init-mesh-conn-state`." core-mesh/init-mesh-conn-state)
(def anon-conn-key? "Alias for `core-mesh/anon-conn-key?`." core-mesh/anon-conn-key?)
(def push-mesh-diagnostic "Alias for `core-mesh/push-mesh-diagnostic`." core-mesh/push-mesh-diagnostic)

(defn record-ignored-stale-rpc!
  "Records a counted `:ignored-stale` diagnostic on the connection entry in `agent-conns`
   when a stale or reaped agent RPC is rejected (BIP-033 Item 11 / Gate 5b)."
  [agent-conns conn-key event-type generation]
  (when agent-conns
    (let [eff {:fx/type :fx/diagnose :op :ignore-stale
               :reason :stale-agent-rpc
               :conn-key conn-key
               :event-type event-type
               :generation (schema/long0 generation)}]
      (get (swap! agent-conns
                  (fn [m]
                    (let [cur (or (get m conn-key)
                                  (init-mesh-conn-state {:now-ms (System/currentTimeMillis)}))]
                      (assoc m conn-key
                             (-> cur
                                 (update :ignored-stale inc0)
                                 (push-mesh-diagnostic eff))))))
           conn-key))))

(def transition-mesh-conn "Alias for `core-mesh/transition-mesh-conn`." core-mesh/transition-mesh-conn)

(defn default-mesh-conn-diagnose!
  "Default non-silent diagnostic sink for `execute-mesh-conn-effects!` (Rule 5 / Slice P6-A):
   records every `:diagnose` / `:ignore-stale` effect into `jvm-mesh-runtime-atom` via
   `push-mesh-diagnostic` (bounded ring) and logs non-silently via `log-mesh-error`."
  [diag]
  (when (some? diag)
    (swap! jvm-mesh-runtime-atom
           (fn [st]
             (update st :conn-diagnostics
                     (fn [cur]
                       (push-mesh-diagnostic (or cur {}) diag)))))
    (log-mesh-error (str "Mesh conn diagnostic: " (pr-str diag)) nil)
    diag))

(defn recent-mesh-conn-diagnostics
  "Returns the bounded vector of recent mesh connection diagnostics recorded by `default-mesh-conn-diagnose!`."
  []
  (vec (get-in @jvm-mesh-runtime-atom [:conn-diagnostics :diagnostics] [])))

(defn- jvm-mesh-conn-exec-opts
  [opts]
  {:close-node! (fn [n]
                  (when (and (map? n)
                             (instance? clojure.lang.IAtom (:loop-future n))
                             (nil? @(:loop-future n))
                             (instance? clojure.lang.IAtom (:selector n)))
                    (reset! (:selector n) nil))
                  (api/close! n))
   :on-diagnose! (or (:diagnose-fn opts) (:on-diagnose! opts) default-mesh-conn-diagnose!)
   :diagnostics-atom (when (instance? clojure.lang.IAtom (:diagnostics-atom opts))
                       (:diagnostics-atom opts))})

(def execute-mesh-conn-effects!
  "Executes boundary side-effects resulting from mesh connection state transitions via
   `kernel-exec/exec-conn-effects!`, defaulting `:on-diagnose!` to `default-mesh-conn-diagnose!` (Rule 5)."
  (fn
    ([effects] (kernel-exec/exec-conn-effects! effects (jvm-mesh-conn-exec-opts nil)))
    ([effects opts] (kernel-exec/exec-conn-effects! effects (jvm-mesh-conn-exec-opts opts)))))

(def prune-closed-conn-tombstones "Alias for `core-mesh/prune-closed-conn-tombstones`." core-mesh/prune-closed-conn-tombstones)

(defn apply-mesh-conn-event!
  "Atomically transitions an entry in a connections atom (peer-conns or agent-conns)
   via transition-mesh-conn, executes effects outside the swap!, and returns the updated connection map."
  ([conns-atom key event]
   (apply-mesh-conn-event! conns-atom key event nil))
  ([conns-atom key event opts]
   (server-shared/apply-mesh-conn-event! conns-atom key event execute-mesh-conn-effects! opts)))

(defn sample-jvm-memory-telemetry
  "BIP-028 Phase 3 (Layer 2 Telemetry): Samples JVM heap usage and `BufferPoolMXBean`
   direct/mapped buffer pools."
  []
  (let [rt (Runtime/getRuntime)
        heap-total (.totalMemory rt)
        heap-free (.freeMemory rt)
        heap-used (- heap-total heap-free)
        pools (try
                (mapv (fn [^BufferPoolMXBean bp]
                        {:name (.getName bp)
                         :count (.getCount bp)
                         :memory_used_bytes (.getMemoryUsed bp)
                         :total_capacity_bytes (.getTotalCapacity bp)})
                      (ManagementFactory/getPlatformMXBeans BufferPoolMXBean))
                (catch Exception _ []))
        direct (first (filter #(= "direct" (:name %)) pools))]
    {:heap-used-bytes heap-used
     :heap-total-bytes heap-total
     :direct-buffer-bytes (schema/long0 (:memory_used_bytes direct))
     :direct-buffer-count (schema/long0 (:count direct))
     :jvm-buffer-pools pools}))

(defn- record-mesh-cas-swap!
  "BIP-028 Phase 3: Executes `(swap! target-atom f)` while tracking CAS retry contention
   in `cas-window-atom` over a 60s sliding window."
  [cas-window-atom label target-atom f]
  (let [attempts (volatile! 0)
        res (swap! target-atom
                   (fn [cur]
                     (vswap! attempts inc)
                     (f cur)))]
    (when cas-window-atom
      (doseq [eff (kernel-exec/swap-transition!
                   cas-window-atom
                   #(state-root/record-cas-retry % (System/currentTimeMillis) @attempts label))]
        (log-mesh-error (str "CAS high contention: " (pr-str eff)) nil)))
    res))

(defn reap-idle-anon-agent-conns!
  "BIP-028 Phase 3 (closes HIGH #1): Reaps BOTH idle unauthenticated anonymous agent connections
   (default >= 10,000ms) AND idle authenticated agent connections (default >= 300,000ms) via
   pure `core-infra/plan-idle-agent-reap`, closing their nodes and transitioning them to :down."
  ([agent-conns]
   (reap-idle-anon-agent-conns! agent-conns 10000 300000))
  ([agent-conns anon-max-age-ms]
   (reap-idle-anon-agent-conns! agent-conns anon-max-age-ms 300000))
  ([agent-conns anon-max-age-ms auth-max-age-ms]
   (server-shared/reap-idle-anon-agent-conns!
    agent-conns anon-max-age-ms auth-max-age-ms (System/currentTimeMillis)
    {:apply-event! apply-mesh-conn-event!
     :on-diagnostics! (fn [diags]
                        (doseq [diag diags]
                          (log-mesh-error (str "Agent conn idle reaped: " (pr-str diag)) nil)))})))

(def rebind-agent-conn-sender "Alias for `core-mesh/rebind-agent-conn-sender`." core-mesh/rebind-agent-conn-sender)

(defn apply-agent-sender-rebind!
  "Atomically moves an agent connection from anon-key to sender-hex,
   executing any close-node effects outside swap!."
  ([agent-conns anon-key sender-hex cid now-ms]
   (apply-agent-sender-rebind! agent-conns anon-key sender-hex cid now-ms nil))
  ([agent-conns anon-key sender-hex cid now-ms opts]
   (server-shared/apply-agent-sender-rebind! agent-conns anon-key sender-hex cid now-ms execute-mesh-conn-effects! opts)))

(defn- node-dtls-info
  "Reads live negotiated DTLS version and key-exchange group from a `datachannel.api` node."
  [node]
  (when-let [eng (some-> node :state-atom deref :dtls/engine)]
    {:dtls-version (dtls/negotiated-version eng)
     :dtls-group (dtls/negotiated-group eng)}))

(defn mesh-conn-diagnostics-summary
  "Computes aggregate and per-connection diagnostics for peer and agent connections."
  ([peer-conns-map]
   (core-mesh/mesh-conn-diagnostics-summary peer-conns-map {} {:node-dtls-info-fn node-dtls-info}))
  ([peer-conns-map agent-conns-map]
   (core-mesh/mesh-conn-diagnostics-summary peer-conns-map agent-conns-map {:node-dtls-info-fn node-dtls-info})))

(def render-statusz "Alias for `core-mesh/render-statusz`." core-mesh/render-statusz)
(def parse-statusz-line "Alias for `core-mesh/parse-statusz-line`." core-mesh/parse-statusz-line)

(defn evaluate-cluster-convergence
  "Pure function evaluating consensus, burn window, and soak convergence across cluster node snapshots.
   Takes {node-id {:statusz <map-or-str> :burnsz {:anchor-epoch ... :window [[ep burn take] ...]} ...}}
   and optional opts map {:min-validators N :k-bps N :quorum-size N}, returning structured convergence telemetry."
  [node-snapshots & [opts]]
  (if (empty? node-snapshots)
    {:common-finalized-epoch 0
     :finalized-epoch-skew 0
     :epoch-mismatches []
     :window-burns-converged? true
     :minted-values {}
     :minted-skew 0
     :burn-digest-converged? true
     :accountz-converged? true
     :wire-version-status :converged
     :wire-version-converged? true
     :treasury-sla {:sla-healthy? true}
     :soak-summary {:max_failed_receipts 0
                    :total_conn_dropped 0
                    :total_conn_stale 0
                    :max_finalization_lag 0
                    :max_execution_lag 0
                    :finality_healthy? true}
     :converged? true}
    (let [parsed-snapshots
          (into {}
                (map (fn [[nid snap]]
                       (let [raw-st (:statusz snap)
                             st-map (if (string? raw-st)
                                      (parse-statusz-line raw-st)
                                      (or raw-st {}))
                             fin-epoch (long (or (:finalized_epoch st-map)
                                                 (get-in snap [:burnsz :anchor-epoch])
                                                 0))
                             streamlet-fin (schema/long0 (:finalized st-map) fin-epoch)
                             curr-epoch (schema/long0 (:epoch st-map) fin-epoch)
                             fin-lag (max 0 (- curr-epoch fin-epoch))
                             exec-lag (max 0 (- streamlet-fin fin-epoch))
                             minted (schema/long0 (:minted st-map))
                             burn-digest (:burn_digest st-map)
                             failed-rcpts (schema/long0 (:failed_receipts st-map))
                             conn-drop (long (or (get-in snap [:connz :conn_dropped])
                                                 (:conn_dropped st-map)
                                                 0))
                             conn-stale (long (or (get-in snap [:connz :conn_stale])
                                                  (:conn_stale st-map)
                                                  0))]
                         [nid {:statusz st-map
                               :burnsz (:burnsz snap)
                               :accountz (:accountz snap)
                               :connz (:connz snap)
                               :fin-epoch fin-epoch
                               :fin-lag fin-lag
                               :exec-lag exec-lag
                               :minted minted
                               :burn-digest burn-digest
                               :failed-rcpts failed-rcpts
                               :conn-drop conn-drop
                               :conn-stale conn-stale}]))
                     node-snapshots))
          fin-epochs (mapv :fin-epoch (vals parsed-snapshots))
          common-fin-epoch (if (seq fin-epochs) (apply min fin-epochs) 0)
          max-fin-epoch (if (seq fin-epochs) (apply max fin-epochs) 0)
          fin-epoch-skew (- max-fin-epoch common-fin-epoch)

          ;; Extract node windows and check per-epoch convergence for ep <= common-finalized-epoch
          node-ep-maps (into {}
                             (map (fn [[nid snap]]
                                    [nid (into {}
                                               (map (fn [[ep b t]]
                                                      [(long ep) [(schema/long0 b) (schema/long0 t)]]))
                                               (get-in snap [:burnsz :window]))])
                                  parsed-snapshots))
          candidate-epochs (into (sorted-set)
                                 (filter #(<= (long %) common-fin-epoch)
                                         (mapcat keys (vals node-ep-maps))))
          epoch-mismatches (vec (sort (filter (fn [ep]
                                                (let [vals (keep #(get % ep) (vals node-ep-maps))]
                                                  (if (>= (count parsed-snapshots) 2)
                                                    (or (< (count vals) (count parsed-snapshots))
                                                        (not (apply = vals)))
                                                    (and (>= (count vals) 2)
                                                         (not (apply = vals))))))
                                              candidate-epochs)))
          window-burns-converged? (empty? epoch-mismatches)

          minted-values (into {} (map (fn [[nid p]] [nid (:minted p)]) parsed-snapshots))
          minted-skew (if (seq (vals minted-values))
                        (- (apply max (vals minted-values)) (apply min (vals minted-values)))
                        0)

          ;; Check burn digest convergence across nodes at the same finalized-epoch
          nodes-by-fin-epoch (group-by :fin-epoch (vals parsed-snapshots))
          burn-digest-converged? (every? (fn [[_ nodes]]
                                           (let [digests (distinct (keep :burn-digest nodes))]
                                             (<= (count digests) 1)))
                                         nodes-by-fin-epoch)

          ;; Check ledger /accountz parity across all nodes when fin-epoch-skew == 0
          has-accountz? (boolean (some (fn [[_ snap]] (some? (:accountz snap))) parsed-snapshots))
          accountz-maps (when has-accountz?
                          (into {}
                                (keep (fn [[nid snap]]
                                        (let [raw-ac (:accountz snap)
                                              ac-map (cond
                                                       (string? raw-ac) (try (edn/read-string raw-ac) (catch Exception _ nil))
                                                       (map? raw-ac) raw-ac
                                                       :else nil)
                                              accounts (when (map? ac-map)
                                                         (or (:accounts ac-map) ac-map))]
                                          (when (map? accounts)
                                            [nid (into {}
                                                       (map (fn [[k v]] [k (if (map? v) (into {} v) v)]))
                                                       accounts)])))
                                      parsed-snapshots)))
          accountz-converged? (if has-accountz?
                                (let [parse-failed? (< (count accountz-maps) (count parsed-snapshots))
                                      empty-mismatch? (and (some empty? (vals accountz-maps))
                                                           (some seq (vals accountz-maps)))]
                                  (cond
                                    parse-failed? false
                                    empty-mismatch? false
                                    (zero? fin-epoch-skew) (<= (count (distinct (vals accountz-maps))) 1)
                                    :else true))
                                true)

          max-failed (if (seq (vals parsed-snapshots))
                       (apply max (map :failed-rcpts (vals parsed-snapshots)))
                       0)
          max-fin-lag (if (seq (vals parsed-snapshots))
                        (apply max (map :fin-lag (vals parsed-snapshots)))
                        0)
          max-exec-lag (if (seq (vals parsed-snapshots))
                         (apply max (map :exec-lag (vals parsed-snapshots)))
                         0)
          max-allowed-lag (schema/long0 (:max-finalization-lag opts) 10)
          max-allowed-exec-lag (schema/long0 (:max-execution-lag opts) 2)
          total-dropped (reduce + 0 (map :conn-drop (vals parsed-snapshots)))
          total-stale (reduce + 0 (map :conn-stale (vals parsed-snapshots)))
          finality-healthy? (and (<= fin-epoch-skew 2)
                                 (<= max-fin-lag max-allowed-lag)
                                 (<= max-exec-lag max-allowed-exec-lag))

          ;; Wire protocol version convergence check (rolling upgrade window <= 1)
          wire-versions (vec (keep (fn [[_ snap]]
                                     (or (get-in snap [:connz :protocol_version])
                                         (get-in snap [:connz "protocol_version"])))
                                   parsed-snapshots))
          has-connz? (boolean (some (fn [[_ snap]] (some? (:connz snap))) parsed-snapshots))
          require-wire-ver? (or has-connz? (true? (:require-wire-version? opts)))

          [wire-version-status wire-version-converged?]
          (if require-wire-ver?
            (if (< (count wire-versions) (count parsed-snapshots))
              [:unknown false]
              (let [all-compatible? (every? true?
                                            (for [v1 wire-versions
                                                  v2 wire-versions]
                                              (rolling-upgrade-compatible? v1 v2)))]
                (if all-compatible?
                  [:converged true]
                  [:diverged false])))
            [:unknown true])

          ;; Treasury SLA evaluation across validator snapshots
          min-vals (schema/long0 (:min-validators opts) (min 3 (count parsed-snapshots)))
          treasury-sla (treasury/evaluate-treasury-sla parsed-snapshots (assoc (or opts {}) :min-validators min-vals))

          soak-summary {:max_failed_receipts max-failed
                        :total_conn_dropped total-dropped
                        :total_conn_stale total-stale
                        :max_finalization_lag max-fin-lag
                        :max_execution_lag max-exec-lag
                        :finality_healthy? finality-healthy?}

          converged? (and window-burns-converged?
                          burn-digest-converged?
                          finality-healthy?
                          (zero? max-failed)
                          accountz-converged?
                          wire-version-converged?
                          (:sla-healthy? treasury-sla))]
      {:common-finalized-epoch common-fin-epoch
       :finalized-epoch-skew fin-epoch-skew
       :epoch-mismatches epoch-mismatches
       :window-burns-converged? window-burns-converged?
       :minted-values minted-values
       :minted-skew minted-skew
       :burn-digest-converged? burn-digest-converged?
       :accountz-converged? accountz-converged?
       :wire-version-status wire-version-status
       :wire-version-converged? wire-version-converged?
       :treasury-sla treasury-sla
       :soak-summary soak-summary
       :converged? converged?})))

;; ---------------------------------------------------------------------------
;; Embedded HTTP Server (/healthz & /statusz)
;; ---------------------------------------------------------------------------

(defn query-node-state
  "Queries the active shell node for its current internal state with timeout.
   Reads :state-atom directly in O(1) if present, falling back to channel query."
  ([shell-node]
   (query-node-state shell-node 5000))
  ([shell-node timeout-or-opt & more]
   (when shell-node
     (let [timeout-ms (if (number? timeout-or-opt)
                        (long timeout-or-opt)
                        (schema/long0 (:timeout-ms (apply hash-map timeout-or-opt more)) 5000))]
       (if-let [st-atom (or (:state-atom shell-node)
                            (get-in shell-node [:shell-node :state-atom]))]
         (when (instance? clojure.lang.IDeref st-atom)
           @st-atom)
         (when-let [sh (if (:shell-node shell-node) (:shell-node shell-node) shell-node)]
           (when-let [ev-in (:events-in sh)]
             (let [reply-ch (async/promise-chan)]
               (async/put! ev-in {:type :query-state :reply-chan reply-ch})
               (let [[val _] (async/alts!! [reply-ch (async/timeout timeout-ms)])]
                 val)))))))))

(declare build-validator-chain-state-snapshot)

(defn make-http-handler
  "Creates an HttpHandler for healthz, statusz, connz, burnsz, and accountz endpoints."
  [ctx total-peers fallback-state]
  (let [{:keys [shell-node peer-conns agent-conns transport in-mem-bus identity]} ctx]
    (reify HttpHandler
      (handle [_ exchange]
        (let [path (.getPath (.getRequestURI ^HttpExchange exchange))
              [status body] (cond
                              (= path "/healthz")
                              [200 "ok\n"]

                              (= path "/statusz")
                              (let [st (or (query-node-state shell-node 500) fallback-state)
                                    connected (if (= transport :in-memory)
                                                (max 0 (dec (count (:in-memory-bus @in-mem-bus))))
                                                (count (filter (fn [[_ c]] (some? (conn-channel-id c))) (when peer-conns @peer-conns))))
                                    conn-diag (mesh-conn-diagnostics-summary (when peer-conns @peer-conns)
                                                                             (when agent-conns @agent-conns))
                                    jvm-mem (sample-jvm-memory-telemetry)
                                    base-str (str/trim-newline (render-statusz st connected total-peers conn-diag))]
                                [200 (str base-str
                                          " jvm_heap_used=" (:heap-used-bytes jvm-mem)
                                          " jvm_direct_buf_bytes=" (:direct-buffer-bytes jvm-mem)
                                          " jvm_direct_buf_count=" (:direct-buffer-count jvm-mem)
                                          "\n")])

                              (= path "/connz")
                              (let [conn-diag (mesh-conn-diagnostics-summary (when peer-conns @peer-conns)
                                                                             (when agent-conns @agent-conns))]
                                [200 (str (pr-str conn-diag) "\n")])

                              (= path "/burnsz")
                              (let [st (or (query-node-state shell-node 500) fallback-state)]
                                [200 (str (pr-str (sm/extract-burn-window st)) "\n")])

                              (= path "/accountz")
                              (let [st (or (query-node-state shell-node 500) fallback-state)
                                    query (.getQuery (.getRequestURI ^HttpExchange exchange))
                                    pubkey (when query
                                             (second (re-find #"(?:^|&)pubkey=([^&]+)" query)))
                                    nonce (when query
                                            (second (re-find #"(?:^|&)nonce=([^&]+)" query)))
                                    include-escrows? (and query (str/includes? query "include-escrows=true"))
                                    snap (when (and pubkey nonce identity (map? st))
                                           (try
                                             (build-validator-chain-state-snapshot st identity pubkey nonce)
                                             (catch Exception _ nil)))
                                    resp (cond
                                           pubkey
                                           (cond-> {:pubkey pubkey
                                                    :account (when-let [a (get (:ledger st) pubkey)] (into {} a))
                                                    :spendable (sm/spendable-balance st pubkey)
                                                    :finalized-epoch (schema/long0 (:last-executed-finalized-epoch st))}
                                             snap (assoc :snapshot snap))

                                           include-escrows?
                                           {:accounts (into {} (map (fn [[k v]] [k (into {} v)]) (:ledger st)))
                                            :escrows (into {} (map (fn [[k v]] [k (into {} v)])
                                                                   (cell-shadow/all-escrows st)))
                                            :failed-receipts-count (schema/long0 (:failed-receipts-count st))
                                            :pending-receipts-count (long (count (or (:pending-receipts st) [])))
                                            :epoch (schema/long0 (:epoch st))
                                            :finalized-epoch (schema/long0 (:last-executed-finalized-epoch st))}

                                           :else
                                           {:accounts (into {} (map (fn [[k v]] [k (into {} v)]) (:ledger st)))
                                            :finalized-epoch (schema/long0 (:last-executed-finalized-epoch st))})]
                                [200 (str (pr-str resp) "\n")])

                              :else
                              [404 "not found\n"])
              resp-bytes (.getBytes ^String body StandardCharsets/UTF_8)]
          (.set (.getResponseHeaders ^HttpExchange exchange) "Content-Type" "text/plain; charset=utf-8")
          (.sendResponseHeaders ^HttpExchange exchange status (alength resp-bytes))
          (with-open [os (.getResponseBody ^HttpExchange exchange)]
            (.write os resp-bytes)))))))

(defn- start-http-server!
  "Starts embedded HTTP server if enabled."
  [http-cfg ctx total-peers fallback-state]
  (when (get http-cfg :enabled? true)
    (let [port (int (get http-cfg :port 8080))
          host (str (get http-cfg :host "127.0.0.1"))
          server (HttpServer/create (InetSocketAddress. ^String host port) 0)
          handler (make-http-handler ctx total-peers fallback-state)]
      (doseq [p ["/healthz" "/statusz" "/connz" "/burnsz" "/accountz"]]
        (.createContext server p handler))
      (.setExecutor server (Executors/newVirtualThreadPerTaskExecutor))
      (.start server)
      server)))

;; ---------------------------------------------------------------------------
;; Mesh Transports & Lifecycle
;; ---------------------------------------------------------------------------

(declare init-datachannel-peer!)
(declare build-validator-chain-state-snapshot)

(defn create-peer-datachannel-node
  "Constructs a DataChannel node map using persistent DTLS cert-data and deterministic ICE credentials,
   avoiding runtime throwaway certificate generation."
  ([local-port setup cert-data local-ice local-fp]
   (create-peer-datachannel-node local-port setup cert-data local-ice local-fp nil))
  ([local-port setup cert-data local-ice local-fp turn-config]
   (let [opts (server-shared/build-peer-datachannel-opts local-port setup turn-config)
         local-sdp-params {:port local-port
                           :ice-ufrag (:ufrag local-ice)
                           :ice-pwd (:pwd local-ice)
                           :fingerprint local-fp
                           :setup setup}
         dc-root-atom (server-shared/init-atom-cursor!
                       jvm-mesh-runtime-atom
                       [:dc-instances (java.util.UUID/randomUUID)]
                       {:running false
                        :state-atom nil
                        :channel nil
                        :selector nil
                        :loop-future nil
                        :remote-addr nil
                        :callbacks nil})
         cur #(server-shared/make-atom-cursor dc-root-atom [%])]
     {:opts opts
      :cert-data cert-data
      :ice-creds local-ice
      :local-sdp-params local-sdp-params
      :running (cur :running)
      :state-atom (cur :state-atom)
      :channel (cur :channel)
      :selector (cur :selector)
      :loop-future (cur :loop-future)
      :remote-addr (cur :remote-addr)
      :shared-channel? false
      :callbacks (cur :callbacks)})))

(defn send-peer-keepalives!
  "Sends a keepalive frame to each connected peer DataChannel."
  [peer-conns]
  (server-shared/send-peer-keepalives!
   peer-conns
   {:apply-event! apply-mesh-conn-event!
    :on-send-error! (fn [_peer-hex e] (log-mesh-error "Failed to send keepalive" e))}))

(declare init-datachannel-peer!)

(defn check-and-reconnect-peers!
  "Checks peer datachannel health and attempts reconnect if closed, stalled during handshake, or quiet past timeout-ms.
   Respects dynamic membership changes in [:state-atom :peers-map], shutting down connections to removed peers."
  ([ctx]
   (check-and-reconnect-peers! ctx 20000 (System/currentTimeMillis)))
  ([ctx timeout-ms]
   (check-and-reconnect-peers! ctx timeout-ms (System/currentTimeMillis)))
  ([ctx timeout-ms now-ms]
   (let [active-peers-map (when-let [sa (get-in ctx [:shell-node :state-atom])]
                            (:peers-map @sa))]
     (server-shared/check-and-reconnect-peers!
      ctx active-peers-map timeout-ms now-ms
      {:apply-event! apply-mesh-conn-event!
       :init-peer! init-datachannel-peer!
       :on-reconnect-error! (fn [pid e] (log-mesh-error (str "Peer reconnect error for " pid) e))}))))

(defn- start-ticker!
  "Starts the periodic virtual-thread timer pushing :tick events, sending peer keepalives, and auto-reconnecting."
  [ctx tick-interval-ms]
  (let [{:keys [shell-node transport]} ctx
        timeout-ms (max 20000 (* 2 (long tick-interval-ms)))
        executor (Executors/newSingleThreadScheduledExecutor)
        initial-delay (let [t (long tick-interval-ms)
                            rem-ms (mod (System/currentTimeMillis) t)]
                        (if (zero? rem-ms) t (- t rem-ms)))]
    (.scheduleAtFixedRate executor
                          (fn []
                            (try
                              (async/put! (:events-in shell-node)
                                          {:type :tick :now-ms (System/currentTimeMillis) :rng (java.util.Random.)})
                              (when (= transport :datachannel)
                                (send-peer-keepalives! (:peer-conns ctx))
                                (check-and-reconnect-peers! ctx timeout-ms))
                              (when-let [ac (:agent-conns ctx)]
                                (reap-idle-anon-agent-conns! ac 10000))
                              (catch Exception e
                                (log-mesh-error "Ticker loop error" e))))
                          initial-delay
                          tick-interval-ms
                          TimeUnit/MILLISECONDS)
    executor))

(def ensure-fressian-wire-bytes "Alias for `core-mesh/ensure-fressian-wire-bytes`." core-mesh/ensure-fressian-wire-bytes)

(defn set-active-subnet-policies!
  "Sets the active server-side `:subnet-policies` map enforced by JVM mesh DC ingress,
   gossip fanout, and replay (`lumen-0176`, BIP B Flip #3 parity with Node `full_node_main.cljs`)."
  [policies]
  (swap! jvm-mesh-runtime-atom assoc :active-subnet-policies (if (map? policies) policies {})))

(defn forward-gossip-to-agents!
  "Forwards a frozen gossip network event to all connected agent DataChannels, optionally excluding a sender.
   Deduplicates messages per agent connection using :sent-msg-ids, enforces Fressian wire encoding and
   BIP B Flip #3 confidentiality policies (`jvm-mesh-runtime-atom`), and drops malformed bytes loudly."
  [agent-conns frozen-evt exclude-sender]
  (server-shared/forward-gossip-to-agents!
   agent-conns frozen-evt exclude-sender
   {:apply-event! apply-mesh-conn-event!
    :require-established? false
    :subnet-policies (:active-subnet-policies @jvm-mesh-runtime-atom)}))

(defn- record-bounded-sent-msg-id!
  "Records `mid` on `agent-conns`/`pk`, enforcing the 1024-entry FIFO cap for both
   canonical reducer-managed connections and legacy IAtom `:sent-msg-ids` callers (Wave 21A)."
  [agent-conns pk conn mid]
  (when mid
    (if (instance? clojure.lang.IAtom (:sent-msg-ids conn))
      (swap! (:sent-msg-ids conn)
             (fn [curr]
               (let [curr-set (set curr)
                     curr-order (or (::sent-order (meta curr)) (vec curr-set))]
                 (if (contains? curr-set mid)
                   curr
                   (let [overflow? (>= (count curr-set) 1024)
                         evicted (when overflow? (first curr-order))
                         next-set (cond-> curr-set
                                    evicted (disj evicted)
                                    true (conj mid))
                         next-order (conj (if overflow? (into [] (subvec curr-order 1)) curr-order) mid)]
                     (with-meta next-set {::sent-order next-order}))))))
      (apply-mesh-conn-event! agent-conns pk {:type :record-sent-msg :msg-id mid}))))

(defn forward-relay-agent-effect!
  "Forwards an admitted relay `:forward-to-agents` effect (broadcasts incl. zero-burn
   chat subnets and unicast DMs) to authenticated connected WebRTC agent DataChannels."
  [agent-conns eff]
  (server-shared/dispatch-relay-agent-forward!
   agent-conns eff
   {:plan? true
    :channel-id-fn conn-channel-id
    :send-node! api/send!
    :record-sent! record-bounded-sent-msg-id!
    :on-send-failed! (fn [acs pk err]
                       (apply-mesh-conn-event! acs pk {:type :send-failed :error err}))}))

(defn- start-net-out-loop!
  "Consumes net-out commands, transforms them to peer events, and delivers to targets."
  [ctx]
  (let [{:keys [shell-node identity transport in-mem-bus agent-conns]} ctx]
    (async/go-loop []
      (when-let [cmd (async/<! (:net-out shell-node))]
        (try
          (let [targets (extract-command-target-hexes cmd)
                sender-hex (:pubkey-hex identity)
                evt (command->network-event cmd sender-hex)
                frozen (fressian/encode-wire evt)]
            (if (= transport :in-memory)
              (doseq [target targets]
                (when-let [peer-entry (get-in @in-mem-bus [:in-memory-bus target])]
                  (let [thawed (assoc (fressian/decode-wire frozen)
                                      :sender sender-hex
                                      :sender-pubkey-bytes (get-in identity [:keypair :public])
                                      :rng (java.util.Random.))]
                    (async/put! (:network-in peer-entry) thawed))))
              (server-shared/deliver-net-out-targets! ctx targets evt frozen apply-mesh-conn-event!))
            (when (and (or (= (:type cmd) :send-gossip)
                           (= (:type evt) :receive-gossip))
                       agent-conns)
              (forward-gossip-to-agents! agent-conns frozen nil)))
          (catch Exception e
            (log-mesh-error "Net-out loop error" e)))
        (recur)))))

(defn- init-datachannel-peer!
  "Establishes a single peer DataChannel connection using single-authority lifecycle state machine."
  [ctx pid peer-cfg]
  (let [{:keys [shell-node]} ctx]
    (server-shared/init-datachannel-peer!
     ctx pid peer-cfg
     {:apply-event! apply-mesh-conn-event!
      :create-peer-node! create-peer-datachannel-node
      :get-state-map (fn []
                       (or (when-let [sa (:state-atom shell-node)] @sa)
                           (when shell-node (query-node-state shell-node 500))))
      :on-dial-invalid! (fn [reason p detail]
                          (when-let [[msg data] (case reason
                                                  :invalid-peer-fingerprint ["Invalid peer fingerprint" {:peer p :fingerprint detail}]
                                                  :missing-ice-credentials ["Missing ICE credentials" (assoc detail :peer p)]
                                                  nil)]
                            (log-mesh-error (str msg " for " p) (ex-info msg data))))
      :on-init-error! (fn [reason p e]
                        (if (= reason :peer-mesh-chunk-send-failed)
                          (log-mesh-error "Failed to send peer artifact-blob-chunk-res" e)
                          (log-mesh-error (format "Failed to connect to peer %s" p) e)))
      :on-ledger-sync-response! (fn [ls-atom msg]
                                  (server-shared/apply-ledger-sync-response! ls-atom msg nil))
      :handle-chunk-req! (fn [node ch-id msg]
                           (try
                             (api/send! node (fressian/encode-wire
                                              (if-let [sdir (or (:state-dir shell-node) (get-in shell-node [:config :state-dir]))]
                                                (serve-disk-blob-chunk-req sdir msg)
                                                (deploy/serve-mesh-blob-chunk nil msg)))
                                        ch-id)
                             (catch Exception e
                               (log-mesh-error "Failed to send peer artifact-blob-chunk-res" e))))
      :on-chunk-res! (fn [msg]
                       (when-let [req-id (:req-id msg)]
                         (when-let [^LinkedBlockingQueue q (get-in @jvm-mesh-runtime-atom [:peer-mesh-chunk-handlers req-id])]
                           (.offer q msg))))
      :dispatch-peer-event! (fn [peer-hex msg]
                              (async/put! (:network-in shell-node)
                                          (assoc msg
                                                 :sender peer-hex
                                                 :sender-pubkey-bytes (basalt/hex->bytes peer-hex)
                                                 :now-ms (System/currentTimeMillis)
                                                 :rng (java.util.Random.))))
      :forward-gossip! forward-gossip-to-agents!})))

(defn- replay-cached-gossip-to-agent!
  "Replays all cached epoch gossip messages to a newly connected or identified agent DataChannel,
   deduplicating per agent connection via :sent-msg-ids."
  [shell-node agent-conns conn-key]
  (server-shared/replay-cached-gossip-to-agent!
   (query-node-state shell-node 200) agent-conns conn-key
   {:apply-event! apply-mesh-conn-event!
    :subnet-policies (:active-subnet-policies @jvm-mesh-runtime-atom)}))

(def build-validator-chain-state-snapshot "Alias for `core-mesh/build-validator-chain-state-snapshot`." core-mesh/build-validator-chain-state-snapshot)

(defn query-peer-validators-chain-state!
  "Queries connected validator peers over the persistent in-band `peer-conns` mesh
   for signed chain-state snapshots of `target-pubkey` with `nonce` (`P-NET-1`).
   Returns vector of signed snapshots collected within `timeout-ms` (default 800ms)."
  ([vnode target-pubkey nonce]
   (query-peer-validators-chain-state! vnode target-pubkey nonce 800))
  ([vnode target-pubkey nonce timeout-ms]
   (let [pconns-atom (:peer-conns vnode)
         w-atom (:peer-snapshot-waiters vnode)
         open-conns (server-shared/open-peer-conns-for-query pconns-atom)]
     (if-not (and target-pubkey (instance? clojure.lang.IAtom w-atom) (seq open-conns))
       []
       (let [n-str (str (or nonce ""))
             k [target-pubkey n-str]
             snaps-atom (server-shared/make-atom-cursor w-atom [k :snapshots])
             done-prom (promise)
             payload (server-shared/encode-peer-chain-state-query target-pubkey n-str)]
         (swap! w-atom assoc k {:snapshots []
                                :snapshots-atom snaps-atom
                                :done-promise done-prom
                                :target-count (count open-conns)})
         (try
           (server-shared/send-peer-chain-state-queries! open-conns payload api/send! conn-channel-id)
           (deref done-prom (schema/long0 timeout-ms 800) false)
           (or @snaps-atom [])
           (finally
             (swap! w-atom dissoc k))))))))

(defn make-agent-connection-handler
  "Returns a connection handler function for an incoming agent node.
   Works identically for UDP and TCP agent connections using single-authority lifecycle state."
  ([shell-node agent-conns]
   (make-agent-connection-handler shell-node agent-conns nil nil))
  ([shell-node agent-conns peer-ice-pwds]
   (make-agent-connection-handler shell-node agent-conns peer-ice-pwds nil))
  ([shell-node agent-conns peer-ice-pwds validator-identity]
   (server-shared/make-shared-agent-connection-handler
    {:agent-conns agent-conns
     :peer-ice-pwds peer-ice-pwds
     :max-pwds 512
     :safe-close-dc! safe-close-dc!
     :prepare-agent-node! (fn [agent-node]
                            (when (and (map? agent-node)
                                       (instance? clojure.lang.IAtom (:loop-future agent-node))
                                       (nil? @(:loop-future agent-node))
                                       (instance? clojure.lang.IAtom (:selector agent-node)))
                              (reset! (:selector agent-node) nil)))
     :admit-connect! (fn [agent-node remote-ip active-cnt _now-ms]
                       (let [ck-blocked? (and (not (server-shared/should-bypass-agent-pre-auth-cookie? agent-node))
                                              (some? (:defense-state @jvm-mesh-runtime-atom))
                                              (let [ck-cb (server-shared/make-pre-auth-cookie-callback
                                                           {:defense-atom jvm-mesh-runtime-atom
                                                            :active-conns-fn (constantly active-cnt)})
                                                    dec (ck-cb {:transport-ip remote-ip :cookie (:pre-auth-cookie agent-node)})]
                                                (not= :allow (:action dec))))]
                         (when ck-blocked?
                           (log-mesh-error "Agent rejected by pre-auth cookie gate" nil))
                         {:admitted? (not ck-blocked?)}))
     :on-cap-exceeded! (fn [active-cnt cap]
                         (log-mesh-error (str "Agent conn cap exceeded (" active-cnt "/" cap "), closing incoming node") nil))
     :alloc-anon-key! (fn [agent-node] [:anon (System/identityHashCode agent-node)])
     :apply-event! apply-mesh-conn-event!
     :rebind-sender! apply-agent-sender-rebind!
     :replay-gossip! #(replay-cached-gossip-to-agent! shell-node agent-conns %)
     :unwrap-event! (fn [payload]
                      (let [u-res (core-mesh/unwrap-authenticated-agent-event-detailed
                                   payload (server-shared/build-agent-unwrap-opts (:config shell-node)))]
                        (if (:ok? u-res)
                          (:event u-res)
                          (do
                            (default-mesh-conn-diagnose!
                             (or (:diagnose u-res)
                                 {:fx/type :fx/diagnose :reason (or (:error u-res) :wire-malformed)}))
                            nil))))
     :on-ice-evict-diag! #(log-mesh-error (str "peer-ice-pwds evicted: " (pr-str %)) nil)
     :on-ignored-stale-rpc! (fn [ck evt-type gen]
                              (record-ignored-stale-rpc! agent-conns ck evt-type gen)
                              (log-mesh-error (str "Ignored stale agent RPC (" evt-type ") on conn " ck) nil))
     :handle-chunk-req! (fn [agent-node unwrapped cid _ck _ng]
                          (let [req-cid (str (:cid unwrapped))
                                st (or (when-let [sa (:state-atom shell-node)] @sa)
                                       (when shell-node (query-node-state shell-node 500)))
                                blob-bs (get-in st [:data :blob-store :entries req-cid :bytes])
                                res-map (if (fressian/bytes? blob-bs)
                                          (deploy/serve-mesh-blob-chunk blob-bs unwrapped)
                                          (if-let [sdir (or (:state-dir shell-node)
                                                            (get-in shell-node [:config :state-dir]))]
                                            (serve-disk-blob-chunk-req sdir unwrapped)
                                            (deploy/serve-mesh-blob-chunk nil unwrapped)))]
                            (try (api/send! agent-node (fressian/encode-wire res-map) cid)
                                 (catch Exception e (log-mesh-error "Failed to send artifact-blob-chunk-res to agent" e)))))
     :handle-query-chain-state! (fn [agent-node unwrapped cid conn-key node-gen]
                                  (let [st (or (when-let [sa (:state-atom shell-node)] @sa)
                                               (when shell-node (query-node-state shell-node 500)))
                                        v-id (or validator-identity (:identity shell-node))
                                        snapshot (when (and (map? st) (seq st))
                                                   (build-validator-chain-state-snapshot st v-id (:pubkey unwrapped) (:nonce unwrapped)))]
                                    (when (and (map? snapshot) (string? (:signature snapshot)) (not (str/blank? (:signature snapshot))))
                                      (try (api/send! agent-node (fressian/encode-wire snapshot) cid)
                                           (catch Exception e (log-mesh-error "Failed to send chain-state-snapshot to agent" e))))
                                    (when (anon-conn-key? @conn-key)
                                      (when agent-conns
                                        (apply-mesh-conn-event! agent-conns @conn-key
                                                                {:type :on-close :generation @node-gen :node agent-node}))
                                      (safe-close-dc! agent-node))))
     :subnet-policies-fn #(:active-subnet-policies @jvm-mesh-runtime-atom)
     :on-gossip-rejected! (fn [cr]
                            (log-mesh-error
                             (str "Rejected DC gossip by confidentiality policy: "
                                  (name (or (:error cr) :cleartext-rejected-on-encrypted-subnet)))
                             nil))
     :on-gossip-admitted! (fn [unwrapped payload]
                            (async/put! (:network-in shell-node) unwrapped)
                            (when (and (= (:type unwrapped) :receive-gossip) agent-conns)
                              (forward-gossip-to-agents! agent-conns payload (:sender unwrapped))))
     :channel-id-fn conn-channel-id})))

(defn- ensure-jvm-defense-state!
  "Initializes single-authority `:defense-state` (with CSPRNG 32B `:cookie-secret`) inside
   `jvm-mesh-runtime-atom` (0 new atoms) and applies resolved Wave 47 pre-auth cookie policy."
  [cfg]
  (let [cur-secret (get-in @jvm-mesh-runtime-atom [:defense-state :policy :cookie-secret])
        secret (or cur-secret
                   (let [bs (byte-array 32)]
                     (.nextBytes (SecureRandom.) bs)
                     (fressian/bytes->hex bs)))
        pol (server-shared/resolve-server-pre-auth-cookie-policy cfg secret)]
    (when-not (:ok? pol)
      (throw (ex-info (str "Invalid pre-auth cookie policy: " (name (or (:error pol) :invalid-pre-auth-cookie-policy))) pol)))
    (swap! jvm-mesh-runtime-atom update :defense-state
           #(-> (or % (defense/init-defense-state {:cookie-secret secret}))
                (server-shared/apply-pre-auth-cookie-policy-to-defense-state pol)))
    pol))

(defn- init-agent-listener!
  "Starts agent ingress listener when enabled.
   Sanitizes incoming agent messages using unwrap-authenticated-agent-event."
  [config identity shell-node transport agent-conns peer-ice-pwds]
  (when (and (= transport :datachannel)
             (get-in config [:cluster :listen-agents?] false))
    (ensure-jvm-defense-state! config)
    (let [port (int (get-in config [:cluster :agent-port] 5010))
          cookie-fn (server-shared/make-pre-auth-cookie-callback
                     {:defense-atom jvm-mesh-runtime-atom
                      :active-conns-fn #(if agent-conns (core-mesh/live-agent-conns-count @agent-conns) 0)
                      :on-diagnose! #(log-mesh-error (str "pre-auth-cookie: " (pr-str %)) nil)})
          listen-opts {:port port
                       :cert-data (:cert-data identity)
                       :ice-creds (:ice-creds identity)
                       :peer-ice-pwds peer-ice-pwds
                       :pre-auth-cookie-fn cookie-fn}]
      (api/listen! listen-opts
                   {:on-connection (make-agent-connection-handler shell-node agent-conns peer-ice-pwds identity)}))))

(defn- init-agent-tcp-listener!
  "Starts TCP agent ingress listener when enabled (RFC 4571 framing)."
  [config identity shell-node transport agent-conns peer-ice-pwds]
  (when (and (= transport :datachannel)
             (get-in config [:cluster :listen-agents?] false))
    (let [port (int (or (get-in config [:cluster :agent-tcp-port])
                        (get-in config [:cluster :agent-port])
                        5010))
          listen-opts {:port port
                       :cert-data (:cert-data identity)
                       :ice-creds (:ice-creds identity)
                       :peer-ice-pwds peer-ice-pwds}]
      (api/listen-tcp! listen-opts
                       {:on-connection (make-agent-connection-handler shell-node agent-conns peer-ice-pwds identity)}))))

;; ---------------------------------------------------------------------------
;; Transparent Go-Loop Shell Node (Inlined from bitecho.shell.core)
;; ---------------------------------------------------------------------------

(def is-network-command? "Alias for `core-mesh/is-network-command?`." core-mesh/is-network-command?)
(def allowed-network-events "Alias for `core-mesh/allowed-network-events`." core-mesh/allowed-network-events)
(def ^:private valid-network-event? "Alias for `core-mesh/valid-network-event?`." core-mesh/valid-network-event?)

(defn- dispatch-commands!
  "Routes generated commands to appropriate shell output channels via `kernel-exec/exec-effects!`."
  [commands app-out net-out events-in node-pubkey]
  (kernel-exec/exec-effects!
   commands
   {:app-event #(async/put! app-out (assoc % :node-pubkey node-pubkey))
    :diagnose default-mesh-conn-diagnose!}
   {:default-handler #(async/put! (if (is-network-command? %) net-out events-in) %)}))

(defn- persist-snapshot-step!
  [writer-st state-to-save snapshot-filename {:keys [node-id state-dir keep-epochs min-keep]}]
  (try
    (if (and node-id state-dir)
      (let [ep (long (or (:last-executed-finalized-epoch state-to-save) (:epoch state-to-save) 0))
            [st1 effs1] (snap/transition-writer writer-st {:type :request-write :epoch ep :payload state-to-save :node-id node-id})]
        (reduce (fn [[wst ok-res] {:keys [effect payload epoch generation]}]
                  (if (= :write-snapshot effect)
                    (let [wres (save-epoch-snapshot!
                                state-dir node-id payload
                                {:epoch epoch :keep-epochs (or keep-epochs snap/default-keep-epochs)
                                 :min-keep (or min-keep snap/default-min-keep)})
                          ev (merge {:generation generation :epoch epoch}
                                    (if (:ok? wres)
                                      {:type :write-succeeded :filename (:filename wres)}
                                      {:type :write-failed :error (:error wres)}))]
                      [(first (snap/transition-writer wst ev))
                       (if (:ok? wres) ok-res {:ok? false :error (or (:error wres) :snapshot-write-failed)})])
                    [wst ok-res]))
                [st1 {:ok? true}] effs1))
      (let [r (save-state-to-disk snapshot-filename state-to-save)]
        [writer-st (if (false? (:ok? r)) {:ok? false :error (or (:error r) :snapshot-write-failed)} {:ok? true})]))
    (catch Throwable t
      [writer-st {:ok? false :error (or (.getMessage ^Throwable t) (str (class t)))}])))

(defn- start-persistence-worker!
  "Spawns a dedicated thread draining persist-ch to immutable epoch-addressed snapshots
   via `bitecho.snapshot.core` (when `:node-id` and `:state-dir` are supplied) or
   `save-state-to-disk` for explicit single-file test paths.
   Supports acked persist-before-send envelopes `{::persist-state st ::ack-ch ch}` (R9)."
  [persist-ch snapshot-filename {:keys [node-id keep-epochs min-keep] :as opts}]
  (let [init-writer (snap/init-writer-state {:node-id (or node-id "node") :keep-epochs keep-epochs :min-keep min-keep})]
    (async/thread
      (loop [writer-st init-writer]
        (when-let [item (async/<!! persist-ch)]
          (let [ack-ch (when (map? item) (::ack-ch item))
                [next-writer res] (persist-snapshot-step! writer-st (if ack-ch (::persist-state item) item) snapshot-filename opts)]
            (when ack-ch (async/put! ack-ch res))
            (recur next-writer)))))))

(defn start-node
  "Starts a transparent go-loop wrapping the state machine.
   Returns a map with channels :events-in, :network-in, :net-out, :app-out, :persist-ch, :stop-ch, and :state-atom.
   Snapshots state to disk via dedicated async/thread worker with acked persist-before-send (R9).
   Accepts an optional opts map:
     :persist?  — when false, disables persistence entirely (default true)
     :persist-every-event? — when true, persists on every event rather than throttling to :tick"
  ([initial-state]
   (start-node initial-state default-snapshot-filename))
  ([initial-state snapshot-filename]
   (start-node initial-state snapshot-filename {}))
  ([initial-state snapshot-filename opts]
   (let [persist? (get opts :persist? true)
         persist-every? (get opts :persist-every-event? false)
         state-atom (atom initial-state)
         events-in (async/chan 8192)
         network-in (async/chan 8192)
         net-out (async/chan 8192)
         app-out (async/chan 8192)
         persist-ch (when persist? (async/chan 2))
         persist-done-ch (when persist? (start-persistence-worker! persist-ch snapshot-filename opts))
         stop-ch (async/chan)
         set-st! #(do (reset! state-atom %) %)]
     (async/go-loop [state initial-state
                     kst (kernel/init-kernel-state {:chain initial-state})]
       (let [[val port] (async/alts! [events-in network-in stop-ch])]
         (cond
           (= port stop-ch) nil
           (nil? val) (recur state kst)
           (and (= port network-in) (not (valid-network-event? val)))
           (recur (set-st! (update state :dropped-network-events-count inc0)) kst)
           (and (= port events-in) (= (:type val) :query-state))
           (do (async/put! (:reply-chan val) state) (recur state kst))
           :else
           (let [res (try
                       (kernel/step-chain-event (assoc-in kst [:durable :chain] state) val
                                                {:ingress (if (= port network-in) :wire (if (= (:type val) :tick) :timer :internal))
                                                 :scope :chain})
                       (catch Throwable t {:exception t}))]
             (if-let [t (:exception res)]
               (recur (set-st! (-> state (update :event-errors-count inc0)
                                   (assoc :last-event-error (or (.getMessage ^Throwable t) (str (class t))))))
                      kst)
               (let [{new-state :state commands :commands kst' :kernel} res
                     has-vote? (boolean (some bip048-rt/vote-shaped-command? commands))
                     need-persist? (and persist? (or persist-every? has-vote? (and (= port events-in) (= (:type val) :tick))))
                     [pres stopped?] (if need-persist?
                                       (let [ack-ch (async/chan 1)
                                             _ (async/>! persist-ch {::persist-state new-state ::ack-ch ack-ch})
                                             [r p] (async/alts! [ack-ch stop-ch])]
                                         [r (= p stop-ch)])
                                       [{:ok? true} false])]
                 (when-not stopped?
                   (if (:ok? pres)
                     (do (set-st! new-state)
                         (dispatch-commands! commands app-out net-out events-in (:node-pubkey new-state))
                         (recur new-state (update kst' :durable dissoc :chain)))
                     (let [err (or (:error pres) :persist-failed)]
                       (recur (set-st! (-> state (update :persist-errors-count inc0) (assoc :last-persist-error err)
                                           (update-in [:diagnostics :persist-failed] inc0) (assoc-in [:diagnostics :last-error] err)))
                              kst))))))))))
     {:events-in events-in :network-in network-in :net-out net-out :app-out app-out
      :persist-ch persist-ch :persist-done-ch persist-done-ch :stop-ch stop-ch :state-atom state-atom})))

(defn stop-node
  "Gracefully stops a running shell node."
  [node]
  (async/put! (:stop-ch node) true)
  (doseq [k [:events-in :network-in :net-out :app-out]] (async/close! (get node k)))
  (when-let [pch (:persist-ch node)]
    (when-let [st-atom (:state-atom node)]
      (async/put! pch @st-atom))
    (async/close! pch)
    (when-let [done-ch (:persist-done-ch node)]
      (async/alts!! [done-ch (async/timeout 2000)]))))

(defn stop-mesh-node!
  "Stops all running resources of a mesh node cleanly."
  [mesh-node]
  (when-let [^HttpServer srv (:http-server mesh-node)] (try (.stop srv 0) (catch Exception _ nil)))
  (when-let [^java.util.concurrent.ExecutorService exec (:ticker-executor mesh-node)] (try (.shutdownNow exec) (catch Exception _ nil)))
  (doseq [k [:agent-listener :agent-tcp-listener]]
    (when-let [l (get mesh-node k)] (safe-close-dc! l)))
  (doseq [k [:peer-conns :agent-conns]]
    (when-let [cs (get mesh-node k)]
      (doseq [[ck _] @cs] (apply-mesh-conn-event! cs ck {:type :shutdown}))))
  (when-let [psw (:peer-snapshot-waiters mesh-node)]
    (doseq [[_ p] @psw] (try (deliver p nil) (catch Exception _ nil)))
    (reset! psw {}))
  (when-let [pwds (:peer-ice-pwds mesh-node)] (reset! pwds {:order []}))
  (swap! jvm-mesh-runtime-atom assoc :peer-mesh-chunk-handlers {})
  (when (= (:transport mesh-node) :in-memory)
    (swap! jvm-mesh-runtime-atom update :in-memory-bus dissoc (get-in mesh-node [:identity :pubkey-hex])))
  (when-let [sh (:shell-node mesh-node)] (try (stop-node sh) (catch Exception _ nil)))
  true)

(defn start-mesh-node!
  "Starts a full Bitecho mesh node."
  ([config]
   (start-mesh-node! config {}))
  ([config opts]
   (let [merged-pols (merge-with merge (:subnet-policies config) (get-in config [:http :relay :subnet-policies]))
         _ (when (seq merged-pols)
             (set-active-subnet-policies! merged-pols))
         node-id (or (:node/id config) (:node-id config) :node-1)
         state-dir (or (:state-dir config) "data")
         identity (or (:identity opts) (identity/load-or-create-node-identity! state-dir node-id))
         transport (or (:transport opts) (:transport config) :datachannel)
         state-subdir (str (io/file state-dir "state"))
         legacy-snap-name (str "snapshot-" (snap/sanitize-node-id node-id) ".edn")
         snapshot-file (str (io/file state-subdir legacy-snap-name))
         loaded-state (or (when-let [f (:snapshot-file opts)] (load-state-from-disk f))
                          (load-latest-epoch-snapshot state-subdir node-id legacy-snap-name))
         initial-state (if loaded-state
                         (rebind-restored-state loaded-state config identity)
                         (build-initial-node-state config identity))
         shell-node (start-node initial-state snapshot-file
                                {:persist? (get opts :persist? true)
                                 :node-id node-id
                                 :state-dir state-subdir
                                 :keep-epochs (or (:snapshot-keep-epochs config) snap/default-keep-epochs)
                                 :min-keep (or (:snapshot-min-keep config) snap/default-min-keep)})
         mesh-root-atom (server-shared/init-atom-cursor!
                         jvm-mesh-runtime-atom
                         [:mesh-instances (java.util.UUID/randomUUID)]
                         {:peer-conns {}
                          :agent-conns {}
                          :peer-ice-pwds {:order []}
                          :peer-snapshot-waiters {}
                          :ledger-sync (core-mesh/init-ledger-sync-state)
                          :cas-retry (state-root/init-cas-retry-window)
                          :state-root nil})
         cur #(server-shared/make-atom-cursor mesh-root-atom [%])
         peer-conns (cur :peer-conns)
         agent-conns (cur :agent-conns)
         peer-ice-pwds (cur :peer-ice-pwds)
         peer-snapshot-waiters (cur :peer-snapshot-waiters)
         ledger-sync-atom (cur :ledger-sync)
         cas-retry-atom (cur :cas-retry)
         state-root-atom (server-shared/init-atom-cursor!
                          mesh-root-atom
                          [:state-root]
                          (reduce (fn [r spec]
                                    (first (state-root/register-resource-registry r spec)))
                                  (state-root/register-persistence-sanitizer
                                   (state-root/init-state-root {:node-id node-id :runtime :jvm-mesh})
                                   strip-unserializable-state)
                                  (let [reg (fn [nm mx ev rp d]
                                              {:registry/name nm :registry/bound {:max-entries mx :max-bytes nil :eviction ev}
                                               :registry/reaper rp :registry/destroy! d})]
                                    [(reg :shell/mesh-agent-conns state-root/default-max-agent-conns :oldest-idle
                                          {:interval-ms 10000 :anon-idle-ms 10000 :auth-idle-ms 300000}
                                          (fn [conn] (when-let [n (:node conn)] (safe-close-dc! n))))
                                     (reg :shell/mesh-peer-ice-pwds 512 :fifo {:on-insert-evict true}
                                          (fn [x]
                                            (when-let [u (if (map? x) (:ufrag x) x)]
                                              (record-mesh-cas-swap!
                                               cas-retry-atom :shell/mesh-peer-ice-pwds peer-ice-pwds
                                               #(server-shared/dissoc-peer-ice-pwd % u)))))
                                     (reg :shell/mesh-peer-snapshot-waiters 256 :timeout {:on-shutdown true}
                                          (fn [p] (when p (try (deliver p nil) (catch Exception _ nil)))))
                                     (reg :shell/mesh-chunk-handlers state-root/default-max-chunk-handlers :timeout {:timeout-ms 15000}
                                          (fn [k] (swap! jvm-mesh-runtime-atom update :peer-mesh-chunk-handlers dissoc k)))])))
         cluster-cfg (get config :cluster {})
         nodes-cfg (get cluster-cfg :nodes {})
         sorted-ids (vec (sort-by name (keys nodes-cfg)))
         node-idx (into {} (map-indexed (fn [i k] [k i]) sorted-ids))
         ctx {:node-id node-id
              :config config
              :identity identity
              :transport transport
              :shell-node shell-node
              :state-root-atom state-root-atom
              :cas-retry-atom cas-retry-atom
              :peer-conns peer-conns
              :agent-conns agent-conns
              :peer-ice-pwds peer-ice-pwds
              :peer-snapshot-waiters peer-snapshot-waiters
              :ledger-sync-atom ledger-sync-atom
              :in-mem-bus jvm-mesh-runtime-atom
              :node-idx node-idx
              :nodes-cfg nodes-cfg}]
     (if (= transport :in-memory)
       (swap! jvm-mesh-runtime-atom assoc-in [:in-memory-bus (:pubkey-hex identity)] {:node-id node-id :network-in (:network-in shell-node)})
       (doseq [[pid pcfg] nodes-cfg :when (not= pid node-id)]
         (try
           (init-datachannel-peer! ctx pid pcfg)
           (catch Exception e
             (log-mesh-error (str "Failed to initialize peer " pid) e)))))
     (start-net-out-loop! ctx)
     (let [tick-interval (or (get-in config [:protocol :tick-interval-ms])
                             (get-in initial-state [:config :tick-interval-ms])
                             (:tick-interval-ms config/devnet-config)
                             10000)
           ticker (start-ticker! ctx tick-interval)
           agent-listener (init-agent-listener! config identity shell-node transport agent-conns peer-ice-pwds)
           agent-tcp-listener (init-agent-tcp-listener! config identity shell-node transport agent-conns peer-ice-pwds)
           http-server (start-http-server! (get config :http {})
                                           ctx
                                           (count (disj (set (keys nodes-cfg)) node-id))
                                           initial-state)
           node-map (merge (dissoc ctx :ledger-sync-atom :in-mem-bus :node-idx :nodes-cfg)
                           {:state-atom (:state-atom shell-node)
                            :http-server http-server
                            :ticker-executor ticker
                            :agent-listener agent-listener
                            :agent-tcp-listener agent-tcp-listener})]
       (assoc node-map :stop! #(stop-mesh-node! node-map))))))

;; =============================================================================
;; Memento Agent Continuity Crypto (Merged from bitecho.shell.memento-crypto in BIP-060 W8-B)
;; =============================================================================

;; =============================================================================
;; Key Extraction Helpers (SPKI 44B / PKCS#8 48B -> Raw 32B)
;; =============================================================================

(defn extract-ed25519-seed32
  "Extracts the raw 32-byte Ed25519 seed from a 48-byte PKCS#8 DER private key
   (or returns a 32-byte raw seed directly)."
  ^bytes [priv-bytes]
  (let [bs (if (string? priv-bytes) (fressian/hex->bytes priv-bytes) priv-bytes)
        n (fressian/count-bytes bs)]
    (cond
      (= n 32) bs
      (= n 48) (mc/slice-bytes bs 16 32)
      :else (throw (ex-info "Unsupported Ed25519 private key length" {:length n})))))

(defn extract-ed25519-pub32
  "Extracts the raw 32-byte Ed25519 public key from a 44-byte X.509 SPKI DER public key
   (or returns a 32-byte raw public key directly)."
  ^bytes [pub-bytes]
  (let [bs (if (string? pub-bytes) (fressian/hex->bytes pub-bytes) pub-bytes)
        n (fressian/count-bytes bs)]
    (cond
      (= n 32) bs
      (= n 44) (mc/slice-bytes bs 12 32)
      :else (throw (ex-info "Unsupported Ed25519 public key length" {:length n})))))

;; =============================================================================
;; BIP-A Rolodex Signing & Verification
;; =============================================================================

(defn sign-rolodex-entry
  "Signs a Rolodex entry under domain tag \"bitecho/rolodex/v1\", returning hex signature."
  [ed25519-priv entry]
  (let [msg (rolodex/entry-signing-bytes entry)]
    (fressian/bytes->hex (crypto/sign ed25519-priv msg))))

(defn verify-rolodex-entry
  "Verifies a Rolodex entry's Ed25519 signature under domain tag \"bitecho/rolodex/v1\"."
  [ed25519-pub entry sig-hex-or-bytes]
  (let [msg (rolodex/entry-signing-bytes entry)
        sig (if (string? sig-hex-or-bytes)
              (fressian/hex->bytes sig-hex-or-bytes)
              sig-hex-or-bytes)]
    (boolean (crypto/verify ed25519-pub msg sig))))

;; =============================================================================
;; BIP-C Genesis Signature & HKDF-SHA-256 + AES-256-GCM Memory Chain
;; =============================================================================

(defn sign-genesis-memory
  "Produces the 64-byte RFC 8032 Ed25519 signature over
   \"bitecho/memento/genesis/v1\" || raw32(pubkey)."
  ^bytes [ed25519-priv ed25519-pub]
  (let [pub32 (extract-ed25519-pub32 ed25519-pub)
        msg (memory-chain/genesis-message-bytes pub32)]
    (crypto/sign ed25519-priv msg)))

(defn verify-genesis-memory
  "Verifies the 64-byte RFC 8032 Ed25519 genesis signature over
   \"bitecho/memento/genesis/v1\" || raw32(pubkey)."
  [ed25519-pub sig-bytes]
  (let [pub32 (extract-ed25519-pub32 ed25519-pub)
        sig (if (string? sig-bytes) (fressian/hex->bytes sig-bytes) sig-bytes)
        msg (memory-chain/genesis-message-bytes pub32)]
    (boolean (and (= 64 (fressian/count-bytes sig))
                  (crypto/verify ed25519-pub msg sig)))))

(defn derive-aead-key
  "Derives 32-byte AES-256-GCM key via HKDF-SHA-256 over Ed25519 seed
   with info = \"bitecho/memento/aead/v1\"."
  ^bytes [ed25519-priv-or-seed]
  (let [seed32 (extract-ed25519-seed32 ed25519-priv-or-seed)]
    (sealed/hkdf-sha256 seed32 nil (memory-chain/aead-key-info) 32)))

(defn derive-nonce
  "Derives 12-byte AES-256-GCM nonce via HKDF-SHA-256 over Ed25519 seed
   with info = \"bitecho/memento/nonce/v1\" || be64(seq)."
  ^bytes [ed25519-priv-or-seed seq-num]
  (let [seed32 (extract-ed25519-seed32 ed25519-priv-or-seed)]
    (sealed/hkdf-sha256 seed32 nil (memory-chain/nonce-info seq-num) 12)))

(defn seal-memory-frame
  "Encrypts plaintext-bytes with AES-256-GCM using HKDF-derived key & nonce and canonical AAD,
   frames as be64(seq) || raw32(prev-cid) || be32(len) || ciphertext, and computes CID.
   Never returns key or seed bytes."
  [ed25519-priv seq-num prev-cid-hex plaintext-bytes]
  (let [k (derive-aead-key ed25519-priv)
        nonce (derive-nonce ed25519-priv seq-num)
        aad (memory-chain/aad-bytes seq-num prev-cid-hex)
        ct (sealed/aes-gcm-seal k nonce plaintext-bytes aad)
        frame (memory-chain/encode-frame seq-num prev-cid-hex ct)
        cid (memory-chain/frame-cid frame)]
    {:seq seq-num
     :prev-cid prev-cid-hex
     :cid cid
     :frame-bytes frame
     :ciphertext-len (fressian/count-bytes ct)}))

(defn open-memory-frame
  "Decodes canonical frame (enforcing 256 KiB pre-decode ceiling) and decrypts with AES-256-GCM.
   Returns {:ok? true :seq :prev-cid :cid :plaintext} or {:ok? false :code ...}."
  [ed25519-priv frame-bytes]
  (let [decoded (memory-chain/decode-frame frame-bytes)]
    (if-not (:ok? decoded)
      decoded
      (let [seq-num (:seq decoded)
            prev-cid (:prev-cid decoded)
            k (derive-aead-key ed25519-priv)
            nonce (derive-nonce ed25519-priv seq-num)
            aad (memory-chain/aad-bytes seq-num prev-cid)
            pt (sealed/aes-gcm-open k nonce (:ciphertext decoded) aad)]
        (if (nil? pt)
          {:ok? false :code :aead-tag-failure :cid (:cid decoded)}
          {:ok? true
           :seq seq-num
           :prev-cid prev-cid
           :cid (:cid decoded)
           :plaintext pt})))))
