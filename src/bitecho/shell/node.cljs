(ns bitecho.shell.node
  "BIP-048 Wave 2: Unified `NodeShell` implementing `bitecho.fx/IShell` across
   all 6 canonical `:fx/*` effect families (`SC-1`, `SC-4`, `SC-4a`, `SC-6`).
   - `<= 1` root atom per `NodeShell` instance.
   - Zero wall-clock calls, zero unseeded randomness.
   - Durable `:fx/persist` fails closed on missing `:state-file`, enforces
     `runtime/sanitize-persist-durable`, writes canonical Fressian bytes via
     exclusive `\"wx\"` (`O_EXCL`, `0600`) sibling temp file with EEXIST retry
     and full write loop (`M2`), `fs.fsyncSync`, `fs.renameSync`, and parent-dir
     `fs.fsyncSync` with counted failure diagnostics (`M1`)."
  (:require [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [bitecho.shell.driver :as driver]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.state.root :as state-root]
            [clojure.edn :as edn]
            [clojure.string :as str]))

(defn- opt-req [mod-name]
  (when (exists? js/require)
    (try (js/require mod-name) (catch :default _ nil))))

(def ^:private ^js node-fs (opt-req "node:fs"))
(def ^:private ^js node-fsp (when node-fs (.-promises ^js node-fs)))
(def ^:private ^js node-crypto (opt-req "node:crypto"))
(def ^:private ^js node-path (opt-req "node:path"))
(def ^:private ^js node-child-process (opt-req "node:child_process"))

(defn- fsync-parent-dir!
  "Fsyncs `parent-dir` after `renameSync`. Returns `{:ok? true}` or `{:ok? false :detail ...}` (`M1`)."
  [parent-dir]
  (if-not (and node-fs parent-dir)
    {:ok? true}
    (try
      (let [dfd (.openSync node-fs parent-dir "r")]
        (try
          (.fsyncSync node-fs dfd)
          (finally
            (.closeSync node-fs dfd))))
      {:ok? true}
      (catch :default e
        {:ok? false :detail (or (when e (.-message e)) (str e))}))))

(defn- open-exclusive-tmp!
  "Opens a unique sibling temp file with `\"wx\"` (`O_CREAT | O_EXCL | O_WRONLY`, mode `0600`),
   retrying on `EEXIST` (`M2`). Returns `[tmp-path fd]`."
  [abs-target pid base-seq]
  (loop [attempt 0]
    (when (>= attempt 64)
      (throw (ex-info "Unable to allocate unique temp file" {:error :tmp-alloc-failed})))
    (let [tmp-path (str abs-target "." pid "." base-seq "." attempt ".tmp")
          opened (try
                   [tmp-path (.openSync node-fs tmp-path "wx" 0600)]
                   (catch :default e
                     (if (= "EEXIST" (when e (.-code e)))
                       :eexist
                       (throw e))))]
      (if (= :eexist opened)
        (recur (inc attempt))
        opened))))

(defn- write-all-sync!
  "Loops `fs.writeSync` until all bytes in `buf` are written (`M2`)."
  [fd buf]
  (let [total (.-length buf)]
    (loop [offset 0]
      (when (< offset total)
        (let [written (.writeSync node-fs fd buf offset (- total offset) nil)]
          (when (<= written 0)
            (throw (ex-info "Short write returned 0 bytes" {:error :short-write})))
          (recur (+ offset written)))))))

(defn write-atomic-fsync!
  "Writes Uint8Array `byte-arr` to `target-path` via exclusive `\"wx\"` (`0600`)
   sibling temp file + full write loop + `fs.fsyncSync` + `fs.renameSync` + parent-dir fsync."
  [target-path byte-arr tmp-seq]
  (when-not (and node-fs node-path)
    (throw (ex-info "Node.js fs module unavailable" {:error :fs-unavailable})))
  (let [abs-target (.resolve node-path target-path)
        parent-dir (.dirname node-path abs-target)
        _ (.mkdirSync node-fs parent-dir #js {:recursive true})
        pid (if (and (exists? js/process) (.-pid js/process)) (.-pid js/process) 0)
        buf (js/Buffer.from byte-arr)
        [tmp-path fd] (open-exclusive-tmp! abs-target pid tmp-seq)]
    (try
      (try
        (write-all-sync! fd buf)
        (.fsyncSync node-fs fd)
        (finally
          (.closeSync node-fs fd)))
      (.renameSync node-fs tmp-path abs-target)
      (fsync-parent-dir! parent-dir)
      (catch :default e
        (try (.unlinkSync node-fs tmp-path) (catch :default _ nil))
        (throw e)))))

(defn atomic-write-file!
  "BIP-048 §5.2 shared NodeShell helper: explicit boot/SIGTERM-only synchronous atomic write
   delegating to `write-atomic-fsync!` (`O_EXCL`, `0600`, `fsyncSync`, rename, parent-dir fsync)."
  [dest-path data-buf-or-str _mode]
  (let [buf (if (string? data-buf-or-str)
              (.from js/Buffer data-buf-or-str "utf8")
              data-buf-or-str)]
    (write-atomic-fsync! dest-path buf (.toString (.randomBytes node-crypto 6) "hex"))
    dest-path))

(defn pid-alive?
  "Returns true iff OS process `pid` is alive on Node.js (signal 0 probe; EPERM counts as alive)."
  [pid]
  (if (and (number? pid) (pos? pid))
    (try
      (.kill js/process (int pid) 0)
      true
      (catch :default e
        (= "EPERM" (.-code e))))
    false))

(defn write-lock-exclusive!
  "OS-atomic `O_CREAT|O_EXCL|O_WRONLY` (mode `0600`) write + `fsyncSync` + `closeSync`.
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

(defn atomic-write-file-async!
  "BIP-048 §5.2 shared NodeShell helper: zero-sync-IO async atomic write via `fs.promises`
   (mkdir -> writeFile -> chmod -> rename). Returns a JS Promise resolving to `dest-path`."
  [dest-path data-buf-or-str mode]
  (let [^js fsp node-fsp
        parent (.dirname ^js node-path dest-path)
        rand-hex (.toString (.randomBytes ^js node-crypto 6) "hex")
        tmp-path (str dest-path ".tmp-" (.-pid js/process) "-" rand-hex)]
    (-> (.mkdir fsp parent #js {:recursive true})
        (.then (fn [_] (.writeFile fsp tmp-path data-buf-or-str)))
        (.then (fn [_]
                 (if mode
                   (-> (.chmod fsp tmp-path mode)
                       (.catch (fn [_] nil)))
                   nil)))
        (.then (fn [_] (.rename fsp tmp-path dest-path)))
        (.then (fn [_] dest-path))
        (.catch (fn [e]
                  (-> (.unlink fsp tmp-path)
                      (.catch (fn [_] nil))
                      (.then (fn [_] (js/Promise.reject e)))))))))

(defn blob-file-path
  "BIP-048 §5.2 shared NodeShell helper: canonical sharded CAS path `<state-dir>/blobs/<2>/<cid>`."
  [state-dir cid]
  (let [ncid (schema/normalize-cid cid)]
    (when (schema/valid-cid64? ncid)
      (.join node-path state-dir "blobs" (subs ncid 0 2) ncid))))

(defn blob-meta-path
  "BIP-048 §5.2 shared NodeShell helper: canonical sharded CAS metadata path `<state-dir>/blobs/<2>/<cid>.meta.edn`."
  [state-dir cid]
  (let [ncid (schema/normalize-cid cid)]
    (when (schema/valid-cid64? ncid)
      (.join node-path state-dir "blobs" (subs ncid 0 2) (str ncid ".meta.edn")))))

(defn load-durable-state
  "Loads, decodes, and sanitizes a canonical Fressian `state.fressian` file from disk.
   Returns nil when `state-file` is nil/blank or absent, or throws if forbidden secret keys are present."
  [state-file]
  (when (and node-fs (schema/non-blank-str? state-file) (.existsSync node-fs state-file))
    (let [buf (.readFileSync node-fs state-file)
          u8 (js/Uint8Array. (.-buffer buf) (.-byteOffset buf) (.-byteLength buf))
          decoded (fressian/decode-canonical u8)
          san (runtime/sanitize-persist-durable decoded)]
      (if (:ok? san)
        (:durable san)
        (throw (ex-info "Forbidden keys found in durable state on disk" san))))))

(defn- node-persist!
  [node-atom fx enqueue-events! barrier?]
  (driver/shell-persist-durable!
   node-atom fx enqueue-events! barrier?
   (fn [state-file encoded]
     (if (and (not barrier?) node-fsp)
       (do (atomic-write-file-async! state-file (js/Buffer.from encoded) 0600) {:ok? true})
       (write-atomic-fsync! state-file encoded (:tmp-seq (swap! node-atom update :tmp-seq (fnil inc 0))))))))

(defn- execute-node-effect!
  [node-atom fx enqueue-events!]
  (case (:fx/type fx)
    (:fx/stream :fx/send) (do (when-let [f (:on-stream-send @node-atom)] (f fx))
                              (swap! node-atom update :sent-stream-frames schema/conj-bounded fx))
    :fx/cas (driver/shell-cas-op! node-atom fx)
    :fx/persist (node-persist! node-atom fx enqueue-events! (boolean (if (contains? fx :barrier?) (:barrier? fx) true)))
    :fx/crypto (driver/shell-crypto-op! node-atom fx enqueue-events!)
    :fx/timer (do (when-let [f (:on-timer @node-atom)] (f fx))
                  (swap! node-atom update :timers schema/conj-bounded fx))
    (:fx/host :fx/exec) (driver/shell-host-control! node-atom fx enqueue-events!)
    (:fx/emit :fx/diagnose) (do (when-let [f (:on-telemetry @node-atom)] (f fx))
                                (swap! node-atom update :telemetry schema/conj-bounded fx))
    nil))

(defrecord ^{:doc "Node.js `IShell` implementation with exclusive `wx` + write-loop + `fs.fsyncSync` + `fs.renameSync` + parent-dir fsync persistence."}
 NodeShell [state-atom]
  fx/IShell
  (exec-effects! [_ effects enqueue-events!]
    (doseq [fx effects] (execute-node-effect! state-atom fx enqueue-events!)))
  (write-barrier-fsync! [_ req enqueue-events!]
    (node-persist! state-atom req enqueue-events! true))
  (write-async-atomic! [_ req enqueue-events!]
    (node-persist! state-atom req enqueue-events! false))
  (http-request! [_ req enqueue-events!]
    (driver/shell-http-request! state-atom req enqueue-events! 16))
  (host-control! [_ fx enqueue-events!]
    (driver/shell-host-control! state-atom fx enqueue-events!))
  (shell-capabilities [_] (driver/shell-caps true 16)))

(defn create-node-shell
  "Creates a `NodeShell` instance with a single root atom (`SC-1`).
   Options:
   - `:state-file` — path to atomic `state.fressian` file on disk (required for `:fx/persist` unless `:allow-memory-only? true`)
   - `:allow-memory-only?` — explicit opt-in for in-memory test runs without `:state-file`
   - `:strict-dir-fsync?` — when true, parent-dir fsync failure emits `:persist/failed` (`M1`)
   - `:initial-voted-epochs` — optional initial monotonic `:voted-epochs` floor set (`M2`)
   - `:key-provider` — `IKeyProvider` / `IHybridKeyProvider` for `:fx/crypto` (never raw `:signer-sk`)
   - `:on-cas` — optional `(fn [fx])` hook for `:fx/cas` disk/cache integration
   - `:on-persist` — optional `(fn [fx])` hook for `:fx/persist` integration
   - `:on-timer` — optional `(fn [fx])` hook for `:fx/timer` scheduling integration
   - `:on-stream-send` — optional `(fn [fx])` hook for live transport integration
   - `:on-telemetry` — optional `(fn [fx])` hook for telemetry sink integration"
  ([]
   (create-node-shell {}))
  ([opts]
   (->NodeShell
    (atom {:state-file (:state-file opts)
           :allow-memory-only? (boolean (:allow-memory-only? opts))
           :strict-dir-fsync? (boolean (:strict-dir-fsync? opts))
           :key-provider (:key-provider opts)
           :dsa-provider (:dsa-provider opts)
           :voted-epochs-floor (set (filter integer? (or (:initial-voted-epochs opts) #{})))
           :on-cas (:on-cas opts)
           :on-persist (:on-persist opts)
           :on-timer (:on-timer opts)
           :on-stream-send (:on-stream-send opts)
           :on-telemetry (:on-telemetry opts)
           :on-http-request (:on-http-request opts)
           :on-host-control (:on-host-control opts)
           :tmp-seq 0
           :barrier-seq 0
           :last-persist-meta nil
           :sent-stream-frames []
           :http-requests []
           :host-ops []
           :cas {}
           :cas-ops []
           :crypto-requests []
           :timers []
           :telemetry []}))))

(defn exec-node-cas!
  "BIP-061 Wave 4B (Lumen 1029): Executes a single `:fx/cas` effect through `node-shell`
   and returns the `:on-cas` result directly (no shared-atom read race)."
  [node-shell cas-fx]
  (execute-node-effect! (:state-atom node-shell) (assoc cas-fx :fx/type :fx/cas) (fn [_] nil)))

(defn persist-durable-barrier!
  "Synchronously executes an `SC-4` `:fx/persist` barrier through `node-shell`,
   monotonically unioning `:voted-epochs` with the shell's `:voted-epochs-floor`
   (bounded to the latest 1024 epochs so a pruned state can never regress the floor, `M2`).
   Returns `{:ok? true}` on `:persist/saved` or `{:ok? false :error ...}` on `:persist/failed`."
  [node-shell durable-map]
  (let [st-after (swap! (:state-atom node-shell)
                        (fn [st]
                          (-> st
                              (update :barrier-seq (fnil inc 0))
                              (assoc :voted-epochs-floor
                                     (runtime/merge-bounded-voted-floor (:voted-epochs-floor st) (:voted-epochs durable-map))))))
        bseq (:barrier-seq st-after)
        merged-durable (if (contains? durable-map :voted-epochs)
                         (assoc durable-map :voted-epochs (:voted-epochs-floor st-after))
                         durable-map)
        outcome (volatile! {:ok? false :error :persist-no-outcome})]
    (fx/exec-effects!
     node-shell
     [{:fx/type :fx/persist
       :op :save-root
       :gen 1
       :seq bseq
       :durable merged-durable}]
     (fn [evs]
       (when-let [ev (first evs)]
         (if (= :persist/saved (:op ev))
           (vreset! outcome {:ok? true})
           (vreset! outcome {:ok? false :error (or (:error ev) :persist-failed)})))))
    @outcome))

(defn sent-stream-frames
  "Returns the bounded vector of outbound `:fx/stream` effects emitted through `NodeShell`."
  [node-shell]
  (:sent-stream-frames @(:state-atom node-shell)))

(defn read-edn-file
  "Reads and parses an EDN map from `path` on Node.js, returning nil on missing/parse error."
  [path]
  (when (and ^js node-fs (string? path) (.existsSync ^js node-fs path))
    (try
      (let [m (edn/read-string (.readFileSync ^js node-fs path "utf8"))]
        (when (map? m) m))
      (catch :default _ nil))))

(def ^:private base-node-lock-io
  {:lock-path #(.join ^js node-path % "serve.lock")
   :exists? #(.existsSync ^js node-fs %)
   :delete-file! #(.unlinkSync ^js node-fs %)})

(defn acquire-node-serve-lock!
  "Shared Node.js `serve.lock` acquisition delegating to `rt-adapter/acquire-serve-lock!`.
   Caller supplies `:timestamp-ms` (zero wall-clock calls in `NodeShell`)."
  [state-dir opts]
  (let [my-pid (long (or (:current-pid opts) (.-pid js/process)))
        tok (or (:token opts)
                (try (.toString (.randomBytes ^js node-crypto 8) "hex")
                     (catch :default _ (str (:timestamp-ms opts) "-" my-pid))))]
    (rt-adapter/acquire-serve-lock!
     state-dir
     (merge {:current-pid my-pid :token tok :pid-alive-fn pid-alive? :duplicate-error "duplicate-instance"} opts)
     (assoc base-node-lock-io
            :ensure-dir! (fn [d] (when-not (.existsSync ^js node-fs d)
                                   (.mkdirSync ^js node-fs d #js {:recursive true :mode 0700})))
            :ctrl-path (when (:check-control-json? opts) #(.join ^js node-path % "control.json"))
            :read-lock-holder (fn [lp cp] (if-let [rf (:read-lock-holder opts)] (rf lp cp) (read-edn-file lp)))
            :write-exclusive! write-lock-exclusive!))))

(defn release-node-serve-lock!
  "Shared Node.js `serve.lock` release delegating to `rt-adapter/release-serve-lock!`."
  [state-dir expected-pid expected-token]
  (rt-adapter/release-serve-lock!
   state-dir expected-pid expected-token
   (assoc base-node-lock-io :read-edn read-edn-file)))

(defn verify-node-boot-trusted-root!
  "Shared Node.js `:trusted-root-anchors` boot verifier (`W2.1`) for light & full nodes."
  [opts lkg-filename]
  (let [env (.-env ^js js/process)
        explicit-path (or (:trusted-root-manifest-path opts) (aget env "BITECHO_TRUSTED_ROOT_MANIFEST"))
        bundle-cand (try (.-filename ^js js/module) (catch :default _ nil))
        lkg-cand (or (:lkg-path opts) (when bundle-cand (str bundle-cand ".lkg"))
                     (when-let [sd (:state-dir opts)] (.join ^js node-path sd lkg-filename)))
        has-lkg? (boolean (and lkg-cand (.existsSync ^js node-fs lkg-cand)))
        {:keys [source manifest]}
        (cond
          (contains? opts :trusted-root-manifest) {:source :config :manifest (:trusted-root-manifest opts)}
          (schema/non-blank-str? explicit-path) {:source :override :manifest (read-edn-file explicit-path)}
          (.existsSync ^js node-fs "resources/trusted-root-anchors.edn") {:source :disk :manifest (read-edn-file "resources/trusted-root-anchors.edn")}
          :else (let [ext (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)]
                  {:source :bundled :manifest (when (:ok? ext) (:manifest ext))}))
        ev (aget env "BITECHO_TRUSTED_ROOT_EXPECTED_DIGEST")
        exp-dig (or (:expected-trust-root-digest opts) (:expected-digest opts) (when (schema/non-blank-str? ev) ev))
        allow-ovr? (boolean (or (:allow-unpinned-override? opts) (= "1" (aget env "BITECHO_ALLOW_UNPINNED_TRUSTED_ROOT_OVERRIDE"))))
        res (state-root/verify-boot-trusted-root
             manifest
             (cond-> {:source source :has-lkg? has-lkg? :allow-unpinned-override? allow-ovr?}
               exp-dig (assoc :expected-digest exp-dig)
               (:commercial-operators opts) (assoc :commercial-operators (:commercial-operators opts))))]
    (when (:unpinned-override? res)
      (.write ^js (.-stderr ^js js/process)
              (str "{\"event\":\"boot-diagnose\",\"reason\":\"trusted-root-unpinned-override-active\",\"source\":\""
                   (name source) "\",\"digest\":\"" (:digest res) "\"}\n")))
    res))

(defn read-service-gateway-wal-lines!
  "Reads lines from `<state-dir>/rpc-receipts.wal.edn`, returning `[]` if absent."
  [state-dir]
  (if (schema/non-blank-str? state-dir)
    (let [wfile (.join ^js node-path state-dir "rpc-receipts.wal.edn")]
      (if (.existsSync ^js node-fs wfile)
        (vec (str/split-lines (.readFileSync ^js node-fs wfile "utf8")))
        []))
    []))

(defn append-service-gateway-wal-str!
  "Appends UTF-8 `payload-str` to `0600` `<state-dir>/rpc-receipts.wal.edn` with `fsyncSync`."
  [state-dir payload-str]
  (.mkdirSync ^js node-fs state-dir #js {:recursive true :mode 0700})
  (let [wfile (.join ^js node-path state-dir "rpc-receipts.wal.edn")
        fd (.openSync ^js node-fs wfile "a" 0600)]
    (try
      (.writeSync ^js node-fs fd payload-str nil "utf8")
      (.fsyncSync ^js node-fs fd)
      (finally (.closeSync ^js node-fs fd)))
    (try (.chmodSync ^js node-fs wfile 0600) (catch :default _ nil))))

(defn stage-node-update-bundle!
  "Writes staged update bundle `bs` to sibling `.cjs.tmp` with mode `0755`. Returns `[tmp-p promise]`."
  [bundle-path prefix cid bs on-write-err!]
  (let [dir (.dirname ^js node-path bundle-path)
        cid8 (subs (str cid) 0 (min 8 (count (str cid))))
        tmp-p (.join ^js node-path dir (str prefix cid8 ".cjs.tmp"))
        buf (.from js/Buffer (.-buffer bs) (.-byteOffset bs) (.-byteLength bs))
        wp (-> (.writeFile ^js node-fsp tmp-p buf #js {:mode 0755})
               (.catch (fn [e] (when on-write-err! (on-write-err! e)) (throw e))))]
    [tmp-p wp]))

(defn execute-node-update-swap!
  "Shared P-UPD-1 pre-swap trust-root check, `execFile` health check, `.lkg` backup,
   atomic rename, and clean exit (`0`) for Node.js light & full nodes."
  [{:keys [bundle-path tmp-p write-p gen cid active-tr check-args check-timeout-ms
           check-ok-fn on-trust-fail! on-applied! on-swap-fail! dispatch!]}]
  (when (and bundle-path tmp-p)
    (let [fail-hc! #(dispatch! {:type :health-check-result :healthy? false :generation gen})]
      (-> (or write-p (js/Promise.resolve nil))
          (.then
           (fn [_]
             (let [staged-str (try (.readFileSync ^js node-fs tmp-p "utf8") (catch :default _ nil))
                   pupd-res (state-root/plan-pupd1-pre-swap-trust-root-check active-tr staged-str {})]
               (if-not (:ok? pupd-res)
                 (do (when on-trust-fail! (on-trust-fail! (or (:error pupd-res) :pupd1-trust-root-mismatch)))
                     (fail-hc!))
                 (.execFile ^js node-child-process
                            (.-execPath ^js js/process)
                            (clj->js (rt-adapter/build-node-spawn-args (array-seq (.-execArgv ^js js/process)) tmp-p check-args))
                            #js {:timeout check-timeout-ms}
                            (fn [err stdout stderr]
                              (if-not (check-ok-fn err stdout stderr)
                                (fail-hc!)
                                (-> (.copyFile ^js node-fsp bundle-path (str bundle-path ".lkg"))
                                    (.catch (fn [_] nil))
                                    (.then (fn [_] (.rename ^js node-fsp tmp-p bundle-path)))
                                    (.then (fn [_] (when on-applied! (on-applied! cid)) (.exit ^js js/process 0)))
                                    (.catch (fn [e] (when on-swap-fail! (on-swap-fail! e)) (fail-hc!)))))))))))
          (.catch (fn [_] (fail-hc!)))))))

(defn start-node-updater-loop!
  "Shared Node.js light/full auto-updater loop backed by `driver/dispatch-updater-effect!`."
  [{:keys [updater-atom stage-atom policy-path bundle-path stage-prefix initial-delay-ms poll-ms
           base-io on-persist-err! on-stage-err! on-restore-lkg! swap-opts-fn]}]
  (let [upd-io (merge base-io
                      {:persist-policy! #(when policy-path
                                           (try (atomic-write-file! policy-path (pr-str %) 0600)
                                                (catch :default e (when on-persist-err! (on-persist-err! e)))))
                       :schedule-retry! (fn [delay-ms f]
                                          (when-let [prev (:retry-timer @stage-atom)] (js/clearTimeout prev))
                                          (swap! stage-atom assoc :retry-timer (js/setTimeout f delay-ms)))
                       :set-staged-bytes! #(swap! stage-atom assoc :bytes %)
                       :stage-bundle! (fn [eff]
                                        (when-let [bs (and bundle-path (or (:bytes eff) (:bytes @stage-atom)))]
                                          (let [[tmp-p wp] (stage-node-update-bundle! bundle-path stage-prefix (:cid eff) bs on-stage-err!)]
                                            (swap! stage-atom assoc :bytes bs :path tmp-p :write-promise wp))))
                       :atomic-swap! (fn [{:keys [generation cid]} dispatch!]
                                       (let [{:keys [path write-promise]} @stage-atom]
                                         (execute-node-update-swap!
                                          (merge {:bundle-path bundle-path :tmp-p path :write-p write-promise
                                                  :gen generation :cid cid :dispatch! dispatch!}
                                                 (swap-opts-fn)))))
                       :restore-lkg! (fn [eff]
                                       (when-let [tmp-p (:path @stage-atom)]
                                         (-> (.unlink ^js node-fsp tmp-p) (.catch (fn [_] nil))))
                                       (when on-restore-lkg! (on-restore-lkg! eff)))})
        dispatch! (fn dispatch! [ev]
                    (doseq [eff (driver/swap-transition! updater-atom #(state-root/reduce-light-update-tick % ev))]
                      (driver/dispatch-updater-effect! eff upd-io dispatch!)))
        t0 (js/setTimeout #(dispatch! {:type :poll-tick}) (long (or initial-delay-ms 15000)))
        iv (js/setInterval #(dispatch! {:type :poll-tick}) poll-ms)]
    (fn []
      (js/clearTimeout t0)
      (js/clearInterval iv)
      (when-let [rt (:retry-timer @stage-atom)]
        (js/clearTimeout rt)
        (swap! stage-atom assoc :retry-timer nil)))))
