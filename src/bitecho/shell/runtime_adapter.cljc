(ns bitecho.shell.runtime-adapter
  "BIP-059-S6-4: Pure Sans-IO `IShell` effect adapter & single-authority
   generation-fenced shell lifecycle state machine (`AGENTS.md` Rules 4 & 5).
   - 0 atoms, 0 wall-clock calls, 0 unseeded RNG, 0 direct I/O.
   - Executes all 6 canonical `:fx/*` families (`:fx/stream`, `:fx/cas`,
     `:fx/persist`, `:fx/crypto`, `:fx/timer`, `:fx/telemetry`) through
     injectable platform handlers with fail-closed zero-silent-drop diagnostics."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.fx :as fx]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.schema :as schema]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [clojure.string :as str]
            #?(:cljs [goog.object :as gobj]))
  #?(:clj (:import [java.util.concurrent.atomic AtomicReference])))

(def ^:private inc0 (fnil inc 0))
(def ^:private fx-family->handler-key
  {:fx/stream :stream
   :fx/cas :cas
   :fx/persist :persist
   :fx/crypto :crypto
   :fx/timer :timer
   :fx/telemetry :telemetry})

(defn init-shell-lifecycle
  "Initializes a single-authority generation-tagged shell connection/persist lifecycle map.
   Never stores derived runtime liveness booleans (`:connected?`) as competing authorities;
   callers derive liveness solely from `(= :open (:phase state))` via `connected?`."
  ([]
   (init-shell-lifecycle {}))
  ([{:keys [peer-id] :or {peer-id :default}}]
   {:peer-id peer-id
    :phase :idle
    :generation 0
    :pending-persist nil
    :last-error nil
    :ignored-stale 0
    :dial-failures 0
    :close-count 0
    :dropped 0}))

(defn connected?
  "Derived liveness predicate over single-authority lifecycle state."
  [state]
  (= :open (:phase state)))

(defn- classify-generation-error
  "Unconditional integer generation fence (`BIP-059-S6-5a`):
   - `nil` or non-integer `:generation` -> `:missing-or-stale-generation` (even at `cur-gen == 0`)
   - integer `!= cur-gen` -> `:stale-generation-ignored`
   - matching integer -> `nil`"
  [state event]
  (let [cur-gen (long (or (:generation state) 0))
        ev-gen (:generation event)]
    (cond
      (not (integer? ev-gen)) :missing-or-stale-generation
      (not= (long ev-gen) cur-gen) :stale-generation-ignored
      :else nil)))

(defn- reject-stale-generation
  [st cur-gen op event err-code]
  [(-> st
       (update :ignored-stale inc0)
       (update :dropped inc0))
   [{:fx/type :fx/diagnose
     :code err-code
     :op op
     :expected-generation cur-gen
     :actual-generation (:generation event)}]])

(defn transition-shell-lifecycle
  "Pure single-authority reducer `(transition-shell-lifecycle state event) -> [state' fx]`.
   Enforces monotonic `:generation`, unconditionally requires integer `:generation` on
   generation-bound callbacks (`gen == current`), enforces strict `:persist-ack` `:req-id`
   binding, and never fails silently."
  [state event]
  (let [st (if (map? state) state (init-shell-lifecycle))
        op (:op event)
        cur-gen (long (or (:generation st) 0))]
    (case op
      :dial-start
      (let [next-gen (inc cur-gen)]
        [(assoc st :phase :dialing :generation next-gen :last-error nil)
         [{:fx/type :fx/stream
           :op :dial
           :peer-id (:peer-id st)
           :generation next-gen}]])

      :reconnect
      (let [next-gen (inc cur-gen)]
        [(-> st
             (assoc :phase :dialing :generation next-gen :last-error nil)
             (update :close-count inc0))
         [{:fx/type :fx/stream
           :op :close-node
           :peer-id (:peer-id st)
           :generation cur-gen}
          {:fx/type :fx/stream
           :op :dial
           :peer-id (:peer-id st)
           :generation next-gen}]])

      :dial-open
      (if-let [err-code (classify-generation-error st event)]
        (reject-stale-generation st cur-gen :dial-open event err-code)
        [(assoc st :phase :open :last-error nil)
         [{:fx/type :fx/telemetry
           :op :lifecycle-phase
           :peer-id (:peer-id st)
           :phase :open
           :generation cur-gen}]])

      :dial-fail
      (if-let [err-code (classify-generation-error st event)]
        (reject-stale-generation st cur-gen :dial-fail event err-code)
        (let [err (or (:error event) :dial-failed)]
          [(-> st
               (assoc :phase :degraded :last-error err)
               (update :dial-failures inc0)
               (update :dropped inc0))
           [{:fx/type :fx/diagnose
             :code :shell-dial-failed
             :error err
             :peer-id (:peer-id st)
             :generation cur-gen}]]))

      :close
      (if-let [err-code (classify-generation-error st event)]
        (reject-stale-generation st cur-gen :close event err-code)
        [(-> st
             (assoc :phase :closed :last-error (:reason event))
             (update :close-count inc0))
         [{:fx/type :fx/stream
           :op :close-node
           :peer-id (:peer-id st)
           :generation cur-gen}
          {:fx/type :fx/telemetry
           :op :lifecycle-phase
           :peer-id (:peer-id st)
           :phase :closed
           :generation cur-gen}]])

      :persist-start
      (let [req-id (:req-id event)]
        [(assoc st :pending-persist {:req-id req-id :generation cur-gen})
         [{:fx/type :fx/persist
           :op :save
           :req-id req-id
           :generation cur-gen}]])

      :persist-ack
      (if-let [err-code (classify-generation-error st event)]
        (reject-stale-generation st cur-gen :persist-ack event err-code)
        (let [expected-req-id (get-in st [:pending-persist :req-id])
              actual-req-id (:req-id event)]
          (if (and (some? (:pending-persist st))
                   (= actual-req-id expected-req-id))
            [(assoc st :pending-persist nil :last-error nil)
             [{:fx/type :fx/telemetry
               :op :persist-committed
               :req-id actual-req-id
               :generation cur-gen}]]
            [(update st :dropped inc0)
             [{:fx/type :fx/diagnose
               :code :persist-ack-req-id-mismatch
               :expected-req-id expected-req-id
               :actual-req-id actual-req-id
               :generation cur-gen}]])))

      :persist-fail
      (if-let [err-code (classify-generation-error st event)]
        (reject-stale-generation st cur-gen :persist-fail event err-code)
        (let [err (or (:error event) :persist-failed)]
          [(-> st
               (assoc :pending-persist nil :last-error err)
               (update :dropped inc0))
           [{:fx/type :fx/diagnose
             :code :shell-persist-failed
             :error err
             :req-id (:req-id event)
             :generation cur-gen}]]))

      [(update st :dropped inc0)
       [{:fx/type :fx/diagnose
         :code :unknown-shell-lifecycle-op
         :op op}]])))

(defn make-platform-shell
  "Constructs a concrete `bitecho.fx/IShell` implementation backed by a map of
   platform effect handlers `{:stream :cas :persist :crypto :timer :telemetry}`,
   delegating execution to canonical `bitecho.shell.kernel-exec/exec-effects!`."
  [handlers]
  (let [hmap (if (map? handlers) handlers {})]
    (reify fx/IShell
      (exec-effects! [_ effects enqueue-events!]
        (let [{:keys [valid invalid]} (fx/partition-effects effects)
              enq! (if (fn? enqueue-events!) enqueue-events! (fn [_] nil))
              diag-ev (fn [code d]
                        (cond-> {:op :shell/diagnose :fx/type :fx/diagnose
                                 :code code :effect-type (or (:effect-type d) (:fx/type d))}
                          (:effect-op d) (assoc :effect-op (:effect-op d))
                          (:error d) (assoc :error (:error d))))]
          (when (seq invalid)
            (enq! (mapv #(diag-ev :invalid-shell-effect %) invalid)))
          (let [fx-handlers (into {} (keep (fn [[fx-type hkey]]
                                             (when-let [hfn (get hmap hkey)]
                                               (when (fn? hfn) [fx-type #(hfn % enq!)]))))
                                  fx-family->handler-key)
                res (kernel-exec/exec-effects!
                     valid fx-handlers
                     {:on-diagnose!
                      #(enq! [(case (:reason %)
                                :unknown-effect-type (diag-ev :unhandled-shell-effect %)
                                :effect-handler-threw (diag-ev :shell-effect-failed %)
                                (assoc % :op :shell/diagnose))])})]
            {:executed (+ (:executed res) (:errors res))
             :errors (:errors res)
             :unhandled (:unknown res)
             :invalid (count invalid)}))))))

;; =============================================================================
;; Role-Agnostic Shell Helpers (BIP-060 Wave 1A Decoupling)
;; =============================================================================

(defn build-node-spawn-args
  "Pure helper constructing Node.js child-process argv (`[...exec-argv script ...subcommand-args]`),
   forwarding non-blank `process.execArgv` flags (e.g. `--expose-gc`, `--experimental-global-webcrypto`)
   ahead of `script` so `--daemon` and auto-update spawns inherit runtime flags."
  [exec-argv script subcommand-args]
  (let [flags (into []
                    (comp (remove nil?)
                          (map str)
                          (remove str/blank?))
                    exec-argv)]
    (into (conj flags (str script)) (or subcommand-args []))))

(defn make-atom-cursor
  "Zero-atom `IDeref`/`IAtom` (JVM) or `IDeref`/`IReset`/`ISwap` (CLJS) lens into a
   single-authority root atom at nested `path`."
  [root-atom path]
  (let [p (vec path)
        sw (fn [f & args]
             (get-in (swap! root-atom #(assoc-in % p (apply f (get-in % p) args))) p))]
    #?(:clj
       (reify
         clojure.lang.IDeref
         (deref [_] (get-in @root-atom p))
         clojure.lang.IAtom
         (reset [_ v] (swap! root-atom assoc-in p v) v)
         (swap [_ f] (sw f))
         (swap [_ f a] (sw f a))
         (swap [_ f a b] (sw f a b))
         (swap [_ f x y args] (apply sw f x y args))
         (compareAndSet [_ o n]
           (kernel-exec/swap-transition!
            root-atom
            #(if (= (get-in % p) o)
               [(assoc-in % p n) true]
               [% false]))))
       :cljs
       (reify
         IDeref
         (-deref [_] (get-in @root-atom p))
         IReset
         (-reset! [_ v] (swap! root-atom assoc-in p v) v)
         ISwap
         (-swap! [_ f] (sw f))
         (-swap! [_ f a] (sw f a))
         (-swap! [_ f a b] (sw f a b))
         (-swap! [_ f a b xs] (apply sw f a b xs))))))

(defn init-atom-cursor!
  "Initializes `path` in `root-atom` to `initial-val` and returns its cursor lens."
  [root-atom path initial-val]
  (swap! root-atom assoc-in (vec path) initial-val)
  (make-atom-cursor root-atom path))

(defn make-io-cell
  "Cross-platform ephemeral single-request/single-socket/fallback IO callback cell
   (`clojure.lang.IDeref`/`clojure.lang.IAtom` backed by `AtomicReference` on JVM;
   `IDeref`/`IReset`/`ISwap` backed by 1-element array on CLJS). Used strictly for
   per-request/per-dial/fallback guards (never for persistent domain or daemon lifecycle state)."
  [init]
  #?(:clj
     (let [ref (AtomicReference. init)
           cas-swap! (fn [f]
                       (loop []
                         (let [old (.get ref)
                               nv (f old)]
                           (if (.compareAndSet ref old nv) nv (recur)))))]
       (reify
         clojure.lang.IDeref
         (deref [_] (.get ref))
         clojure.lang.IAtom
         (reset [_ new-val] (.set ref new-val) new-val)
         (swap [_ f] (cas-swap! f))
         (swap [_ f a] (cas-swap! #(f % a)))
         (swap [_ f a b] (cas-swap! #(f % a b)))
         (swap [_ f x y args] (cas-swap! #(apply f % x y args)))
         (compareAndSet [_ o n]
           (or (.compareAndSet ref o n)
               (loop []
                 (let [old (.get ref)]
                   (if (= old o)
                     (if (.compareAndSet ref old n) true (recur))
                     false)))))))
     :cljs
     (let [box (array init)
           sw (fn [f & args]
                (let [nv (apply f (aget box 0) args)]
                  (aset box 0 nv)
                  nv))]
       (reify
         IDeref
         (-deref [_] (aget box 0))
         IReset
         (-reset! [_ new-val] (aset box 0 new-val) new-val)
         ISwap
         (-swap! [_ f] (sw f))
         (-swap! [_ f a] (sw f a))
         (-swap! [_ f a b] (sw f a b))
         (-swap! [_ f a b xs] (apply sw f a b xs))))))

(defn step-atom-pair!
  "Applies a pure `[st' res]` transition function `f` atomically to `a` and returns `res`."
  [a f]
  (kernel-exec/swap-transition! a f))

(defn step-atom-in!
  "Applies a pure `[v' res]` transition function `f` atomically at nested `path` inside `a`
   and returns `res`. `f` MUST be pure and side-effect-free because JVM `swap!` may retry `f`
   on concurrent CAS contention."
  [a path f]
  (let [p (vec path)]
    (kernel-exec/swap-transition!
     a
     (fn [st]
       (let [[v' r] (f (get-in st p))]
         [(assoc-in st p v') r])))))

(defn acquire-serve-lock!
  "Shared cross-platform OS-atomic single-instance `serve.lock` state-machine runner
   driven by `bitecho.lifecycle.lock-core/transition-lock` (Rules 4 & 5)."
  [state-dir opts io]
  (let [dir (or state-dir ".")
        _ ((:ensure-dir! io) dir)
        lock-path ((:lock-path io) dir)
        ctrl-path (when-let [f (:ctrl-path io)] (f dir))
        my-pid (long (:current-pid opts))
        my-tok (:token opts)
        alive-fn (:pid-alive-fn opts)
        now-ms (schema/long0 (:timestamp-ms opts))
        dup-err (or (:duplicate-error opts) "duplicate-instance")
        ctrl-holder (when (and ctrl-path (not ((:exists? io) lock-path)) ((:exists? io) ctrl-path))
                      ((:read-lock-holder io) lock-path ctrl-path))
        init-st (lock-core/init-lock-state {:mode :pid-file :lock-id lock-path :self-id my-pid
                                            :token my-tok :runtime (or (:runtime opts) "light-node") :generation 1})
        [st0 effs0] (lock-core/transition-lock init-st {:type :acquire-requested :now-ms now-ms})]
    (loop [cur-st st0 effs effs0 all-diags []]
      (let [next-diags (into all-diags (filter fx/diagnose? effs))
            action-eff (first (remove fx/diagnose? effs))
            step (fn [ev] (lock-core/transition-lock cur-st (assoc ev :generation (:generation action-eff) :now-ms now-ms)))]
        (case (:op action-eff)
          :fs-create-exclusive
          (let [live-ctrl? (boolean (and ctrl-holder (some? (:pid ctrl-holder))
                                         (not= (:pid ctrl-holder) my-pid) (alive-fn (:pid ctrl-holder))))
                create-res (if live-ctrl? :exists ((:write-exclusive! io) lock-path (:payload action-eff)))]
            (if (= :created create-res)
              (let [[st' effs'] (step {:type :create-exclusive-ok})] (recur st' effs' next-diags))
              (let [holder (or ((:read-lock-holder io) lock-path ctrl-path) ctrl-holder)
                    h-pid (:pid holder)
                    alive? (boolean (and h-pid (not= h-pid my-pid) (alive-fn h-pid)))
                    [st' effs'] (step {:type :create-exclusive-exists :existing-holder holder :holder-alive? alive?})]
                (recur st' effs' next-diags))))

          :fs-reclaim-stale
          (do
            (when ((:exists? io) lock-path)
              (try ((:delete-file! io) lock-path) (catch #?(:clj Exception :cljs :default) _ nil)))
            (let [[st' effs'] (if (= :created ((:write-exclusive! io) lock-path (:payload action-eff)))
                                (step {:type :stale-reclaim-ok :stale-pid (:expected-stale-pid action-eff)})
                                (step {:type :stale-reclaim-race}))]
              (recur st' effs' next-diags)))

          :activate-leader
          (let [reclaimed? (boolean (:reclaimed-stale-lock? cur-st))]
            (cond-> {:ok? true :locked-pid my-pid :token my-tok :lock-file lock-path
                     :reclaimed-stale-lock? reclaimed? :lock-state cur-st :effects next-diags}
              reclaimed? (assoc :stale-pid (:stale-pid cur-st))))

          :reject-duplicate
          (let [locked-pid (:holder-pid cur-st)
                diag (or (first (filter #(= :duplicate-serve-instance-rejected (:reason %)) next-diags))
                         (when (:include-fallback-diag? opts)
                           {:fx/type :fx/diagnose :type :diagnose :reason :duplicate-serve-instance-rejected
                            :locked-pid locked-pid :attempted-pid my-pid :state-dir (or (:state-dir-abs opts) dir)}))
                st' (when (:track-state-diags? opts)
                      (update (or (:state opts) {}) :diagnostics
                              #(update (or % {}) :duplicate-serve-instance-rejected inc0)))]
            (cond-> {:ok? false :error dup-err :canonical-error (:error action-eff)
                     :locked-pid locked-pid :attempted-pid my-pid :lock-state cur-st
                     :diagnose diag :effects next-diags}
              st' (assoc :diagnostics (:diagnostics st') :state st')))

          {:ok? false :error "lock-acquisition-failed" :lock-state cur-st :effects next-diags})))))

(defn release-serve-lock!
  "Releases `<state-dir>/serve.lock` only if on-disk `:pid` and `:token` match expected owner."
  [state-dir expected-pid expected-token io]
  (when state-dir
    (let [lock-path ((:lock-path io) state-dir)]
      (when ((:exists? io) lock-path)
        (let [info ((:read-edn io) lock-path)
              owner-pid (when (map? info) (:pid info))
              owner-tok (when (map? info) (:token info))]
          (when (and (or (nil? expected-pid) (nil? owner-pid) (= (long expected-pid) (long owner-pid)))
                     (or (nil? expected-token) (nil? owner-tok) (= (str expected-token) (str owner-tok))))
            (try ((:delete-file! io) lock-path)
                 (catch #?(:clj Exception :cljs :default) _ false))))))))

(defn dissoc-peer-ice-pwd
  "Pure updater removing ufrag `u` and `[:owner u]` from bounded `:peer-ice-pwds` map + `:order` vector."
  [m u]
  (let [m' (dissoc (or m {}) u [:owner u])]
    (assoc m' :order (vec (remove #{u} (or (:order m') []))))))

#?(:cljs
   (defn attach-node-http-byte-response-handlers!
     "Shared Node.js HTTP byte-stream response handler for `fetch-url-bytes-async!` (`full_node_main.cljs`)
      and `http-get-bytes!` (`node_main.cljs`). Detects `response-too-large`, `aborted`, `premature-close`,
      `truncated-body`, and stream `error` with partial byte retention for `206 Range` resume."
     [^js res {:keys [settled?-fn done! compact-chunks-fn max-bytes on-too-large! include-headers?]}]
     (let [status-code (.-statusCode res)
           res-hdrs (.-headers res)
           cl-raw (gobj/get res-hdrs "content-length")
           expected-len (when (and cl-raw (not (str/blank? (str cl-raw))))
                          (let [n (js/parseInt (str cl-raw) 10)]
                            (when (and (not (js/isNaN n)) (>= n 0)) n)))
           etag (gobj/get res-hdrs "etag")
           content-range (gobj/get res-hdrs "content-range")
           chunks #js []
           received-len (volatile! 0)
           partial-u8 #(when (pos? @received-len) (compact-chunks-fn chunks))
           fail-mid! (fn [err-str aborted-override]
                       (let [n @received-len]
                         (done! {:ok? false :status status-code
                                 :aborted-mid-body? (if (some? aborted-override) aborted-override (pos? n))
                                 :received-bytes n :total-bytes expected-len
                                 :partial-bytes (partial-u8) :etag etag :error err-str})))
           too-large! (fn [aborted? n]
                        (when on-too-large! (on-too-large!))
                        (done! {:ok? false :status status-code :aborted-mid-body? aborted? :received-bytes n
                                :total-bytes expected-len :bytes-limit (long max-bytes) :etag etag :error "response-too-large"}))]
       (if (and max-bytes (number? expected-len) (> (long expected-len) (long max-bytes)))
         (too-large! false 0)
         (do
           (.on res "data"
                (fn [^js c]
                  (when-not (settled?-fn)
                    (let [next-len (+ @received-len (.-length c))]
                      (if (and max-bytes (> next-len (long max-bytes)))
                        (too-large! true next-len)
                        (do (.push chunks c) (vreset! received-len next-len)))))))
           (.on res "aborted" #(fail-mid! "aborted" nil))
           (.on res "close" #(when (and (not (settled?-fn)) (not (boolean (gobj/get res "complete"))))
                               (fail-mid! "premature-close" nil)))
           (.on res "end"
                (fn []
                  (if (and (>= status-code 200) (< status-code 300)
                           (number? expected-len) (< (long @received-len) (long expected-len)))
                    (fail-mid! "truncated-body" true)
                    (done! (cond-> {:ok? (and (>= status-code 200) (< status-code 300))
                                    :status status-code
                                    :bytes (compact-chunks-fn chunks)
                                    :content-range content-range
                                    :etag etag
                                    :total-bytes expected-len}
                             include-headers? (assoc :headers (js->clj res-hdrs)))))))
           (.on res "error" #(fail-mid! (str %) nil)))))))

#?(:cljs
   (defn sample-v8-heap-spaces
     "Samples V8 heap space statistics from `node:v8` (returns keyword or string keys)."
     [^js node-v8 string-keys?]
     (try
       (when (and node-v8 (fn? (.-getHeapSpaceStatistics ^js node-v8)))
         (mapv (fn [sp]
                 (let [k #(if string-keys? % (keyword %))
                       g #(schema/long0 (gobj/get sp %))]
                   {(k "space_name") (str (gobj/get sp "space_name"))
                    (k "space_size") (g "space_size")
                    (k "space_used_size") (g "space_used_size")
                    (k "space_available_size") (g "space_available_size")
                    (k "physical_space_size") (g "physical_space_size")}))
               (array-seq (.getHeapSpaceStatistics ^js node-v8))))
       (catch :default _ nil))))

#?(:cljs
   (defn refresh-post-gc-anchor!
     "Shared Node.js BIP-028 Phase 4 post-GC ArrayBuffer anchor refresher for full & light nodes."
     [read-anchor-fn reset-anchor! snap-down! attributed-bytes current-ab now-ms]
     (let [gc-fn (when (exists? js/globalThis) (aget js/globalThis "gc"))
           cur (read-anchor-fn)
           ab0 (:last-post-gc-ab cur)
           ran-gc? (and (fn? gc-fn)
                        (or (nil? ab0)
                            (>= (- (long now-ms) (schema/long0 (:last-gc-ms cur))) 30000)))]
       (cond
         ran-gc?
         (try
           (gc-fn)
           (gc-fn)
           (let [ab (if (and (exists? js/process) (fn? (.-memoryUsage ^js js/process)))
                      (schema/long0 (.-arrayBuffers ^js (.memoryUsage ^js js/process)))
                      0)]
             (reset-anchor! ab (schema/long0 attributed-bytes) now-ms))
           (catch :default _ nil))

         (and (number? current-ab) (number? ab0) (< (long current-ab) (long ab0)))
         (snap-down! (long current-ab) (schema/long0 attributed-bytes))

         :else nil)
       (assoc (read-anchor-fn) :just-ran-gc? (boolean ran-gc?)))))

#?(:cljs
   (defn measure-ab-bytes-dedup
     "Shared bounded, ArrayBuffer-identity-deduplicated walker for Node.js full & light nodes."
     ([seen-bufs roots] (measure-ab-bytes-dedup seen-bufs roots 25000))
     ([^js seen-bufs roots max-nodes]
      (let [total (volatile! 0)
            visited (volatile! 0)
            ^js visited-objs (js/Set.)
            add-ab! (fn [^js ab]
                      (when (and ab (not (.has ^js seen-bufs ab)))
                        (.add ^js seen-bufs ab)
                        (vswap! total + (schema/long0 (.-byteLength ^js ab)))))
            visit! (fn [x f]
                     (when-not (.has visited-objs x)
                       (.add visited-objs x)
                       (f)))]
        (letfn [(walk! [x depth]
                  (when (and (some? x) (< depth 20) (< @visited max-nodes))
                    (vswap! visited inc)
                    (let [d' (inc depth)]
                      (cond
                        (instance? js/ArrayBuffer x) (add-ab! x)
                        (js/ArrayBuffer.isView x) (add-ab! (.-buffer ^js x))
                        (satisfies? IDeref x) (visit! x #(walk! @x d'))
                        (map? x)
                        (visit! x #(doseq [[k v] x]
                                     (when (< @visited max-nodes) (walk! k d') (walk! v d'))))
                        (coll? x)
                        (visit! x #(doseq [item x] (when (< @visited max-nodes) (walk! item d'))))
                        (js/Array.isArray x)
                        (visit! x #(dotimes [i (min 256 (.-length ^js x))]
                                     (when (< @visited max-nodes) (walk! (aget x i) d'))))
                        (and (object? x) (not (or (string? x) (keyword? x) (symbol? x))))
                        (visit! x #(let [^js ks (try (js/Object.keys x) (catch :default _ #js []))]
                                     (dotimes [i (min 64 (.-length ks))]
                                       (when (< @visited max-nodes) (walk! (gobj/get x (aget ks i)) d')))))
                        :else nil))))]
          (doseq [r roots] (walk! r 0))
          @total)))))

;; =============================================================================
;; Shared Keystore Unlock, PQC/KEM Hydration & Legacy Normalization
;; (Merged from `bitecho.shell.identity-shared` in BIP-060 Wave 8B)
;; =============================================================================

(defn unlock-encrypted-keystore-map
  "Pure fail-closed unlock & PQC/KEM hydration of a parsed `keystore.enc.edn` map.
   Returns `{:ok? true :key-provider ... :keystore-security-tier :encrypted-keystore-0600 ...}`
   or `{:ok? false :error ... :detail ... :diagnostics [...]}`."
  [ks-map passphrase]
  (if (str/blank? (str passphrase))
    {:ok? false
     :error :keystore-unlock-failed
     :detail :missing-passphrase
     :diagnostics [{:fx/type :fx/diagnose :reason :keystore-unlock-failed :detail :missing-passphrase}]}
    (let [opened (kp/open-keystore-edn ks-map passphrase)]
      (if-not (:ok? opened)
        (let [det (or (:error opened) :invalid-passphrase-or-corrupt)]
          {:ok? false
           :error :keystore-unlock-failed
           :detail det
           :diagnostics [{:fx/type :fx/diagnose :reason :keystore-unlock-failed :detail det}]})
        (let [mldsa-res (kp/open-keystore-mldsa65 opened)]
          (if-not (:ok? mldsa-res)
            (let [det (or (:error mldsa-res) :invalid-mldsa65)]
              {:ok? false
               :error :mldsa65-keystore-corrupt
               :detail det
               :diagnostics [{:fx/type :fx/diagnose :reason :mldsa65-keystore-corrupt :detail det}]})
            (let [kem-res (kp/open-keystore-kem-keys opened)]
              (if-not (:ok? kem-res)
                (let [det (or (:error kem-res) :invalid-kem-seeds)]
                  {:ok? false
                   :error :keystore-unlock-failed
                   :detail det
                   :diagnostics [{:fx/type :fx/diagnose :reason :keystore-unlock-failed :detail det}]})
                (let [seed (:seed-bytes opened)
                      provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                      kp-map (crypto/pure-ed25519-keypair seed)
                      pub-hex (str/lower-case (basalt/bytes->hex (:public kp-map)))
                      priv-hex (str/lower-case (basalt/bytes->hex (:private kp-map)))
                      arch-kboxes (kp/load-archival-keyboxes opened)]
                  (cond-> {:ok? true
                           :opened opened
                           :seed-bytes seed
                           :key-provider provider
                           :keystore-security-tier :encrypted-keystore-0600
                           :raw-pubkey-hex (kp/public-key provider)
                           :pubkey-hex pub-hex
                           :privkey-hex priv-hex
                           :pubkey-bytes (:public kp-map)
                           :privkey-bytes (:private kp-map)
                           :keypair kp-map
                           :metadata (:metadata opened)
                           :mldsa65-res mldsa-res
                           :kem-res kem-res
                           :sig-alg (if (:present? mldsa-res) "mldsa65" "ed25519")}
                    (:present? mldsa-res)
                    (assoc :principal-id (:principal-id mldsa-res)
                           :mldsa65-pk-hex (:pk-hex mldsa-res)
                           :mldsa65-privkey-bytes (:private-key mldsa-res)
                           :mldsa65-keypair {:public-key (:public-key mldsa-res)
                                             :private-key (:private-key mldsa-res)
                                             :pk-hex (:pk-hex mldsa-res)
                                             :principal-id (:principal-id mldsa-res)
                                             :kdesc (:kdesc mldsa-res)})

                    (:present? kem-res)
                    (assoc :kem-keys (:kem-keys kem-res)
                           :kem-member-keys (:member-keys kem-res))

                    (seq arch-kboxes)
                    (assoc :archival-keyboxes arch-kboxes)))))))))))

(defn generate-ephemeral-pqc-and-kem
  "Pure Sans-IO helper (`L-GB-1`) generating fresh in-memory ML-DSA-65 + hybrid KEM keys
   on `:ephemeral-memory` or fresh encrypted keystore birth (zero disk writes). Fails closed on error."
  ([] (generate-ephemeral-pqc-and-kem {}))
  ([opts]
   (let [p (kp/generate-fresh-mldsa65-metadata (select-keys opts [:mldsa65-seed-bytes]))
         k (when (:ok? p)
             (kp/generate-fresh-kem-keys-metadata (select-keys opts [:x25519-seed-bytes :mlkem768-seed-bytes :kem-seq])))
         fail (fn [r d]
                {:ok? false :error (or (:error r) d)
                 :diagnostics [(or (:diagnose r) {:fx/type :fx/diagnose :reason d})]})]
     (cond
       (not (:ok? p)) (fail p :mldsa65-keygen-failed)
       (not (:ok? k)) (fail k :kem-keygen-failed)
       :else
       {:ok? true
        :metadata-patch (merge (:metadata-patch p) (:metadata-patch k))
        :pqc-live {:principal-id (:principal-id p) :sig-alg (:sig-alg p)
                   :mldsa65-pk-hex (:pk-hex p) :mldsa65-privkey-bytes (:private-key p)}
        :mldsa65-keypair {:public-key (:public-key p) :private-key (:private-key p)
                          :pk-hex (:pk-hex p) :principal-id (:principal-id p)
                          :kdesc {:alg :mldsa65 :pk-bytes (:public-key p)}}
        :kem-live {:kem-keys (:kem-keys k) :kem-member-keys (:member-keys k)}}))))

(defn valid-ice-creds?
  "True iff `ice` is a map with non-blank `:ufrag` and `:pwd` strings."
  [ice]
  (boolean (and (map? ice)
                (string? (:ufrag ice))
                (string? (:pwd ice))
                (not (str/blank? (:ufrag ice)))
                (not (str/blank? (:pwd ice))))))

(defn resolve-persisted-ice-creds
  "Extracts valid ICE credentials from a combined identity/metadata map, or nil."
  [m]
  (let [cand (or (:ice-creds m)
                 (when (and (:ice-ufrag m) (:ice-pwd m))
                   {:ufrag (:ice-ufrag m) :pwd (:ice-pwd m)}))]
    (when (valid-ice-creds? cand) cand)))

(defn resolve-dtls-and-ice
  "Resolves DTLS cert/key/fingerprint and ICE credentials from `persisted-map`,
   generating fresh values via injected `generate-cert!` / `generate-ice-creds!` when missing."
  [persisted-map {:keys [normalize-fingerprint generate-cert! generate-ice-creds!]}]
  (let [has-dtls? (and (string? (:cert-pem persisted-map))
                       (string? (:key-pem persisted-map))
                       (string? (:fingerprint persisted-map)))
        gen-cert (when-not has-dtls? (generate-cert!))
        cert-pem (if has-dtls? (:cert-pem persisted-map) (:cert-pem gen-cert))
        key-pem (if has-dtls? (:key-pem persisted-map) (:key-pem gen-cert))
        fp (normalize-fingerprint (if has-dtls? (:fingerprint persisted-map) (:fingerprint gen-cert)))
        ice-creds (or (resolve-persisted-ice-creds persisted-map)
                      (generate-ice-creds! fp))]
    {:cert-pem cert-pem
     :key-pem key-pem
     :fingerprint fp
     :ice-creds ice-creds
     :cert-data {:cert cert-pem :key key-pem :fingerprint fp}}))

(defn load-or-create-keystore-identity!
  "Shared cross-platform `.cljc` keystore identity loader/creator implementing all 4
   `kp/resolve-keystore-load-mode` branches (`:ephemeral-memory`, `:unlock-encrypted`,
   `:migrate-legacy-to-encrypted`, `:create-encrypted`) plus fail-closed error handling.
   0 atoms, 0 direct I/O, 0 wall-clock calls (all disk/time/cert/ICE ops injected via `io`)."
  [{:keys [has-encrypted? has-legacy-plaintext? passphrase ephemeral-keystore?
           kdf-iterations initial-diagnostics enc-file-path legacy-file-path
           legacy-map require-legacy-dtls-ice? generate-pqc-on-create?
           preserve-legacy-meta-on-ephemeral? now-ms]}
   {:keys [ensure-dir! read-encrypted-keystore! write-encrypted-keystore!
           on-diag!] :as io}]
  (let [plan (kp/resolve-keystore-load-mode {:has-encrypted? (boolean has-encrypted?)
                                             :has-legacy-plaintext? (boolean has-legacy-plaintext?)
                                             :passphrase passphrase
                                             :ephemeral-keystore? (boolean ephemeral-keystore?)})
        base-diags (vec initial-diagnostics)
        kdf-iters (when kdf-iterations (long kdf-iterations))
        emit! (fn [d] (when on-diag! (on-diag! d)))
        seal-opts (fn [pk-hex seed meta-m]
                    (cond-> {:pubkey pk-hex
                             :seed-bytes seed
                             :passphrase passphrase
                             :created-ms (long (or now-ms 0))
                             :metadata meta-m}
                      kdf-iters (assoc :iterations kdf-iters)))
        mk-ed (fn [tier]
                (let [kp-map (crypto/generate-keypair)
                      pub-b (:public kp-map)
                      priv-b (:private kp-map)
                      seed (kp/extract-ed25519-seed priv-b)
                      provider (kp/make-memory-key-provider seed tier)]
                  {:key-provider provider
                   :tier tier
                   :raw-pubkey-hex (kp/public-key provider)
                   :pubkey-hex (str/lower-case (basalt/bytes->hex pub-b))
                   :privkey-hex (str/lower-case (basalt/bytes->hex priv-b))
                   :pubkey-bytes pub-b
                   :privkey-bytes priv-b
                   :keypair kp-map
                   :seed seed}))]
    (cond
      (not (:ok? plan))
      (do
        (doseq [d (:diagnostics plan)] (emit! d))
        (throw (ex-info (str "Keystore load failed: " (name (:error plan))
                             (when (:hint plan) (str " — " (:hint plan))))
                        {:error (:error plan)
                         :detail (:detail plan)
                         :hint (:hint plan)
                         :diagnostics (into base-diags (:diagnostics plan))})))

      (= :ephemeral-memory (:mode plan))
      (let [eph-pqc (generate-ephemeral-pqc-and-kem)]
        (when-not (:ok? eph-pqc)
          (doseq [d (:diagnostics eph-pqc)] (emit! d))
          (throw (ex-info (str "Ephemeral PQC/KEM keygen failed: "
                               (name (or (:error eph-pqc) :mldsa65-keygen-failed)))
                          {:error (or (:error eph-pqc) :mldsa65-keygen-failed)
                           :diagnostics (into base-diags (:diagnostics eph-pqc))})))
        (let [ed (mk-ed :ephemeral-memory)
              dtls-ice (resolve-dtls-and-ice (when preserve-legacy-meta-on-ephemeral? legacy-map) io)]
          (merge (dissoc ed :seed)
                 dtls-ice
                 {:mode :ephemeral-memory
                  :ephemeral-keystore? true
                  :mldsa65-keypair (:mldsa65-keypair eph-pqc)
                  :pqc-live (:pqc-live eph-pqc)
                  :kem-live (:kem-live eph-pqc)
                  :diagnostics base-diags})))

      (= :unlock-encrypted (:mode plan))
      (do
        (when ensure-dir! (ensure-dir!))
        (let [ks-map (read-encrypted-keystore!)
              res (unlock-encrypted-keystore-map ks-map passphrase)]
          (when-not (:ok? res)
            (let [err (or (:error res) :keystore-unlock-failed)
                  det (or (:detail res) :invalid-passphrase-or-corrupt)]
              (emit! {:fx/type :fx/diagnose :reason err :detail (name det)})
              (throw (ex-info (if (= err :mldsa65-keystore-corrupt)
                                "ML-DSA-65 keystore material corrupt"
                                (str "Keystore unlock failed: " (name det)))
                              {:error err
                               :detail det
                               :diagnostics (into base-diags (:diagnostics res))}))))
          (let [dtls-ice (resolve-dtls-and-ice (merge legacy-map (:metadata res)) io)
                mldsa-res (:mldsa65-res res)
                kem-res (:kem-res res)
                pqc-live (when (:present? mldsa-res)
                           {:principal-id (:principal-id mldsa-res)
                            :sig-alg (:sig-alg mldsa-res)
                            :mldsa65-pk-hex (:pk-hex mldsa-res)
                            :mldsa65-privkey-bytes (:private-key mldsa-res)})
                kem-live (when (:present? kem-res)
                           {:kem-keys (:kem-keys kem-res)
                            :kem-member-keys (:member-keys kem-res)})]
            (merge {:mode :unlock-encrypted
                    :key-provider (:key-provider res)
                    :tier :encrypted-keystore-0600
                    :raw-pubkey-hex (:raw-pubkey-hex res)
                    :pubkey-hex (:pubkey-hex res)
                    :privkey-hex (:privkey-hex res)
                    :pubkey-bytes (:pubkey-bytes res)
                    :privkey-bytes (:privkey-bytes res)
                    :keypair (:keypair res)
                    :metadata (:metadata res)
                    :mldsa65-keypair (:mldsa65-keypair res)
                    :principal-id (:principal-id res)
                    :sig-alg (:sig-alg res)
                    :pqc-live pqc-live
                    :kem-live kem-live
                    :archival-keyboxes (:archival-keyboxes res)
                    :diagnostics base-diags}
                   dtls-ice))))

      (= :migrate-legacy-to-encrypted (:mode plan))
      (do
        (when ensure-dir! (ensure-dir!))
        (when (and require-legacy-dtls-ice?
                   (not (and (map? legacy-map)
                             (:pubkey-hex legacy-map)
                             (:privkey-hex legacy-map)
                             (:cert-pem legacy-map)
                             (:key-pem legacy-map)
                             (:fingerprint legacy-map)
                             (:ice-creds legacy-map))))
          (throw (ex-info "Corrupt node-identity.edn file: missing required fields"
                          {:file legacy-file-path})))
        (let [pk-hex (str/lower-case (str/trim (:pubkey-hex legacy-map)))
              sk-hex (str/lower-case (str/trim (:privkey-hex legacy-map)))
              pub-b (basalt/hex->bytes pk-hex)
              priv-b (basalt/hex->bytes sk-hex)
              seed (kp/extract-ed25519-seed priv-b)
              dtls-ice (resolve-dtls-and-ice legacy-map io)
              meta-m (select-keys dtls-ice [:cert-pem :key-pem :fingerprint :ice-creds])
              sealed-ks (kp/seal-keystore-edn (seal-opts pk-hex seed meta-m))
              _ (write-encrypted-keystore! sealed-ks)
              verify-open (kp/open-keystore-edn (read-encrypted-keystore!) passphrase)]
          (when-not (:ok? verify-open)
            (throw (ex-info "Keystore migration verification failed"
                            {:error :keystore-unlock-failed})))
          (let [mig-diag {:fx/type :fx/diagnose :reason :keystore-migrated-to-encrypted :path enc-file-path}
                _ (emit! mig-diag)
                provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)]
            (merge {:mode :migrate-legacy-to-encrypted
                    :key-provider provider
                    :tier :encrypted-keystore-0600
                    :raw-pubkey-hex (kp/public-key provider)
                    :pubkey-hex pk-hex
                    :privkey-hex sk-hex
                    :pubkey-bytes pub-b
                    :privkey-bytes priv-b
                    :keypair {:public pub-b :private priv-b}
                    :diagnostics (conj base-diags mig-diag)}
                   dtls-ice))))

      :else
      (do
        (when ensure-dir! (ensure-dir!))
        (let [fresh (when generate-pqc-on-create? (generate-ephemeral-pqc-and-kem))]
          (when (and generate-pqc-on-create? (not (:ok? fresh)))
            (doseq [d (:diagnostics fresh)] (emit! d))
            (throw (ex-info "ML-DSA-65/KEM key generation failed during fresh encrypted keystore birth"
                            {:error (:error fresh)
                             :diagnostics (into base-diags (:diagnostics fresh))})))
          (let [ed (mk-ed :encrypted-keystore-0600)
                dtls-ice (resolve-dtls-and-ice (when-not generate-pqc-on-create? legacy-map) io)
                meta-m (merge (select-keys dtls-ice [:cert-pem :key-pem :fingerprint :ice-creds])
                              (:metadata-patch fresh))]
            (when (not (str/blank? (str passphrase)))
              (write-encrypted-keystore! (kp/seal-keystore-edn (seal-opts (:pubkey-hex ed) (:seed ed) meta-m))))
            (merge (dissoc ed :seed)
                   dtls-ice
                   {:mode :create-encrypted
                    :mldsa65-keypair (:mldsa65-keypair fresh)
                    :pqc-live (:pqc-live fresh)
                    :kem-live (:kem-live fresh)
                    :diagnostics base-diags})))))))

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
          (and (string? pid) (not (str/blank? pid))) (assoc :principal-id pid))))))
