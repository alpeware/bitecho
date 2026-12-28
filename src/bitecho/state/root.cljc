(ns bitecho.state.root
  "BIP-028 Phase 1-3: Pure Sans-IO Unified Namespaced State Root (`{:core/* ... :shell/* ...}`),
   Registered Persistence Sanitizer, 3-Question Resource Registry Contract (`{:bound :reaper :destroy!}`),
   Fail-Visible Telemetry Reader (`nil` + `:telemetry-source-missing`, NEVER `0`),
   Memory Accounting Delta (`unattributed_array_buffers_bytes` & `unattributed_rss_bytes_heuristic`),
   60s CAS-retry instrumentation, CI top-level atom inventory scanner,
   and bounded HTTP waiter / SMTP line buffer guards.
   Conforms strictly to AGENTS.md Rules 1, 2, 4, and 5."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [bitecho.shell.kernel-exec :as kernel-exec]
            #?(:clj [bitecho.state.root-manifest :as rm])
            [bitecho.storage.chunk-constants :as chunk-const]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            [clojure.string :as str])
  #?(:cljs (:require-macros [bitecho.state.root-manifest :as rm])))

(def default-max-waiters
  "Default global maximum concurrent HTTP long-poll waiters."
  512)

(def default-max-waiters-per-pubkey
  "Default per-pubkey maximum concurrent HTTP long-poll waiters."
  8)

(def default-max-smtp-line-bytes
  "Default maximum buffered bytes per SMTP socket without a newline (64 KiB)."
  65536)

(def default-max-agent-conns
  "Default hard cap on active concurrent agent connections."
  256)

(def default-max-chunk-handlers
  "Default hard cap on in-flight mesh chunk handlers."
  256)

(def default-max-ingress-peers
  "Default hard cap on concurrent light-node ingress peer connections."
  128)

(def default-max-p2p-peers
  "Default hard cap on concurrent light-node / browser P2P peer connections."
  128)

(defn utf8-byte-length
  "Returns the exact UTF-8 encoded byte length of string `s` across JVM, Node, and Browser
   (never UTF-16 code-unit count, closing Axiom BIP-028 Phase 1 SMTP flag)."
  [s]
  (let [s-str (if (nil? s) "" (str s))]
    #?(:clj (alength (.getBytes s-str java.nio.charset.StandardCharsets/UTF_8))
       :cljs (if (exists? js/TextEncoder)
               (.-length (.encode (js/TextEncoder.) s-str))
               (.-byteLength (.from js/Buffer s-str "utf8"))))))

(defn init-bounded-peer-registry
  "Creates an empty pure bounded peer registry `{:entries {} :order []}`."
  []
  {:entries {}
   :order []})

(defn admit-bounded-peer
  "BIP-028 Phase 2: Purely admits `peer-id` -> `entry` into bounded peer registry `reg`
   enforcing `:max-peers`.
   - If `peer-id` already exists, replaces it and emits `:close-peer` (`:peer-overwritten`)
     + counted `:diagnose` (`:peer-registry-overwritten`) so old handles are never leaked.
   - If `reg` is at `:max-peers`, evicts the oldest peer and emits `:close-peer`
     (`:peer-cap-evicted`) + counted `:diagnose` (`:peer-registry-cap-evicted`).
   Returns `[new-reg effects]`."
  ([reg peer-id entry]
   (admit-bounded-peer reg peer-id entry nil))
  ([reg peer-id entry opts]
   (let [max-peers (max 1 (long (or (:max-peers opts) default-max-p2p-peers)))
         reg-name (or (:registry-name opts) :shell/peers)
         entries (or (:entries reg) {})
         ;; Filter stale IDs left behind by external `dissoc` (Lumen/Axiom L1) and append any
         ;; untracked live keys so `order` is always a bijection with `(keys entries)`.
         live-order (filterv #(contains? entries %) (or (:order reg) []))
         tracked-set (set live-order)
         order (into live-order (remove tracked-set (keys entries)))]
     (if (contains? entries peer-id)
       (let [old-entry (get entries peer-id)
             order' (conj (filterv #(not= % peer-id) order) peer-id)]
         [{:entries (assoc entries peer-id entry)
           :order order'}
          [{:fx/type :fx/stream :op :close-peer
            :peer-id peer-id
            :entry old-entry
            :reason :peer-overwritten}
           {:fx/type :fx/diagnose
            :reason :peer-registry-overwritten
            :registry-name reg-name
            :peer-id peer-id}]])
       (if (>= (count entries) max-peers)
         (let [evicted-id (first order)
               evicted-entry (get entries evicted-id)
               entries' (-> entries
                            (dissoc evicted-id)
                            (assoc peer-id entry))
               order' (conj (vec (rest order)) peer-id)]
           [{:entries entries'
             :order order'}
            [{:fx/type :fx/stream :op :close-peer
              :peer-id evicted-id
              :entry evicted-entry
              :reason :peer-cap-evicted}
             {:fx/type :fx/diagnose
              :reason :peer-registry-cap-evicted
              :registry-name reg-name
              :peer-id evicted-id
              :cap max-peers}]])
         [{:entries (assoc entries peer-id entry)
           :order (conj order peer-id)}
          []])))))

(defn remove-bounded-peer
  "Purely removes `peer-id` from bounded peer registry `reg`.
   Returns `[new-reg removed-entry]`."
  [reg peer-id]
  (let [entries (or (:entries reg) {})
        order (vec (or (:order reg) []))
        old-entry (get entries peer-id)]
    [{:entries (dissoc entries peer-id)
      :order (filterv #(not= % peer-id) order)}
     old-entry]))

(def forbidden-persistence-keys
  "Keys that MUST NEVER survive persistence sanitization (runtime liveness, sockets, secrets)."
  #{:connected?
    :connection-error
    :node-privkey
    :private-key
    :privkey
    :tls-secret
    :key-pem
    :socket
    :channel
    :node
    :read-index
    :storage-read-cache
    :datalog
    :datalog-in-flight
    :bridge-preimages
    :archival-keyboxes
    :trusted-root-anchors
    :deks
    :unsealed-telemetry
    :witness-privkeys})

(defn defense-sources-registry-spec
  "BIP-030 §2.1.1 / BIP-028: Canonical 3-question bounded resource-registry spec for
   `:core/defense` `:sources` tracking table."
  ([]
   (defense-sources-registry-spec 4096))
  ([max-entries]
   {:registry/name :defense/sources
    :registry/bound {:max-entries (max 1 (long (or max-entries 4096)))}
    :registry/reaper :evict-one-source-anti-amnesia
    :registry/destroy! :clear-defense-sources}))

(defn init-state-root
  "Creates the canonical flat (2-3 level deep) namespaced Unified State Root map
   separating `:core/*` (pure serializable state) from `:shell/*` (live handles,
   registries, telemetry, timers, persistence sanitizer)."
  ([]
   (init-state-root nil))
  ([opts]
   {:core/validator {}
    :core/subnet {}
    :core/relay {}
    :core/defense {}
    :shell/meta {:node-id (:node-id opts)
                 :runtime (or (:runtime opts) :full-node)}
    :shell/http {:conn nil
                 :waiters {}
                 :passthrough-pairs {}
                 :registries {}}
    :shell/mesh {:agent-conns {}
                 :peer-conns {}
                 :peer-ice-pwds {}
                 :chunk-handlers {}
                 :registries {}}
    :shell/persistence {:writers {}
                        :last-saved {}
                        :sanitizer nil}
    :shell/telemetry {:metrics {}
                      :os {}
                      :diagnostics {:telemetry-source-missing 0
                                    :missing-sources []}}
    :shell/timers {}
    :shell/registries {:defense/sources (defense-sources-registry-spec
                                          (or (:max-defense-sources opts) 4096))}}))

(defn valid-registry-spec?
  "Returns true iff `spec` answers all 3 mandatory resource-registry questions:
   `:registry/name`, `:registry/bound` (with positive `:max-entries` or `:max-bytes`),
   `:registry/reaper` (non-nil), and `:registry/destroy!` (non-nil)."
  [spec]
  (and (map? spec)
       (keyword? (:registry/name spec))
       (let [b (:registry/bound spec)]
         (and (map? b)
              (or (and (number? (:max-entries b)) (pos? (long (:max-entries b))))
                  (and (number? (:max-bytes b)) (pos? (long (:max-bytes b)))))))
       (some? (:registry/reaper spec))
       (some? (:registry/destroy! spec))))

(defn register-resource-registry
  "Purely registers a `:shell/*` resource registry in `(:shell/registries root)` after
   verifying the 3-question contract (`:registry/bound`, `:registry/reaper`, `:registry/destroy!`).
   Returns `[new-root effects]` with a counted `:diagnose` effect on contract violation."
  [root spec]
  (if (valid-registry-spec? spec)
    [(assoc-in root [:shell/registries (:registry/name spec)] spec) []]
    [root [{:fx/type :fx/diagnose
            :reason :invalid-registry-spec
            :registry-name (when (map? spec) (:registry/name spec))}]]))

(defn register-persistence-sanitizer
  "Registers a pure persistence sanitizer fn on `root` under `[:shell/persistence :sanitizer]`."
  [root sanitize-fn]
  (assoc-in root [:shell/persistence :sanitizer] sanitize-fn))

(defn- strip-forbidden-recursive
  "Recursively removes `forbidden-persistence-keys` from nested maps without probing
   string-keyed `sorted-map`s with keyword lookups (CLJS `CompareError` safe)."
  [x]
  (cond
    (record? x)
    (reduce-kv
     (fn [acc k v]
       (if (and (keyword? k)
                (or (= "shell" (namespace k))
                    (contains? forbidden-persistence-keys k)))
         (dissoc acc k)
         (assoc acc k (strip-forbidden-recursive v))))
     x
     x)

    (map? x)
    (reduce-kv
     (fn [acc k v]
       (if (and (keyword? k)
                (or (= "shell" (namespace k))
                    (contains? forbidden-persistence-keys k)))
         acc
         (assoc acc k (strip-forbidden-recursive v))))
     (empty x)
     x)

    (vector? x)
    (mapv strip-forbidden-recursive x)

    (set? x)
    (into (empty x) (map strip-forbidden-recursive) x)

    (seq? x)
    (doall (map strip-forbidden-recursive x))

    :else x))

(defn sanitize-state-root-for-persistence
  "BIP-028 §2.3: Strips all `:shell/*` keys and forbidden runtime/secret keys from `root`,
   then applies any registered `:shell/persistence :sanitizer` fn."
  [root]
  (let [custom-fn (get-in root [:shell/persistence :sanitizer])
        base (strip-forbidden-recursive root)]
    (if (fn? custom-fn)
      (strip-forbidden-recursive (custom-fn base))
      base)))

(defn read-telemetry-source
  "BIP-028 §3.1 (Fail-Visible Telemetry): Looks up `path` inside `root`.
   When the source is missing or `nil`, returns `[nil updated-root [diagnose-eff]]`
   incrementing `:telemetry-source-missing` and recording `path` in `:missing-sources` — NEVER `0`."
  [root path]
  (let [v (get-in root path ::missing)]
    (if (or (= v ::missing) (nil? v))
      (let [eff {:fx/type :fx/diagnose
                 :reason :telemetry-source-missing
                 :source path}
            prev-missing (vec (or (get-in root [:shell/telemetry :diagnostics :missing-sources]) []))
            next-missing (if (some #{path} prev-missing)
                           prev-missing
                           (conj prev-missing path))
            next-root (-> root
                          (update-in [:shell/telemetry :diagnostics :telemetry-source-missing] (fnil inc 0))
                          (assoc-in [:shell/telemetry :diagnostics :missing-sources] next-missing))]
        [nil next-root [eff]])
      [v root []])))

(def ^:const default-offheap-attribution-gap-pct-threshold
  "BIP-028 Phase 4: Maximum acceptable unattributed ArrayBuffer percentage (5.0%) before
   emitting Rule 5 `:offheap-attribution-gap-high` diagnostic."
  5.0)

(def ^:const default-offheap-attribution-gap-reset-pct
  "BIP-028 Phase 4 (Axiom L1): Hysteresis reset threshold (3.0%) for `:offheap-attribution-gap-high`."
  3.0)

(defn evaluate-attribution-gap-hysteresis
  "BIP-028 Phase 4 (Axiom L1): Pure hysteresis gate for `:offheap-attribution-gap-high`.
   Triggers when `unattr-pct > 5.0` and `prev-high?` is false; resets when `unattr-pct <= 3.0`."
  [prev-high? unattr-pct]
  (let [pct (double (or unattr-pct 0.0))
        was-high? (boolean prev-high?)]
    (cond
      (and (not was-high?) (> pct default-offheap-attribution-gap-pct-threshold))
      {:high? true :emit-diag? true}

      (and was-high? (<= pct default-offheap-attribution-gap-reset-pct))
      {:high? false :emit-diag? false}

      :else
      {:high? was-high? :emit-diag? false})))

(defn compute-v8-pending-gc-ab-bytes
  "BIP-028 Phase 4 (Axiom L4): Pure calculation of transient uncollected V8 ArrayBuffer bytes
   between periodic post-GC anchors (`last-post-gc-ab`, `last-post-gc-attr`).
   Returns `0` (fail-closed) when no post-GC anchor exists (e.g. `--expose-gc` unavailable).
   Never masks a real retained leak: any bytes surviving the next periodic GC raise
   `last-post-gc-ab`, resetting `v8-pending-gc-ab-bytes` to `0` so `unattributed` spikes."
  [current-ab current-attr {:keys [last-post-gc-ab last-post-gc-attr]}]
  (if (and (number? current-ab) (number? last-post-gc-ab))
    (let [ab-delta (- (long current-ab) (long last-post-gc-ab))
          attr-growth (max 0 (- (long (or current-attr 0)) (long (or last-post-gc-attr 0))))]
      (max 0 (- ab-delta attr-growth)))
    0))

(defn init-scratch-buffer-guard
  "BIP-028 Phase 4 §2.1: Single-authority generation-tagged guard for reusable Fressian
   snapshot scratch buffers. Prevents overlapping async flushes from mutating an in-flight
   zero-copy `.subarray` view (zero torn writes)."
  []
  {:in-flight? false
   :generation 0
   :busy-fallbacks 0
   :stale-releases 0})

(defn transition-scratch-buffer-guard
  "BIP-028 Phase 4 §2.1: Pure reducer `(transition-scratch-buffer-guard state event) -> [new-state result effects]`.
   Supports `:acquire-scratch` and `:release-scratch` (`:generation`)."
  [state event]
  (let [st (or state (init-scratch-buffer-guard))]
    (case (:type event)
      :acquire-scratch
      (if (:in-flight? st)
        [(update st :busy-fallbacks (fnil inc 0))
         {:acquired? false :generation (:generation st)}
         [{:fx/type :fx/diagnose
           :type :diagnose
           :reason :snapshot-scratch-busy-fallback
           :active-generation (:generation st)}]]
        (let [next-gen (inc (long (or (:generation st) 0)))]
          [(assoc st :in-flight? true :generation next-gen)
           {:acquired? true :generation next-gen}
           []]))

      :release-scratch
      (let [gen (:generation event)]
        (if (and (:in-flight? st) (= gen (:generation st)))
          [(assoc st :in-flight? false)
           {:released? true :generation gen}
           []]
          [(update st :stale-releases (fnil inc 0))
           {:released? false :generation (:generation st)}
           [{:fx/type :fx/diagnose
             :type :diagnose
             :reason :stale-scratch-buffer-release
             :event-generation gen
             :current-generation (:generation st)}]]))

      [st {:ok? false} [{:fx/type :fx/diagnose
                         :type :diagnose
                         :reason :unknown-scratch-guard-event
                         :event-type (:type event)}]])))

(defn compute-memory-accounting
  "BIP-028 §3.3 & Phase 4 ('Every Memory Byte Accounted For'):
   Computes exact `:attributed-array-buffers-bytes`, `:unattributed-array-buffers-bytes`,
   `:unattributed-ab-pct`, `:unattributed-rss-bytes-heuristic`, and Rule 5 `:effects`
   (`:offheap-attribution-gap-high` when `unattributed-ab-pct > 5.0`).
   Returns `nil` (NEVER `0`) plus `:missing-sources` whenever a required source is absent."
  [memory attribution]
  (let [ab (:array-buffers-bytes memory)
        rss (:rss-bytes memory)
        heap-tot (:heap-total-bytes memory)
        ext (:external-bytes memory)
        nn (fn [k] (max 0 (long (or (get attribution k) 0))))
        hot (nn :hot-blob-cache-bytes)
        relay (nn :relay-queue-bytes)
        dc-q (nn :datachannel-queue-bytes)
        scratch (nn :snapshot-scratch-ab-bytes)
        st-ab (nn :state-machine-ab-bytes)
        dc-sess (nn :datachannel-session-ab-bytes)
        tls-ab (nn :tls-http-static-ab-bytes)
        raw-base (nn :node-runtime-baseline-ab-bytes)
        clamped-base (if (number? ab) (min raw-base (max 0 (long ab))) raw-base)
        pending-gc (nn :v8-pending-gc-ab-bytes)
        attributed (+ hot relay dc-q scratch st-ab dc-sess tls-ab clamped-base)
        missing (cond-> []
                  (not (number? ab)) (conj :memory/array-buffers-bytes)
                  (not (number? rss)) (conj :memory/rss-bytes)
                  (not (number? heap-tot)) (conj :memory/heap-total-bytes)
                  (not (number? ext)) (conj :memory/external-bytes))
        unattr-ab (when (number? ab)
                    (max 0 (- (long ab) attributed pending-gc)))
        unattr-pct (when (number? ab)
                     (if (pos? (long ab))
                       (let [raw-pct (* 10000.0 (/ (double unattr-ab) (double (long ab))))]
                         (/ #?(:clj (double (Math/round raw-pct))
                               :cljs (js/Math.round raw-pct))
                            100.0))
                       0.0))
        unattr-rss (when (and (number? rss) (number? heap-tot) (number? ext))
                     (- (long rss) (+ (long heap-tot) (long ext))))
        effects (if (and (number? unattr-pct)
                         (> (double unattr-pct) default-offheap-attribution-gap-pct-threshold))
                  [{:fx/type :fx/diagnose
                    :type :diagnose
                    :reason :offheap-attribution-gap-high
                    :unattributed-ab-pct unattr-pct
                    :unattributed-array-buffers-bytes unattr-ab
                    :array-buffers-bytes (long ab)
                    :threshold-pct default-offheap-attribution-gap-pct-threshold}]
                  [])]
    {:attributed-array-buffers-bytes attributed
     :unattributed-array-buffers-bytes unattr-ab
     :unattributed-ab-pct unattr-pct
     :v8-pending-gc-ab-bytes pending-gc
     :node-runtime-baseline-ab-bytes clamped-base
     :unattributed-rss-bytes-heuristic unattr-rss
     :missing-sources missing
     :effects effects}))

(defn admit-bounded-waiter
  "BIP-028 Phase 1: Purely admits an HTTP long-poll waiter into `waiters-by-pk`
   enforcing both `:max-waiters` (global) and `:max-per-pubkey` caps.
   Returns `[new-waiters admitted? effects]`."
  ([waiters-by-pk pk waiter-id entry]
   (admit-bounded-waiter waiters-by-pk pk waiter-id entry nil))
  ([waiters-by-pk pk waiter-id entry opts]
   (let [max-global (max 1 (long (or (:max-waiters opts) default-max-waiters)))
         max-pk (max 1 (long (or (:max-per-pubkey opts) default-max-waiters-per-pubkey)))
         cur-map (or waiters-by-pk {})
         pk-map (or (get cur-map pk) {})
         total-cnt (reduce + 0 (map count (vals cur-map)))]
     (cond
       (>= (count pk-map) max-pk)
       [cur-map false [{:fx/type :fx/diagnose
                        :reason :http-waiter-per-pubkey-cap-exceeded
                        :pubkey pk
                        :cap max-pk}]]

       (>= total-cnt max-global)
       [cur-map false [{:fx/type :fx/diagnose
                        :reason :http-waiter-global-cap-exceeded
                        :total total-cnt
                        :cap max-global}]]

       :else
       [(assoc-in cur-map [pk waiter-id] entry) true []]))))

(defn check-smtp-line-buffer-bound
  "BIP-028 Phase 1: Pure guard enforcing hard byte cap on per-socket SMTP line accumulation.
   Returns `{:ok? bool :effects [...]}`."
  ([cur-len add-len]
   (check-smtp-line-buffer-bound cur-len add-len default-max-smtp-line-bytes))
  ([cur-len add-len max-bytes]
   (let [cap (max 1 (long (or max-bytes default-max-smtp-line-bytes)))
         next-len (+ (long (or cur-len 0)) (long (or add-len 0)))]
     (if (> next-len cap)
       {:ok? false
        :effects [{:fx/type :fx/diagnose
                   :reason :smtp-line-buffer-overflow
                   :buffered-bytes next-len
                   :max-bytes cap}]}
       {:ok? true
        :effects []}))))

(defn audit-state-root
  "Pure inventory audit of `root`: enumerates `:core/*` keys, `:shell/*` keys,
   validates every registered resource registry against the 3-question contract,
   and surfaces missing telemetry sources."
  [root]
  (let [ks (keys (or root {}))
        core-ks (vec (sort-by str (filter #(= "core" (namespace %)) ks)))
        shell-ks (vec (sort-by str (filter #(= "shell" (namespace %)) ks)))
        regs (or (:shell/registries root) {})
        invalid-regs (vec (for [[k spec] regs
                                :when (not (valid-registry-spec? spec))]
                            k))
        missing-src (vec (or (get-in root [:shell/telemetry :diagnostics :missing-sources]) []))]
    {:ok? (and (empty? invalid-regs) (empty? missing-src))
     :core-keys core-ks
     :shell-keys shell-ks
     :registry-count (count regs)
     :invalid-registries invalid-regs
     :missing-telemetry-sources missing-src}))

(def default-cas-retry-window-ms
  "BIP-028 Phase 3: Default sliding window (60s) for CAS-retry contention telemetry."
  60000)

(def default-cas-high-contention-threshold
  "BIP-028 Phase 3: Default 60s CAS retry count threshold emitting :cas-retry-high-contention."
  32)

(defn init-cas-retry-window
  "BIP-028 Phase 3: Initializes a pure 60s sliding-window CAS-retry tracker."
  ([] (init-cas-retry-window nil))
  ([opts]
   {:window-ms (max 1000 (long (or (:window-ms opts) default-cas-retry-window-ms)))
    :high-contention-threshold (max 1 (long (or (:high-contention-threshold opts)
                                                default-cas-high-contention-threshold)))
    :total-retries 0
    :max-attempts 0
    :events []}))

(defn- prune-cas-events
  [events now-ms window-ms]
  (let [cutoff (- (long now-ms) (long window-ms))]
    (filterv #(>= (long (:ts %)) cutoff) (or events []))))

(defn cas-retry-stats
  "BIP-028 Phase 3: Computes current 60s CAS-retry statistics from `window` at `now-ms`."
  [window now-ms]
  (let [w (or window (init-cas-retry-window))
        evts (prune-cas-events (:events w) now-ms (:window-ms w default-cas-retry-window-ms))
        retries-60s (reduce + 0 (map #(long (or (:retries %) 0)) evts))
        thresh (long (:high-contention-threshold w default-cas-high-contention-threshold))]
    {:retries-60s retries-60s
     :total-retries (long (or (:total-retries w) 0))
     :max-attempts (long (or (:max-attempts w) 0))
     :high-contention? (>= retries-60s thresh)}))

(defn record-cas-retry
  "BIP-028 Phase 3: Purely records a CAS swap completion (`attempts` >= 1, so `retries = max(0, attempts - 1)`).
   Prunes events older than `:window-ms` and emits a counted `:cas-retry-high-contention`
   `:diagnose` effect when `retries > 0` and the 60s sliding-window total reaches `:high-contention-threshold`.
   Returns `[new-window effects]`."
  [window now-ms attempts label]
  (let [w (or window (init-cas-retry-window))
        now (long (or now-ms 0))
        att (max 1 (long (or attempts 1)))
        retries (max 0 (dec att))
        win-ms (long (:window-ms w default-cas-retry-window-ms))
        thresh (long (:high-contention-threshold w default-cas-high-contention-threshold))
        pruned (prune-cas-events (:events w) now win-ms)
        evts' (if (pos? retries)
                (conj pruned {:ts now :retries retries :label label})
                pruned)
        retries-60s (reduce + 0 (map #(long (or (:retries %) 0)) evts'))
        w' (assoc w
                  :events evts'
                  :total-retries (+ (long (or (:total-retries w) 0)) retries)
                  :max-attempts (max (long (or (:max-attempts w) 0)) att))
        effs (if (and (pos? retries) (>= retries-60s thresh))
               [{:fx/type :fx/diagnose
                 :reason :cas-retry-high-contention
                 :label label
                 :retries-60s retries-60s
                 :attempts att
                 :threshold thresh}]
               [])]
    [w' effs]))

(def ^:private top-level-atom-pattern-str
  "^\\((?:def|defonce)\\s+(?:(?:\\^[^\\s]+|\\^\\{[^}]*\\})\\s+)*([A-Za-z0-9_\\-\\?!*+/.<>:=]+)(?:\\s+\"(?:[^\"\\\\]|\\\\.)*\")?\\s+\\(atom\\b")

(defn scan-top-level-atoms
  "BIP-028 Phase 3: Pure static scanner extracting all top-level `(def` / `(defonce` `(atom ...)`
   symbol names from a Clojure/ClojureScript source string (ignoring `;` line comments).
   Returns a set of symbol-name strings."
  [source-str]
  (let [lines (str/split-lines (str (or source-str "")))
        stripped (str/join "\n" (map #(str/replace % #";.*$" "") lines))
        pat #?(:clj (re-pattern (str "(?m)" top-level-atom-pattern-str))
               :cljs (js/RegExp. top-level-atom-pattern-str "m"))]
    (into #{} (map second (re-seq pat stripped)))))

(defn check-atom-inventory
  "BIP-028 Phase 3: Compares discovered `{file-path #{sym-name ...}}` against `allowlist`.
   Returns `{:ok? bool :uninventoried [[file sym] ...] :stale-allowlist [[file sym] ...]}`."
  [discovered allowlist]
  (let [all-files (sort (into (set (keys discovered)) (keys allowlist)))
        uninventoried (vec
                       (for [f all-files
                             sym (sort (get discovered f #{}))
                             :when (not (contains? (get allowlist f #{}) sym))]
                         [f sym]))
        stale (vec
               (for [f all-files
                     sym (sort (get allowlist f #{}))
                     :when (not (contains? (get discovered f #{}) sym))]
                 [f sym]))]
    {:ok? (and (empty? uninventoried) (empty? stale))
     :uninventoried uninventoried
     :stale-allowlist stale}))

;; =============================================================================
;; BIP-033 PR 1: Orphan State-Tmp Classification & Events-Log Mirroring Filter
;; =============================================================================

(defn classify-orphan-state-tmps
  "Pure helper (BIP-033 Item 1). Given the base state filename (e.g. `\"state.fressian\"`) and
   a sequence of filenames in the state directory, returns the subset that are orphaned
   barrier/atomic-write temporary files (`<base>.barrier.<ts>.tmp`, `<base>.barrier.tmp`,
   `<base>.tmp-*`), never matching the live state file, `.good`, `.bak`, or lock files."
  [base-filename dir-entries]
  (let [base (str (or base-filename "state.fressian"))
        barrier-exact (str base ".barrier.tmp")
        barrier-prefix (str base ".barrier.")
        tmp-prefix (str base ".tmp-")]
    (vec (filter (fn [fname]
                   (and (string? fname)
                        (or (= fname barrier-exact)
                            (and (str/starts-with? fname barrier-prefix)
                                 (str/ends-with? fname ".tmp"))
                            (str/starts-with? fname tmp-prefix))))
                 (or dir-entries [])))))

(defn mirror-to-events-log?
  "Pure helper (BIP-033 Item 4). Returns true iff `payload` is an asynchronous daemon event
   (carrying an `\"event\"` or `:event` key) that should be appended to `events.jsonl`.
   Synchronous `ctl` request/response maps (e.g. `ctl inbox --peek`) return false so they
   are never mirrored into `events.jsonl`."
  [payload]
  (boolean (and (map? payload)
                (or (some? (get payload "event"))
                    (some? (get payload :event))))))

(defn swap-transition!
  "Single-authority reducer swap helper: applies pure `(step-fn st) -> [st' res]`
   to atom or cursor `a`, stores `st'`, and returns `res` (`0` extra atoms).
   Under JVM `swap!` retries, `step-fn` MUST be strictly pure and side-effect-free."
  [a step-fn]
  (let [out (volatile! nil)]
    (swap! a (fn [st]
               (let [[st' res] (step-fn st)]
                 (vreset! out res)
                 st')))
    @out))

;; =============================================================================
;; BIP-050 Wave 1a-2: Immutable Trust-Root Carrier, P-UPD-1 Guard, Monotonic
;; `:release-generation` Floor Guard, Single-Use `--lkg-recovery`, & Re-Seed
;; =============================================================================

(def default-mode-b-floor-limits
  "Canonical Mode B floor re-seeding rate limits (`BIP-050 §3.1`)."
  {:max-rebootstrap-per-peer-window 4
   :rebootstrap-window-ms 60000
   :max-tracked-peers 1024})

(def lkg-recovery-marker-spec
  "Contract for single-use operator rollback reset marker `<state-dir>/lkg-recovery.marker` (`Prism L2`).
   Shell executors must write `0600` + `fsync` file + parent-dir `fsync`, consume once ONLY when
   `persisted-gen > active-gen`, and delete atomically upon committed recovery."
  {:marker-filename "lkg-recovery.marker"
   :mode "0600"
   :fsync-file? true
   :fsync-parent-dir? true
   :consume-once? true})

(defn- valid-genesis-committee?
  [gc]
  (let [members (when (map? gc) (:members gc))
        threshold (when (map? gc) (:threshold gc))]
    (and (map? gc)
         (string? (:committee-id gc))
         (not (str/blank? (:committee-id gc)))
         (sequential? members)
         (>= (count members) 1)
         (integer? threshold)
         (>= (long threshold) 1)
         (<= (long threshold) (count members))
         (every? schema/valid-principal? members)
         (= (count members) (count (distinct (map str/lower-case members)))))))

(defn trusted-root-manifest-digest
  "Computes canonical lowercase 64-hex SHA-256 digest of a `:trusted-root-anchors` manifest map
   (excluding `:manifest/sha256` itself)."
  [manifest]
  (let [payload (dissoc (if (map? manifest) manifest {}) :manifest/sha256)]
    (str/lower-case (crypto/sha256-hex (fressian/encode-canonical payload)))))

(defn- diagnose-fail
  [code detail]
  (let [fx (merge {:fx/type :fx/diagnose :code code :last-error code} detail)]
    {:ok? false
     :error code
     :effects [fx]}))

(defn- valid-witness-members?
  [members commercial-operators]
  (let [comm-set (into #{} (map str) (or commercial-operators #{}))]
    (and (vector? members)
         (>= (count members) 3)
         (every? (fn [m]
                   (and (map? m)
                        (string? (:witness/operator-id m))
                        (not (str/blank? (:witness/operator-id m)))
                        (= :non-commercial-independent (:operator-kind m))
                        (= :none (:commercial-affiliation m))
                        (contains? (:disjoint-from-commercial-operators m) :indexer)
                        (contains? (:disjoint-from-commercial-operators m) :relay)
                        (contains? (:disjoint-from-commercial-operators m) :carrier)
                        (not (contains? comm-set (:witness/operator-id m)))
                        (schema/valid-principal? (:pubkey m))))
                 members)
         (let [op-ids (mapv :witness/operator-id members)
               pks (mapv #(str/lower-case (:pubkey %)) members)]
           (and (= (count op-ids) (count (distinct op-ids)))
                (= (count pks) (count (distinct pks))))))))

(defn verify-trusted-root-manifest
  "Verifies an immutable release-bundled `:trusted-root-anchors` carrier (`BIP-050 §2.3`, `Axiom L2`):
   - Validates structure, positive integer `:release-generation`, and SHA-256 match (`:trusted-root-manifest-unavailable`).
   - Enforces whichever-first witness-pin sunset metadata (`:max-days 90`, `:max-epochs 100000`).
   - Enforces `>= 3` distinct non-commercial witness operators disjoint from commercial operators
     (`:untrusted-witness-committee`)."
  ([manifest]
   (verify-trusted-root-manifest manifest nil))
  ([manifest {:keys [expected-digest active-generation commercial-operators]}]
   (let [gen-ctx (or active-generation (:release-generation manifest))]
     (cond
       (not (map? manifest))
       (diagnose-fail :trusted-root-manifest-unavailable {:phase :boot :generation gen-ctx})

       (not (and (integer? (:release-generation manifest))
                 (pos? (long (:release-generation manifest)))))
       (diagnose-fail :trusted-root-manifest-unavailable {:phase :boot :generation gen-ctx})

       :else
       (let [computed (trusted-root-manifest-digest manifest)
             embedded (:manifest/sha256 manifest)
             exp-str (when (and (string? expected-digest) (not (str/blank? expected-digest)))
                       (str/lower-case (str/trim expected-digest)))
             emb-str (when (and (string? embedded) (not (str/blank? embedded)))
                       (str/lower-case (str/trim embedded)))
             sunset (:witness-sunset manifest)
             sunset-ok? (and (map? sunset)
                             (= :whichever-first (:policy sunset))
                             (integer? (:max-days sunset))
                             (<= 1 (long (:max-days sunset)) 90)
                             (integer? (:max-epochs sunset))
                             (<= 1 (long (:max-epochs sunset)) 100000))
             wc (:trusted-witness-committee manifest)
             threshold (long (or (:threshold wc) 0))]
         (cond
           (or (not emb-str)
               (not= emb-str computed)
               (and exp-str (not= exp-str computed)))
           (diagnose-fail :trusted-root-manifest-unavailable
                          {:phase :boot
                           :generation gen-ctx
                           :expected-digest (or exp-str emb-str)
                           :computed-digest computed})

           (or (not sunset-ok?)
               (not (valid-genesis-committee? (:genesis-validator-committee manifest))))
           (diagnose-fail :trusted-root-manifest-unavailable {:phase :boot :generation gen-ctx})

           (or (< threshold 2)
               (> threshold (count (:members wc)))
               (not (true? (:operator-independence-certified? wc)))
               (not (valid-witness-members? (:members wc) commercial-operators)))
           (diagnose-fail :untrusted-witness-committee
                          {:phase :boot :generation gen-ctx :threshold threshold})

           :else
           {:ok? true
            :digest computed
            :release-generation (long (:release-generation manifest))
            :manifest manifest
            :effects []}))))))

(defn verify-pupd1-trust-root-update
  "Verifies an incoming `P-UPD-1` release bundle trust-root manifest against `active-manifest` (`Prism L1`, `Axiom L2`):
   - Rejects elapsed whichever-first static-pin sunset (`>= max-days` or `>= max-epochs`) with `:mode-b-witness-pin-sunset-expired`.
   - Rejects missing, corrupt, digest-mismatched, or downgraded (`incoming-gen < active-gen`) manifests
     strictly with `:pupd1-trust-root-mismatch`."
  [active-manifest incoming-manifest {:keys [expected-digest active-generation commercial-operators
                                             elapsed-days-since-pin elapsed-epochs-since-pin]}]
  (let [sunset (or (:witness-sunset active-manifest) {:max-days 90 :max-epochs 100000})
        max-days (long (or (:max-days sunset) 90))
        max-epochs (long (or (:max-epochs sunset) 100000))
        cur-gen (long (or active-generation (:release-generation active-manifest) 1))]
    (cond
      (or (and (integer? elapsed-days-since-pin) (>= (long elapsed-days-since-pin) max-days))
          (and (integer? elapsed-epochs-since-pin) (>= (long elapsed-epochs-since-pin) max-epochs)))
      (diagnose-fail :mode-b-witness-pin-sunset-expired
                     {:phase :pupd1
                      :active-generation cur-gen
                      :elapsed-days elapsed-days-since-pin
                      :elapsed-epochs elapsed-epochs-since-pin})

      (not (map? incoming-manifest))
      (diagnose-fail :pupd1-trust-root-mismatch
                     {:phase :pupd1 :active-generation cur-gen :incoming-generation nil})

      :else
      (let [v (verify-trusted-root-manifest incoming-manifest
                                            {:expected-digest expected-digest
                                             :active-generation cur-gen
                                             :commercial-operators commercial-operators})]
        (cond
          (not (:ok? v))
          (if (= :untrusted-witness-committee (:error v))
            v
            (diagnose-fail :pupd1-trust-root-mismatch
                           {:phase :pupd1
                            :active-generation cur-gen
                            :incoming-generation (:release-generation incoming-manifest)}))

          (< (long (:release-generation incoming-manifest)) cur-gen)
          (diagnose-fail :pupd1-trust-root-mismatch
                         {:phase :pupd1
                          :active-generation cur-gen
                          :incoming-generation (long (:release-generation incoming-manifest))})

          :else
          {:ok? true
           :digest (:digest v)
           :release-generation (long (:release-generation incoming-manifest))
           :manifest incoming-manifest
           :effects []})))))

(defn check-floor-release-generation
  "Owner reducer for Mode B durable `(leader-term, seq, release-generation)` floors (`Nexus F-1`, `Prism L2`, `BIP-050 §2.5`):
   - Missing floors allow bounded unpaid rebootstrap (`:mode-b-floors-missing-rebootstrap`).
   - `persisted-gen <= active-gen` preserves existing valid floors without spurious reseed,
     and explicitly ignores/refuses `--lkg-recovery` (`:lkg-recovery-ignored-not-rollback`) so stale ops flags
     never wipe valid floors on normal/upgrade boots (`Prism L2`).
   - Unflagged `persisted-gen > active-gen` hard-fails loudly (`:mode-b-floor-release-generation-mismatch`).
   - Flagged `persisted-gen > active-gen` requires `0600` + `fsync` marker hygiene and a verified
     validator `:chain-state-qc`, then resets floors once to `(- qc-epoch staleness)` and marks
     the recovery marker for atomic single-use deletion (`:mode-b-lkg-floor-reset`)."
  [persisted-floors active-generation {:keys [lkg-recovery? chain-state-qc
                                              max-checkpoint-staleness-epochs
                                              marker-mode marker-fsynced?]
                                       :or {lkg-recovery? false
                                            max-checkpoint-staleness-epochs 8}}]
  (let [active-gen (long active-generation)
        persisted-gen (when (map? persisted-floors) (:release-generation persisted-floors))]
    (cond
      (not (and (map? persisted-floors) (integer? persisted-gen)))
      {:ok? true
       :action :missing-floors
       :reseed-required? true
       :consume-marker? false
       :floors {:release-generation active-gen
                :floor-epoch 0
                :pointer-floor 0
                :known-head-floors {}}
       :effects [{:fx/type :fx/diagnose
                  :code :mode-b-floors-missing-rebootstrap
                  :generation active-gen
                  :last-error :floors-missing}]}

      (<= (long persisted-gen) active-gen)
      (let [p-gen (long persisted-gen)
            floors' (assoc persisted-floors :release-generation active-gen)
            fx (if (true? lkg-recovery?)
                 [{:fx/type :fx/diagnose
                   :code :lkg-recovery-ignored-not-rollback
                   :generation active-gen
                   :persisted-generation p-gen
                   :last-error :not-a-rollback}]
                 [])]
        {:ok? true
         :action :preserved
         :reseed-required? false
         :consume-marker? false
         :floors floors'
         :effects fx})

      (not (true? lkg-recovery?))
      (diagnose-fail :mode-b-floor-release-generation-mismatch
                     {:generation active-gen
                      :persisted-generation (long persisted-gen)
                      :last-error :release-generation-mismatch})

      (or (not= "0600" marker-mode)
          (not (true? marker-fsynced?)))
      (diagnose-fail :lkg-recovery-marker-unhygienic
                     {:generation active-gen
                      :persisted-generation (long persisted-gen)
                      :marker-mode marker-mode
                      :marker-fsynced? marker-fsynced?
                      :last-error :marker-unhygienic})

      (not (and (map? chain-state-qc)
                (true? (:verified? chain-state-qc))
                (integer? (:finalized-epoch chain-state-qc))
                (not (neg? (long (:finalized-epoch chain-state-qc))))))
      (diagnose-fail :mode-b-lkg-recovery-qc-missing
                     {:generation active-gen
                      :persisted-generation (long persisted-gen)
                      :last-error :qc-missing})

      :else
      (let [p-gen (long persisted-gen)
            qc-ep (long (:finalized-epoch chain-state-qc))
            staleness (long (max 0 (long (or max-checkpoint-staleness-epochs 8))))
            new-floor (max 0 (- qc-ep staleness))]
        {:ok? true
         :action :lkg-reset
         :reseed-required? true
         :consume-marker? true
         :marker-spec lkg-recovery-marker-spec
         :floors {:release-generation active-gen
                  :floor-epoch new-floor
                  :pointer-floor new-floor
                  :known-head-floors {}
                  :recovered-from-gen p-gen}
         :effects [{:fx/type :fx/diagnose
                    :code :mode-b-lkg-floor-reset
                    :generation active-gen
                    :persisted-generation p-gen
                    :recovered-floor-epoch new-floor}]}))))

(defn plan-mode-b-floor-reseed
  "Sliding-window unpaid cold-floor rebootstrap rate limiter (`BIP-050 §2.5`, `Prism F-2`, `Axiom L3`).
   Enforces `[:max-rebootstrap-per-peer-window <= 4, :rebootstrap-window-ms >= 60000ms]`,
   drops future timestamps, prunes expired entries across all peers, and bounds tracker cardinality."
  ([reseed-tracker peer-key now-ms active-generation]
   (plan-mode-b-floor-reseed reseed-tracker peer-key now-ms active-generation nil))
  ([reseed-tracker peer-key now-ms active-generation limits]
   (let [max-per-win (min (long (:max-rebootstrap-per-peer-window default-mode-b-floor-limits))
                          (max 1 (long (or (:max-rebootstrap-per-peer-window limits)
                                           (:max-rebootstrap-per-peer-window default-mode-b-floor-limits)))))
         win-ms (max (long (:rebootstrap-window-ms default-mode-b-floor-limits))
                     (long (or (:rebootstrap-window-ms limits)
                               (:rebootstrap-window-ms default-mode-b-floor-limits))))
         max-peers (min (long (:max-tracked-peers default-mode-b-floor-limits))
                        (max 1 (long (or (:max-tracked-peers limits)
                                         (:max-tracked-peers default-mode-b-floor-limits)))))
         now (long now-ms)
         cutoff (- now win-ms)
         keep-in-win (fn [ts-coll]
                       (vec (filter #(let [t (long %)] (and (>= t cutoff) (<= t now))) ts-coll)))
         cleaned (reduce-kv (fn [acc p ts-coll]
                              (let [kept (keep-in-win ts-coll)]
                                (if (seq kept) (assoc acc p kept) acc)))
                            {}
                            (or reseed-tracker {}))
         prior (get cleaned peer-key [])
         gen (long (or active-generation 1))]
     (if (< (count prior) max-per-win)
       (let [updated (assoc cleaned peer-key (conj prior now))
             bounded (if (> (count updated) max-peers)
                       (into {} (take-last max-peers (sort-by #(apply max 0 (val %)) updated)))
                       updated)]
         {:ok? true
          :tracker bounded
          :effects [{:fx/type :fx/diagnose
                     :code :mode-b-floor-reseed
                     :phase :accepted
                     :peer peer-key
                     :generation gen
                     :last-error nil}]})
       {:ok? false
        :error :mode-b-floor-reseed-rate-limited
        :tracker cleaned
        :effects [{:fx/type :fx/diagnose
                   :code :mode-b-floor-reseed-rate-limited
                   :phase :aborted
                   :peer peer-key
                   :generation gen
                   :last-error :rate-limited}]}))))

;; =============================================================================
;; 5. W2.1 Embedded Trust-Root Carrier, Boot Gate, Pre-Swap P-UPD-1, & App-Release Bind
;; =============================================================================

(def ^:private wire-marker-prefix
  (str "__BITECHO_TRUSTED_ROOT_" "ANCHORS_V1_HEX__:"))

(def ^:private wire-marker-suffix
  (str ":__END_BITECHO_TRUSTED_ROOT_" "ANCHORS_V1_HEX__"))

(def ^:private wire-marker-regex
  (re-pattern (str wire-marker-prefix "([0-9a-fA-F]+)" wire-marker-suffix)))

(defn encode-bundle-trusted-root-marker
  "Encodes a `:trusted-root-anchors` manifest map into an unambiguous ASCII hex wire marker
   preserved verbatim across JVM uberjars and ClojureScript `:advanced` Node/Browser bundles."
  [manifest]
  (let [hx (str/lower-case (fressian/bytes->hex (fressian/utf8->bytes (pr-str manifest))))]
    (str wire-marker-prefix hx wire-marker-suffix)))

(defn- decode-wire-hex-manifest
  [hex-str]
  (try
    (when (and (string? hex-str)
               (pos? (count hex-str))
               (even? (count hex-str))
               (re-matches #"^[0-9a-fA-F]+$" hex-str))
      (let [txt (fressian/bytes->utf8 (fressian/hex->bytes (str/lower-case hex-str)))
            parsed (edn/read-string txt)]
        (when (map? parsed) parsed)))
    (catch #?(:clj Exception :cljs :default) _ nil)))

(defn extract-bundle-trusted-root-manifest
  "Extracts the single embedded `:trusted-root-anchors` manifest from raw bundle text or bytes.
   Fails closed on missing (`0` matches), ambiguous (`> 1` matches), or corrupt wire markers."
  [payload]
  (let [txt (cond
              (string? payload) payload
              (fressian/bytes? payload) (try (fressian/bytes->utf8 payload)
                                             (catch #?(:clj Exception :cljs :default) _ nil))
              :else nil)]
    (if-not (string? txt)
      (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :cause :unreadable-bundle-payload})
      (let [matches (vec (re-seq wire-marker-regex txt))
            distinct-hexes (vec (distinct (map #(str/lower-case (second %)) matches)))]
        (cond
          (empty? matches)
          (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :cause :missing-trusted-root-carrier})

          (> (count distinct-hexes) 1)
          (diagnose-fail :pupd1-trust-root-mismatch
                         {:phase :pupd1
                          :cause :ambiguous-trusted-root-carrier
                          :match-count (count matches)
                          :distinct-count (count distinct-hexes)})

          :else
          (if-let [m (decode-wire-hex-manifest (first distinct-hexes))]
            {:ok? true :manifest m :effects []}
            (diagnose-fail :pupd1-trust-root-mismatch
                           {:phase :pupd1 :cause :corrupt-trusted-root-carrier})))))))

(def bundled-trusted-root-wire
  "Compile-time ASCII hex wire carrier generated from `resources/trusted-root-anchors.edn`."
  (rm/bundled-trusted-root-wire-literal))

(def bundled-trusted-root-manifest
  "Release-bundled `:trusted-root-anchors` manifest parsed identically at load time across JVM and CLJS."
  (:manifest (extract-bundle-trusted-root-manifest bundled-trusted-root-wire)))

(def bundled-trusted-root-digest
  "SHA-256 hex digest of `bundled-trusted-root-manifest`."
  (:manifest/sha256 bundled-trusted-root-manifest))

(defn verify-boot-trusted-root
  "W2.1 boot verifier for `:trusted-root-anchors` (`BIP-050 §2.3`, `Axiom seq 2681 M1`).
   Verifies `manifest` (or the decoded `bundled-trusted-root-wire` carrier when omitted)
   against `verify-trusted-root-manifest`, failing closed with counted `:trusted-root-manifest-unavailable`
   or `:untrusted-witness-committee` and safe `.lkg` retention metadata.
   `:config` and `:override` sources MUST supply an explicit `:expected-digest` or explicit
   `:allow-unpinned-override? true` (never silent in prod; emits counted warning diagnostic)."
  ([opts]
   (let [m (if (contains? opts :manifest)
             (:manifest opts)
             (:manifest (extract-bundle-trusted-root-manifest bundled-trusted-root-wire)))]
     (verify-boot-trusted-root m opts)))
  ([manifest {:keys [expected-digest active-generation commercial-operators
                     source has-lkg? allow-unpinned-override?]
              :or {source :bundled
                   allow-unpinned-override? false}}]
   (let [override-source? (contains? #{:config :override} source)
         explicit-exp (when (and (string? expected-digest) (not (str/blank? expected-digest)))
                        (str/lower-case (str/trim expected-digest)))
         lkg? (boolean has-lkg?)
         lkg-act (if lkg? :retain-lkg :fail-closed)]
     (if (and override-source?
              (nil? explicit-exp)
              (not (true? allow-unpinned-override?)))
       (-> (diagnose-fail :trusted-root-manifest-unavailable
                          {:phase :boot
                           :source source
                           :cause :unpinned-trusted-root-override-rejected
                           :lkg-available? lkg?
                           :lkg-recovery-action lkg-act})
           (assoc :source source
                  :lkg-available? lkg?
                  :lkg-recovery-action lkg-act))
       (let [exp (or explicit-exp
                     (when (contains? #{:bundled :disk :classpath} source)
                       bundled-trusted-root-digest))
             unpinned-ovr? (boolean (and override-source? (nil? explicit-exp) (true? allow-unpinned-override?)))
             res (verify-trusted-root-manifest
                  manifest
                  (cond-> {}
                    exp (assoc :expected-digest exp)
                    active-generation (assoc :active-generation active-generation)
                    commercial-operators (assoc :commercial-operators commercial-operators)))]
         (if (:ok? res)
           (cond-> (assoc res
                          :source source
                          :lkg-available? lkg?
                          :unpinned-override? unpinned-ovr?)
             unpinned-ovr?
             (update :effects (fnil conj [])
                     {:fx/type :fx/diagnose
                      :code :trusted-root-unpinned-override-active
                      :severity :warn
                      :phase :boot
                      :source source
                      :digest (:digest res)}))
           (-> res
               (assoc :source source
                      :lkg-available? lkg?
                      :lkg-recovery-action lkg-act)
               (update-in [:effects 0] merge
                          {:phase :boot
                           :source source
                           :lkg-available? lkg?
                           :lkg-recovery-action lkg-act}))))))))

(defn plan-pupd1-pre-swap-trust-root-check
  "Pre-swap P-UPD-1 verifier run inside the live process BEFORE replacing active binary/bundle/JAR on disk
   or reloading Browser (`W2.1`). Accepts an incoming manifest map OR raw bundle text/bytes containing the
   embedded carrier and preserves active artifact + `.lkg` on `:pupd1-trust-root-mismatch` or sunset."
  ([active-manifest incoming-manifest-or-carrier]
   (plan-pupd1-pre-swap-trust-root-check active-manifest incoming-manifest-or-carrier nil))
  ([active-manifest incoming-manifest-or-carrier opts]
   (let [cur-manifest (or active-manifest bundled-trusted-root-manifest)
         extracted (cond
                     (map? incoming-manifest-or-carrier)
                     {:ok? true :manifest incoming-manifest-or-carrier}

                     (or (string? incoming-manifest-or-carrier)
                         (fressian/bytes? incoming-manifest-or-carrier))
                     (extract-bundle-trusted-root-manifest incoming-manifest-or-carrier)

                     :else
                     (diagnose-fail :pupd1-trust-root-mismatch
                                    {:phase :pupd1
                                     :active-generation (:release-generation cur-manifest)
                                     :cause :missing-incoming-manifest}))]
     (if-not (:ok? extracted)
       (-> extracted
           (assoc :preserve-active? true
                  :preserve-lkg? true)
           (update-in [:effects 0] merge {:phase :pupd1 :preserve-active? true :preserve-lkg? true}))
       (let [res (verify-pupd1-trust-root-update cur-manifest (:manifest extracted) opts)]
         (if (:ok? res)
           (assoc res :preserve-lkg? true)
           (-> res
               (assoc :preserve-active? true
                      :preserve-lkg? true)
               (update-in [:effects 0] merge {:phase :pupd1 :preserve-active? true :preserve-lkg? true}))))))))

(defn- get-any-key
  [m & ks]
  (when (map? m)
    (some (fn [k] (when (contains? m k) (get m k))) ks)))

(defn verify-app-release-bound-trust-root
  "Binds Browser trust-root manifest digest and `:release-generation` to verified `app_release` CID (`W2.1`).
   Enforces consistency between `app-release` metadata (`:release-cid`, `:trusted-root-digest`,
   `:release-generation`) and `incoming-manifest`, failing closed with `:pupd1-trust-root-mismatch` (or
   `:trusted-root-manifest-unavailable` in `:boot` mode)."
  [active-manifest app-release incoming-manifest
   {:keys [expected-release-cid computed-release-cid commercial-operators
           elapsed-days-since-pin elapsed-epochs-since-pin mode require-bound?]
    :or {mode :pupd1}}]
  (let [cur-manifest (or active-manifest bundled-trusted-root-manifest)
        decl-cid (some-> (get-any-key app-release :release-cid "release_cid" "release-cid")
                         str str/trim str/lower-case)
        comp-cid (some-> computed-release-cid str str/trim str/lower-case)
        exp-cid (some-> expected-release-cid str str/trim str/lower-case)
        eff-rel-cid (or comp-cid decl-cid)
        decl-digest (some-> (get-any-key app-release :trusted-root-digest "trusted_root_digest" "trusted-root-digest")
                            str str/trim str/lower-case)
        decl-gen (get-any-key app-release :release-generation "release_generation" "release-generation")
        inc-manifest (or incoming-manifest
                         (get-any-key app-release
                                      :trusted-root-manifest "trusted_root_manifest" "trusted-root-manifest"
                                      :trusted-root-anchors "trusted_root_anchors" "trusted-root-anchors")
                         (when (= mode :boot) cur-manifest))
        err-code (if (= mode :boot) :trusted-root-manifest-unavailable :pupd1-trust-root-mismatch)]
    (cond
      (and (some? exp-cid) (not= exp-cid eff-rel-cid))
      (diagnose-fail err-code {:phase mode
                               :cause :app-release-cid-mismatch
                               :expected-release-cid exp-cid
                               :actual-release-cid eff-rel-cid})

      (and comp-cid decl-cid (not= comp-cid decl-cid))
      (diagnose-fail err-code {:phase mode
                               :cause :app-release-cid-mismatch
                               :expected-release-cid comp-cid
                               :actual-release-cid decl-cid})

      (and require-bound? (or (str/blank? decl-digest) (not (integer? decl-gen))))
      (diagnose-fail err-code {:phase mode :cause :missing-bound-trust-root-metadata})

      (and (some? decl-gen) (not (and (integer? decl-gen) (pos? (long decl-gen)))))
      (diagnose-fail err-code {:phase mode :cause :invalid-bound-release-generation})

      :else
      (let [base-res (if (= mode :boot)
                       (verify-boot-trusted-root
                        inc-manifest
                        {:expected-digest (or decl-digest bundled-trusted-root-digest)
                         :commercial-operators commercial-operators})
                       (plan-pupd1-pre-swap-trust-root-check
                        cur-manifest
                        inc-manifest
                        {:expected-digest decl-digest
                         :commercial-operators commercial-operators
                         :elapsed-days-since-pin elapsed-days-since-pin
                         :elapsed-epochs-since-pin elapsed-epochs-since-pin}))]
        (cond
          (not (:ok? base-res))
          base-res

          (and decl-digest (not= decl-digest (:digest base-res)))
          (diagnose-fail err-code {:phase mode
                                   :cause :bound-trust-root-digest-mismatch
                                   :expected-digest decl-digest
                                   :actual-digest (:digest base-res)})

          (and (some? decl-gen) (not= (long decl-gen) (long (:release-generation base-res))))
          (diagnose-fail err-code {:phase mode
                                   :cause :bound-release-generation-mismatch
                                   :expected-generation (long decl-gen)
                                   :actual-generation (long (:release-generation base-res))})

          :else
          (assoc base-res
                 :app-release-cid eff-rel-cid
                 :trusted-root-digest (:digest base-res)))))))

(defn plan-non-crash-loop-lkg-fallback
  "Non-crash-loop guard for automatic `.lkg` fallback (`Prism seq 51 L2`, `W2.3`).
   When an upgrade increased persisted `:mode-b-floors :release-generation` above `.lkg`
   `lkg-generation`, automatic `.lkg` fallback without validated `--lkg-recovery`
   MUST NOT loop restarting `.lkg` (which would hit `:mode-b-floor-release-generation-mismatch`
   forever). Returns `{:ok? false :halt-crash-loop? true :quarantine-lkg? true :recovery-required? true}`."
  [persisted-floors lkg-generation opts]
  (let [lkg-gen (long (or lkg-generation 0))
        res (check-floor-release-generation persisted-floors lkg-gen opts)]
    (if (:ok? res)
      res
      (let [p-gen (when (map? persisted-floors) (:release-generation persisted-floors))]
        (if (= :mode-b-floor-release-generation-mismatch (:error res))
          {:ok? false
           :error :mode-b-floor-release-generation-mismatch
           :halt-crash-loop? true
           :quarantine-lkg? true
           :recovery-required? true
           :persisted-generation p-gen
           :lkg-generation lkg-gen
           :effects [{:fx/type :fx/diagnose
                      :code :mode-b-lkg-rollback-blocked
                      :phase :pupd1
                      :generation lkg-gen
                      :persisted-generation p-gen
                      :last-error :mode-b-floor-release-generation-mismatch}]}
          (assoc res :halt-crash-loop? true :recovery-required? true))))))

;; =============================================================================
;; Light Updater, Mesh Chunk Assembly & Control-Plane Router
;; (Extracted from `bitecho.deploy.core` in BIP-060 Wave 1B)
;; =============================================================================

(def ^:private bytes? fressian/bytes?)
(defn long0 "Coerces `x` to long with default 0." [x] (long (or x 0)))
(defn non-blank-str? "Returns true iff `s` is a non-blank string." [s] (and (string? s) (not (str/blank? s))))

(defn normalize-hex
  "Trims and lowercases a non-blank hex string, or returns nil."
  [s]
  (when (non-blank-str? s)
    (str/lower-case (str/trim s))))

(def ^:private valid-cid-64? chunk-const/cid64?)
(def ^:private manifest-cid-keys chunk-const/manifest-cid-keys)

(defn sha256-hex
  "Computes lowercase 64-char SHA-256 hex digest over bytes, UTF-8 string, or canonical Fressian EDN."
  [x]
  (let [bs (cond
             (bytes? x) x
             (string? x) (fressian/utf8->bytes x)
             :else (fressian/encode-canonical x))]
    (str/lower-case (basalt/bytes->hex (crypto/sha256 bs)))))

(defn- norm-cid-val [v] (or (normalize-hex v) (str v)))

(def ^:private extract-manifest-cids chunk-const/extract-manifest-cids)

(defn- manifest-cids-consistent?
  "G-E (`E1` / `Nexus 2745`): Ensures top-level `:*manifest-cid` values match signed `:artifacts`."
  [m]
  (let [arts (:artifacts m)]
    (or (not (map? arts))
        (every? (fn [[k v]] (let [a (get arts k)] (or (nil? a) (= v (norm-cid-val a)))))
                (extract-manifest-cids m)))))

(defn- sorted-map-keys-in [m ks]
  (reduce (fn [acc k] (if-let [v (get m k)] (assoc acc k (into (sorted-map) v)) acc)) {} ks))

(defn canonical-config-pointer-map
  "Normalizes a per-network config pointer manifest map (excluding `:signature`) for deterministic signing.
   G-E (`E1`): Role manifest CIDs (`:light-node-manifest-cid`, etc.) are folded into signed `:artifacts`."
  [pointer-map]
  (let [tm (extract-manifest-cids pointer-map)
        arts (when (or (:artifacts pointer-map) (seq tm))
               (into (sorted-map) (merge tm (:artifacts pointer-map))))]
    (cond-> (merge {:network (str (or (:network pointer-map) "devnet"))
                    :seq (long (or (:seq pointer-map) 1))
                    :activate-at-epoch (long0 (:activate-at-epoch pointer-map))
                    :code-target-cid (str (or (:code-target-cid pointer-map) ""))
                    :domains (into (sorted-map) (or (:domains pointer-map) {}))
                    :policy-theta (into (sorted-map) (or (:policy-theta pointer-map) {}))
                    :author-pubkey (or (normalize-hex (:author-pubkey pointer-map)) "")}
                   (sorted-map-keys-in pointer-map [:node-runtimes :host-target]))
      arts (assoc :artifacts arts)
      (:system-merkle-root pointer-map) (assoc :system-merkle-root (or (normalize-hex (:system-merkle-root pointer-map)) "")))))

(defn canonical-config-pointer-signing-payload
  "Domain-separated canonical payload for signing a config pointer."
  [pointer-map]
  ["bitecho-config-pointer-v1" (canonical-config-pointer-map pointer-map)])

(def ^:private sign-extra-keys
  [:target-version :light-node-cid :full-node-cid :jvm-jar-cid :browser-cid :artifact-size-bytes])

(defn sign-config-pointer
  "Signs a config pointer manifest map with `authority-privkey`."
  [authority-privkey pointer-map]
  (let [canon (canonical-config-pointer-map pointer-map)
        sig (crypto/sign-canonical authority-privkey (canonical-config-pointer-signing-payload canon))
        sig-hex (str/lower-case (if (string? sig) sig (basalt/bytes->hex sig)))]
    (merge (select-keys (:artifacts canon) manifest-cid-keys)
           (into {} (filter (comp some? val)) (select-keys pointer-map sign-extra-keys))
           (assoc canon :config-hash (sha256-hex canon) :signature sig-hex))))

(def ^:private min-safe-long #?(:clj Long/MIN_VALUE :cljs -9007199254740991))
(def ^:private max-safe-long #?(:clj Long/MAX_VALUE :cljs 9007199254740991))

(defn valid-long?
  "Returns true iff `x` is an integer within cross-runtime safe long bounds."
  [x]
  (and (integer? x)
       (<= min-safe-long x max-safe-long)))

(defn- valid-int-or-nil?
  [x]
  (or (nil? x) (valid-long? x)))

(defn safe-long
  "Coerces `x` to long if `valid-long?`, else returns `(long default)`."
  [x default]
  (if (valid-long? x) (long x) (long default)))

(defn- url-path-only
  "Extracts only the case-sensitive URL path component (stripping scheme/authority, protocol-relative
   `//host` authority, query `?.*`, and fragment `#.*`) so hosts, queries, or fragments like
   `//canary/active.edn`, `?next=/canary`, or `#/canary/` cannot spoof channel selection."
  [url]
  (-> (str (or url ""))
      (str/replace #"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//[^/?#]*" "")
      (str/replace #"[?#].*$" "")))

(def ^:const default-max-config-seq-floor-jump
  "Default maximum single-CRL monotonic `:min-config-seq` floor jump above
   `(max active-config-seq last-applied-seq min-config-seq-floor)` (H2 brick guard)."
  1000000)

(defn- normalize-deploy-channel
  [ch]
  (let [k (cond
            (keyword? ch) ch
            (non-blank-str? ch) (keyword (str/lower-case (str/trim ch)))
            :else nil)]
    (when (contains? #{:canary :active :root} k) k)))

(defn deploy-channel-for-state
  "Infers deploy channel (`:canary` vs `:active`) from explicit `:deploy-channel` or exact case-sensitive
   `:pointer-url` path segment (`canary` or `canary.edn`)."
  [state]
  (let [explicit (normalize-deploy-channel (or (:deploy-channel state)
                                               (get-in state [:config :deploy-channel])))
        path (url-path-only (:pointer-url state))]
    (cond
      explicit explicit
      (boolean (re-find #"/canary(?:\.edn)?(?:/|$)" path)) :canary
      :else :active)))

(defn required-deploy-threshold
  "Returns required distinct deploy-authority signer threshold:
   - `:canary` -> `:canary-quorum-threshold` (default 1, `1-of-N`, still subject to strict CRL + monotonic floor)
   - `:active` / `:root` -> `:active-quorum-threshold` (default 2, `2-of-3`, enforced unconditionally)."
  ([state]
   (required-deploy-threshold state nil))
  ([state _cur-ep]
   (if (= :canary (deploy-channel-for-state state))
     (max 1 (safe-long (:canary-quorum-threshold state) 1))
     (max 2 (safe-long (:active-quorum-threshold state) 2)))))

(defn canonical-crl-signing-payload
  "Canonical signing tuple for a deploy-authority CRL + monotonic floor update."
  [crl]
  ["bitecho-deploy-crl-v1"
   (safe-long (:crl-seq crl) 0)
   (normalize-hex (:author-pubkey crl))
   (vec (sort (keep normalize-hex (or (:revoked crl) #{}))))
   (safe-long (:min-config-seq crl) 0)
   (safe-long (:effective-epoch crl) 0)])

(def ^:private pqc-deploy-algs
  #{:mldsa65 :multisig-mldsa65 :hybrid-ed25519-mldsa65})

(def ^:private single-signer-pqc-algs
  #{:mldsa65 :hybrid-ed25519-mldsa65})

(defn- multisig-proof-shape?
  [pf]
  (and (map? pf)
       (or (= :multisig-mldsa65 (:signer-alg pf))
           (contains? pf :multisig-descriptor)
           (contains? pf :member-proofs))))

(defn verify-deploy-proof-or-sig
  "Verifies a deploy pointer or CRL against `trusted` and `revoked` sets, unconditionally enforcing PQC (`0x03`/`0x04`):
   - Strict CRL: rejects revoked `author` AND any revoked member inside a `0x04` `:multisig-mldsa65`
     proof or `k-of-n` `:principal-proofs` map.
   - Channel threshold (`required-thresh`):
     - `0x04` `:multisig-mldsa65` `:principal-proof` satisfies `threshold >= required-thresh` iff
       no signing member in `(:member-proofs proof)` is in `revoked`.
     - `:principal-proofs` map `{signer-id -> proof}` satisfies iff `>= required-thresh` distinct
       trusted, non-revoked PQC signers verify cleanly (rejecting any nested multisig shape).
     - Single `0x03` `:mldsa65` `:principal-proof` satisfies iff `required-thresh <= 1`.
     - Classical Ed25519 `:signature` without a valid PQC proof is unconditionally rejected."
  [trusted revoked author payload-bytes {:keys [principal-proof principal-proofs]}
   {:keys [required-thresh]}]
  (let [dsa-prov (pqc/default-mldsa65-provider)]
    (cond
      (empty? trusted)
      {:ok? false :error :no-trusted-deploy-authorities}

      (and author (contains? revoked author))
      {:ok? false :error :revoked-deploy-authority}

      (map? principal-proofs)
      (let [revoked-present? (some (fn [[k _]] (contains? revoked (normalize-hex k))) principal-proofs)
            nested-multisig? (some (fn [[_ pf]] (multisig-proof-shape? pf)) principal-proofs)
            ver (principal/verify-threshold
                 trusted payload-bytes principal-proofs required-thresh
                 {:revoked-ids revoked
                  :legacy-verify-fn
                  (fn [npk pf]
                    (when (and (map? pf) (not (multisig-proof-shape? pf)))
                      (let [v (principal/verify-principal-proof
                               npk payload-bytes pf dsa-prov
                               {:context :pointer :allow-v0? false})]
                        (and (true? (:ok? v))
                             (not= :multisig-mldsa65 (:signer-alg v))
                             (contains? single-signer-pqc-algs (:signer-alg v))))))})]
        (cond
          revoked-present? {:ok? false :error :revoked-deploy-authority}
          nested-multisig? {:ok? false :error :nested-multisig-not-allowed}
          (not (:ok? ver)) {:ok? false :error :insufficient-deploy-quorum}
          :else {:ok? true :signers (:verified-signers ver)}))

      (map? principal-proof)
      (let [raw-ms-thresh (get-in principal-proof [:multisig-descriptor :threshold])]
        (cond
          (not (valid-int-or-nil? raw-ms-thresh))
          {:ok? false :error :malformed-config-pointer}

          (not (and author (contains? trusted author)))
          {:ok? false :error :unauthorized-config-authority}

          :else
          (let [member-proofs (when (multisig-proof-shape? principal-proof)
                                (:member-proofs principal-proof))
                revoked-member? (boolean (and (sequential? member-proofs)
                                              (some #(and (map? %)
                                                          (contains? revoked (normalize-hex (:principal-id %))))
                                                    member-proofs)))]
            (if revoked-member?
              {:ok? false :error :revoked-deploy-authority}
              (let [ver (principal/verify-principal-proof
                         author payload-bytes principal-proof dsa-prov
                         {:context :pointer :allow-v0? false})
                    alg (:signer-alg ver)
                    ms-thresh (safe-long raw-ms-thresh 1)
                    effective-thresh (if (= :multisig-mldsa65 alg) ms-thresh 1)]
                (cond
                  (not (true? (:ok? ver)))
                  {:ok? false :error :invalid-config-pointer-signature}

                  (not (contains? pqc-deploy-algs alg))
                  {:ok? false :error :invalid-config-pointer-signature}

                  (< effective-thresh required-thresh)
                  {:ok? false :error :insufficient-deploy-quorum}

                  :else
                  {:ok? true :signers [author]}))))))

      :else
      (if (not (and author (contains? trusted author)))
        {:ok? false :error :unauthorized-config-authority}
        {:ok? false :error :invalid-config-pointer-signature}))))

(defn- safe-seq-or-set
  [x]
  (when (or (set? x) (sequential? x)) x))

(defn effective-revoked-authorities
  "Returns the merged set of normalized revoked deploy authority hex keys from `state`."
  [state]
  (into #{} (keep normalize-hex
                  (mapcat safe-seq-or-set
                          [(:revoked-deploy-authorities state)
                           (get-in state [:config :revoked-deploy-authorities])]))))

(defn- effective-min-config-seq-floor
  [state]
  (apply max (map #(safe-long % 0) [(:min-config-seq-floor state) (get-in state [:config :min-config-seq-floor])])))

(defn- uniform-sortable-map-or-nil?
  [m]
  (or (nil? m)
      (and (map? m)
           (or (empty? m)
               (every? keyword? (keys m))
               (every? string? (keys m))))))

(defn- valid-config-pointer-shape?
  [m]
  (and (map? m)
       (every? #(valid-int-or-nil? (get m %)) [:seq :activate-at-epoch])
       (every? #(uniform-sortable-map-or-nil? (get m %))
               [:domains :policy-theta :node-runtimes :artifacts :host-target])
       (or (nil? (:artifacts m))
           (empty? (extract-manifest-cids m))
           (every? keyword? (keys (:artifacts m))))))

(defn verify-config-pointer
  "Verifies authority membership, strict CRL, monotonic `:min-config-seq-floor`, channel-aware
   `k-of-n` quorum (`active` `2-of-3`, `canary` `1-of-N`), and ML-DSA-65 / `0x04` `:principal-proof`
   (or Ed25519 signature during dual-anchor grace) on `pointer-map`.
   BIP-021 §2.6.2: fails CLOSED when `:trusted-deploy-authorities` is empty.
   Optional `opts` supports `:check-seq?` (default true); monotonic `:min-config-seq-floor` is
   ALWAYS enforced even when `:check-seq?` is false."
  ([state pointer-map]
   (verify-config-pointer state pointer-map nil))
  ([state pointer-map opts]
   (cond
     (not (valid-config-pointer-shape? pointer-map))
     {:ok? false :error :malformed-config-pointer}

     (not (manifest-cids-consistent? pointer-map))
     {:ok? false :error :manifest-cid-mismatch}

     :else
     (let [canon (canonical-config-pointer-map pointer-map)
           author (:author-pubkey canon)
           trusted (set (keep normalize-hex (or (:trusted-deploy-authorities state)
                                                (get-in state [:config :trusted-deploy-authorities])
                                                [])))
           revoked (effective-revoked-authorities state)
           check-seq? (not (false? (:check-seq? opts)))
           cur-seq (safe-long (:active-config-seq state) 0)
           floor-seq (effective-min-config-seq-floor state)
           ptr-seq (safe-long (:seq canon) 0)
           seq-ok? (or (not check-seq?) (> ptr-seq cur-seq))
           floor-ok? (>= ptr-seq floor-seq)
           req-thresh (required-deploy-threshold state)
           payload-obj (canonical-config-pointer-signing-payload canon)
           payload-bytes (crypto/canonical-signing-bytes payload-obj)
           auth-res (verify-deploy-proof-or-sig
                     trusted revoked author payload-bytes
                     {:principal-proof (:principal-proof pointer-map)
                      :principal-proofs (:principal-proofs pointer-map)}
                     {:required-thresh req-thresh})]
       (cond
         (not (:ok? auth-res))
         auth-res

         (not floor-ok?)
         {:ok? false :error :below-config-seq-floor :floor floor-seq :actual ptr-seq}

         (not seq-ok?)
         {:ok? false :error :stale-config-pointer-seq}

         :else
         {:ok? true
          :signers (:signers auth-res)
          :pointer (cond-> (assoc canon
                                  :config-hash (or (:config-hash pointer-map) (sha256-hex canon)))
                     (:signature pointer-map) (assoc :signature (normalize-hex (:signature pointer-map)))
                     (:principal-proof pointer-map) (assoc :principal-proof (:principal-proof pointer-map))
                     (:principal-proofs pointer-map) (assoc :principal-proofs (:principal-proofs pointer-map)))})))))

(defn- valid-crl-shape?
  [crl]
  (and (map? crl)
       (valid-long? (:crl-seq crl))
       (every? #(valid-int-or-nil? (get crl %)) [:min-config-seq :effective-epoch])
       (or (nil? (:revoked crl)) (set? (:revoked crl)) (sequential? (:revoked crl)))))

(defn apply-deploy-authority-crl
  "Pure fail-closed reducer applying a signed deploy-authority CRL & monotonic `:min-config-seq` floor.
   - Fails closed with `:malformed-crl` on non-long / out-of-range `:crl-seq`/`:min-config-seq`/`:effective-epoch`
     or non-set/sequential `:revoked`.
   - Fails closed with `:crl-not-yet-effective` when `:effective-epoch` exceeds known current epoch.
   - Requires monotonic `:crl-seq` (`> (:crl-seq state 0)`).
   - Verifies CRL signature/proof against non-revoked `:trusted-deploy-authorities` using PQC-only active quorum (>= 2).
   - Irreversibly unions `:revoked` into `:revoked-deploy-authorities` and monotonically ratchets
     `:min-config-seq-floor` upward (`max`)."
  ([state crl]
   (apply-deploy-authority-crl state crl nil))
  ([state crl opts]
   (if-not (valid-crl-shape? crl)
     {:ok? false :error :malformed-crl}
     (let [cur-crl-seq (safe-long (:crl-seq state) 0)
           next-crl-seq (long (:crl-seq crl))
           eff-ep (:effective-epoch crl)
           cur-ep (or (:current-epoch opts) (:current-epoch state) (:epoch state))
           trusted (set (keep normalize-hex (or (:trusted-deploy-authorities state)
                                                (get-in state [:config :trusted-deploy-authorities])
                                                [])))
           revoked (effective-revoked-authorities state)
           author (normalize-hex (:author-pubkey crl))
           req-thresh (max 2 (required-deploy-threshold (assoc state :deploy-channel :active)))
           payload-obj (canonical-crl-signing-payload crl)
           payload-bytes (crypto/canonical-signing-bytes payload-obj)
           auth-res (verify-deploy-proof-or-sig
                     trusted revoked author payload-bytes
                     {:principal-proof (:principal-proof crl)
                      :principal-proofs (:principal-proofs crl)}
                     {:required-thresh req-thresh})]
       (cond
         (<= next-crl-seq cur-crl-seq)
         {:ok? false :error :stale-crl-seq}

         (and (valid-long? eff-ep) (pos? (long eff-ep)) (not (and (valid-long? cur-ep) (pos? (long cur-ep)))))
         {:ok? false :error :missing-current-epoch :effective-epoch (long eff-ep)}

         (and (valid-long? eff-ep) (valid-long? cur-ep) (> (long eff-ep) (long cur-ep)))
         {:ok? false :error :crl-not-yet-effective :effective-epoch (long eff-ep) :current-epoch (long cur-ep)}

         (not (:ok? auth-res))
         auth-res

         :else
         (let [new-revoked (into revoked (keep normalize-hex (or (:revoked crl) #{})))
               remaining-trusted (remove #(contains? new-revoked %) trusted)
               raw-algs (merge (when (map? (get-in state [:config :trusted-deploy-authority-algs]))
                                 (get-in state [:config :trusted-deploy-authority-algs]))
                               (when (map? (:trusted-deploy-authority-algs state))
                                 (:trusted-deploy-authority-algs state)))
               auth-algs (into {} (keep (fn [[k v]]
                                          (when-let [nk (normalize-hex k)]
                                            [nk (if (keyword? v) v (when (string? v) (keyword (str/lower-case (str/trim v)))))])))
                               raw-algs)
               ms-desc (when (and (map? (:principal-proof crl))
                                  (= :multisig-mldsa65 (:signer-alg (:principal-proof crl))))
                         (:multisig-descriptor (:principal-proof crl)))
               verified-ms-members (when (and (some? ms-desc)
                                              (sequential? (:member-proofs (:principal-proof crl))))
                                     (into #{}
                                           (keep #(when (map? %) (normalize-hex (:principal-id %))))
                                           (:member-proofs (:principal-proof crl))))
               verified-pqc (into #{}
                                  (keep normalize-hex)
                                  (concat (safe-seq-or-set (:verified-pqc-deploy-authorities state))
                                          (safe-seq-or-set (:signers auth-res))
                                          verified-ms-members))
               declared-pqc (into #{} (keep (fn [[k alg]] (when (contains? pqc-deploy-algs alg) k))) auth-algs)
               known-pqc (into verified-pqc declared-pqc)
               surviving-pqc-trusted (filter (fn [id]
                                               (and (contains? known-pqc id)
                                                    (not= :ed25519 (get auth-algs id))))
                                             remaining-trusted)
               ms-members (when (map? ms-desc) (:members ms-desc))
               ms-thresh (when (map? ms-desc) (safe-long (:threshold ms-desc) 1))
               surviving-ms-members (when (sequential? ms-members)
                                      (count (filter (fn [m]
                                                       (let [mid (normalize-hex (if (map? m) (:principal-id m) m))]
                                                         (and mid
                                                              (not (contains? new-revoked mid))
                                                              (contains? known-pqc mid)
                                                              (not= :ed25519 (get auth-algs mid)))))
                                                     ms-members)))
               has-surviving-0x04? (boolean
                                    (and (some? ms-desc)
                                         (some? author)
                                         (contains? (set remaining-trusted) author)
                                         (some? surviving-ms-members)
                                         (some? ms-thresh)
                                         (>= surviving-ms-members ms-thresh)))
               bricks-quorum? (or (empty? remaining-trusted)
                                  (and (some? surviving-ms-members)
                                       (some? ms-thresh)
                                       (< surviving-ms-members ms-thresh))
                                  (and (not has-surviving-0x04?)
                                       (< (count surviving-pqc-trusted) req-thresh)))
               cur-floor (effective-min-config-seq-floor state)
               req-floor (safe-long (:min-config-seq crl) 0)
               base-seq (max 0
                             (safe-long (:active-config-seq state) 0)
                             (safe-long (:last-applied-seq state) 0)
                             cur-floor)
               raw-max-jump (or (:max-config-seq-floor-jump state)
                                (get-in state [:config :max-config-seq-floor-jump]))
               max-jump (if (and (valid-long? raw-max-jump) (pos? (long raw-max-jump)))
                          (long raw-max-jump)
                          default-max-config-seq-floor-jump)
               exceeds-floor-cap? (and (valid-long? (:min-config-seq crl))
                                       (> req-floor base-seq)
                                       (> (- req-floor base-seq) max-jump))
               next-floor (max cur-floor req-floor)]
           (cond
             bricks-quorum?
             {:ok? false :error :crl-would-brick-quorum}

             exceeds-floor-cap?
             {:ok? false
              :error :crl-floor-jump-exceeds-cap
              :base-seq base-seq
              :requested-floor req-floor
              :max-jump max-jump}

             :else
             {:ok? true
              :state (assoc state
                            :crl-seq next-crl-seq
                            :revoked-deploy-authorities new-revoked
                            :verified-pqc-deploy-authorities verified-pqc
                            :min-config-seq-floor next-floor)})))))))

(defn extract-persisted-updater-policy
  "Pure Sans-IO projection of irreversible updater CRL/floor state for atomic persistence across restarts."
  [state]
  {:schema "bitecho.updater-policy/v1"
   :crl-seq (safe-long (:crl-seq state) 0)
   :min-config-seq-floor (effective-min-config-seq-floor state)
   :revoked-deploy-authorities (vec (sort (effective-revoked-authorities state)))})

(defn parse-persisted-updater-policy
  "Pure fail-closed parser for persisted `updater-policy.edn` maps.
   Validates `:schema` (`\"bitecho.updater-policy/v1\"` when present), salvages valid fields when
   another field is partially corrupted (recording `:corrupt-fields`), and returns nil when non-map,
   wrong schema, or zero valid fields exist."
  [m]
  (when (and (map? m)
             (or (not (contains? m :schema))
                 (= "bitecho.updater-policy/v1" (:schema m))))
    (let [has-crl-seq? (contains? m :crl-seq)
          valid-crl-seq? (and has-crl-seq? (valid-long? (:crl-seq m)))
          has-floor? (contains? m :min-config-seq-floor)
          valid-floor? (and has-floor? (valid-long? (:min-config-seq-floor m)))
          has-revoked? (contains? m :revoked-deploy-authorities)
          valid-revoked? (and has-revoked?
                              (or (set? (:revoked-deploy-authorities m))
                                  (sequential? (:revoked-deploy-authorities m))))
          corrupt (cond-> []
                    (and has-crl-seq? (some? (:crl-seq m)) (not valid-crl-seq?)) (conj :crl-seq)
                    (and has-floor? (some? (:min-config-seq-floor m)) (not valid-floor?)) (conj :min-config-seq-floor)
                    (and has-revoked? (some? (:revoked-deploy-authorities m)) (not valid-revoked?)) (conj :revoked-deploy-authorities))
          any-valid? (or valid-crl-seq? valid-floor? valid-revoked?)]
      (when (or any-valid? (empty? corrupt))
        (cond-> {:crl-seq (if valid-crl-seq? (max 0 (long (:crl-seq m))) 0)
                 :min-config-seq-floor (if valid-floor? (max 0 (long (:min-config-seq-floor m))) 0)
                 :revoked-deploy-authorities (if valid-revoked?
                                               (into #{} (keep normalize-hex (:revoked-deploy-authorities m)))
                                               #{})}
          (seq corrupt) (assoc :corrupt-fields corrupt))))))

(defn route-control-plane-envelope
  "Pure control-plane transport router (`P-DEPLOY-7`, `Rule 5`):
   Mirrors a control-plane `envelope` across all available independent `transports`
   (e.g. `[{:id :validator-udp :available? true :send-ok? ...} {:id :https-relay :available? true :send-ok? ...}]`).
   - If at least one transport succeeds, `:delivered?` is `true`.
   - If ALL tried transports fail, increments `[:diagnostics :control-plane-transports-exhausted]`
     and emits a counted `:diagnose` naming `:peer` and `:transports-tried`."
  [state envelope transports]
  (let [avail (filterv #(not= false (:available? %)) transports)
        tried-ids (mapv :id avail)
        succeeded-ids (mapv :id (filter #(true? (:send-ok? %)) avail))
        delivered? (boolean (seq succeeded-ids))
        peer (or (:peer envelope)
                 (:callee envelope)
                 (:recipient envelope)
                 (:target envelope)
                 "broadcast")]
    (if delivered?
      {:delivered? true
       :transports-tried tried-ids
       :succeeded-transports succeeded-ids
       :state (update-in state [:diagnostics :control-plane-mirrored-deliveries] (fnil inc 0))
       :effects (mapv (fn [tid]
                        {:fx/type :fx/send :op :send-transport
                         :transport tid
                         :envelope envelope})
                      tried-ids)}
      (let [diag {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :control-plane-transports-exhausted
                  :peer peer
                  :envelope-type (or (:bitecho/type envelope) (:type envelope))
                  :transports-tried tried-ids}
            st' (update-in state [:diagnostics :control-plane-transports-exhausted] (fnil inc 0))]
        {:delivered? false
         :transports-tried tried-ids
         :succeeded-transports []
         :state st'
         :effects [diag]}))))

(defn- parse-semver-tuple
  [v]
  (let [clean (str/replace (str/trim (str (or v "0.0.0"))) #"^v" "")
        parts (str/split clean #"\.")
        parse-num (fn [s]
                    (let [digits (re-find #"^\d+" (str (or s "0")))]
                      (if digits
                        #?(:clj (Long/parseLong digits) :cljs (js/parseInt digits 10))
                        0)))]
    [(parse-num (nth parts 0 "0"))
     (parse-num (nth parts 1 "0"))
     (parse-num (nth parts 2 "0"))]))

(defn compare-semver
  "Compares two semantic version strings (e.g. `\"0.23.15\"` vs `\"0.23.16\"`).
   Returns -1, 0, or 1."
  [v1 v2]
  (compare (parse-semver-tuple v1) (parse-semver-tuple v2)))

(def ^:private role-target-cid-keys
  {:light-node :light-node-cid :full-node :full-node-cid
   :jvm-jar :jvm-jar-cid :browser :browser-cid})

(defn resolve-bundle-target-cid
  "Selects the role-specific artifact CID (`:light-node-cid`, `:full-node-cid`, `:jvm-jar-cid`,
   `:browser-cid`) from a signed pointer map, falling back to `:code-target-cid` and `:target-cid`."
  [pointer-map artifact-role]
  (when (map? pointer-map)
    (let [rk (get role-target-cid-keys (keyword (or artifact-role :light-node)) :code-target-cid)]
      (some #(normalize-hex (get pointer-map %)) [rk :code-target-cid :target-cid]))))

(defn resolve-bundle-manifest-cid
  "Selects the optional role-specific BIP-017a chunk manifest CID (`:light-node-manifest-cid`,
   `:full-node-manifest-cid`, `:jvm-jar-manifest-cid`, `:browser-manifest-cid`) from a signed
   pointer map, falling back to `:chunk-manifest-cid` / `:manifest-cid`.
   Returns a normalized 64-hex string or `nil`; never overrides the signed final `:target-cid`."
  [pointer-map artifact-role]
  (chunk-const/resolve-role-manifest-cid pointer-map artifact-role))

(def default-update-relay-origins
  "Default ordered multi-relay origins for BIP-022 Stage D.1 HTTP fallback failover."
  ["https://bitecho.org"
   "https://ns1.bitecho.org"
   "https://ns2.bitecho.org"
   "https://ns3.bitecho.org"])

(defn normalize-etag-cid
  "Normalizes an HTTP ETag (quoted `\"<cid>\"`, weak `W/\"<cid>\"`, or unquoted `<cid>`)
   to a lowercase trimmed string so cross-relay `Range` failover (`ns1 -> ns2`) never
   false-rejects identical content-addressed chunks."
  [etag]
  (when (non-blank-str? etag)
    (let [clean (-> etag str/trim (str/replace #"(?i)^W/\s*" "") (str/replace #"^\"(.*)\"$" "$1") str/trim str/lower-case)]
      (when-not (str/blank? clean) clean))))

(defn parse-content-range
  "Parses an HTTP `Content-Range: bytes S-E/T` header into `{:start S :end E :total-bytes T}`.
   Returns nil when malformed or out of bounds."
  [header-val]
  (when (non-blank-str? header-val)
    (when-let [[_ & nums] (re-matches #"(?i)\s*bytes\s+(\d+)-(\d+)/(\d+)\s*" (str/trim header-val))]
      (let [[s e t] (mapv #(#?(:clj Long/parseLong :cljs js/parseInt) % #?@(:cljs [10])) nums)]
        (when (and (>= s 0) (>= e s) (> t 0) (< e t))
          {:start s :end e :total-bytes t})))))

(defn- extract-url-origin
  [raw-url]
  (let [s (str/trim (str (or raw-url "")))]
    (when-not (str/blank? s)
      (when-let [[_ origin] (re-find #"^(https?://[^/]+)" s)]
        (str/replace origin #"/+$" "")))))

(defn build-blob-fetch-url
  "Derives the HTTPS `/artifact/v1/blob/<cid>` fetch URL from a pointer URL and verified CID."
  [pointer-url cid]
  (let [norm-cid (normalize-hex cid)
        raw-url (str/trim (str (or pointer-url "")))]
    (when (and norm-cid (not (str/blank? raw-url)))
      (let [origin (or (extract-url-origin raw-url) "https://bitecho.org")]
        (str origin "/artifact/v1/blob/" norm-cid)))))

(defn build-blob-fetch-urls
  "Derives a deduplicated ordered vector of `/artifact/v1/blob/<cid>` URLs starting
   with the `pointer-url` origin followed by `relay-origins` (`ns1..ns3`)."
  [pointer-url relay-origins cid]
  (let [norm-cid (normalize-hex cid)]
    (if-not norm-cid
      []
      (let [ptr-origin (extract-url-origin pointer-url)
            relays (if (some? relay-origins) relay-origins default-update-relay-origins)
            raw-origins (cond-> []
                          ptr-origin (conj ptr-origin)
                          true (into (keep extract-url-origin relays)))
            deduped (reduce (fn [acc o]
                              (if (some #(= % o) acc) acc (conj acc o)))
                            []
                            raw-origins)
            final-origins (if (seq deduped) deduped ["https://bitecho.org"])]
        (mapv #(str % "/artifact/v1/blob/" norm-cid) final-origins)))))

(def default-mesh-chunk-size-bytes
  "BIP-017a / BIP-021 §2.6.2 chunk size (192 KiB), strictly <= WebRTC SCTP 256 KiB cap."
  196608)

(def default-mesh-probe-timeout-ms
  "Initial probe / TTFB timeout (ms) for mesh-first auto-updater (BIP-021 §2.6.2)."
  3000)

(def default-mesh-chunk-timeout-ms
  "Per-chunk stall timeout (ms) for mesh-first auto-updater (BIP-021 §2.6.2)."
  5000)

(defn compute-mesh-fetch-ceiling-ms
  "Size-scaled total mesh fetch ceiling (BIP-021 §2.6.2, tuned for DTLS-in-CONNECT):
   `clamp(30000, 120000, 10000 + ceil(size_MiB) * 10000)`."
  [size-bytes]
  (let [bytes-val (max 0 (long0 size-bytes))
        mib-ceil (if (zero? bytes-val)
                   1
                   (long (quot (+ bytes-val 1048575) 1048576)))
        raw (+ 10000 (* mib-ceil 10000))]
    (long (max 30000 (min 120000 raw)))))

(def max-mesh-bundle-bytes
  "Hard ceiling (64 MiB) for BIP-017a mesh-assembled bundle blobs."
  (* 64 1024 1024))

(defn- slice-bytes-compact
  "Slices `[offset, end)` from `bs` as an exact-sized compact byte array
   (`byte[]` on JVM, exact-sized `Uint8Array` via `crypto/compact-u8` on CLJS)."
  [bs ^long offset ^long end]
  #?(:clj (java.util.Arrays/copyOfRange ^bytes bs (int offset) (int end))
     :cljs (crypto/compact-u8 (.subarray bs offset end))))

(defn- concat-byte-chunks
  "Concatenates a vector of byte-array chunks into a single exact-sized compact byte array."
  [chunks ^long total-len]
  #?(:clj (let [out (byte-array (int total-len))]
            (loop [cs chunks
                   pos 0]
              (if-let [^bytes c (first cs)]
                (let [n (alength c)]
                  (System/arraycopy c 0 out (int pos) n)
                  (recur (rest cs) (+ pos n)))
                out)))
     :cljs (let [out (js/Uint8Array. total-len)]
             (loop [cs chunks
                    pos 0]
               (if-let [c (first cs)]
                 (do
                   (.set out c pos)
                   (recur (rest cs) (+ pos (.-byteLength c))))
                 out)))))

(defn build-mesh-chunk-request
  "Builds a BIP-017a mesh blob-chunk request frame (`<= 192 KiB` chunk size)."
  ([cid offset length]
   (build-mesh-chunk-request cid offset length nil))
  ([cid offset length req-id]
   (cond-> {:type :artifact-blob-chunk-req
            :cid (normalize-hex cid)
            :offset (max 0 (long0 offset))
            :length (max 1 (min default-mesh-chunk-size-bytes (long (or length default-mesh-chunk-size-bytes))))}
     req-id (assoc :req-id (str req-id)))))

(defn serve-mesh-blob-chunk
  "Pure BIP-017a server-side blob chunk slicer (BIP-021 §2.6.2).
   Slices `[offset, offset+length)` capped at `192 KiB` using exact-sized compact copies
   (zero 64 KiB `Buffer.poolSize` slab pinning on Node.js)."
  [blob-bytes req]
  (let [cid (normalize-hex (:cid req))
        req-id (:req-id req)
        offset (long0 (:offset req))
        req-len (max 1 (min default-mesh-chunk-size-bytes (long (or (:length req) default-mesh-chunk-size-bytes))))]
    (if-not (and blob-bytes (bytes? blob-bytes))
      (cond-> {:type :artifact-blob-chunk-res
               :ok? false
               :error :not-found
               :cid cid}
        req-id (assoc :req-id req-id))
      (let [total-len #?(:clj (long (alength ^bytes blob-bytes))
                         :cljs (long (.-byteLength blob-bytes)))]
        (if (or (neg? offset) (and (pos? total-len) (>= offset total-len)))
          (cond-> {:type :artifact-blob-chunk-res
                   :ok? false
                   :error :offset-out-of-range
                   :cid cid
                   :total-bytes total-len}
            req-id (assoc :req-id req-id))
          (let [end (min total-len (+ offset req-len))
                chunk-bs (slice-bytes-compact blob-bytes offset end)
                actual-len (- end offset)]
            (cond-> {:type :artifact-blob-chunk-res
                     :ok? true
                     :cid cid
                     :offset offset
                     :length actual-len
                     :total-bytes total-len
                     :eof? (>= end total-len)
                     :bytes chunk-bs}
              req-id (assoc :req-id req-id))))))))

(defn init-mesh-chunk-assembly
  "Initializes pure client-side BIP-017a mesh chunk reassembly state."
  ([cid] (init-mesh-chunk-assembly cid default-mesh-chunk-size-bytes))
  ([cid chunk-size-bytes]
   {:cid (normalize-hex cid)
    :chunk-size (max 1 (min default-mesh-chunk-size-bytes (long (or chunk-size-bytes default-mesh-chunk-size-bytes))))
    :next-offset 0
    :total-bytes nil
    :chunks []
    :received-bytes 0
    :chunk-idx 0
    :done? false
    :error nil}))

(defn reduce-mesh-chunk-response
  "Pure client-side BIP-017a chunk reassembly reducer.
   Returns `{:done? bool :ok? bool :bytes ... :error ... :next-req ... :state updated-asm}`.
   Verifies `SHA-256 == cid` upon EOF, failing closed with `:mesh-cid-mismatch` on Byzantine peers."
  [asm resp]
  (let [expected-cid (:cid asm)
        resp-cid (normalize-hex (:cid resp))]
    (cond
      (not (map? resp))
      {:done? true :ok? false :error :malformed-chunk-response :state (assoc asm :done? true :error :malformed-chunk-response)}

      (not= expected-cid resp-cid)
      {:done? true :ok? false :error :cid-mismatch-chunk :state (assoc asm :done? true :error :cid-mismatch-chunk)}

      (not (true? (:ok? resp)))
      (let [err (or (:error resp) :mesh-chunk-not-found)]
        {:done? true :ok? false :error err :state (assoc asm :done? true :error err)})

      :else
      (let [off (long (or (:offset resp) -1))
            total (long (or (:total-bytes resp) -1))
            chunk-bs (:bytes resp)
            chunk-len (if (and chunk-bs (bytes? chunk-bs))
                        #?(:clj (long (alength ^bytes chunk-bs))
                           :cljs (long (.-byteLength chunk-bs)))
                        -1)
            prev-total (:total-bytes asm)]
        (cond
          (or (not= off (long (:next-offset asm)))
              (neg? total)
              (> total max-mesh-bundle-bytes)
              (and (some? prev-total) (not= total (long prev-total)))
              (neg? chunk-len)
              (and (pos? total) (zero? chunk-len))
              (> (+ off chunk-len) total))
          {:done? true :ok? false :error :invalid-chunk-bounds :state (assoc asm :done? true :error :invalid-chunk-bounds)}

          :else
          (let [next-chunks (conj (vec (:chunks asm)) chunk-bs)
                next-off (+ off chunk-len)
                next-idx (inc (long (:chunk-idx asm 0)))
                asm1 (assoc asm
                            :total-bytes total
                            :chunks next-chunks
                            :next-offset next-off
                            :received-bytes next-off
                            :chunk-idx next-idx)]
            (if (or (true? (:eof? resp)) (>= next-off total))
              (let [full-bytes (concat-byte-chunks next-chunks total)
                    actual-cid (sha256-hex full-bytes)]
                (if (= actual-cid expected-cid)
                  {:done? true :ok? true :cid expected-cid :bytes full-bytes :state (assoc asm1 :done? true)}
                  {:done? true :ok? false :error :mesh-cid-mismatch :state (assoc asm1 :done? true :error :mesh-cid-mismatch)}))
              {:done? false
               :ok? true
               :next-req (build-mesh-chunk-request expected-cid next-off (:chunk-size asm)
                                                   (str (subs expected-cid 0 (min 8 (count expected-cid))) "-" next-idx))
               :state asm1})))))))

(defn- init-http-fallback-state
  [{:keys [max-retries-per-relay backoff-base-ms backoff-max-ms range-chunk-bytes urls]}]
  {:relay-index 0
   :attempt 0
   :max-retries-per-relay (max 1 (long (or max-retries-per-relay 3)))
   :backoff-base-ms (max 100 (long (or backoff-base-ms 1000)))
   :backoff-max-ms (max 1000 (long (or backoff-max-ms 8000)))
   :range-mode? false
   :range-chunk-bytes (max 1024 (min 524288 (long (or range-chunk-bytes 262144))))
   :range-offset 0
   :total-bytes nil
   :received-chunks []
   :etag nil
   :urls (vec (or urls []))})

(defn- reset-http-fallback
  [state urls]
  (let [fb (:http-fallback state)]
    (init-http-fallback-state {:max-retries-per-relay (:max-retries-per-relay fb 3)
                               :backoff-base-ms (:backoff-base-ms fb 1000)
                               :backoff-max-ms (:backoff-max-ms fb 8000)
                               :range-chunk-bytes (:range-chunk-bytes fb 262144)
                               :urls urls})))

(defn- compute-http-backoff-ms
  [attempt base-ms max-ms]
  (let [exp (max 0 (min 10 (dec (long (max 1 attempt)))))
        factor (bit-shift-left 1 exp)]
    (long (min (long max-ms) (* (long base-ms) factor)))))

(defn- next-range-window
  [fb]
  (let [off (long (:range-offset fb 0))
        chunk-sz (long (:range-chunk-bytes fb 262144))
        tot (:total-bytes fb)
        raw-end (+ off chunk-sz -1)
        end (if (and (integer? tot) (pos? (long tot)))
              (min (dec (long tot)) raw-end)
              raw-end)]
    [off (max off end)]))

(defn- record-light-diag
  "Records a counted Rule 5 diagnostic in both `[:diagnostics :causes reason]` (canonical),
   `[:diagnostics reason]` (backward-compatible flat key), `[:diagnostics :dropped]`, and `[:dropped]`."
  [st reason]
  (-> st
      (update :dropped (fnil inc 0))
      (update-in [:diagnostics :dropped] (fnil inc 0))
      (update-in [:diagnostics :causes reason] (fnil inc 0))
      (update-in [:diagnostics reason] (fnil inc 0))))

(defn init-light-updater-state
  "Initializes single-authority generation-tagged P-UPD-1 / BIP-022 Stage D.1 pointer auto-update
   state (`Rule 4`) shared across Node.js, JVM, and Browser light & full nodes."
  [{:keys [node-id artifact-role current-version current-cid trusted-deploy-authorities
           trusted-deploy-authority-algs pinned-version proxy-url pointer-url crl-url relay-origins force-http?
           prefer-manifest-first?
           max-retries-per-relay backoff-base-ms backoff-max-ms range-chunk-bytes
           poll-interval-ms last-applied-seq active-config-seq quarantined-cids
           require-pqc-identity? enforce-deploy-quorum? deploy-channel
           deploy-grace-until-epoch max-config-seq-floor-jump
           active-quorum-threshold canary-quorum-threshold
           revoked-deploy-authorities min-config-seq-floor crl-seq persisted-policy]}]
  (let [init-seq (safe-long (or last-applied-seq active-config-seq) 0)
        pol (parse-persisted-updater-policy persisted-policy)
        pol-corrupt? (boolean (or (seq (:corrupt-fields persisted-policy))
                                  (seq (:corrupt-fields pol))
                                  (and (some? persisted-policy) (nil? pol))))
        eff-crl-seq (max (safe-long crl-seq 0) (safe-long (:crl-seq pol) 0))
        eff-floor (max (safe-long min-config-seq-floor 0) (safe-long (:min-config-seq-floor pol) 0))
        eff-revoked (into #{}
                          (keep normalize-hex
                                (concat (safe-seq-or-set revoked-deploy-authorities)
                                        (safe-seq-or-set (:revoked-deploy-authorities pol)))))]
    (cond-> {:node-id (str (or node-id "light-node"))
             :artifact-role (keyword (or artifact-role :light-node))
             :phase :watching
             :generation 1
             :current-version (str (or current-version config/version))
             :current-cid (normalize-hex current-cid)
             :lkg-version (str (or current-version config/version))
             :lkg-cid (normalize-hex current-cid)
             :pinned-version (when (non-blank-str? pinned-version)
                               (str/trim pinned-version))
             :proxy-url (when (non-blank-str? proxy-url)
                          (str/trim proxy-url))
             :pointer-url (when (non-blank-str? pointer-url)
                            (str/trim pointer-url))
             :crl-url (when (non-blank-str? crl-url)
                        (str/trim crl-url))
             :deploy-channel (normalize-deploy-channel deploy-channel)
             :require-pqc-identity? (boolean require-pqc-identity?)
             :enforce-deploy-quorum? (boolean enforce-deploy-quorum?)
             :relay-origins (if (some? relay-origins)
                              (vec relay-origins)
                              default-update-relay-origins)
             :force-http? (boolean force-http?)
             :prefer-manifest-first? (boolean prefer-manifest-first?)
             :http-fallback (init-http-fallback-state {:max-retries-per-relay max-retries-per-relay
                                                       :backoff-base-ms backoff-base-ms
                                                       :backoff-max-ms backoff-max-ms
                                                       :range-chunk-bytes range-chunk-bytes
                                                       :urls []})
             :poll-interval-ms (max 5000 (safe-long poll-interval-ms 60000))
             :active-config-seq init-seq
             :last-applied-seq init-seq
             :min-config-seq-floor eff-floor
             :crl-seq eff-crl-seq
             :revoked-deploy-authorities eff-revoked
             :pending-update nil
             :quarantined-cids (set (keep normalize-hex (or quarantined-cids #{})))
             :trusted-deploy-authorities (set (keep normalize-hex (or trusted-deploy-authorities #{})))
             :next-obs-seq 1
             :dropped 0
             :last-error (when pol-corrupt? :persisted-updater-policy-corrupt)
             :diagnostics {:causes (if pol-corrupt? {:persisted-updater-policy-corrupt 1} {}) :dropped 0}}
      (map? trusted-deploy-authority-algs)
      (assoc :trusted-deploy-authority-algs trusted-deploy-authority-algs)
      (some? deploy-grace-until-epoch)
      (assoc :deploy-grace-until-epoch (if (valid-long? deploy-grace-until-epoch)
                                         (long deploy-grace-until-epoch)
                                         :invalid-grace-deadline))
      (and (valid-long? max-config-seq-floor-jump) (pos? (long max-config-seq-floor-jump)))
      (assoc :max-config-seq-floor-jump (long max-config-seq-floor-jump))
      (and (valid-long? active-quorum-threshold) (pos? (long active-quorum-threshold)))
      (assoc :active-quorum-threshold (long active-quorum-threshold))
      (and (valid-long? canary-quorum-threshold) (pos? (long canary-quorum-threshold)))
      (assoc :canary-quorum-threshold (long canary-quorum-threshold)))))

(defn- light-update-obs-record
  [st epoch transition data]
  (let [obs-seq (long (:next-obs-seq st 1))]
    [(assoc st :next-obs-seq (inc obs-seq))
     {:fx/type :fx/emit :op :obs-record
      :record {:schema "bitecho-obs-record-v1"
               :node-id (:node-id st)
               :seq obs-seq
               :head-epoch (long0 epoch)
               :finalized-epoch (long0 epoch)
               :step :light-node-auto-update
               :level (if (contains? #{:refused :rolled-back} transition) :warn :info)
               :duration-ms 0
               :delta-summary {:transition transition}
               :data (assoc (or data {}) :transition transition)}}]))

(defn- wrong-phase-result
  [state ev-type cur-gen]
  (let [diag {:fx/type :fx/diagnose
              :type :diagnose
              :reason :light-update-wrong-phase
              :event-type ev-type
              :phase (:phase state)
              :generation cur-gen}]
    [(record-light-diag state :light-update-wrong-phase) [diag]]))

(defn- stage-verified-blob
  [state ep cur-gen pending actual-cid full-bytes]
  (let [next-gen (inc cur-gen)
        st1 (assoc state
                   :phase :health-checking
                   :generation next-gen
                   :pending-update (assoc pending :verified-cid actual-cid))
        [st2 obs-eff] (light-update-obs-record st1 ep :staged {:target-version (:target-version pending)
                                                               :cid actual-cid})]
    [st2 [(cond-> {:fx/type :fx/host :op :stage-light-bundle
                   :cid actual-cid
                   :target-version (:target-version pending)}
            full-bytes (assoc :bytes full-bytes))
          {:fx/type :fx/host :op :atomic-swap-and-restart-light-node
           :cid actual-cid
           :generation next-gen}
          obs-eff]]))

(def max-manifest-update-chunks
  "Hard ceiling on number of BIP-017a chunks accepted during P-UPD-1 auto-update manifest reassembly."
  512)

(defn- parse-and-validate-update-chunk-manifest
  "Pure detector and fail-closed validator for a BIP-017a v1 chunk manifest received during
   P-UPD-1 auto-update. Returns `nil` when `bs` is not a chunk manifest, or a map with
   `:manifest? true :ok? true/false` verifying `total_sha256 == expected-total-cid`,
   chunk-count/size bounds, valid 64-hex chunk CIDs, and exact total-bytes sum."
  [bs expected-total-cid]
  (when (and bs (bytes? bs))
    (when-let [parsed (chunk-const/try-parse-chunk-manifest-bytes bs)]
      (let [m (:manifest parsed)
            total-sha (normalize-hex (or (get m "total_sha256") (:total-sha256 m)))
            total-bytes (long (or (get m "total_bytes") (:total-bytes m) 0))
            raw-chunks (vec (or (get m "chunks") (:chunks m) []))
            norm-chunks (mapv (fn [c]
                                {:index (long (or (get c "index") (:index c) -1))
                                 :size (long (or (get c "size") (:size c) 0))
                                 :cid (normalize-hex (or (get c "cid") (:cid c)))})
                              raw-chunks)
            chunk-sum (reduce + 0 (map :size norm-chunks))
            chunks-ok? (and (pos? (count norm-chunks))
                            (<= (count norm-chunks) max-manifest-update-chunks)
                            (every? (fn [[idx c]]
                                      (and (= idx (:index c))
                                           (valid-cid-64? (:cid c))
                                           (pos? (:size c))
                                           (<= (:size c) chunk-const/max-chunk-bytes)))
                                    (map-indexed vector norm-chunks)))]
        (cond
          (not= total-sha (normalize-hex expected-total-cid))
          {:manifest? true :ok? false :error :manifest-total-sha256-mismatch
           :expected-cid expected-total-cid :manifest-total-sha256 total-sha}

          (or (not (pos? total-bytes)) (> total-bytes max-mesh-bundle-bytes))
          {:manifest? true :ok? false :error :manifest-total-bytes-out-of-bounds
           :total-bytes total-bytes :max-bytes max-mesh-bundle-bytes}

          (not chunks-ok?)
          {:manifest? true :ok? false :error :manifest-chunks-invalid
           :chunks-count (count norm-chunks)}

          (not= chunk-sum total-bytes)
          {:manifest? true :ok? false :error :manifest-size-sum-mismatch
           :total-bytes total-bytes :chunks-sum chunk-sum}

          :else
          {:manifest? true
           :ok? true
           :manifest-cid (sha256-hex bs)
           :expected-total-cid (normalize-hex expected-total-cid)
           :total-bytes total-bytes
           :chunks norm-chunks})))))

(defn- active-http-fetch-cid
  "Returns the CID currently being fetched over HTTP for `state` (current chunk CID in
   `:fetching-manifest-chunks`, manifest CID when `:fetching-manifest-blob?` is set,
   otherwise `:target-cid`)."
  [state]
  (let [pending (:pending-update state)]
    (cond
      (= :fetching-manifest-chunks (:phase state))
      (let [asm (:manifest-assembly state)
            idx (long (:next-index asm 0))]
        (:cid (nth (:chunks asm) idx nil)))

      (true? (:fetching-manifest-blob? pending))
      (:manifest-cid pending)

      :else
      (:target-cid pending))))

(defn- begin-manifest-chunk-fetch
  "Transitions `state` into `:fetching-manifest-chunks` for a validated BIP-017a chunk
   manifest and emits a counted `:light-update-chunk-manifest-detected` diagnostic plus
   the initial `:fetch-bundle-blob` effect for chunk 0."
  [state cur-gen pending validated-manifest]
  (let [chunks (:chunks validated-manifest)
        chunk0 (first chunks)
        chunk0-cid (:cid chunk0)
        urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) chunk0-cid)
        fb0 (assoc (reset-http-fallback state urls) :attempt 1)
        asm {:manifest-cid (:manifest-cid validated-manifest)
             :expected-total-cid (:expected-total-cid validated-manifest)
             :total-bytes (:total-bytes validated-manifest)
             :chunks chunks
             :next-index 0
             :received-chunks []
             :received-bytes 0}
        diag {:fx/type :fx/diagnose
              :type :diagnose
              :reason :light-update-chunk-manifest-detected
              :manifest-cid (:manifest-cid validated-manifest)
              :expected-cid (:expected-total-cid validated-manifest)
              :chunks-count (count chunks)
              :total-bytes (:total-bytes validated-manifest)
              :generation cur-gen}
        st1 (-> state
                (assoc :phase :fetching-manifest-chunks
                       :http-fallback fb0
                       :pending-update (dissoc pending :fetching-manifest-blob?)
                       :manifest-assembly asm
                       :last-error nil)
                (record-light-diag :light-update-chunk-manifest-detected))
        fetch-eff {:fx/type :fx/send :op :fetch-bundle-blob
                   :cid chunk0-cid
                   :url (first urls)
                   :attempt 1
                   :range nil
                   :target-version (:target-version pending)
                   :proxy-url (:proxy-url state)
                   :generation cur-gen}]
    [st1 [diag fetch-eff]]))

(defn- reject-invalid-update-manifest
  [state ep cur-gen detail]
  (let [diag (merge {:fx/type :fx/diagnose
                     :type :diagnose
                     :reason :light-update-manifest-invalid
                     :generation cur-gen}
                    detail)
        st1 (-> state
                (assoc :phase :watching
                       :pending-update nil
                       :manifest-assembly nil
                       :http-fallback (reset-http-fallback state [])
                       :last-error :light-update-manifest-invalid)
                (update :generation inc)
                (record-light-diag :light-update-manifest-invalid))
        [st2 obs-eff] (light-update-obs-record st1 ep :refused (assoc detail :reason :light-update-manifest-invalid))]
    [st2 [diag obs-eff]]))

(defn- failover-or-exhaust-http
  "Fails over to the next relay origin in `urls` (preserving `range-offset`/`received-chunks`
   unless `reset-range?` is true), triggers optional `:manifest-cid` fallback once when an
   unchunked bundle target exhausts relays, or cleanly returns to `:watching` with
   `:light-update-blob-fetch-failed` when all relays are exhausted."
  [state ep cur-gen cause extra-diags {:keys [reset-range?]}]
  (let [pending (:pending-update state)
        target-cid (:target-cid pending)
        active-cid (or (active-http-fetch-cid state) target-cid)
        target-ver (:target-version pending)
        fb (:http-fallback state)
        urls (vec (or (seq (:urls fb))
                      (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) active-cid)))
        relay-idx (long (:relay-index fb 0))
        cur-url (nth urls relay-idx (first urls))
        next-idx (inc relay-idx)]
    (if (< next-idx (count urls))
      (let [next-url (nth urls next-idx)
            range-mode? (= :fetching-https-range (:phase state))
            fb' (cond-> (assoc fb
                               :relay-index next-idx
                               :attempt 1
                               :urls urls)
                  reset-range? (assoc :range-offset 0
                                      :total-bytes nil
                                      :received-chunks []
                                      :etag nil))
            diag-fo {:fx/type :fx/diagnose
                     :type :diagnose
                     :reason :light-update-relay-failover
                     :from-url cur-url
                     :to-url next-url
                     :cause cause
                     :generation cur-gen}
            st1 (-> state
                    (assoc :http-fallback fb'
                           :last-error cause)
                    (record-light-diag :light-update-relay-failover))
            fetch-eff {:fx/type :fx/send :op :fetch-bundle-blob
                       :cid active-cid
                       :url next-url
                       :attempt 1
                       :range (when range-mode? (next-range-window fb'))
                       :target-version target-ver
                       :proxy-url (:proxy-url state)
                       :generation cur-gen}]
        [st1 (conj (vec extra-diags) diag-fo fetch-eff)])
      (let [man-cid (:manifest-cid pending)]
        (cond
          ;; If manifest-first was attempted and 404'd across all relays, fall back cleanly to raw target-cid once!
          (and (contains? #{:fetching-https :fetching-https-range} (:phase state))
               (true? (:fetching-manifest-blob? pending))
               (true? (:manifest-preferred? pending))
               (not (:raw-fallback-attempted? pending))
               (valid-cid-64? target-cid))
          (let [next-gen (inc cur-gen)
                raw-urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) target-cid)
                fb-raw (assoc (reset-http-fallback state raw-urls) :attempt 1)
                diag-raw {:fx/type :fx/diagnose
                          :type :diagnose
                          :reason :light-update-manifest-raw-fallback
                          :manifest-cid man-cid
                          :target-cid target-cid
                          :cause cause
                          :generation next-gen}
                st1 (-> state
                        (assoc :phase :fetching-https
                               :generation next-gen
                               :http-fallback fb-raw
                               :pending-update (assoc pending
                                                      :fetching-manifest-blob? false
                                                      :manifest-fallback-attempted? true
                                                      :raw-fallback-attempted? true)
                               :manifest-assembly nil
                               :last-error cause)
                        (record-light-diag :light-update-manifest-raw-fallback))
                fetch-eff {:fx/type :fx/send :op :fetch-bundle-blob
                           :cid target-cid
                           :url (first raw-urls)
                           :attempt 1
                           :range nil
                           :target-version target-ver
                           :proxy-url (:proxy-url state)
                           :generation next-gen}]
            [st1 (conj (vec extra-diags) diag-raw fetch-eff)])

          (and (contains? #{:fetching-https :fetching-https-range} (:phase state))
               (not (:fetching-manifest-blob? pending))
               (not (:manifest-fallback-attempted? pending))
               (valid-cid-64? man-cid))
          (let [next-gen (inc cur-gen)
                man-urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) man-cid)
                fb-man (assoc (reset-http-fallback state man-urls) :attempt 1)
                diag-man {:fx/type :fx/diagnose
                          :type :diagnose
                          :reason :light-update-manifest-fallback
                          :manifest-cid man-cid
                          :target-cid target-cid
                          :cause cause
                          :generation next-gen}
                st1 (-> state
                        (assoc :phase :fetching-https
                               :generation next-gen
                               :http-fallback fb-man
                               :pending-update (assoc pending
                                                      :manifest-fallback-attempted? true
                                                      :fetching-manifest-blob? true)
                               :manifest-assembly nil
                               :last-error cause)
                        (record-light-diag :light-update-manifest-fallback))
                fetch-eff {:fx/type :fx/send :op :fetch-bundle-blob
                           :cid man-cid
                           :url (first man-urls)
                           :attempt 1
                           :range nil
                           :target-version target-ver
                           :proxy-url (:proxy-url state)
                           :generation next-gen}]
            [st1 (conj (vec extra-diags) diag-man fetch-eff)])

          :else
          (let [diag-fail {:fx/type :fx/diagnose
                           :type :diagnose
                           :reason :light-update-blob-fetch-failed
                           :cause :all-relays-exhausted
                           :detail cause
                           :generation (inc cur-gen)}
                st1 (-> state
                        (assoc :phase :watching
                               :pending-update nil
                               :manifest-assembly nil
                               :http-fallback (reset-http-fallback state [])
                               :last-error cause)
                        (update :generation inc)
                        (record-light-diag :light-update-blob-fetch-failed))
                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :blob-fetch-failed :cause cause})]
            [st2 (conj (vec extra-diags) diag-fail obs-eff)]))))))

(defn reduce-light-update-tick
  "Pure P-UPD-1 / BIP-021 §2.6.2 / BIP-022 Stage D.1 pointer auto-update state machine (`Rule 2`, `Rule 4`, `Rule 5`):
   `(reduce-light-update-tick state event) -> [new-state effects]`.
   - Enforces generation tagging (ignores stale callbacks with counted `:diagnose`).
   - Enforces strict phase guards on every phase-specific event (Rule 4 & Rule 5).
   - Enforces `--pin-version` opt-out (`pinned` node stays put) and failed-CID quarantine.
   - Verifies pointer authority signature (fail-closed on empty `:trusted-deploy-authorities`), version monotonicity, and CID == SHA-256.
   - Supports unified waterfall: `:watching -> :fetching-mesh -> :fetching-https -> :fetching-https-range -> :health-checking -> :watching`,
     with bounded exponential-backoff retry, multi-relay failover (`ns1..ns3`), HTTP `206 Range` chunked resume, and cross-relay ETag normalization.
   - Auto-rolls back to LKG bundle on health-check failure and quarantines the failed CID."
  [state event]
  (let [cur-gen (long (:generation state 1))
        ev-gen (:generation event)
        ep (safe-long (:epoch event) 0)]
    (if (and (valid-long? ev-gen) (< (long ev-gen) cur-gen))
      (let [diag {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :stale-generation-callback
                  :event-generation (long ev-gen)
                  :current-generation cur-gen}
            st' (record-light-diag state :stale-generation-callback)]
        [st' [diag]])
      (case (:type event)
        :apply-crl
        (let [crl-opts (when (and (valid-long? (:epoch event)) (pos? ep)) {:current-epoch ep})
              res (apply-deploy-authority-crl state (:crl event) crl-opts)
              next-ptr-eff (when (and (true? (:from-poll? event)) (= :watching (:phase state)))
                             {:fx/type :fx/send :op :fetch-pointer
                              :proxy-url (:proxy-url state)
                              :generation cur-gen})]
          (if (:ok? res)
            (let [[st1 obs-eff] (light-update-obs-record
                                 (:state res) ep :crl-applied
                                 {:crl-seq (:crl-seq (:state res))
                                  :min-config-seq-floor (:min-config-seq-floor (:state res))
                                  :revoked-count (count (:revoked-deploy-authorities (:state res)))})
                  persist-eff {:fx/type :fx/persist :op :persist-updater-policy
                               :policy (extract-persisted-updater-policy st1)}]
              [st1 (cond-> [persist-eff obs-eff]
                     next-ptr-eff (conj next-ptr-eff))])
            (let [diag {:fx/type :fx/diagnose
                        :type :diagnose
                        :reason :light-update-crl-rejected
                        :cause (:error res)}
                  st1 (-> state
                          (assoc :last-error (:error res))
                          (record-light-diag :light-update-crl-rejected))
                  [st2 obs-eff] (light-update-obs-record st1 ep :refused {:cause (:error res)})]
              [st2 (cond-> [diag obs-eff]
                     next-ptr-eff (conj next-ptr-eff))])))

        :crl-fetch-failed
        (let [cause (or (:reason event) :fetch-crl-failed)
              diag {:fx/type :fx/diagnose
                    :type :diagnose
                    :reason :light-update-crl-fetch-failed
                    :cause cause
                    :url (:url event)}
              st1 (-> state
                      (assoc :last-error cause)
                      (record-light-diag :light-update-crl-fetch-failed))
              [st2 obs-eff] (light-update-obs-record st1 ep :refused {:cause cause :url (:url event)})
              next-ptr-eff (when (and (true? (:from-poll? event)) (= :watching (:phase st2)))
                             {:fx/type :fx/send :op :fetch-pointer
                              :proxy-url (:proxy-url st2)
                              :generation cur-gen})]
          [st2 (cond-> [diag obs-eff]
                 next-ptr-eff (conj next-ptr-eff))])

        :poll-tick
        (if (not= :watching (:phase state))
          (let [diag {:fx/type :fx/diagnose
                      :type :diagnose
                      :reason :update-poll-suppressed
                      :phase (:phase state)
                      :generation cur-gen}
                st' (record-light-diag state :update-poll-suppressed)]
            [st' [diag]])
          (let [crl-url (:crl-url state)]
            (if (non-blank-str? crl-url)
              [state [{:fx/type :fx/send :op :fetch-crl
                       :crl-url crl-url
                       :proxy-url (:proxy-url state)
                       :generation cur-gen
                       :from-poll? true}]]
              [state [{:fx/type :fx/send :op :fetch-pointer
                       :proxy-url (:proxy-url state)
                       :generation cur-gen}]])))

        :pointer-seen
        (if (not= :watching (:phase state))
          (let [diag {:fx/type :fx/diagnose
                      :type :diagnose
                      :reason :update-poll-suppressed
                      :phase (:phase state)
                      :generation cur-gen}
                st' (record-light-diag state :update-poll-suppressed)]
            [st' [diag]])
          (let [ptr (:pointer event)
                target-ver (str (or (:target-version ptr) (:version ptr) ""))
                target-cid (resolve-bundle-target-cid ptr (:artifact-role state))]
            (cond
              (some? (:pinned-version state))
              (let [[st1 obs-eff] (light-update-obs-record
                                   state ep :pinned
                                   {:pinned-version (:pinned-version state)
                                    :skipped-version target-ver
                                    :skipped-cid target-cid})]
                [st1 [obs-eff]])

              (and target-cid (contains? (or (:quarantined-cids state) #{}) target-cid))
              (let [diag {:fx/type :fx/diagnose
                          :type :diagnose
                          :reason :light-update-quarantined-cid
                          :cid target-cid
                          :target-version target-ver}
                    st1 (record-light-diag state :light-update-quarantined-cid)
                    [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :quarantined-cid
                                                                            :cid target-cid})]
                [st2 [diag obs-eff]])

              :else
              (let [verify-opts (cond-> {:check-seq? false}
                                  (and (valid-long? (:epoch event)) (pos? ep)) (assoc :current-epoch ep))
                    v (verify-config-pointer state ptr verify-opts)]
                (if-not (:ok? v)
                  (let [diag {:fx/type :fx/diagnose
                              :type :diagnose
                              :reason :light-update-pointer-rejected
                              :cause (:error v)}
                        st1 (-> state
                                (assoc :last-error (:error v))
                                (record-light-diag :light-update-pointer-rejected))
                        [st2 obs-eff] (light-update-obs-record st1 ep :refused {:cause (:error v)})]
                    [st2 [diag obs-eff]])
                  (let [ptr-seq-raw (:seq ptr)
                        has-seq? (integer? ptr-seq-raw)
                        last-seq (long (or (:last-applied-seq state) (:active-config-seq state) 0))
                        cur-cid (normalize-hex (:current-cid state))
                        valid-cid? (valid-cid-64? target-cid)
                        force-http? (or (true? (:force-http? state)) (true? (:force-http? event)))
                        mesh-connected? (and (not force-http?) (true? (:mesh-connected? event)))
                        size-bytes (long (or (:artifact-size-bytes ptr) (:size-bytes event) 0))
                        next-phase (if mesh-connected? :fetching-mesh :fetching-https)
                        trigger-fetch (fn [effective-seq]
                                        (let [next-gen (inc cur-gen)
                                              ptr-url (or (:pointer-url event) (:pointer-url state))
                                              manifest-cid (resolve-bundle-manifest-cid ptr (:artifact-role state))
                                              prefer-man? (and (not mesh-connected?)
                                                               (true? (:prefer-manifest-first? state))
                                                               (valid-cid-64? manifest-cid)
                                                               (not= manifest-cid target-cid))
                                              init-cid (if prefer-man? manifest-cid target-cid)
                                              urls (build-blob-fetch-urls ptr-url (:relay-origins state) init-cid)
                                              fb0 (cond-> (reset-http-fallback state urls)
                                                    (not mesh-connected?) (assoc :attempt 1))
                                              st1 (cond-> (assoc state
                                                                 :phase next-phase
                                                                 :generation next-gen
                                                                 :http-fallback fb0
                                                                 :manifest-assembly nil
                                                                 :pending-update (cond-> {:pointer ptr
                                                                                          :target-version target-ver
                                                                                          :target-cid target-cid
                                                                                          :size-bytes size-bytes}
                                                                                   (some? effective-seq) (assoc :pointer-seq effective-seq)
                                                                                   (some? manifest-cid) (assoc :manifest-cid manifest-cid)
                                                                                   prefer-man? (assoc :fetching-manifest-blob? true
                                                                                                      :manifest-preferred? true)))
                                                    prefer-man? (record-light-diag :light-update-manifest-preferred))
                                              [st2 obs-eff] (light-update-obs-record
                                                             st1 ep :seen
                                                             (cond-> {:target-version target-ver
                                                                      :target-cid target-cid
                                                                      :fetch-mode (if mesh-connected? :mesh :https)
                                                                      :proxy-url (:proxy-url state)}
                                                               (some? effective-seq) (assoc :pointer-seq effective-seq)))
                                              pref-diag (when prefer-man?
                                                          {:fx/type :fx/diagnose
                                                           :type :diagnose
                                                           :reason :light-update-manifest-preferred
                                                           :manifest-cid manifest-cid
                                                           :target-cid target-cid
                                                           :generation next-gen})
                                              fetch-eff (if mesh-connected?
                                                          (cond-> {:fx/type :fx/send :op :fetch-bundle-mesh-chunks
                                                                   :cid target-cid
                                                                   :target-version target-ver
                                                                   :chunk-size-bytes default-mesh-chunk-size-bytes
                                                                   :probe-timeout-ms default-mesh-probe-timeout-ms
                                                                   :chunk-timeout-ms default-mesh-chunk-timeout-ms
                                                                   :total-timeout-ms (compute-mesh-fetch-ceiling-ms size-bytes)
                                                                   :generation next-gen}
                                                            (some? effective-seq) (assoc :pointer-seq effective-seq))
                                                          (cond-> {:fx/type :fx/send :op :fetch-bundle-blob
                                                                   :cid init-cid
                                                                   :url (first urls)
                                                                   :attempt 1
                                                                   :range nil
                                                                   :target-version target-ver
                                                                   :proxy-url (:proxy-url state)
                                                                   :generation next-gen}
                                                            (some? effective-seq) (assoc :pointer-seq effective-seq)))]
                                          [st2 (cond-> [fetch-eff obs-eff]
                                                 pref-diag (conj pref-diag))]))]
                    (if has-seq?
                      ;; Ratified RELEASE.md §5 monotonic :pointer/seq gate
                      (let [ptr-seq (long ptr-seq-raw)]
                        (cond
                          (< ptr-seq last-seq)
                          (let [diag {:fx/type :fx/diagnose
                                      :type :diagnose
                                      :reason :light-update-non-monotonic-seq
                                      :current-seq last-seq
                                      :pointer-seq ptr-seq
                                      :target-version target-ver}
                                st1 (record-light-diag state :light-update-non-monotonic-seq)
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :non-monotonic-seq
                                                                                        :current-seq last-seq
                                                                                        :pointer-seq ptr-seq
                                                                                        :target-version target-ver})]
                            [st2 [diag obs-eff]])

                          (= ptr-seq last-seq)
                          (if (or (nil? target-cid) (= target-cid cur-cid))
                            ;; Equal :seq + same CID -> clean no-op
                            [state []]
                            ;; Equal :seq reused with a different CID -> refuse
                            (let [diag {:fx/type :fx/diagnose
                                        :type :diagnose
                                        :reason :light-update-non-monotonic-seq
                                        :current-seq last-seq
                                        :pointer-seq ptr-seq
                                        :target-cid target-cid
                                        :current-cid cur-cid}
                                  st1 (record-light-diag state :light-update-non-monotonic-seq)
                                  [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :non-monotonic-seq
                                                                                          :current-seq last-seq
                                                                                          :pointer-seq ptr-seq})]
                              [st2 [diag obs-eff]]))

                          (not valid-cid?)
                          (let [diag {:fx/type :fx/diagnose
                                      :type :diagnose
                                      :reason :light-update-pointer-rejected
                                      :cause :invalid-target-cid}
                                st1 (-> state
                                        (assoc :last-error :invalid-target-cid)
                                        (record-light-diag :light-update-pointer-rejected))
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:cause :invalid-target-cid})]
                            [st2 [diag obs-eff]])

                          (and cur-cid (= target-cid cur-cid))
                          ;; Higher :seq pointing at the exact CID already running -> advance seq and no-op cleanly
                          [(assoc state :last-applied-seq ptr-seq :active-config-seq ptr-seq) []]

                          :else
                          ;; Higher :seq + distinct valid 64-char CID -> update regardless of semver string
                          (trigger-fetch ptr-seq)))
                      ;; Backward-compatible fallback when a legacy pointer has no :seq
                      (let [cmp (if (str/blank? target-ver)
                                  (if (and valid-cid? (not= target-cid cur-cid)) 1 0)
                                  (let [v-cmp (compare-semver target-ver (:current-version state))]
                                    (if (and (zero? v-cmp)
                                             valid-cid?
                                             cur-cid
                                             (not= target-cid cur-cid))
                                      1
                                      v-cmp)))]
                        (cond
                          (<= cmp 0)
                          (let [diag {:fx/type :fx/diagnose
                                      :type :diagnose
                                      :reason :light-update-non-monotonic-version
                                      :current-version (:current-version state)
                                      :target-version target-ver}
                                st1 (record-light-diag state :light-update-non-monotonic-version)
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :non-monotonic-version
                                                                                        :target-version target-ver})]
                            [st2 [diag obs-eff]])

                          (not valid-cid?)
                          (let [diag {:fx/type :fx/diagnose
                                      :type :diagnose
                                      :reason :light-update-pointer-rejected
                                      :cause :invalid-target-cid}
                                st1 (-> state
                                        (assoc :last-error :invalid-target-cid)
                                        (record-light-diag :light-update-pointer-rejected))
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:cause :invalid-target-cid})]
                            [st2 [diag obs-eff]])

                          :else
                          (trigger-fetch nil))))))))))

        :mesh-fetch-failed
        (if (not= :fetching-mesh (:phase state))
          (wrong-phase-result state :mesh-fetch-failed cur-gen)
          (let [pending (:pending-update state)
                target-cid (:target-cid pending)
                man-cid (:manifest-cid pending)
                prefer-man? (and (true? (:prefer-manifest-first? state))
                                 (valid-cid-64? man-cid)
                                 (not= man-cid target-cid))
                init-cid (if prefer-man? man-cid target-cid)
                target-ver (:target-version pending)
                cause (or (:reason event) :mesh-fetch-failed)
                next-gen (inc cur-gen)
                urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) init-cid)
                fb0 (assoc (reset-http-fallback state urls) :attempt 1)
                diag {:fx/type :fx/diagnose
                      :type :diagnose
                      :reason :auto-update-mesh-fallback
                      :cause cause
                      :cid init-cid
                      :generation next-gen}
                pref-diag (when prefer-man?
                            {:fx/type :fx/diagnose
                             :type :diagnose
                             :reason :light-update-manifest-preferred
                             :manifest-cid man-cid
                             :target-cid target-cid
                             :generation next-gen})
                st1 (cond-> (-> state
                                (assoc :phase :fetching-https
                                       :generation next-gen
                                       :http-fallback fb0
                                       :last-error cause)
                                (record-light-diag :auto-update-mesh-fallback))
                      prefer-man? (-> (assoc :pending-update (assoc pending
                                                                    :fetching-manifest-blob? true
                                                                    :manifest-preferred? true))
                                      (record-light-diag :light-update-manifest-preferred)))
                [st2 obs-eff] (light-update-obs-record st1 ep :mesh-fallback {:cause cause :cid init-cid})]
            [st2 (cond-> [diag
                          {:fx/type :fx/send :op :fetch-bundle-blob
                           :cid init-cid
                           :url (first urls)
                           :attempt 1
                           :range nil
                           :target-version target-ver
                           :proxy-url (:proxy-url state)
                           :generation next-gen}
                          obs-eff]
                   pref-diag (conj pref-diag))]))

        :blob-fetch-failed
        (if-not (contains? #{:fetching-https :fetching-https-range :fetching-manifest-chunks} (:phase state))
          (wrong-phase-result state :blob-fetch-failed cur-gen)
          (let [pending (:pending-update state)
                active-cid (or (active-http-fetch-cid state) (:target-cid pending))
                cause (or (:reason event) (:error event) :blob-fetch-failed)
                status (:status event)
                fb (:http-fallback state)
                urls (vec (or (seq (:urls fb))
                              (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) active-cid)))
                relay-idx (long (:relay-index fb 0))
                cur-url (nth urls relay-idx (first urls))
                attempt (long (:attempt fb 0))
                max-retries (long (:max-retries-per-relay fb 3))
                base-ms (long (:backoff-base-ms fb 1000))
                max-ms (long (:backoff-max-ms fb 8000))
                aborted-mid-body? (true? (:aborted-mid-body? event))
                received-bytes (long0 (:received-bytes event))
                total-bytes (when (and (integer? (:total-bytes event))
                                       (pos? (long (:total-bytes event)))
                                       (<= (long (:total-bytes event)) max-mesh-bundle-bytes))
                              (long (:total-bytes event)))
                retryable? (if (boolean? (:retryable? event))
                             (:retryable? event)
                             (not (contains? #{400 401 403 404 405 410 416} status)))]
            (cond
              ;; Immediate switch to :fetching-https-range on mid-body abort during :fetching-https (unchunked bundle only)
              (and (= :fetching-https (:phase state))
                   (not (:fetching-manifest-blob? pending))
                   retryable?
                   aborted-mid-body?)
              (let [partial-bs (:partial-bytes event)
                    valid-partial? (and partial-bs
                                        (bytes? partial-bs)
                                        (pos? received-bytes)
                                        total-bytes
                                        (< received-bytes total-bytes)
                                        (= received-bytes #?(:clj (long (alength ^bytes partial-bs))
                                                             :cljs (long (.-byteLength partial-bs)))))
                    next-attempt (inc attempt)
                    delay-ms (compute-http-backoff-ms next-attempt base-ms max-ms)
                    fb' (assoc fb
                               :urls urls
                               :attempt next-attempt
                               :range-mode? true
                               :range-offset (if valid-partial? received-bytes 0)
                               :total-bytes total-bytes
                               :received-chunks (if valid-partial? [partial-bs] [])
                               :etag (when valid-partial? (normalize-etag-cid (:etag event))))
                    diag-range {:fx/type :fx/diagnose
                                :type :diagnose
                                :reason :light-update-http-range-fallback
                                :relay cur-url
                                :received-bytes received-bytes
                                :total-bytes total-bytes
                                :cause cause
                                :generation cur-gen}
                    diag-retry {:fx/type :fx/diagnose
                                :type :diagnose
                                :reason :light-update-http-retry
                                :attempt next-attempt
                                :relay cur-url
                                :delay-ms delay-ms
                                :cause cause
                                :generation cur-gen}
                    st1 (-> state
                            (assoc :phase :fetching-https-range
                                   :http-fallback fb'
                                   :last-error cause)
                            (record-light-diag :light-update-http-range-fallback)
                            (record-light-diag :light-update-http-retry))]
                [st1 [diag-range
                      diag-retry
                      {:fx/type :fx/timer :op :schedule-http-retry
                       :delay-ms delay-ms
                       :generation cur-gen}]])

              ;; Bounded exponential-backoff retry on current relay
              (and retryable? (< attempt max-retries))
              (let [next-attempt (inc attempt)
                    delay-ms (compute-http-backoff-ms next-attempt base-ms max-ms)
                    fb' (assoc fb :urls urls :attempt next-attempt)
                    diag-retry {:fx/type :fx/diagnose
                                :type :diagnose
                                :reason :light-update-http-retry
                                :attempt next-attempt
                                :relay cur-url
                                :delay-ms delay-ms
                                :cause cause
                                :generation cur-gen}
                    st1 (-> state
                            (assoc :http-fallback fb'
                                   :last-error cause)
                            (record-light-diag :light-update-http-retry))]
                [st1 [diag-retry
                      {:fx/type :fx/timer :op :schedule-http-retry
                       :delay-ms delay-ms
                       :generation cur-gen}]])

              ;; Failover to next relay origin (or exhaust cleanly to :watching)
              :else
              (failover-or-exhaust-http state ep cur-gen cause [] {:reset-range? (= 416 status)}))))

        :http-retry-timer-fired
        (if-not (contains? #{:fetching-https :fetching-https-range :fetching-manifest-chunks} (:phase state))
          (wrong-phase-result state :http-retry-timer-fired cur-gen)
          (let [pending (:pending-update state)
                active-cid (or (active-http-fetch-cid state) (:target-cid pending))
                target-ver (:target-version pending)
                fb (:http-fallback state)
                urls (vec (or (seq (:urls fb))
                              (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) active-cid)))
                relay-idx (long (:relay-index fb 0))
                cur-url (nth urls relay-idx (first urls))
                range-mode? (= :fetching-https-range (:phase state))]
            [state [{:fx/type :fx/send :op :fetch-bundle-blob
                     :cid active-cid
                     :url cur-url
                     :attempt (max 1 (long (:attempt fb 1)))
                     :range (when range-mode? (next-range-window fb))
                     :target-version target-ver
                     :proxy-url (:proxy-url state)
                     :generation cur-gen}]]))

        :http-range-chunk-fetched
        (if (not= :fetching-https-range (:phase state))
          (wrong-phase-result state :http-range-chunk-fetched cur-gen)
          (let [pending (:pending-update state)
                target-cid (:target-cid pending)
                target-ver (:target-version pending)
                status (long0 (:status event))
                fb (:http-fallback state)
                urls (vec (or (seq (:urls fb))
                              (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) target-cid)))
                relay-idx (long (:relay-index fb 0))
                cur-url (nth urls relay-idx (first urls))]
            (cond
              ;; Origin ignored Range header and sent full 200 OK body
              (= 200 status)
              (let [bs (:bytes event)
                    actual-cid (when (and bs (bytes? bs)) (sha256-hex bs))]
                (if (and target-cid actual-cid (= target-cid actual-cid))
                  (stage-verified-blob state ep cur-gen pending actual-cid bs)
                  (let [diag {:fx/type :fx/diagnose
                              :type :diagnose
                              :reason :light-update-hash-mismatch
                              :expected-cid target-cid
                              :actual-cid actual-cid
                              :generation cur-gen}
                        st1 (record-light-diag state :light-update-hash-mismatch)]
                    (failover-or-exhaust-http st1 ep cur-gen :light-update-hash-mismatch [diag] {:reset-range? true}))))

              ;; 206 Partial Content chunk
              (= 206 status)
              (let [start (long (or (:start event) -1))
                    end (long (or (:end event) -1))
                    total (long (or (:total-bytes event) -1))
                    chunk-bs (:bytes event)
                    chunk-len (if (and chunk-bs (bytes? chunk-bs))
                                #?(:clj (long (alength ^bytes chunk-bs))
                                   :cljs (long (.-byteLength chunk-bs)))
                                -1)
                    expected-off (long (:range-offset fb 0))
                    prev-total (:total-bytes fb)
                    norm-etag (normalize-etag-cid (:etag event))
                    prev-etag (normalize-etag-cid (:etag fb))
                    etag-conflict? (or (and prev-etag norm-etag (not= prev-etag norm-etag))
                                       (and norm-etag (valid-cid-64? norm-etag) (not= norm-etag target-cid)))
                    bounds-invalid? (or (not= start expected-off)
                                        (< end start)
                                        (<= chunk-len 0)
                                        (not= chunk-len (inc (- end start)))
                                        (<= total 0)
                                        (> total max-mesh-bundle-bytes)
                                        (> (inc end) total)
                                        (and (some? prev-total) (not= total (long prev-total))))]
                (if (or bounds-invalid? etag-conflict?)
                  (let [cause (if etag-conflict? :etag-mismatch :invalid-range-bounds)
                        diag {:fx/type :fx/diagnose
                              :type :diagnose
                              :reason :light-update-http-truncated
                              :cause cause
                              :relay cur-url
                              :generation cur-gen}
                        st1 (record-light-diag state :light-update-http-truncated)]
                    (failover-or-exhaust-http st1 ep cur-gen cause [diag] {:reset-range? true}))
                  (let [next-chunks (conj (vec (:received-chunks fb)) chunk-bs)
                        next-off (inc end)
                        fb' (assoc fb
                                   :urls urls
                                   :attempt 0
                                   :range-offset next-off
                                   :total-bytes total
                                   :received-chunks next-chunks
                                   :etag (or norm-etag prev-etag))]
                    (if (= next-off total)
                      (let [full-bytes (concat-byte-chunks next-chunks total)
                            actual-cid (sha256-hex full-bytes)]
                        (if (= actual-cid target-cid)
                          (stage-verified-blob (assoc state :http-fallback fb') ep cur-gen pending actual-cid full-bytes)
                          (let [diag {:fx/type :fx/diagnose
                                      :type :diagnose
                                      :reason :light-update-hash-mismatch
                                      :expected-cid target-cid
                                      :actual-cid actual-cid
                                      :generation cur-gen}
                                st1 (-> state
                                        (assoc :http-fallback fb' :last-error :light-update-hash-mismatch)
                                        (record-light-diag :light-update-hash-mismatch))]
                            (failover-or-exhaust-http st1 ep cur-gen :light-update-hash-mismatch [diag] {:reset-range? true}))))
                      [(assoc state :http-fallback fb')
                       [{:fx/type :fx/send :op :fetch-bundle-blob
                         :cid target-cid
                         :url cur-url
                         :attempt 1
                         :range (next-range-window fb')
                         :target-version target-ver
                         :proxy-url (:proxy-url state)
                         :generation cur-gen}]]))))

              :else
              (let [diag {:fx/type :fx/diagnose
                          :type :diagnose
                          :reason :light-update-http-truncated
                          :status status
                          :relay cur-url
                          :generation cur-gen}
                    st1 (record-light-diag state :light-update-http-truncated)]
                (failover-or-exhaust-http st1 ep cur-gen :unexpected-range-status [diag] {:reset-range? false})))))

        :blob-fetched
        (if-not (contains? #{:fetching-mesh :fetching-https :fetching-https-range :fetching-manifest-chunks} (:phase state))
          (wrong-phase-result state :blob-fetched cur-gen)
          (let [pending (:pending-update state)
                expected-cid (or (:target-cid pending) (normalize-hex (:cid event)))
                bs (:bytes event)
                actual-cid (when (and bs (bytes? bs)) (sha256-hex bs))]
            (cond
              ;; Phase 1: Reassembling individual verified chunks of a BIP-017a chunk manifest
              (= :fetching-manifest-chunks (:phase state))
              (let [asm (:manifest-assembly state)
                    idx (long (:next-index asm 0))
                    chunks (:chunks asm)
                    cur-chunk (nth chunks idx nil)
                    exp-chunk-cid (:cid cur-chunk)
                    exp-chunk-size (long0 (:size cur-chunk))
                    actual-size (long (if (and bs (bytes? bs)) (fressian/count-bytes bs) -1))]
                (if (and cur-chunk
                         actual-cid
                         (= actual-cid exp-chunk-cid)
                         (= actual-size exp-chunk-size))
                  (let [next-received (conj (vec (:received-chunks asm)) bs)
                        next-bytes (+ (long (:received-bytes asm 0)) actual-size)
                        next-idx (inc idx)
                        total-bytes (long (:total-bytes asm 0))]
                    (if (< next-idx (count chunks))
                      (let [next-chunk (nth chunks next-idx)
                            next-cid (:cid next-chunk)
                            fb (:http-fallback state)
                            next-urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) next-cid)
                            cur-relay-idx (long (min (max 0 (long (:relay-index fb 0)))
                                                     (max 0 (dec (count next-urls)))))
                            rotated-urls (if (pos? cur-relay-idx)
                                           (vec (concat (subvec next-urls cur-relay-idx)
                                                        (subvec next-urls 0 cur-relay-idx)))
                                           next-urls)
                            fb' (assoc fb
                                       :urls rotated-urls
                                       :relay-index 0
                                       :attempt 1)
                            asm' (assoc asm
                                        :next-index next-idx
                                        :received-chunks next-received
                                        :received-bytes next-bytes)
                            st1 (assoc state
                                       :manifest-assembly asm'
                                       :http-fallback fb'
                                       :last-error nil)]
                        [st1 [{:fx/type :fx/send :op :fetch-bundle-blob
                               :cid next-cid
                               :url (first rotated-urls)
                               :attempt 1
                               :range nil
                               :target-version (:target-version pending)
                               :proxy-url (:proxy-url state)
                               :generation cur-gen}]])
                      ;; All chunks received: reassemble and verify SHA-256 against signed :target-cid
                      (let [size-ok? (= next-bytes total-bytes)
                            full-bytes (when size-ok? (concat-byte-chunks next-received total-bytes))
                            final-cid (when full-bytes (sha256-hex full-bytes))
                            exp-final (:expected-total-cid asm)]
                        (if (and size-ok? final-cid (= final-cid exp-final))
                          (stage-verified-blob (assoc state :manifest-assembly nil) ep cur-gen pending final-cid full-bytes)
                          (let [diag {:fx/type :fx/diagnose
                                      :type :diagnose
                                      :reason :light-update-hash-mismatch
                                      :expected-cid exp-final
                                      :actual-cid final-cid
                                      :expected-bytes total-bytes
                                      :actual-bytes next-bytes
                                      :generation cur-gen}
                                st1 (-> state
                                        (assoc :phase :watching
                                               :pending-update nil
                                               :manifest-assembly nil
                                               :http-fallback (reset-http-fallback state [])
                                               :last-error :light-update-hash-mismatch)
                                        (update :generation inc)
                                        (record-light-diag :light-update-hash-mismatch))
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :light-update-hash-mismatch
                                                                                        :expected-cid exp-final
                                                                                        :actual-cid final-cid})]
                            [st2 [diag obs-eff]])))))
                  (let [diag {:fx/type :fx/diagnose
                              :type :diagnose
                              :reason :light-update-manifest-chunk-mismatch
                              :chunk-index idx
                              :expected-cid exp-chunk-cid
                              :actual-cid actual-cid
                              :expected-size exp-chunk-size
                              :actual-size actual-size
                              :generation cur-gen}
                        st1 (-> state
                                (assoc :last-error :light-update-manifest-chunk-mismatch)
                                (record-light-diag :light-update-manifest-chunk-mismatch))]
                    (failover-or-exhaust-http st1 ep cur-gen :manifest-chunk-mismatch [diag] {:reset-range? false}))))

              ;; Phase 2: Explicitly fetched manifest blob via :manifest-cid 404 fallback
              (true? (:fetching-manifest-blob? pending))
              (let [exp-man-cid (:manifest-cid pending)
                    man-res (when (and actual-cid (= actual-cid exp-man-cid))
                              (parse-and-validate-update-chunk-manifest bs expected-cid))]
                (if (and (:manifest? man-res) (:ok? man-res))
                  (begin-manifest-chunk-fetch state cur-gen pending man-res)
                  (reject-invalid-update-manifest
                   state ep cur-gen
                   {:cause (cond
                             (not= actual-cid exp-man-cid) :manifest-cid-mismatch
                             (nil? man-res) :not-a-chunk-manifest
                             :else (:error man-res))
                    :expected-manifest-cid exp-man-cid
                    :actual-cid actual-cid
                    :expected-target-cid expected-cid})))

              ;; Phase 3: Normal direct bundle match (fast path)
              (and expected-cid actual-cid (= expected-cid actual-cid))
              (stage-verified-blob state ep cur-gen pending actual-cid bs)

              ;; Phase 4: Direct response is a BIP-017a chunk manifest JSON blob
              :else
              (if-let [man-res (parse-and-validate-update-chunk-manifest bs expected-cid)]
                (if (:ok? man-res)
                  (begin-manifest-chunk-fetch state cur-gen pending man-res)
                  (reject-invalid-update-manifest state ep cur-gen (dissoc man-res :manifest? :ok?)))
                (let [diag {:fx/type :fx/diagnose
                            :type :diagnose
                            :reason :light-update-hash-mismatch
                            :expected-cid expected-cid
                            :actual-cid actual-cid}
                      st1 (-> state
                              (assoc :phase :watching
                                     :pending-update nil
                                     :manifest-assembly nil
                                     :http-fallback (reset-http-fallback state [])
                                     :last-error :light-update-hash-mismatch)
                              (update :generation inc)
                              (record-light-diag :light-update-hash-mismatch))
                      [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :light-update-hash-mismatch
                                                                              :expected-cid expected-cid
                                                                              :actual-cid actual-cid})]
                  [st2 [diag obs-eff]])))))

        :health-check-result
        (if (not= :health-checking (:phase state))
          (wrong-phase-result state :health-check-result cur-gen)
          (let [pending (:pending-update state)
                healthy? (and (true? (:healthy? event))
                              (not (false? (:connected? event)))
                              (not (false? (:syncing? event)))
                              (not (false? (:finalized-epoch-advancing? event)))
                              (not (false? (:balance-sane? event))))]
            (if healthy?
              (let [new-ver (or (:target-version pending) (:current-version state))
                    new-cid (or (:target-cid pending) (:current-cid state))
                    new-seq (long (or (:pointer-seq pending)
                                      (get-in pending [:pointer :seq])
                                      (:last-applied-seq state)
                                      (:active-config-seq state)
                                      0))
                    st1 (assoc state
                               :phase :watching
                               :current-version new-ver
                               :current-cid new-cid
                               :lkg-version new-ver
                               :lkg-cid new-cid
                               :active-config-seq new-seq
                               :last-applied-seq new-seq
                               :pending-update nil
                               :http-fallback (reset-http-fallback state [])
                               :last-error nil)
                    [st2 obs-eff] (light-update-obs-record st1 ep :verified {:version new-ver :cid new-cid})]
                [st2 [obs-eff]])
              (let [lkg-ver (:lkg-version state)
                    lkg-cid (:lkg-cid state)
                    failed-cid (or (:verified-cid pending) (:target-cid pending))
                    p-floor-gen (:persisted-floor-generation state)
                    lkg-rel-gen (:lkg-release-generation state)
                    lkg-rec? (true? (:lkg-recovery? event))
                    rollback-floor-blocked? (and (integer? p-floor-gen)
                                                 (integer? lkg-rel-gen)
                                                 (> (long p-floor-gen) (long lkg-rel-gen))
                                                 (not lkg-rec?))]
                (if rollback-floor-blocked?
                  (let [diag {:fx/type :fx/diagnose
                              :type :diagnose
                              :reason :mode-b-lkg-rollback-blocked
                              :code :mode-b-lkg-rollback-blocked
                              :lkg-version lkg-ver
                              :lkg-cid lkg-cid
                              :persisted-generation (long p-floor-gen)
                              :lkg-generation (long lkg-rel-gen)
                              :quarantined-cid failed-cid}
                        st1 (-> state
                                (assoc :phase :halted
                                       :last-rollback-cid failed-cid
                                       :pending-update nil
                                       :http-fallback (reset-http-fallback state [])
                                       :last-error :mode-b-floor-release-generation-mismatch)
                                (cond-> failed-cid (update :quarantined-cids (fnil conj #{}) failed-cid))
                                (update :generation inc)
                                (record-light-diag :mode-b-lkg-rollback-blocked))
                        [st2 obs-eff] (light-update-obs-record st1 ep :rollback-blocked
                                                               {:persisted-generation (long p-floor-gen)
                                                                :lkg-generation (long lkg-rel-gen)
                                                                :quarantined-cid failed-cid})]
                    [st2 [diag obs-eff]])
                  (let [diag {:fx/type :fx/diagnose
                              :type :diagnose
                              :reason :light-update-health-check-failed-rollback
                              :lkg-version lkg-ver
                              :lkg-cid lkg-cid
                              :quarantined-cid failed-cid}
                        st1 (-> state
                                (assoc :phase :watching
                                       :current-version lkg-ver
                                       :current-cid lkg-cid
                                       :last-rollback-cid failed-cid
                                       :pending-update nil
                                       :http-fallback (reset-http-fallback state [])
                                       :last-error :light-update-health-check-failed-rollback)
                                (update :rollback-count (fnil inc 0))
                                (cond-> failed-cid (update :quarantined-cids (fnil conj #{}) failed-cid))
                                (update :generation inc)
                                (record-light-diag :light-update-health-check-failed-rollback))
                        [st2 obs-eff] (light-update-obs-record st1 ep :rolled-back {:lkg-version lkg-ver
                                                                                    :lkg-cid lkg-cid
                                                                                    :quarantined-cid failed-cid})]
                    [st2 [{:fx/type :fx/host :op :restore-lkg-light-bundle
                           :lkg-version lkg-ver
                           :lkg-cid lkg-cid
                           :quarantined-cid failed-cid}
                          diag
                          obs-eff]]))))))

        [state []]))))

;; =============================================================================
;; 12. Shared 3-Shell Auto-Updater Config, Response Classifiers & Dispatcher
;; =============================================================================

(defn parse-persisted-updater-policy-str
  "Parses a persisted `updater-policy.edn` UTF-8 string across Node.js and JVM shells.
   Returns nil when `raw-str` is nil, a validated policy map on success, or
   `{:corrupt-fields [:unparseable|:read-error]}` on failure."
  [raw-str]
  (when (some? raw-str)
    (try
      (let [raw (edn/read-string raw-str)]
        (or (parse-persisted-updater-policy raw)
            {:corrupt-fields [:unparseable]}))
      (catch #?(:clj Exception :cljs :default) _
        {:corrupt-fields [:read-error]}))))

(defn build-updater-init-config
  "Normalizes Node light-node, Node full-node, and JVM updater options into the map
   consumed by `init-light-updater-state`."
  [{:keys [node-id artifact-role current-version current-cid pointer-url
           force-http? prefer-manifest-first? trusted-deploy-authorities
           pinned-version proxy-url poll-interval-ms crl-url relay-origins
           last-applied-seq require-pqc-identity? enforce-deploy-quorum?
           deploy-channel deploy-grace-until-epoch max-config-seq-floor-jump
           revoked-deploy-authorities min-config-seq-floor persisted-policy]}]
  (cond-> {:node-id (if (keyword? node-id) (name node-id) (str (or node-id "node")))
           :artifact-role (or artifact-role :light-node)
           :current-version current-version
           :current-cid current-cid
           :pointer-url pointer-url
           :force-http? (boolean force-http?)
           :trusted-deploy-authorities trusted-deploy-authorities
           :pinned-version pinned-version
           :poll-interval-ms (max 5000 (long (or poll-interval-ms 60000)))}
    (some? prefer-manifest-first?) (assoc :prefer-manifest-first? (boolean prefer-manifest-first?))
    (some? proxy-url) (assoc :proxy-url proxy-url)
    (non-blank-str? crl-url) (assoc :crl-url crl-url)
    (some? relay-origins) (assoc :relay-origins relay-origins)
    (some? last-applied-seq) (assoc :last-applied-seq last-applied-seq)
    (some? require-pqc-identity?) (assoc :require-pqc-identity? (boolean require-pqc-identity?))
    (some? enforce-deploy-quorum?) (assoc :enforce-deploy-quorum? (boolean enforce-deploy-quorum?))
    (some? deploy-channel) (assoc :deploy-channel deploy-channel)
    (some? deploy-grace-until-epoch) (assoc :deploy-grace-until-epoch deploy-grace-until-epoch)
    (some? max-config-seq-floor-jump) (assoc :max-config-seq-floor-jump max-config-seq-floor-jump)
    (seq revoked-deploy-authorities) (assoc :revoked-deploy-authorities (set revoked-deploy-authorities))
    (some? min-config-seq-floor) (assoc :min-config-seq-floor min-config-seq-floor)
    (some? persisted-policy) (assoc :persisted-policy persisted-policy)))

(defn build-updater-init-config-from-opts
  "Extracts updater config keys directly from a node config/CLI `opts` map merged with `overrides`."
  [opts overrides]
  (build-updater-init-config
   (merge
    {:pointer-url (:auto-update-pointer opts)
     :force-http? (:auto-update-force-http? opts)
     :pinned-version (:pin-version opts)
     :poll-interval-ms (:auto-update-interval-ms opts)
     :crl-url (:deploy-crl-url opts)}
    (into {}
          (remove (comp nil? val))
          (select-keys opts [:last-applied-seq :require-pqc-identity? :enforce-deploy-quorum?
                             :deploy-channel :deploy-grace-until-epoch :max-config-seq-floor-jump
                             :revoked-deploy-authorities :min-config-seq-floor :relay-origins
                             :force-http? :pinned-version :poll-interval-ms :crl-url :pointer-url
                             :prefer-manifest-first? :proxy-url]))
    overrides)))

(defn classify-updater-pointer-response
  "Pure classifier for `:fetch-pointer` HTTP responses shared across Node light/full and JVM shells."
  [{:keys [res pointer-url trusted-deploy-authorities mesh-connected? epoch generation]}]
  (if (and (:ok? res) (bytes? (:bytes res)))
    (let [ptr (try (edn/read-string (fressian/bytes->utf8 (:bytes res)))
                   (catch #?(:clj Exception :cljs :default) _ nil))]
      (if (map? ptr)
        {:ok? true
         :pointer ptr
         :verified-config-pointer? (boolean (:ok? (verify-config-pointer
                                                   {:trusted-deploy-authorities trusted-deploy-authorities}
                                                   ptr {:check-seq? false})))
         :event (cond-> {:type :pointer-seen
                         :pointer ptr
                         :pointer-url pointer-url
                         :mesh-connected? (boolean mesh-connected?)
                         :generation generation}
                  (and (integer? epoch) (pos? epoch)) (assoc :epoch epoch))}
        {:ok? false
         :reason :malformed-pointer-edn
         :error-str "malformed-pointer-edn"
         :url pointer-url}))
    {:ok? false
     :reason :fetch-pointer-failed
     :error-str (or (:error res) (str "fetch-pointer-http-" (or (:status res) "err")))
     :status (:status res)
     :error (:error res)
     :url pointer-url}))

(defn classify-updater-crl-response
  "Pure classifier for `:fetch-crl` HTTP responses shared across Node light/full and JVM shells."
  [{:keys [res crl-url from-poll? epoch generation]}]
  (let [fp? (boolean from-poll?)
        with-ep (fn [ev] (cond-> ev (some? epoch) (assoc :epoch epoch)))]
    (if (and (:ok? res) (bytes? (:bytes res)))
      (let [crl (try (edn/read-string (fressian/bytes->utf8 (:bytes res)))
                     (catch #?(:clj Exception :cljs :default) _ nil))]
        (if (map? crl)
          {:ok? true
           :crl crl
           :event (with-ep {:type :apply-crl
                            :crl crl
                            :from-poll? fp?
                            :generation generation})}
          {:ok? false
           :reason :malformed-crl-edn
           :url crl-url
           :event (with-ep {:type :crl-fetch-failed
                            :reason :malformed-crl-edn
                            :url crl-url
                            :from-poll? fp?
                            :generation generation})}))
      {:ok? false
       :reason :fetch-crl-failed
       :url crl-url
       :status (:status res)
       :error (:error res)
       :event (with-ep {:type :crl-fetch-failed
                        :reason (or (:error res) :fetch-crl-failed)
                        :url crl-url
                        :from-poll? fp?
                        :generation generation})})))

(defn classify-updater-blob-response
  "Pure classifier for `:fetch-bundle-blob` HTTP responses (206 Content-Range, 200 fallback,
   direct blob, or error/mid-body abort) shared across Node light/full and JVM shells."
  [{:keys [res cid range-vec generation url]}]
  (cond
    (and range-vec (:ok? res) (= 206 (:status res)))
    (if-let [cr (parse-content-range (:content-range res))]
      {:ok? true
       :stage-bytes? false
       :event {:type :http-range-chunk-fetched
               :status 206
               :start (:start cr)
               :end (:end cr)
               :total-bytes (:total-bytes cr)
               :bytes (:bytes res)
               :etag (:etag res)
               :generation generation}}
      {:ok? false
       :stage-bytes? false
       :diagnose? false
       :event {:type :blob-fetch-failed
               :cid cid
               :status 206
               :reason :malformed-content-range
               :generation generation}})

    (and range-vec (:ok? res) (= 200 (:status res)))
    {:ok? true
     :stage-bytes? true
     :bytes (:bytes res)
     :event {:type :http-range-chunk-fetched
             :status 200
             :bytes (:bytes res)
             :generation generation}}

    (:ok? res)
    {:ok? true
     :stage-bytes? true
     :bytes (:bytes res)
     :event {:type :blob-fetched
             :cid cid
             :bytes (:bytes res)
             :generation generation}}

    :else
    {:ok? false
     :stage-bytes? false
     :diagnose? true
     :diagnose-detail {:reason :fetch-bundle-blob-failed
                       :cid cid
                       :url url
                       :status (:status res)
                       :error (:error res)}
     :event (cond-> {:type :blob-fetch-failed
                     :cid cid
                     :status (:status res)
                     :reason (or (:error res) :http-fetch-failed)
                     :aborted-mid-body? (true? (:aborted-mid-body? res))
                     :received-bytes (long0 (:received-bytes res))
                     :generation generation}
              (:total-bytes res) (assoc :total-bytes (:total-bytes res))
              (:partial-bytes res) (assoc :partial-bytes (:partial-bytes res))
              (:etag res) (assoc :etag (:etag res)))}))

(defn dispatch-updater-effect!
  "Shared IO-injected effect dispatcher for `reduce-light-update-tick` across Node light-node,
   Node full-node, and JVM updater shells, backed by `kernel-exec/exec-effects!`."
  [eff io dispatch!]
  (let [read-ep #(when-let [f (:read-epoch io)] (f))
        opt-call (fn [k & args] (when-let [f (get io k)] (apply f args)))]
    (kernel-exec/exec-effects!
     [eff]
     {:fetch-pointer
      (fn [{:keys [generation proxy-url]}]
        (let [p-url (:pointer-url io)]
          ((:fetch-http! io)
           p-url {:proxy-url proxy-url :timeout-ms 15000}
           (fn [res]
             (let [cls (classify-updater-pointer-response
                        {:res res :pointer-url p-url
                         :trusted-deploy-authorities (:trusted-deploy-authorities io)
                         :mesh-connected? (boolean (opt-call :mesh-connected?))
                         :epoch (read-ep) :generation generation})]
               (if (:ok? cls)
                 (do (opt-call :on-pointer-ok! cls) (dispatch! (:event cls)))
                 (opt-call :on-pointer-error! cls)))))))

      :fetch-crl
      (fn [{:keys [crl-url proxy-url from-poll? generation]}]
        (when (non-blank-str? crl-url)
          ((:fetch-http! io)
           crl-url {:proxy-url proxy-url :timeout-ms 15000}
           (fn [res]
             (let [cls (classify-updater-crl-response
                        {:res res :crl-url crl-url :from-poll? from-poll?
                         :epoch (read-ep) :generation generation})]
               (when-not (:ok? cls) (opt-call :on-crl-error! cls))
               (dispatch! (:event cls)))))))

      :persist-updater-policy
      #(when (map? (:policy %)) (opt-call :persist-policy! (:policy %)))

      :fetch-bundle-mesh-chunks
      #(opt-call :fetch-mesh-chunks! % dispatch!)

      :schedule-http-retry
      (fn [{:keys [generation delay-ms]}]
        (opt-call :schedule-retry! (max 100 (long (or delay-ms 1000)))
                  #(dispatch! {:type :http-retry-timer-fired :generation generation})))

      :fetch-bundle-blob
      (fn [{:keys [generation cid range url proxy-url]}]
        (let [blob-url (or url (build-blob-fetch-url (:pointer-url io) cid))]
          ((:fetch-http! io)
           blob-url {:proxy-url proxy-url :timeout-ms (if range 15000 30000) :range range}
           (fn [res]
             (let [cls (classify-updater-blob-response
                        {:res res :cid cid :range-vec range :generation generation :url blob-url})]
               (when (:stage-bytes? cls) (opt-call :set-staged-bytes! (:bytes cls)))
               (when (:diagnose? cls) (opt-call :on-blob-error! (:diagnose-detail cls)))
               (dispatch! (:event cls)))))))

      :stage-light-bundle #(opt-call :stage-bundle! %)
      :atomic-swap-and-restart-light-node #(opt-call :atomic-swap! % dispatch!)
      :restore-lkg-light-bundle #(opt-call :restore-lkg! %)
      :diagnose #(opt-call :on-diagnose! %)
      :obs-record #(opt-call :on-obs-record! %)})))
