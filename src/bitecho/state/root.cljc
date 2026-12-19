(ns bitecho.state.root
  "BIP-028 Phase 1-3: Pure Sans-IO Unified Namespaced State Root (`{:core/* ... :shell/* ...}`),
   Registered Persistence Sanitizer, 3-Question Resource Registry Contract (`{:bound :reaper :destroy!}`),
   Fail-Visible Telemetry Reader (`nil` + `:telemetry-source-missing`, NEVER `0`),
   Memory Accounting Delta (`unattributed_array_buffers_bytes` & `unattributed_rss_bytes_heuristic`),
   60s CAS-retry instrumentation, CI top-level atom inventory scanner,
   and bounded HTTP waiter / SMTP line buffer guards.
   Conforms strictly to AGENTS.md Rules 1, 2, 4, and 5."
  (:require [clojure.string :as str]))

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
          [{:effect :close-peer
            :peer-id peer-id
            :entry old-entry
            :reason :peer-overwritten}
           {:effect :diagnose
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
            [{:effect :close-peer
              :peer-id evicted-id
              :entry evicted-entry
              :reason :peer-cap-evicted}
             {:effect :diagnose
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
    :storage-read-cache})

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
    [root [{:effect :diagnose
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
      (let [eff {:effect :diagnose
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
         [{:effect :diagnose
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
           [{:effect :diagnose
             :type :diagnose
             :reason :stale-scratch-buffer-release
             :event-generation gen
             :current-generation (:generation st)}]]))

      [st {:ok? false} [{:effect :diagnose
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
                  [{:effect :diagnose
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
       [cur-map false [{:effect :diagnose
                        :reason :http-waiter-per-pubkey-cap-exceeded
                        :pubkey pk
                        :cap max-pk}]]

       (>= total-cnt max-global)
       [cur-map false [{:effect :diagnose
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
        :effects [{:effect :diagnose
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
               [{:effect :diagnose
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
