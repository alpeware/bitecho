(ns bitecho.architecture-invariants-test
  "Gap Analysis #3 — Ratchet v3 Architectural Invariants & Anti-Gaming CI Gate.

   JVM-only `^:fast` CI gate complementing `bitecho.homoiconic-compression-ratchet-test`
   (Ratchet v2). Measures architectural intent rather than spelling:
   - `primitive-prod-callers`: qualified production callers of target-architecture primitives.
   - `mutable-cells`: ALL mutable cell types (`atom`, `volatile!`, `make-io-cell`,
     `*-atom-cursor`, `root-path-cursor`, `AtomicReference.`, `alter-var-root`,
     non-interop `set!`, `defonce ^:dynamic`).
   - `effect-executors-broad`: broad executor detection (name regex, `exec-effects!`
     callers, or effect-seq tag-dispatch loops).
   - `legacy-effect-shapes`: `{:effect ...}`, `(assoc ... :effect ...)`,
     `{:keys [effect]}` destructures (C1 pattern), `:type :diagnose`, `:kind <kw>`,
     and `:net-envelopes`/`:stdout-events`/`:response` keys.
   - `fx-op-vocabulary`: distinct `(:fx/type, :op)` pairs + unregistered `:fx/*` families.
   - `kernel-clock-rng`: extended P9 wall-clock/RNG purity across all pure kernel domains.
   - `dup-names-ge2`: P10 at threshold `>= 2` files INCLUDING `(def f (fn ...))` / `#(...)`.
   - `diag-writes`: `:diagnostics` writes + `bump-diag` + `*diag*` helper defs.
   - `dropped-effects`: `(:state (transition ...))` drops + `:_` state-map keys.
   - `pointer-table-writers`, `cell-legacy-branches`, `v2-projection-sites`,
     `v1-fallback-decodes`, `unbounded-wire-decodes`, `raw-signing-calls`,
     `pipe-signing-strings`, `legacy-adapter-bypass`, `revocation-stores`,
     `domain-fns-in-config`.
   - Core-to-Shell Snapshot Effect Coverage (Prism 369): every `(:fx/type, :op)` emitted
     by `snapshot/core.cljc` verified against JVM (`shell/mesh.clj`) and Node.js
     (`shell/kernel_exec.cljc` + `full_node_main.cljs`).
   - Rule 1 `clojure.test.check` `defspec`s proving scanner anti-gaming invariants."
  (:require [bitecho.fx :as fx]
            [bitecho.homoiconic-compression-ratchet-test :as ratchet]
            [bitecho.schema :as schema]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [edamame.core :as e]))

;; =============================================================================
;; Ratchet v3 Ceilings (Exact GREEN-at-current, zero slack, monotonic)
;; =============================================================================

(def ^:const ratchets-v3
  "Exact GREEN-at-current ceilings for Gap Analysis #3 §6 architectural invariants
   (zero slack, monotonic — tightened in BIP-068 Wave 1:
   mutable-cells 243->167 [crypto-atoms 71->0, puzzle-ops alter-var-root 2->0,
   non-interop-set 10->8, defonce-dynamic 1->0];
   BIP-068 Wave 2A: legacy-kind-maps 207->0, legacy-effect-shapes 422->215;
   BIP-068 Wave 2B: legacy-return-keys 215->31, effect-executors-broad 72->10,
   diag-writes 734->512)."
  {:max-zero-caller-primitives 2
   :max-mutable-cells 167
   :max-effect-executors-broad 10
   :max-legacy-effect-shapes 31
   :max-fx-op-pairs 131
   :max-fx-unregistered-families 0
   :max-kernel-clock-rng 0
   :max-dup-names-ge2 239
   :max-re-export-aliases 26
   :max-diag-writes 512
   :max-dropped-effect-calls 0
   :max-underscore-state-keys 0
   :max-pointer-table-writers 0
   :max-cell-legacy-branches 0
   :max-v2-projection-sites 0
   :max-v1-fallback-decodes 0
   :max-unbounded-wire-decodes 0
   :max-raw-signing-calls 235
   :max-pipe-signing-strings 59
   :max-legacy-adapter-bypass 0
   :max-revocation-stores 19
   :max-domain-fns-in-config 0
   :max-node-unhandled-snapshot-ops 0
   :max-jvm-unhandled-snapshot-ops 0
   :max-verb-registry-any-fields 0
   :max-wire-ingress-decoders 1
   :max-wal-replay-implementations 1
   :max-gateway-reducers 0
   :max-payment-hwm-writers 1
   :max-unhandled-emitted-fx-ops 55
   :max-light-node-unhandled-lifecycle-ops 0
   :max-raw-peer-mesh-sends 0
   :max-core-shell-requires 2})

;; =============================================================================
;; Constants & Domain Specs
;; =============================================================================

(def target-primitives
  "Declared target-architecture primitives tracked by `primitive-prod-callers`."
  {:envelope-v2-msg-id {:ns 'bitecho.rpc.envelope-v2 :names #{"envelope-v2-msg-id"}}
   :advance-hop {:ns 'bitecho.rpc.envelope-v2 :names #{"advance-hop"}}
   :tree-v1-adapter {:ns 'bitecho.storage.chunk-constants
                     :names #{"chunk-manifest-v1->tree-v1"
                              "tree-v1->chunk-manifest-v1"
                              "validate-tree-v1"
                              "tree-v1-cid"}}
   :record->entity-envelope {:ns 'bitecho.index.entity-envelope :names #{"record->entity-envelope"}}
   :principal/prove {:ns 'bitecho.crypto.principal :names #{"prove"}}
   :grant/issue-grant {:ns 'bitecho.core.grant :names #{"issue-grant"}}
   :create-runtime {:ns 'bitecho.runtime :names #{"create-runtime"}}
   :step-and-exec! {:ns 'bitecho.shell.kernel-exec :names #{"step-and-exec!"}}
   :transition-persist {:ns 'bitecho.kernel :names #{"transition-persist"}}})

(def ^:private dup-allowlist
  #{"transition" "-main" "decode"})

(def ^:private extended-kernel-prefixes
  ["src/bitecho/core/"
   "src/bitecho/hub/"
   "src/bitecho/economy/"
   "src/bitecho/cap/"
   "src/bitecho/state/"
   "src/bitecho/deploy/"
   "src/bitecho/governance/"
   "src/bitecho/circles/"
   "src/bitecho/streamlet/"
   "src/bitecho/storage/"
   "src/bitecho/sieve/"
   "src/bitecho/physics/"])

(def ^:private extended-kernel-exact
  #{"src/bitecho/state_machine.cljc"
    "src/bitecho/kernel.cljc"
    "src/bitecho/fx.cljc"
    "src/bitecho/schema.cljc"
    "src/bitecho/shell/runtime_adapter.cljc"})

(defn extended-kernel-pure-file?
  "Returns true iff `path` is in the extended Ratchet v3 pure kernel scope."
  [path]
  (or (contains? extended-kernel-exact path)
      (boolean (some #(str/starts-with? path %) extended-kernel-prefixes))))

(def ^:private clock-rng-exact-syms
  #{'Instant/now
    'java.time.Instant/now
    'System/nanoTime
    'java.lang.System/nanoTime
    'System/currentTimeMillis
    'java.lang.System/currentTimeMillis
    'js/Date.now
    'js/require
    'Math/random
    'java.lang.Math/random
    'js/Math.random
    'SecureRandom.
    'java.security.SecureRandom.})

(def ^:private clock-rng-zero-arg-ctors
  #{'Date. 'java.util.Date. 'js/Date.})

(def ^:private clock-rng-call-heads
  #{"rand" "rand-int" "rand-nth" "random-uuid"})

(def ^:private clock-rng-new-zero-arg-classes
  #{'Date 'java.util.Date 'js/Date})

(def ^:private clock-rng-new-always-classes
  #{'SecureRandom 'java.security.SecureRandom})

(def ^:private pointer-table-exact-keys
  #{:pointers :artifact-pointers :storage-pointers})

(def ^:private raw-signing-fn-names
  #{"canonical-signing-bytes" "sign-canonical" "verify-canonical"})

(def ^:private write-ops
  #{'assoc 'assoc-in 'update 'update-in 'dissoc})

;; =============================================================================
;; Pure AST Helpers (Single-Pass, Unquoted Code Walk)
;; =============================================================================

(defn walk-code
  "Pre-order traversal over an `edamame` AST form skipping `(quote ...)` data
   literals, recursing into `ReaderConditional` before `coll?`."
  [form f]
  (when-not (and (seq? form) (= 'quote (first form)))
    (f form)
    (cond
      (reader-conditional? form)
      (walk-code (:form form) f)

      (coll? form)
      (doseq [el form]
        (walk-code el f)))))

(defn extract-ns-aliases
  "Extracts `[ns-sym {alias-str -> target-ns-sym}]` from top-level `forms`."
  [forms]
  (when-let [ns-form (first (filter #(and (seq? %) (= 'ns (first %))) forms))]
    (let [ns-sym (second ns-form)
          aliases (volatile! {})]
      (letfn [(collect-spec [spec prefix]
                (when (or (vector? spec) (seq? spec))
                  (let [head (first spec)]
                    (when (symbol? head)
                      (if (and (> (count spec) 1)
                               (or (symbol? (second spec)) (vector? (second spec))))
                        (doseq [sub (rest spec)]
                          (collect-spec sub head))
                        (let [full-ns (if prefix (symbol (str prefix "." (name head))) head)]
                          (loop [xs (rest spec)]
                            (when (seq xs)
                              (if (and (= :as (first xs)) (symbol? (second xs)))
                                (vswap! aliases assoc (name (second xs)) full-ns)
                                (recur (rest xs)))))))))))
              (walk-clause [clause]
                (cond
                  (reader-conditional? clause)
                  (doseq [branch (take-nth 2 (rest (:form clause)))]
                    (walk-clause branch))

                  (and (seq? clause) (#{:require :require-macros} (first clause)))
                  (doseq [spec (rest clause)]
                    (if (reader-conditional? spec)
                      (doseq [branch (take-nth 2 (rest (:form spec)))]
                        (if (and (sequential? branch) (not (symbol? (first branch))))
                          (doseq [s branch] (collect-spec s nil))
                          (collect-spec branch nil)))
                      (collect-spec spec nil)))))]
        (doseq [clause (nnext ns-form)]
          (walk-clause clause)))
      [ns-sym @aliases])))

(defn- expand-top-level-defs
  "Extracts top-level `(defn ...)`, `(defn- ...)`, and `(def ...)` forms,
   recursing into `#?(...)` and `(do ...)`."
  [forms]
  (let [acc (transient [])]
    (letfn [(step [f]
              (cond
                (reader-conditional? f)
                (doseq [branch (take-nth 2 (rest (:form f)))]
                  (step branch))

                (and (seq? f) (= 'do (first f)))
                (doseq [sub (rest f)]
                  (step sub))

                (and (seq? f)
                     (#{'defn 'defn- 'def} (first f))
                     (symbol? (second f)))
                (conj! acc f)))]
      (doseq [f forms] (step f)))
    (persistent! acc)))

(defn- def-lambda?
  "Returns true iff `form` is `(def sym (fn ...))` or `(def sym #(...))` (parsed as `fn*`)."
  [form]
  (and (seq? form)
       (= 'def (first form))
       (symbol? (second form))
       (let [val-form (last form)]
         (and (seq? val-form)
              (#{'fn 'fn*} (first val-form))))))

(defn- re-export-alias?
  "Returns true iff `form` is `(def sym qualified/sym)` (a pure var alias)."
  [form]
  (and (seq? form)
       (= 'def (first form))
       (symbol? (second form))
       (let [val-form (last form)]
         (and (symbol? val-form)
              (some? (namespace val-form))))))

(defn collect-fn-def-names
  "Collects `{:fn-names #{...} :re-export-aliases #{...}}` from `forms`.
   Catches `defn`, `defn-`, AND `(def f (fn ...))` / `(def f #(...))`."
  [forms]
  (let [defs (expand-top-level-defs forms)
        fn-names (volatile! #{})
        aliases (volatile! #{})]
    (doseq [d defs]
      (let [hd (first d)
            nm (name (second d))]
        (cond
          (#{'defn 'defn-} hd)
          (vswap! fn-names conj nm)

          (def-lambda? d)
          (vswap! fn-names conj nm)

          (re-export-alias? d)
          (vswap! aliases conj nm))))
    {:fn-names @fn-names
     :re-export-aliases @aliases}))

;; =============================================================================
;; Focused Pure Scanners (Testable Directly via Rule 1 defspecs)
;; =============================================================================

(defn scan-mutable-cells
  "Pure scanner counting ALL mutable cell types in `forms`:
   `atom`, `volatile!`, `make-io-cell`, `*-atom-cursor`/`root-path-cursor`,
   `AtomicReference.`, `alter-var-root`, non-interop `set!`, `defonce ^:dynamic`."
  [forms]
  (let [counts (volatile! {:atom 0
                           :volatile 0
                           :io-cell 0
                           :cursor 0
                           :atomic-ref 0
                           :alter-var-root 0
                           :non-interop-set 0
                           :defonce-dynamic 0})]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (when (seq? x)
           (let [hd (first x)
                 hd-name (when (symbol? hd) (name hd))]
             (cond
               (= 'atom hd)
               (vswap! counts update :atom inc)

               (= 'volatile! hd)
               (vswap! counts update :volatile inc)

               (= "make-io-cell" hd-name)
               (vswap! counts update :io-cell inc)

               (and hd-name
                    (or (= "root-path-cursor" hd-name)
                        (re-find #"-atom-cursor!?$" hd-name)))
               (vswap! counts update :cursor inc)

               (or (= 'AtomicReference. hd)
                   (= 'java.util.concurrent.atomic.AtomicReference. hd)
                   (and (= 'new hd)
                        (#{'AtomicReference 'java.util.concurrent.atomic.AtomicReference} (second x))))
               (vswap! counts update :atomic-ref inc)

               (or (= "alter-var-root" hd-name)
                   (= "alter-var-root!" hd-name))
               (vswap! counts update :alter-var-root inc)

               ;; Non-interop set!: (set! *var* val), NOT (set! (.-prop obj) val)
               (and (= 'set! hd) (symbol? (second x)))
               (vswap! counts update :non-interop-set inc)

               (and (= 'defonce hd)
                    (symbol? (second x))
                    (true? (:dynamic (meta (second x)))))
               (vswap! counts update :defonce-dynamic inc)))))))
    (let [m @counts]
      (assoc m :total (reduce + 0 (vals m))))))

(def ^:private legacy-kind-alias-keys
  "Vector 2356 anti-gaming: alias keys that must NEVER be used to disguise a legacy
   effect map and evade `:legacy-kind-maps` detection."
  #{:effect-kind :fx-kind :cmd-kind :action-kind :op-kind :event-kind})

(def ^:private non-effect-domain-kind-allowlist
  "BIP-068 Wave 2A (Vector 2356): Closed, audited registry of genuine non-effect domain
   value structs (protocol descriptors, policy ASTs, WAL records, HTTP route/gate results,
   query plans, tracker items) that legitimately use `:kind <kw>` without `:fx/type`.
   - Any `:kind <kw>` outside this closed per-file set (and without a canonical `:fx/type`
     in `fx/effect-families`) is counted as `:legacy-kind-maps`.
   - Any map with `:type \"diagnose\"` or `:type :diagnose` without `:fx/type :fx/diagnose`
     is ALWAYS counted (even in allowlisted files).
   - Any map using a disguised alias key in `legacy-kind-alias-keys` without canonical
     `:fx/type` is ALWAYS counted (zero exceptions)."
  {"src/bitecho/cap/witness.cljc" #{:committee :batch}
   "src/bitecho/core/grant.cljc" #{:none :cap-ech :bps :vault-spend}
   "src/bitecho/core/infra.cljc" #{:static-public-web :public-blob-cid
                                   :public-web-pointer-target :authenticated-keybox-target}
   "src/bitecho/core/storage.cljc" #{:raw-bytes}
   "src/bitecho/crypto/principal.cljc" #{:pubkey :threshold :self-path-owner :any-of}
   "src/bitecho/host/core.cljc" #{:os :runtime :app}
   "src/bitecho/hub/messaging.cljc" #{:broadcast}
   "src/bitecho/hub/session.cljc" #{:direct}
   "src/bitecho/hub/storage.cljc" #{:storage :artifact :anchor :bip
                                    :artifact-list :artifact-cid :artifact-path
                                    :storage-path :storage-list
                                    :capability-resolve :capability :capability-list :ok}
   "src/bitecho/index/artifact_browser.cljc" #{:cid :pointer}
   "src/bitecho/index/tracker.cljc" #{:gap :issue}
   "src/bitecho/rpc/envelope_v2.cljc" #{:validator :peer :subnet :broadcast
                                        :receive-gossip :data :vote
                                        :env2 :env2-wire :env2-consensus
                                        :env2-signed :env2-v1-retired :env2-negative}
   "src/bitecho/rpc/pipeline.cljc" #{:release :reserve :commit :escrow-settled}
   "src/bitecho/rpc/server_ctx.cljc" #{:reserve :commit}
   "src/bitecho/shell/server_shared.cljc" #{:enforcement :pressure :staged-missing :quota :auth}
   "src/bitecho/transport/peer_rpc.cljc" #{:peer}
   "src/bitecho/transport/rpc.cljc" #{:peer}})

(defn- canonical-fx-type?
  [v]
  (and (keyword? v) (contains? fx/effect-families v)))

(defn legacy-kind-map?
  "Vector 2356 anti-gaming classifier returning true iff map literal `m` in `path`
   is a legacy or disguised `:kind` effect map."
  [path m]
  (if (canonical-fx-type? (get m :fx/type))
    false
    (let [has-alias? (boolean (some (fn [ak] (and (contains? m ak) (keyword? (get m ak))))
                                    legacy-kind-alias-keys))
          kval (get m :kind)
          has-kind? (and (contains? m :kind) (keyword? kval))
          diag-type? (contains? #{"diagnose" :diagnose} (get m :type))]
      (cond
        has-alias? true
        (and has-kind? diag-type?) true
        has-kind? (not (contains? (get non-effect-domain-kind-allowlist path) kval))
        :else false))))

(def ^:private always-legacy-return-keys
  #{:net-envelopes :stdout-events})

(def ^:private reducer-return-context-keys
  #{:state :effects :net-envelopes :stdout-events})

(defn- legacy-response-map?
  "Returns true iff map literal `m` uses `:response` as a legacy reducer/effect return
   map (rather than a canonical `:fx/*` effect or a non-effect wire/HTTP/RPC/CLI data struct)."
  [m]
  (and (contains? m :response)
       (not (canonical-fx-type? (get m :fx/type)))
       (boolean (some #(contains? m %) reducer-return-context-keys))))

(defn scan-legacy-effect-shapes
  "Pure scanner counting legacy effect shapes in `forms`:
   - `:effect` in map literals or `assoc`/`assoc-in`
   - `{:keys [... effect ...]}` destructures (the C1 pattern!)
   - `:type :diagnose` in map literals or `assoc`
   - legacy/disguised `:kind <kw>` (or alias keys like `:event-kind`/`:effect-kind`)
     without canonical `:fx/type` (excluding audited non-effect domain value structs)
   - `:net-envelopes` / `:stdout-events` anywhere, or `:response` in reducer/effect return maps."
  [path forms]
  (let [counts (volatile! {:effect-maps-and-assocs 0
                           :effect-destructures 0
                           :legacy-type-diagnose 0
                           :legacy-kind-maps 0
                           :legacy-return-keys 0})]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (when (map? x)
           (when (and (contains? x :effect)
                      (not (and (= path "src/bitecho/schema.cljc")
                                (= :map (get x :effect)))))
             (vswap! counts update :effect-maps-and-assocs inc))
           (when (and (contains? x :keys)
                      (vector? (get x :keys))
                      (some #(= 'effect %) (get x :keys)))
             (vswap! counts update :effect-destructures inc))
           (when (= :diagnose (get x :type))
             (vswap! counts update :legacy-type-diagnose inc))
           (when (legacy-kind-map? path x)
             (vswap! counts update :legacy-kind-maps inc))
           (doseq [rk always-legacy-return-keys]
             (when (contains? x rk)
               (vswap! counts update :legacy-return-keys inc)))
           (when (legacy-response-map? x)
             (vswap! counts update :legacy-return-keys inc)))
         (when (seq? x)
           (let [hd (first x)]
             (when (= 'assoc hd)
               (let [kvs (partition 2 (drop 2 x))
                     kv-map (into {} (keep (fn [[k v]] (when (keyword? k) [k v])) kvs))
                     canonical-assoc? (canonical-fx-type? (get kv-map :fx/type))]
                 (doseq [[k v] kvs]
                   (when (= :effect k)
                     (vswap! counts update :effect-maps-and-assocs inc))
                   (when (and (= :type k) (= :diagnose v))
                     (vswap! counts update :legacy-type-diagnose inc))
                   (when (and (not canonical-assoc?)
                              (keyword? v)
                              (or (contains? legacy-kind-alias-keys k)
                                  (and (= :kind k)
                                       (or (contains? #{"diagnose" :diagnose} (get kv-map :type))
                                           (not (contains? (get non-effect-domain-kind-allowlist path) v))))))
                     (vswap! counts update :legacy-kind-maps inc))
                   (when (or (always-legacy-return-keys k)
                             (and (= :response k)
                                  (not canonical-assoc?)
                                  (some #(contains? kv-map %) reducer-return-context-keys)))
                     (vswap! counts update :legacy-return-keys inc)))))
             (when (and (#{'assoc-in 'update 'update-in} hd)
                        (some #(or (always-legacy-return-keys %)
                                   (and (vector? %) (some always-legacy-return-keys %)))
                              (rest x)))
               (vswap! counts update :legacy-return-keys inc)))))))
    (let [m @counts]
      (assoc m :total (reduce + 0 (vals m))))))

(defn scan-kernel-clock-rng
  "Pure extended P9 scanner detecting wall-clock and unseeded RNG calls in `forms`."
  [path forms]
  (let [hits (volatile! [])]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (cond
           (and (symbol? x) (clock-rng-exact-syms x))
           (vswap! hits conj [path x])

           (and (symbol? x)
                (= "random-bytes" (name x))
                (#{"crypto" "bitecho.crypto"} (namespace x)))
           (vswap! hits conj [path x])

           (and (seq? x)
                (symbol? (first x))
                (nil? (namespace (first x)))
                (clock-rng-call-heads (name (first x))))
           (vswap! hits conj [path (first x)])

           (and (seq? x)
                (symbol? (first x))
                (#{"clojure.core" "cljs.core"} (namespace (first x)))
                (clock-rng-call-heads (name (first x))))
           (vswap! hits conj [path (first x)])

           (and (seq? x)
                (clock-rng-zero-arg-ctors (first x))
                (= 1 (count x)))
           (vswap! hits conj [path x])

           (and (seq? x)
                (= 'new (first x))
                (or (clock-rng-new-always-classes (second x))
                    (and (clock-rng-new-zero-arg-classes (second x))
                         (= 2 (count x)))))
           (vswap! hits conj [path x])

           (and (seq? x) (= '.now (first x)) (= 'js/Date (second x)))
           (vswap! hits conj [path '(.now js/Date)])))))
    @hits))

(defn scan-primitive-callers
  "Counts qualified call heads in `forms` (for file `ns-sym` with `alias->ns`)
   matching any entry in `primitives-spec`, excluding calls inside the primitive's
   own defining namespace."
  [ns-sym alias->ns forms primitives-spec]
  (let [counts (volatile! (zipmap (keys primitives-spec) (repeat 0)))]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (when (and (seq? x) (symbol? (first x)) (some? (namespace (first x))))
           (let [hd (first x)
                 ns-part (namespace hd)
                 fn-part (name hd)
                 resolved-ns (or (get alias->ns ns-part) (symbol ns-part))]
             (doseq [[prim-k {:keys [ns names]}] primitives-spec]
               (when (and (not= ns-sym ns)
                          (= resolved-ns ns)
                          (contains? names fn-part))
                 (vswap! counts update prim-k inc))))))))
    @counts))

(def ^:private canonical-kernel-exec-delegates
  #{"exec-effects!"
    "exec-writer-effects!"
    "exec-conn-effects!"
    "exec-wal-effects!"
    "exec-mesh-conn-effects!"
    "step-and-exec!"
    "dispatch-updater-effect!"
    "run-disk-cache-effects!"
    "execute-mesh-conn-effects!"})

(defn- broad-effect-executor-def?
  "Returns true iff top-level `def-form` (`defn`/`defn-`/`def`-lambda) is a genuine
   effect executor (not a pure non-`!` data fold or thin `kernel-exec` delegator):
   - Name matches `-(effects?|commands|fx)!$` AND body does not simply delegate to
     a canonical `kernel-exec` helper without its own custom effect-dispatch loop; OR
   - Body contains a custom effect-dispatch loop (`doseq`/`run!`, or `reduce` inside an
     effectful `!` fn) iterating over effects/commands/fx and dispatching on an effect tag."
  [def-form]
  (let [nm (name (second def-form))
        impure-name? (str/ends-with? nm "!")
        name-match? (boolean (re-find #"-(?:effects?|commands|fx)!$" nm))
        delegates-to-kernel-exec? (volatile! false)
        has-eff-loop? (volatile! false)
        has-tag-dispatch? (volatile! false)]
    (walk-code
     def-form
     (fn [x]
       (when (seq? x)
         (let [hd (first x)
               hd-name (when (symbol? hd) (name hd))
               hd-ns (when (symbol? hd) (namespace hd))]
           (when (and hd-name
                      (contains? canonical-kernel-exec-delegates hd-name)
                      (or (some? hd-ns) (= "exec-effects!" hd-name)))
             (vreset! delegates-to-kernel-exec? true))
           (when (and (or (#{'doseq 'run!} hd)
                          (and (= 'reduce hd) impure-name?))
                      (re-find #"(?i)(?:effect|eff|fx|cmd|command)" (pr-str (take 3 x))))
             (vreset! has-eff-loop? true))
           (when (and (#{'case 'cond 'condp} hd)
                      (re-find #":fx/type|:effect|:op|:kind" (pr-str x)))
             (vreset! has-tag-dispatch? true))))))
    (let [custom-loop? (and @has-eff-loop? @has-tag-dispatch?)]
      (or custom-loop?
          (and name-match? (not @delegates-to-kernel-exec?))))))

(defn- pointer-table-key?
  [k]
  (and (keyword? k)
       (or (pointer-table-exact-keys k)
           (boolean (re-find #"-(?:min-seqs|chains)$" (name k))))))

(defn- underscore-state-key?
  [k]
  (and (keyword? k)
       (nil? (namespace k))
       (str/starts-with? (name k) "_")
       (> (count (name k)) 1)))

(def ^:private wire-ingress-bypass-fn-names
  #{"decode-envelope-v2-wire"
    "unwrap-authenticated-agent-event-detailed"})

(defn scan-wire-ingress-decoder-bypasses
  "BIP-062 Wave 2: Pure AST scanner returning distinct `[path def-name callee]` triples
   for any prod function outside `src/bitecho/rpc/envelope_v2.cljc` that directly calls
   `decode-envelope-v2-wire` or `unwrap-authenticated-agent-event-detailed` instead of
   routing through the single canonical `admit-wire-frame` ingress fold."
  [path forms]
  (if (or (not (str/starts-with? path "src/bitecho/"))
          (= path "src/bitecho/rpc/envelope_v2.cljc"))
    []
    (let [top-defs (expand-top-level-defs forms)
          hits (volatile! #{})]
      (doseq [d top-defs]
        (when (or (#{'defn 'defn-} (first d)) (def-lambda? d))
          (let [fn-name (name (second d))]
            (walk-code
             d
             (fn [x]
               (when (and (seq? x) (symbol? (first x)))
                 (let [hd-name (name (first x))]
                   (when (contains? wire-ingress-bypass-fn-names hd-name)
                     (vswap! hits conj [path fn-name hd-name])))))))))
      (vec (sort @hits)))))

(def ^:private payment-hwm-keys
  #{:channel-hwm :seen-seq-hwm :active-reserves :active-storage-reserves})

(def ^:private legacy-payment-hwm-keys
  #{:seen-seq-hwm :active-reserves :active-storage-reserves})

(defn scan-payment-hwm-writer-bypasses
  "BIP-063 Wave 3 (P7): Pure AST scanner returning distinct `[path def-name key]` triples
   for any prod code outside `src/bitecho/rpc/pipeline.cljc` that writes to
   `:channel-hwm`, `:seen-seq-hwm`, `:active-reserves`, or `:active-storage-reserves`
   (or constructs map literals with legacy HWM/reserve keys)."
  [path forms]
  (if (or (not (str/starts-with? path "src/bitecho/"))
          (= path "src/bitecho/rpc/pipeline.cljc"))
    []
    (let [top-defs (expand-top-level-defs forms)
          hits (volatile! #{})]
      (doseq [d top-defs]
        (let [def-name (name (second d))]
          (walk-code
           d
           (fn [x]
             (when (map? x)
               (doseq [k (keys x)]
                 (when (contains? legacy-payment-hwm-keys k)
                   (vswap! hits conj [path def-name k]))))
             (when (and (seq? x) (write-ops (first x)))
               (doseq [arg (rest x)]
                 (cond
                   (contains? payment-hwm-keys arg)
                   (vswap! hits conj [path def-name arg])

                   (vector? arg)
                   (doseq [el arg]
                     (when (contains? payment-hwm-keys el)
                       (vswap! hits conj [path def-name el]))))))))))
      (vec (sort @hits)))))

(defn- analyze-v3-file
  "Single-pass Ratchet v3 AST analyzer over a single file's parsed `forms`."
  [path forms]
  (let [src? (str/starts-with? path "src/")
        src-bitecho? (str/starts-with? path "src/bitecho/")
        config-file? (str/starts-with? path "src/bitecho/config/")
        crypto-file? (or (= path "src/bitecho/crypto.cljc")
                         (str/starts-with? path "src/bitecho/crypto/"))
        record-file? (= path "src/bitecho/core/record.cljc")
        env2-file? (= path "src/bitecho/rpc/envelope_v2.cljc")
        [ns-sym alias->ns] (or (extract-ns-aliases forms) [nil {}])
        top-defs (expand-top-level-defs forms)
        {:keys [fn-names re-export-aliases]} (collect-fn-def-names forms)
        prim-callers (if src?
                       (scan-primitive-callers ns-sym alias->ns forms target-primitives)
                       (zipmap (keys target-primitives) (repeat 0)))
        mut-cells (if src? (scan-mutable-cells forms) {:total 0})
        leg-fx (if src-bitecho? (scan-legacy-effect-shapes path forms) {:total 0})
        clk-rng (if (extended-kernel-pure-file? path) (scan-kernel-clock-rng path forms) [])
        executors-broad (if src?
                          (->> top-defs
                               (filter #(or (#{'defn 'defn-} (first %)) (def-lambda? %)))
                               (filter broad-effect-executor-def?)
                               (mapv #(vector path (name (second %)))))
                          [])
        diag-helpers (if src-bitecho?
                       (->> top-defs
                            (filter #(or (#{'defn 'defn-} (first %)) (def-lambda? %)))
                            (filter #(str/includes? (str/lower-case (name (second %))) "diag"))
                            count)
                       0)
        domain-in-cfg (if config-file?
                        (->> top-defs
                             (filter #(re-find #"(?i)(?:cell|escrow|voucher|vault)" (name (second %))))
                             (mapv #(vector path (name (second %)))))
                        [])
        wire-bypasses (scan-wire-ingress-decoder-bypasses path forms)
        payment-hwm-bypasses (scan-payment-hwm-writer-bypasses path forms)
        fx-op-pairs (volatile! #{})
        fx-unreg (volatile! #{})
        diag-updates (volatile! 0)
        bump-diags (volatile! 0)
        dropped-calls (volatile! 0)
        underscore-keys (volatile! 0)
        ptr-writers (volatile! 0)
        cell-branches (volatile! 0)
        v2-proj (volatile! 0)
        v1-fallback (volatile! 0)
        unbounded-dec (volatile! 0)
        raw-sign (volatile! 0)
        pipe-strs (volatile! 0)
        leg-bypass (volatile! 0)
        rev-stores (volatile! #{})]
    (when src-bitecho?
      (doseq [form forms]
        (walk-code
         form
         (fn [x]
           ;; Keywords: unregistered :fx/* families & revocation store keys
           (when (keyword? x)
             (when (and (= "fx" (namespace x))
                        (not= :fx/type x)
                        (not (contains? fx/effect-families x)))
               (vswap! fx-unreg conj x))
             (when (re-matches #"(?:revoked-.*|grant-revocations)" (name x))
               (vswap! rev-stores conj x)))
           ;; Strings: pipe-signing-strings
           (when (and (string? x)
                      (re-find #"bitecho-[a-zA-Z0-9_-]+-v\d+\|" x))
             (vswap! pipe-strs inc))
           ;; Symbols: cell-legacy-branches
           (when (and (symbol? x) (#{"active-cutover?" "cutover?"} (name x)))
             (vswap! cell-branches inc))
           ;; Maps
           (when (map? x)
             (when (and (keyword? (:fx/type x))
                        (= "fx" (namespace (:fx/type x)))
                        (keyword? (:op x)))
               (vswap! fx-op-pairs conj [(:fx/type x) (:op x)]))
             (when (true? (:allow-backrefs? x))
               (vswap! v1-fallback inc))
             (when (contains? x :legacy-verify-fn)
               (vswap! leg-bypass inc))
             (when (true? (:legacy-adapter-verified? x))
               (vswap! leg-bypass inc))
             (when (true? (:allow-legacy-adapter? x))
               (vswap! leg-bypass inc))
             (doseq [k (keys x)]
               (when (underscore-state-key? k)
                 (vswap! underscore-keys inc))))
           ;; Call sites
           (when (seq? x)
             (let [hd (first x)
                   hd-name (when (symbol? hd) (name hd))]
               ;; assoc-based fx-op pairs, backrefs, legacy bypass, underscore state keys
               (when (= 'assoc hd)
                 (let [kvs (partition 2 (drop 2 x))
                       m (into {} (keep (fn [[k v]] (when (keyword? k) [k v])) kvs))]
                   (when (and (keyword? (:fx/type m))
                              (= "fx" (namespace (:fx/type m)))
                              (keyword? (:op m)))
                     (vswap! fx-op-pairs conj [(:fx/type m) (:op m)]))
                   (doseq [[k v] kvs]
                     (when (and (= :allow-backrefs? k) (true? v))
                       (vswap! v1-fallback inc))
                     (when (= :legacy-verify-fn k)
                       (vswap! leg-bypass inc))
                     (when (and (#{:legacy-adapter-verified? :allow-legacy-adapter?} k) (true? v))
                       (vswap! leg-bypass inc))
                     (when (underscore-state-key? k)
                       (vswap! underscore-keys inc)))))
               ;; diag-writes: update-in/assoc-in/update targeting :diagnostics & bump-diag
               (when (and (#{'update-in 'assoc-in 'update} hd)
                          (some #(or (= :diagnostics %)
                                     (and (vector? %) (some #{:diagnostics} %)))
                                (rest x)))
                 (vswap! diag-updates inc))
               (when (= "bump-diag" hd-name)
                 (vswap! bump-diags inc))
               ;; dropped-effects: (:state (transition ...)) or (get (transition ...) :state)
               (when (or (and (= :state hd)
                              (seq? (second x))
                              (symbol? (first (second x)))
                              (re-find #"^(?:transition|step|apply-|reduce-|admit-|handle-)"
                                       (name (first (second x)))))
                         (and (= 'get hd)
                              (= :state (nth x 2 nil))
                              (seq? (second x))
                              (symbol? (first (second x)))
                              (re-find #"^(?:transition|step|apply-|reduce-|admit-|handle-)"
                                       (name (first (second x))))))
                 (vswap! dropped-calls inc))
               ;; pointer-table-writers outside core/record.cljc (direct & threaded ->/cond->)
               (when (and (not record-file?)
                          (write-ops hd)
                          (some #(or (pointer-table-key? %)
                                     (and (vector? %) (some pointer-table-key? %)))
                                (rest x)))
                 (vswap! ptr-writers inc))
               ;; v2-projection-sites outside envelope_v2.cljc
               (when (and (not env2-file?)
                          hd-name
                          (or (#{"internal-call->v1-req"
                                 "internal-reply->v1-res"
                                 "decode-inbound-wire-v1-or-v2"} hd-name)
                              (re-find #"(?:v2->v1|envelope-v2->v1)" hd-name)))
                 (vswap! v2-proj inc))
               ;; unbounded-wire-decodes
               (when (and (= "decode-wire" hd-name)
                          (symbol? hd)
                          (some? (namespace hd)))
                 (vswap! unbounded-dec inc))
               ;; raw-signing-calls outside crypto
               (when (and (not crypto-file?)
                          (symbol? hd)
                          (or (raw-signing-fn-names hd-name)
                              (and (#{"sign" "verify"} hd-name)
                                   (#{"crypto" "bitecho.crypto"} (namespace hd)))))
                 (vswap! raw-sign inc))))))))
    {:path path
     :fn-names fn-names
     :re-export-aliases re-export-aliases
     :primitive-callers prim-callers
     :mutable-cells mut-cells
     :effect-executors-broad executors-broad
     :legacy-effect-shapes leg-fx
     :fx-op-pairs @fx-op-pairs
     :fx-unregistered-families @fx-unreg
     :kernel-clock-rng clk-rng
     :diag-writes (+ @diag-updates @bump-diags diag-helpers)
     :diag-breakdown {:updates @diag-updates :bump-diag @bump-diags :helpers diag-helpers}
     :dropped-effect-calls @dropped-calls
     :underscore-state-keys @underscore-keys
     :pointer-table-writers @ptr-writers
     :cell-legacy-branches @cell-branches
     :v2-projection-sites @v2-proj
     :v1-fallback-decodes @v1-fallback
     :unbounded-wire-decodes @unbounded-dec
     :raw-signing-calls @raw-sign
     :pipe-signing-strings @pipe-strs
     :legacy-adapter-bypass @leg-bypass
     :revocation-stores @rev-stores
     :domain-fns-in-config domain-in-cfg
     :wire-ingress-decoder-bypasses wire-bypasses
     :payment-hwm-writer-bypasses payment-hwm-bypasses}))

;; =============================================================================
;; Core-to-Shell Snapshot Effect Coverage (Prism 369)
;; =============================================================================

(defn extract-emitted-fx-pairs
  "Extracts the set of `[fx-type op]` pairs emitted by map literals in `forms`
   (where `op` is `nil` for `:fx/diagnose` maps without `:op`)."
  [forms]
  (let [pairs (volatile! #{})]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (when (and (map? x) (keyword? (:fx/type x)) (= "fx" (namespace (:fx/type x))))
           (vswap! pairs conj [(:fx/type x) (when (keyword? (:op x)) (:op x))])))))
    @pairs))

(defn extract-handled-snapshot-ops
  "Extracts the set of `[fx-type op]` snapshot pairs handled by shell `forms`:
   - Direct match `(= :fx/persist (:fx/type ...))` + `(= :write-snapshot|:prune-snapshots (:op ...))`
   - `kernel-exec` dispatch keys `:write-snapshot` / `:prune-snapshots` / `:write-snapshot!` / `:prune-snapshots!`
   - `:fx/diagnose` or `:on-diagnose!`."
  [forms]
  (let [handled (volatile! #{})
        kws (volatile! #{})]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (when (keyword? x)
           (vswap! kws conj x)))))
    (let [ks @kws]
      (when (or (ks :write-snapshot) (ks :write-snapshot!))
        (vswap! handled conj [:fx/persist :write-snapshot]))
      (when (or (ks :prune-snapshots) (ks :prune-snapshots!))
        (vswap! handled conj [:fx/persist :prune-snapshots]))
      (when (or (ks :fx/diagnose) (ks :on-diagnose!))
        (vswap! handled conj [:fx/diagnose nil])))
    @handled))

(defn compute-snapshot-effect-coverage
  "Computes Core-to-Shell coverage for `snapshot/core.cljc` vs JVM (`shell/mesh.clj`)
   and Node.js (`shell/kernel_exec.cljc` + `full_node_main.cljs`)."
  ([]
   (compute-snapshot-effect-coverage
    (ratchet/read-parsed-forms "src/bitecho/snapshot/core.cljc")
    (ratchet/read-parsed-forms "src/bitecho/shell/mesh.clj")
    (concat (ratchet/read-parsed-forms "src/bitecho/shell/kernel_exec.cljc")
            (ratchet/read-parsed-forms "src/bitecho/full_node_main.cljs"))))
  ([core-forms jvm-forms node-forms]
   (let [emitted (extract-emitted-fx-pairs core-forms)
         jvm-handled (extract-handled-snapshot-ops jvm-forms)
         node-handled (extract-handled-snapshot-ops node-forms)]
     {:emitted emitted
      :jvm-handled jvm-handled
      :node-handled node-handled
      :jvm-unhandled (set/difference emitted jvm-handled)
      :node-unhandled (set/difference emitted node-handled)})))

;; =============================================================================
;; BIP-067 Wave 1: Full Emitter-vs-Consumer Completeness Gate & Peer-Mesh v2 Lock
;; =============================================================================

(def ^:private fx-shell-dispatcher-paths
  #{"src/bitecho/shell/kernel_exec.cljc"
    "src/bitecho/shell/jvm.clj"
    "src/bitecho/shell/node.cljs"
    "src/bitecho/shell/browser_shell.cljs"
    "src/bitecho/shell/sim.cljc"
    "src/bitecho/shell/mesh.clj"
    "src/bitecho/shell/light_node.clj"
    "src/bitecho/shell/light_node_shared.cljc"
    "src/bitecho/full_node_main.cljs"
    "src/bitecho/node_main.cljs"
    "src/bitecho/browser_main.cljs"})

(defn extract-handled-fx-keywords
  "Extracts the set of keyword tokens referenced in shell dispatcher `forms`."
  [forms]
  (let [kws (volatile! #{})]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (when (keyword? x)
           (vswap! kws conj x)))))
    @kws))

(defn compute-full-fx-emitter-consumer-coverage
  "BIP-067 Wave 1 (Vector 2356): Verifies every emitted `(:fx/type, :op)` pair across
   `emitted-pairs` has a registered `:fx/type` in `fx/effect-families`, and classifies
   non-`:fx/diagnose` pairs whose `:op` is absent from shell dispatcher `shell-kws`."
  [emitted-pairs shell-kws]
  (let [unregistered (into #{}
                           (keep (fn [[ft _]]
                                   (when-not (contains? fx/effect-families ft) ft)))
                           emitted-pairs)
        unhandled (into #{}
                        (filter (fn [[ft op]]
                                  (and (not= :fx/diagnose ft)
                                       (some? op)
                                       (not (contains? shell-kws op)))))
                        emitted-pairs)]
    {:emitted emitted-pairs
     :unregistered-types unregistered
     :unhandled-ops unhandled}))

(defn compute-light-node-lifecycle-coverage
  "BIP-067 Wave 1 (Vector 2356): Verifies every `(:fx/type, :op)` pair emitted by
   `runtime_adapter.cljc` (`transition-shell-lifecycle`) is handled by `light_node_shared.cljc`
   (specifically inside `make-light-node-conn-handlers` / `apply-conn-event!`)."
  ([]
   (compute-light-node-lifecycle-coverage
    (ratchet/read-parsed-forms "src/bitecho/shell/runtime_adapter.cljc")
    (ratchet/read-parsed-forms "src/bitecho/shell/light_node_shared.cljc")))
  ([adapter-forms light-shared-forms]
   (let [emitted (extract-emitted-fx-pairs adapter-forms)
         handler-defs (->> (expand-top-level-defs light-shared-forms)
                           (filter #(= "make-light-node-conn-handlers" (name (second %)))))
         handler-kws (extract-handled-fx-keywords handler-defs)
         unhandled (into #{}
                         (filter (fn [[ft op]]
                                   (and (not= :fx/diagnose ft)
                                        (some? op)
                                        (not (contains? handler-kws op)))))
                         emitted)]
     {:emitted emitted
      :handled-kws handler-kws
      :unhandled unhandled})))

(def ^:private peer-mesh-send-paths
  #{"src/bitecho/full_node_main.cljs"
    "src/bitecho/shell/mesh.clj"
    "src/bitecho/shell/server_shared.cljc"})

(def ^:private raw-wire-encode-fn-names
  #{"encode-wire" "freeze"})

(def ^:private v2-peer-encode-fn-names
  #{"encode-peer-mesh-frame" "encode-dtls-consensus-v2" "encode-envelope-v2" "encode-agent-envelope-wire"})

(defn- form-calls-any-fn?
  [form fn-names]
  (let [found? (volatile! false)]
    (walk-code
     form
     (fn [x]
       (when (and (seq? x) (symbol? (first x)) (contains? fn-names (name (first x))))
         (vreset! found? true))))
    @found?))

(defn scan-raw-peer-mesh-sends
  "BIP-067 Wave 1 (INC-2026-12-29 / Lumen 1067): Pure AST scanner returning distinct
   `[path def-name payload-form]` triples for any validator peer-mesh `(api/send! target payload ...)`
   call in `full_node_main.cljs`, `shell/mesh.clj`, or `shell/server_shared.cljc` that sends
   raw non-v2 wire bytes (`fressian/encode-wire` / `nippy/freeze`) instead of routing through
   `encode-peer-mesh-frame` / `envelope-v2`."
  [path forms]
  (if-not (contains? peer-mesh-send-paths path)
    []
    (let [top-defs (expand-top-level-defs forms)
          hits (volatile! #{})]
      (doseq [d top-defs]
        (when (or (#{'defn 'defn-} (first d)) (def-lambda? d))
          (let [fn-name (name (second d))
                agent-only-fn? (str/includes? (str/lower-case fn-name) "agent")
                def-has-v2? (form-calls-any-fn? d v2-peer-encode-fn-names)]
            (when-not agent-only-fn?
              (walk-code
               d
               (fn [x]
                 (when (and (seq? x)
                            (symbol? (first x))
                            (= "send!" (name (first x)))
                            (= "api" (namespace (first x)))
                            (>= (count x) 3))
                   (let [target (second x)
                         payload (nth x 2)
                         agent-target? (and (symbol? target)
                                            (str/includes? (str/lower-case (name target)) "agent"))]
                     (when-not agent-target?
                       (cond
                         (form-calls-any-fn? payload raw-wire-encode-fn-names)
                         (vswap! hits conj [path fn-name (pr-str payload)])

                         (and (not (form-calls-any-fn? payload v2-peer-encode-fn-names))
                              (not def-has-v2?))
                         (vswap! hits conj [path fn-name (pr-str payload)])))))))))))
      (vec (sort @hits)))))

(def ^:private pre-existing-core-shell-requires
  "Audited pre-existing non-shell -> bitecho.shell.* requires on main (3e87e280):
   - browser_cli.cljc -> shell.browser (browser-only CLI wrapper)
   - hub/federation.cljc -> shell.bootstrap-codec (pure leaf codec in shell/).
   Zero NEW core->shell requires are permitted."
  #{["src/bitecho/browser_cli.cljc" 'bitecho.shell.browser]
    ["src/bitecho/hub/federation.cljc" 'bitecho.shell.bootstrap-codec]})

(defn core-non-shell-file?
  "Returns true iff `path` is a production source file under `src/bitecho/`
   outside the shell layer (`src/bitecho/shell/*`, `src/bitecho/*_main.cljs`,
   `src/bitecho/main.clj`)."
  [path]
  (and (str/starts-with? path "src/bitecho/")
       (not (str/starts-with? path "src/bitecho/shell/"))
       (not= path "src/bitecho/main.clj")
       (not (re-matches #"src/bitecho/[^/]+_main\.cljs" path))))

(defn collect-core-shell-requires
  "BIP-069 Wave 2B (Vector 2381 / Lumen 1085): Pure static AST/require scanner
   flagging any `:require` / `:require-macros` / `:use` of a `bitecho.shell.*`
   namespace (including inside `#?(...)` and `#?@(...)` reader conditionals)
   in any production file outside the shell layer."
  [path forms]
  (if-not (core-non-shell-file? path)
    []
    (let [hits (volatile! #{})
          add-ns! (fn [sym]
                    (when (and (symbol? sym) (str/starts-with? (name sym) "bitecho.shell."))
                      (vswap! hits conj [path sym])))]
      (letfn [(walk-spec [spec prefix]
                (cond
                  (reader-conditional? spec)
                  (let [splicing? (:splicing? spec)]
                    (doseq [b (take-nth 2 (rest (:form spec)))]
                      (if (and splicing? (sequential? b))
                        (doseq [el b] (walk-spec el prefix))
                        (walk-spec b prefix))))

                  (symbol? spec)
                  (add-ns! (if prefix (symbol (str prefix "." (name spec))) spec))

                  (or (vector? spec) (seq? spec))
                  (let [hd (first spec)]
                    (when (symbol? hd)
                      (if (and (> (count spec) 1)
                               (or (symbol? (second spec)) (vector? (second spec))))
                        (doseq [sub (rest spec)] (walk-spec sub hd))
                        (add-ns! (if prefix (symbol (str prefix "." (name hd))) hd)))))))
              (walk-clause [c]
                (cond
                  (reader-conditional? c)
                  (let [splicing? (:splicing? c)]
                    (doseq [b (take-nth 2 (rest (:form c)))]
                      (if (and splicing? (sequential? b))
                        (doseq [el b] (walk-clause el))
                        (walk-clause b))))

                  (and (seq? c) (#{:require :require-macros :use} (first c)))
                  (doseq [s (rest c)] (walk-spec s nil))))]
        (when-let [ns-form (first (filter #(and (seq? %) (= 'ns (first %))) forms))]
          (doseq [clause (nnext ns-form)] (walk-clause clause))))
      (vec (sort @hits)))))

;; =============================================================================
;; Full Ratchet v3 Snapshot Aggregator
;; =============================================================================

(defn compute-ratchet-v3-metrics
  "Computes all Gap Analysis #3 §6 architectural invariant metrics in a single
   parallel Edamame pass over `src/` and `services/`."
  ([] (compute-ratchet-v3-metrics ["src" "services"]))
  ([roots]
   (let [paths (ratchet/list-source-paths roots)
         parsed-files (->> paths
                           (pmap (fn [p] [p (ratchet/read-parsed-forms p)]))
                           vec)
         file-metrics (->> parsed-files
                           (pmap (fn [[p fs]] (analyze-v3-file p fs)))
                           vec)
         raw-peer-sends (->> parsed-files
                             (mapcat (fn [[p fs]] (scan-raw-peer-mesh-sends p fs)))
                             sort
                             vec)
         core-shell-reqs (->> parsed-files
                              (mapcat (fn [[p fs]] (collect-core-shell-requires p fs)))
                              sort
                              vec)
         shell-dispatcher-kws (reduce (fn [acc [p fs]]
                                        (if (contains? fx-shell-dispatcher-paths p)
                                          (into acc (extract-handled-fx-keywords fs))
                                          acc))
                                      #{}
                                      parsed-files)
         emitted-all-pairs (reduce (fn [acc [p fs]]
                                     (if (str/starts-with? p "src/bitecho/")
                                       (into acc (extract-emitted-fx-pairs fs))
                                       acc))
                                   #{}
                                   parsed-files)
         fx-cov (compute-full-fx-emitter-consumer-coverage emitted-all-pairs shell-dispatcher-kws)
         lc-cov (compute-light-node-lifecycle-coverage)
         prim-callers (apply merge-with + (map :primitive-callers file-metrics))
         zero-prims (vec (sort (for [[k v] prim-callers :when (zero? v)] k)))
         mut-breakdown (apply merge-with + (map :mutable-cells file-metrics))
         leg-breakdown (apply merge-with + (map :legacy-effect-shapes file-metrics))
         executors-broad (vec (mapcat :effect-executors-broad file-metrics))
         fx-op-pairs (reduce into #{} (map :fx-op-pairs file-metrics))
         fx-unreg (reduce into #{} (map :fx-unregistered-families file-metrics))
         clk-rng (vec (mapcat :kernel-clock-rng file-metrics))
         fn-file-map (reduce (fn [acc {:keys [path fn-names]}]
                               (reduce (fn [m n] (update m n (fnil conj #{}) path)) acc fn-names))
                             {}
                             file-metrics)
         dup-ge2 (->> fn-file-map
                      (filter #(>= (count (val %)) 2))
                      (map key)
                      (remove dup-allowlist)
                      sort
                      vec)
         re-export-count (reduce + 0 (map #(count (:re-export-aliases %)) file-metrics))
         diag-breakdown (apply merge-with + (map :diag-breakdown file-metrics))
         rev-stores (reduce into #{} (map :revocation-stores file-metrics))
         domain-in-cfg (vec (mapcat :domain-fns-in-config file-metrics))
         wire-bypasses (vec (sort (mapcat :wire-ingress-decoder-bypasses file-metrics)))
         payment-hwm-bypasses (vec (sort (mapcat :payment-hwm-writer-bypasses file-metrics)))
         wal-replay-impls (->> file-metrics
                               (filter #(and (str/starts-with? (:path %) "src/bitecho/")
                                             (contains? (:fn-names %) "replay-wal-lines")))
                               (map :path)
                               sort
                               vec)
         gateway-reducers (->> file-metrics
                               (filter #(str/starts-with? (:path %) "src/bitecho/"))
                               (mapcat (fn [{:keys [path fn-names]}]
                                         (for [nm ["transition-gateway" "init-gateway-state" "ensure-pipeline-gw"]
                                               :when (contains? fn-names nm)]
                                           [path nm])))
                               sort
                               vec)
         snap-cov (compute-snapshot-effect-coverage)
         verb-any-fields (->> schema/verb-registry
                              (mapcat (fn [[op spec]]
                                        (concat
                                         (keep (fn [[k t]] (when (= :any t) [op :req k])) (:req spec))
                                         (keep (fn [[k t]] (when (= :any t) [op :opt k])) (:opt spec)))))
                              vec)]
     {:primitive-prod-callers prim-callers
      :zero-caller-primitives zero-prims
      :zero-caller-primitives-count (count zero-prims)
      :mutable-cells (:total mut-breakdown 0)
      :mutable-cells-breakdown (dissoc mut-breakdown :total)
      :effect-executors-broad-count (count executors-broad)
      :effect-executors-broad executors-broad
      :legacy-effect-shapes (:total leg-breakdown 0)
      :legacy-effect-shapes-breakdown (dissoc leg-breakdown :total)
      :fx-op-pair-count (count fx-op-pairs)
      :fx-unregistered-families (vec (sort fx-unreg))
      :fx-unregistered-family-count (count fx-unreg)
      :kernel-clock-rng-count (count clk-rng)
      :kernel-clock-rng clk-rng
      :dup-names-ge2-count (count dup-ge2)
      :dup-names-ge2 dup-ge2
      :re-export-aliases-count re-export-count
      :diag-writes (reduce + 0 (map :diag-writes file-metrics))
      :diag-breakdown diag-breakdown
      :dropped-effect-calls (reduce + 0 (map :dropped-effect-calls file-metrics))
      :underscore-state-keys (reduce + 0 (map :underscore-state-keys file-metrics))
      :pointer-table-writers (reduce + 0 (map :pointer-table-writers file-metrics))
      :cell-legacy-branches (reduce + 0 (map :cell-legacy-branches file-metrics))
      :v2-projection-sites (reduce + 0 (map :v2-projection-sites file-metrics))
      :v1-fallback-decodes (reduce + 0 (map :v1-fallback-decodes file-metrics))
      :unbounded-wire-decodes (reduce + 0 (map :unbounded-wire-decodes file-metrics))
      :raw-signing-calls (reduce + 0 (map :raw-signing-calls file-metrics))
      :pipe-signing-strings (reduce + 0 (map :pipe-signing-strings file-metrics))
      :legacy-adapter-bypass (reduce + 0 (map :legacy-adapter-bypass file-metrics))
      :revocation-stores (vec (sort rev-stores))
      :revocation-stores-count (count rev-stores)
      :domain-fns-in-config-count (count domain-in-cfg)
      :domain-fns-in-config domain-in-cfg
      :snapshot-coverage snap-cov
      :verb-registry-any-fields verb-any-fields
      :verb-registry-any-fields-count (count verb-any-fields)
      :wire-ingress-decoder-bypasses wire-bypasses
      :wire-ingress-decoders (+ 1 (count wire-bypasses))
      :wal-replay-implementations wal-replay-impls
      :wal-replay-implementations-count (count wal-replay-impls)
      :gateway-reducers gateway-reducers
      :gateway-reducers-count (count gateway-reducers)
      :payment-hwm-writer-bypasses payment-hwm-bypasses
      :payment-hwm-writers (+ 1 (count payment-hwm-bypasses))
      :fx-emitter-consumer-coverage fx-cov
      :unhandled-emitted-fx-ops (vec (sort (:unhandled-ops fx-cov)))
      :unhandled-emitted-fx-ops-count (count (:unhandled-ops fx-cov))
      :light-node-lifecycle-coverage lc-cov
      :light-node-unhandled-lifecycle-ops (vec (sort (:unhandled lc-cov)))
      :light-node-unhandled-lifecycle-ops-count (count (:unhandled lc-cov))
      :raw-peer-mesh-sends raw-peer-sends
      :raw-peer-mesh-sends-count (count raw-peer-sends)
      :core-shell-requires core-shell-reqs
      :core-shell-requires-count (count core-shell-reqs)})))

;; =============================================================================
;; Rule 1: Generative Anti-Gaming Invariants (clojure.test.check)
;; =============================================================================

(def ^:private gen-var-ident
  (gen/fmap #(str "v-" %) (gen/not-empty gen/string-alphanumeric)))

(defspec ^{:fast true
           :doc "Ratchet v3 mutable-cells scanner catches alter-var-root, non-interop set!, defonce ^:dynamic, and ignores JS property interop set!."}
  prop-mutable-cells-catches-alter-var-root-and-set 50
  (prop/for-all [vname gen-var-ident
                 prop-name gen-var-ident]
                (let [src (str "(defonce ^:dynamic *" vname "* nil)\n"
                               "(alter-var-root #'*" vname "* (constantly 1))\n"
                               "(set! *" vname "* 2)\n"
                               "(set! (.-" prop-name " obj) 3)\n"
                               "(def c (make-io-cell 0))")
                      forms (e/parse-string-all src ratchet/parse-opts)
                      res (scan-mutable-cells forms)]
                  (and (= 1 (:defonce-dynamic res))
                       (= 1 (:alter-var-root res))
                       (= 1 (:non-interop-set res))
                       (= 1 (:io-cell res))
                       (= 4 (:total res))))))

(defspec ^{:fast true
           :doc "Ratchet v3 legacy-effect-shapes scanner catches {:keys [effect]} destructures (C1 pattern), (assoc m :effect ...), and :net-envelopes."}
  prop-legacy-effect-shapes-catches-effect-destructure 50
  (prop/for-all [extra-key (gen/elements ['payload 'epoch 'node-id 'generation])
                 val-kw (gen/elements [:write-snapshot :send-vote :broadcast])]
                (let [src (str "(defn handle [{:keys [effect " extra-key "]}] effect)\n"
                               "(defn build [m] (assoc m :effect " val-kw " :net-envelopes []))")
                      forms (e/parse-string-all src ratchet/parse-opts)
                      res (scan-legacy-effect-shapes "src/bitecho/shell/demo.clj" forms)]
                  (and (= 1 (:effect-destructures res))
                       (= 1 (:effect-maps-and-assocs res))
                       (= 1 (:legacy-return-keys res))
                       (= 3 (:total res))))))

(defspec ^{:fast true
           :doc "Ratchet v3 dup-names-ge2 scanner catches (def ^:private f #(...)) and (def f (fn ...)) across >=2 files, closing the Wave 5A def-lambda loophole."}
  prop-dup-names-ge2-catches-def-lambda 50
  (prop/for-all [fn-name (gen/fmap #(str "helper-" %) (gen/not-empty gen/string-alphanumeric))
                 use-anon? gen/boolean]
                (let [def-src (if use-anon?
                                (str "(def ^:private " fn-name " #(+ % 1))")
                                (str "(def ^:private " fn-name " (fn [x] (+ x 1)))"))
                      defn-src (str "(defn- " fn-name " [x] (+ x 1))")
                      r1 (collect-fn-def-names (e/parse-string-all def-src ratchet/parse-opts))
                      r2 (collect-fn-def-names (e/parse-string-all defn-src ratchet/parse-opts))]
                  (and (contains? (:fn-names r1) fn-name)
                       (contains? (:fn-names r2) fn-name)))))

(defspec ^{:fast true
           :doc "Ratchet v3 extended kernel-clock-rng scanner catches Date., Instant/now, System/nanoTime, rand*, random-uuid, Math/random, SecureRandom., and ignores quoted symbols."}
  prop-kernel-clock-rng-catches-date-and-rand 50
  (prop/for-all [dirty-expr (gen/elements ["(Date.)"
                                           "(Instant/now)"
                                           "(System/nanoTime)"
                                           "(rand)"
                                           "(rand-int 10)"
                                           "(random-uuid)"
                                           "(Math/random)"
                                           "(SecureRandom.)"
                                           "(crypto/random-bytes 32)"])]
                (let [clean-src "(defn pure-fn [x] {:quoted '(rand Date.) :explicit-dt (Date. 1735689600000) :v (inc x)})"
                      dirty-src (str "(defn impure-fn [] " dirty-expr ")")
                      clean-hits (scan-kernel-clock-rng "src/bitecho/core/demo.cljc"
                                                        (e/parse-string-all clean-src ratchet/parse-opts))
                      dirty-hits (scan-kernel-clock-rng "src/bitecho/core/demo.cljc"
                                                        (e/parse-string-all dirty-src ratchet/parse-opts))]
                  (and (empty? clean-hits)
                       (= 1 (count dirty-hits))))))

(defspec ^{:fast true
           :doc "Ratchet v3 primitive-prod-callers counts qualified calls outside defining ns and ignores calls inside defining ns or unrelated namespaces."}
  prop-primitive-prod-callers-ignores-defining-ns-and-counts-qualified 40
  (prop/for-all [alias-sym (gen/elements ["p" "prin" "principal"])]
                (let [caller-src (str "(ns bitecho.caller (:require [bitecho.crypto.principal :as " alias-sym "]))\n"
                                      "(defn f [x] (" alias-sym "/prove x))")
                      self-src "(ns bitecho.crypto.principal)\n(defn g [x] (bitecho.crypto.principal/prove x))"
                      other-src "(ns bitecho.other (:require [bitecho.unrelated :as u]))\n(defn h [x] (u/prove x))"
                      scan-one (fn [s]
                                 (let [fs (e/parse-string-all s ratchet/parse-opts)
                                       [ns-s al] (extract-ns-aliases fs)]
                                   (scan-primitive-callers ns-s al fs target-primitives)))]
                  (and (= 1 (:principal/prove (scan-one caller-src)))
                       (= 0 (:principal/prove (scan-one self-src)))
                       (= 0 (:principal/prove (scan-one other-src)))))))

(defspec ^{:fast true
           :doc "Prism 369 Core-to-Shell snapshot coverage detects when a shell drops :write-snapshot or :prune-snapshots."}
  prop-snapshot-effect-coverage-detects-missing-handler 40
  (prop/for-all [include-prune? gen/boolean]
                (let [core-src "(defn step [] [{:fx/type :fx/persist :op :write-snapshot} {:fx/type :fx/persist :op :prune-snapshots} {:fx/type :fx/diagnose :reason :x}])"
                      good-shell "(defn run [] {:write-snapshot! identity :prune-snapshots! identity :on-diagnose! identity})"
                      bad-shell (if include-prune?
                                  "(defn run [] {:prune-snapshots! identity :on-diagnose! identity})"
                                  "(defn run [] {:write-snapshot! identity :on-diagnose! identity})")
                      cov (compute-snapshot-effect-coverage
                           (e/parse-string-all core-src ratchet/parse-opts)
                           (e/parse-string-all bad-shell ratchet/parse-opts)
                           (e/parse-string-all good-shell ratchet/parse-opts))]
                  (and (empty? (:node-unhandled cov))
                       (= 1 (count (:jvm-unhandled cov)))
                       (contains? (:jvm-unhandled cov)
                                  (if include-prune?
                                    [:fx/persist :write-snapshot]
                                    [:fx/persist :prune-snapshots]))))))

(defspec ^{:fast true
           :doc "BIP-061 Wave 2A: Zero :any fields remain anywhere in schema/verb-registry (both :req and :opt)."}
  prop-verb-registry-zero-any-fields 50
  (prop/for-all [op (gen/elements (vec (sort (keys schema/verb-registry))))]
                (let [spec (get schema/verb-registry op)]
                  (and (not-any? #(= :any %) (vals (:req spec)))
                       (not-any? #(= :any %) (vals (:opt spec)))))))

(defspec ^{:fast true
           :doc "BIP-063 Wave 3 (P7): payment-hwm-writer-bypasses catches writes to :channel-hwm, :seen-seq-hwm, :active-reserves, :active-storage-reserves outside rpc/pipeline.cljc."}
  prop-payment-hwm-writers-catches-bypasses 40
  (prop/for-all [k (gen/elements [:channel-hwm :seen-seq-hwm :active-reserves :active-storage-reserves])
                 op (gen/elements ["assoc" "assoc-in" "update" "update-in" "dissoc"])]
                (let [expr (if (#{"assoc-in" "update-in"} op)
                             (str "(" op " st [" k " :ch] 1)")
                             (str "(" op " st " k " {})"))
                      src (str "(defn mutate [st] " expr ")")
                      forms (e/parse-string-all src ratchet/parse-opts)
                      bypass-hits (scan-payment-hwm-writer-bypasses "src/bitecho/transport/rpc.cljc" forms)
                      pipeline-hits (scan-payment-hwm-writer-bypasses "src/bitecho/rpc/pipeline.cljc" forms)]
                  (and (= [["src/bitecho/transport/rpc.cljc" "mutate" k]] bypass-hits)
                       (empty? pipeline-hits)))))

(defspec ^{:fast true
           :doc "BIP-067 Wave 1 (Vector 2356): Full emitter-vs-consumer completeness gate catches synthetic unhandled (:fx/type, :op) pairs and unregistered :fx/* families."}
  prop-fx-emitter-consumer-gate-catches-unhandled-op 40
  (prop/for-all [fx-family (gen/elements [:fx/stream :fx/emit :fx/persist :fx/cas :fx/send :fx/timer :fx/crypto])
                 op-suffix (gen/not-empty gen/string-alphanumeric)]
                (let [synth-op (keyword (str "unhandled-op-" op-suffix))
                      emitted-src (str "(defn step [] [{:fx/type " fx-family " :op " synth-op "} {:fx/type :fx/bogus :op :noop}])")
                      shell-src "(defn dispatch [fx] (case (:op fx) :known-op :ok nil))"
                      emitted-pairs (extract-emitted-fx-pairs (e/parse-string-all emitted-src ratchet/parse-opts))
                      shell-kws (extract-handled-fx-keywords (e/parse-string-all shell-src ratchet/parse-opts))
                      cov (compute-full-fx-emitter-consumer-coverage emitted-pairs shell-kws)]
                  (and (contains? (:unhandled-ops cov) [fx-family synth-op])
                       (contains? (:unregistered-types cov) :fx/bogus)))))

(defspec ^{:fast true
           :doc "BIP-067 Wave 1 (INC-2026-12-29 / Lumen 1067): Peer-mesh raw wire send scanner catches non-v2 fressian/encode-wire api/send! calls while allowing encode-peer-mesh-frame and agent-node sends."}
  prop-raw-peer-mesh-send-scanner-catches-non-v2-send 40
  (prop/for-all [path (gen/elements ["src/bitecho/full_node_main.cljs"
                                     "src/bitecho/shell/mesh.clj"
                                     "src/bitecho/shell/server_shared.cljc"])
                 msg-type (gen/elements [:keepalive :peer-chain-state-query :artifact-blob-chunk-req :vote])]
                (let [bad-direct (str "(defn send-bad! [peer-node cid] (api/send! peer-node (fressian/encode-wire {:type " msg-type "}) cid))")
                      bad-let (str "(defn send-bad-let! [node cid] (let [raw (fressian/encode-wire {:type " msg-type "})] (api/send! node raw cid)))")
                      good-v2 (str "(defn send-good! [peer-node cid] (api/send! peer-node (server-shared/encode-peer-mesh-frame {:type " msg-type "}) cid))")
                      good-agent (str "(defn send-agent! [agent-node cid] (api/send! agent-node (fressian/encode-wire {:type " msg-type "}) cid))")
                      scan #(scan-raw-peer-mesh-sends path (e/parse-string-all % ratchet/parse-opts))]
                  (and (= 1 (count (scan bad-direct)))
                       (= 1 (count (scan bad-let)))
                       (empty? (scan good-v2))
                       (empty? (scan good-agent))))))

(defspec ^{:fast true
           :doc "BIP-068 Wave 2A (Vector 2356): Anti-gaming :kind scanner catches disguised legacy effect maps (including alias keys like :event-kind/:effect-kind and untyped diagnose maps) while cleanly allowing canonical :fx/* effects and audited non-effect domain value structs."}
  prop-legacy-kind-scanner-anti-gaming-and-domain-separation 50
  (prop/for-all [alias-key (gen/elements (vec (sort legacy-kind-alias-keys)))
                 eff-kw (gen/elements [:send :persist :timer :dial-failed :ignored-stale :redial-exhausted])
                 domain-entry (gen/elements [["src/bitecho/rpc/envelope_v2.cljc" :peer]
                                             ["src/bitecho/crypto/principal.cljc" :pubkey]
                                             ["src/bitecho/core/grant.cljc" :cap-ech]
                                             ["src/bitecho/index/tracker.cljc" :gap]
                                             ["src/bitecho/host/core.cljc" :os]])]
                (let [[domain-path domain-kw] domain-entry
                      alias-src (str "(defn disguised [] {" alias-key " " eff-kw " :peer \"n1\"})")
                      untyped-eff-src (str "(defn legacy [] {:kind " eff-kw " :reason \"err\"})")
                      untyped-diag-src (str "(defn legacy-diag [] {:type \"diagnose\" :kind " domain-kw "})")
                      canonical-fx-src (str "(defn good-fx [] {:fx/type :fx/diagnose :kind " eff-kw " :reason \"err\"})")
                      domain-src (str "(defn good-domain [] {:kind " domain-kw " :id \"x\"})")
                      scan (fn [p s] (:legacy-kind-maps (scan-legacy-effect-shapes p (e/parse-string-all s ratchet/parse-opts))))]
                  (and (= 1 (scan domain-path alias-src))
                       (= 1 (scan "src/bitecho/shell/demo.clj" untyped-eff-src))
                       (= 1 (scan domain-path untyped-diag-src))
                       (= 0 (scan "src/bitecho/shell/demo.clj" canonical-fx-src))
                       (= 0 (scan domain-path domain-src))
                       (= 1 (scan "src/bitecho/shell/demo.clj" domain-src))))))

(defspec ^{:fast true
           :doc "BIP-068 Wave 2B: Legacy return-key scanner ALWAYS catches :net-envelopes/:stdout-events and reducer-return {:state ... :response ...} maps, while allowing canonical :fx/* effects and non-effect data/wire/HTTP/RPC structs with :response."}
  prop-legacy-return-keys-distinguishes-effect-maps-from-data-structs 50
  (prop/for-all [k (gen/elements [:net-envelopes :stdout-events])]
                (let [always-legacy-src (str "(defn f [] {" k " []})")
                      reducer-resp-src "(defn step [st] {:state st :response {:ok true}})"
                      fx-resp-src "(defn emit-fx [r] {:fx/type :fx/emit :op :rpc-reply :response r})"
                      wire-data-src "(defn parse-stun [b] {:ok? true :response b :mapped-ip \"1.2.3.4\"})"
                      scan (fn [s] (:legacy-return-keys (scan-legacy-effect-shapes "src/bitecho/demo.cljc"
                                                                                   (e/parse-string-all s ratchet/parse-opts))))]
                  (and (= 1 (scan always-legacy-src))
                       (= 1 (scan reducer-resp-src))
                       (= 0 (scan fx-resp-src))
                       (= 0 (scan wire-data-src))))))

(defspec ^{:fast true
           :doc "BIP-068 Wave 2B: Broad effect executor scanner catches custom effect-dispatch loops and non-delegating execute-*-effects! fns, while not falsely flagging pure kernel reduce folds or thin kernel-exec/exec-effects! callers."}
  prop-broad-effect-executor-catches-custom-loops-and-ignores-pure-folds 40
  (prop/for-all [fx-tag (gen/elements [:fx/type :op])]
                (let [custom-loop-src (str "(defn run-custom! [effects] (doseq [eff effects] (case (" fx-tag " eff) :a (do-a!) nil)))")
                      custom-named-src "(defn execute-custom-effects! [effects] (run! println effects))"
                      pure-fold-src "(defn fold-records [eff-state items] (reduce (fn [s x] (case (:op x) :put (assoc s :x x) s)) eff-state items))"
                      delegating-caller-src "(defn handle-ev! [fx h] (kernel-exec/exec-effects! fx h))"
                      parse-one (fn [s] (first (e/parse-string-all s ratchet/parse-opts)))]
                  (and (true? (broad-effect-executor-def? (parse-one custom-loop-src)))
                       (true? (broad-effect-executor-def? (parse-one custom-named-src)))
                       (false? (broad-effect-executor-def? (parse-one pure-fold-src)))
                       (false? (broad-effect-executor-def? (parse-one delegating-caller-src)))))))

(defspec ^{:fast true
           :doc "BIP-069 Wave 2B (Vector 2381 / Lumen 1085): Anti-gaming core->shell require scanner catches plain and reader-conditional (#? / #?@) bitecho.shell.* imports in non-shell files while ignoring src/bitecho/shell/*, *_main.cljs, and main.clj."}
  prop-core-shell-requires-scanner-catches-reader-conditional-shell-imports 50
  (prop/for-all [sh-ns (gen/elements ["bitecho.shell.foo" "bitecho.shell.node" "bitecho.shell.kernel-exec" "bitecho.shell.jvm"])
                 core-path (gen/elements ["src/bitecho/state_machine.cljc"
                                          "src/bitecho/core/mesh.cljc"
                                          "src/bitecho/net/relay_pool.cljc"
                                          "src/bitecho/light_node/args.cljc"])
                 shell-path (gen/elements ["src/bitecho/shell/browser.cljc"
                                           "src/bitecho/shell/server_shared.cljc"
                                           "src/bitecho/node_main.cljs"
                                           "src/bitecho/browser_main.cljs"
                                           "src/bitecho/full_node_main.cljs"
                                           "src/bitecho/main.clj"])]
                (let [plain-src (str "(ns bitecho.demo (:require [" sh-ns " :as s]))")
                      rc-src (str "(ns bitecho.demo (:require #?(:cljs [" sh-ns " :as s])))")
                      splice-src (str "(ns bitecho.demo (:require #?@(:cljs [[" sh-ns " :as s]])))")
                      clause-splice-src (str "(ns bitecho.demo #?@(:clj [(:require [" sh-ns " :as s])]))")
                      clean-src "(ns bitecho.demo (:require [bitecho.schema :as schema]))"
                      scan (fn [p src] (collect-core-shell-requires p (e/parse-string-all src ratchet/parse-opts)))
                      expected [[core-path (symbol sh-ns)]]]
                  (and (= expected (scan core-path plain-src))
                       (= expected (scan core-path rc-src))
                       (= expected (scan core-path splice-src))
                       (= expected (scan core-path clause-splice-src))
                       (empty? (scan core-path clean-src))
                       (empty? (scan shell-path plain-src))
                       (empty? (scan shell-path rc-src))
                       (empty? (scan shell-path splice-src))))))

;; =============================================================================
;; CI Gate Test (Ratchet v3 §6 Architectural Invariants)
;; =============================================================================

(deftest ^:fast architecture-invariants-ratchet-v3-test
  (let [m (compute-ratchet-v3-metrics)
        snap-cov (:snapshot-coverage m)
        snapshot-summary (select-keys m [:primitive-prod-callers
                                         :zero-caller-primitives-count
                                         :zero-caller-primitives
                                         :mutable-cells
                                         :mutable-cells-breakdown
                                         :effect-executors-broad-count
                                         :legacy-effect-shapes
                                         :legacy-effect-shapes-breakdown
                                         :fx-op-pair-count
                                         :fx-unregistered-family-count
                                         :fx-unregistered-families
                                         :kernel-clock-rng-count
                                         :kernel-clock-rng
                                         :dup-names-ge2-count
                                         :re-export-aliases-count
                                         :diag-writes
                                         :diag-breakdown
                                         :dropped-effect-calls
                                         :underscore-state-keys
                                         :pointer-table-writers
                                         :cell-legacy-branches
                                         :v2-projection-sites
                                         :v1-fallback-decodes
                                         :unbounded-wire-decodes
                                         :raw-signing-calls
                                         :pipe-signing-strings
                                         :legacy-adapter-bypass
                                         :revocation-stores-count
                                         :revocation-stores
                                         :domain-fns-in-config-count
                                         :domain-fns-in-config
                                         :wire-ingress-decoders
                                         :wire-ingress-decoder-bypasses
                                         :wal-replay-implementations-count
                                         :wal-replay-implementations
                                         :gateway-reducers-count
                                         :gateway-reducers
                                         :payment-hwm-writers
                                         :payment-hwm-writer-bypasses
                                         :unhandled-emitted-fx-ops-count
                                         :light-node-unhandled-lifecycle-ops-count
                                         :light-node-unhandled-lifecycle-ops
                                         :raw-peer-mesh-sends-count
                                         :raw-peer-mesh-sends
                                         :core-shell-requires-count
                                         :core-shell-requires])]
    (println "RATCHET-V3 SNAPSHOT:"
             (pr-str (assoc snapshot-summary
                            :snapshot-emitted (:emitted snap-cov)
                            :snapshot-jvm-unhandled (:jvm-unhandled snap-cov)
                            :snapshot-node-unhandled (:node-unhandled snap-cov))))

    (testing "§6 Target-architecture primitives production callers"
      (is (<= (:zero-caller-primitives-count m) (:max-zero-caller-primitives ratchets-v3))
          (str "Zero-caller primitives exceeded ceiling: " (pr-str (:zero-caller-primitives m)))))

    (testing "§6 Mutable cells (all cell types, zero loophole)"
      (is (<= (:mutable-cells m) (:max-mutable-cells ratchets-v3))
          (str "Mutable cells exceeded ceiling: " (:mutable-cells m) " " (pr-str (:mutable-cells-breakdown m)))))

    (testing "§6 Effect executors (broad) & legacy effect shapes"
      (is (<= (:effect-executors-broad-count m) (:max-effect-executors-broad ratchets-v3))
          (str "Broad effect executors exceeded ceiling: " (:effect-executors-broad-count m)))
      (is (<= (:legacy-effect-shapes m) (:max-legacy-effect-shapes ratchets-v3))
          (str "Legacy effect shapes exceeded ceiling: " (:legacy-effect-shapes m) " "
               (pr-str (:legacy-effect-shapes-breakdown m))))
      (is (zero? (get-in m [:legacy-effect-shapes-breakdown :effect-destructures]))
          "C1 regression guard: {:keys [effect]} destructures MUST remain permanently locked at 0")
      (is (zero? (get-in m [:legacy-effect-shapes-breakdown :effect-maps-and-assocs]))
          "BIP-061 Wave 3A: {:effect ...} / (assoc ... :effect ...) MUST remain permanently locked at 0")
      (is (zero? (get-in m [:legacy-effect-shapes-breakdown :legacy-type-diagnose]))
          "BIP-061 Wave 3A: {:type :diagnose ...} MUST remain permanently locked at 0")
      (is (zero? (get-in m [:legacy-effect-shapes-breakdown :legacy-kind-maps]))
          "BIP-068 Wave 2A: legacy/disguised {:kind ...} effect maps MUST remain permanently locked at 0"))

    (testing "§6 :fx/* op vocabulary & unregistered families"
      (is (<= (:fx-op-pair-count m) (:max-fx-op-pairs ratchets-v3))
          (str "Distinct (:fx/type, :op) pairs exceeded ceiling: " (:fx-op-pair-count m)))
      (is (<= (:fx-unregistered-family-count m) (:max-fx-unregistered-families ratchets-v3))
          (str "Unregistered :fx/* families exceeded ceiling: " (pr-str (:fx-unregistered-families m)))))

    (testing "§6 Extended kernel clock/RNG purity & dup-names >= 2 (incl. def-lambda)"
      (is (<= (:kernel-clock-rng-count m) (:max-kernel-clock-rng ratchets-v3))
          (str "Extended kernel clock/RNG violations exceeded ceiling: " (pr-str (:kernel-clock-rng m))))
      (is (<= (:dup-names-ge2-count m) (:max-dup-names-ge2 ratchets-v3))
          (str "Duplicate fn names (>=2 files, incl. def-lambda) exceeded ceiling: " (:dup-names-ge2-count m)))
      (is (<= (:re-export-aliases-count m) (:max-re-export-aliases ratchets-v3))
          (str "Re-export aliases exceeded ceiling: " (:re-export-aliases-count m))))

    (testing "§6 Rule 5 diagnostics writes & dropped effects"
      (is (<= (:diag-writes m) (:max-diag-writes ratchets-v3))
          (str "Diagnostics writes/helpers exceeded ceiling: " (:diag-writes m) " " (pr-str (:diag-breakdown m))))
      (is (<= (:dropped-effect-calls m) (:max-dropped-effect-calls ratchets-v3))
          (str "(:state (transition ...)) dropped effects exceeded ceiling: " (:dropped-effect-calls m)))
      (is (<= (:underscore-state-keys m) (:max-underscore-state-keys ratchets-v3))
          (str "Underscore state keys (:_*) exceeded ceiling: " (:underscore-state-keys m))))

    (testing "§6 Record, Cell, Envelope, Crypto, Grant & Config hygiene"
      (is (<= (:pointer-table-writers m) (:max-pointer-table-writers ratchets-v3))
          (str "Direct pointer-table writers outside core/record.cljc exceeded ceiling: " (:pointer-table-writers m)))
      (is (<= (:cell-legacy-branches m) (:max-cell-legacy-branches ratchets-v3))
          (str "Cell legacy cutover branches exceeded ceiling: " (:cell-legacy-branches m)))
      (is (<= (:v2-projection-sites m) (:max-v2-projection-sites ratchets-v3))
          (str "v2->v1 projection sites exceeded ceiling: " (:v2-projection-sites m)))
      (is (<= (:v1-fallback-decodes m) (:max-v1-fallback-decodes ratchets-v3))
          (str ":allow-backrefs? true decodes exceeded ceiling: " (:v1-fallback-decodes m)))
      (is (<= (:unbounded-wire-decodes m) (:max-unbounded-wire-decodes ratchets-v3))
          (str "Unbounded fressian/decode-wire calls exceeded ceiling: " (:unbounded-wire-decodes m)))
      (is (<= (:raw-signing-calls m) (:max-raw-signing-calls ratchets-v3))
          (str "Raw signing calls outside crypto/ exceeded ceiling: " (:raw-signing-calls m)))
      (is (<= (:pipe-signing-strings m) (:max-pipe-signing-strings ratchets-v3))
          (str "Pipe signing strings exceeded ceiling: " (:pipe-signing-strings m)))
      (is (<= (:legacy-adapter-bypass m) (:max-legacy-adapter-bypass ratchets-v3))
          (str "Legacy adapter bypasses exceeded ceiling: " (:legacy-adapter-bypass m)))
      (is (<= (:revocation-stores-count m) (:max-revocation-stores ratchets-v3))
          (str "Distinct revocation store keys exceeded ceiling: " (pr-str (:revocation-stores m))))
      (is (<= (:domain-fns-in-config-count m) (:max-domain-fns-in-config ratchets-v3))
          (str "Domain defs in config/* exceeded ceiling: " (pr-str (:domain-fns-in-config m)))))

    (testing "Prism 369: Core-to-Shell snapshot effect coverage (JVM & Node.js)"
      (is (contains? (:jvm-handled snap-cov) [:fx/persist :write-snapshot])
          "JVM shell/mesh.clj MUST handle [:fx/persist :write-snapshot] (C1 regression guard)")
      (is (contains? (:jvm-handled snap-cov) [:fx/diagnose nil])
          "JVM shell/mesh.clj MUST handle :fx/diagnose")
      (is (contains? (:node-handled snap-cov) [:fx/persist :write-snapshot])
          "Node.js kernel_exec/full_node_main MUST handle [:fx/persist :write-snapshot]")
      (is (contains? (:node-handled snap-cov) [:fx/persist :prune-snapshots])
          "Node.js kernel_exec/full_node_main MUST handle [:fx/persist :prune-snapshots]")
      (is (<= (count (:node-unhandled snap-cov)) (:max-node-unhandled-snapshot-ops ratchets-v3))
          (str "Node.js unhandled snapshot effects: " (pr-str (:node-unhandled snap-cov))))
      (is (<= (count (:jvm-unhandled snap-cov)) (:max-jvm-unhandled-snapshot-ops ratchets-v3))
          (str "JVM unhandled snapshot effects: " (pr-str (:jvm-unhandled snap-cov)))))

    (testing "BIP-061 Wave 2A: schema/verb-registry zero :any fields"
      (is (<= (:verb-registry-any-fields-count m) (:max-verb-registry-any-fields ratchets-v3))
          (str "schema/verb-registry still has :any fields: " (pr-str (:verb-registry-any-fields m)))))

    (testing "BIP-062 Wave 2 (P6): Single canonical wire-ingress fold (0 bypass callers)"
      (is (<= (:wire-ingress-decoders m) (:max-wire-ingress-decoders ratchets-v3))
          (str "Wire-ingress decoder bypass callers found outside canonical admit-wire-frame: "
               (pr-str (:wire-ingress-decoder-bypasses m)))))

    (testing "BIP-063 Wave 2 (P7): Single canonical WAL replay (rpc/pipeline) & zero duplicate gateway reducers"
      (is (<= (:wal-replay-implementations-count m) (:max-wal-replay-implementations ratchets-v3))
          (str "Multiple replay-wal-lines implementations found: "
               (pr-str (:wal-replay-implementations m))))
      (is (= ["src/bitecho/rpc/pipeline.cljc"] (:wal-replay-implementations m))
          (str "Only src/bitecho/rpc/pipeline.cljc may define replay-wal-lines, found: "
               (pr-str (:wal-replay-implementations m))))
      (is (<= (:gateway-reducers-count m) (:max-gateway-reducers ratchets-v3))
          (str "Legacy gateway reducer defs found: "
               (pr-str (:gateway-reducers m)))))

    (testing "BIP-063 Wave 3 (P7): Single Payment HWM Authority (rpc/pipeline.cljc only)"
      (is (<= (:payment-hwm-writers m) (:max-payment-hwm-writers ratchets-v3))
          (str "Payment HWM / reserve writers found outside src/bitecho/rpc/pipeline.cljc: "
               (pr-str (:payment-hwm-writer-bypasses m)))))

    (testing "BIP-067 Wave 1 (Vector 2356): Full Emitter-vs-Consumer Completeness Gate & Light-Node Lifecycle Coverage"
      (is (empty? (get-in m [:fx-emitter-consumer-coverage :unregistered-types]))
          (str "Emitted :fx/* types missing from fx/effect-families: "
               (pr-str (get-in m [:fx-emitter-consumer-coverage :unregistered-types]))))
      (is (<= (:unhandled-emitted-fx-ops-count m) (:max-unhandled-emitted-fx-ops ratchets-v3))
          (str "Unhandled emitted (:fx/type, :op) pairs exceeded ceiling (" (:unhandled-emitted-fx-ops-count m) "): "
               (pr-str (:unhandled-emitted-fx-ops m))))
      (is (<= (:light-node-unhandled-lifecycle-ops-count m) (:max-light-node-unhandled-lifecycle-ops ratchets-v3))
          (str "Light-node lifecycle effects emitted by runtime_adapter.cljc missing handlers in light_node_shared.cljc: "
               (pr-str (:light-node-unhandled-lifecycle-ops m)))))

    (testing "BIP-067 Wave 1 (INC-2026-12-29 / Lumen 1067): Zero raw non-v2 validator peer-mesh api/send! calls"
      (is (<= (:raw-peer-mesh-sends-count m) (:max-raw-peer-mesh-sends ratchets-v3))
          (str "Raw non-v2 validator peer-mesh api/send! calls found: "
               (pr-str (:raw-peer-mesh-sends m)))))

    (testing "BIP-069 Wave 2B (Vector 2381 / Lumen 1085): Zero new core->shell requires outside shell layer"
      (is (<= (:core-shell-requires-count m) (:max-core-shell-requires ratchets-v3))
          (str "Core->shell requires exceeded ceiling: " (pr-str (:core-shell-requires m))))
      (is (every? pre-existing-core-shell-requires (:core-shell-requires m))
          (str "Unexpected new core->shell requires found: "
               (pr-str (remove pre-existing-core-shell-requires (:core-shell-requires m))))))))
