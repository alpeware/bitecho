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
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.homoiconic-compression-ratchet-test :as ratchet]
            [bitecho.kernel :as kernel]
            [bitecho.primitive.envelope :as correlate]
            [bitecho.schema :as schema]
            [bitecho.shell.driver :as driver]
            [bitecho.shell.jvm :as jvm-shell]
            [bitecho.shell.sim :as sim]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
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
  {:max-zero-caller-primitives 0
   :max-mutable-cells 75
   :max-effect-executors-broad 6
   :max-legacy-effect-shapes 15
   :max-fx-op-pairs 23
   :max-fx-unregistered-families 0
   :max-kernel-clock-rng 0
   :max-dup-names-ge2 130
   :max-re-export-aliases 15
   :max-diag-writes 433
   :max-dropped-effect-calls 0
   :max-underscore-state-keys 6
   :max-pointer-table-writers 0
   :max-cell-legacy-branches 0
   :max-v2-projection-sites 0
   :max-v1-fallback-decodes 0
   :max-unbounded-wire-decodes 0
   :max-raw-signing-calls 0
   :max-pipe-signing-strings 0
   :max-legacy-adapter-bypass 0
   :max-revocation-stores 1
   :max-domain-fns-in-config 0
   :max-node-unhandled-snapshot-ops 0
   :max-jvm-unhandled-snapshot-ops 0
   :max-verb-registry-any-fields 0
   :max-wire-ingress-decoders 1
   :max-wal-replay-implementations 1
   :max-gateway-reducers 0
   :max-payment-hwm-writers 1
   :max-unhandled-emitted-fx-ops 0
   :max-light-node-unhandled-lifecycle-ops 0
   :max-raw-peer-mesh-sends 0
   :max-core-shell-requires 0
   ;; BIP-073 / BIP-074B / BIP-075A / BIP-075B Ratchet v3.1 ceilings (exact GREEN-at-HEAD, zero slack)
   :max-duplicate-shell-state-roots 0
   :max-core-io-calls 0
   :min-type-table-field-readers 5
   :max-admission-stacks 0
   :max-quorum-counters-outside-verify-threshold 0
   :max-record-table-instances 1
   :max-unverified-order-calls 0
   :max-distinct-domain-tags 174
   :max-unregistered-verb-calls 0
   ;; BIP-081 W1/W5/W6/W7/W8 / BIP-082 W4a Ratchet v3.2 ceilings & floors (§4.1–§4.9, exact zero slack)
   :max-relocation-neutral-p4-sexprs 166621
   :max-fx-host-families 9
   :max-fx-ops-per-family 5
   :max-registered-topics 10
   :max-host-control-non-host-ops 0
   :max-shim-registry-count 0
   :max-unregistered-shims 0
   :max-overdue-shims 0
   :max-bespoke-admission-impls 0
   :min-reachable-callers-admit 17
   :min-reachable-callers-authorized 4
   :min-reachable-callers-verify-threshold 19
   :min-reachable-callers-prove 69
   :min-reachable-callers-correlate 3
   :min-reachable-callers-registry 28
   ;; BIP-081 W3 (CC-7): Hub custody & deferred :fx/crypto only
   :max-hub-privkey-refs 0
   ;; BIP-081 W7 (CC-6a): Ratchet v3.2 split core scanners
   :max-core-host-interop 0
   :max-core-mutation 0})

(def ^:private v3-metric-specs
  "Flat 4-tuples `[metric-key ceil-key op target-val]` driving targets, CI assertions & distance-to-target."
  [:zero-caller-primitives-count :max-zero-caller-primitives :<= 0
   :mutable-cells :max-mutable-cells :<= 16
   :effect-executors-broad-count :max-effect-executors-broad :<= 4
   :legacy-effect-shapes :max-legacy-effect-shapes :<= 0
   :fx-op-pair-count :max-fx-op-pairs :<= 80
   :fx-unregistered-family-count :max-fx-unregistered-families :<= 0
   :kernel-clock-rng-count :max-kernel-clock-rng :<= 0
   :dup-names-ge2-count :max-dup-names-ge2 :<= 40
   :re-export-aliases-count :max-re-export-aliases :<= 0
   :diag-writes :max-diag-writes :<= 60
   :dropped-effect-calls :max-dropped-effect-calls :<= 0
   :underscore-state-keys :max-underscore-state-keys :<= 0
   :pointer-table-writers :max-pointer-table-writers :<= 0
   :cell-legacy-branches :max-cell-legacy-branches :<= 0
   :v2-projection-sites :max-v2-projection-sites :<= 0
   :v1-fallback-decodes :max-v1-fallback-decodes :<= 0
   :unbounded-wire-decodes :max-unbounded-wire-decodes :<= 0
   :raw-signing-calls :max-raw-signing-calls :<= 0
   :pipe-signing-strings :max-pipe-signing-strings :<= 0
   :legacy-adapter-bypass :max-legacy-adapter-bypass :<= 0
   :revocation-stores-count :max-revocation-stores :<= 1
   :domain-fns-in-config-count :max-domain-fns-in-config :<= 0
   :verb-registry-any-fields-count :max-verb-registry-any-fields :<= 0
   :wire-ingress-decoders :max-wire-ingress-decoders :<= 1
   :wal-replay-implementations-count :max-wal-replay-implementations :<= 1
   :gateway-reducers-count :max-gateway-reducers :<= 0
   :payment-hwm-writers :max-payment-hwm-writers :<= 1
   :unhandled-emitted-fx-ops-count :max-unhandled-emitted-fx-ops :<= 0
   :light-node-unhandled-lifecycle-ops-count :max-light-node-unhandled-lifecycle-ops :<= 0
   :raw-peer-mesh-sends-count :max-raw-peer-mesh-sends :<= 0
   :core-shell-requires-count :max-core-shell-requires :<= 0
   :duplicate-shell-state-roots-count :max-duplicate-shell-state-roots :<= 0
   :core-io-calls-count :max-core-io-calls :<= 0
   :type-table-field-readers-count :min-type-table-field-readers :>= 5
   :admission-stacks-count :max-admission-stacks :<= 1
   :quorum-counters-outside-verify-threshold-count :max-quorum-counters-outside-verify-threshold :<= 0
   :record-table-instances-count :max-record-table-instances :<= 1
   :unverified-order-calls-count :max-unverified-order-calls :<= 0
   :distinct-domain-tags-count :max-distinct-domain-tags :<= 60
   :unregistered-verb-calls-count :max-unregistered-verb-calls :<= 0
   ;; BIP-081 W1 Ratchet v3.2 (§4.2, §4.4, §4.6, §4.7, §4.8, §4.9)
   :relocation-neutral-p4-sexprs :max-relocation-neutral-p4-sexprs :<= 35000
   :fx-host-family-count :max-fx-host-families :<= 9
   :fx-max-ops-per-family :max-fx-ops-per-family :<= 5
   :registered-topics-count :max-registered-topics :<= 30
   :host-control-non-host-ops-count :max-host-control-non-host-ops :<= 0
   :shim-registry-count :max-shim-registry-count :<= 0
   :unregistered-shims-count :max-unregistered-shims :<= 0
   :overdue-shims-count :max-overdue-shims :<= 0
   :bespoke-admission-impls-count :max-bespoke-admission-impls :<= 0
   :reachable-callers-admit :min-reachable-callers-admit :>= 1
   :reachable-callers-authorized :min-reachable-callers-authorized :>= 1
   :reachable-callers-verify-threshold :min-reachable-callers-verify-threshold :>= 1
   :reachable-callers-prove :min-reachable-callers-prove :>= 1
   :reachable-callers-correlate :min-reachable-callers-correlate :>= 1
   :reachable-callers-registry :min-reachable-callers-registry :>= 1
   :hub-privkey-refs :max-hub-privkey-refs :<= 0
   :core-host-interop-count :max-core-host-interop :<= 0
   :core-mutation-count :max-core-mutation :<= 0])

(def ratchets-v3-targets
  "BIP-073 explicit target trajectory for every Ratchet v3 / v3.1 metric."
  (into {:max-node-unhandled-snapshot-ops 0 :max-jvm-unhandled-snapshot-ops 0}
        (map (fn [[_ ck _ tgt]] [ck tgt]))
        (partition 4 v3-metric-specs)))

(defn distance-to-target-report
  "BIP-073: Computes distance-to-target summary across all Ratchet v3/v3.1 metrics."
  [metrics]
  (let [rows (for [[mk ck op tgt] (partition 4 v3-metric-specs)
                   :let [cur (get metrics mk 0)
                         ceil (get ratchets-v3 ck)
                         at-tgt? (if (= op :>=) (>= cur tgt) (<= cur tgt))]]
               {:metric mk :current cur :ceiling ceil :target tgt
                :delta (if (= op :>=) (- tgt cur) (- cur tgt)) :at-target? at-tgt?})
        at-cnt (count (filter :at-target? rows))]
    {:total-metrics (count rows)
     :at-target-count at-cnt
     :remaining-count (- (count rows) at-cnt)
     :gaps (vec (remove :at-target? rows))}))

(def ^:private bip-or-inc-re #"(?:BIP-\d+(?:-W\d+)?|INC-\d{4}-\d{2}-\d{2})")

(def ^:const current-bip-wave
  "Current active BIP wave identifier for §4.3 exception expiry and §4.8 shim sunset checks."
  "BIP-082-W4a")

(defn parse-bip-wave
  "Parses `\"BIP-081-W2\"` -> `[81 2]` or `\"BIP-081\"` -> `[81 0]` for total ordering."
  [s]
  (when (string? s)
    (when-let [[_ b w] (re-find #"BIP-(\d+)(?:-W(\d+))?" s)]
      [(Long/parseLong b) (if w (Long/parseLong w) 0)])))

(defn bip-expired?
  "Returns true iff `expires-bip` is at or before `curr-bip` (or unparseable)."
  [expires-bip curr-bip]
  (let [e (parse-bip-wave expires-bip)
        c (parse-bip-wave curr-bip)]
    (if (and e c)
      (<= (compare e c) 0)
      true)))

(defn- valid-exception-entry?
  ([ex prev-v curr-v]
   (valid-exception-entry? ex prev-v curr-v current-bip-wave))
  ([ex prev-v curr-v curr-bip]
   (and (map? ex)
        (number? (:from ex)) (number? (:to ex))
        (== prev-v (:from ex)) (== curr-v (:to ex))
        (string? (:reason ex))
        (not (str/blank? (:reason ex)))
        (boolean (or (and (string? (:bip ex)) (re-find bip-or-inc-re (:bip ex)))
                     (re-find bip-or-inc-re (:reason ex))))
        (string? (:expires-bip ex))
        (boolean (re-find bip-or-inc-re (:expires-bip ex)))
        (not (bip-expired? (:expires-bip ex) curr-bip)))))

(defn find-expired-exceptions
  "BIP-081 §4.3: Returns all entries in `exceptions` (across `:v2` and `:v3`) whose
   `:expires-bip` is missing, malformed, or expired relative to `curr-bip`."
  ([exceptions] (find-expired-exceptions exceptions current-bip-wave))
  ([exceptions curr-bip]
   (vec
    (for [bucket [:v2 :v3]
          [k ex] (sort-by key (get exceptions bucket))
          :when (or (not (map? ex))
                    (not (string? (:expires-bip ex)))
                    (bip-expired? (:expires-bip ex) curr-bip))]
      {:bucket bucket :metric k :expires-bip (:expires-bip ex)}))))

(defn verify-ceiling-monotonicity
  "BIP-073/076/081 §4.3: Pure monotonicity verifier comparing `prev-ceilings` vs `curr-ceilings`.
   Returns a vector of violation maps for any `:max-*` increase or `:min-*` decrease
   lacking an exact `:from`->`:to` pinned, non-expired, BIP/INC-cited justification in `exceptions`."
  ([prev-ceilings curr-ceilings exceptions]
   (verify-ceiling-monotonicity prev-ceilings curr-ceilings exceptions current-bip-wave))
  ([prev-ceilings curr-ceilings exceptions curr-bip]
   (let [ex-map (if (map? exceptions) exceptions {})]
     (vec
      (for [[k prev-v] (sort-by key prev-ceilings)
            :let [curr-v (get curr-ceilings k)
                  kn (name k)]
            :when (and (number? prev-v) (number? curr-v)
                       (or (and (str/starts-with? kn "max-") (> curr-v prev-v))
                           (and (str/starts-with? kn "min-") (< curr-v prev-v))))
            :let [ex (get ex-map k)]
            :when (not (valid-exception-entry? ex prev-v curr-v curr-bip))]
        {:metric k :prev prev-v :curr curr-v :exception ex})))))

(defn- resolve-monotonicity-base-ref
  []
  (try
    (let [hd (str/trim (:out (sh/sh "git" "rev-parse" "HEAD")))
          dirty? (not (str/blank? (:out (sh/sh "git" "status" "--porcelain"))))
          mb-origin (let [{:keys [exit out]} (sh/sh "git" "merge-base" "HEAD" "origin/main")]
                      (when (zero? exit) (str/trim out)))
          mb-main (let [{:keys [exit out]} (sh/sh "git" "merge-base" "HEAD" "main")]
                    (when (zero? exit) (str/trim out)))
          mb (or (when (and (not (str/blank? mb-origin)) (or dirty? (not= mb-origin hd))) mb-origin)
                 (when (and (not (str/blank? mb-main)) (or dirty? (not= mb-main hd))) mb-main))]
      (or mb "HEAD~1"))
    (catch Throwable _ "HEAD~1")))

(defn load-ratchet-exceptions
  "Reads `test/bitecho/ratchet_exceptions.edn` without `slurp`."
  []
  (let [f (io/file "test/bitecho/ratchet_exceptions.edn")]
    (if (.exists f)
      (with-open [r (java.io.PushbackReader. (io/reader f))]
        (edn/read r))
      {:v2 {} :v3 {}})))

(defn- extract-def-map-from-git
  [git-ref path def-sym]
  (try
    (let [{:keys [exit out]} (sh/sh "git" "show" (str git-ref ":" path))]
      (when (and (zero? exit) (not (str/blank? out)))
        (let [forms (e/parse-string-all out ratchet/parse-opts)]
          (some (fn [f]
                  (when (and (seq? f) (= 'def (first f)) (= def-sym (second f)) (map? (last f)))
                    (last f)))
                forms))))
    (catch Throwable _ nil)))

;; =============================================================================
;; Constants & Domain Specs
;; =============================================================================

(def target-primitives
  "Declared target-architecture primitives tracked by `primitive-prod-callers`."
  {:envelope-v2-msg-id {:ns 'bitecho.primitive.envelope :names #{"envelope-v2-msg-id"}}
   :advance-hop {:ns 'bitecho.primitive.envelope :names #{"advance-hop"}}
   :tree-v1-adapter {:ns 'bitecho.primitive.blob
                     :names #{"chunk-manifest-v1->tree-v1"
                              "tree-v1->chunk-manifest-v1"
                              "validate-tree-v1"
                              "tree-v1-cid"}}
   :record->entity-envelope {:ns 'bitecho.cap.datalog :names #{"record->entity-envelope" "project-entity-datoms"}}
   :principal/prove {:ns 'bitecho.primitive.principal :names #{"prove"}}
   :grant/issue-grant {:ns 'bitecho.primitive.grant :names #{"issue-grant"}}
   :create-runtime {:ns 'bitecho.shell.driver :names #{"create-driver"}}
   :step-and-exec! {:ns 'bitecho.shell.driver :names #{"step-and-exec!"}}})

(def ^:private dup-allowlist
  #{"transition" "-main" "decode"})

(def ^:private extended-kernel-prefixes
  ["src/bitecho/core/"
   "src/bitecho/hub/"
   "src/bitecho/economy/"
   "src/bitecho/cap/"
   "src/bitecho/state/"
   "src/bitecho/governance/"
   "src/bitecho/circles/"
   "src/bitecho/streamlet/"
   "src/bitecho/sieve/"
   "src/bitecho/primitive/"
   "src/bitecho/codec/"
   "src/bitecho/sci/"])

(def ^:private extended-kernel-exact
  #{"src/bitecho/state_machine.cljc"
    "src/bitecho/kernel.cljc"
    "src/bitecho/schema.cljc"})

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
  "Derived from `record/extract-legacy-state-pointers` plus canonical record-table/index keys."
  #{:pointers :artifact-pointers :storage-pointers
    :capabilities :artifact-tombstones :record-table :read-index})

(def ^:private raw-signing-fn-names
  #{"canonical-signing-bytes" "sign-canonical" "verify-canonical"})

(def ^:private write-ops
  #{'assoc 'assoc-in 'update 'update-in 'dissoc})

(def ^:private pointer-write-ops
  #{'assoc 'assoc-in 'update 'update-in 'dissoc 'merge 'into 'swap!})

(def ^:private consensus-ns-prefixes
  ["src/bitecho/economy/" "src/bitecho/circles/"
   "src/bitecho/bridge/" "src/bitecho/streamlet/"])

(defn- consensus-file?
  [path]
  (or (= path "src/bitecho/state_machine.cljc")
      (boolean (some #(str/starts-with? path %) consensus-ns-prefixes))))

(def ^:private legacy-ledger-keys
  #{:escrows :bounty-escrows :vaults :htlcs})

(def ^:private persistence-boot-paths
  #{"src/bitecho/fressian.cljc"
    "src/bitecho/shell/jvm.clj"
    "src/bitecho/shell/node.cljs"
    "src/bitecho/shell/browser_shell.cljs"})

(def ^:private legacy-adapter-bypass-keys
  #{:legacy-verify-fn :legacy-adapter? :allow-issuer-equals-subject?
    :ignore-not-before? :allow-missing-clock?})

(def ^:private transition-fn-re
  #"^(?:transition|step|apply-|reduce-|admit-|handle-)")

(def ^:private type-table-policy-fields
  #{:window :rate :admission :max-skew-epochs :wire-strip-keys})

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

(def ^:private atomic-ctor->k
  {'AtomicReference. :atomic-ref 'java.util.concurrent.atomic.AtomicReference. :atomic-ref
   'AtomicLong. :atomic-long 'java.util.concurrent.atomic.AtomicLong. :atomic-long
   'AtomicBoolean. :atomic-bool 'java.util.concurrent.atomic.AtomicBoolean. :atomic-bool})

(def ^:private atomic-new->k
  {'AtomicReference :atomic-ref 'java.util.concurrent.atomic.AtomicReference :atomic-ref
   'AtomicLong :atomic-long 'java.util.concurrent.atomic.AtomicLong :atomic-long
   'AtomicBoolean :atomic-bool 'java.util.concurrent.atomic.AtomicBoolean :atomic-bool})

(defn scan-mutable-cells
  "Pure scanner counting ALL mutable cell types in `forms` (including `#js {:v ...}` / `box-*`
   and 1-element `(object-array 1)` / `(make-array ... 1)` mutable boxes)."
  [forms]
  (let [counts (volatile! {:atom 0 :volatile 0 :io-cell 0 :cursor 0
                           :atomic-ref 0 :atomic-long 0 :atomic-bool 0
                           :alter-var-root 0 :non-interop-set 0 :defonce-dynamic 0
                           :js-box 0 :array-box 0})
        bump! #(vswap! counts update % inc)]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (cond
           (and (map? x) (:edamame/js-literal (meta x)) (contains? x :v)) (bump! :js-box)
           (seq? x)
           (let [hd (first x)
                 hd-name (when (symbol? hd) (name hd))
                 ak (or (atomic-ctor->k hd) (when (= 'new hd) (atomic-new->k (second x))))]
             (cond
               (= 'atom hd) (bump! :atom)
               (= 'volatile! hd) (bump! :volatile)
               (= "make-io-cell" hd-name) (bump! :io-cell)
               (and hd-name (or (= "root-path-cursor" hd-name) (re-find #"-atom-cursor!?$" hd-name))) (bump! :cursor)
               ak (bump! ak)
               (#{"alter-var-root" "alter-var-root!"} hd-name) (bump! :alter-var-root)
               (and (= 'set! hd) (symbol? (second x))) (bump! :non-interop-set)
               (and (= 'defonce hd) (symbol? (second x)) (true? (:dynamic (meta (second x))))) (bump! :defonce-dynamic)
               (and hd-name (#{"box-get" "box-set!" "box-upd!" "box-cas!" "box-swap-prev!"} hd-name)) (bump! :js-box)
               (or (and (= 'object-array hd) (= 1 (second x))) (and (= 'make-array hd) (= 1 (last x)))) (bump! :array-box)))))))
    (let [m @counts]
      (assoc m :total (reduce + 0 (vals m))))))

(def ^:private frozen-non-signing-pipe-prefixes
  "BIP-081 W8 (CC-6b): Closed, per-file audited set of frozen live non-signing wire
   primitives (Principal ID / rotation / context separation, Envelope-v2 domain tag,
   HKDF KDF info / KEM combiner contexts, and deterministic SHA-256 content-ID hashes)
   that MUST remain byte-identical for live devnet rolling-upgrade compatibility.
   Every legacy pipe-delimited signature builder has been deleted; any other
   `bitecho-*-vN|` string anywhere in `src/bitecho/` fails CI immediately."
  {"src/bitecho/crypto/pqc.cljc" #{"bitecho-mldsa65-pk-bind-v2|" "bitecho-pid-v1|"}
   "src/bitecho/crypto/sealed.cljc" #{"bitecho-offer-x25519-v1|" "bitecho-offer-mlkem768-v2|" "bitecho-sealed-offer-v1|" "bitecho-snap-dek-wrap-v1|"}
   "src/bitecho/crypto/subnet_broadcast.cljc" #{"bitecho-bcast-sender-v1|" "bitecho-bcast-msg-v1|" "bitecho-bcast-inner-id-v1|" "bitecho-keybox-v1|"}
   "src/bitecho/economy/escrow.cljc" #{"bitecho-escrow-v1|"}
   "src/bitecho/hub/messaging.cljc" #{"bitecho-broadcast-id-v1|"}
   "src/bitecho/primitive/envelope.cljc" #{"bitecho-env-v2|"}
   "src/bitecho/primitive/grant.cljc" #{"bitecho-dac-v1|"}
   "src/bitecho/primitive/principal.cljc" #{"bitecho-pid-v1|" "bitecho-pid-rotate-v1|" "bitecho-ctx-v1|"}})

(def ^:private non-store-revocation-keywords
  "BIP-081 W5 (CC-5.2): Closed, audited set of non-store keywords whose name matches
   `revoked-*` (frozen wire schema fields, diagnostic/error codes, and Rolodex contact
   fields). Any other `:revoked-*` or `:grant-revocations` keyword in `src/bitecho/`
   is counted as a scattered revocation store."
  #{:grant/revoked-at-epoch :revoked-before-epoch :revoked-epoch
    :revoked-deploy-authority :revoked-principal-signer
    :revoked-signer-reactivation-rejected :revoked-trust-anchors-evicted
    :revoked-count :revoked-actions :contact/revoked-actions})

(def ^:private legacy-kind-alias-keys
  "Vector 2356 anti-gaming: alias keys that must NEVER be used to disguise a legacy
   effect map and evade `:legacy-kind-maps` detection."
  #{:effect-kind :fx-kind :cmd-kind :action-kind :op-kind :event-kind})

(def ^:private non-effect-domain-kind-allowlist
  "BIP-068 Wave 2A (Vector 2356): Closed, audited registry of genuine non-effect domain
   value structs (protocol descriptors, policy ASTs, WAL records, HTTP route/gate results,
   query plans, tracker items) that legitimately use `:kind <kw>` without `:fx/type`.
   - Any `:kind <kw>` outside this closed per-file set (and without a canonical `:fx/type`
     in `schema/effect-families`) is counted as `:legacy-kind-maps`.
   - Any map with `:type \"diagnose\"` or `:type :diagnose` without `:fx/type :fx/diagnose`
     is ALWAYS counted (even in allowlisted files).
   - Any map using a disguised alias key in `legacy-kind-alias-keys` without canonical
     `:fx/type` is ALWAYS counted (zero exceptions)."
  {"src/bitecho/cap/witness.cljc" #{:committee :batch}
   "src/bitecho/core/infra.cljc" #{:static-public-web :public-blob-cid
                                   :public-web-pointer-target :authenticated-keybox-target}
   "src/bitecho/core/storage.cljc" #{:raw-bytes}
   "src/bitecho/cap/updater.cljc" #{:os :runtime :app}
   "src/bitecho/cap/devops_repl.cljc" #{:devops}
   "src/bitecho/hub/messaging.cljc" #{:broadcast}
   "src/bitecho/hub/session.cljc" #{:direct}
   "src/bitecho/hub/storage.cljc" #{:storage :artifact :anchor :bip
                                    :artifact-list :artifact-cid :artifact-path
                                    :storage-path :storage-list
                                    :capability-resolve :capability :capability-list :ok}
   "src/bitecho/primitive/envelope.cljc" #{:validator :peer :subnet :broadcast
                                           :receive-gossip :data :vote
                                           :env2 :env2-wire :env2-consensus
                                           :env2-signed :env2-v1-retired :env2-negative}
   "src/bitecho/primitive/grant.cljc" #{:none :cap-ech :bps :vault-spend}
   "src/bitecho/primitive/principal.cljc" #{:pubkey :threshold :self-path-owner :any-of}
   "src/bitecho/rpc/pipeline.cljc" #{:release :reserve :commit :escrow-settled}
   "src/bitecho/rpc/server_ctx.cljc" #{:reserve :commit}
   "src/bitecho/shell/server_shared.cljc" #{:enforcement :pressure :staged-missing :quota :auth}
   "src/bitecho/transport/peer_rpc.cljc" #{:peer}
   "src/bitecho/transport/rpc.cljc" #{:peer}})

(defn- canonical-fx-type?
  [v]
  (and (keyword? v) (contains? schema/effect-families v)))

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
  "Pure scanner counting legacy effect shapes in `forms`."
  [path forms]
  (let [counts (volatile! {:effect-maps-and-assocs 0 :effect-destructures 0
                           :legacy-type-diagnose 0 :legacy-kind-maps 0 :legacy-return-keys 0})
        check-m!
        (fn [m lit?]
          (when (and (contains? m :effect) (not (and lit? (= path "src/bitecho/schema.cljc") (= :map (:effect m)))))
            (vswap! counts update :effect-maps-and-assocs inc))
          (when (and lit? (vector? (:keys m)) (some #{'effect} (:keys m)))
            (vswap! counts update :effect-destructures inc))
          (when (= :diagnose (:type m)) (vswap! counts update :legacy-type-diagnose inc))
          (when (legacy-kind-map? path m) (vswap! counts update :legacy-kind-maps inc))
          (doseq [rk always-legacy-return-keys :when (contains? m rk)]
            (vswap! counts update :legacy-return-keys inc))
          (when (legacy-response-map? m) (vswap! counts update :legacy-return-keys inc)))]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (cond
           (map? x) (check-m! x true)
           (and (seq? x) (= 'assoc (first x)))
           (check-m! (into {} (keep (fn [[k v]] (when (keyword? k) [k v])) (partition 2 (drop 2 x)))) false)
           (and (seq? x) (#{'assoc-in 'update 'update-in} (first x))
                (some #(or (always-legacy-return-keys %) (and (vector? %) (some always-legacy-return-keys %))) (rest x)))
           (vswap! counts update :legacy-return-keys inc)))))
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
           (and (symbol? x) (or (clock-rng-exact-syms x)
                                (and (= "random-bytes" (name x)) (#{"crypto" "bitecho.crypto"} (namespace x)))))
           (vswap! hits conj [path x])

           (and (seq? x) (symbol? (first x))
                (let [hd (first x) ns-p (namespace hd)]
                  (and (or (nil? ns-p) (#{"clojure.core" "cljs.core"} ns-p))
                       (clock-rng-call-heads (name hd)))))
           (vswap! hits conj [path (first x)])

           (and (seq? x) (or (and (clock-rng-zero-arg-ctors (first x)) (= 1 (count x)))
                             (and (= 'new (first x))
                                  (or (clock-rng-new-always-classes (second x))
                                      (and (clock-rng-new-zero-arg-classes (second x)) (= 2 (count x)))))))
           (vswap! hits conj [path x])

           (and (seq? x) (= '.now (first x)) (= 'js/Date (second x)))
           (vswap! hits conj [path '(.now js/Date)])))))
    @hits))

(defn scan-primitive-callers
  "BIP-073 behavioral-reachability caller scanner: counts qualified call heads in `forms`
   (for `ns-sym` with `alias->ns`) matching `primitives-spec`, excluding calls inside the
   primitive's own defining namespace AND excluding discarded statement-position or `_`-bound
   calls to value-returning (non-`!`) primitives."
  [ns-sym alias->ns forms primitives-spec]
  (let [counts (volatile! (zipmap (keys primitives-spec) (repeat 0)))]
    (letfn [(walk-body [body tail-consumed?]
              (when (seq body)
                (doseq [b (butlast body)] (walk-val b false))
                (walk-val (last body) tail-consumed?)))
            (walk-val [x consumed?]
              (cond
                (and (seq? x) (= 'quote (first x))) nil
                (reader-conditional? x)
                (doseq [b (take-nth 2 (rest (:form x)))] (walk-val b consumed?))
                (seq? x)
                (let [hd (first x)]
                  (when (and (symbol? hd) (some? (namespace hd)))
                    (let [ns-part (namespace hd)
                          fn-part (name hd)
                          resolved-ns (or (get alias->ns ns-part) (symbol ns-part))]
                      (when (or consumed? (str/ends-with? fn-part "!"))
                        (doseq [[prim-k {:keys [ns names]}] primitives-spec]
                          (when (and (not= ns-sym ns)
                                     (= resolved-ns ns)
                                     (contains? names fn-part))
                            (vswap! counts update prim-k inc))))))
                  (cond
                    (#{'do 'try} hd)
                    (walk-body (rest x) consumed?)

                    (#{'let 'loop 'binding 'with-open} hd)
                    (do (when (vector? (second x))
                          (doseq [[lhs rhs] (partition 2 (second x))]
                            (walk-val rhs (not= '_ lhs))))
                        (walk-body (nnext x) consumed?))

                    (#{'when 'when-not 'when-let 'when-some} hd)
                    (do (walk-val (second x) true)
                        (walk-body (nnext x) consumed?))

                    (= 'doseq hd)
                    (do (when (vector? (second x))
                          (doseq [[_ rhs] (partition 2 (second x))] (walk-val rhs true)))
                        (walk-body (nnext x) false))

                    (#{'defn 'defn- 'fn 'fn*} hd)
                    (let [rem-forms (drop-while #(not (or (vector? %) (seq? %))) (rest x))]
                      (if (vector? (first rem-forms))
                        (walk-body (rest rem-forms) true)
                        (doseq [ar rem-forms :when (seq? ar)]
                          (walk-body (rest ar) true))))

                    :else
                    (doseq [el (rest x)] (walk-val el true))))
                (coll? x)
                (doseq [el x] (walk-val el true))))]
      (doseq [form forms] (walk-val form true)))
    @counts))

(defn core-non-shell-file?
  "Returns true iff `path` is a production source file under `src/bitecho/`
   outside the shell layer (`src/bitecho/shell.cljc`, `src/bitecho/shell/*`,
   `src/bitecho/*_main.cljs`, `src/bitecho/main.clj`)."
  [path]
  (and (str/starts-with? path "src/bitecho/")
       (not= path "src/bitecho/shell.cljc")
       (not (str/starts-with? path "src/bitecho/shell/"))
       (not= path "src/bitecho/main.clj")
       (not (re-matches #"src/bitecho/[^/]+_main\.cljs" path))))

(def ^:private core-host-interop-allowlist
  #{"src/bitecho/util/platform.cljc"
    "src/bitecho/fressian.cljc"
    "src/bitecho/crypto.cljc"})

(defn- core-host-interop-allowlisted? [path]
  (or (contains? core-host-interop-allowlist path)
      (str/starts-with? path "src/bitecho/crypto/")))

(defn scan-core-host-interop
  "BIP-081 W7 (CC-6a) Ratchet v3.2 split scanner: flags `js/*` and `setTimeout`/`setInterval`
   inside non-shell `src/bitecho/` files outside the platform/codec/crypto boundary."
  [path forms]
  (if (or (not (core-non-shell-file? path))
          (core-host-interop-allowlisted? path))
    []
    (let [hits (volatile! [])]
      (doseq [form forms]
        (walk-code
         form
         (fn [x]
           (cond
             (and (symbol? x) (= "js" (namespace x)))
             (vswap! hits conj [path x])

             (and (symbol? x) (#{"setTimeout" "setInterval"} (name x)) (not= "js" (namespace x)))
             (vswap! hits conj [path x])))))
      @hits)))

(defn scan-core-mutation
  "BIP-081 W7 (CC-6a) Ratchet v3.2 split scanner: flags `swap!`, `reset!`, and `@`/`deref`
   calls inside non-shell `src/bitecho/` files (ignoring protocol/deftype method definitions)."
  [path forms]
  (if-not (core-non-shell-file? path)
    []
    (let [hits (volatile! [])]
      (doseq [form forms]
        (walk-code
         form
         (fn [x]
           (when (and (seq? x)
                      (symbol? (first x))
                      (#{"swap!" "reset!" "deref"} (name (first x)))
                      (not (and (= "deref" (name (first x)))
                                (vector? (second x)))))
             (vswap! hits conj [path (first x)])))))
      @hits)))

(defn scan-core-io-calls
  "BIP-073 / BIP-081 W7 composite scanner: union of `scan-core-host-interop` and `scan-core-mutation`."
  [path forms]
  (into (scan-core-host-interop path forms)
        (scan-core-mutation path forms)))

(defn scan-type-table-field-readers
  "BIP-073 Report #3 invariant: returns the set of `type-table-policy-fields` that have
   at least one reader site in `envelope_v2.cljc` outside `(def envelope-v2-type-table ...)`."
  [forms]
  (let [readers (volatile! #{})]
    (doseq [form forms]
      (when-not (and (seq? form) (= 'def (first form)) (= 'envelope-v2-type-table (second form)))
        (walk-code
         form
         (fn [x]
           (when (and (keyword? x) (contains? type-table-policy-fields x))
             (vswap! readers conj x))))))
    @readers))

(def ^:private kernel-dispatch-fn-names
  #{"step!" "step-runtime!" "step" "step-one" "enqueue-events!" "step-and-exec!"})

(def ^:private registered-kernel-ops
  (-> (set (keys schema/verb-registry))
      (into (keys schema/event-catalog))
      (into kernel/async-completion-ops)
      (into kernel/shell-completion-ops)
      (into kernel/broadcast-topic-ops)))

(defn scan-unregistered-verb-calls
  "BIP-073 Report #3 invariant: catches kernel dispatch calls passing a literal event map
   `{:op :kw ...}` (or vector thereof) whose `:op` is absent from `schema/verb-registry` + `kernel/shell-only-ops`."
  [path forms]
  (let [hits (volatile! [])
        check-arg (fn check-arg [a]
                    (cond
                      (and (map? a) (keyword? (:op a)) (not (contains? registered-kernel-ops (:op a))))
                      (vswap! hits conj [path (:op a)])
                      (vector? a) (doseq [el a] (check-arg el))))]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (when (and (seq? x) (symbol? (first x))
                    (contains? kernel-dispatch-fn-names (name (first x))))
           (doseq [arg (rest x)] (check-arg arg))))))
    @hits))

(defn scan-quorum-counters
  "BIP-073 Report #3 invariant: flags top-level fns outside `primitive/principal.cljc`
   implementing custom quorum signature counting/verification instead of `principal/verify-threshold`."
  [path forms]
  (if (or (not (str/starts-with? path "src/bitecho/"))
          (= path "src/bitecho/primitive/principal.cljc"))
    []
    (let [hits (volatile! [])]
      (doseq [d (expand-top-level-defs forms)
              :when (or (#{'defn 'defn-} (first d)) (def-lambda? d))]
        (let [nm (name (second d))
              quorum-name? (boolean (re-find #"(?:verify-.*quorum|quorum-.*verify|count-valid-sigs)" nm))
              uses-vt? (volatile! false)]
          (when quorum-name?
            (walk-code d (fn [x]
                           (when (and (symbol? x) (= "verify-threshold" (name x)))
                             (vreset! uses-vt? true))))
            (when-not @uses-vt?
              (vswap! hits conj [path nm])))))
      @hits)))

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
   for any prod function outside `src/bitecho/primitive/envelope.cljc` that directly calls
   `decode-envelope-v2-wire` or `unwrap-authenticated-agent-event-detailed` instead of
   routing through the single canonical `admit-wire-frame` ingress fold."
  [path forms]
  (if (or (not (str/starts-with? path "src/bitecho/"))
          (= path "src/bitecho/primitive/envelope.cljc"))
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

(defn- transition-call?
  [expr]
  (and (seq? expr) (symbol? (first expr))
       (boolean (re-find transition-fn-re (name (first expr))))))

(defn- form-reads-key-of?
  [forms sym ks]
  (let [found? (volatile! false)]
    (doseq [f forms]
      (walk-code
       f
       (fn [x]
         (when (seq? x)
           (when (or (and (ks (first x)) (= sym (second x)))
                     (and (= 'get (first x)) (= sym (second x)) (ks (nth x 2 nil))))
             (vreset! found? true))))))
    @found?))

(defn analyze-v3-file
  "Single-pass Ratchet v3/v3.1 AST analyzer over a single file's parsed `forms`."
  [path forms]
  (let [src? (str/starts-with? path "src/")
        src-bitecho? (str/starts-with? path "src/bitecho/")
        config-file? (str/starts-with? path "src/bitecho/config/")
        crypto-file? (or (= path "src/bitecho/crypto.cljc")
                         (= path "src/bitecho/primitive/principal.cljc")
                         (str/starts-with? path "src/bitecho/crypto/"))
        record-file? (= path "src/bitecho/primitive/pointer.cljc")
        env2-file? (= path "src/bitecho/primitive/envelope.cljc")
        boot-file? (contains? persistence-boot-paths path)
        cons-file? (consensus-file? path)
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
        admission-defs (if src-bitecho?
                         (->> top-defs
                              (filter #(and (= 'defn (first %)) (str/starts-with? (name (second %)) "admit-")))
                              (mapv #(vector path (name (second %)))))
                         [])
        wire-bypasses (scan-wire-ingress-decoder-bypasses path forms)
        payment-hwm-bypasses (scan-payment-hwm-writer-bypasses path forms)
        core-host-interop (scan-core-host-interop path forms)
        core-mutation (scan-core-mutation path forms)
        core-io (into core-host-interop core-mutation)
        unreg-verbs (if src-bitecho? (scan-unregistered-verb-calls path forms) [])
        quorum-ctrs (scan-quorum-counters path forms)
        dup-root? (and (pos? (get prim-callers :create-runtime 0))
                       (pos? (get mut-cells :atom 0)))
        unver-orders (volatile! [])
        domain-tags (volatile! #{})
        rt-init? (volatile! false)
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
        rev-stores (volatile! #{})
        check-map!
        (fn [m]
          (when (and (keyword? (:fx/type m)) (= "fx" (namespace (:fx/type m))) (keyword? (:op m)))
            (vswap! fx-op-pairs conj [(:fx/type m) (:op m)]))
          (when (true? (:allow-backrefs? m)) (vswap! v1-fallback inc))
          (when (and (not env2-file?) (#{:rpc-req :peer-rpc-req} (:bitecho/type m))) (vswap! v2-proj inc))
          (doseq [lk legacy-adapter-bypass-keys :when (contains? m lk)] (vswap! leg-bypass inc))
          (when (true? (:legacy-adapter-verified? m)) (vswap! leg-bypass inc))
          (when (true? (:allow-legacy-adapter? m)) (vswap! leg-bypass inc))
          (when (false? (:verify? m)) (vswap! unver-orders conj [path :verify?-false]))
          (when (true? (:skip-verify? m)) (vswap! unver-orders conj [path :skip-verify?-true]))
          (when (true? (:unverified? m)) (vswap! unver-orders conj [path :unverified?-true]))
          (doseq [k (keys m) :when (underscore-state-key? k)] (vswap! underscore-keys inc)))]
    (when src-bitecho?
      (doseq [form forms]
        (walk-code
         form
         (fn [x]
           (when (keyword? x)
             (when (and (= "fx" (namespace x)) (not= :fx/type x) (not (contains? schema/effect-families x)))
               (vswap! fx-unreg conj x))
             (when (and (re-matches #"(?:revoked-.*|grant-revocations)" (name x))
                        (not (contains? non-store-revocation-keywords x)))
               (vswap! rev-stores conj x))
             (when (and cons-file? (contains? legacy-ledger-keys x)) (vswap! cell-branches inc)))
           (when (string? x)
             (when-let [m-pipe (re-find #"bitecho-[a-zA-Z0-9_-]+-v\d+\|" x)]
               (when-not (contains? (get frozen-non-signing-pipe-prefixes path) m-pipe)
                 (vswap! pipe-strs inc)))
             (when (re-matches #"bitecho-[a-z0-9._:/-]{2,64}" x) (vswap! domain-tags conj x)))
           (when (symbol? x)
             (let [xn (name x) xns (namespace x)]
               (when (#{"active-cutover?" "cutover?"} xn) (vswap! cell-branches inc))
               (when (and (not record-file?) (= "init-record-table" xn)) (vreset! rt-init? true))
               (when-not boot-file?
                 (when (or (and (#{"fressian" "bitecho.fressian"} xns) (#{"decode" "decode-wire" "decode-canonical"} xn))
                           (and (#{"edn" "clojure.edn" "cljs.reader"} xns) (= "read-string" xn)))
                   (vswap! unbounded-dec inc))
                 (when (and (#{"fressian" "bitecho.fressian"} xns) (= "decode-local-persistence-wire" xn))
                   (vswap! v1-fallback inc)))))
           (when (map? x) (check-map! x))
           (when (seq? x)
             (let [hd (first x) hd-name (when (symbol? hd) (name hd))]
               (when (= 'assoc hd)
                 (check-map! (into {} (keep (fn [[k v]] (when (keyword? k) [k v])) (partition 2 (drop 2 x))))))
               ;; underscore-state-keys in update / update-in / assoc-in / dissoc
               (when (and (#{'update 'update-in 'assoc-in 'dissoc} hd)
                          (some #(or (underscore-state-key? %)
                                     (and (vector? %) (some underscore-state-key? %)))
                                (rest x)))
                 (vswap! underscore-keys inc))
               ;; cell-legacy-branches: (= / not= :active-cutover|:disabled ...) with resolve-cell-mode
               (when (and (#{'= 'not=} hd)
                          (some #{:active-cutover :disabled :shadow} (rest x))
                          (or (some #{:active-cutover} (rest x))
                              (str/includes? (pr-str x) "resolve-cell-mode")))
                 (vswap! cell-branches inc))
               ;; diag-writes: update-in/assoc-in/update targeting :diagnostics & bump-diag
               (when (and (#{'update-in 'assoc-in 'update} hd)
                          (some #(or (= :diagnostics %)
                                     (and (vector? %) (some #{:diagnostics} %)))
                                (rest x)))
                 (vswap! diag-updates inc))
               (when (= "bump-diag" hd-name)
                 (vswap! bump-diags inc))
               ;; dropped-effects: (:state (t ...)), (get (t ...) :state), (first (t ...)), let [st _] / let r (:state r)
               (when (or (and (= :state hd) (transition-call? (second x)))
                         (and (= 'get hd) (= :state (nth x 2 nil)) (transition-call? (second x)))
                         (and (= 'first hd) (transition-call? (second x))))
                 (vswap! dropped-calls inc))
               (when (and (= 'let hd) (vector? (second x)))
                 (let [body (nnext x)]
                   (doseq [[lhs rhs] (partition 2 (second x))
                           :when (transition-call? rhs)]
                     (cond
                       (and (vector? lhs) (>= (count lhs) 2) (= '_ (second lhs)))
                       (vswap! dropped-calls inc)

                       (and (symbol? lhs)
                            (form-reads-key-of? body lhs #{:state})
                            (not (form-reads-key-of? body lhs #{:effects :fx})))
                       (vswap! dropped-calls inc)))))
               ;; pointer-table-writers outside core/record.cljc (assoc/update/merge/into/swap!)
               (when (and (not record-file?)
                          (pointer-write-ops hd)
                          (some #(or (pointer-table-key? %)
                                     (and (vector? %) (some pointer-table-key? %))
                                     (and (map? %) (some pointer-table-key? (keys %))))
                                (rest x)))
                 (vswap! ptr-writers inc))
               ;; v2-projection-sites outside envelope_v2.cljc (fn names + (case (:t ...) ...))
               (when (and (not env2-file?)
                          (or (and hd-name
                                   (or (#{"internal-call->v1-req"
                                          "internal-reply->v1-res"
                                          "decode-inbound-wire-v1-or-v2"} hd-name)
                                       (re-find #"(?:v2->v1|envelope-v2->v1)" hd-name)))
                              (and (= 'case hd)
                                   (seq? (second x))
                                   (= :t (first (second x))))))
                 (vswap! v2-proj inc))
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
     :payment-hwm-writer-bypasses payment-hwm-bypasses
     :duplicate-shell-state-root? dup-root?
     :core-host-interop core-host-interop
     :core-mutation core-mutation
     :core-io-calls core-io
     :admission-stacks admission-defs
     :quorum-counters quorum-ctrs
     :record-table-init? @rt-init?
     :unverified-order-calls @unver-orders
     :distinct-domain-tags @domain-tags
     :unregistered-verb-calls unreg-verbs}))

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

(defn- handler-binding-val?
  "Returns true iff AST form `v` represents a real handler binding (fn, symbol, call, or nested map)
   rather than a bare scalar/keyword data literal."
  [v]
  (and (some? v)
       (not (keyword? v))
       (not (string? v))
       (not (number? v))
       (not (boolean? v))))

(defn- add-dispatch-key!
  [kws k]
  (cond
    (keyword? k) (vswap! kws conj k)
    (and (vector? k) (= 2 (count k)) (keyword? (second k))) (vswap! kws conj (second k))))

(defn extract-handled-fx-keywords
  "BIP-080A1: Extracts effect `:op` keywords from REAL dispatch bindings in shell dispatcher
   `forms` (`case`, `condp`, `defmethod`, handler-table maps, and `assoc` handler-table builders),
   ignoring bare keyword mentions in comments, strings, vectors, or data/effect literals."
  [forms]
  (let [kws (volatile! #{})]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (cond
           (map? x)
           (doseq [[k v] x]
             (when (handler-binding-val? v)
               (add-dispatch-key! kws k)))

           (seq? x)
           (let [hd (first x)]
             (cond
               (= 'case hd)
               (doseq [[test-const _] (partition 2 (drop 2 x))]
                 (cond
                   (keyword? test-const) (vswap! kws conj test-const)
                   (seq? test-const) (doseq [el test-const :when (keyword? el)] (vswap! kws conj el))))

               (= 'condp hd)
               (doseq [[test-expr _] (partition 2 (drop 3 x))]
                 (cond
                   (keyword? test-expr) (vswap! kws conj test-expr)
                   (set? test-expr) (doseq [el test-expr :when (keyword? el)] (vswap! kws conj el))))

               (= 'defmethod hd)
               (let [dv (nth x 2 nil)]
                 (cond
                   (keyword? dv) (vswap! kws conj dv)
                   (vector? dv) (doseq [el dv :when (keyword? el)] (vswap! kws conj el))))

               (= 'assoc hd)
               (let [args (rest x)
                     pairs (if (odd? (count args)) (partition 2 (rest args)) (partition 2 args))]
                 (doseq [[k v] pairs]
                   (when (handler-binding-val? v)
                     (add-dispatch-key! kws k))))))))))
    @kws))

(defn extract-handled-snapshot-ops
  "Extracts the set of `[fx-type op]` snapshot pairs handled by shell `forms`."
  [forms]
  (let [ks (extract-handled-fx-keywords forms)]
    (cond-> #{}
      (or (ks :async) (ks :write-snapshot) (ks :write-snapshot!)) (conj [:fx/persist :async])
      (or (ks :prune) (ks :prune-snapshots) (ks :prune-snapshots!)) (conj [:fx/persist :prune])
      (or (ks :fx/diagnose) (ks :on-diagnose!)) (conj [:fx/diagnose nil]))))

(defn compute-snapshot-effect-coverage
  "Computes Core-to-Shell coverage for `snapshot/core.cljc` vs JVM (`shell/mesh.clj`)
   and Node.js (`shell/driver.cljc` + `full_node_main.cljs`)."
  ([]
   (compute-snapshot-effect-coverage
    (ratchet/read-parsed-forms "src/bitecho/snapshot/core.cljc")
    (ratchet/read-parsed-forms "src/bitecho/shell/mesh.clj")
    (concat (ratchet/read-parsed-forms "src/bitecho/shell/driver.cljc")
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
  #{"src/bitecho/shell.cljc"
    "src/bitecho/shell/driver.cljc"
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

(defn compute-full-fx-emitter-consumer-coverage
  "BIP-067 Wave 1 (Vector 2356): Verifies every emitted `(:fx/type, :op)` pair across
   `emitted-pairs` has a registered `:fx/type` in `schema/effect-families`, and classifies
   non-`:fx/diagnose` pairs whose `:op` is absent from shell dispatcher `shell-kws`."
  [emitted-pairs shell-kws]
  (let [unregistered (into #{}
                           (keep (fn [[ft _]]
                                   (when-not (contains? schema/effect-families ft) ft)))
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
  "BIP-067 Wave 1 / BIP-081 W2: Verifies every `(:fx/type, :op)` pair emitted by
   `transition-shell-lifecycle` in `driver.cljc` is handled by `light_node_shared.cljc`
   (specifically inside `make-light-node-conn-handlers` / `apply-conn-event!`)."
  ([]
   (let [driver-forms (ratchet/read-parsed-forms "src/bitecho/shell/driver.cljc")
         lc-defs (->> (expand-top-level-defs driver-forms)
                      (filter #(= "transition-shell-lifecycle" (name (second %)))))]
     (compute-light-node-lifecycle-coverage
      lc-defs
      (ratchet/read-parsed-forms "src/bitecho/shell/light_node_shared.cljc"))))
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
  "BIP-081 W1 CC-5.3: Moved shell/bootstrap-codec -> core/bootstrap-codec, driving
   core->shell requires to 0 (AT TARGET). Zero core->shell requires are permitted."
  #{})

(defn collect-core-shell-requires
  "BIP-069 Wave 2B: Pure static AST/require scanner flagging any `bitecho.shell.*`
   require in any production file outside the shell layer."
  [path forms]
  (if-not (core-non-shell-file? path)
    []
    (vec (sort (for [sym (second (ratchet/extract-ns-requires forms))
                     :when (str/starts-with? (name sym) "bitecho.shell.")]
                 [path sym])))))

;; =============================================================================
;; BIP-081 §4 Ratchet v3.2 Pure Scanners
;; =============================================================================

(def ^:private shim-name-re #"^(?:legacy-|.*-compat.*|.*-dual-.*|v1-)")
(def ^:private bespoke-admit-re #"(?:^|-)admit(?:-|$)")

(def ^:private v32-target-entrypoints
  {:browser ['bitecho.browser-main]
   :node-light ['bitecho.node-main]
   :jvm-light ['bitecho.shell.light-node]
   :node-full ['bitecho.full-node-main]
   :jvm-full ['bitecho.shell.infra 'bitecho.shell.http 'bitecho.shell.mesh]})

(def ^:private v32-all-prod-entrypoints
  ['bitecho.browser-main 'bitecho.node-main 'bitecho.full-node-main
   'bitecho.shell.light-node 'bitecho.shell.infra 'bitecho.shell.http
   'bitecho.shell.mesh 'bitecho.main])

(def ^:private v32-tracked-primitives
  {:admit {:ns-set #{'bitecho.primitive.envelope 'bitecho.rpc.pipeline 'bitecho.cap.witness 'bitecho.crypto.subnet-broadcast}
           :names #{"admit" "admit-call" "admit-wire-frame" "admit-witness-pointer" "admit-keybox-fetch"}}
   :authorized? {:ns-set #{'bitecho.primitive.grant} :names #{"authorized?"}}
   :verify-threshold {:ns-set #{'bitecho.primitive.principal} :names #{"verify-threshold"}}
   :prove {:ns-set #{'bitecho.primitive.principal} :names #{"prove"}}
   :correlate {:ns-set #{'bitecho.primitive.envelope}
               :names #{"init-correlate-state" "peer-generation" "bump-generation" "transition"}}
   :registry {:ns-set #{'bitecho.util.registry} :names :any}})

(defn file-has-host-interop-or-handles?
  "BIP-081 §4.2: True iff `forms` contains host interop or host-handle/cell construction."
  [forms]
  (let [found (volatile! false)]
    (walk-code
     forms
     (fn [f]
       (when-not @found
         (cond
           (symbol? f)
           (let [ns-s (namespace f) nm (name f)]
             (when (or (= ns-s "js")
                       (and ns-s (or (str/starts-with? ns-s "java.")
                                     (str/starts-with? ns-s "javax.")
                                     (= ns-s "System") (= ns-s "Thread") (= ns-s "Files")))
                       (str/starts-with? nm ".")
                       (str/ends-with? nm ".")
                       (#{"atom" "volatile!" "make-io-cell" "make-atom-cursor" "root-path-cursor"} nm))
               (vreset! found true)))

           (and (seq? f) (= 'new (first f)))
           (vreset! found true)))))
    @found))

(defn scan-shim-defs
  "BIP-081 §4.8: Returns sorted vector of `\"ns/name\"` strings for every def/defn/defn-
   matching `legacy-*`, `*-compat*`, `*-dual-*`, or `v1-*`."
  [ns-sym forms]
  (if-not ns-sym
    []
    (->> forms
         (keep (fn [f]
                 (when (and (seq? f) (#{'def 'defn 'defn-} (first f)) (symbol? (second f)))
                   (let [nm (name (second f))]
                     (when (re-find shim-name-re nm)
                       (str (name ns-sym) "/" nm))))))
         sort vec)))

(defn load-shim-sunset-registry
  "Reads `test/bitecho/shim_sunset_registry.edn` without `slurp`."
  []
  (let [f (io/file "test/bitecho/shim_sunset_registry.edn")]
    (if (.exists f)
      (with-open [r (java.io.PushbackReader. (io/reader f))]
        (edn/read r))
      [])))

(defn audit-shim-sunset-registry
  "BIP-081 §4.8: Pure verifier returning `{:registered-count :unregistered :overdue}`."
  ([actual-shims registry] (audit-shim-sunset-registry actual-shims registry current-bip-wave))
  ([actual-shims registry curr-bip]
   (let [by-fn (into {} (map (fn [e] [(:fn e) e])) registry)
         actual-set (set actual-shims)
         unregistered (vec (sort (remove #(contains? by-fn %) actual-set)))
         overdue (vec (sort (for [fn-id actual-set
                                  :let [e (get by-fn fn-id)]
                                  :when (and e (bip-expired? (:sunset-by e) curr-bip))]
                              fn-id)))]
     {:registered-count (count actual-set)
      :unregistered unregistered
      :overdue overdue})))

(defn scan-bespoke-admission-impls
  "BIP-081 §4.9: Returns sorted vector of `\"ns/name\"` for bespoke admission defn/defn-s
   outside a canonical `admit` combinator namespace."
  [ns-sym forms]
  (if (or (nil? ns-sym) (= 'bitecho.primitive.envelope ns-sym))
    []
    (->> forms
         (keep (fn [f]
                 (when (and (seq? f) (#{'defn 'defn-} (first f)) (symbol? (second f)))
                   (let [nm (name (second f))]
                     (when (re-find bespoke-admit-re nm)
                       (str (name ns-sym) "/" nm))))))
         sort vec)))

(defn scan-registered-topics
  "BIP-081 §4.6: Collects distinct keyword values used under `:topic` or `:channel` in `forms`."
  [forms]
  (let [topics (volatile! #{})]
    (walk-code
     forms
     (fn [f]
       (when (map? f)
         (doseq [k [:topic :channel]
                 :let [v (get f k)]
                 :when (keyword? v)]
           (vswap! topics conj v)))))
    @topics))

(defn scan-host-control-non-host-ops
  "BIP-081 §4.7: Counts `ishell-host!` dispatch entries in `driver.cljc` whose op is not
   exclusively a `:fx/host` op in `fx-op-pairs`."
  [driver-forms fx-op-pairs]
  (let [host-ops (set (for [[ft op] fx-op-pairs :when (= :fx/host ft)] op))
        bound-ops (volatile! #{})]
    (walk-code
     driver-forms
     (fn [f]
       (when (and (seq? f) (= 'def (first f)) (= 'canonical-op-handlers (second f)))
         (let [m (last f)]
           (when (map? m)
             (doseq [[op h] m
                     :when (and (keyword? op) (= 'ishell-host! h))]
               (vswap! bound-ops conj op)))))))
    (vec (sort (remove host-ops @bound-ops)))))

(defn scan-reachable-primitive-callers
  "BIP-081 §4.4: Counts consumed call sites of `v32-tracked-primitives` inside
   production namespaces reachable from entrypoints along non-flag-gated paths."
  [parsed-files reachable-nses]
  (let [init (into {} (map (fn [k] [k 0])) (keys v32-tracked-primitives))]
    (reduce
     (fn [acc [_path forms]]
       (let [[ns-sym aliases] (extract-ns-aliases forms)]
         (if-not (contains? reachable-nses ns-sym)
           acc
           (let [counts (volatile! acc)]
             (letfn [(walk-consumed [f discarded?]
                       (cond
                         (and (seq? f) (= 'when (first f)) (false? (second f))) nil
                         (and (seq? f) (#{'do 'when 'when-not 'when-let 'if-let} (first f)))
                         (let [body (rest f) n (count body)]
                           (doseq [[i sub] (map-indexed vector body)]
                             (walk-consumed sub (or discarded? (< i (dec n))))))
                         (and (seq? f) (= 'let (first f)) (vector? (second f)))
                         (do
                           (doseq [sub (second f)] (walk-consumed sub false))
                           (let [body (drop 2 f) n (count body)]
                             (doseq [[i sub] (map-indexed vector body)]
                               (walk-consumed sub (or discarded? (< i (dec n)))))))
                         (seq? f)
                         (let [hd (first f)]
                           (when (and (not discarded?) (symbol? hd) (namespace hd))
                             (let [al-ns (get aliases (namespace hd))
                                   nm (name hd)]
                               (doseq [[pk {:keys [ns-set names]}] v32-tracked-primitives
                                       :when (and (contains? ns-set al-ns)
                                                  (not (contains? ns-set ns-sym))
                                                  (or (= :any names) (contains? names nm)))]
                                 (vswap! counts update pk inc))))
                           (doseq [sub (rest f)] (walk-consumed sub false)))
                         (vector? f) (doseq [sub f] (walk-consumed sub false))
                         (map? f) (doseq [[k v] f] (walk-consumed k false) (walk-consumed v false))
                         (set? f) (doseq [sub f] (walk-consumed sub false))
                         (reader-conditional? f) (doseq [sub (:form f)] (walk-consumed sub discarded?))))]
               (doseq [top forms] (walk-consumed top false)))
             @counts))))
     init
     parsed-files)))

(defn scan-hub-privkey-refs
  "BIP-081 W3 (CC-7): Scans `src/bitecho/hub/*` AST forms for any symbol or keyword
   referencing `privkey-bytes` (or `privkey_bytes`), returning `[path token]` hits."
  [path forms]
  (let [hits (volatile! [])]
    (when (str/starts-with? (str path) "src/bitecho/hub/")
      (doseq [form forms]
        (ratchet/walk-ast
         form
         (fn [x]
           (when (or (symbol? x) (keyword? x))
             (let [lc (str/lower-case (name x))]
               (when (or (str/includes? lc "privkey-bytes")
                         (str/includes? lc "privkey_bytes"))
                 (vswap! hits conj [path (str x)]))))))))
    @hits))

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
         plugin-src-paths (ratchet/list-source-paths ["plugins/tracker/src"
                                                      "plugins/artifact-browser/src"
                                                      "plugins/rolodex-backup/src"])
         plugin-parsed (mapv (fn [p] [p (ratchet/read-parsed-forms p)]) plugin-src-paths)
         plugin-prim-callers (->> plugin-parsed
                                  (map (fn [[_ fs]]
                                         (let [[ns-sym alias->ns] (or (extract-ns-aliases fs) [nil {}])]
                                           (scan-primitive-callers ns-sym alias->ns fs target-primitives))))
                                  (apply merge-with +))
         prim-callers (apply merge-with + (cond-> (mapv :primitive-callers file-metrics)
                                            (some? plugin-prim-callers) (conj plugin-prim-callers)))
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
         sum-k (fn [k] (reduce + 0 (map k file-metrics)))
         cat-sort (fn [k] (vec (sort (mapcat k file-metrics))))
         snap-cov (compute-snapshot-effect-coverage)
         verb-any-fields (->> schema/verb-registry
                              (mapcat (fn [[op spec]]
                                        (concat
                                         (keep (fn [[k t]] (when (= :any t) [op :req k])) (:req spec))
                                         (keep (fn [[k t]] (when (= :any t) [op :opt k])) (:opt spec)))))
                              vec)
         dup-roots (->> file-metrics (filter :duplicate-shell-state-root?) (map :path) sort vec)
         core-host-interop (vec (sort-by first (mapcat :core-host-interop file-metrics)))
         core-mutation (vec (sort-by first (mapcat :core-mutation file-metrics)))
         core-io (vec (sort-by first (mapcat :core-io-calls file-metrics)))
         env2-forms (some (fn [[p fs]] (when (= p "src/bitecho/primitive/envelope.cljc") fs)) parsed-files)
         tt-readers (if env2-forms (scan-type-table-field-readers env2-forms) #{})
         adm-stacks (cat-sort :admission-stacks)
         quorum-ctrs (cat-sort :quorum-counters)
         rt-insts (->> file-metrics (filter :record-table-init?) (map :path) sort vec)
         unver-orders (cat-sort :unverified-order-calls)
         domain-tags (reduce into #{} (map :distinct-domain-tags file-metrics))
         unreg-verbs (cat-sort :unregistered-verb-calls)
         ;; BIP-081 §4.2, §4.4, §4.6, §4.7, §4.8, §4.9 Ratchet v3.2 metrics
         src-parsed (filter (fn [[p _]] (str/starts-with? p "src/")) parsed-files)
         ns-meta (mapv (fn [[p fs]]
                         (let [[ns-sym reqs] (ratchet/extract-ns-requires fs)]
                           {:path p :ns-sym ns-sym :requires reqs
                            :sexprs (reduce + 0 (map ratchet/count-compound fs))
                            :host-interop? (file-has-host-interop-or-handles? fs)}))
                       src-parsed)
         known-nses (set (keep :ns-sym ns-meta))
         ns-graph (into {} (keep (fn [{:keys [ns-sym requires]}]
                                   (when ns-sym [ns-sym (set (filter known-nses requires))])))
                        ns-meta)
         ns->info (into {} (keep (fn [m] (when (:ns-sym m) [(:ns-sym m) m]))) ns-meta)
         p4-by-target (into {}
                            (map (fn [[tk eps]]
                                   (let [rset (reduce into #{} (map #(ratchet/reachable-namespaces ns-graph %) eps))
                                         shell-nses (filter #(and (contains? rset %) (:host-interop? (get ns->info %))) rset)]
                                     [tk (reduce + 0 (map #(:sexprs (get ns->info %)) shell-nses))])))
                            v32-target-entrypoints)
         p4-union-nses (reduce into #{}
                               (for [[_ eps] v32-target-entrypoints
                                     ep eps
                                     ns-s (ratchet/reachable-namespaces ns-graph ep)
                                     :when (:host-interop? (get ns->info ns-s))]
                                 [ns-s]))
         p4-union-sexprs (reduce + 0 (map #(:sexprs (get ns->info %)) p4-union-nses))
         reach-parsed (into (vec src-parsed) plugin-parsed)
         reach-meta (mapv (fn [[p fs]]
                            (let [[ns-sym reqs] (ratchet/extract-ns-requires fs)]
                              {:path p :ns-sym ns-sym :requires reqs}))
                          reach-parsed)
         reach-known (set (keep :ns-sym reach-meta))
         reach-graph (into {} (keep (fn [{:keys [ns-sym requires]}]
                                      (when ns-sym [ns-sym (set (filter reach-known requires))])))
                           reach-meta)
         all-reach-prod (reduce into #{} (map #(ratchet/reachable-namespaces reach-graph %) v32-all-prod-entrypoints))
         reach-prim-callers (scan-reachable-primitive-callers reach-parsed all-reach-prod)
         fx-host-fams (count (disj (set (keys schema/effect-registry)) :fx/diagnose))
         fx-ops-by-fam (reduce (fn [m [ft op]]
                                 (if (and ft (not= :fx/diagnose ft) (some? op))
                                   (update m ft (fnil conj #{}) op)
                                   m))
                               {} fx-op-pairs)
         fx-max-ops (if (seq fx-ops-by-fam) (apply max (map count (vals fx-ops-by-fam))) 0)
         reg-topics (reduce into #{} (map (fn [[_ fs]] (scan-registered-topics fs)) src-parsed))
         driver-forms (some (fn [[p fs]] (when (= p "src/bitecho/shell/driver.cljc") fs)) src-parsed)
         hc-non-host (if driver-forms (scan-host-control-non-host-ops driver-forms fx-op-pairs) [])
         actual-shims (->> src-parsed
                           (mapcat (fn [[_ fs]] (scan-shim-defs (first (ratchet/extract-ns-requires fs)) fs)))
                           sort vec)
         shim-audit (audit-shim-sunset-registry actual-shims (load-shim-sunset-registry))
         bespoke-admits (->> src-parsed
                             (mapcat (fn [[_ fs]] (scan-bespoke-admission-impls (first (ratchet/extract-ns-requires fs)) fs)))
                             sort vec)
         hub-privkey-hits (->> src-parsed
                               (filter (fn [[p _]] (str/starts-with? p "src/bitecho/hub/")))
                               (mapcat (fn [[p fs]] (scan-hub-privkey-refs p fs)))
                               sort vec)
         base {:primitive-prod-callers prim-callers
               :zero-caller-primitives zero-prims
               :mutable-cells (:total mut-breakdown 0)
               :mutable-cells-breakdown (dissoc mut-breakdown :total)
               :effect-executors-broad executors-broad
               :legacy-effect-shapes (:total leg-breakdown 0)
               :legacy-effect-shapes-breakdown (dissoc leg-breakdown :total)
               :fx-op-pair-count (count fx-op-pairs)
               :fx-unregistered-families (vec (sort fx-unreg))
               :fx-unregistered-family-count (count fx-unreg)
               :kernel-clock-rng clk-rng
               :dup-names-ge2 dup-ge2
               :re-export-aliases-count re-export-count
               :diag-writes (sum-k :diag-writes)
               :diag-breakdown diag-breakdown
               :dropped-effect-calls (sum-k :dropped-effect-calls)
               :underscore-state-keys (sum-k :underscore-state-keys)
               :pointer-table-writers (sum-k :pointer-table-writers)
               :cell-legacy-branches (sum-k :cell-legacy-branches)
               :v2-projection-sites (sum-k :v2-projection-sites)
               :v1-fallback-decodes (sum-k :v1-fallback-decodes)
               :unbounded-wire-decodes (sum-k :unbounded-wire-decodes)
               :raw-signing-calls (sum-k :raw-signing-calls)
               :pipe-signing-strings (sum-k :pipe-signing-strings)
               :legacy-adapter-bypass (sum-k :legacy-adapter-bypass)
               :revocation-stores (vec (sort (conj rev-stores :record-table/grant-tombstones)))
               :domain-fns-in-config domain-in-cfg
               :snapshot-coverage snap-cov
               :verb-registry-any-fields verb-any-fields
               :wire-ingress-decoder-bypasses wire-bypasses
               :wire-ingress-decoders (+ 1 (count wire-bypasses))
               :wal-replay-implementations wal-replay-impls
               :gateway-reducers gateway-reducers
               :payment-hwm-writer-bypasses payment-hwm-bypasses
               :payment-hwm-writers (+ 1 (count payment-hwm-bypasses))
               :fx-emitter-consumer-coverage fx-cov
               :unhandled-emitted-fx-ops (vec (sort (:unhandled-ops fx-cov)))
               :light-node-lifecycle-coverage lc-cov
               :light-node-unhandled-lifecycle-ops (vec (sort (:unhandled lc-cov)))
               :raw-peer-mesh-sends raw-peer-sends
               :core-shell-requires core-shell-reqs
               :duplicate-shell-state-roots dup-roots
               :core-host-interop core-host-interop
               :core-mutation core-mutation
               :core-io-calls core-io
               :type-table-field-readers (vec (sort tt-readers))
               :admission-stacks adm-stacks
               :quorum-counters-outside-verify-threshold quorum-ctrs
               :record-table-instances rt-insts
               :unverified-order-calls unver-orders
               :distinct-domain-tags (vec (sort domain-tags))
               :unregistered-verb-calls unreg-verbs
               ;; BIP-081 §4 Ratchet v3.2
               :relocation-neutral-p4-sexprs p4-union-sexprs
               :relocation-neutral-p4-by-target p4-by-target
               :fx-host-family-count fx-host-fams
               :fx-max-ops-per-family fx-max-ops
               :registered-topics (vec (sort reg-topics))
               :registered-topics-count (count reg-topics)
               :host-control-non-host-ops hc-non-host
               :host-control-non-host-ops-count (count hc-non-host)
               :shim-registry-count (:registered-count shim-audit)
               :unregistered-shims (:unregistered shim-audit)
               :unregistered-shims-count (count (:unregistered shim-audit))
               :overdue-shims (:overdue shim-audit)
               :overdue-shims-count (count (:overdue shim-audit))
               :bespoke-admission-impls bespoke-admits
               :bespoke-admission-impls-count (count bespoke-admits)
               :reachable-primitive-callers reach-prim-callers
               :reachable-callers-admit (:admit reach-prim-callers 0)
               :reachable-callers-authorized (:authorized? reach-prim-callers 0)
               :reachable-callers-verify-threshold (:verify-threshold reach-prim-callers 0)
               :reachable-callers-prove (:prove reach-prim-callers 0)
               :reachable-callers-correlate (:correlate reach-prim-callers 0)
               :reachable-callers-registry (:registry reach-prim-callers 0)
               :hub-privkey-refs (count hub-privkey-hits)
               :hub-privkey-hits hub-privkey-hits}]
     (into base
           (map (fn [k] [(keyword (str (name k) "-count")) (count (get base k))]))
           [:zero-caller-primitives :effect-executors-broad :kernel-clock-rng :dup-names-ge2
            :revocation-stores :domain-fns-in-config :verb-registry-any-fields
            :wal-replay-implementations :gateway-reducers :unhandled-emitted-fx-ops
            :light-node-unhandled-lifecycle-ops :raw-peer-mesh-sends :core-shell-requires
            :duplicate-shell-state-roots :core-host-interop :core-mutation :core-io-calls :type-table-field-readers
            :admission-stacks :quorum-counters-outside-verify-threshold :record-table-instances
            :unverified-order-calls :distinct-domain-tags :unregistered-verb-calls]))))

(defn audit-zero-wallclock-skew-policy
  "BIP-082-W1 R4(1): Returns sorted vector of keys in `policy-map` ending in `\"-ms\"`."
  [policy-map]
  (->> (keys policy-map)
       (filter #(and (keyword? %) (str/ends-with? (name %) "-ms")))
       sort vec))

(defn audit-schema-layer0-contract
  "BIP-082-W3b: Verifies Layer-0 `src/bitecho/schema.cljc` obeys Blueprint §3.2 & §5.1:
   `bitecho.*` requires strictly within `#{bitecho.fressian}`, `0` mutable cells,
   `0` wall-clock/RNG, `0` core I/O calls, and `0` host interop or handles."
  [forms]
  (let [[_ reqs] (ratchet/extract-ns-requires forms)
        bitecho-reqs (->> reqs (filter #(str/starts-with? (name %) "bitecho.")) set)
        bad-reqs (vec (sort (set/difference bitecho-reqs #{'bitecho.fressian})))
        mut (:total (scan-mutable-cells forms) 0)
        clk (count (scan-kernel-clock-rng "src/bitecho/schema.cljc" forms))
        io-hits (count (scan-core-io-calls "src/bitecho/schema.cljc" forms))
        host-interop? (file-has-host-interop-or-handles? forms)]
    {:ok? (and (empty? bad-reqs) (zero? mut) (zero? clk) (zero? io-hits) (not host-interop?))
     :bad-requires bad-reqs
     :mutable-cells mut
     :clock-rng clk
     :io-calls io-hits
     :host-interop? host-interop?}))

(defn audit-shell-cljc-contract
  "BIP-082-W1 R4(2): Verifies `src/bitecho/shell.cljc` obeys Blueprint §5.1:
   `bitecho.*` requires strictly within `#{bitecho.kernel bitecho.schema}`, `<= 1` `atom`, `0` `volatile!`."
  [forms]
  (let [[_ reqs] (ratchet/extract-ns-requires forms)
        bitecho-reqs (->> reqs (filter #(str/starts-with? (name %) "bitecho.")) set)
        bad-reqs (vec (sort (set/difference bitecho-reqs #{'bitecho.kernel 'bitecho.schema})))
        mut (scan-mutable-cells forms)
        atoms (:atom mut 0)
        vols (:volatile mut 0)]
    {:ok? (and (empty? bad-reqs) (<= atoms 1) (zero? vols))
     :bad-requires bad-reqs
     :atoms atoms
     :volatiles vols}))

(def frozen-primitive-paths
  "BIP-082-W2a: Exact frozen 5-file membership of Layer-2 `src/bitecho/primitive/` (Blueprint §5 & §5.1)."
  #{"src/bitecho/primitive/principal.cljc"
    "src/bitecho/primitive/grant.cljc"
    "src/bitecho/primitive/pointer.cljc"
    "src/bitecho/primitive/blob.cljc"
    "src/bitecho/primitive/envelope.cljc"})

(def frozen-codec-paths
  "BIP-082-W2b: Exact frozen 6-file membership of Layer-3 `src/bitecho/codec/` (Blueprint §5 & §5.1)."
  #{"src/bitecho/codec/bootstrap.cljc"
    "src/bitecho/codec/webauthn.cljc"
    "src/bitecho/codec/dns.cljc"
    "src/bitecho/codec/smtp.cljc"
    "src/bitecho/codec/acme.cljc"
    "src/bitecho/codec/stun.cljc"})

(def frozen-sci-paths
  "BIP-082-W2b: Exact frozen 1-file membership of Layer-3b `src/bitecho/sci/` (Blueprint §5 & §5.1)."
  #{"src/bitecho/sci/sandbox.cljc"})

(def frozen-plugin-paths
  "BIP-082-W3a: Exact canonical production source inventory under `plugins/*/src/` (Blueprint §5).
   Every `.cljc` file MUST be 100% pure Sans-IO; ONLY `tracker_fold.clj` is permitted as the JVM CLI `-main` runner."
  #{"plugins/tracker/src/bitecho/plugin/tracker.cljc"
    "plugins/tracker/src/bitecho/plugin/tracker_fold.clj"
    "plugins/artifact-browser/src/bitecho/plugin/artifact_browser.cljc"
    "plugins/rolodex-backup/src/bitecho/plugin/rolodex_backup.cljc"})

(def ^:private core-no-plugin-exact-paths
  #{"src/bitecho/fressian.cljc"
    "src/bitecho/schema.cljc"
    "src/bitecho/kernel.cljc"
    "src/bitecho/shell.cljc"
    "src/bitecho/crypto.cljc"})

(def ^:private core-no-plugin-prefixes
  ["src/bitecho/util/"
   "src/bitecho/crypto/"
   "src/bitecho/primitive/"
   "src/bitecho/codec/"
   "src/bitecho/sci/"
   "src/bitecho/cap/"])

(defn core-stratum-no-plugin-file?
  "BIP-082-W3a: True iff `path` is a core stratum forbidden from requiring `bitecho.plugin.*`."
  [path]
  (or (contains? core-no-plugin-exact-paths path)
      (boolean (some #(str/starts-with? path %) core-no-plugin-prefixes))))

(defn audit-core-no-plugin-requires
  "BIP-082-W3a: Returns sorted `[path plugin-ns-sym]` leaks if a core stratum file requires `bitecho.plugin.*`."
  [path forms]
  (if-not (core-stratum-no-plugin-file? path)
    []
    (let [[_ reqs] (ratchet/extract-ns-requires forms)]
      (->> reqs
           (filter #(str/starts-with? (name %) "bitecho.plugin."))
           sort
           (mapv #(vector path %))))))

(defn- scan-plugin-io-or-interop-hits
  [path forms]
  (let [hits (volatile! [])]
    (doseq [form forms]
      (walk-code
       form
       (fn [x]
         (cond
           (and (symbol? x) (contains? #{"js" "Math"} (namespace x)))
           (vswap! hits conj [path x])

           (and (symbol? x) (#{"setTimeout" "setInterval" "alength" "aget" "aset"} (name x)))
           (vswap! hits conj [path x])

           (and (seq? x) (symbol? (first x))
                (#{"swap!" "reset!" "deref" "slurp" "spit"} (name (first x)))
                (not (and (= "deref" (name (first x))) (vector? (second x)))))
           (vswap! hits conj [path (first x)])))))
    @hits))

(defn audit-plugin-file
  "BIP-082-W3a: Honest Purity & Anti-Gaming Scanner over `plugins/**/src/`.
   - Every `.cljc` file MUST have `0` mutable cells, `0` wall-clock/RNG, `0` I/O, `0` host interop,
     and `0` `bitecho.shell.*` / `*-main` requires.
   - ONLY `plugins/tracker/src/bitecho/plugin/tracker_fold.clj` is permitted as a non-`.cljc` JVM CLI `-main` runner."
  [path forms]
  (let [cli-runner? (= path "plugins/tracker/src/bitecho/plugin/tracker_fold.clj")
        cljc? (str/ends-with? path ".cljc")]
    (cond
      cli-runner?
      (let [defs (:fn-names (collect-fn-def-names forms))]
        {:ok? (contains? defs "-main")
         :path path
         :kind :jvm-cli-runner
         :has-main? (contains? defs "-main")})

      (not cljc?)
      {:ok? false
       :path path
       :kind :forbidden-non-cljc-plugin
       :reason :non-cljc-plugin-file-forbidden}

      :else
      (let [[_ reqs] (ratchet/extract-ns-requires forms)
            bad-reqs (->> reqs
                          (filter #(let [nm (name %)]
                                     (or (str/starts-with? nm "bitecho.shell.")
                                         (= nm "bitecho.shell")
                                         (= nm "bitecho.main")
                                         (str/ends-with? nm "-main"))))
                          sort vec)
            mut (:total (scan-mutable-cells forms) 0)
            clk (count (scan-kernel-clock-rng path forms))
            io-hits (count (scan-plugin-io-or-interop-hits path forms))
            host-interop? (file-has-host-interop-or-handles? forms)]
        {:ok? (and (empty? bad-reqs) (zero? mut) (zero? clk) (zero? io-hits) (not host-interop?))
         :path path
         :kind :pure-cljc-plugin
         :bad-requires bad-reqs
         :mutable-cells mut
         :clock-rng clk
         :io-calls io-hits
         :host-interop? host-interop?}))))

(defn- allowed-strata-bitecho-require?
  [stratum sym]
  (let [nm (name sym)]
    (or (not (str/starts-with? nm "bitecho."))
        (case stratum
          :primitive (or (= nm "bitecho.schema") (= nm "bitecho.crypto") (= nm "bitecho.fressian")
                         (str/starts-with? nm "bitecho.primitive.")
                         (str/starts-with? nm "bitecho.crypto.")
                         (str/starts-with? nm "bitecho.util."))
          :codec (or (= nm "bitecho.schema") (= nm "bitecho.crypto") (= nm "bitecho.fressian")
                     (str/starts-with? nm "bitecho.primitive.")
                     (str/starts-with? nm "bitecho.codec.")
                     (str/starts-with? nm "bitecho.crypto.")
                     (str/starts-with? nm "bitecho.util."))
          :sci (or (= nm "bitecho.schema") (= nm "bitecho.crypto") (= nm "bitecho.fressian")
                   (str/starts-with? nm "bitecho.primitive.")
                   (str/starts-with? nm "bitecho.codec.")
                   (str/starts-with? nm "bitecho.sci.")
                   (str/starts-with? nm "bitecho.crypto.")
                   (str/starts-with? nm "bitecho.util."))
          :cap (or (= nm "bitecho.fressian") (= nm "bitecho.schema") (= nm "bitecho.kernel")
                   (= nm "bitecho.crypto") (= nm "bitecho.sci.sandbox")
                   (str/starts-with? nm "bitecho.util.")
                   (str/starts-with? nm "bitecho.crypto.")
                   (str/starts-with? nm "bitecho.primitive.")
                   (str/starts-with? nm "bitecho.codec."))
          true))))

(defn- has-non-local-volatile?
  "Returns true iff `forms` contains any `(volatile! ...)` outside a `let` binding inside `defn`/`defn-`
   (e.g., top-level `def`/`defonce` or un-let-bound volatile)."
  [forms]
  (let [bad? (volatile! false)]
    (letfn [(walk-top [f in-defn? in-let?]
              (when-not (and (seq? f) (= 'quote (first f)))
                (cond
                  (reader-conditional? f)
                  (doseq [b (take-nth 2 (rest (:form f)))] (walk-top b in-defn? in-let?))

                  (seq? f)
                  (let [hd (first f)]
                    (cond
                      (= 'volatile! hd)
                      (when-not (and in-defn? in-let?) (vreset! bad? true))

                      (#{'defn 'defn-} hd)
                      (doseq [sub (rest f)] (walk-top sub true in-let?))

                      (and (= 'let hd) (vector? (second f)))
                      (do (doseq [sub (second f)] (walk-top sub in-defn? true))
                          (doseq [sub (nnext f)] (walk-top sub in-defn? in-let?)))

                      :else
                      (doseq [sub f] (walk-top sub in-defn? in-let?))))

                  (coll? f)
                  (doseq [sub f] (walk-top sub in-defn? in-let?)))))]
      (doseq [f forms] (walk-top f false false)))
    @bad?))

(defn audit-primitive-dag-acyclic
  "BIP-082-W2a: Verifies `bitecho.primitive.*` namespaces form a strict acyclic internal DAG."
  [prim-ns->deps]
  (let [prim-nses (set (keys prim-ns->deps))
        adj (into {}
                  (map (fn [[n deps]]
                         [n (set (filter #(and (str/starts-with? (name %) "bitecho.primitive.")
                                               (contains? prim-nses %))
                                         deps))]))
                  prim-ns->deps)
        reachable? (fn [start target]
                     (loop [q (conj clojure.lang.PersistentQueue/EMPTY start)
                            seen #{}]
                       (if (empty? q)
                         false
                         (let [cur (peek q)
                               nxt (get adj cur #{})]
                           (if (contains? nxt target)
                             true
                             (let [unseen (remove seen nxt)]
                               (recur (into (pop q) unseen) (into seen unseen))))))))
        cycles (->> (sort prim-nses)
                    (filter #(reachable? % %))
                    vec)]
    {:ok? (empty? cycles)
     :cycle-nodes cycles}))

(def required-w4a-cap-paths
  "BIP-082-W4a: Canonical Layer-4 Base Capabilities enforcing strict §5.1 downward requires & 100% pure .cljc."
  #{"src/bitecho/cap/datalog.cljc"
    "src/bitecho/cap/vcs.cljc"
    "src/bitecho/cap/updater.cljc"
    "src/bitecho/cap/status.cljc"
    "src/bitecho/cap/devops_repl.cljc"})

(defn audit-end-arch-strata-file
  "BIP-082-W1/W2a/W2b/W4a R4(3): Verifies any file under `src/bitecho/{primitive,codec,sci}/` and
   consolidated Layer-4 `src/bitecho/cap/` strictly obeys Blueprint §5.1 downward requires,
   `0` wall-clock/RNG/IO, `0` mutable cells in `primitive`/`codec`/`cap`, `0` host interop in `cap`,
   and `0` atoms + `<= 1` invocation-local `let`-bound `(volatile! ...)` fuel meter in `sci`."
  [path forms]
  (let [stratum (cond
                  (str/starts-with? path "src/bitecho/primitive/") :primitive
                  (str/starts-with? path "src/bitecho/codec/") :codec
                  (str/starts-with? path "src/bitecho/sci/") :sci
                  (and (str/starts-with? path "src/bitecho/cap/")
                       (not= path "src/bitecho/cap/witness.cljc")) :cap
                  :else nil)]
    (if-not stratum
      {:ok? true :stratum nil}
      (let [cljc? (str/ends-with? path ".cljc")
            [_ reqs] (ratchet/extract-ns-requires forms)
            bad-reqs (->> reqs (remove #(allowed-strata-bitecho-require? stratum %)) sort vec)
            mut-map (scan-mutable-cells forms)
            mut (:total mut-map 0)
            vols (:volatile mut-map 0)
            non-local-vol? (when (= :sci stratum) (has-non-local-volatile? forms))
            mut-ok? (if (= :sci stratum)
                      (and (<= vols 1) (= mut vols) (not non-local-vol?))
                      (zero? mut))
            clk (count (scan-kernel-clock-rng path forms))
            io-hits (count (if (= :cap stratum)
                             (into (scan-core-io-calls path forms) (scan-plugin-io-or-interop-hits path forms))
                             (scan-core-io-calls path forms)))
            host-interop? (when (= :cap stratum) (file-has-host-interop-or-handles? forms))]
        {:ok? (and cljc? (empty? bad-reqs) mut-ok? (zero? clk) (zero? io-hits) (not host-interop?))
         :stratum stratum
         :cljc? cljc?
         :bad-requires bad-reqs
         :mutable-cells mut
         :volatiles vols
         :non-local-volatile? (boolean non-local-vol?)
         :clock-rng clk
         :io-calls io-hits
         :host-interop? (boolean host-interop?)}))))

(defn audit-script-deleted-nses
  "Rule 6: Returns sorted `[ns-str]` of deleted namespaces referenced via `[ns ...]` or `-m ns` in `txt`."
  [deleted-nses txt]
  (->> deleted-nses
       (map str)
       (filter #(re-find (re-pattern (str "(\\[" (java.util.regex.Pattern/quote %) "[\\s\\]]|-m\\s+" (java.util.regex.Pattern/quote %) ")")) txt))
       sort vec))

(defn audit-repo-end-architecture-w1
  "Runs all BIP-082-W1/W2a/W2b/W3a/W3b End-Architecture DAG, Layer-0 `schema.cljc` Gate, Frozen-5 Primitives,
   6 Stateless Codecs, Unified Metered SCI Sandbox, Retired memento/physics/index/backup/config Strata,
   Pure Plugins, Zero-Skew, and Ops-Script invariants."
  []
  (let [ms-keys (audit-zero-wallclock-skew-policy crypto/protocol-skew-policy)
        schema-res (audit-schema-layer0-contract (ratchet/read-parsed-forms "src/bitecho/schema.cljc"))
        shell-res (audit-shell-cljc-contract (ratchet/read-parsed-forms "src/bitecho/shell.cljc"))
        src-paths (ratchet/list-source-paths ["src"])
        prim-paths (filterv #(str/starts-with? % "src/bitecho/primitive/") src-paths)
        codec-paths (filterv #(str/starts-with? % "src/bitecho/codec/") src-paths)
        sci-paths (filterv #(str/starts-with? % "src/bitecho/sci/") src-paths)
        retired-w3b-files #{"src/bitecho/config.cljc"
                            "src/bitecho/config/flags.cljc"
                            "src/bitecho/governance/integrity.cljc"
                            "src/bitecho/transport/mealy_rpc.cljc"
                            "src/bitecho/light_node/args.cljc"
                            "src/bitecho/light_node/cli.cljc"
                            "src/bitecho/light_node/mcp.cljc"
                            "src/bitecho/light_node/mcp_bridge.cljc"
                            "src/bitecho/browser_cli.cljc"
                            "src/bitecho/shell/tracker_fold.clj"}
        retired-dir-prefixes ["src/bitecho/memento/"
                              "src/bitecho/physics/"
                              "src/bitecho/index/"
                              "src/bitecho/backup/"
                              "src/bitecho/config/"
                              "src/bitecho/vcs/"
                              "src/bitecho/storage/"
                              "src/bitecho/deploy/"
                              "src/bitecho/host/"
                              "src/bitecho/status/"
                              "src/bitecho/observability/"
                              "src/bitecho/ops/"
                              "src/bitecho/errors/"]
        retired-src-paths (filterv #(or (some (fn [pfx] (str/starts-with? % pfx)) retired-dir-prefixes)
                                        (contains? retired-w3b-files %))
                                   src-paths)
        missing-w4a-caps (vec (sort (set/difference required-w4a-cap-paths (set src-paths))))
        all-plugin-files (ratchet/list-source-paths ["plugins"])
        plugin-src-paths (filterv #(re-find #"^plugins/[^/]+/src/" %) all-plugin-files)
        plugin-violations (->> plugin-src-paths
                               (map #(audit-plugin-file % (ratchet/read-parsed-forms %)))
                               (remove :ok?) vec)
        core-plugin-leaks (->> src-paths
                               (filter core-stratum-no-plugin-file?)
                               (mapcat #(audit-core-no-plugin-requires % (ratchet/read-parsed-forms %)))
                               vec)
        prim-ns->deps (into {} (keep #(let [[s r] (ratchet/extract-ns-requires (ratchet/read-parsed-forms %))]
                                        (when s [s (set r)]))) prim-paths)
        prim-dag (audit-primitive-dag-acyclic prim-ns->deps)
        strata-violations (->> src-paths
                               (filter #(or (re-find #"^src/bitecho/(primitive|codec|sci)/" %)
                                            (and (str/starts-with? % "src/bitecho/cap/")
                                                 (not= % "src/bitecho/cap/witness.cljc"))))
                               (map #(assoc (audit-end-arch-strata-file % (ratchet/read-parsed-forms %)) :path %))
                               (remove :ok?) vec)
        del-nses (:deleted-nses (ratchet/load-wave-manifest))
        rd #(with-open [r (io/reader %)] (str/join "\n" (line-seq r)))
        tracker-script-ok? (str/includes? (rd (io/file "scripts/tracker-fold.sh"))
                                          "exec clojure -M -m bitecho.plugin.tracker-fold")
        script-hits (vec (for [^java.io.File f (file-seq (io/file "scripts")) :when (.isFile f)
                               hit (audit-script-deleted-nses del-nses (rd f))]
                           [(.getPath f) hit]))]
    {:ok? (and (empty? ms-keys) (:ok? schema-res) (:ok? shell-res)
               (= frozen-primitive-paths (set prim-paths))
               (= frozen-codec-paths (set codec-paths))
               (= frozen-sci-paths (set sci-paths))
               (empty? retired-src-paths)
               (empty? missing-w4a-caps)
               (= frozen-plugin-paths (set plugin-src-paths))
               (empty? plugin-violations)
               (empty? core-plugin-leaks)
               tracker-script-ok?
               (:ok? prim-dag) (empty? strata-violations) (empty? script-hits))
     :skew-ms-keys ms-keys :schema-contract schema-res :shell-contract shell-res :primitive-dag prim-dag
     :codec-paths codec-paths :sci-paths sci-paths
     :retired-src-paths retired-src-paths :missing-w4a-caps missing-w4a-caps :plugin-src-paths plugin-src-paths
     :plugin-violations plugin-violations :core-plugin-leaks core-plugin-leaks
     :tracker-script-ok? tracker-script-ok?
     :strata-violations strata-violations :script-deleted-ns-hits script-hits}))

(defn- parse-src [s] (e/parse-string-all s ratchet/parse-opts))

(def ^:private gen-var-ident
  (gen/fmap #(str "v-" %) (gen/not-empty gen/string-alphanumeric)))

(defspec ^{:fast true :doc "BIP-081 W3 (CC-7): hub-privkey-refs scanner catches privkey-bytes symbols & keywords in src/bitecho/hub/* and returns 0 on deferred :fx/crypto hub code."}
  prop-hub-privkey-refs-scanner-catches-privkey-bytes 40
  (prop/for-all [hub-name (gen/elements ["economy" "session" "airgap" "messaging" "dispatch"])
                 prefix (gen/elements ["" "anchor-" "agent-" "sender-" "validator-"])]
                (let [p (str "src/bitecho/hub/" hub-name ".cljc")
                      bad (scan-hub-privkey-refs
                           p
                           (parse-src (str "(defn exec-op [st " prefix "privkey-bytes] (assoc st :privkey-bytes " prefix "privkey-bytes))")))
                      clean (scan-hub-privkey-refs
                             p
                             (parse-src "(defn exec-op [st cmd] [st [{:fx/type :fx/crypto :op :sign :payload cmd}]])"))]
                  (and (= 3 (count bad))
                       (empty? clean)))))

(defspec ^{:fast true :doc "Ratchet v3 mutable-cells scanner catches alter-var-root, non-interop set!, defonce ^:dynamic, #js {:v ...}/box-*, (object-array 1)/(make-array ... 1), and ignores JS property interop set!."}
  prop-mutable-cells-catches-alter-var-root-and-set 50
  (prop/for-all [vname gen-var-ident prop-name gen-var-ident]
                (let [res (scan-mutable-cells
                           (parse-src
                            (str "(defonce ^:dynamic *" vname "* nil)\n(alter-var-root #'*" vname "* (constantly 1))\n"
                                 "(set! *" vname "* 2)\n(set! (.-" prop-name " obj) 3)\n(def c (make-io-cell 0))\n"
                                 "(def b #js {:v 0}) (box-set! b 1) (def a1 (object-array 1)) (def a2 (make-array Object 1))")))]
                  (= [1 1 1 1 2 2 8] (mapv res [:defonce-dynamic :alter-var-root :non-interop-set :io-cell :js-box :array-box :total])))))

(defspec ^{:fast true :doc "Ratchet v3 legacy-effect-shapes scanner catches {:keys [effect]} destructures (C1 pattern), (assoc m :effect ...), and :net-envelopes."}
  prop-legacy-effect-shapes-catches-effect-destructure 50
  (prop/for-all [extra-key (gen/elements ['payload 'epoch 'node-id 'generation])
                 val-kw (gen/elements [:write-snapshot :send-vote :broadcast])]
                (let [res (scan-legacy-effect-shapes
                           "src/bitecho/shell/demo.clj"
                           (parse-src
                            (str "(defn handle [{:keys [effect " extra-key "]}] effect)\n"
                                 "(defn build [m] (assoc m :effect " val-kw " :net-envelopes []))")))]
                  (= [1 1 1 3] (mapv res [:effect-destructures :effect-maps-and-assocs :legacy-return-keys :total])))))

(defspec ^{:fast true
           :doc "Ratchet v3 dup-names-ge2 scanner catches (def ^:private f #(...)) and (def f (fn ...)) across >=2 files, closing the Wave 5A def-lambda loophole."}
  prop-dup-names-ge2-catches-def-lambda 50
  (prop/for-all [fn-name (gen/fmap #(str "helper-" %) (gen/not-empty gen/string-alphanumeric))
                 use-anon? gen/boolean]
                (every? #(contains? (:fn-names (collect-fn-def-names (parse-src %))) fn-name)
                        [(str "(def ^:private " fn-name (if use-anon? " #(+ % 1))" " (fn [x] (+ x 1)))"))
                         (str "(defn- " fn-name " [x] (+ x 1))")])))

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
                (let [clean-hits (scan-kernel-clock-rng "src/bitecho/core/demo.cljc" (parse-src "(defn pure-fn [x] {:quoted '(rand Date.) :explicit-dt (Date. 1735689600000) :v (inc x)})"))
                      dirty-hits (scan-kernel-clock-rng "src/bitecho/core/demo.cljc" (parse-src (str "(defn impure-fn [] " dirty-expr ")")))]
                  (= [0 1] [(count clean-hits) (count dirty-hits)]))))

(defspec ^{:fast true
           :doc "Ratchet v3 primitive-prod-callers counts qualified calls outside defining ns and ignores calls inside defining ns or unrelated namespaces."}
  prop-primitive-prod-callers-ignores-defining-ns-and-counts-qualified 40
  (prop/for-all [alias-sym (gen/elements ["p" "prin" "principal"])]
                (let [scan-one #(let [fs (parse-src %) [ns-s al] (extract-ns-aliases fs)]
                                  (:principal/prove (scan-primitive-callers ns-s al fs target-primitives)))]
                  (= [1 0 0]
                     (mapv scan-one
                           [(str "(ns bitecho.caller (:require [bitecho.primitive.principal :as " alias-sym "]))\n(defn f [x] (" alias-sym "/prove x))")
                            "(ns bitecho.primitive.principal)\n(defn g [x] (bitecho.primitive.principal/prove x))"
                            "(ns bitecho.other (:require [bitecho.unrelated :as u]))\n(defn h [x] (u/prove x))"])))))

(defspec ^{:fast true
           :doc "Prism 369 Core-to-Shell snapshot coverage detects when a shell drops :async or :prune."}
  prop-snapshot-effect-coverage-detects-missing-handler 40
  (prop/for-all [include-prune? gen/boolean]
                (let [cov (compute-snapshot-effect-coverage
                           (parse-src "(defn step [] [{:fx/type :fx/persist :op :async} {:fx/type :fx/persist :op :prune} {:fx/type :fx/diagnose :reason :x}])")
                           (parse-src (if include-prune?
                                        "(defn run [] {:prune-snapshots! identity :on-diagnose! identity})"
                                        "(defn run [] {:write-snapshot! identity :on-diagnose! identity})"))
                           (parse-src "(defn run [] {:write-snapshot! identity :prune-snapshots! identity :on-diagnose! identity})"))]
                  (= [#{} #{[:fx/persist (if include-prune? :async :prune)]}]
                     [(:node-unhandled cov) (:jvm-unhandled cov)]))))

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
                      forms (parse-src src)
                      bypass-hits (scan-payment-hwm-writer-bypasses "src/bitecho/transport/rpc.cljc" forms)
                      pipeline-hits (scan-payment-hwm-writer-bypasses "src/bitecho/rpc/pipeline.cljc" forms)]
                  (and (= [["src/bitecho/transport/rpc.cljc" "mutate" k]] bypass-hits)
                       (empty? pipeline-hits)))))

(defspec ^{:fast true
           :doc "BIP-067 / BIP-080A1: Full emitter-vs-consumer completeness gate requires real handler-table/case/condp/defmethod bindings and rejects bare keyword mentions."}
  prop-fx-emitter-consumer-gate-catches-unhandled-op 40
  (prop/for-all [fx-family (gen/elements [:fx/stream :fx/emit :fx/persist :fx/cas :fx/send :fx/timer :fx/crypto])
                 op-suffix (gen/not-empty gen/string-alphanumeric)]
                (let [synth-op (keyword (str "unhandled-op-" op-suffix))
                      emitted-src (str "(defn step [] [{:fx/type " fx-family " :op " synth-op "} {:fx/type :fx/bogus :op :noop}])")
                      shell-src (str "(defn dispatch [fx] ;; " synth-op "\n"
                                     "  (let [s \"" synth-op "\" v [" synth-op "] m {:fx/type :fx/emit :op " synth-op "}]\n"
                                     "    (case (:op fx) :known-op :ok nil)))\n"
                                     "(def tbl {:tbl-op identity})\n"
                                     "(defn c [fx] (condp = (:op fx) :condp-op :ok nil))\n"
                                     "(defmethod dm :dm-op [fx] fx)")
                      emitted-pairs (extract-emitted-fx-pairs (parse-src emitted-src))
                      shell-kws (extract-handled-fx-keywords (parse-src shell-src))
                      cov (compute-full-fx-emitter-consumer-coverage emitted-pairs shell-kws)]
                  (and (contains? (:unhandled-ops cov) [fx-family synth-op])
                       (contains? (:unregistered-types cov) :fx/bogus)
                       (every? shell-kws [:known-op :tbl-op :condp-op :dm-op])
                       (not (contains? shell-kws synth-op))))))

(defspec ^{:fast true :doc "BIP-067 Wave 1: Peer-mesh raw wire send scanner catches non-v2 sends while allowing v2 and agent-node sends."}
  prop-raw-peer-mesh-send-scanner-catches-non-v2-send 40
  (prop/for-all [path (gen/elements ["src/bitecho/full_node_main.cljs" "src/bitecho/shell/mesh.clj" "src/bitecho/shell/server_shared.cljc"])
                 msg-type (gen/elements [:keepalive :peer-chain-state-query :artifact-blob-chunk-req :vote])]
                (let [scan #(count (scan-raw-peer-mesh-sends path (parse-src %)))]
                  (= [1 1 0 0]
                     (mapv scan
                           [(str "(defn send-bad! [peer-node cid] (api/send! peer-node (fressian/encode-wire {:type " msg-type "}) cid))")
                            (str "(defn send-bad-let! [node cid] (let [raw (fressian/encode-wire {:type " msg-type "})] (api/send! node raw cid)))")
                            (str "(defn send-good! [peer-node cid] (api/send! peer-node (server-shared/encode-peer-mesh-frame {:type " msg-type "}) cid))")
                            (str "(defn send-agent! [agent-node cid] (api/send! agent-node (fressian/encode-wire {:type " msg-type "}) cid))")])))))

(defspec ^{:fast true :doc "BIP-068 Wave 2A: Anti-gaming :kind scanner catches disguised legacy effect maps while allowing canonical :fx/* and domain structs."}
  prop-legacy-kind-scanner-anti-gaming-and-domain-separation 50
  (prop/for-all [alias-key (gen/elements (vec (sort legacy-kind-alias-keys)))
                 eff-kw (gen/elements [:send :persist :timer :dial-failed :ignored-stale :redial-exhausted])
                 [domain-path domain-kw] (gen/elements [["src/bitecho/primitive/envelope.cljc" :peer]
                                                        ["src/bitecho/primitive/principal.cljc" :pubkey]
                                                        ["src/bitecho/primitive/grant.cljc" :cap-ech]
                                                        ["src/bitecho/cap/witness.cljc" :batch]
                                                        ["src/bitecho/cap/updater.cljc" :os]])]
                (let [scan #(:legacy-kind-maps (scan-legacy-effect-shapes %1 (parse-src %2)))
                      demo "src/bitecho/shell/demo.clj"
                      dom-src (str "(defn g [] {:kind " domain-kw " :id \"x\"})")]
                  (= [1 1 1 0 0 1]
                     [(scan domain-path (str "(defn d [] {" alias-key " " eff-kw " :peer \"n1\"})"))
                      (scan demo (str "(defn l [] {:kind " eff-kw " :reason \"err\"})"))
                      (scan domain-path (str "(defn ld [] {:type \"diagnose\" :kind " domain-kw "})"))
                      (scan demo (str "(defn gf [] {:fx/type :fx/diagnose :kind " eff-kw " :reason \"err\"})"))
                      (scan domain-path dom-src)
                      (scan demo dom-src)]))))

(defspec ^{:fast true :doc "BIP-068 Wave 2B: Legacy return-key scanner catches :net-envelopes/:stdout-events and {:state :response} while allowing :fx/* and data structs."}
  prop-legacy-return-keys-distinguishes-effect-maps-from-data-structs 50
  (prop/for-all [k (gen/elements [:net-envelopes :stdout-events])]
                (let [scan #(:legacy-return-keys (scan-legacy-effect-shapes "src/bitecho/demo.cljc" (parse-src %)))]
                  (= [1 1 0 0]
                     (mapv scan [(str "(defn f [] {" k " []})")
                                 "(defn step [st] {:state st :response {:ok true}})"
                                 "(defn emit-fx [r] {:fx/type :fx/emit :op :rpc-reply :response r})"
                                 "(defn parse-stun [b] {:ok? true :response b :mapped-ip \"1.2.3.4\"})"])))))

(defspec ^{:fast true :doc "BIP-068 Wave 2B: Broad effect executor scanner catches custom loops and non-delegating executors while ignoring pure folds."}
  prop-broad-effect-executor-catches-custom-loops-and-ignores-pure-folds 40
  (prop/for-all [fx-tag (gen/elements [:fx/type :op])]
                (let [chk #(broad-effect-executor-def? (first (parse-src %)))]
                  (= [true true false false]
                     (mapv chk [(str "(defn run-custom! [effects] (doseq [eff effects] (case (" fx-tag " eff) :a (do-a!) nil)))")
                                "(defn execute-custom-effects! [effects] (run! println effects))"
                                "(defn fold-records [eff-state items] (reduce (fn [s x] (case (:op x) :put (assoc s :x x) s)) eff-state items))"
                                "(defn handle-ev! [fx h] (kernel-exec/exec-effects! fx h))"])))))

(defspec ^{:fast true :doc "BIP-069 Wave 2B: Core->shell require scanner catches plain and #?/#?@ bitecho.shell.* imports in non-shell files."}
  prop-core-shell-requires-scanner-catches-reader-conditional-shell-imports 50
  (prop/for-all [sh-ns (gen/elements ["bitecho.shell.foo" "bitecho.shell.node" "bitecho.shell.kernel-exec" "bitecho.shell.jvm"])
                 core-path (gen/elements ["src/bitecho/state_machine.cljc" "src/bitecho/core/mesh.cljc"
                                          "src/bitecho/net/relay_pool.cljc" "src/bitecho/light_node/conn.cljc"])
                 shell-path (gen/elements ["src/bitecho/shell/browser.cljc" "src/bitecho/shell/server_shared.cljc"
                                           "src/bitecho/node_main.cljs" "src/bitecho/browser_main.cljs"
                                           "src/bitecho/full_node_main.cljs" "src/bitecho/main.clj"])]
                (let [srcs [(str "(ns bitecho.demo (:require [" sh-ns " :as s]))")
                            (str "(ns bitecho.demo (:require #?(:cljs [" sh-ns " :as s])))")
                            (str "(ns bitecho.demo (:require #?@(:cljs [[" sh-ns " :as s]])))")
                            (str "(ns bitecho.demo #?@(:clj [(:require [" sh-ns " :as s])]))")]
                      scan #(collect-core-shell-requires %1 (parse-src %2))
                      exp [[core-path (symbol sh-ns)]]]
                  (and (every? #(= exp (scan core-path %)) srcs)
                       (empty? (scan core-path "(ns bitecho.demo (:require [bitecho.schema :as schema]))"))
                       (every? #(empty? (scan shell-path %)) (take 3 srcs))))))

(defspec ^{:fast true :doc "BIP-073/076/081 §4.3: Ceiling monotonicity guard rejects un-cited bumps, blank reasons, missing/expired :expires-bip, and reused/mismatched :from/:to exceptions."}
  prop-ceiling-monotonicity-rejects-uncited-bumps 40
  (prop/for-all [k (gen/elements [:max-mutable-cells :max-core-io-calls :max-dup-names-ge2])
                 base (gen/choose 1 100)
                 bump (gen/choose 1 20)]
                (let [hi (+ base bump)
                      prev {k base :min-type-table-field-readers 3}
                      bumped {k hi :min-type-table-field-readers 3}
                      cnt #(count (verify-ceiling-monotonicity prev %1 %2 "BIP-081-W1"))
                      ex #(cnt bumped {k %})]
                  (= [1 1 1 1 1 1 1 1 1 0 0]
                     [(cnt bumped {})
                      (ex {:from base :to hi :bip "BIP-081" :expires-bip "BIP-081-W2" :reason "   "})
                      (ex {:from base :to hi :expires-bip "BIP-081-W2" :reason "no ticket id"})
                      (ex {:bip "BIP-081" :expires-bip "BIP-081-W2" :reason "missing from/to"})
                      (ex {:from (dec base) :to hi :bip "BIP-081" :expires-bip "BIP-081-W2" :reason "reused wrong from"})
                      (ex {:from base :to (inc hi) :bip "BIP-081" :expires-bip "BIP-081-W2" :reason "reused wrong to"})
                      (ex {:from base :to hi :bip "BIP-081" :reason "missing expires-bip"})
                      (ex {:from base :to hi :bip "BIP-081" :expires-bip "BIP-081-W1" :reason "expired entry"})
                      (cnt {k base :min-type-table-field-readers 2} {})
                      (ex {:from base :to hi :bip "BIP-081" :expires-bip "BIP-081-W2" :reason "Truthful re-baseline"})
                      (cnt {k (dec base) :min-type-table-field-readers 4} {})]))))

(defspec ^{:fast true :doc "BIP-073: Behavioral reachability rejects discarded (env2/advance-hop ...) calls and surfaces duplicate create-runtime roots."}
  prop-behavioral-reachability-and-duplicate-shell-roots 40
  (prop/for-all [alias-sym (gen/elements ["env2" "e2"])]
                (let [scan-p (fn [s] (let [fs (parse-src s) [ns-s al] (extract-ns-aliases fs)]
                                       (:advance-hop (scan-primitive-callers ns-s al fs target-primitives))))
                      hdr (str "(ns bitecho.caller (:require [bitecho.primitive.envelope :as " alias-sym "]))\n")
                      dup? #(:duplicate-shell-state-root? (analyze-v3-file "src/bitecho/shell/demo.clj" (parse-src %)))]
                  (= [0 0 1 true false]
                     [(scan-p (str hdr "(defn f [e] (do (" alias-sym "/advance-hop e) :ok))"))
                      (scan-p (str hdr "(defn f [e] (let [_ (" alias-sym "/advance-hop e)] :ok))"))
                      (scan-p (str hdr "(defn f [e] (let [e' (" alias-sym "/advance-hop e)] e'))"))
                      (dup? "(ns bitecho.shell.demo (:require [bitecho.shell.driver :as drv]))\n(def a (atom {}))\n(defn run [s sh] (drv/create-driver s sh))")
                      (dup? "(ns bitecho.shell.demo (:require [bitecho.shell.driver :as drv]))\n(defn run [s sh] (drv/create-driver s sh))")]))))

(defspec ^{:fast true
           :doc "BIP-073: All 6 hardened false-zero blind-spot scanners trip on seeded synthetic violations."}
  prop-hardened-six-blind-spot-scanners-trip-on-seeded-violations 40
  (prop/for-all [ptr-k (gen/elements [:capabilities :artifact-tombstones :record-table :read-index])
                 leg-k (gen/elements [:legacy-adapter? :allow-issuer-equals-subject? :ignore-not-before? :allow-missing-clock?])
                 dec-expr (gen/elements ["(try-m fressian/decode)" "(fressian/decode-canonical b)" "(edn/read-string s)"])]
                (let [a #(analyze-v3-file (str "src/bitecho/" %1 "/demo.cljc") (parse-src %2))
                      r-drop (a "core" "(defn dr [st] (let [[s1 _] (apply-op st) r (transition-x s1)] (update (first (transition-y (:state r))) :_tmp inc)))")
                      r-dec (a "core" (str "(defn d [b s] (do " dec-expr " (try-m fressian/decode-local-persistence-wire)))"))]
                  (and (every? pos? [(:pointer-table-writers (a "core" (str "(defn w [st] (swap! st assoc " ptr-k " {}))")))
                                     (:unbounded-wire-decodes r-dec) (:v1-fallback-decodes r-dec)
                                     (:underscore-state-keys r-drop)
                                     (:legacy-adapter-bypass (a "core" (str "(defn lg [] {" leg-k " true})")))])
                       (>= (:cell-legacy-branches (a "economy" "(defn c [st] (let [cut? (= :active-cutover (resolve-cell-mode st))] (:escrows st)))")) 2)
                       (>= (:v2-projection-sites (a "transport" "(defn p [e] (case (:t e) :rpc/call {:bitecho/type :rpc-req} nil))")) 2)
                       (>= (:dropped-effect-calls r-drop) 3)))))

(defspec ^{:fast true :doc "BIP-073: Anti-relocation core-io-calls, AtomicLong/AtomicBoolean mutable-cells, and Report #3 invariants trip on seeded violations."}
  prop-core-io-atomics-and-report3-scanners-trip 40
  (prop/for-all [io-expr (gen/elements ["(swap! a inc)" "(reset! a 1)" "@a" "(js/setTimeout f 10)"])
                 bad-op (gen/elements [:conn/closed :unregistered/op])]
                (let [io-fs (parse-src (str "(defn f [a] " io-expr ")"))
                      at-res (scan-mutable-cells (parse-src "(def a (AtomicLong. 0)) (def b (AtomicBoolean. true))"))
                      u-res (analyze-v3-file "src/bitecho/rpc/demo.cljc" (parse-src "(def t \"bitecho-demo-tag-v1\") (defn d [b] (admit-wire-frame b {:verify? false}))"))]
                  (= [1 0 1 1 [["src/bitecho/node_main.cljs" bad-op]] #{:rate}
                      [["src/bitecho/streamlet/demo.cljc" "verify-custom-quorum"]]
                      [["src/bitecho/rpc/demo.cljc" :verify?-false]] #{"bitecho-demo-tag-v1"}]
                     [(count (scan-core-io-calls "src/bitecho/core/demo.cljc" io-fs))
                      (count (scan-core-io-calls "src/bitecho/shell/demo.clj" io-fs))
                      (:atomic-long at-res) (:atomic-bool at-res)
                      (scan-unregistered-verb-calls "src/bitecho/node_main.cljs" (parse-src (str "(step! {:op " bad-op "}) (step! {:op :persist/saved})")))
                      (scan-type-table-field-readers (parse-src "(def envelope-v2-type-table {:window 1 :rate 2}) (defn f [s] (:rate s))"))
                      (scan-quorum-counters "src/bitecho/streamlet/demo.cljc" (parse-src "(defn verify-custom-quorum [s] (count s))"))
                      (:unverified-order-calls u-res) (:distinct-domain-tags u-res)]))))

(defspec ^{:fast true
           :doc "BIP-073: Execution-based JVM IShell coverage — every canonical :fx/* family and normalized unknown effect executes observably or emits a counted :fx/diagnose."}
  prop-jvm-ishell-executes-all-registered-fx-families 30
  (prop/for-all [eff (gen/elements [{:fx/type :fx/stream :op :send-frame :peer "p1" :bytes (byte-array [1])}
                                    {:fx/type :fx/cas :op :put-chunk :cid "c1" :bytes (byte-array [2])}
                                    {:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:ok true}}
                                    {:fx/type :fx/crypto :op :sign :req-id "r1"}
                                    {:fx/type :fx/timer :op :schedule :id "t1" :ms 10}
                                    {:fx/type :fx/emit :op :stdout :msg "hi"}
                                    {:fx/type :fx/diagnose :code :test-diag}
                                    {:fx/type :fx/unknown-synthetic :op :noop}])]
                (let [sh (jvm-shell/create-jvm-shell {:allow-memory-only? true})
                      before @(:state-atom sh)
                      enq (atom [])
                      norm (schema/normalize-effects [eff])]
                  (schema/exec-effects! sh norm #(swap! enq into %))
                  (or (not= before @(:state-atom sh))
                      (seq @enq)))))

(defspec ^{:fast true
           :doc "BIP-081 §4.5: Execution-level effect coverage — every registered (:fx/type, :op) in schema/effect-registry & driver/canonical-op-handlers either executes observably or emits a counted :fx/diagnose across JvmShell and SimShell (:jvm/:node/:browser profiles), and transport-rpc :transmit-rpc produces 0 :unknown-effect-type diagnostics (Prism 417)."}
  prop-bip081-w1-execution-level-effect-coverage 60
  (prop/for-all [op (gen/elements (vec (sort (keys driver/canonical-op-handlers))))
                 ft (gen/elements (vec (sort (keys schema/effect-registry))))
                 profile (gen/elements [:jvm-real :jvm :node :browser])]
                (let [sh (if (= :jvm-real profile)
                           (jvm-shell/create-jvm-shell {:allow-memory-only? true})
                           (sim/create-sim-shell {:profile profile :allow-memory-only? true}))
                      before @(:state-atom sh)
                      enq (atom [])
                      eff {:fx/type ft :op op :gen 1 :seq 1 :durable {:epoch 1}
                           :cid "c1" :url "https://ns1.bitecho.org/statusz"
                           :peer "p1" :bytes (byte-array [1]) :id "t1" :ms 10 :req-id "r1" :code :cov-test}
                      _ (driver/dispatch-canonical-op! sh eff #(swap! enq into %))
                      ;; Prism 417 regression guard: reduce-rpc-client :send-req -> :transmit-rpc
                      [_ rpc-fx] (transport-rpc/reduce-rpc-client
                                  nil {:type :send-req :req-id "r-prism-417" :op :ping :route :http :now-ms 1000 :timeout-ms 5000})
                      rpc-diags (atom [])
                      rpc-res (driver/exec-effects! rpc-fx {:envelope (fn [_] nil)}
                                                    {:on-diagnose! #(swap! rpc-diags conj %)})]
                  (and (or (not= before @(:state-atom sh))
                           (seq @enq))
                       (zero? (:unknown rpc-res))
                       (not (some #(= :unknown-effect-type (:reason %)) @rpc-diags))))))

(defspec ^{:fast true
           :doc "BIP-081 §4.2/§4.8/§4.9: Relocation-neutral P4 host-interop scanner, shim sunset registry audit, and bespoke-admission scanner trip on seeded violations."}
  prop-bip081-w1-ratchet-v32-scanners-anti-gaming 40
  (prop/for-all [nm (gen/elements ["foo" "bar" "baz"])]
                (let [shim-fn (str "legacy-" nm)
                      admit-fn (str "admit-" nm)
                      shim-forms (parse-src (str "(ns bitecho.demo)\n(defn " shim-fn " [x] x)"))
                      admit-forms (parse-src (str "(ns bitecho.demo)\n(defn " admit-fn " [s r] [s true []])"))
                      sh-hits (scan-shim-defs 'bitecho.demo shim-forms)
                      ad-hits (scan-bespoke-admission-impls 'bitecho.demo admit-forms)
                      au #(audit-shim-sunset-registry sh-hits % "BIP-081-W1")
                      unreg (au [])
                      overdue (au [{:fn (first sh-hits) :introduced "BIP-060" :sunset-by "BIP-081-W1"}])
                      ok-reg (au [{:fn (first sh-hits) :introduced "BIP-060" :sunset-by "BIP-081-W4"}])]
                  (= [[true true false] [(str "bitecho.demo/" shim-fn)] [(str "bitecho.demo/" admit-fn)] 1 1 [] []]
                     [(mapv #(file-has-host-interop-or-handles? (parse-src %))
                            ["(defn f [] (js/Date.now))" "(defn f [] (atom {}))" "(defn f [x] (+ x 1))"])
                      sh-hits ad-hits (count (:unregistered unreg)) (count (:overdue overdue))
                      (:unregistered ok-reg) (:overdue ok-reg)]))))

;; =============================================================================
;; CI Gate Test (Ratchet v3 / v3.1 Architectural Invariants)
;; =============================================================================

(deftest ^:fast architecture-invariants-ratchet-v3-test
  (let [m (compute-ratchet-v3-metrics)
        snap-cov (:snapshot-coverage m)
        dtt (distance-to-target-report m)]
    (println "RATCHET-V3 SNAPSHOT:"
             (pr-str (merge (select-keys m (conj (mapv first (partition 4 v3-metric-specs))
                                                 :primitive-prod-callers :mutable-cells-breakdown
                                                 :legacy-effect-shapes-breakdown :diag-breakdown
                                                 :duplicate-shell-state-roots :type-table-field-readers
                                                 :unregistered-verb-calls :core-shell-requires))
                            {:snapshot-emitted (:emitted snap-cov)
                             :snapshot-jvm-unhandled (:jvm-unhandled snap-cov)
                             :snapshot-node-unhandled (:node-unhandled snap-cov)})))
    (println "RATCHET-V3 DISTANCE-TO-TARGET:"
             (pr-str (dissoc dtt :gaps)))

    (testing "BIP-073 Ratchet v3/v3.1 ceilings & floors (zero slack)"
      (doseq [[mk ck op _] (partition 4 v3-metric-specs)
              :let [v (get m mk) ceil (get ratchets-v3 ck)
                    ok? (if (= op :>=) (>= v ceil) (<= v ceil))]]
        (is ok? (str mk " (" v ") violated " ck " (" ceil ")"))))

    (testing "BIP-073/076/081 §4.3 Ceiling monotonicity & expiring exceptions guard against merge-base (v2 & v3)"
      (let [exs (load-ratchet-exceptions)
            base-ref (resolve-monotonicity-base-ref)]
        (is (empty? (find-expired-exceptions exs))
            (str "Expired/malformed entries in ratchet_exceptions.edn: " (pr-str (find-expired-exceptions exs))))
        (doseq [[p s cur ex] [["test/bitecho/homoiconic_compression_ratchet_test.clj" 'ratchets ratchet/ratchets (:v2 exs)]
                              ["test/bitecho/architecture_invariants_test.clj" 'ratchets-v3 ratchets-v3 (:v3 exs)]]
                :let [prev (extract-def-map-from-git base-ref p s)]
                :when prev]
          (is (empty? (verify-ceiling-monotonicity prev cur ex)) (str "Uncited bump vs " base-ref ": " s)))
        ;; BIP-081 §4.1: Wave deletion manifest Δtotal-sexprs floor vs merge-base
        (let [manifest (ratchet/load-wave-manifest)
              prev-v2 (extract-def-map-from-git base-ref "test/bitecho/homoiconic_compression_ratchet_test.clj" 'ratchets)
              base-sexprs (:max-total-sexprs prev-v2)
              curr-sexprs (:total-sexprs (ratchet/compute-ratchet-metrics))]
          (when (and (number? base-sexprs) (number? (:min-delta-total-sexprs manifest)))
            (let [delta (- curr-sexprs base-sexprs)]
              (println "BIP-081 WAVE MANIFEST DELTA:"
                       (pr-str {:wave (:wave manifest) :base-ref base-ref
                                :base-total-sexprs base-sexprs :curr-total-sexprs curr-sexprs
                                :delta-total-sexprs delta :floor (:min-delta-total-sexprs manifest)}))
              (is (<= delta (:min-delta-total-sexprs manifest))
                  (str "Δtotal-sexprs (" delta ") exceeded manifest floor (" (:min-delta-total-sexprs manifest) ")")))))))

    (testing "BIP-076 §5 Primitive caller floors, C1 runner inclusion & IShell family coverage"
      (doseq [[k fl] {:advance-hop 1 :envelope-v2-msg-id 1 :tree-v1-adapter 1 :record->entity-envelope 1}]
        (is (>= (get-in m [:primitive-prod-callers k] 0) fl)))
      (let [rd #(with-open [r (io/reader %)] (str/join "\n" (line-seq r)))
            nm (rd "src/bitecho/node_main.cljs")]
        (is (and (str/includes? (rd "test/bitecho/test_runner.clj") "bitecho.shell.mesh-test")
                 (= 7 (count schema/canonical-effect-families))
                 (str/includes? nm ":fetch-relay-chain-state!")
                 (not (str/includes? nm ":node-fetch-chain-state!"))))))

    (testing "Permanent zero-regression guards, snapshot coverage & core->shell allowlist"
      (doseq [k [:effect-destructures :effect-maps-and-assocs :legacy-type-diagnose :legacy-kind-maps]]
        (is (zero? (get-in m [:legacy-effect-shapes-breakdown k]))))
      (is (and (every? (:jvm-handled snap-cov) [[:fx/persist :async] [:fx/diagnose nil]])
               (every? (:node-handled snap-cov) [[:fx/persist :async] [:fx/persist :prune]])
               (<= (count (:node-unhandled snap-cov)) (:max-node-unhandled-snapshot-ops ratchets-v3))
               (<= (count (:jvm-unhandled snap-cov)) (:max-jvm-unhandled-snapshot-ops ratchets-v3))
               (= ["src/bitecho/rpc/pipeline.cljc"] (:wal-replay-implementations m))
               (empty? (get-in m [:fx-emitter-consumer-coverage :unregistered-types]))
               (every? pre-existing-core-shell-requires (:core-shell-requires m))
               (not (contains? schema/effect-registry :fx/exec))
               (contains? schema/effect-registry :fx/http)
               (<= (count driver/canonical-op-handlers) 30)
               (not-any? driver/canonical-op-handlers [:light/command-result :execute-peer-rpc :reconcile-ledger :run-auto-sync]))))

    (testing "BIP-082-W1 R4: Zero *-ms skew keys, shell.cljc single-atom DAG contract, and primitive/codec/sci purity"
      (let [r4 (audit-repo-end-architecture-w1)]
        (is (:ok? r4) (pr-str r4))))))

(defspec ^{:fast true
           :doc "BIP-082-W1/W2a/W2b/W3a R4: End-Architecture Layer-DAG, Frozen-5 Primitives, 6 Stateless Codecs, Unified Metered SCI Sandbox, Pure Plugins, Retired index/backup Strata, & Zero Wall-Clock Skew Gate verifies live repo invariants and catches synthetic *-ms skew keys, illegal shell.cljc requires/volatiles/extra atoms, upward/impure primitive/codec/sci/plugin code, core->plugin requires, rogue non-.cljc plugin files, and cyclic primitive DAGs."}
  prop-bip082-w1-end-architecture-dag-and-zero-wallclock-skew 40
  (prop/for-all [bad-ms-k (gen/elements [:pointer/default-skew-ms :relay/max-skew-ms :http-read-auth/max-skew-ms])
                 bad-shell-req (gen/elements ["bitecho.hub.common" "bitecho.shell.jvm" "bitecho.rpc.pipeline"])
                 stratum-dir (gen/elements ["primitive" "codec" "sci"])
                 plugin-ns (gen/elements ["bitecho.plugin.tracker" "bitecho.plugin.artifact-browser" "bitecho.plugin.rolodex-backup"])
                 core-file (gen/elements ["src/bitecho/fressian.cljc" "src/bitecho/schema.cljc" "src/bitecho/kernel.cljc"
                                          "src/bitecho/shell.cljc" "src/bitecho/cap/datalog.cljc"
                                          "src/bitecho/primitive/pointer.cljc" "src/bitecho/codec/dns.cljc"
                                          "src/bitecho/sci/sandbox.cljc" "src/bitecho/util/window.cljc"])
                 plugin-impure (gen/elements ["(atom 0)" "(volatile! 0)" "(System/currentTimeMillis)"
                                              "(crypto/random-bytes 24)" "(js/Date.now)" "(Math/floor 1.5)"
                                              "(slurp \"x\")" "(java.time.Instant/now)"])
                 upward-req (gen/elements ["bitecho.kernel" "bitecho.shell" "bitecho.hub.storage" "bitecho.rpc.pipeline"
                                           "bitecho.economy.escrow" "bitecho.transport.peer-rpc" "bitecho.transport.plugin-rpc"
                                           "bitecho.cap.witness" "bitecho.bech32m" "bitecho.basalt.core"
                                           "bitecho.plugin.tracker"])]
                (let [live (audit-repo-end-architecture-w1)
                      bad-pol (audit-zero-wallclock-skew-policy (assoc crypto/protocol-skew-policy bad-ms-k 60000))
                      bad-sh-req (audit-shell-cljc-contract
                                  (parse-src (str "(ns bitecho.shell (:require [bitecho.kernel :as k] [" bad-shell-req " :as x]))")))
                      bad-sh-vol (audit-shell-cljc-contract
                                  (parse-src "(ns bitecho.shell (:require [bitecho.kernel :as k])) (defn f [] (volatile! 0))"))
                      bad-sh-atoms (audit-shell-cljc-contract
                                    (parse-src "(ns bitecho.shell (:require [bitecho.kernel :as k])) (defn f [] [(atom 1) (atom 2)])"))
                      strata-path (str "src/bitecho/" stratum-dir "/demo.cljc")
                      clean-strata (audit-end-arch-strata-file
                                    strata-path
                                    (parse-src "(ns bitecho.demo (:require [bitecho.schema :as schema] [bitecho.crypto :as crypto] [bitecho.fressian :as fressian])) (defn pure-f [x] (inc x))"))
                      bad-strata-req (audit-end-arch-strata-file
                                      strata-path
                                      (parse-src (str "(ns bitecho.demo (:require [" upward-req " :as u])) (defn f [x] x)")))
                      bad-strata-impure (audit-end-arch-strata-file
                                         strata-path
                                         (parse-src "(ns bitecho.demo) (defn f [] [(atom 0) (System/currentTimeMillis)])"))
                      sci-local-vol (audit-end-arch-strata-file
                                     "src/bitecho/sci/sandbox.cljc"
                                     (parse-src "(ns bitecho.sci.sandbox (:require [bitecho.crypto :as crypto])) (defn- make-fuel-meter [m] (let [v (volatile! 0)] v))"))
                      sci-top-vol (audit-end-arch-strata-file
                                   "src/bitecho/sci/sandbox.cljc"
                                   (parse-src "(ns bitecho.sci.sandbox) (def v (volatile! 0))"))
                      sci-two-vols (audit-end-arch-strata-file
                                    "src/bitecho/sci/sandbox.cljc"
                                    (parse-src "(ns bitecho.sci.sandbox) (defn- f [] (let [a (volatile! 0) b (volatile! 0)] [a b]))"))
                      codec-local-vol (audit-end-arch-strata-file
                                       "src/bitecho/codec/webauthn.cljc"
                                       (parse-src "(ns bitecho.codec.webauthn) (defn- f [] (let [v (volatile! 0)] v))"))
                      codec-rng (audit-end-arch-strata-file
                                 "src/bitecho/codec/webauthn.cljc"
                                 (parse-src "(ns bitecho.codec.webauthn (:require [bitecho.crypto :as crypto])) (defn f [] (crypto/random-bytes 32))"))
                      clean-plugin (audit-plugin-file
                                    "plugins/tracker/src/bitecho/plugin/tracker.cljc"
                                    (parse-src "(ns bitecho.plugin.tracker (:require [bitecho.schema :as schema])) (defn fold [xs] (count xs))"))
                      dirty-plugin (audit-plugin-file
                                    "plugins/rolodex-backup/src/bitecho/plugin/rolodex_backup.cljc"
                                    (parse-src (str "(ns bitecho.plugin.rolodex-backup (:require [bitecho.crypto :as crypto])) (defn f [] " plugin-impure ")")))
                      rogue-clj-plugin (audit-plugin-file
                                        "plugins/artifact-browser/src/bitecho/plugin/rogue.clj"
                                        (parse-src "(ns bitecho.plugin.rogue) (defn -main [] nil)"))
                      cli-runner-ok (audit-plugin-file
                                     "plugins/tracker/src/bitecho/plugin/tracker_fold.clj"
                                     (parse-src "(ns bitecho.plugin.tracker-fold) (defn -main [& _] nil)"))
                      core-leak (audit-core-no-plugin-requires
                                 core-file
                                 (parse-src (str "(ns bitecho.demo (:require [" plugin-ns " :as p]))")))
                      good-dag (audit-primitive-dag-acyclic
                                {'bitecho.primitive.principal #{}
                                 'bitecho.primitive.grant #{'bitecho.primitive.principal}
                                 'bitecho.primitive.pointer #{'bitecho.primitive.grant}})
                      cyclic-dag (audit-primitive-dag-acyclic
                                  {'bitecho.primitive.grant #{'bitecho.primitive.pointer}
                                   'bitecho.primitive.pointer #{'bitecho.primitive.grant}})
                      bad-scr (audit-script-deleted-nses ['bitecho.rpc.envelope-v2] "(require '[bitecho.rpc.envelope-v2 :as e])")
                      clean-schema (audit-schema-layer0-contract
                                    (parse-src "(ns bitecho.schema (:require [bitecho.fressian :as fressian] [clojure.string :as str])) (defn f [x] (str/trim (str x)))"))
                      bad-schema-req (audit-schema-layer0-contract
                                      (parse-src (str "(ns bitecho.schema (:require [bitecho.fressian :as f] [" upward-req " :as u]))")))
                      bad-schema-interop (audit-schema-layer0-contract
                                          (parse-src "(ns bitecho.schema (:require [bitecho.fressian :as f])) (defn g [] (js/Date.now))"))
                      clean-cap (audit-end-arch-strata-file
                                 "src/bitecho/cap/status.cljc"
                                 (parse-src "(ns bitecho.cap.status (:require [bitecho.schema :as schema] [bitecho.kernel :as kernel] [bitecho.primitive.principal :as principal] [bitecho.sci.sandbox :as sandbox])) (defn f [x] (inc x))"))
                      bad-cap-sibling (audit-end-arch-strata-file
                                       "src/bitecho/cap/updater.cljc"
                                       (parse-src "(ns bitecho.cap.updater (:require [bitecho.cap.status :as st])) (defn f [x] x)"))
                      bad-cap-legacy (audit-end-arch-strata-file
                                      "src/bitecho/cap/devops_repl.cljc"
                                      (parse-src (str "(ns bitecho.cap.devops-repl (:require [" (if (= "bitecho.kernel" upward-req) "bitecho.transport.peer-rpc" upward-req) " :as u]))")))
                      bad-cap-interop (audit-end-arch-strata-file
                                       "src/bitecho/cap/vcs.cljc"
                                       (parse-src "(ns bitecho.cap.vcs) (defn f [x] (Math/round x))"))]
                  (and (:ok? live) (= [bad-ms-k] bad-pol)
                       (:ok? clean-schema) (not (:ok? bad-schema-req)) (not (:ok? bad-schema-interop))
                       (:ok? clean-cap) (not (:ok? bad-cap-sibling)) (not (:ok? bad-cap-legacy)) (not (:ok? bad-cap-interop))
                       (not (:ok? bad-sh-req)) (not (:ok? bad-sh-vol)) (not (:ok? bad-sh-atoms))
                       (:ok? clean-strata) (not (:ok? bad-strata-req)) (not (:ok? bad-strata-impure))
                       (:ok? sci-local-vol) (not (:ok? sci-top-vol)) (not (:ok? sci-two-vols))
                       (not (:ok? codec-local-vol)) (not (:ok? codec-rng))
                       (:ok? clean-plugin) (not (:ok? dirty-plugin)) (not (:ok? rogue-clj-plugin)) (:ok? cli-runner-ok)
                       (= [[core-file (symbol plugin-ns)]] core-leak)
                       (:ok? good-dag) (not (:ok? cyclic-dag)) (= ["bitecho.rpc.envelope-v2"] bad-scr)))))

(defspec ^{:fast true
           :doc "BIP-081 W4 (CC-2): :fx/exec is deleted; :fx/http is canonical; P7 Call + :fx/emit :reply preserve wire bytes & :durable state."}
  prop-w4-orthogonal-fx-and-differential-wire-equivalence 40
  (prop/for-all [op (gen/elements [:execute-peer-rpc :reconcile-ledger :run-auto-sync])
                 rpc-op (gen/elements [:fetch-pointer :fetch-crl :ledger-sync :quorum-sync])
                 now-ms (gen/choose 1000 9999999)]
                (let [bad (schema/normalize-effect {:fx/type :fx/exec :op op})
                      good (schema/normalize-effect {:fx/type :fx/http :op :request :pool :control :url "https://ns1.bitecho.org/statusz"})
                      [t1 sfx] (correlate/transition (correlate/init-correlate-state {:max-pending 8}) {:type :call/send :peer-key "p1" :req-id "r1" :op rpc-op :now-ms now-ms})
                      [t2 mfx] (correlate/transition t1 {:type :call/reply :peer-key "p1" :req-id "r1" :generation (:generation (first sfx)) :ok? true})
                      env {:type :p7-call :req-id "r1" :call-op rpc-op}
                      k0 (kernel/init-runtime-state {:light {:pubkey "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}})
                      [k1 kfx] (kernel/dispatch-light-command-deferred k0 {"cmd" "status"} {:now-ms now-ms})]
                  (and (= [:fx/diagnose :unknown-effect-kind :fx/http :request rpc-op true (:durable k0)]
                          [(:fx/type bad) (:code bad) (:fx/type good) (:op good) (:op (first mfx)) (empty? (:pending t2)) (:durable k1)])
                       (java.util.Arrays/equals ^bytes (fressian/encode-canonical env)
                                                ^bytes (fressian/encode-canonical (:envelope (schema/normalize-effect {:fx/type :fx/send :op :envelope :envelope env}))))
                       (some #(= :reply (:op %)) kfx)
                       (not-any? #(= :light/command-result (:op %)) kfx)))))

(defspec ^{:fast true :doc "BIP-081 W5 (CC-5.2): Revocation-store scanner catches scattered :revoked-* / :grant-revocations store keys while allowing non-store wire/error keys."}
  prop-w5-revocation-store-scanner-catches-scattered-keys 40
  (prop/for-all [bad-k (gen/elements [:grant-revocations :revoked-dacs :revoked-dac-ids :revoked-ids :revoked-principals :revoked-signers :revoked-deploy-authorities :revoked-leases])
                 ok-k (gen/elements (vec non-store-revocation-keywords))]
                (let [a #(-> (analyze-v3-file "src/bitecho/core/demo.cljc" (parse-src %)) :revocation-stores)]
                  (= [#{bad-k} #{}]
                     [(a (str "(defn f [s] (assoc s " bad-k " #{}))"))
                      (a (str "(defn f [s] (assoc s " ok-k " 1))"))]))))

(defspec ^{:fast true :doc "BIP-081 W7 (CC-6a): Split Ratchet v3.2 scanners separate core-host-interop (allowlisting util/platform, fressian, crypto) from core-mutation (ignoring protocol deref defs)."}
  prop-w7-split-core-host-interop-and-mutation-scanners 30
  (prop/for-all [js-sym (gen/elements ["js/Date.now" "js/Uint8Array" "js/Math.floor"])
                 mut-op (gen/elements ["(swap! a inc)" "(reset! a 1)" "@a"])]
                (let [js-fs (parse-src (str "(defn f [] " js-sym ")"))
                      mut-fs (parse-src (str "(defn f [a] " mut-op ")"))
                      proto-fs (parse-src "(deftype P [] IDeref (deref [_] 1))")]
                  (= [1 0 0 1 0]
                     [(count (scan-core-host-interop "src/bitecho/core/demo.cljc" js-fs))
                      (count (scan-core-host-interop "src/bitecho/util/platform.cljc" js-fs))
                      (count (scan-core-mutation "src/bitecho/core/demo.cljc" js-fs))
                      (count (scan-core-mutation "src/bitecho/core/demo.cljc" mut-fs))
                      (count (scan-core-mutation "src/bitecho/crypto.cljc" proto-fs))]))))

(defspec ^{:fast true :doc "BIP-081 W8 (CC-6b): Pipe-signing-string scanner catches any retired or new pipe-delimited signing prefix while allowing only the closed per-file frozen KDF/ID/env2 set."}
  prop-w8-pipe-signing-string-scanner-catches-legacy-pipe-sigs 40
  (prop/for-all [legacy-tag (gen/elements ["bitecho-broadcast-v1|" "bitecho-relay-poll-v2|" "bitecho-directory-pop-v1|"
                                           "bitecho-escrow-verdict-v1|" "bitecho-escrow-release-v1|" "bitecho-p2p-link-bind-v1|"
                                           "bitecho-chain-state-snapshot-v1|" "bitecho-rendezvous-header-v1|" "bitecho-bounty-claim-v1|"])]
                (let [a #(-> (analyze-v3-file %1 (parse-src %2)) :pipe-signing-strings)]
                  (= [1 1 0 0]
                     [(a "src/bitecho/hub/demo.cljc" (str "(defn f [x] (str \"" legacy-tag "\" x))"))
                      (a "src/bitecho/hub/demo.cljc" "(defn f [x] (str \"bitecho-pid-v1|\" x))")
                      (a "src/bitecho/primitive/principal.cljc" "(def p \"bitecho-pid-v1|\")")
                      (a "src/bitecho/primitive/envelope.cljc" "(defn d [t] (str \"bitecho-env-v2|\" t))")]))))

(deftest ^:fast w6-1-node-main-sync-io-map-key-regression-test
  (let [find-def (fn [fs head nm] (some #(when (and (seq? %) (= head (first %)) (= nm (second %))) %) fs))
        forms (ratchet/read-parsed-forms "src/bitecho/node_main.cljs")
        kws (set (ratchet/collect-keywords (find-def forms 'def 'maybe-sync-account-state!)))
        has-sym? #(some #{%2} (tree-seq coll? seq %1))]
    (is (and (contains? kws :fetch-relay-chain-state!) (not (contains? kws :node-fetch-chain-state!))
             (has-sym? (find-def forms 'defn- 'node-http-exec!) '.removeListener)
             (has-sym? (find-def (ratchet/read-parsed-forms "src/bitecho/full_node_main.cljs") 'defn- 'submit-subnet-event!)
                       'server-shared/pointer-snapshot-save-effect?)))))
