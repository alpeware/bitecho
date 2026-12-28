(ns bitecho.homoiconic-compression-ratchet-test
  "Wave 38 Gate 0: Homoiconic AST Compression Ratchet & 0-Caller Cleanup Gate.

   JVM-only `^:fast` CI gate (excluded from `cljs_test_runner.cljs`, zero new `deps.edn`
   dependencies — reuses transitive `edamame.core` from `org.babashka/sci`).

   Enforces four orthogonal structural ratchets plus anti-gaming live-dispatcher
   cross-checks and generative `clojure.test.check` invariants:
   1. Expression Cost per Capability (`rho_cap = total-sexprs / live-verified-capabilities`)
   2. Portable `.cljc` Leverage Floor (`cljc-sexprs / total-sexprs >= :min-cljc-share`)
   3. Production Namespace Ceiling (`ns-cnt <= :max-namespaces`)
   4. Single-Namespace Monolith Ceiling (`max-ns-sexprs <= :max-ns-sexprs`)
   5. Live-Dispatcher Cross-Check (every key in `bitecho.schema/verb-registry` and
      `bitecho.rpc.envelope-v2/envelope-v2-type-table` appears `>= 2` times as an
      `edamame`-parsed keyword token across `src/` + `services/`, excluding comments/strings).

   Accounting notes:
   - `count-compound` checks `(reader-conditional? form)` BEFORE `(coll? form)` so `#?(...)`
     and `#?@(...)` count both the wrapper and every branch (Lumen 695 + Prism 255 M1).
   - Metadata maps (`^{...}`) attach to meta rather than form body and are uncounted.
   - `MapEntry` values inside maps satisfy `coll?` and are counted deterministically.
   - Files are sorted by `:path` before `max-key :sexprs` for filesystem-independent
     deterministic tie-breaking (Prism 255 L5)."
  (:require [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.schema :as schema]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [edamame.core :as e]))

(def ^:const ratchets
  "Slice P1-B monotonic structural compression ratchets (unified `shell/kernel_exec.cljc`
   canonical executor + 10-shell effect-loop collapse, total-sexprs <= 335,980,
   sexprs-per-cap <= 9599.5, cljc-share >= 0.7870, all monoliths < 14,900 s-exprs,
   namespaces <= 172 [+1 for canonical `shell/kernel_exec.cljc`], src/ atoms <= 112).
   Tighten monotonically at the exit of every wave."
  {:max-namespaces 172
   :max-total-sexprs 335980
   :max-sexprs-per-cap 9599.5
   :min-cljc-share 0.7870
   :max-ns-sexprs 14900
   :min-live-capabilities 35})

(def ^:private parse-opts
  {:all true
   :read-cond :preserve
   :fn true
   :regex true
   :var true
   :quote true
   :syntax-quote true
   :auto-resolve (fn [alias] (symbol (str "alias." (name alias))))
   :readers (fn [_tag] identity)})

(def ^:private deleted-zero-caller-defs
  "Confirmed 0-prod-caller, 0-test-caller definitions removed in Waves 38-40."
  #{"execute-devops-admin-host-op!"
    "store-node-archival-keybox!"
    "select-node-transports"
    "select-jvm-transports"
    "apply-app-release!"
    "handle-mcp-jsonrpc-line!"
    "estimate-browser-cache-budget!"
    "fetch-descriptor"
    "create-mock-channel"
    "idb-schema-version"
    "verify-3chain-qc"
    "build-supply-commitment"
    "execute-recovery"
    "human-anchor-active?"
    "verify-epoch-sla-checkpoint"
    "control-plane-envelope?"
    "build-auto-sync-result-event"
    "build-off-heap-attribution"
    "prune-stale-buckets"
    "has-disk-blob?"
    ;; Wave 40 deletions
    "lifecycle-cancel-service"
    "validate-mode-config"
    "status-diagnostics"
    "verify-quote-escrow"
    "validate-circle-discipline"
    "pin-checkpoint-descriptors"
    "pin-checkpoints"
    "build-default-p2p-candidates"
    "pause-agent"
    "resume-agent"
    "collector-enabled-for-node-type?"
    "retract-bip"
    "retract-directory-entry"
    "retract-session-meta"
    "remove-subnet-instance"
    "noble-mlkem768-available?"
    "noble-mldsa65-available?"
    "persistable-head-record"
    "large-network-config"
    "collector-node-type-matrix"
    "default-fleet-nodes"
    ;; Wave 41 deletions
    "default-constrained-max-cache-bytes"
    "envelope-v2-pin-wiring-status"
    "security-relevant-flags"
    "canonical-digest-format"
    "valid-services"
    "valid-kinds"
    "paid-rpc-validator-bps"
    "default-max-persisted-pins"
    "builtin-peer-rpc-ops"
    ;; Wave 42 deletions
    "create-non-extractable-webcrypto-key!"
    "make-web-crypto-boundary"
    "control-plane-envelope-types"
    "canonical-primary-circle-channel"
    "canonical-all-channels"
    "known-entity-types"
    "service-gateway-cli-flags"
    ;; Gate G-A (Wave 49b) deletions: shadow-pin disk scaffolding & :v 1 agent wrap/decode fallback
    "persist-env2-shadow-pins!"
    "hydrate-env2-shadow-pins-on-boot!"
    "plan-server-shadow-pin-persist"
    "export-server-env2-pins"
    "hydrate-server-env2-pins"
    "resolve-server-shadow-pin-policy"
    "apply-server-shadow-pin-obs-detailed"
    "auth-src->v1-metric-event"
    "export-persisted-env2-pins"
    "hydrate-persisted-env2-pins"
    "record-shadow-pin-observation"
    "shadow-pin-status-summary"
    "apply-unpin-epoch"
    "prune-expired-and-unpinned-pins"
    "default-pin-ttl-epochs"
    "wrap-agent-event-v1"
    "prepare-agent-event-v1-unsigned"
    "finalize-agent-event-v1-with-sig"
    "resolve-wrap-env2-emit?"
    "verify-v1-event-principal-proof?"
    "verify-mesh-agent-dac"
    "browser-sender-pinned?"
    "sanitize-pin-entry"
    "sanitize-pin-map"
    "effective-pin-persist?"
    "pin-entry-stale?"
    "parse-strict-nat-int-token"
    "resolve-shadow-pin-policy"
    ;; Gate G-C2b-2 deletions: legacy shadow-mirror & dual-write commit scaffolding
    "mirror-state-transition"
    "mirror-entity-delta"
    "extract-legacy-entry"
    "legacy-submap"
    "verify-shadow-parity"
    "hydrate-shadow-from-legacy-state"
    "commit-active-cell-delta"})

(defn count-compound
  "Counts compound AST forms deterministically across Clojure/CLJC/CLJS forms.
   Explicitly counts `ReaderConditional` (`#?` and `#?@`) wrappers and all branch forms
   before checking `coll?` (since `ReaderConditional` is not `coll?`)."
  [form]
  (cond
    (reader-conditional? form)
    (inc (count-compound (:form form)))

    (coll? form)
    (reduce (fn [acc x] (+ acc (count-compound x))) 1 form)

    :else 0))

(defn collect-keywords
  "Extracts all parsed keyword tokens from an `edamame` AST form (excluding comments
   and string literals/docstrings) for exact live-dispatcher cross-checking."
  [form]
  (let [acc (transient [])]
    (letfn [(step [x]
              (cond
                (keyword? x) (conj! acc x)
                (reader-conditional? x) (step (:form x))
                (coll? x) (doseq [el x] (step el))))]
      (step form))
    (persistent! acc)))

(defn collect-defined-names
  "Extracts `def`/`defn`/`defn-` unqualified symbol names from top-level forms,
   recursing into `ReaderConditional` (`#?` / `#?@`) and `(do ...)` wrappers (Wave 38 L1)."
  [forms]
  (let [acc (transient #{})]
    (letfn [(step [f]
              (cond
                (reader-conditional? f)
                (doseq [branch (take-nth 2 (rest (:form f)))]
                  (step branch))

                (and (seq? f) (= 'do (first f)))
                (doseq [sub (rest f)]
                  (step sub))

                (and (seq? f)
                     (#{'def 'defn 'defn-} (first f))
                     (symbol? (second f)))
                (conj! acc (name (second f)))))]
      (doseq [f forms] (step f)))
    (persistent! acc)))

(defn collect-keyword-form-counts
  "Counts in how many distinct top-level forms each parsed keyword appears in `forms`
   (Wave 38 Lumen 699 L1: prevents a single registry `def` repeating a key twice from
   satisfying the live-dispatcher `>= 2` check)."
  [forms]
  (reduce (fn [acc form]
            (reduce (fn [m kw] (update m kw (fnil inc 0)))
                    acc
                    (set (collect-keywords form))))
          {}
          forms))

(defn select-heaviest-file
  "Deterministically selects the heaviest file by `:sexprs`, breaking ties by `:path`."
  [files]
  (when (seq files)
    (reduce (fn [best cur]
              (cond
                (> (:sexprs cur) (:sexprs best)) cur
                (< (:sexprs cur) (:sexprs best)) best
                (neg? (compare (:path cur) (:path best))) cur
                :else best))
            (first files)
            (rest files))))

(defn scan-prod-files
  "Parses all production `.clj`, `.cljc`, and `.cljs` files under `src/` and `services/`
   using `edamame.core` and returns a `:path`-sorted vector of AST metric maps."
  ([] (scan-prod-files ["src" "services"]))
  ([roots]
   (let [paths (->> (for [root roots
                          :let [dir (io/file root)]
                          :when (.exists dir)
                          ^java.io.File f (file-seq dir)
                          :let [p (str/replace (.getPath f) "\\" "/")]
                          :when (and (.isFile f)
                                     (some #(str/ends-with? p %) [".clj" ".cljc" ".cljs"]))]
                      p)
                    sort
                    vec)]
     (->> paths
          (pmap (fn [p]
                  (let [forms (e/parse-string-all (slurp p) parse-opts)
                        sexprs (reduce + 0 (map count-compound forms))
                        kw-form-counts (collect-keyword-form-counts forms)
                        defined (collect-defined-names forms)]
                    {:path p
                     :cljc? (str/ends-with? p ".cljc")
                     :ns? (boolean (some #(and (seq? %) (= 'ns (first %))) forms))
                     :sexprs sexprs
                     :kw-form-counts kw-form-counts
                     :defined defined})))
          vec))))

(defn compute-ratchet-metrics
  "Computes the full Homoiconic Compression Ratchet snapshot."
  ([] (compute-ratchet-metrics (scan-prod-files)))
  ([files]
   (let [ns-cnt (count (filter :ns? files))
         total-e (reduce + 0 (map :sexprs files))
         cljc-e (reduce + 0 (map :sexprs (filter :cljc? files)))
         heaviest (select-heaviest-file files)
         verb-keys (set (keys schema/verb-registry))
         env2-keys (set (keys env2/envelope-v2-type-table))
         cap-keys (into verb-keys env2-keys)
         cap-cnt (count cap-keys)
         merged-kw-form-counts (apply merge-with + (map :kw-form-counts files))
         under-referenced (->> cap-keys
                               (filter #(< (get merged-kw-form-counts % 0) 2))
                               sort
                               vec)
         all-defined (reduce into #{} (map :defined files))]
     {:file-count (count files)
      :ns-count ns-cnt
      :total-sexprs total-e
      :cljc-sexprs cljc-e
      :cljc-share (/ (double cljc-e) (max 1 total-e))
      :verb-count (count verb-keys)
      :env2-type-count (count env2-keys)
      :capability-count cap-cnt
      :sexprs-per-cap (/ (double total-e) (max 1 cap-cnt))
      :heaviest (select-keys heaviest [:path :sexprs :cljc? :ns?])
      :under-referenced-capabilities under-referenced
      :resurrected-dead-defs (vec (sort (filter all-defined deleted-zero-caller-defs)))})))

;; =============================================================================
;; Rule 1: Generative Invariants (clojure.test.check)
;; =============================================================================

(def ^:private gen-simple-atom
  (gen/one-of [gen/small-integer
               gen/keyword
               (gen/elements ['foo 'bar 'baz 'x 'y true false nil])]))

(def ^:private gen-edn-form
  (gen/recursive-gen
   (fn [inner]
     (gen/one-of [(gen/list inner)
                  (gen/vector inner)
                  (gen/set inner)
                  (gen/map gen/keyword inner)]))
   gen-simple-atom))

(def ^:private gen-ws
  (gen/elements [" " "  " "\n" "\n  " "\t" " , " "\n;; comment\n"]))

(defspec ^{:fast true
           :doc "count-compound is 100% invariant to whitespace, comments, and formatting."}
  prop-count-compound-formatting-invariant 50
  (prop/for-all [form gen-edn-form
                 ws1 gen-ws
                 ws2 gen-ws]
                (let [compact (pr-str form)
                      reformatted (str ws1 compact ws2 ";; trailing note\n")
                      c1 (reduce + 0 (map count-compound (e/parse-string-all compact parse-opts)))
                      c2 (reduce + 0 (map count-compound (e/parse-string-all reformatted parse-opts)))]
                  (= c1 c2))))

(defspec ^{:fast true
           :doc "Discarded #_ forms contribute 0 compound S-expressions regardless of payload."}
  prop-discard-contributes-zero 50
  (prop/for-all [live-form gen-edn-form
                 dead-form gen-edn-form]
                (let [s-live (pr-str live-form)
                      s-with-discard (str "#_ " (pr-str dead-form) "\n" s-live)
                      c-live (reduce + 0 (map count-compound (e/parse-string-all s-live parse-opts)))
                      c-disc (reduce + 0 (map count-compound (e/parse-string-all s-with-discard parse-opts)))]
                  (= c-live c-disc))))

(defspec ^{:fast true
           :doc "ReaderConditional #?(...) and #?@(...) strictly count wrapper + both branches (M1)."}
  prop-reader-conditional-counts-both-branches 40
  (prop/for-all [clj-form (gen/not-empty (gen/vector gen-simple-atom))
                 cljs-form (gen/not-empty (gen/vector gen-simple-atom))
                 splicing? gen/boolean]
                (let [prefix (if splicing? "#?@" "#?")
                      src (str prefix "(:clj " (pr-str clj-form) " :cljs " (pr-str cljs-form) ")")
                      parsed (e/parse-string-all src parse-opts)
                      c-rc (reduce + 0 (map count-compound parsed))
                      c-clj (count-compound clj-form)
                      c-cljs (count-compound cljs-form)]
                  ;; Wrapper (1) + inner list (1) + both branch forms
                  (= c-rc (+ 2 c-clj c-cljs)))))

(defspec ^{:fast true
           :doc "select-heaviest-file is permutation-invariant with deterministic :path tie-breaking (L5)."}
  prop-select-heaviest-file-permutation-invariant 40
  (prop/for-all [entries (gen/not-empty
                          (gen/vector-distinct-by
                           :path
                           (gen/hash-map
                            :path (gen/fmap #(str "src/bitecho/ns_" % ".cljc") gen/nat)
                            :sexprs (gen/choose 0 5))))]
                (let [forward (select-heaviest-file entries)
                      reversed (select-heaviest-file (reverse entries))
                      sorted-path (select-heaviest-file (sort-by :path entries))]
                  (and (= forward reversed)
                       (= forward sorted-path)))))

;; =============================================================================
;; CI Gate Tests
;; =============================================================================

(deftest ^:fast homoiconic-compression-ratchet-test
  (testing "Homoiconic AST compression ratio, .cljc leverage, live capability anchor, and monolith ceilings never regress"
    (let [m (compute-ratchet-metrics)]
      (is (>= (:capability-count m) (:min-live-capabilities ratchets))
          (str "Expected >= " (:min-live-capabilities ratchets) " verified capabilities, got " (pr-str m)))
      (is (empty? (:under-referenced-capabilities m))
          (str "Unused capability registry keys cannot dilute rho_cap: "
               (pr-str (:under-referenced-capabilities m))))
      (is (<= (:ns-count m) (:max-namespaces ratchets))
          (str "Production namespace ceiling exceeded: " (pr-str (select-keys m [:ns-count :file-count]))))
      (is (<= (:total-sexprs m) (:max-total-sexprs ratchets))
          (str "Total production s-expr ceiling exceeded: " (pr-str (select-keys m [:total-sexprs :file-count]))))
      (is (<= (:sexprs-per-cap m) (:max-sexprs-per-cap ratchets))
          (str "AST cost per capability (rho_cap) regressed: "
               (pr-str (select-keys m [:total-sexprs :capability-count :sexprs-per-cap]))))
      (is (>= (:cljc-share m) (:min-cljc-share ratchets))
          (str "Portable .cljc leverage floor regressed: "
               (pr-str (select-keys m [:cljc-sexprs :total-sexprs :cljc-share]))))
      (is (<= (get-in m [:heaviest :sexprs] 0) (:max-ns-sexprs ratchets))
          (str "Single-namespace monolith ceiling exceeded: " (pr-str (:heaviest m))))
      (is (empty? (:resurrected-dead-defs m))
          (str "Wave 38 deleted 0-caller definitions must not be resurrected: "
               (pr-str (:resurrected-dead-defs m)))))))
