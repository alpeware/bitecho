(ns bitecho.homoiconic-compression-ratchet-test
  "BIP-060 Phase 3: Homoiconic Compression Ratchet v2 & Anti-Gaming CI Gate.

   JVM-only `^:fast` CI gate (excluded from `cljs_test_runner.cljs`, zero new `deps.edn`
   dependencies — reuses transitive `edamame.core` from `org.babashka/sci`).

   Enforces ALL BIP-060 §2 structural ratchets at GREEN ceiling-at-current on `main` CI,
   embeds the explicit `:targets` trajectory map + `(distance-to-target-report metrics)`
   helper + opt-in `^:aspirational` target test, and proves scanner invariants via
   Rule 1 `clojure.test.check` `defspec`s:
   - P1–P3: `total-sexprs`, `ns-count`, `max-ns-sexprs`, `cljc-share`, `sexprs-per-cap`,
     live-dispatcher capability anchor (`>= 2` distinct top-level forms per registry key).
   - P4: Per-target shell s-exprs (Total + `browser`, `node-light`, `jvm-light`,
     `node-full`, `jvm-full`).
   - P5: Legacy `{:effect :...}` map literals across `src/bitecho/` (AST count).
   - P6: Effect executor definitions `(defn-? (execute|dispatch)[-\\w]*-effects!`.
   - P7: Atoms split across `src/bitecho/` (Total, Crypto cache, Shell/Domain, Economy).
   - P8: `(volatile! ...)` ceiling across `src/bitecho/`.
   - P9: Kernel Sans-IO purity violations (`System/currentTimeMillis`, `js/Date.now`,
     `js/require`, `crypto/random-bytes`) in `core/`, `hub/`, `physics/`, `kernel.cljc`,
     `fx.cljc`, `schema.cljc`.
   - P10: Duplicate `defn`/`defn-` names defined `>= 3x` across `src/` + `services/`
     (excluding allowlisted `#{\"transition\" \"-main\" \"decode\"}`).
   - P11: Consolidated Rule-5 hygiene (`update-in ... :diagnostics`, silent
     `(:diagnose|:on-diagnose!) (constantly nil)` sinks, N8 hub `wrap-agent-event`
     omitting `opts`).
   - B1 & B2: Static `edamame` BFS `:require` reachability and forbidden cross-role
     namespaces from `browser-main`, `node-main`, `full-node-main`, `shell.light-node`.
   - T1–T4: Test-tree ratchets (`test-file-count`, `test-sexprs`, `test-prod-sexpr-ratio`,
     `historical-test-files` immediate ban on new wave/bip/d\\d/gate files, `slurp` calls,
     `#'ns/sym` private-var pokes, and T4 anti-gaming `defspec` share + 100% verb/env2
     test coverage floor).

   Accounting notes:
   - `count-compound` checks `(reader-conditional? form)` BEFORE `(coll? form)` so `#?(...)`
     and `#?@(...)` count both the wrapper and every branch (Lumen 695 + Prism 255 M1).
   - Metadata maps (`^{...}`) attach to meta rather than form body and are uncounted.
   - `MapEntry` values inside maps satisfy `coll?` and are counted deterministically.
   - Files are sorted by `:path` before `max-key :sexprs` for filesystem-independent
     deterministic tie-breaking (Prism 255 L5)."
  (:require [bitecho.kernel :as kernel]
            [bitecho.primitive.envelope :as env2]
            [bitecho.schema :as schema]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [edamame.core :as e]))

(def ^:const ratchets
  "BIP-060 Phase 3 Ratchet v2 GREEN ceilings-at-current (BIP-069 Wave 1 re-baseline:
   forbidden-node-light 1->0, new jvm-light B2 gate locked at 0 [8->0],
   reachable-browser 103->100, reachable-node-light 103->98, reachable-jvm-light 120->96,
   total-sexprs 329092->328834, sexprs-per-cap 7002.0->6996.5, cljc-share 0.7864->0.7865,
   shell-total-sexprs 103468->103367, browser 23195->23190, node-light 26390->26362,
   jvm-light 7957->7936, node-full 21624->21622, jvm-full 11365->11321,
   test-private-var-pokes 50->45, defspec-share 0.33687->0.33710). Zero slack."
  {;; P1-P3: Production AST size, namespace count, monolith & portability
   :max-namespaces 143
   :max-total-sexprs 313908
   :max-sexprs-per-cap 5231.9
   :min-cljc-share 0.7913
   :max-ns-sexprs 14352
   :min-live-capabilities 41
   ;; P4: Per-target shell s-exprs & monotonic non-shell ceiling (BIP-082 W2a)
   :max-shell-total-sexprs 97584
   :max-non-shell-sexprs 216324
   :max-shell-browser-sexprs 21883
   :max-shell-node-light-sexprs 25124
   :max-shell-jvm-light-sexprs 7492
   :max-shell-node-full-sexprs 20877
   :max-shell-jvm-full-sexprs 10690
   ;; P5-P8: Legacy effects, executors, atoms split, volatile!
   :max-legacy-effect-maps 0
   :max-effect-executors 3
   :max-total-atoms 5
   :max-crypto-atoms 0
   :max-shell-atoms 5
   :max-economy-atoms 0
   :max-volatiles 21
   ;; P9-P11: Kernel Sans-IO purity, duplicate defns, Rule-5 hygiene
   :max-kernel-purity-violations 0
   :max-duplicate-defn-names 4
   :max-diag-update-ins 65
   :max-silent-diagnose-sinks 0
   :max-wrap-agent-event-missing-opts 0
   ;; B1 & B2: Static BFS :require reachability & forbidden cross-role namespaces
   :max-reachable-browser 87
   :max-reachable-node-light 85
   :max-reachable-node-full 100
   :max-reachable-jvm-light 83
   :max-forbidden-browser 0
   :max-forbidden-node-light 0
   :max-forbidden-node-full 0
   :max-forbidden-jvm-light 0
   ;; W1: Residual v1 wire sniffers, v1-compat pre-scans & v1 wall-clock auth fallbacks
   :max-v1-sniffers 0
   ;; T1-T4: Test-tree ratchets & Anti-Gaming Coverage Floor (BIP-082 W2a)
   :max-test-files 150
   :max-test-sexprs 323384
   :max-test-prod-sexpr-ratio 1.03019
   :max-historical-test-files 0
   :max-test-slurp-calls 154
   :max-test-private-var-pokes 46
   :min-defspec-share 0.43653})

(def ^:const targets
  "BIP-060 §2 aspirational target trajectory across Waves 1-9.
   Tracked by `(distance-to-target-report metrics)` and enforced when
   `BITECHO_ENFORCE_ASPIRATIONAL=1` is set."
  {:max-namespaces 130
   :max-total-sexprs 220000
   :min-cljc-share 0.8500
   :max-ns-sexprs 6000
   :max-shell-total-sexprs 35000
   :max-shell-browser-sexprs 6000
   :max-shell-node-light-sexprs 6000
   :max-shell-jvm-light-sexprs 6000
   :max-shell-node-full-sexprs 6000
   :max-shell-jvm-full-sexprs 6000
   :max-legacy-effect-maps 0
   :max-effect-executors 4
   :max-crypto-atoms 0
   :max-shell-atoms 4
   :max-economy-atoms 0
   :max-volatiles 30
   :max-kernel-purity-violations 0
   :max-duplicate-defn-names 20
   :max-diag-update-ins 100
   :max-silent-diagnose-sinks 0
   :max-wrap-agent-event-missing-opts 0
   :max-reachable-browser 65
   :max-reachable-node-light 70
   :max-reachable-node-full 110
   :max-reachable-jvm-light 70
   :max-forbidden-browser 0
   :max-forbidden-node-light 0
   :max-forbidden-node-full 0
   :max-forbidden-jvm-light 0
   :max-v1-sniffers 0
   :max-test-files 120
   :max-test-prod-sexpr-ratio 0.5500
   :max-historical-test-files 0
   :max-test-slurp-calls 20
   :max-test-private-var-pokes 10
   :min-defspec-share 0.450})

(def parse-opts
  "Shared `edamame.core/parse-string-all` options preserving reader conditionals and literals."
  {:all true
   :read-cond :preserve
   :fn true
   :regex true
   :var true
   :quote true
   :syntax-quote true
   :auto-resolve (fn [alias] (symbol (str "alias." (name alias))))
   :readers (fn [tag]
              (if (= tag 'js)
                (fn [v] (if (instance? clojure.lang.IObj v) (vary-meta v assoc :edamame/js-literal true) v))
                identity))})

(def ^:private duplicate-defn-allowlist
  "Intentional polymorphic names excluded from P10 duplicate `defn`/`defn-` ceiling."
  #{"transition" "-main" "decode"})

(def ^:private shell-target-paths
  "Exact file ownership per target shell for P4."
  {:browser #{"src/bitecho/browser_main.cljs"
              "src/bitecho/shell/browser.cljc"}
   :node-light #{"src/bitecho/node_main.cljs"
                 "src/bitecho/shell/light_node_shared.cljc"}
   :jvm-light #{"src/bitecho/shell/light_node.clj"}
   :node-full #{"src/bitecho/full_node_main.cljs"
                "src/bitecho/shell/server_shared.cljc"}
   :jvm-full #{"src/bitecho/shell/http.clj"
               "src/bitecho/shell/infra.clj"
               "src/bitecho/shell/mesh.clj"}})

(def ^:private light-forbidden-nses
  "B2: Server/consensus/economy namespaces forbidden in `browser-main` and `node-main`."
  #{'bitecho.shell.server-shared
    'bitecho.core.server-router
    'bitecho.state-machine
    'bitecho.economy.cell-shadow
    'bitecho.economy.treasury
    'bitecho.rpc.service-gateway
    'bitecho.circles.vault
    'bitecho.bridge.htlc
    'bitecho.index.datalog})

(def ^:private full-node-forbidden-exact-nses
  "B2: Browser/light-only namespaces forbidden in `full-node-main` (plus `bitecho.light-node.*`)."
  #{'bitecho.shell.browser
    'bitecho.transport.mealy-rpc
    'bitecho.transport.plugin-rpc})

(def ^:private historical-test-file-re
  #"(?i)(?:wave|bip|p\d|d\d|s\d|gap|gate|window|hotfix|bug|followup|option_b|v\d)")

(defn load-wave-manifest
  "BIP-081 §4.1: Reads `test/bitecho/wave_manifest.edn` without `slurp`."
  []
  (let [f (io/file "test/bitecho/wave_manifest.edn")]
    (if (.exists f)
      (with-open [r (java.io.PushbackReader. (io/reader f))]
        (edn/read r))
      {:deleted-nses [] :deleted-defns [] :min-delta-total-sexprs 0})))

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
    "commit-active-cell-delta"
    ;; BIP-060 Wave 3A deletions: retired v1 agent wire sniffers & v1 wall-clock auth fallbacks
    "v1-agent-wire-frame?"
    "browser-v1-agent-wire-frame?"
    "decode-wire-dual"
    "should-fallback-poll-auth-v1?"
    "should-fallback-http-auth-v1?"
    "run-relay-poll-v2-with-v1-fallback!"
    "run-node-relay-with-v1-fallback!"
    "run-jvm-relay-with-v1-fallback!"
    "poll-signing-str"
    ;; BIP-060 Wave 3B deletions: retired BPR1: pr-str/edn peer-RPC framing
    "encode-peer-rpc-frame"
    "decode-peer-rpc-frame"})

;; =============================================================================
;; Pure AST Scanners (Single-Pass Edamame)
;; =============================================================================

(defn walk-ast
  "Pre-order traversal over an `edamame` AST form, recursing into `ReaderConditional`
   before `coll?`."
  [form f]
  (f form)
  (cond
    (reader-conditional? form)
    (walk-ast (:form form) f)

    (coll? form)
    (doseq [el form]
      (walk-ast el f))))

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

(defn collect-defn-names
  "Extracts top-level `defn`/`defn-` unqualified symbol names from `forms` (for P10)."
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
                     (#{'defn 'defn-} (first f))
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

(defn extract-ns-requires
  "Parses `[ns-sym #{required-ns-syms...}]` from top-level `forms`, supporting
   `:require`, `:require-macros`, `:use`, prefix lists, `#?(...)`, and `#?@(...)`."
  [forms]
  (when-let [ns-form (first (filter #(and (seq? %) (= 'ns (first %))) forms))]
    (let [deps (volatile! #{})]
      (letfn [(walk-rc [rc f]
                (doseq [b (take-nth 2 (rest (:form rc)))]
                  (if (and (:splicing? rc) (sequential? b))
                    (doseq [el b] (f el))
                    (f b))))
              (collect-spec [spec prefix]
                (cond
                  (reader-conditional? spec) (walk-rc spec #(collect-spec % prefix))
                  (symbol? spec) (vswap! deps conj (if prefix (symbol (str prefix "." (name spec))) spec))
                  (or (vector? spec) (seq? spec))
                  (let [head (first spec)]
                    (when (symbol? head)
                      (if (and (> (count spec) 1) (or (symbol? (second spec)) (vector? (second spec))))
                        (doseq [sub (rest spec)] (collect-spec sub head))
                        (vswap! deps conj (if prefix (symbol (str prefix "." (name head))) head)))))))
              (walk-clause [clause]
                (cond
                  (reader-conditional? clause) (walk-rc clause walk-clause)
                  (and (seq? clause) (#{:require :require-macros :use} (first clause)))
                  (doseq [spec (rest clause)] (collect-spec spec nil))))]
        (doseq [clause (nnext ns-form)] (walk-clause clause)))
      [(second ns-form) @deps])))

(defn reachable-namespaces
  "Deterministic pure BFS over `ns-graph` (`{ns-sym #{dep-syms}}`) starting at `root-ns`.
   Always reflexive (includes `root-ns`)."
  [ns-graph root-ns]
  (loop [q (conj clojure.lang.PersistentQueue/EMPTY root-ns)
         seen #{root-ns}]
    (if (empty? q)
      seen
      (let [cur (peek q)
            nxt (->> (get ns-graph cur)
                     (remove seen)
                     sort)]
        (recur (into (pop q) nxt)
               (into seen nxt))))))

(defn historical-test-file?
  "Pure classifier for T2: returns true when the basename of `path` matches
   historical wave/milestone/bug/gate naming conventions."
  [path]
  (let [fname (.getName (io/file (str path)))]
    (boolean (re-find historical-test-file-re fname))))

(defn- kernel-pure-file?
  [path]
  (or (str/starts-with? path "src/bitecho/core/")
      (str/starts-with? path "src/bitecho/hub/")
      (str/starts-with? path "src/bitecho/primitive/")
      (str/starts-with? path "src/bitecho/codec/")
      (str/starts-with? path "src/bitecho/sci/")
      (contains? #{"src/bitecho/kernel.cljc"
                   "src/bitecho/schema.cljc"}
                 path)))

(defn- shell-file?
  [path]
  (or (str/starts-with? path "src/bitecho/shell/")
      (contains? #{"src/bitecho/shell.cljc"
                   "src/bitecho/browser_main.cljs"
                   "src/bitecho/node_main.cljs"
                   "src/bitecho/full_node_main.cljs"}
                 path)))

(defn- full-node-forbidden-ns?
  [ns-sym]
  (or (contains? full-node-forbidden-exact-nses ns-sym)
      (str/starts-with? (name ns-sym) "bitecho.light-node.")))

(defn list-source-paths
  "Lists sorted `.clj`/`.cljc`/`.cljs` file paths under `roots`."
  [roots]
  (->> (for [root roots
             :let [dir (io/file root)]
             :when (.exists dir)
             ^java.io.File f (file-seq dir)
             :let [p (str/replace (.getPath f) "\\" "/")]
             :when (and (.isFile f)
                        (some #(str/ends-with? p %) [".clj" ".cljc" ".cljs"]))]
         p)
       sort
       vec))

(defn read-parsed-forms
  "Reads and parses all top-level forms from `path` using `parse-opts`."
  [path]
  (e/parse-string-all (slurp path) parse-opts))

(def ^:private v1-sniffer-defn-names
  "W1: Retired v1 wire sniffer & v1 wall-clock auth fallback definitions."
  #{"v1-agent-wire-frame?"
    "browser-v1-agent-wire-frame?"
    "decode-wire-dual"
    "should-fallback-poll-auth-v1?"
    "should-fallback-http-auth-v1?"
    "poll-signing-str"
    "run-relay-poll-v2-with-v1-fallback!"
    "run-node-relay-with-v1-fallback!"
    "run-jvm-relay-with-v1-fallback!"})

(def ^:private v1-auth-header-literals
  "W1: Retired v1 wall-clock HTTP auth header/domain string literals."
  #{"X-Bitecho-Blob-Ts"
    "x-bitecho-blob-ts"
    "X-Bitecho-Read-Ts"
    "x-bitecho-read-ts"
    "bitecho-http-blob-v1"})

(defn collect-v1-sniffers
  "Pure W1 AST scanner: returns a deterministic vector of `[path kind token]` hits for
   retired v1 wire sniffers, `default-v1-compat-decode-opts` references outside
   `src/bitecho/fressian.cljc`, and retired v1 wall-clock HTTP auth header literals."
  [path forms]
  (let [hits (volatile! [])
        check-v1-compat? (not= path "src/bitecho/fressian.cljc")]
    (doseq [form forms]
      (walk-ast
       form
       (fn [x]
         (cond
           (and (seq? x) (#{'defn 'defn-} (first x)) (symbol? (second x)) (v1-sniffer-defn-names (name (second x))))
           (vswap! hits conj [path :v1-sniffer-defn (name (second x))])
           (and check-v1-compat? (symbol? x) (= "default-v1-compat-decode-opts" (name x)))
           (vswap! hits conj [path :v1-compat-opts x])
           (and (string? x) (v1-auth-header-literals x))
           (vswap! hits conj [path :v1-wallclock-header x])))))
    @hits))

(defn- analyze-prod-ast
  "Single-pass AST analyzer extracting P5, P6, P7, P8, P9, P11, and W1 counts from `forms`."
  [path forms]
  (let [src-bitecho? (str/starts-with? path "src/bitecho/")
        kernel? (kernel-pure-file? path)
        hub-wrap-check? (contains? #{"src/bitecho/hub/economy.cljc"
                                     "src/bitecho/hub/sync.cljc"
                                     "src/bitecho/hub/session.cljc"}
                                   path)
        legacy-effects (volatile! 0)
        executors (volatile! [])
        atoms (volatile! 0)
        volatiles (volatile! 0)
        purity-hits (volatile! [])
        diag-update-ins (volatile! 0)
        silent-sinks (volatile! [])
        wrap-missing-opts (volatile! [])
        v1-sniffers (if src-bitecho? (collect-v1-sniffers path forms) [])]
    (when src-bitecho?
      (doseq [form forms]
        (walk-ast
         form
         (fn [x]
           ;; P5: {:effect :...} map literals (excluding schema field-type specs like `:opt {:effect :map}`)
           (when (and (map? x)
                      (contains? x :effect)
                      (keyword? (get x :effect))
                      (not (and (= path "src/bitecho/schema.cljc")
                                (= :map (get x :effect)))))
             (vswap! legacy-effects inc))
           ;; P11: silent (:diagnose|:on-diagnose!) (constantly nil) in map literals
           (when (map? x)
             (doseq [k [:diagnose :on-diagnose!]]
               (when (and (contains? x k) (= '(constantly nil) (get x k)))
                 (vswap! silent-sinks conj [path k]))))
           ;; Sequence / call-site checks
           (when (seq? x)
             (let [hd (first x)]
               ;; P6: (defn-? (execute|dispatch)[-\w]*-effects! ...)
               (when (and (#{'defn 'defn-} hd)
                          (symbol? (second x))
                          (re-matches #"(?:execute|dispatch)[a-zA-Z0-9_-]*-effects!"
                                      (name (second x))))
                 (vswap! executors conj [path (second x)]))
               ;; P7: (atom ...)
               (when (= 'atom hd)
                 (vswap! atoms inc))
               ;; P8: (volatile! ...)
               (when (= 'volatile! hd)
                 (vswap! volatiles inc))
               ;; P11: (update-in ... [:diagnostics ...] ...)
               (when (and (= 'update-in hd)
                          (some #(and (vector? %) (some #{:diagnostics} %)) (rest x)))
                 (vswap! diag-update-ins inc))
               ;; P11: silent (:diagnose|:on-diagnose!) (constantly nil) in keyword-arg calls
               (when (> (count x) 2)
                 (doseq [[a b] (partition 2 1 x)]
                   (when (and (#{:diagnose :on-diagnose!} a)
                              (= '(constantly nil) b))
                     (vswap! silent-sinks conj [path a]))))
               ;; P11: N8 hub common/wrap-agent-event omitting opts (< 5 args)
               (when (and hub-wrap-check?
                          (= 'common/wrap-agent-event hd)
                          (< (count (rest x)) 5))
                 (vswap! wrap-missing-opts conj [path (pr-str x)]))))
           ;; P9: Kernel Sans-IO purity violations
           (when (and kernel? (symbol? x)
                      (or (= x 'System/currentTimeMillis)
                          (= x 'js/Date.now)
                          (= x 'js/require)
                          (and (= "random-bytes" (name x))
                               (= "crypto" (namespace x)))))
             (vswap! purity-hits conj [path x]))
           (when (and kernel?
                      (seq? x)
                      (= '.now (first x))
                      (= 'js/Date (second x)))
             (vswap! purity-hits conj [path '(.now js/Date)]))))))
    {:legacy-effect-maps @legacy-effects
     :effect-executors @executors
     :atom-count @atoms
     :volatile-count @volatiles
     :kernel-purity-violations @purity-hits
     :diag-update-ins @diag-update-ins
     :silent-diagnose-sinks @silent-sinks
     :wrap-agent-event-missing-opts @wrap-missing-opts
     :v1-sniffers v1-sniffers}))

(defn scan-prod-files
  "Parses all production `.clj`, `.cljc`, and `.cljs` files under `src/` and `services/`
   using `edamame.core` and returns a `:path`-sorted vector of AST metric maps."
  ([] (scan-prod-files ["src" "services"]))
  ([roots]
   (let [paths (list-source-paths roots)]
     (->> paths
          (pmap (fn [p]
                  (let [forms (read-parsed-forms p)
                        sexprs (reduce + 0 (map count-compound forms))
                        kw-form-counts (collect-keyword-form-counts forms)
                        defined (collect-defined-names forms)
                        defns (collect-defn-names forms)
                        ns-req (extract-ns-requires forms)
                        ast (analyze-prod-ast p forms)]
                    (merge
                     {:path p
                      :cljc? (str/ends-with? p ".cljc")
                      :ns? (boolean (some #(and (seq? %) (= 'ns (first %))) forms))
                      :ns-sym (first ns-req)
                      :requires (or (second ns-req) #{})
                      :sexprs sexprs
                      :kw-form-counts kw-form-counts
                      :defined defined
                      :defns defns}
                     ast))))
          vec))))

(defn scan-test-files
  "Parses all test `.clj`, `.cljc`, and `.cljs` files under `test/` using `edamame.core`
   and returns a `:path`-sorted vector of test AST metric maps (T1–T4)."
  ([] (scan-test-files ["test"]))
  ([roots]
   (let [paths (list-source-paths roots)]
     (->> paths
          (pmap (fn [p]
                  (let [forms (read-parsed-forms p)
                        sexprs (reduce + 0 (map count-compound forms))
                        slurps (volatile! 0)
                        var-pokes (volatile! 0)
                        deftests (volatile! 0)
                        defspecs (volatile! 0)
                        kws (volatile! #{})]
                    (doseq [form forms]
                      (vswap! kws into (collect-keywords form))
                      (walk-ast
                       form
                       (fn [x]
                         (when (seq? x)
                           (let [hd (first x)]
                             (when (and (symbol? hd) (= "slurp" (name hd)))
                               (vswap! slurps inc))
                             (when (and (= 'var hd)
                                        (symbol? (second x))
                                        (some? (namespace (second x))))
                               (vswap! var-pokes inc))
                             (when (and (symbol? hd) (= "deftest" (name hd)))
                               (vswap! deftests inc))
                             (when (and (symbol? hd) (= "defspec" (name hd)))
                               (vswap! defspecs inc)))))))
                    {:path p
                     :sexprs sexprs
                     :historical? (historical-test-file? p)
                     :slurp-calls @slurps
                     :private-var-pokes @var-pokes
                     :deftest-count @deftests
                     :defspec-count @defspecs
                     :keywords @kws})))
          vec))))

(defn compute-ratchet-metrics
  "Computes the full BIP-060 Ratchet v2 snapshot (P1–P12, B1–B2, T1–T4)."
  ([] (compute-ratchet-metrics (scan-prod-files) (scan-test-files)))
  ([files] (compute-ratchet-metrics files (scan-test-files)))
  ([files test-files]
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
         all-defined (reduce into #{} (map :defined files))
         ;; P4: Per-target shell s-exprs
         shell-total-e (reduce + 0 (map :sexprs (filter #(shell-file? (:path %)) files)))
         shell-by-target (into {}
                               (for [[target paths] shell-target-paths]
                                 [target (reduce + 0 (map :sexprs (filter #(contains? paths (:path %)) files)))]))
         shell-other-e (- shell-total-e (reduce + 0 (vals shell-by-target)))
         ;; P5-P8
         sum-f (fn [k] (reduce + 0 (map k files)))
         sum-t (fn [k] (reduce + 0 (map k test-files)))
         legacy-effect-maps (sum-f :legacy-effect-maps)
         effect-executors (vec (mapcat :effect-executors files))
         total-atoms (sum-f :atom-count)
         crypto-atoms (reduce + 0 (map :atom-count
                                       (filter #(#{"src/bitecho/crypto.cljc" "src/bitecho/crypto/sealed.cljc"} (:path %)) files)))
         shell-atoms (- total-atoms crypto-atoms)
         economy-atoms (reduce + 0 (map :atom-count (filter #(str/starts-with? (:path %) "src/bitecho/economy/") files)))
         volatile-count (sum-f :volatile-count)
         ;; P9-P11
         kernel-purity-violations (vec (mapcat :kernel-purity-violations files))
         defn-file-map (reduce (fn [acc {:keys [path defns]}]
                                 (reduce (fn [m n] (update m n (fnil conj #{}) path)) acc defns))
                               {}
                               files)
         dup-defn-raw-ge3 (->> defn-file-map (filter #(>= (count (val %)) 3)) (map key) sort vec)
         dup-defn-filtered-ge3 (vec (remove duplicate-defn-allowlist dup-defn-raw-ge3))
         diag-update-ins (sum-f :diag-update-ins)
         silent-diagnose-sinks (vec (mapcat :silent-diagnose-sinks files))
         wrap-missing-opts (vec (mapcat :wrap-agent-event-missing-opts files))
         v1-sniffers (vec (mapcat :v1-sniffers files))
         ;; B1 & B2: Static BFS :require graph over src/
         src-ns-files (filter #(and (str/starts-with? (:path %) "src/") (:ns-sym %)) files)
         known-nses (set (map :ns-sym src-ns-files))
         ns-graph (into {} (map (fn [{:keys [ns-sym requires]}] [ns-sym (set (filter known-nses requires))])) src-ns-files)
         reach-browser (reachable-namespaces ns-graph 'bitecho.browser-main)
         reach-node-light (reachable-namespaces ns-graph 'bitecho.node-main)
         reach-node-full (reachable-namespaces ns-graph 'bitecho.full-node-main)
         reach-jvm-light (reachable-namespaces ns-graph 'bitecho.shell.light-node)
         ;; T1-T4: Test-tree metrics
         test-sexprs (sum-t :sexprs)
         deftest-count (sum-t :deftest-count)
         defspec-count (sum-t :defspec-count)
         all-test-kws (reduce into #{} (map :keywords test-files))]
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
      :resurrected-dead-defs (let [m-defs (set (:deleted-defns (load-wave-manifest)))]
                               (vec (sort (filter all-defined (into deleted-zero-caller-defs m-defs)))))
      :resurrected-dead-nses (let [m-nses (set (:deleted-nses (load-wave-manifest)))]
                               (vec (sort (filter known-nses m-nses))))
      :ns-graph ns-graph
      :src-ns-files (mapv #(select-keys % [:path :ns-sym :sexprs]) src-ns-files)
      :shell-total-sexprs shell-total-e
      :non-shell-sexprs (- total-e shell-total-e)
      :shell-by-target shell-by-target
      :shell-other-sexprs shell-other-e
      :legacy-effect-maps legacy-effect-maps
      :effect-executor-count (count effect-executors)
      :effect-executors effect-executors
      :total-atoms total-atoms
      :crypto-atoms crypto-atoms
      :shell-atoms shell-atoms
      :economy-atoms economy-atoms
      :volatile-count volatile-count
      :kernel-purity-violation-count (count kernel-purity-violations)
      :kernel-purity-violations kernel-purity-violations
      :duplicate-defn-raw-count (count dup-defn-raw-ge3)
      :duplicate-defn-count (count dup-defn-filtered-ge3)
      :diag-update-ins diag-update-ins
      :silent-diagnose-sinks silent-diagnose-sinks
      :wrap-agent-event-missing-opts wrap-missing-opts
      :v1-sniffer-count (count v1-sniffers)
      :v1-sniffers v1-sniffers
      :reachable-ns-counts {:browser (count reach-browser) :node-light (count reach-node-light)
                            :node-full (count reach-node-full) :jvm-light (count reach-jvm-light)}
      :forbidden-ns-hits {:browser (vec (sort (filter light-forbidden-nses reach-browser)))
                          :node-light (vec (sort (filter light-forbidden-nses reach-node-light)))
                          :node-full (vec (sort (filter full-node-forbidden-ns? reach-node-full)))
                          :jvm-light (vec (sort (filter light-forbidden-nses reach-jvm-light)))}
      :test-file-count (count test-files)
      :test-sexprs test-sexprs
      :test-prod-sexpr-ratio (/ (double test-sexprs) (max 1 total-e))
      :historical-test-files (count (filter :historical? test-files))
      :test-slurp-calls (sum-t :slurp-calls)
      :test-private-var-pokes (sum-t :private-var-pokes)
      :deftest-count deftest-count
      :defspec-count defspec-count
      :defspec-share (/ (double defspec-count) (max 1 (+ deftest-count defspec-count)))
      :untested-capabilities (vec (sort (remove all-test-kws cap-keys)))})))

(defn distance-to-target-report
  "Pure helper comparing measured Ratchet v2 `metrics` against `ratchets` ceilings and
   BIP-060 §2 `targets` trajectory. Returns a structured report with per-metric deltas."
  [metrics]
  (let [sbt (:shell-by-target metrics)
        rnc (:reachable-ns-counts metrics)
        fnh (:forbidden-ns-hits metrics)
        specs
        [:total-sexprs :<= (:total-sexprs metrics) :max-total-sexprs
         :ns-count :<= (:ns-count metrics) :max-namespaces
         :max-ns-sexprs :<= (get-in metrics [:heaviest :sexprs] 0) :max-ns-sexprs
         :cljc-share :>= (:cljc-share metrics) :min-cljc-share
         :shell-total-sexprs :<= (:shell-total-sexprs metrics) :max-shell-total-sexprs
         :shell-browser-sexprs :<= (:browser sbt) :max-shell-browser-sexprs
         :shell-node-light-sexprs :<= (:node-light sbt) :max-shell-node-light-sexprs
         :shell-jvm-light-sexprs :<= (:jvm-light sbt) :max-shell-jvm-light-sexprs
         :shell-node-full-sexprs :<= (:node-full sbt) :max-shell-node-full-sexprs
         :shell-jvm-full-sexprs :<= (:jvm-full sbt) :max-shell-jvm-full-sexprs
         :legacy-effect-maps :<= (:legacy-effect-maps metrics) :max-legacy-effect-maps
         :effect-executor-count :<= (:effect-executor-count metrics) :max-effect-executors
         :shell-atoms :<= (:shell-atoms metrics) :max-shell-atoms
         :economy-atoms :<= (:economy-atoms metrics) :max-economy-atoms
         :volatile-count :<= (:volatile-count metrics) :max-volatiles
         :kernel-purity-violations :<= (:kernel-purity-violation-count metrics) :max-kernel-purity-violations
         :duplicate-defn-count :<= (:duplicate-defn-count metrics) :max-duplicate-defn-names
         :diag-update-ins :<= (:diag-update-ins metrics) :max-diag-update-ins
         :reachable-browser :<= (:browser rnc) :max-reachable-browser
         :reachable-node-light :<= (:node-light rnc) :max-reachable-node-light
         :reachable-node-full :<= (:node-full rnc) :max-reachable-node-full
         :reachable-jvm-light :<= (:jvm-light rnc) :max-reachable-jvm-light
         :forbidden-browser :<= (count (:browser fnh)) :max-forbidden-browser
         :forbidden-node-light :<= (count (:node-light fnh)) :max-forbidden-node-light
         :forbidden-node-full :<= (count (:node-full fnh)) :max-forbidden-node-full
         :forbidden-jvm-light :<= (count (:jvm-light fnh)) :max-forbidden-jvm-light
         :v1-sniffer-count :<= (:v1-sniffer-count metrics) :max-v1-sniffers
         :test-file-count :<= (:test-file-count metrics) :max-test-files
         :test-prod-sexpr-ratio :<= (:test-prod-sexpr-ratio metrics) :max-test-prod-sexpr-ratio
         :historical-test-files :<= (:historical-test-files metrics) :max-historical-test-files
         :test-slurp-calls :<= (:test-slurp-calls metrics) :max-test-slurp-calls
         :test-private-var-pokes :<= (:test-private-var-pokes metrics) :max-test-private-var-pokes
         :defspec-share :>= (:defspec-share metrics) :min-defspec-share]
        rows (mapv (fn [[k dir cur ck]]
                     (let [ceil (get ratchets ck)
                           tgt (get targets ck)
                           at-target? (if (= dir :<=) (<= cur tgt) (>= cur tgt))]
                       {:metric k :direction dir :current cur :ceiling ceil :target tgt
                        :delta (if (= dir :<=) (- cur tgt) (- tgt cur)) :at-target? at-target?}))
                   (partition 4 specs))]
    {:total-metrics (count rows)
     :at-target-count (count (filter :at-target? rows))
     :remaining-count (count (remove :at-target? rows))
     :gaps rows}))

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

(def ^:private gen-ns-node
  (gen/elements '[bitecho.a bitecho.b bitecho.c bitecho.d bitecho.e bitecho.f]))

(def ^:private gen-ns-graph
  (gen/map gen-ns-node (gen/set gen-ns-node {:max-elements 4})))

(defspec ^{:fast true
           :doc "BIP-060 B1/B2: reachable-namespaces BFS is deterministic, reflexive, and transitive on arbitrary DAG/cyclic graphs."}
  prop-reachable-namespaces-bfs-invariants 50
  (prop/for-all [g gen-ns-graph
                 root gen-ns-node]
                (let [r1 (reachable-namespaces g root)
                      r2 (reachable-namespaces g root)
                      direct (get g root #{})]
                  (and (= r1 r2)
                       (contains? r1 root)
                       (every? #(contains? r1 %) direct)
                       (every? (fn [b]
                                 (every? #(contains? r1 %)
                                         (reachable-namespaces g b)))
                               r1)))))

(defspec ^{:fast true
           :doc "BIP-060 T2: historical-test-file? is deterministic and separates wave/bip/d\\d/gate files from canonical domain suites."}
  prop-historical-test-file-classifier-invariants 50
  (prop/for-all [hist-prefix (gen/elements ["wave12a" "bip059" "p1_2b" "d45" "s2" "gap_check"
                                            "gate_a" "window2" "hotfix" "bug_relay" "followup"
                                            "option_b" "v02322"])
                 canonical-name (gen/elements ["crypto_test.cljc" "kernel_test.cljc"
                                               "schema_test.cljc" "state_machine_test.cljc"
                                               "escrow_test.cljc" "treasury_test.cljc"
                                               "relay_test.cljc" "storage_test.cljc"])
                 dir (gen/elements ["test/bitecho/" "test/bitecho/core/" "test/bitecho/economy/"])]
                (let [hist-path (str dir hist-prefix "_scenario_test.clj")
                      canon-path (str dir canonical-name)]
                  (and (= (historical-test-file? hist-path) (historical-test-file? hist-path))
                       (true? (historical-test-file? hist-path))
                       (false? (historical-test-file? canon-path))))))

(defspec ^{:fast true
           :doc "BIP-060 W1: collect-v1-sniffers is deterministic, formatting-invariant, and detects retired v1 sniffers/headers/v1-compat opts."}
  prop-collect-v1-sniffers-deterministic-invariants 40
  (prop/for-all [sniffer-name (gen/elements v1-sniffer-defn-names)
                 hdr-literal (gen/elements v1-auth-header-literals)
                 ws gen-ws]
                (let [dirty (str "(defn " sniffer-name " [x] x)\n(def h " (pr-str hdr-literal) ")\n(def o fressian/default-v1-compat-decode-opts)")
                      scan #(collect-v1-sniffers %1 (e/parse-string-all %2 parse-opts))
                      h1 (scan "src/bitecho/s.cljc" dirty)]
                  (and (= h1 (scan "src/bitecho/s.cljc" (str ws dirty ws ";; c\n")))
                       (= 3 (count h1))
                       (empty? (scan "src/bitecho/s.cljc" "(defn ok [x] {:v 2})"))
                       (empty? (scan "src/bitecho/fressian.cljc" "(def o default-v1-compat-decode-opts)"))))))

(defspec ^{:fast true :doc "BIP-060 T4: :cap/invoke verb preserves state and emits canonical :fx/emit :cap/invoked effect."}
  prop-cap-invoke-verb-telemetry-invariant 30
  (prop/for-all [cap-id (gen/not-empty gen/string-alphanumeric)
                 target (gen/not-empty gen/string-alphanumeric)]
                (let [st {:durable {:epoch 1} :ephemeral {}}
                      [next-st [fx0 :as fx]] (kernel/apply-verb st {:op :cap/invoke :cap-id cap-id :target target})]
                  (= [st 1 :fx/emit :event {:type :cap/invoked :cap-id cap-id :target target}]
                     [next-st (count fx) (:fx/type fx0) (:op fx0) (select-keys (:event fx0) [:type :cap-id :target])]))))

(defspec ^{:fast true
           :doc "BIP-069 B2: jvm-light forbidden-ns gate detects any transitive forbidden server/economy/consensus require from bitecho.shell.light-node."}
  prop-jvm-light-forbidden-ns-gate-detects-server-deps 40
  (prop/for-all [forbid-ns (gen/elements light-forbidden-nses)
                 hop-ns (gen/elements '[bitecho.shell.helper-a bitecho.shell.helper-b bitecho.core.helper-c])]
                (let [clean-graph {'bitecho.shell.light-node #{hop-ns}
                                   hop-ns #{'bitecho.crypto}}
                      dirty-graph {'bitecho.shell.light-node #{hop-ns}
                                   hop-ns #{forbid-ns}}
                      clean-hits (filter light-forbidden-nses (reachable-namespaces clean-graph 'bitecho.shell.light-node))
                      dirty-hits (filter light-forbidden-nses (reachable-namespaces dirty-graph 'bitecho.shell.light-node))]
                  (and (empty? clean-hits)
                       (= [forbid-ns] (vec dirty-hits))))))

;; =============================================================================
;; CI Gate Tests (BIP-060 Ratchet v2)
;; =============================================================================

(deftest ^:fast homoiconic-compression-ratchet-test
  (let [m (compute-ratchet-metrics)
        rows (:gaps (distance-to-target-report m))]
    (testing "P1-P11, B1-B2, W1, T1-T4: Ratchet v2 ceilings & floors"
      (doseq [{:keys [metric direction current ceiling]} rows]
        (is (if (= direction :<=) (<= current ceiling) (>= current ceiling))
            (str metric " (" current ") violated ceiling (" ceiling ")")))
      (doseq [[k dir cur ck] [[:capability-count :>= (:capability-count m) :min-live-capabilities]
                              [:sexprs-per-cap :<= (:sexprs-per-cap m) :max-sexprs-per-cap]
                              [:non-shell-sexprs :<= (:non-shell-sexprs m) :max-non-shell-sexprs]
                              [:total-atoms :<= (:total-atoms m) :max-total-atoms]
                              [:crypto-atoms :<= (:crypto-atoms m) :max-crypto-atoms]
                              [:silent-diagnose-sinks :<= (count (:silent-diagnose-sinks m)) :max-silent-diagnose-sinks]
                              [:wrap-agent-event-missing-opts :<= (count (:wrap-agent-event-missing-opts m)) :max-wrap-agent-event-missing-opts]
                              [:test-sexprs :<= (:test-sexprs m) :max-test-sexprs]]
              :let [ceil (get ratchets ck)]]
        (is (if (= dir :<=) (<= cur ceil) (>= cur ceil))
            (str k " (" cur ") violated " ck " (" ceil ")")))
      (is (true? (shell-file? "src/bitecho/shell/driver.cljc"))
          "src/bitecho/shell/driver.cljc MUST be counted inside shell-file?")
      (is (empty? (:under-referenced-capabilities m)) (pr-str (:under-referenced-capabilities m)))
      (is (empty? (:resurrected-dead-defs m)) (pr-str (:resurrected-dead-defs m)))
      (is (empty? (:resurrected-dead-nses m)) (pr-str (:resurrected-dead-nses m)))
      (is (empty? (:untested-capabilities m)) (pr-str (:untested-capabilities m))))))

(deftest ^:aspirational homoiconic-compression-aspirational-target-report-test
  (testing "BIP-060 aspirational distance-to-target report (enforced only when BITECHO_ENFORCE_ASPIRATIONAL=1)"
    (let [m (compute-ratchet-metrics)
          report (distance-to-target-report m)]
      (println "BIP-060 RATCHET-V2 SNAPSHOT:"
               (pr-str (select-keys m [:total-sexprs :ns-count :cljc-share :shell-total-sexprs
                                       :shell-by-target :shell-other-sexprs :legacy-effect-maps
                                       :effect-executor-count :total-atoms :crypto-atoms :shell-atoms
                                       :economy-atoms :volatile-count :kernel-purity-violation-count
                                       :duplicate-defn-count :duplicate-defn-raw-count :diag-update-ins
                                       :reachable-ns-counts :test-file-count :test-sexprs
                                       :test-prod-sexpr-ratio :historical-test-files :test-slurp-calls
                                       :test-private-var-pokes :deftest-count :defspec-count :defspec-share])))
      (println "BIP-060 ASPIRATIONAL GAP SUMMARY:"
               (pr-str (select-keys report [:total-metrics :at-target-count :remaining-count])))
      (is (map? report))
      (is (pos? (:total-metrics report)))
      (when (= "1" (System/getenv "BITECHO_ENFORCE_ASPIRATIONAL"))
        (is (empty? (remove :at-target? (:gaps report)))
            (str "Aspirational BIP-060 targets not yet met: "
                 (pr-str (vec (remove :at-target? (:gaps report))))))))))
