(ns bitecho.transport.plugin-rpc
  "BIP-056 Wave 1: Pure Sans-IO Pluggable Live-Loaded SCI Sandbox RPC Policy,
   Safe Reader, Static Acyclic AST Validator, Synchronous Pure-Eval Metering
   Primitives, Dual-Key Capability/DAC Authorization, and Single-Authority
   Generation-Tagged Plugin Registry Reducer.

   Hard Invariants (Rules 1-6):
   - Zero top-level atoms, zero I/O, zero wall-clock reads (`now-ms` injected),
     zero static `sci.core` or `bitecho.economy.puzzle` requires
     (`FEAT-BROWSER-BUNDLE-SCI-SPLIT` safe).
   - Operator-only installation; default-deny boot (`0` plugins).
   - Dual-CID (`manifest` + `:source-cid`) and authority verification fail-closed.
   - Explicit minimal `clojure.core` allowlist + strictly acyclic top-level `defn`
     call graph; `mapv`/`filterv`/`reduce` accept ONLY top-level acyclic `defn`
     or allowlisted pure primitive symbols (zero anonymous `fn` / higher-order values).
   - Synchronous `step!`, `depth!`, `alloc!`, and `deadline!` metering; strictly
     realized vectors for `concat`/`keys`/`vals`; literal-substring-only `split`.
   - Scoped idempotency ring buffer keyed by `[sender service-id op req-id]` with
     `:payload-sha256` verification (`:plugin-idempotency-payload-mismatch`)."
  (:require [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.registry :as rpc-reg]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.set :as set]
            [clojure.string :as str]
            [edamame.core :as edamame]))

;; =============================================================================
;; 1. Canonical Constants, Closed Capability Enum & Hard Caps
;; =============================================================================

(def plugin-manifest-schema
  "Canonical schema identifier for BIP-056 plugin manifests."
  "bitecho.rpc.plugin/v1")

(def supported-capabilities
  "Closed v1 capability enum (4 safe capabilities; subprocess & devops-admin excluded)."
  #{:cap/none :cap/snapshot-ro :cap/artifact-ro :cap/kv-scoped})

(def reserved-service-ids
  "Service IDs reserved by built-in or system namespaces."
  #{"plugin" "mealy" "devops" "sci" "sci-eval" "statusz" "peer-diag"
    "system" "admin" "core" "describe"})

(def ^:private service-id-pattern
  #"^[a-z][a-z0-9-]{1,31}$")

(def ^:private op-name-pattern
  #"^[a-z][a-z0-9-]{0,31}$")

(def ^:const ^{:doc "Max UTF-8 bytes of plugin source."} max-source-bytes 65536)
(def ^:const ^{:doc "Max UTF-8 bytes of plugin manifest."} max-manifest-bytes 65536)
(def ^:const ^{:doc "Max AST node count in plugin source."} max-ast-nodes 2048)
(def ^:const ^{:doc "Max UTF-8 bytes of an invocation payload."} max-payload-bytes 32768)
(def ^:const ^{:doc "Hard ceiling on serialized plugin output bytes."} max-output-bytes-cap 65536)
(def ^:const ^{:doc "Default ceiling on serialized plugin output bytes."} default-output-bytes 65536)
(def ^:const ^{:doc "Hard ceiling on per-plugin ephemeral KV state bytes."} max-state-bytes-cap 262144)
(def ^:const ^{:doc "Default ceiling on per-plugin ephemeral KV state bytes."} default-state-bytes 262144)
(def ^:const ^{:doc "Hard ceiling on cumulative allocation bytes per invocation."} max-alloc-bytes-cap 1048576)
(def ^:const ^{:doc "Default ceiling on cumulative allocation bytes per invocation."} default-alloc-bytes 524288)
(def ^:const ^{:doc "Hard ceiling on synchronous plugin call depth."} max-call-depth-cap 32)
(def ^:const ^{:doc "Default ceiling on synchronous plugin call depth."} default-call-depth 32)
(def ^:const ^{:doc "Hard ceiling on synchronous evaluation steps per invocation."} max-steps-cap 100000)
(def ^:const ^{:doc "Default ceiling on synchronous evaluation steps per invocation."} default-steps 20000)
(def ^:const ^{:doc "Hard ceiling on wall-clock evaluation ms per invocation."} max-eval-ms-cap 5000)
(def ^:const ^{:doc "Default ceiling on wall-clock evaluation ms per invocation."} default-eval-ms 1500)
(def ^:const ^{:doc "Max queued pending invocations per plugin service."} max-service-queue 8)
(def ^:const ^{:doc "Max entries in per-service scoped idempotency ring buffer."} max-applied-req-ids 256)
(def ^:const ^{:doc "Max bytes for `:cap/artifact-ro` fetch (single-chunk MTU)."} max-artifact-ro-bytes 196608)
(def ^:const ^{:doc "Max timeout ms for `:cap/artifact-ro` fetch."} max-artifact-ro-timeout-ms 2000)

(def ^:private special-forms
  #{'defn 'if 'when 'cond 'case 'and 'or 'not 'let 'do})

(def higher-order-collection-ops
  "Collection ops permitted ONLY with a top-level acyclic `defn` symbol or an
   allowlisted core primitive symbol in fn-argument position (`Axiom L1`)."
  #{'mapv 'filterv 'reduce})

(def allowed-core-symbols
  "Explicit minimal `clojure.core` + `clojure.string` allowlist (never a `:deny` list).
   Excludes `fn`/`fn*`, `apply`, `comp`, `partial`, `memoize`, `delay`, `bigint`,
   `bigdec`, `re-*`, `loop`/`recur`/`while`, `eval`, `atom`, `js/*`, `java/*`."
  (set/union
   special-forms
   higher-order-collection-ops
   #{'+ '- '* '/ 'quot 'rem 'mod 'inc 'dec 'min 'max 'abs
     '= 'not= '< '<= '> '>=
     'nil? 'some? 'boolean? 'number? 'string? 'keyword? 'map? 'vector? 'set?
     'get 'get-in 'assoc 'assoc-in 'dissoc 'update 'merge 'keys 'vals
     'count 'empty? 'contains? 'conj 'vec 'into 'concat 'subvec
     'first 'rest 'second 'nth 'str 'subs
     'lower-case 'upper-case 'trim 'starts-with? 'ends-with? 'includes? 'split
     'clojure.string/lower-case 'clojure.string/upper-case 'clojure.string/trim
     'clojure.string/starts-with? 'clojure.string/ends-with?
     'clojure.string/includes? 'clojure.string/split}))

(def ^:private pii-snapshot-keys
  #{"ip" "lan-ip" "lan_ip" "host" "hostname" "remote-addr" "remote_addr"
    "socket-addr" "socket_addr" "endpoint" "endpoints" "candidates"})

;; =============================================================================
;; 2. Byte / Hash / Bounds Helpers
;; =============================================================================

(defn- utf8-bytes
  [s]
  (fressian/utf8->bytes (str (or s ""))))

(defn- utf8-byte-len
  [s]
  (fressian/count-bytes (utf8-bytes s)))

(defn- valid-cid64?
  [s]
  (boolean (and (string? s) (re-matches #"^[0-9a-fA-F]{64}$" s))))

(defn- norm-cid64
  [s]
  (when (valid-cid64? s)
    (str/lower-case s)))

(defn- norm-pk
  [pk]
  (peer-rpc/normalize-pubkey pk))

(defn- fail-diag
  [reason detail]
  (let [diag (merge {:effect :diagnose :type :diagnose :reason reason} detail)]
    {:ok? false :error reason :detail detail :diagnose diag}))

(def ^:private plugin-bound-specs
  [[:max-eval-ms 50 max-eval-ms-cap default-eval-ms]
   [:max-steps 10 max-steps-cap default-steps]
   [:max-call-depth 1 max-call-depth-cap default-call-depth]
   [:max-alloc-bytes 1024 max-alloc-bytes-cap default-alloc-bytes]
   [:max-output-bytes 256 max-output-bytes-cap default-output-bytes]
   [:max-state-bytes 256 max-state-bytes-cap default-state-bytes]])

(defn clamp-plugin-bounds
  "Clamps plugin execution bounds strictly within BIP-056 hard ceilings."
  [bounds]
  (let [b (if (map? bounds) bounds {})]
    (into {} (map (fn [[k lo hi d]] [k (peer-rpc/clamp-long (get b k) lo hi d)])) plugin-bound-specs)))

(defn- intersect-bounds
  [op-bounds author-bounds]
  (merge-with min (clamp-plugin-bounds op-bounds) (clamp-plugin-bounds author-bounds)))

;; =============================================================================
;; 3. Safe Reader (`edamame`) & Static Acyclic AST Validator
;; =============================================================================

(defn safe-read-forms
  "Reads EDN/Clojure forms using `edamame` with `#=` read-eval, `\"...\"` regex
   literals, `#(...)` reader macros, and untrusted tagged literals disabled."
  ([source-str]
   (safe-read-forms source-str max-source-bytes))
  ([source-str max-bytes]
   (cond
     (or (not (string? source-str)) (str/blank? source-str))
     (fail-diag :plugin-empty-source {})

     (> (utf8-byte-len source-str) max-bytes)
     (fail-diag :plugin-source-too-large {:max-bytes max-bytes})

     :else
     (try
       (let [forms (edamame/parse-string-all
                    source-str
                    {:read-eval false
                     :regex false
                     :fn false
                     :readers {}
                     :all false})]
         {:ok? true :forms (vec forms)})
       (catch #?(:clj Throwable :cljs :default) e
         (fail-diag :plugin-reader-rejected
                    {:message (peer-rpc/sanitize-error-detail
                               #?(:clj (.getMessage e) :cljs (.-message e)))}))))))

(def ^:private reserved-binding-symbols
  "Symbols that MUST NOT be shadowed by `defn` names or local `defn`/`let` bindings (`Lumen L1` / `Axiom L1`)."
  (set/union special-forms higher-order-collection-ops allowed-core-symbols #{'& '__enter__ '__exit__}))

(defn- valid-binding-sym?
  [s]
  (and (symbol? s)
       (nil? (namespace s))
       (not (contains? reserved-binding-symbols s))))

(defn- validate-binding-pattern
  "Validates a `defn` parameter or `let` LHS destructuring pattern (`Lumen M1`, `L1`).
   Permits plain non-reserved symbols, vectors of valid patterns, or maps containing ONLY
   `:keys` (vector of plain non-reserved symbols) and optional `:as` (plain non-reserved symbol).
   Explicitly forbids `:or` default expressions and shadowing `special-forms`/`higher-order-collection-ops`."
  [pat]
  (cond
    (valid-binding-sym? pat)
    {:ok? true :syms #{pat}}

    (vector? pat)
    (reduce
     (fn [acc elem]
       (if-not (:ok? acc)
         (reduced acc)
         (let [r (validate-binding-pattern elem)]
           (if-not (:ok? r)
             (reduced r)
             {:ok? true :syms (into (:syms acc) (:syms r))}))))
     {:ok? true :syms #{}}
     pat)

    (map? pat)
    (reduce-kv
     (fn [acc k v]
       (if-not (:ok? acc)
         (reduced acc)
         (cond
           (and (= :keys k) (vector? v) (every? valid-binding-sym? v))
           {:ok? true :syms (into (:syms acc) v)}

           (and (= :as k) (valid-binding-sym? v))
           {:ok? true :syms (conj (:syms acc) v)}

           :else
           (reduced (fail-diag :plugin-invalid-binding-pattern
                               {:key (pr-str k) :detail "only-plain-keys-and-as-allowed"})))))
     {:ok? true :syms #{}}
     pat)

    :else
    (fail-diag :plugin-invalid-binding-pattern {:pattern (pr-str pat)})))

(declare validate-ast-form)

(defn- validate-ast-seq
  [elems locals defn-names init-nodes init-calls]
  (reduce
   (fn [acc elem]
     (if-not (:ok? acc)
       (reduced acc)
       (let [r (validate-ast-form elem locals defn-names (:nodes acc))]
         (if-not (:ok? r)
           (reduced r)
           {:ok? true :nodes (:nodes r) :calls (into (:calls acc) (:calls r))}))))
   {:ok? true :nodes init-nodes :calls init-calls}
   elems))

(defn- validate-ast-form
  "Walks a form validating AST node budget, explicit symbol allowlist, `Lumen M1`
   strict call-head & binding-pattern hygiene, `Axiom L1` `mapv`/`filterv`/`reduce`
   fn-arg restriction, and collecting calls to top-level `defn`s."
  [form locals defn-names node-count]
  (let [c1 (inc node-count)]
    (cond
      (> c1 max-ast-nodes)
      (fail-diag :plugin-ast-limit {:max-ast-nodes max-ast-nodes})

      ;; Value-position symbol: ONLY local variables are valid in value position!
      ;; `special-forms`, `higher-order-collection-ops`, `defn-names`, and core fns
      ;; cannot be aliased or passed around as first-class values (`Lumen M1`, `L3`).
      (symbol? form)
      (let [ns-part (namespace form)]
        (cond
          (or (and ns-part (str/starts-with? ns-part "js"))
              (and ns-part (str/starts-with? ns-part "java")))
          (fail-diag :plugin-forbidden-symbol {:symbol (str form)})

          (contains? locals form)
          {:ok? true :nodes c1 :calls #{}}

          :else
          (fail-diag :plugin-forbidden-symbol {:symbol (str form)})))

      (seq? form)
      (if (empty? form)
        {:ok? true :nodes c1 :calls #{}}
        (let [head (first form)
              tail (rest form)]
          (cond
            (= 'let head)
            (let [bindings (first tail)
                  body (rest tail)]
              (if-not (and (vector? bindings) (even? (count bindings)))
                (fail-diag :plugin-invalid-ast {:detail "invalid-let-bindings"})
                (let [b-res
                      (reduce
                       (fn [acc [lhs rhs]]
                         (if-not (:ok? acc)
                           (reduced acc)
                           (let [pat-res (validate-binding-pattern lhs)]
                             (if-not (:ok? pat-res)
                               (reduced pat-res)
                               (let [r (validate-ast-form rhs (:locals acc) defn-names (:nodes acc))]
                                 (if-not (:ok? r)
                                   (reduced r)
                                   {:ok? true
                                    :nodes (:nodes r)
                                    :locals (into (:locals acc) (:syms pat-res))
                                    :calls (into (:calls acc) (:calls r))}))))))
                       {:ok? true :nodes c1 :locals locals :calls #{}}
                       (partition 2 bindings))]
                  (if-not (:ok? b-res)
                    b-res
                    (reduce
                     (fn [acc expr]
                       (if-not (:ok? acc)
                         (reduced acc)
                         (let [r (validate-ast-form expr (:locals b-res) defn-names (:nodes acc))]
                           (if-not (:ok? r)
                             (reduced r)
                             {:ok? true
                              :nodes (:nodes r)
                              :calls (into (:calls acc) (:calls r))}))))
                     {:ok? true :nodes (:nodes b-res) :calls (:calls b-res)}
                     body)))))

            (and (contains? higher-order-collection-ops head)
                 (not (contains? locals head)))
            (let [fn-arg (first tail)
                  rest-args (rest tail)
                  valid-ho-fn? (and (symbol? fn-arg)
                                    (not (contains? locals fn-arg))
                                    (or (contains? defn-names fn-arg)
                                        (and (contains? allowed-core-symbols fn-arg)
                                             (not (contains? special-forms fn-arg))
                                             (not (contains? higher-order-collection-ops fn-arg)))))]
              (if-not valid-ho-fn?
                (fail-diag :plugin-invalid-higher-order-fn
                           {:op (str head) :fn-arg (pr-str fn-arg)})
                (validate-ast-seq rest-args locals defn-names (inc c1)
                                  (if (contains? defn-names fn-arg) #{fn-arg} #{}))))

            ;; Call head MUST be a keyword lookup (`(:k m)`) OR a non-local symbol
            ;; in `defn-names` or `allowed-core-symbols` (excluding `defn`).
            ;; Computed heads like `((get p :f) ...)` or local fn aliases fail closed (`Lumen M1`).
            :else
            (let [head-ns (when (symbol? head) (namespace head))
                  js-java-head? (boolean (and head-ns (or (str/starts-with? head-ns "js")
                                                          (str/starts-with? head-ns "java"))))
                  valid-sym-head? (and (symbol? head)
                                       (not js-java-head?)
                                       (not= 'defn head)
                                       (not (contains? locals head))
                                       (or (contains? defn-names head)
                                           (contains? allowed-core-symbols head)))
                  valid-kw-head? (keyword? head)]
              (cond
                (and (symbol? head) (not valid-sym-head?))
                (fail-diag :plugin-forbidden-symbol {:symbol (str head)})

                (not (or valid-sym-head? valid-kw-head?))
                (fail-diag :plugin-invalid-call-head {:head (pr-str head)})

                :else
                (validate-ast-seq tail locals defn-names (inc c1)
                                  (if (and valid-sym-head? (contains? defn-names head)) #{head} #{})))))))

      (map? form)
      (validate-ast-seq (mapcat identity form) locals defn-names c1 #{})

      (coll? form)
      (validate-ast-seq form locals defn-names c1 #{})

      :else
      {:ok? true :nodes c1 :calls #{}})))

(defn- check-acyclic-call-graph
  "Verifies that the top-level `defn` call graph is strictly acyclic (DAG).
   Returns `{:ok? true :topo-order [...]}` or `{:ok? false :error :plugin-recursion-forbidden}`."
  [call-graph]
  (let [nodes (vec (keys call-graph))
        dfs (fn dfs [node visiting visited order]
              (cond
                (contains? visiting node)
                {:ok? false :cycle-node node}

                (contains? visited node)
                {:ok? true :visited visited :order order}

                :else
                (let [visiting' (conj visiting node)
                      res (reduce
                           (fn [acc dep]
                             (if-not (:ok? acc)
                               (reduced acc)
                               (dfs dep visiting' (:visited acc) (:order acc))))
                           {:ok? true :visited visited :order order}
                           (get call-graph node #{}))]
                  (if-not (:ok? res)
                    res
                    {:ok? true
                     :visited (conj (:visited res) node)
                     :order (conj (:order res) node)}))))
        res (reduce
             (fn [acc n]
               (if-not (:ok? acc)
                 (reduced acc)
                 (dfs n #{} (:visited acc) (:order acc))))
             {:ok? true :visited #{} :order []}
             nodes)]
    (if (:ok? res)
      {:ok? true :topo-order (:order res)}
      (fail-diag :plugin-recursion-forbidden {:symbol (str (:cycle-node res))}))))

(defn validate-plugin-source
  "Validates plugin `.cljc` source fail-closed:
   - Safe `edamame` parse (no `#=`, no regex literals, no `#(...)`, no tagged literals).
   - Every top-level form MUST be `(defn <name> [<args>] <body>...)`.
   - Total AST nodes `<= 2048`, explicit minimal `clojure.core` allowlist.
   - Strictly acyclic top-level `defn` call graph (zero direct or mutual recursion)."
  ([source-str]
   (validate-plugin-source source-str nil))
  ([source-str handler-symbol]
   (let [read-res (safe-read-forms source-str max-source-bytes)]
     (if-not (:ok? read-res)
       read-res
       (let [forms (:forms read-res)]
         (if (empty? forms)
           (fail-diag :plugin-empty-source {})
           (let [parsed-defns
                 (reduce
                  (fn [acc f]
                    (if-not (:ok? acc)
                      (reduced acc)
                      (if-not (and (seq? f) (= 'defn (first f)) (>= (count f) 4))
                        (reduced (fail-diag :plugin-invalid-top-level-form
                                            {:detail "only-top-level-defn-allowed"}))
                        (let [fn-name (second f)
                              rest1 (nnext f)
                              [params body] (if (string? (first rest1))
                                              [(second rest1) (nnext rest1)]
                                              [(first rest1) (next rest1)])]
                          (cond
                            (not (valid-binding-sym? fn-name))
                            (reduced (fail-diag :plugin-invalid-top-level-form
                                                {:detail "invalid-defn-name" :symbol (str fn-name)}))

                            (not (and (vector? params) (seq body)))
                            (reduced (fail-diag :plugin-invalid-top-level-form
                                                {:detail "invalid-defn-params-or-body"}))

                            (contains? (:names acc) fn-name)
                            (reduced (fail-diag :plugin-duplicate-defn {:symbol (str fn-name)}))

                            :else
                            {:ok? true
                             :names (conj (:names acc) fn-name)
                             :defns (conj (:defns acc) {:name fn-name :params params :body body})})))))
                  {:ok? true :names #{} :defns []}
                  forms)]
             (if-not (:ok? parsed-defns)
               parsed-defns
               (let [defn-names (:names parsed-defns)
                     ast-res
                     (reduce
                      (fn [acc {:keys [name params body]}]
                        (if-not (:ok? acc)
                          (reduced acc)
                          (let [pat-res (validate-binding-pattern params)]
                            (if-not (:ok? pat-res)
                              (reduced pat-res)
                              (let [locals (:syms pat-res)
                                    body-res
                                    (reduce
                                     (fn [bacc expr]
                                       (if-not (:ok? bacc)
                                         (reduced bacc)
                                         (let [r (validate-ast-form expr locals defn-names (:nodes bacc))]
                                           (if-not (:ok? r)
                                             (reduced r)
                                             {:ok? true
                                              :nodes (:nodes r)
                                              :calls (into (:calls bacc) (:calls r))}))))
                                     {:ok? true :nodes (:nodes acc) :calls #{}}
                                     body)]
                                (if-not (:ok? body-res)
                                  (reduced body-res)
                                  {:ok? true
                                   :nodes (:nodes body-res)
                                   :graph (assoc (:graph acc) name (:calls body-res))}))))))
                      {:ok? true :nodes 0 :graph {}}
                      (:defns parsed-defns))]
                 (if-not (:ok? ast-res)
                   ast-res
                   (let [dag-res (check-acyclic-call-graph (:graph ast-res))
                         req-sym (when (and (string? handler-symbol) (not (str/blank? handler-symbol)))
                                   (symbol handler-symbol))]
                     (cond
                       (not (:ok? dag-res)) dag-res

                       (and req-sym (not (contains? defn-names req-sym)))
                       (fail-diag :plugin-missing-handler {:handler-symbol handler-symbol})

                       :else
                       {:ok? true
                        :defns (mapv :name (:defns parsed-defns))
                        :ast-nodes (:nodes ast-res)
                        :topo-order (:topo-order dag-res)}))))))))))))

;; =============================================================================
;; 4. Synchronous Pure-Eval Metering Primitives (`Axiom M1/L1/L2` + `Lumen H1/L1`)
;; =============================================================================

(defn make-meter
  "Creates an invocation-scoped synchronous meter (uses local `volatile!`, zero
   top-level atoms). Tracks `:steps`, `:depth`, `:alloc-bytes`, and optional `:deadline-ms`."
  [bounds]
  (let [b (clamp-plugin-bounds bounds)]
    {:bounds b
     :state (volatile! {:steps 0 :depth 0 :alloc-bytes 0})}))

(defn meter-stats
  "Returns a snapshot map `{:steps :depth :alloc-bytes}` from `meter`."
  [meter]
  @(:state meter))

(defn meter-step!
  "Synchronously increments step count and enforces `:max-steps` (and optional `:now-ms` deadline)."
  ([meter] (meter-step! meter 1 nil))
  ([meter n] (meter-step! meter n nil))
  ([meter n now-ms]
   (let [st (vswap! (:state meter) update :steps + (long n))
         max-s (get-in meter [:bounds :max-steps] default-steps)
         deadline (:deadline-ms meter)]
     (when (> (:steps st) max-s)
       (throw (ex-info "Plugin step budget exceeded"
                       {:error :plugin-step-limit :steps (:steps st) :max-steps max-s})))
     (when (and deadline now-ms (> (long now-ms) (long deadline)))
       (throw (ex-info "Plugin wall-clock deadline exceeded"
                       {:error :plugin-eval-timeout})))
     st)))

(defn meter-alloc!
  "Synchronously accounts `delta-bytes` against `:max-alloc-bytes`, aborting on overflow."
  [meter delta-bytes]
  (let [d (max 0 (long delta-bytes))
        st (vswap! (:state meter) update :alloc-bytes + d)
        max-a (get-in meter [:bounds :max-alloc-bytes] default-alloc-bytes)]
    (when (> (:alloc-bytes st) max-a)
      (throw (ex-info "Plugin allocation budget exceeded"
                      {:error :plugin-alloc-limit :alloc-bytes (:alloc-bytes st) :max-alloc-bytes max-a})))
    st))

(defn with-metered-call
  "Wraps a `defn` invocation enforcing `:max-call-depth` and incrementing `:steps`."
  [meter f]
  (meter-step! meter 1)
  (let [st (vswap! (:state meter) update :depth inc)
        max-d (get-in meter [:bounds :max-call-depth] default-call-depth)]
    (when (> (:depth st) max-d)
      (vswap! (:state meter) update :depth dec)
      (throw (ex-info "Plugin call depth exceeded"
                      {:error :plugin-call-depth-limit :depth (:depth st) :max-call-depth max-d})))
    (try
      (f)
      (finally
        (vswap! (:state meter) update :depth dec)))))

(defn metered-str
  "Synchronous metered `str` accounting output UTF-8 bytes before/on allocation."
  [meter & xs]
  (meter-step! meter (max 1 (count xs)))
  (let [res (apply str xs)]
    (meter-alloc! meter (max 1 (utf8-byte-len res)))
    res))

(defn- metered-push!
  [meter acc x]
  (meter-step! meter 1)
  (meter-alloc! meter (max 8 (utf8-byte-len (pr-str x))))
  (conj acc x))

(defn metered-concat
  "Strictly realized vector `concat` (`Axiom L1`) accounted inside `step!` and `alloc!`."
  [meter & colls]
  (meter-step! meter 1)
  (reduce (fn [acc coll] (reduce #(metered-push! meter %1 %2) acc coll)) [] colls))

(defn metered-keys
  "Strictly realized vector `keys` (`Axiom L1`) accounted inside `step!` and `alloc!`."
  [meter m]
  (meter-step! meter 1)
  (reduce-kv (fn [acc k _] (metered-push! meter acc k)) [] (or m {})))

(defn metered-vals
  "Strictly realized vector `vals` (`Axiom L1`) accounted inside `step!` and `alloc!`."
  [meter m]
  (meter-step! meter 1)
  (reduce-kv (fn [acc _ v] (metered-push! meter acc v)) [] (or m {})))

(defn metered-mapv
  "Synchronous metered `mapv`."
  [meter f coll]
  (meter-step! meter 1)
  (reduce #(metered-push! meter %1 (f %2)) [] coll))

(defn metered-filterv
  "Synchronous metered `filterv`."
  [meter pred coll]
  (meter-step! meter 1)
  (reduce (fn [acc elem]
            (meter-step! meter 1)
            (if (pred elem)
              (do (meter-alloc! meter (max 8 (utf8-byte-len (pr-str elem)))) (conj acc elem))
              acc))
          [] coll))

(defn metered-reduce
  "Synchronous metered `reduce`."
  ([meter f init coll]
   (meter-step! meter 1)
   (reduce
    (fn [acc elem]
      (meter-step! meter 1)
      (f acc elem))
    init
    coll)))

(defn metered-split
  "Literal-substring-only metered `split` (`Lumen L1` / `Axiom L2`).
   Rejects regex `Pattern` or non-string delimiters fail-closed (`:plugin-split-literal-delimiter-required`),
   never interprets regex metacharacters, and meters `step!` + `alloc!` across parts."
  [meter s delim]
  (meter-step! meter 1)
  (when-not (and (string? s) (string? delim))
    (throw (ex-info "Plugin split requires literal string delimiter"
                    {:error :plugin-split-literal-delimiter-required})))
  (let [dlen (count delim)
        slen (count s)]
    (if (zero? dlen)
      (do (meter-alloc! meter (max 1 (utf8-byte-len s))) [s])
      (loop [start 0 acc []]
        (meter-step! meter 1)
        (let [idx (str/index-of s delim start)
              part (subs s start (or idx slen))
              acc' (do (meter-alloc! meter (max 4 (utf8-byte-len part))) (conj acc part))]
          (if idx (recur (+ idx dlen) acc') acc'))))))

;; =============================================================================
;; 5. Manifest Validation, Dual-CID Pinning & Operator Policy Intersection
;; =============================================================================

(defn- valid-plugin-op-entry?
  [service-id entry]
  (and (map? entry)
       (keyword? (:op entry))
       (boolean? (:readonly? entry))
       (= (str "plugin." service-id) (namespace (:op entry)))
       (boolean (re-matches op-name-pattern (name (:op entry))))))

(defn validate-plugin-manifest
  "Validates a `bitecho.rpc.plugin/v1` manifest + source bundle fail-closed:
   - Dual-CID verification (`SHA-256(manifest-bytes) == expected-manifest-cid` AND
     `SHA-256(source-bytes) == (:source-cid manifest)`).
   - Pinned authority check (`expected-authority == actual-authority`).
   - Reserved service-id guard, explicit `:plugin.<service-id>/<op>` + `:readonly?` check.
   - Closed 4-cap enum (rejects `:cap/subprocess-allowlisted`, `:cap/devops-admin`, etc.).
   - Fail-closed billing guard (`:price-ech > 0` -> `:plugin-billing-not-wired`).
   - Static safe-reader + acyclic AST validation of `source-bytes`."
  [manifest-bytes {:keys [expected-manifest-cid source-bytes expected-authority actual-authority allow-paid-billing?]}]
  (let [exp-mcid (norm-cid64 expected-manifest-cid)
        exp-auth (norm-pk expected-authority)
        act-auth (norm-pk actual-authority)]
    (cond
      (nil? manifest-bytes)
      (fail-diag :plugin-manifest-missing {})

      (> (fressian/count-bytes manifest-bytes) max-manifest-bytes)
      (fail-diag :plugin-manifest-too-large {:max-bytes max-manifest-bytes})

      (or (nil? exp-mcid) (not= exp-mcid (crypto/sha256-hex manifest-bytes)))
      (fail-diag :plugin-manifest-cid-mismatch {:expected exp-mcid})

      (or (nil? exp-auth) (nil? act-auth) (not= exp-auth act-auth))
      (fail-diag :plugin-authority-mismatch {:expected exp-auth :actual act-auth})

      (nil? source-bytes)
      (fail-diag :plugin-source-missing {})

      :else
      (let [mstr (try (fressian/bytes->utf8 manifest-bytes)
                      (catch #?(:clj Throwable :cljs :default) _ nil))
            read-res (safe-read-forms mstr max-manifest-bytes)]
        (if-not (and (:ok? read-res) (= 1 (count (:forms read-res))) (map? (first (:forms read-res))))
          (fail-diag :plugin-manifest-invalid {:detail (:error read-res)})
          (let [m (first (:forms read-res))
                svc (:service-id m)
                ver (:version m)
                ops (:ops m)
                req-caps (set (or (:requested-capabilities m) #{:cap/none}))
                unsupported (set/difference req-caps supported-capabilities)
                price (or (:price-ech m) 0)
                src-cid (norm-cid64 (:source-cid m))
                actual-scid (crypto/sha256-hex source-bytes)
                handler-sym (or (:handler-symbol m) "handle")]
            (cond
              (not= plugin-manifest-schema (:schema m))
              (fail-diag :plugin-invalid-schema {:schema (:schema m)})

              (not (and (string? svc) (re-matches service-id-pattern svc)))
              (fail-diag :plugin-invalid-service-id {:service-id svc})

              (contains? reserved-service-ids svc)
              (fail-diag :plugin-reserved-service-id {:service-id svc})

              (not (and (integer? ver) (pos? (long ver))))
              (fail-diag :plugin-invalid-version {:version ver})

              (not (and (sequential? ops) (seq ops) (every? #(valid-plugin-op-entry? svc %) ops)))
              (fail-diag :plugin-invalid-op {:service-id svc})

              (seq unsupported)
              (fail-diag :plugin-capability-unsupported {:unsupported (mapv str unsupported)})

              (not (gw/safe-ech-int? price))
              (fail-diag :plugin-invalid-price {:price-ech price})

              (and (pos? (long price)) (not (true? allow-paid-billing?)))
              (fail-diag :plugin-billing-not-wired {:price-ech price})

              (or (nil? src-cid) (not= src-cid actual-scid))
              (fail-diag :plugin-source-cid-mismatch {:expected src-cid :actual actual-scid})

              :else
              (let [src-str (try (fressian/bytes->utf8 source-bytes)
                                 (catch #?(:clj Throwable :cljs :default) _ nil))
                    ast-res (validate-plugin-source src-str handler-sym)]
                (if-not (:ok? ast-res)
                  ast-res
                  {:ok? true
                   :manifest (assoc m
                                    :version (long ver)
                                    :price-ech (long price)
                                    :requested-capabilities req-caps
                                    :bounds (clamp-plugin-bounds (:bounds m))
                                    :source-cid src-cid
                                    :handler-symbol handler-sym)
                   :manifest-cid exp-mcid
                   :source-cid src-cid
                   :authority exp-auth
                   :ast ast-res})))))))))

(def max-plugin-reserve-ttl-ms
  "BIP-057 §4.3 (`Axiom L1`): Hard `90s` ceiling for `BIP-056` plugin reserve TTLs."
  90000)

(defn resolve-plugin-service-spec
  "BIP-057 Phase 1b/2: Projects a validated `BIP-056` plugin bundle + local operator pricing overrides
   into a canonical `service-gateway` service registration map.
   - Operator `:price-ech` strictly overrides manifest `:price-ech` (including `0 ECH` allowlists).
   - Clamps `:reserve-ttl-ms` to `[1000 .. 90000]` for `BIP-056` plugins (`Axiom L1`).
   - Preserves opt-in `:advertise?` (default `false`, private)."
  [validated-bundle {:keys [price-ech settlement-mode recipient-principal reserve-ttl-ms split-policy advertise?]}]
  (let [m (:manifest validated-bundle)
        eff-price (long (if (some? price-ech) price-ech (or (:price-ech m) 0)))
        eff-mode (or settlement-mode (if (pos? eff-price) :escrow :burn))
        raw-ttl (long (or reserve-ttl-ms gw/default-reserve-ttl-ms))
        clamped-ttl (max 1000 (min max-plugin-reserve-ttl-ms raw-ttl))
        ops-vec (mapv :op (:ops m))
        base (cond-> {:service-id (:service-id m)
                      :version (long (or (:version m) 1))
                      :manifest-cid (:manifest-cid validated-bundle)
                      :ops ops-vec
                      :settlement-mode eff-mode
                      :recipient-principal recipient-principal
                      :pricing-model :flat
                      :price-ech eff-price
                      :reserve-ttl-ms clamped-ttl
                      :advertise? (boolean advertise?)}
               split-policy (assoc :split-policy split-policy))]
    (assoc base :descriptor-hash (gw/compute-local-service-spec-hash base))))

(defn intersect-operator-policy
  "Computes operator-tightened intersection of capabilities, bounds, and caller policy
   (`Axiom M3`). Author manifest can NEVER widen callers or raise bounds."
  [manifest operator-policy]
  (let [op (if (map? operator-policy) operator-policy {})
        req-caps (set (or (:requested-capabilities manifest) #{:cap/none}))
        granted-caps (set/intersection supported-capabilities
                                       (conj (set (or (:granted-capabilities op) #{})) :cap/none))
        missing-caps (set/difference req-caps granted-caps)]
    (if (seq missing-caps)
      (fail-diag :plugin-capability-denied {:missing (mapv str missing-caps)})
      (let [eff-bounds (intersect-bounds (:bounds op) (:bounds manifest))
            op-cp (or (:caller-policy op) {})
            au-cp (or (:caller-policy manifest) {})
            peers-of #(when (seq (:allowed-peers %)) (set (keep norm-pk (:allowed-peers %))))
            op-peers (peers-of op-cp)
            au-peers (peers-of au-cp)
            eff-peers (if (and op-peers au-peers) (set/intersection op-peers au-peers) (or op-peers au-peers))
            eff-subnet (or (:required-subnet op-cp) (:required-subnet au-cp))
            eff-dac? (and (not (false? (:allow-dac-scope? op-cp)))
                          (not (false? (:allow-dac-scope? au-cp))))]
        {:ok? true
         :effective-capabilities (set/intersection granted-caps req-caps)
         :effective-bounds eff-bounds
         :effective-caller-policy (cond-> {:allow-dac-scope? (boolean eff-dac?)}
                                    eff-subnet (assoc :required-subnet eff-subnet)
                                    (some? eff-peers) (assoc :allowed-peers eff-peers))}))))

(defn- principal-in-set?
  [pk id-set rotation-registry]
  (let [als (when (map? rotation-registry) (principal/identity-alias-set pk rotation-registry))]
    (boolean (or (contains? id-set pk)
                 (and (seq als) (some id-set als))
                 (and (map? rotation-registry)
                      (some #(principal/principal-equal? pk % rotation-registry) id-set))))))

(defn authorize-plugin-caller
  "Authorizes an authenticated E2EE sender against `effective-caller-policy`
   (subnet membership, explicit peer allowlist with rotation-registry alias expansion,
    or verified `BIP-026` DAC / PQC `:grant-v1` `:capability-invoke`)."
  [effective-caller-policy {:keys [sender member-subnets dac service-id op rotation-registry revoked-ids]}]
  (let [pk (norm-pk sender)
        subs (set (or member-subnets #{}))
        req-sub (:required-subnet effective-caller-policy)
        allowed-peers (:allowed-peers effective-caller-policy)
        rev-set (when (seq revoked-ids) (set (keep norm-pk revoked-ids)))
        dac-subj-ok? (and (map? dac)
                          (or (= pk (norm-pk (:subject dac)))
                              (and (map? rotation-registry)
                                   (principal/principal-equal? pk (:subject dac) rotation-registry))))
        dac-ok? (boolean
                 (and (:allow-dac-scope? effective-caller-policy)
                      (true? (:verified? dac))
                      dac-subj-ok?
                      (contains? (set (:ops dac)) :capability-invoke)
                      (let [scopes (set (:plugin-scopes dac))]
                        (or (contains? scopes [:plugin service-id])
                            (contains? scopes [:plugin service-id op])))))]
    (cond
      (nil? pk)
      (fail-diag :plugin-caller-unauthenticated {})

      (and rev-set (principal-in-set? pk rev-set rotation-registry))
      (fail-diag :plugin-caller-revoked {:sender pk})

      (and (some? allowed-peers) (not (principal-in-set? pk allowed-peers rotation-registry)))
      (fail-diag :plugin-caller-not-allowed {:sender pk})

      (and req-sub (not (contains? subs req-sub)) (not dac-ok?))
      (fail-diag :plugin-caller-subnet-or-dac-required {:sender pk :required-subnet req-sub})

      (and (nil? req-sub) (nil? allowed-peers) (not dac-ok?))
      (fail-diag :plugin-caller-default-deny {:sender pk})

      :else
      {:ok? true :sender pk :via (if dac-ok? :dac :policy)})))

(defn- safe-artifact-ro-path?
  "Rejects leading `/`, `..` segments, backslashes, or control characters (`Lumen L2`)."
  [p]
  (and (string? p)
       (not (str/blank? p))
       (not (str/starts-with? p "/"))
       (nil? (re-find #"[\u0000-\u001f\\]" p))
       (not-any? #(= ".." %) (str/split p #"/"))))

(defn- path-matches-prefix?
  "Segment-boundary prefix match (`Axiom L2`): prefix `\"plans\"` matches `\"plans\"` or
   `\"plans/x.edn\"`, NEVER `\"plans-evil/x.edn\"`; `\"plans/\"` matches `\"plans/x.edn\"`."
  [path prefix]
  (when (and (string? path) (string? prefix) (not (str/blank? prefix)))
    (if (str/ends-with? prefix "/")
      (str/starts-with? path prefix)
      (or (= path prefix)
          (str/starts-with? path (str prefix "/"))))))

(defn scope-artifact-ro-request
  "Validates a `:cap/artifact-ro` fetch request (`Axiom M3/L2`, `Prism M2`, `Lumen L2`):
   - Enforces CID XOR path (never both).
   - Enforces subnet authorized for BOTH operator and caller.
   - Rejects `..` traversal / leading `/` / control chars and requires non-empty
     operator `:allowed-prefixes` with segment-boundary match when `:path` is used (fail-closed).
   - Clamps `:max-bytes <= 192 KiB` and `:timeout-ms <= 2,000 ms`."
  [operator-artifact-policy caller-authorized-subnets {:keys [cid path subnet max-bytes timeout-ms]}]
  (let [op-subs (set (or (:allowed-subnets operator-artifact-policy) #{}))
        caller-subs (set (or caller-authorized-subnets #{}))
        eff-subs (set/intersection op-subs caller-subs)
        prefixes (vec (or (:allowed-prefixes operator-artifact-policy) []))
        has-cid? (some? (norm-cid64 cid))
        has-path? (and (string? path) (not (str/blank? path)))]
    (cond
      (or (and has-cid? has-path?) (and (not has-cid?) (not has-path?)))
      (fail-diag :plugin-artifact-ro-ambiguous-ref {:has-cid? has-cid? :has-path? has-path?})

      (not (contains? eff-subs subnet))
      (fail-diag :plugin-artifact-ro-subnet-denied {:subnet subnet})

      (and has-path? (not (safe-artifact-ro-path? path)))
      (fail-diag :plugin-artifact-ro-invalid-path {:path path})

      (and has-path? (or (empty? prefixes) (not (some #(path-matches-prefix? path %) prefixes))))
      (fail-diag :plugin-artifact-ro-prefix-denied {:path path})

      :else
      {:ok? true
       :subnet subnet
       :cid (when has-cid? (norm-cid64 cid))
       :path (when has-path? path)
       :max-bytes (peer-rpc/clamp-long max-bytes 256 max-artifact-ro-bytes max-artifact-ro-bytes)
       :timeout-ms (peer-rpc/clamp-long timeout-ms 100 max-artifact-ro-timeout-ms max-artifact-ro-timeout-ms)})))

(defn sanitize-plugin-snapshot
  "Sanitizes a `:cap/snapshot-ro` snapshot via `peer-rpc/sanitize-repl-snapshot` AND
   explicitly strips peer IPs/hostnames/endpoints (PII rule, `Axiom M3`)."
  [snapshot]
  (letfn [(strip-pii [v depth]
            (cond
              (> depth 12) "[TRUNCATED-DEPTH]"
              (map? v)
              (reduce-kv
               (fn [acc k val]
                 (let [ks (str/lower-case (if (keyword? k) (name k) (str k)))]
                   (if (contains? pii-snapshot-keys ks)
                     acc
                     (assoc acc k (strip-pii val (inc depth))))))
               {}
               v)
              (or (vector? v) (seq? v)) (mapv #(strip-pii % (inc depth)) v)
              (set? v) (into #{} (map #(strip-pii % (inc depth))) v)
              :else v))]
    (strip-pii (peer-rpc/sanitize-repl-snapshot snapshot) 0)))

;; =============================================================================
;; 6. Single-Authority Generation-Tagged Plugin Registry Reducer (Rule 4 & 5)
;; =============================================================================

(defn init-plugin-registry
  "Creates initial single-authority plugin registry state (`0` atoms, Rule 4)."
  ([] (init-plugin-registry nil))
  ([opts]
   {:generation 1
    :service-generations {}
    :allow-describe? (boolean (:allow-describe? opts))
    :allow-paid-billing? (boolean (:allow-paid-billing? opts))
    :plugins {}
    :diagnostics {:last-error nil}}))

(defn plugin-service-generation
  "Returns the per-service generation integer for `svc` (BIP-059 S4a-2 H2b)."
  [state svc]
  (long (get-in state [:service-generations svc] 1)))

(defn- bump-service-generation
  [state svc]
  (update-in state [:service-generations svc] #(inc (long (or % 1)))))

(defn- inc-diag
  [state reason]
  (-> state
      (update-in [:diagnostics reason] (fnil inc 0))
      (assoc-in [:diagnostics :last-error] reason)))

(defn- build-durable-pins
  "Extracts non-secret durable pin descriptors for `plugins-pins.edn` (`Prism L2`, `M1`, `BIP-057 H1`)."
  [plugins]
  (into {}
        (map (fn [[svc p]]
               (let [a (:active p)]
                 [svc (cond-> (assoc (select-keys a [:manifest-cid :source-cid :authority])
                                     :service-id svc :version (get-in a [:manifest :version])
                                     :enabled? (boolean (:enabled? p)) :advertise? (boolean (:advertise? p))
                                     :operator-policy {:granted-capabilities (:effective-capabilities a)
                                                       :bounds (:effective-bounds a)
                                                       :caller-policy (:effective-caller-policy a)})
                        (map? (:pricing-override p)) (assoc :pricing-override (:pricing-override p)))])))
        plugins))

(defn verify-signed-pointer-for-plugin-install
  "Verifies a signed artifact pointer for non-local plugin installation (`Axiom M1` / `Lumen M2` / `BIP-057 Pre-Gate` / `Gate HH-3a`).
   Derives `:actual-authority` strictly from the cryptographically verified `:pointer/authority`
   (never self-asserted), checks `(:pointer/target pointer) == expected-manifest-cid`, asserts
   `:pointer/subnet` / `:pointer/path` when supplied, and enforces optional `opts`
   (`:rotation-registry`, `:require-pqc?`/`:require-pqc-identity?`, `:now-epoch`/`:current-epoch`,
    `:now-ms`, `:dsa-provider`)."
  ([pointer expected-manifest-cid]
   (verify-signed-pointer-for-plugin-install pointer expected-manifest-cid nil nil nil))
  ([pointer expected-manifest-cid expected-subnet expected-path]
   (verify-signed-pointer-for-plugin-install pointer expected-manifest-cid expected-subnet expected-path nil))
  ([pointer expected-manifest-cid expected-subnet expected-path opts]
   (let [exp-cid (norm-cid64 expected-manifest-cid)
         req-pqc? (boolean (or (:require-pqc-identity? opts) (:require-pqc? opts)))
         cur-ep (or (:current-epoch opts) (:now-epoch opts))
         rot-reg (:rotation-registry opts)
         ptr-ctx (when (map? opts)
                   (cond-> (merge {:replication-pin-only? true} opts)
                     req-pqc? (assoc :require-pqc-identity? true)
                     (some? cur-ep) (assoc :current-epoch cur-ep)))
         vptr (when (map? pointer) (if ptr-ctx (data/verify-pointer pointer ptr-ctx) (data/verify-pointer pointer)))
         target (norm-cid64 (:pointer/target pointer))
         actual-auth (norm-pk (:pointer/authority pointer))
         rot-chk (when (and (map? rot-reg) actual-auth)
                   (principal/check-dual-identity-write rot-reg actual-auth))
         ptr-sub (some-> (:pointer/subnet pointer) str str/trim not-empty)
         ptr-path (some-> (:pointer/path pointer) str str/trim not-empty)
         exp-sub (some-> expected-subnet str str/trim not-empty)
         exp-path (some-> expected-path str str/trim not-empty)]
     (cond
       (not (and (map? vptr) (true? (:ok? vptr))))
       (fail-diag :plugin-pointer-signature-invalid {:detail (:error vptr)})

       (and (map? rot-chk) (not (:ok? rot-chk)))
       (fail-diag :plugin-pointer-authority-rotated {:authority actual-auth :detail (:error rot-chk)})

       (or (nil? exp-cid) (not= target exp-cid))
       (fail-diag :plugin-pointer-target-mismatch {:expected exp-cid :actual target})

       (or (and exp-sub (not= ptr-sub exp-sub))
           (and exp-path (not= ptr-path exp-path)))
       (fail-diag :plugin-pointer-scope-mismatch
                  {:expected-subnet exp-sub :actual-subnet ptr-sub
                   :expected-path exp-path :actual-path ptr-path})

       (nil? actual-auth)
       (fail-diag :plugin-authority-mismatch {:detail "missing-pointer-authority"})

       :else
       {:ok? true
        :actual-authority actual-auth
        :manifest-cid target
        :seq (:pointer/seq pointer)}))))

(defn- extract-grant-plugin-scopes
  [g]
  (let [op-scopes (keep (fn [k]
                          (when (keyword? k)
                            (let [ns-s (namespace k)]
                              (cond
                                (and ns-s (str/starts-with? ns-s "plugin.")) [:plugin (subs ns-s 7) k]
                                (= ns-s "plugin") [:plugin (name k)]
                                :else nil))))
                        (:grant/ops g))
        pglob (:grant/path-glob g)
        path-scope (when (and (string? pglob) (str/starts-with? pglob "plugin/"))
                     (let [seg (second (str/split pglob #"/"))]
                       (when (and (string? seg) (not (str/blank? seg)) (not= seg "*") (not= seg "**"))
                         [:plugin seg])))]
    (cond-> (set op-scopes)
      path-scope (conj path-scope))))

(def ^:private grant-kw-val-keys #{:bitecho/type :grant/kind :kind :signer-alg :context :sig-alg})

(defn- ->kw
  [x]
  (if (string? x)
    (some-> x str/trim (str/replace #"^:" "") not-empty keyword)
    x))

(defn- normalize-wire-grant-v1
  [x]
  (cond
    (map? x)
    (reduce-kv
     (fn [acc k v]
       (let [k' (if (string? k) (->kw (str/replace k "_" "-")) k)]
         (assoc acc k' (cond
                         (= :grant/ops k') (if (coll? v) (into #{} (map ->kw) v) v)
                         (grant-kw-val-keys k') (->kw v)
                         :else (normalize-wire-grant-v1 v)))))
     {} x)
    (sequential? x) (mapv normalize-wire-grant-v1 x)
    :else x))

(defn- verify-wire-grant-v1
  [raw pk opts]
  (let [sanitized (normalize-wire-grant-v1 raw)]
    (if-not (= :peer-rpc (:grant/kind sanitized))
      [:err :grant-kind-not-peer-rpc]
      (let [{:keys [trust-anchors current-epoch revoked-dac-ids revoked-ids rotation-registry
                    require-pqc-identity? network-uri genesis-cid dsa-provider parent-chain subnet op path]} opts
            pol (cond-> {:trust-anchors (or trust-anchors #{})
                         :revoked-ids (into (set (or revoked-ids #{})) (or revoked-dac-ids #{}))
                         :rotation-registry rotation-registry
                         :require-pqc-identity? (boolean require-pqc-identity?)
                         :current-epoch (long (or current-epoch 0))}
                  network-uri (assoc :network-uri network-uri)
                  genesis-cid (assoc :genesis-cid genesis-cid)
                  dsa-provider (assoc :dsa-provider dsa-provider))
            sig-res (grant/verify-grant-signature sanitized pol)
            gs (:grant/subnet sanitized)
            pglob (:grant/path-glob sanitized)
            req-path (or path (when (string? pglob)
                                (str (str/replace pglob #"/\*\*?$" "")
                                     (when (re-find #"/\*\*?$" pglob) "/invoke"))))
            auth-res (when (:ok? sig-res)
                       (grant/authorized?
                        {:grant sanitized :parent-chain parent-chain :policy pol
                         :request (cond-> {:subnet (or subnet (if (string? gs) gs (first gs)))
                                           :op (if (and op (contains? (set (:grant/ops sanitized)) op)) op :capability-invoke)
                                           :actor pk}
                                    req-path (assoc :path req-path))}))]
        (if (and (:ok? sig-res) (:ok? auth-res))
          [:ok {:verified? true :subject pk :ops #{:capability-invoke}
                :plugin-scopes (extract-grant-plugin-scopes sanitized) :grant-id (:grant/id sanitized)}]
          [:err (or (:error sig-res) (:error auth-res) :grant-rejected)])))))

(defn verify-wire-dac-for-plugin-invoke
  "BIP-057 Pre-Gate (`Lumen H2`) + Gate HH-3a/HH-3b: Cryptographically verifies an untrusted wire `:dac`
   (legacy DAC via `data/verify-dac` OR first-class PQC `:grant-v1` `:peer-rpc` via
    `grant/verify-grant-signature` + `grant/authorized?`) before `:admit-invoke`.
   - Normalizes JSON string-keyed `:grant-v1` maps on ingress (`Vector L1`).
   - Strips `:verified?` / `:subject` / `:plugin-scopes` on ingress (never trusts wire assertions).
   - Emits structured Rule 5 `:diagnose` (`:plugin-wire-dac-rejected` / `:plugin-wire-grant-rejected`)
     via `:on-diagnose` callback and/or `:return-result? true`."
  [raw-dac {:keys [sender trust-anchors current-epoch revoked-dac-ids revoked-ids rotation-registry
                   require-pqc-identity? disallow-never-expires? return-result? on-diagnose] :as opts}]
  (let [pk (norm-pk sender)
        emit-fail (fn [reason detail]
                    (let [f (fail-diag reason detail)]
                      (when (fn? on-diagnose) (on-diagnose (:diagnose f)))
                      (when return-result? f)))
        emit-ok #(if return-result? {:ok? true :dac %} %)]
    (cond
      (nil? raw-dac) (when return-result? {:ok? true :dac nil})
      (not (and (map? raw-dac) pk)) (emit-fail :plugin-wire-dac-rejected {:detail :malformed-wire-dac})
      :else
      (let [san (dissoc raw-dac :verified? "verified?" :subject "subject" :plugin-scopes "plugin-scopes")]
        (if (= :grant-v1 (->kw (or (:bitecho/type san) (get san "bitecho/type"))))
          (let [[tag v] (verify-wire-grant-v1 san pk opts)]
            (if (= :ok tag) (emit-ok v) (emit-fail :plugin-wire-grant-rejected {:detail v})))
          (if (true? require-pqc-identity?)
            (emit-fail :plugin-wire-dac-rejected {:detail :pqc-identity-required})
            (let [vres (data/verify-dac san {:expected-agent-pubkey pk :trust-anchors trust-anchors
                                             :current-epoch (long (or current-epoch 0))
                                             :revoked-dac-ids (or revoked-dac-ids revoked-ids #{})
                                             :rotation-registry rotation-registry
                                             :disallow-never-expires? (if (contains? opts :disallow-never-expires?)
                                                                        (boolean disallow-never-expires?) true)
                                             :required-scope "capability-invoke"})]
              (if (true? (:ok? vres))
                (emit-ok {:verified? true :subject pk :ops #{:capability-invoke}
                          :plugin-scopes (into #{}
                                               (keep #(cond
                                                        (and (vector? %) (= :plugin (first %)) (string? (second %))) %
                                                        (and (string? %) (str/starts-with? % "plugin:")) [:plugin (subs % 7)]))
                                               (or (:scopes vres) (:scopes san) (get san "scopes") []))})
                (emit-fail :plugin-wire-dac-rejected {:detail (or (:error vres) :dac-rejected)})))))))))

(defn prune-cancelled-reply-routes
  "Removes `[sender op req-id]` entries from `reply-routes` for any cancelled invocations
   emitted by `cancel-pending-for-service` (`Axiom L1` / `Lumen L1`)."
  [reply-routes effects]
  (apply dissoc (or reply-routes {})
         (keep #(when (and (= :send-peer-rpc-res (:effect %))
                           (= :plugin-cancelled-by-lifecycle (get-in % [:response :error])))
                  [(norm-pk (:sender %)) (:op %) (:req-id %)])
               effects)))

(defn- parse-service-from-op
  [op]
  (when (keyword? op)
    (let [ns-str (namespace op)]
      (when (and ns-str (str/starts-with? ns-str "plugin."))
        (subs ns-str 7)))))

(defn- evict-applied-ring
  [applied order]
  (let [drop-n (- (count order) max-applied-req-ids)]
    (if (pos? drop-n)
      [(apply dissoc applied (subvec order 0 drop-n)) (subvec order drop-n)]
      [applied order])))

(defn canonical-plugin-payload-sha256
  "BIP-059 S0/S4a-2: Computes canonical Fressian SHA-256 hex digest of a plugin RPC payload map,
   delegating to `bitecho.rpc.registry/canonical-payload-sha256` (key-order invariant, `0` `pr-str`)."
  [payload]
  (rpc-reg/canonical-payload-sha256 (if (some? payload) payload {})))

(defn- make-plugin-audit
  [m]
  (-> (select-keys m [:service-id :op :version :generation :caller :req-id :payload-sha256 :result-sha256 :error])
      (assoc :effect :audit :event :plugin-rpc-invocation :ok? (boolean (:ok? m))
             :steps (long (or (:steps m) 0)) :alloc-bytes (long (or (:alloc-bytes m) 0))
             :duration-ms (long (or (:duration-ms m) 0)) :ts-ms (long (or (:now-ms m) 0)))))

(defn- make-exec-invoke-fx
  [svc rec cur-gen svc-gen nsq kv-state active]
  (assoc (select-keys rec [:op :sender :req-id :payload :payload-sha256])
         :effect :execute-plugin-invoke :service-id svc :generation cur-gen
         :service-generation svc-gen :service-seq nsq :state kv-state
         :bounds (:effective-bounds active) :capabilities (:effective-capabilities active)))

(defn- cancel-pending-for-service
  "Drains `:in-flight` and `:queue` on generation-bumping lifecycle transitions (`Lumen M3`)
   so an orphaned `:in-flight` slot can never permanently wedge a service."
  [st svc p]
  (let [pending (cond-> []
                  (:in-flight p) (conj (:in-flight p))
                  (seq (:queue p)) (into (:queue p)))
        cancel-fx (mapv (fn [rec]
                          {:effect :send-peer-rpc-res
                           :service-id svc
                           :op (:op rec)
                           :sender (:sender rec)
                           :req-id (:req-id rec)
                           :response {:ok? false :error :plugin-cancelled-by-lifecycle}})
                        pending)
        st1 (if (seq pending)
              (reduce (fn [acc _] (inc-diag acc :plugin-cancelled-by-lifecycle)) st pending)
              st)
        diag-fx (mapv (fn [rec]
                        {:effect :diagnose
                         :type :diagnose
                         :reason :plugin-cancelled-by-lifecycle
                         :service-id svc
                         :req-id (:req-id rec)})
                      pending)]
    [st1 (into cancel-fx diag-fx)]))

(defn- find-pending-invoke
  "Returns matching pending request in `:in-flight` or `:queue` for `[pk op req-id]` (`Lumen M2`)."
  [p pk op req-id]
  (let [match? (fn [r]
                 (and (map? r)
                      (= pk (:sender r))
                      (= op (:op r))
                      (= req-id (:req-id r))))]
    (or (when (match? (:in-flight p)) (:in-flight p))
        (some #(when (match? %) %) (:queue p)))))

(defn transition-plugin-registry
  "Pure single-authority reducer `(transition-plugin-registry state event) -> [new-state effects]`.
   Enforces stale-generation rejection, dual-CID/authority pinning, anti-downgrade + `.lkg`
   rollback, per-service single-flight serialization + bounded queue (`<= 8`), scoped
   `[sender service-id op req-id]` idempotency with `:payload-sha256` verification (`Axiom M1`),
   atomic KV state commit, and exact `:diagnose` + redacted audit conservation (Rules 4 & 5)."
  [state event]
  (let [st (or state (init-plugin-registry))
        cur-gen (long (or (:generation st) 1))
        ev-gen (:generation event)
        fail (fn [reason detail]
               (let [diag (merge {:effect :diagnose :type :diagnose :reason reason} detail)]
                 [(inc-diag st reason) [diag]]))]
    (if (and (some? ev-gen) (< (long ev-gen) cur-gen))
      (fail :stale-generation-ignored {:event-gen ev-gen :current-gen cur-gen :event-type (:type event)})
      (case (:type event)
        :install-plugin
        (let [vres (validate-plugin-manifest
                    (:manifest-bytes event)
                    (assoc (select-keys event [:expected-manifest-cid :source-bytes
                                               :expected-authority :actual-authority])
                           :allow-paid-billing? (boolean (:allow-paid-billing? st))))]
          (if-not (:ok? vres)
            (fail (:error vres) (:detail vres))
            (let [manifest (:manifest vres)
                  svc (:service-id manifest)
                  existing (get-in st [:plugins svc])
                  op-res (intersect-operator-policy manifest (:operator-policy event))]
              (cond
                (not (:ok? op-res))
                (fail (:error op-res) (:detail op-res))

                (and existing (not= (:authority vres) (get-in existing [:active :authority])))
                (fail :plugin-service-id-already-installed
                      {:service-id svc :pinned-authority (get-in existing [:active :authority])})

                (and existing (<= (:version manifest) (get-in existing [:active :manifest :version])))
                (fail :plugin-version-downgrade-rejected
                      {:service-id svc
                       :current-version (get-in existing [:active :manifest :version])
                       :incoming-version (:version manifest)})

                :else
                (let [bundle {:manifest manifest
                              :manifest-cid (:manifest-cid vres)
                              :source-cid (:source-cid vres)
                              :authority (:authority vres)
                              :effective-capabilities (:effective-capabilities op-res)
                              :effective-bounds (:effective-bounds op-res)
                              :effective-caller-policy (:effective-caller-policy op-res)}
                      pricing-ov (when (map? (:pricing-override event)) (:pricing-override event))
                      entry (if existing
                              (-> existing
                                  (assoc :lkg (:active existing)
                                         :lkg-pricing-override (:pricing-override existing)
                                         :active bundle
                                         :pricing-override pricing-ov
                                         :in-flight nil
                                         :queue []))
                              (cond-> {:service-id svc
                                       :enabled? false
                                       :advertise? false
                                       :active bundle
                                       :lkg nil
                                       :lkg-pricing-override nil
                                       :kv-state nil
                                       :service-seq 0
                                       :in-flight nil
                                       :queue []
                                       :applied-req-ids {}
                                       :applied-order []}
                                pricing-ov (assoc :pricing-override pricing-ov)))
                      [st-c cancel-fx] (if existing
                                         (cancel-pending-for-service st svc existing)
                                         [st []])
                      st' (-> st-c
                              (assoc-in [:plugins svc] entry)
                              (bump-service-generation svc))]
                  [st' (into [{:effect :persist-plugin-pins
                               :installed-service-id svc
                               :pins (build-durable-pins (:plugins st'))}]
                             cancel-fx)])))))

        (:enable-plugin :disable-plugin :rollback-plugin :remove-plugin)
        (let [svc (:service-id event)
              p (get-in st [:plugins svc])
              ev-t (:type event)]
          (cond
            (nil? p) (fail :plugin-not-found {:service-id svc})
            (and (= :rollback-plugin ev-t) (nil? (:lkg p))) (fail :plugin-no-lkg-available {:service-id svc})
            :else
            (let [[st-c cancel-fx] (cancel-pending-for-service st svc p)
                  st1 (case ev-t
                        :remove-plugin (update st-c :plugins dissoc svc)
                        :enable-plugin (update-in st-c [:plugins svc]
                                                  #(cond-> (assoc % :enabled? true :in-flight nil :queue [])
                                                     (contains? event :advertise?)
                                                     (assoc :advertise? (boolean (:advertise? event)))))
                        :disable-plugin (update-in st-c [:plugins svc] assoc :enabled? false :in-flight nil :queue [])
                        :rollback-plugin (update-in st-c [:plugins svc] assoc
                                                    :active (:lkg p) :pricing-override (:lkg-pricing-override p)
                                                    :lkg nil :lkg-pricing-override nil :in-flight nil :queue []))
                  st' (bump-service-generation st1 svc)]
              [st' (into [{:effect :persist-plugin-pins :pins (build-durable-pins (:plugins st'))}] cancel-fx)])))

        :describe-plugins
        (let [pk (norm-pk (:sender event))]
          (cond
            (not (true? (:allow-describe? st)))
            (fail :plugin-describe-disabled {})

            (nil? pk)
            (fail :plugin-caller-unauthenticated {})

            :else
            (let [visible
                  (into []
                        (keep
                         (fn [[svc p]]
                           (when (:enabled? p)
                             (let [cp (get-in p [:active :effective-caller-policy])
                                   auth (authorize-plugin-caller
                                         cp {:sender pk
                                             :member-subnets (:member-subnets event)
                                             :dac (:dac event)
                                             :service-id svc
                                             :rotation-registry (:rotation-registry event)
                                             :revoked-ids (:revoked-ids event)})]
                               (when (:ok? auth)
                                 {:service-id svc
                                  :version (get-in p [:active :manifest :version])
                                  :ops (get-in p [:active :manifest :ops])})))))
                        (:plugins st))]
              [st [{:effect :send-plugin-describe :sender pk :plugins visible}]])))

        :admit-invoke
        (let [op (:op event)
              svc (parse-service-from-op op)
              p (when svc (get-in st [:plugins svc]))
              pk (norm-pk (:sender event))
              req-id (:req-id event)
              payload (or (:payload event) {})
              payload-bytes (fressian/encode-canonical payload)
              payload-sha (crypto/sha256-hex payload-bytes)]
          (cond
            (nil? svc)
            (fail :plugin-invalid-op {:op op})

            (nil? p)
            (fail :plugin-not-found {:service-id svc})

            (not (true? (:enabled? p)))
            (fail :plugin-disabled {:service-id svc})

            (not (some #(= op (:op %)) (get-in p [:active :manifest :ops])))
            (fail :plugin-op-not-registered {:service-id svc :op op})

            (not (and (string? req-id) (not (str/blank? req-id)) (<= (count req-id) 128)))
            (fail :plugin-missing-req-id {:service-id svc})

            (> (fressian/count-bytes payload-bytes) max-payload-bytes)
            (fail :plugin-payload-too-large {:service-id svc :max-bytes max-payload-bytes})

            (and (not (true? (:allow-paid-billing? st)))
                 (pos? (long (or (get-in p [:active :manifest :price-ech]) 0))))
            (fail :plugin-billing-not-wired {:service-id svc})

            :else
            (let [auth (authorize-plugin-caller
                        (get-in p [:active :effective-caller-policy])
                        {:sender pk
                         :member-subnets (:member-subnets event)
                         :dac (:dac event)
                         :service-id svc
                         :op op
                         :rotation-registry (:rotation-registry event)
                         :revoked-ids (:revoked-ids event)})]
              (if-not (:ok? auth)
                (fail (:error auth) (:detail auth))
                (let [idem-key [pk svc op req-id]
                      skip-idemp? (true? (:skip-idempotency? event))
                      cached (when-not skip-idemp? (get-in p [:applied-req-ids idem-key]))
                      pending-dup (when-not cached (find-pending-invoke p pk op req-id))
                      svc-gen (plugin-service-generation st svc)]
                  (cond
                    (and cached (= payload-sha (:payload-sha256 cached)))
                    [st [{:effect :return-cached-plugin-response
                          :service-id svc
                          :op op
                          :sender pk
                          :req-id req-id
                          :cached-response (:response cached)}]]

                    cached
                    (fail :plugin-idempotency-payload-mismatch
                          {:service-id svc :op op :sender pk :req-id req-id})

                    (and pending-dup (not= payload-sha (:payload-sha256 pending-dup)))
                    (fail :plugin-idempotency-payload-mismatch
                          {:service-id svc :op op :sender pk :req-id req-id :pending? true})

                    pending-dup
                    (fail :plugin-invoke-already-in-flight
                          {:service-id svc :op op :sender pk :req-id req-id})

                    (nil? (:in-flight p))
                    (let [next-seq (inc (long (or (:service-seq p) 0)))
                          req-rec {:req-id req-id :sender pk :op op :payload payload
                                   :payload-sha256 payload-sha :service-seq next-seq
                                   :service-generation svc-gen :skip-idempotency? skip-idemp?
                                   :now-ms (long (or (:now-ms event) 0))}
                          act (:active p)
                          st' (-> st
                                  (assoc-in [:plugins svc :in-flight] req-rec)
                                  (assoc-in [:plugins svc :service-seq] next-seq))]
                      [st' [(make-exec-invoke-fx
                             svc req-rec cur-gen svc-gen next-seq
                             (when (contains? (:effective-capabilities act) :cap/kv-scoped) (:kv-state p))
                             act)]])

                    (>= (count (:queue p)) max-service-queue)
                    (fail :plugin-service-busy {:service-id svc :queue-depth (count (:queue p))})

                    :else
                    (let [q-rec {:req-id req-id :sender pk :op op :payload payload
                                 :payload-sha256 payload-sha :service-generation svc-gen
                                 :skip-idempotency? skip-idemp? :now-ms (long (or (:now-ms event) 0))}]
                      [(update-in st [:plugins svc :queue] conj q-rec) []])))))))

        :complete-invoke
        (let [svc (:service-id event)
              p (get-in st [:plugins svc])
              inflight (:in-flight p)
              pk (norm-pk (:sender event))
              req-id (:req-id event)
              cur-sgen (plugin-service-generation st svc)
              ev-sgen (:service-generation event)]
          (cond
            ;; Per-service generation fence (H2b): enforces exact match whenever :service-generation is supplied
            ;; (all S4a-2 shell callers) or when live inflight was stamped under a prior service generation
            ;; (preserving legacy unit-test compat where :service-generation is omitted and inflight matches cur-sgen).
            (or (and (some? ev-sgen)
                     (or (not (integer? ev-sgen))
                         (not= (long ev-sgen) cur-sgen)
                         (and inflight
                              (some? (:service-generation inflight))
                              (not= (long ev-sgen) (long (:service-generation inflight))))))
                (and inflight
                     (some? (:service-generation inflight))
                     (not= (long (:service-generation inflight)) cur-sgen)))
            (fail :stale-generation-ignored
                  {:service-id svc
                   :event-service-gen ev-sgen
                   :current-service-gen cur-sgen
                   :event-type :complete-invoke})

            (or (nil? p) (nil? inflight) (not= req-id (:req-id inflight)) (not= pk (:sender inflight)))
            (fail :plugin-unknown-or-stale-completion {:service-id svc :req-id req-id})

            :else
            (let [op (:op inflight)
                  kv-granted? (contains? (get-in p [:active :effective-capabilities]) :cap/kv-scoped)
                  max-st-bytes (get-in p [:active :effective-bounds :max-state-bytes] default-state-bytes)
                  max-out-bytes (get-in p [:active :effective-bounds :max-output-bytes] default-output-bytes)
                  next-st (:next-state event)
                  redacted-data (when (true? (:ok? event))
                                  (peer-rpc/sanitize-repl-snapshot (or (:data event) {})))
                  output-too-big? (and (true? (:ok? event))
                                       (> (utf8-byte-len (pr-str redacted-data)) max-out-bytes))
                  next-st-too-big? (and (true? (:ok? event))
                                        (not output-too-big?)
                                        kv-granted?
                                        (some? next-st)
                                        (> (utf8-byte-len (pr-str next-st)) max-st-bytes))
                  eff-ok? (and (true? (:ok? event)) (not output-too-big?) (not next-st-too-big?))
                  eff-err (cond
                            output-too-big? :plugin-output-too-large
                            next-st-too-big? :plugin-state-too-large
                            (not eff-ok?) (or (:error event) :plugin-exec-failed)
                            :else nil)
                  resp (if eff-ok?
                         {:ok? true :data redacted-data}
                         {:ok? false :error eff-err})
                  result-sha (rpc-reg/canonical-payload-sha256 resp)
                  idem-key [pk svc op req-id]
                  [applied' order'] (if (true? (:skip-idempotency? inflight))
                                      [(:applied-req-ids p) (:applied-order p)]
                                      (evict-applied-ring
                                       (assoc (:applied-req-ids p)
                                              idem-key
                                              {:payload-sha256 (:payload-sha256 inflight)
                                               :response resp})
                                       (conj (:applied-order p) idem-key)))
                  q (:queue p)
                  [next-inflight rem-q next-seq next-exec-fx]
                  (if (seq q)
                    (let [head-q (first q)
                          nsq (inc (long (or (:service-seq p) 0)))
                          inf (assoc head-q :service-seq nsq :service-generation cur-sgen)]
                      [inf (vec (rest q)) nsq
                       [(make-exec-invoke-fx
                         svc head-q cur-gen cur-sgen nsq
                         (when kv-granted? (if (and eff-ok? (contains? event :next-state)) next-st (:kv-state p)))
                         (:active p))]])
                    [nil [] (:service-seq p) []])
                  p' (cond-> (-> p
                                 (assoc :in-flight next-inflight
                                        :queue rem-q
                                        :service-seq next-seq
                                        :applied-req-ids applied'
                                        :applied-order order'))
                       (and eff-ok? kv-granted? (contains? event :next-state))
                       (assoc :kv-state next-st))
                  st' (cond-> (assoc-in st [:plugins svc] p')
                        output-too-big? (inc-diag :plugin-output-too-large)
                        next-st-too-big? (inc-diag :plugin-state-too-large))
                  fx (cond-> [{:effect :send-peer-rpc-res
                               :service-id svc
                               :op op
                               :sender pk
                               :req-id req-id
                               :response resp}
                              (make-plugin-audit
                               {:service-id svc
                                :op op
                                :version (get-in p [:active :manifest :version])
                                :generation cur-gen
                                :caller pk
                                :req-id req-id
                                :payload-sha256 (:payload-sha256 inflight)
                                :result-sha256 result-sha
                                :ok? eff-ok?
                                :error eff-err
                                :steps (:steps event)
                                :alloc-bytes (:alloc-bytes event)
                                :duration-ms (:duration-ms event)
                                :now-ms (:now-ms event)})]
                       output-too-big?
                       (conj {:effect :diagnose :type :diagnose :reason :plugin-output-too-large :service-id svc})
                       next-st-too-big?
                       (conj {:effect :diagnose :type :diagnose :reason :plugin-state-too-large :service-id svc})
                       (seq next-exec-fx)
                       (into next-exec-fx))]
              [st' fx])))

        (fail :plugin-unknown-event {:event-type (:type event)})))))

(defn reload-durable-pins
  "Purely reloads persisted `plugins-pins.edn` entries at boot (`Prism L2` / `Lumen M1`).
   Verifies every manifest & source blob fail-closed via `:install-plugin` (+ `:enable-plugin`
   when `:enabled? true`). Any missing or tampered blob fails closed with a counted `:diagnose`
   and is NOT enabled. Returns `{:registry reg' :sources {scid src-str} :diagnostics [...]}`."
  [init-opts pins blob-lookup-fn now-ms]
  (let [ts (long (or now-ms 0))
        diags-of #(filterv (fn [f] (= :diagnose (:effect f))) %)]
    (reduce-kv
     (fn [{:keys [registry sources diagnostics]} svc pin]
       (let [mcid (norm-cid64 (:manifest-cid pin))
             scid (norm-cid64 (:source-cid pin))
             auth (norm-pk (:authority pin))
             sbytes (when scid (blob-lookup-fn scid))
             [reg1 fx1] (transition-plugin-registry
                         registry
                         {:type :install-plugin :manifest-bytes (when mcid (blob-lookup-fn mcid))
                          :expected-manifest-cid mcid :source-bytes sbytes
                          :expected-authority auth :actual-authority auth
                          :operator-policy (or (:operator-policy pin) {})
                          :pricing-override (:pricing-override pin) :now-ms ts})
             d1 (diags-of fx1)]
         (if (seq d1)
           {:registry reg1 :sources sources :diagnostics (into diagnostics d1)}
           (let [sstr (try (fressian/bytes->utf8 sbytes) (catch #?(:clj Throwable :cljs :default) _ nil))
                 [reg2 fx2] (if (true? (:enabled? pin))
                              (transition-plugin-registry
                               reg1 {:type :enable-plugin :service-id svc
                                     :advertise? (boolean (:advertise? pin)) :now-ms ts})
                              [reg1 []])]
             {:registry reg2
              :sources (if (string? sstr) (assoc sources scid sstr) sources)
              :diagnostics (into diagnostics (diags-of fx2))}))))
     {:registry (init-plugin-registry init-opts) :sources {} :diagnostics []}
     (or pins {}))))

(defn register-plugin-entry-in-gateway
  "Purely registers a single plugin registry entry into `gw-state`, preserving `:pricing-override`
   and `:advertise?` while keeping `:burn` `:recipient-principal` nil. Returns `[gw' fx]`."
  [gw entry]
  (let [b (:active entry)]
    (if-not (map? b)
      [gw []]
      (let [ov0 (if (map? (:pricing-override entry)) (:pricing-override entry) {})
            eff-p (long (if (some? (:price-ech ov0)) (:price-ech ov0) (or (get-in b [:manifest :price-ech]) 0)))
            eff-m (or (:settlement-mode ov0) (if (pos? eff-p) :escrow :burn))
            prov (:provider-principal gw)
            ov (cond-> (assoc ov0 :advertise? (boolean (:advertise? entry)))
                 (and (= :escrow eff-m) prov (nil? (:recipient-principal ov0)))
                 (assoc :recipient-principal prov))]
        (gw/transition-gateway gw {:type :register-service :service (resolve-plugin-service-spec b ov)})))))

(defn register-reloaded-plugins-in-gateway
  "BIP-057 Phase 1b/2 (`Nexus H1`, `Lumen L1`): Purely registers all reloaded plugins from `registry`
   into `gw-state` at boot, preserving each plugin's persisted `:pricing-override` and `:advertise?`
   so paid plugins NEVER fall back to free execution across restart, and `:burn` plugins keep
   `nil` `:recipient-principal` (preserving exact `:descriptor-hash`).
   Returns `{:gateway gw' :diagnostics [...]}`."
  [gw-state registry]
  (reduce-kv
   (fn [{:keys [gateway diagnostics]} _svc entry]
     (let [[gw' fx] (register-plugin-entry-in-gateway gateway entry)]
       {:gateway gw' :diagnostics (into diagnostics (filter #(= :diagnose (:effect %))) fx)}))
   {:gateway (or gw-state (gw/init-gateway-state {})) :diagnostics []}
   (or (:plugins registry) {})))
