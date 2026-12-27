(ns bitecho.transport.sci-plugin
  "BIP-056 Wave 2: Lazy-Loaded Synchronously Metered SCI Sandbox Plugin Evaluator.

   Security & Isolation Invariants:
   - Loaded ONLY by Node/JVM shells (`node_main.cljs`, `shell/light_node.clj`) and tests;
     NEVER statically required by `light_node/core.cljc`, `peer_rpc.cljc`, or browser-base
     (`FEAT-BROWSER-BUNDLE-SCI-SPLIT` safe).
   - Zero top-level atoms (`Rule 4`); uses invocation-scoped `plugin-rpc/make-meter`.
   - Re-validates source via `plugin-rpc/validate-plugin-source` fail-closed before `sci/init`.
   - Wraps every top-level `defn` with synchronous `__enter__`/`__exit__` depth + step +
     wall-clock checks, binds metered `clojure.core`/`clojure.string` wrappers (strict vector
     `concat`/`keys`/`vals`, literal-substring-only `split`, synchronous `alloc!` accounting),
     and denies all escape/unbounded symbols as defense-in-depth.
   - Binds ONLY operator-granted capabilities (`:cap/snapshot-ro` PII-stripped,
     `:cap/artifact-ro` CID-XOR-path + operator+caller subnet/prefix scoped)."
  (:require [bitecho.fressian :as fressian]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.plugin-rpc :as prpc]
            [clojure.string :as str]
            [clojure.walk :as walk]
            [sci.core :as sci]))

(defn- now-ms-default
  []
  #?(:clj (System/currentTimeMillis)
     :cljs (.now js/Date)))

(defn- utf8-byte-len
  [s]
  (fressian/count-bytes (fressian/utf8->bytes (str (or s "")))))

(def ^:private defense-in-depth-deny
  "Defense-in-depth `:deny` list in `sci/init` complementing static AST validation."
  ['eval 'load-string 'load-file 'resolve 'ns-resolve 'intern 'alter-var-root
   'apply 'comp 'partial 'memoize 'delay 'force 'future 'pmap 'pcalls 'pvalues
   'agent 'atom 'swap! 'reset! 'set! 'volatile! 'vswap! 'vreset!
   'loop 'recur 'while 'range 'repeat 'repeatedly 'iterate 'cycle 'trampoline
   'dotimes 'doseq 'dorun 'doall 'lazy-seq 'for 'letfn 'reductions 'tree-seq
   'eduction 'sequence 'bigint 'bigdec 're-find 're-matches 're-seq 're-pattern
   'clojure.string/replace 'clojure.string/replace-first
   'slurp 'spit 'read-string 'read 'prn 'println 'print])

(defn- wrap-defn-form
  "Transforms `(defn name [params] body...)` into a depth/step/deadline metered `defn`."
  [form]
  (let [fn-name (second form)
        rest1 (nnext form)
        [params body] (if (string? (first rest1))
                        [(second rest1) (nnext rest1)]
                        [(first rest1) (next rest1)])]
    (list 'defn fn-name params
          (list '__enter__)
          (list 'try
                (cons 'do body)
                (list 'finally (list '__exit__))))))

(defn- build-metered-namespaces
  [meter now-fn]
  (let [step-tick! (fn
                     ([] (prpc/meter-step! meter 1 (now-fn)))
                     ([n] (prpc/meter-step! meter n (now-fn))))
        alloc-val! (fn [v]
                     (prpc/meter-alloc! meter (max 8 (utf8-byte-len (pr-str v))))
                     v)
        enter! (fn []
                 (step-tick! 1)
                 (let [st (vswap! (:state meter) update :depth inc)
                       max-d (get-in meter [:bounds :max-call-depth] prpc/default-call-depth)]
                   (when (> (:depth st) max-d)
                     (vswap! (:state meter) update :depth dec)
                     (throw (ex-info "Plugin call depth exceeded"
                                     {:error :plugin-call-depth-limit
                                      :depth (:depth st)
                                      :max-call-depth max-d})))))
        exit! (fn [] (vswap! (:state meter) update :depth dec) nil)
        wrap-m (fn [f] (fn [& xs] (step-tick! 1) (apply f meter xs)))
        wrap-a (fn [f] (fn [& xs] (step-tick! 1) (alloc-val! (apply f xs))))
        wrap-s (fn [f] (fn [& xs] (step-tick! 1) (apply f xs)))
        m-into (fn [to from]
                 (step-tick! 1)
                 (reduce (fn [acc elem]
                           (step-tick! 1)
                           (prpc/meter-alloc! meter (max 8 (utf8-byte-len (pr-str elem))))
                           (conj acc elem))
                         to from))
        m-reduce (fn
                   ([f coll]
                    (step-tick! 1)
                    (if (empty? coll) (f) (prpc/metered-reduce meter f (first coll) (rest coll))))
                   ([f init coll]
                    (step-tick! 1)
                    (prpc/metered-reduce meter f init coll)))
        str-ns (merge (into {} (map (fn [[k f]] [k (wrap-a f)]))
                            [['lower-case str/lower-case] ['upper-case str/upper-case] ['trim str/trim]])
                      (into {} (map (fn [[k f]] [k (wrap-s f)]))
                            [['starts-with? str/starts-with?] ['ends-with? str/ends-with?] ['includes? str/includes?]])
                      {'split (wrap-m prpc/metered-split)})
        core-ns (merge str-ns
                       {'__enter__ enter! '__exit__ exit! 'reduce m-reduce
                        'into m-into 'vec #(m-into [] %)}
                       (into {} (map (fn [[k f]] [k (wrap-m f)]))
                             [['str prpc/metered-str] ['concat prpc/metered-concat]
                              ['keys prpc/metered-keys] ['vals prpc/metered-vals]
                              ['mapv prpc/metered-mapv] ['filterv prpc/metered-filterv]])
                       (into {} (map (fn [[k f]] [k (wrap-a f)]))
                             [['assoc assoc] ['assoc-in assoc-in] ['conj conj] ['merge merge] ['subs subs]]))]
    {'clojure.core core-ns
     'clojure.string str-ns}))

(defn- build-plugin-caps
  [{:keys [capabilities snapshot artifact-ro-fn operator-artifact-policy caller-authorized-subnets]}]
  (let [caps (set (or capabilities #{:cap/none}))]
    (cond-> {}
      (contains? caps :cap/snapshot-ro)
      (assoc :snapshot (prpc/sanitize-plugin-snapshot (or snapshot {})))

      (and (contains? caps :cap/artifact-ro) (fn? artifact-ro-fn))
      (assoc :artifact-ro
             (fn [req]
               (let [scoped (prpc/scope-artifact-ro-request
                             operator-artifact-policy
                             caller-authorized-subnets
                             req)]
                 (if-not (:ok? scoped)
                   scoped
                   (artifact-ro-fn scoped))))))))

(defn eval-plugin-invocation
  "Evaluates a validated BIP-056 plugin `(handler-symbol ctx payload)` inside an
   isolated, synchronously metered SCI sandbox.
   Returns `{:ok? true :data {...} :next-state ... :steps n :alloc-bytes b :duration-ms ms}`
   or fail-closed `{:ok? false :error kw :detail ... :steps n :alloc-bytes b :duration-ms ms}`."
  [{:keys [source handler-symbol ctx payload bounds capabilities snapshot
           artifact-ro-fn operator-artifact-policy caller-authorized-subnets
           now-ms-fn]}]
  (let [now-fn (or now-ms-fn now-ms-default)
        t0 (long (now-fn))
        hsym (or handler-symbol "handle")
        val-res (prpc/validate-plugin-source source hsym)]
    (if-not (:ok? val-res)
      {:ok? false
       :error (:error val-res)
       :detail (:detail val-res)
       :steps 0
       :alloc-bytes 0
       :duration-ms (max 0 (- (long (now-fn)) t0))}
      (let [eff-bounds (prpc/clamp-plugin-bounds bounds)
            meter (assoc (prpc/make-meter eff-bounds)
                         :deadline-ms (+ t0 (:max-eval-ms eff-bounds)))
            read-res (prpc/safe-read-forms source prpc/max-source-bytes)
            wrapped-forms (mapv wrap-defn-form (:forms read-res))
            caps-map (build-plugin-caps
                      {:capabilities capabilities
                       :snapshot snapshot
                       :artifact-ro-fn artifact-ro-fn
                       :operator-artifact-policy operator-artifact-policy
                       :caller-authorized-subnets caller-authorized-subnets})
            eff-ctx (assoc (or ctx {}) :caps caps-map)
            sci-ctx (sci/init {:namespaces (build-metered-namespaces meter now-fn)
                               :deny defense-in-depth-deny
                               :classes {}})
            err-res (fn [err stats dur detail]
                      (cond-> {:ok? false :error err :steps (:steps stats)
                               :alloc-bytes (:alloc-bytes stats) :duration-ms dur}
                        detail (assoc :detail detail)))
            ex-err (fn [err e]
                     (err-res err (prpc/meter-stats meter) (max 0 (- (long (now-fn)) t0))
                              (peer-rpc/sanitize-error-detail #?(:clj (.getMessage e) :cljs (.-message e)))))]
        (try
          (doseq [f wrapped-forms]
            (sci/eval-form sci-ctx f))
          (let [handler-fn (sci/eval-form sci-ctx (symbol hsym))
                raw-res (handler-fn eff-ctx (or payload {}))
                stats (prpc/meter-stats meter)
                dur (max 0 (- (long (now-fn)) t0))]
            (cond
              (not (map? raw-res)) (err-res :plugin-invalid-return stats dur nil)
              (not (true? (:ok? raw-res)))
              (err-res (if (keyword? (:error raw-res)) (:error raw-res) :plugin-exec-failed) stats dur nil)
              :else
              (let [san-data (peer-rpc/sanitize-repl-snapshot (or (:data raw-res) {}))]
                (if (> (utf8-byte-len (pr-str san-data)) (:max-output-bytes eff-bounds))
                  (err-res :plugin-output-too-large stats dur nil)
                  (cond-> {:ok? true :data san-data :steps (:steps stats)
                           :alloc-bytes (:alloc-bytes stats) :duration-ms dur}
                    (contains? raw-res :next-state)
                    (assoc :next-state
                           (walk/postwalk #(if (fressian/bytes? %) (fressian/bytes->hex %) %)
                                          (:next-state raw-res))))))))
          (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
            (ex-err (or (:error (ex-data e)) :plugin-eval-error) e))
          (catch #?(:clj Throwable :cljs :default) e
            (ex-err :plugin-eval-error e)))))))
