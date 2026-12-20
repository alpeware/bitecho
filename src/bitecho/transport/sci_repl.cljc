(ns bitecho.transport.sci-repl
  "BIP-053 PR 1: Tiered Sandboxed SCI REPL Evaluator (Lazy-Loaded, Zero Edits to `economy/puzzle.cljc`).

   Security & Resource Bounds:
   - Enforces max source bytes (`16 KiB`), AST form/node cap (`<= 512` nodes), and rejects
     unbounded recursion/loop constructs (`loop`, `recur`, `while`, `iterate`, `repeat`,
     `repeatedly`, `cycle`, `trampoline`, `eval`, `load-string`, `resolve`, `ns-resolve`)
     at parse time so a non-terminating expression can NEVER wedge the serve loop (`Axiom M1`).
   - Enforces runtime host-fn fuel counter (`:max-steps`) + wall-clock deadline (`:max-eval-ms`).
   - Binds ONLY immutable secret-redacted snapshots (`peer-rpc/sanitize-repl-snapshot`) and
     tier-scoped safe `bitecho.repl/*` functions (`:readonly`, `:browser-diag`, `:devops-ro`,
     `:devops-admin`).
   - Caps serialized output (`<= 64 KiB`, `:truncated? true`) and scrubs secrets from outputs.
   - Auto-registers into `bitecho.economy.puzzle-ops/register-repl-runtime!` (0 new atoms)."
  (:require [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.string :as str]
            [edamame.core :as edamame]
            [sci.core :as sci]))

(def ^:const ^{:doc "Maximum AST node count accepted by the sandboxed SCI REPL."}
  max-ast-nodes 512)

(def ^:private forbidden-repl-symbols
  "Symbols rejected statically at AST validation time to prevent unbounded loops/recursion/escape."
  #{'loop 'recur 'while 'iterate 'repeat 'repeatedly 'cycle 'trampoline
    'range 'dotimes 'doseq 'dorun 'doall 'lazy-seq 'for 'letfn
    'reductions 'tree-seq 'eduction 'sequence 'realized?
    'eval 'load-string 'load-file 'resolve 'ns-resolve 'intern 'alter-var-root
    'def 'defn 'defn- 'defmacro 'defonce 'fn 'fn* 'set! 'swap! 'reset! 'atom
    'agent 'future 'pmap 'pcalls 'pvalues 'Thread 'System 'Runtime 'ProcessBuilder
    'js/eval 'js/Function 'js/window 'js/globalThis 'js/process 'js/require})

(defn- validate-repl-ast
  "Walks parsed EDN/Clojure AST checking node count <= `max-ast-nodes` and rejecting
   forbidden unbounded/escape symbols. Returns `{:ok? true :nodes n}` or `{:ok? false :error ...}`."
  [form]
  (let [walk (fn walk [node cnt]
               (let [c1 (inc cnt)]
                 (cond
                   (> c1 max-ast-nodes)
                   {:ok? false :error :sci-eval-ast-limit}

                   (symbol? node)
                   (let [ns-part (namespace node)]
                     (if (or (contains? forbidden-repl-symbols node)
                             (contains? forbidden-repl-symbols (symbol (name node)))
                             (and ns-part (contains? forbidden-repl-symbols (symbol ns-part)))
                             (and ns-part (str/starts-with? ns-part "js"))
                             (and ns-part (str/starts-with? ns-part "java")))
                       {:ok? false :error :sci-eval-forbidden-symbol :symbol (str node)}
                       {:ok? true :nodes c1}))

                   (coll? node)
                   (reduce (fn [acc elem]
                             (if-not (:ok? acc)
                               (reduced acc)
                               (walk elem (:nodes acc))))
                           {:ok? true :nodes c1}
                           node)

                   :else
                   {:ok? true :nodes c1})))]
    (walk form 0)))

(defn- now-ms []
  #?(:clj (System/currentTimeMillis)
     :cljs (.now js/Date)))

(defn- utf8-byte-len [s]
  #?(:clj (alength (.getBytes ^String s "UTF-8"))
     :cljs (.-length (.encode (js/TextEncoder.) s))))

(defn- bound-host-string
  "Caps raw host-op output string to `max-bytes` BEFORE secret redaction (`Axiom L2`)."
  [s max-bytes]
  (let [txt (str (or s ""))
        cap (long (max 256 (min peer-rpc/max-sci-output-bytes (long (or max-bytes peer-rpc/max-sci-output-bytes)))))]
    (if (> (count txt) cap)
      (subs txt 0 cap)
      txt)))

(defn- make-metered-fn
  [steps-atom max-steps deadline-ms f]
  (fn [& args]
    (let [n (swap! steps-atom inc)]
      (when (> n max-steps)
        (throw (ex-info "SCI REPL step limit exceeded" {:error :sci-eval-step-limit :steps n})))
      (when (> (now-ms) deadline-ms)
        (throw (ex-info "SCI REPL wall-clock timeout" {:error :sci-eval-timeout})))
      (let [res (apply f args)]
        (when (> (now-ms) deadline-ms)
          (throw (ex-info "SCI REPL wall-clock timeout" {:error :sci-eval-timeout})))
        res))))

(defn- build-repl-ns
  "Constructs tier-scoped `bitecho.repl` namespace bindings over an immutable sanitized snapshot."
  [tier snapshot host-ops steps-atom max-steps deadline-ms max-output-bytes]
  (let [rank (get peer-rpc/tier-rank tier 0)
        wrap (fn [f] (make-metered-fn steps-atom max-steps deadline-ms f))
        snap (peer-rpc/sanitize-repl-snapshot snapshot)
        ro-fns {'status (wrap (fn [] (get snap :status {})))
                'peers (wrap (fn [] (get snap :peers {})))
                'diagnostics (wrap (fn [] (get snap :diagnostics {})))
                'epoch (wrap (fn [] (long (or (get snap :epoch) (get-in snap [:status :finalized-epoch]) 0))))
                'subnets (wrap (fn [] (vec (or (get snap :subnets) []))))
                'version (wrap (fn [] (str (or (get snap :version) "unknown"))))
                'help (wrap (fn [] {:tier tier
                                    :ops (cond-> [:status :peers :diagnostics :epoch :subnets :version :help]
                                           (>= rank 2) (into [:webrtc-stats :transport-state :storage-meta :keybox-meta])
                                           (>= rank 3) (into [:host-metrics :service-status :log-tail])
                                           (>= rank 4) (into [:devops-admin]))}))}
        browser-fns (when (>= rank 2)
                      {'webrtc-stats (wrap (fn [] (get snap :webrtc-stats {})))
                       'transport-state (wrap (fn [] (get snap :transport-state {})))
                       'storage-meta (wrap (fn [] (get snap :storage-meta {})))
                       'keybox-meta (wrap (fn [] (get snap :keybox-meta {})))})
        devops-ro-fns (when (>= rank 3)
                        {'host-metrics (wrap (fn [] (if-let [f (:host-metrics host-ops)]
                                                      (peer-rpc/sanitize-repl-snapshot (f))
                                                      (get snap :host-metrics {}))))
                         'service-status (wrap (fn [svc]
                                                 (if-not (contains? peer-rpc/allowed-devops-services svc)
                                                   {:ok? false :error :devops-admin-service-not-allowed}
                                                   (if-let [f (:service-status host-ops)]
                                                     (peer-rpc/sanitize-repl-snapshot (f svc))
                                                     {:ok? false :error :host-op-not-configured}))))
                         'log-tail (wrap (fn
                                           ([] (if-let [f (:log-tail host-ops)]
                                                 (peer-rpc/redact-string-secrets
                                                  (bound-host-string (f 50) max-output-bytes))
                                                 ""))
                                           ([n] (let [lim (peer-rpc/clamp-long n 1 200 50)]
                                                  (if-let [f (:log-tail host-ops)]
                                                    (peer-rpc/redact-string-secrets
                                                     (bound-host-string (f lim) max-output-bytes))
                                                    "")))))})
        devops-admin-fns (when (>= rank 4)
                           {'devops-admin (wrap (fn [op-map]
                                                  (let [v (peer-rpc/validate-devops-admin-op op-map)]
                                                    (if-not (:ok? v)
                                                      v
                                                      (if-let [f (:exec-devops-admin host-ops)]
                                                        (peer-rpc/sanitize-repl-snapshot (f v))
                                                        {:ok? false :error :devops-admin-executor-not-configured})))))})]
    (merge ro-fns browser-fns devops-ro-fns devops-admin-fns)))

(defn eval-repl
  "Evaluates a single sandboxed SCI REPL expression under `tier` against an immutable
   secret-redacted `snapshot` and optional `host-ops`.
   Returns `{:ok? true :result ... :truncated? bool :steps n :duration-ms ms}`
   or fail-closed `{:ok? false :error ... :detail ...}`."
  [{:keys [expr tier snapshot host-ops bounds]}]
  (let [t0 (now-ms)
        {:keys [max-eval-ms max-steps max-output-bytes]} (peer-rpc/clamp-eval-bounds bounds)]
    (cond
      (not (contains? peer-rpc/valid-sci-tiers tier))
      {:ok? false :error :invalid-sci-tier :tier tier}

      (or (not (string? expr)) (str/blank? expr))
      {:ok? false :error :missing-sci-expr}

      (> (utf8-byte-len expr) peer-rpc/max-sci-source-bytes)
      {:ok? false :error :sci-expr-too-large :max-bytes peer-rpc/max-sci-source-bytes}

      :else
      (let [parsed (try
                     (let [forms (edamame/parse-string-all expr)]
                       (if (= 1 (count forms))
                         {:ok? true :form (first forms)}
                         {:ok? false :error :sci-eval-multiple-forms}))
                     (catch #?(:clj Throwable :cljs :default) e
                       {:ok? false
                        :error :sci-eval-parse-error
                        :detail (peer-rpc/sanitize-error-detail
                                 (#?(:clj .getMessage :cljs .-message) e))}))]
        (if-not (:ok? parsed)
          parsed
          (let [ast-chk (validate-repl-ast (:form parsed))]
            (if-not (:ok? ast-chk)
              ast-chk
              (let [steps-atom (atom 0)
                    deadline-ms (+ t0 max-eval-ms)
                    repl-ns (build-repl-ns tier snapshot host-ops steps-atom max-steps deadline-ms max-output-bytes)
                    ctx (sci/init {:namespaces {'bitecho.repl repl-ns
                                                'repl repl-ns}
                                   :deny '[loop recur while iterate repeat repeatedly cycle trampoline
                                           range dotimes doseq dorun doall lazy-seq for letfn
                                           reductions tree-seq eduction sequence realized?
                                           eval load-string resolve ns-resolve intern alter-var-root
                                           def defn defn- defmacro defonce fn set! swap! reset! atom
                                           slurp spit]})]
                (try
                  (let [raw-val (sci/eval-form ctx (:form parsed))
                        _ (when (> (now-ms) deadline-ms)
                            (throw (ex-info "SCI REPL wall-clock timeout" {:error :sci-eval-timeout})))
                        clean-val (peer-rpc/sanitize-repl-snapshot raw-val)
                        printed (peer-rpc/redact-string-secrets (pr-str clean-val))
                        out-bytes (utf8-byte-len printed)
                        trunc? (> out-bytes max-output-bytes)
                        final-str (if trunc?
                                    (subs printed 0 (min (count printed) max-output-bytes))
                                    printed)]
                    {:ok? true
                     :result (if trunc? final-str clean-val)
                     :result-str final-str
                     :truncated? trunc?
                     :steps @steps-atom
                     :duration-ms (max 0 (- (now-ms) t0))})
                  (catch #?(:clj Throwable :cljs :default) e
                    (let [ed (ex-data e)
                          err-k (or (:error ed) :sci-eval-runtime-error)]
                      {:ok? false
                       :error err-k
                       :detail (peer-rpc/sanitize-error-detail
                                (peer-rpc/redact-string-secrets
                                 (or (#?(:clj .getMessage :cljs .-message) e) (str e))))
                       :steps @steps-atom
                       :duration-ms (max 0 (- (now-ms) t0))})))))))))))

;; Auto-register into existing puzzle-ops/sci-runtime-atom (0 new atoms!)
(puzzle-ops/register-repl-runtime! eval-repl)
