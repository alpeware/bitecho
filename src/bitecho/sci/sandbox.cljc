(ns bitecho.sci.sandbox
  "Layer-3 Unified Metered SCI & Edamame Sandbox (`BIP-082-W2b` & `FEAT-BROWSER-BUNDLE-SCI-SPLIT`):
   Consolidates ChiaLisp-style content-addressed puzzle canonicalization & evaluation,
   `#9` isolated fuel-bounded behavior-CID execution + deterministic tx-trace replay,
   tiered E2EE SCI REPL evaluation (`BIP-053`), and static acyclic AST validation +
   synchronously metered plugin evaluation (`BIP-056`).

   Hard Invariants:
   - Never statically required by `bitecho.browser-main`; registers `defmethod` handlers
     into `bitecho.schema/dispatch-sci-op` when loaded (`requiring-resolve` on JVM,
     eager on Node CLI, lazy `/app/bitecho-sci.js` on Browser).
   - 0 atoms, 1 invocation-local `let`-bound `(volatile! ...)` fuel box shared across
     puzzle, REPL, and plugin evaluators, 0 wall-clock/RNG calls, 0 I/O, 0 upward requires."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.grant :as grant]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.walk :as walk]
            [edamame.core :as edamame]
            [sci.core :as sci]))

;; =============================================================================
;; 1. Single Invocation-Local Fuel Meter (`<= 1` `volatile!` in entire namespace)
;; =============================================================================

(defn- make-fuel-box
  "Allocates an invocation-scoped fuel counter box (`{:steps 0 :depth 0 :alloc-bytes 0}`)."
  []
  (let [box (volatile! {:steps 0 :depth 0 :alloc-bytes 0})]
    box))

(defn make-meter
  "Creates an invocation-scoped synchronous meter tracking `:steps`, `:depth`, `:alloc-bytes`,
   and optional `:deadline-ms`."
  [bounds]
  {:bounds (schema/clamp-plugin-bounds bounds)
   :state (make-fuel-box)})

(defn meter-stats
  "Returns a snapshot map `{:steps :depth :alloc-bytes}` from `meter`."
  [meter]
  (vswap! (:state meter) identity))

(defn meter-step!
  "Synchronously increments step count and enforces `:max-steps` (and optional `:now-ms` deadline)."
  ([meter] (meter-step! meter 1 nil))
  ([meter n] (meter-step! meter n nil))
  ([meter n now-ms]
   (let [st (vswap! (:state meter) update :steps + (long n))
         max-s (get-in meter [:bounds :max-steps] schema/default-steps)
         deadline (:deadline-ms meter)]
     (when (> (:steps st) max-s)
       (throw (ex-info "Plugin step budget exceeded"
                       {:error :plugin-step-limit :steps (:steps st) :max-steps max-s})))
     (when (and deadline now-ms (> (long now-ms) (long deadline)))
       (throw (ex-info "Plugin deadline exceeded" {:error :plugin-eval-timeout})))
     st)))

(defn meter-alloc!
  "Synchronously accounts `delta-bytes` against `:max-alloc-bytes`, aborting on overflow."
  [meter delta-bytes]
  (let [d (max 0 (long delta-bytes))
        st (vswap! (:state meter) update :alloc-bytes + d)
        max-a (get-in meter [:bounds :max-alloc-bytes] schema/default-plugin-alloc-bytes)]
    (when (> (:alloc-bytes st) max-a)
      (throw (ex-info "Plugin allocation budget exceeded"
                      {:error :plugin-alloc-limit :alloc-bytes (:alloc-bytes st) :max-alloc-bytes max-a})))
    st))

(defn with-metered-call
  "Wraps a `defn` invocation enforcing `:max-call-depth` and incrementing `:steps`."
  [meter f]
  (meter-step! meter 1)
  (let [st (vswap! (:state meter) update :depth inc)
        max-d (get-in meter [:bounds :max-call-depth] schema/default-plugin-call-depth)]
    (when (> (:depth st) max-d)
      (vswap! (:state meter) update :depth dec)
      (throw (ex-info "Plugin call depth exceeded"
                      {:error :plugin-call-depth-limit :depth (:depth st) :max-call-depth max-d})))
    (try
      (f)
      (finally
        (vswap! (:state meter) update :depth dec)))))

(defn metered-str
  "Synchronous metered `str` accounting output UTF-8 bytes."
  [meter & xs]
  (meter-step! meter (max 1 (count xs)))
  (let [res (apply str xs)]
    (meter-alloc! meter (max 1 (fressian/utf8-byte-len res)))
    res))

(defn- metered-push!
  [meter acc x]
  (meter-step! meter 1)
  (meter-alloc! meter (max 8 (fressian/utf8-byte-len (pr-str x))))
  (conj acc x))

(defn metered-concat
  "Strictly realized vector `concat` accounted inside `meter-step!` and `meter-alloc!`."
  [meter & colls]
  (meter-step! meter 1)
  (reduce (fn [acc coll] (reduce #(metered-push! meter %1 %2) acc coll)) [] colls))

(defn metered-keys
  "Strictly realized vector `keys` accounted inside `meter-step!` and `meter-alloc!`."
  [meter m]
  (meter-step! meter 1)
  (reduce-kv (fn [acc k _] (metered-push! meter acc k)) [] (or m {})))

(defn metered-vals
  "Strictly realized vector `vals` accounted inside `meter-step!` and `meter-alloc!`."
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
              (do (meter-alloc! meter (max 8 (fressian/utf8-byte-len (pr-str elem)))) (conj acc elem))
              acc))
          [] coll))

(defn metered-reduce
  "Synchronous metered `reduce`."
  [meter f init coll]
  (meter-step! meter 1)
  (reduce (fn [acc elem] (meter-step! meter 1) (f acc elem)) init coll))

(defn metered-split
  "Literal-substring-only metered `split` rejecting regex delimiters fail-closed."
  [meter s delim]
  (meter-step! meter 1)
  (when-not (and (string? s) (string? delim))
    (throw (ex-info "Plugin split requires literal string delimiter"
                    {:error :plugin-split-literal-delimiter-required})))
  (let [dlen (count delim)
        slen (count s)]
    (if (zero? dlen)
      (do (meter-alloc! meter (max 1 (fressian/utf8-byte-len s))) [s])
      (loop [start 0 acc []]
        (meter-step! meter 1)
        (let [idx (str/index-of s delim start)
              part (subs s start (or idx slen))
              acc' (do (meter-alloc! meter (max 4 (fressian/utf8-byte-len part))) (conj acc part))]
          (if idx (recur (+ idx dlen) acc') acc'))))))

;; =============================================================================
;; 2. Content-Addressed Puzzle AST Canonicalizer & Metered SCI Puzzle Evaluator
;; =============================================================================

(def ^:private max-safe-puzzle-int 9007199254740991)
(def ^:private min-safe-puzzle-int -9007199254740991)

(defn- canonicalize-node
  [x]
  (cond
    (seq? x) [:list (mapv canonicalize-node x)]
    (vector? x) [:vec (mapv canonicalize-node x)]
    (set? x) [:set (vec (sort-by #(fressian/bytes->hex (fressian/encode-canonical %))
                                 (mapv canonicalize-node x)))]
    (map? x) [:map (vec (sort-by (fn [[k-node _]] (fressian/bytes->hex (fressian/encode-canonical k-node)))
                                 (map (fn [[k v]] [(canonicalize-node k) (canonicalize-node v)]) x)))]
    (symbol? x) [:sym (some-> (namespace x) str) (name x)]
    (keyword? x) [:kw (some-> (namespace x) str) (name x)]
    (integer? x) (long x)
    (string? x) (str x)
    :else x))

(defn- strip-strings-and-comments-for-scan
  [s]
  (let [n (count s)]
    (loop [i 0 in-str? false esc? false in-comment? false out (transient [])]
      (if (>= i n)
        (when-not in-str? (apply str (persistent! out)))
        (let [ch (subs s i (inc i))]
          (cond
            in-comment?
            (if (or (= ch "\n") (= ch "\r"))
              (recur (inc i) false false false (conj! out ch))
              (recur (inc i) false false true (conj! out " ")))
            in-str?
            (cond
              esc? (recur (inc i) true false false (conj! out " "))
              (= ch "\\") (recur (inc i) true true false (conj! out " "))
              (= ch "\"") (recur (inc i) false false false (conj! out " "))
              :else (recur (inc i) true false false (conj! out " ")))
            (= ch ";") (recur (inc i) false false true (conj! out " "))
            (= ch "\"") (recur (inc i) true false false (conj! out " "))
            :else (recur (inc i) false false false (conj! out ch))))))))

(defn- portable-numeric-token?
  [tok]
  (if-not (re-matches #"^[+-]?[0-9]+$" tok)
    false
    (let [digits (cond-> tok
                   (or (str/starts-with? tok "-") (str/starts-with? tok "+")) (subs 1)
                   true (str/replace #"^0+(?=[0-9])" ""))
          max-str "9007199254740991"
          len (count digits)
          max-len (count max-str)]
      (and (pos? len) (or (< len max-len) (and (= len max-len) (<= (compare digits max-str) 0)))))))

(defn- scan-non-portable-source-tokens
  [puzzle-source]
  (let [code (strip-strings-and-comments-for-scan puzzle-source)]
    (cond
      (nil? code) {:ok? false :error :non-portable-puzzle-ast :detail :unterminated-string}
      (str/includes? code "\\") {:ok? false :error :non-portable-puzzle-ast :detail :char-literal-forbidden}
      (re-find #"#[\(\"'=a-zA-Z_]|[`@~]" code) {:ok? false :error :non-portable-puzzle-ast :detail :reader-macro-forbidden}
      :else
      (let [tokens (remove str/blank? (str/split code #"[\s()\[\]{},]+"))]
        (if-let [bad-num (first (filter #(and (re-find #"^[+-]?[0-9]" %) (not (portable-numeric-token? %))) tokens))]
          {:ok? false :error :non-portable-puzzle-ast :detail :non-portable-number :token bad-num}
          {:ok? true})))))

(defn- canonicalize-coll-strict
  [items f]
  (reduce (fn [acc item]
            (if-not (:ok? acc)
              (reduced acc)
              (let [ri (f item)]
                (if (:ok? ri) (update acc :items conj (:node ri)) (reduced ri)))))
          {:ok? true :items []}
          items))

(defn- canonicalize-node-strict
  [x]
  (cond
    (nil? x) {:ok? true :node nil}
    (boolean? x) {:ok? true :node x}
    (string? x) {:ok? true :node (str x)}
    (keyword? x) {:ok? true :node [:kw (some-> (namespace x) str) (name x)]}
    (symbol? x) (if (= "fn*" (name x))
                  {:ok? false :error :non-portable-puzzle-ast :detail :fn-star-forbidden}
                  {:ok? true :node [:sym (some-> (namespace x) str) (name x)]})
    (integer? x) (let [n (long x)]
                   (if (and (>= n min-safe-puzzle-int) (<= n max-safe-puzzle-int))
                     {:ok? true :node n}
                     {:ok? false :error :non-portable-puzzle-ast :detail :int-out-of-safe-range}))
    (seq? x) (let [r (canonicalize-coll-strict x canonicalize-node-strict)]
               (if (:ok? r) {:ok? true :node [:list (:items r)]} r))
    (vector? x) (let [r (canonicalize-coll-strict x canonicalize-node-strict)]
                  (if (:ok? r) {:ok? true :node [:vec (:items r)]} r))
    (set? x) (let [r (canonicalize-coll-strict x canonicalize-node-strict)]
               (if (:ok? r)
                 {:ok? true :node [:set (vec (sort-by #(fressian/bytes->hex (fressian/encode-canonical %)) (:items r)))]}
                 r))
    (map? x) (let [r (canonicalize-coll-strict
                      x (fn [[k v]]
                          (let [rk (canonicalize-node-strict k)
                                rv (when (:ok? rk) (canonicalize-node-strict v))]
                            (if (and (:ok? rk) (:ok? rv))
                              {:ok? true :node [(:node rk) (:node rv)]}
                              (if-not (:ok? rk) rk rv)))))]
               (if (:ok? r)
                 {:ok? true :node [:map (vec (sort-by (fn [[kn _]] (fressian/bytes->hex (fressian/encode-canonical kn))) (:items r)))]}
                 r))
    :else {:ok? false :error :non-portable-puzzle-ast :detail :unsupported-node}))

(defn canonicalize-puzzle-ast-strict
  "Strict fail-closed cross-runtime AST canonicalizer preserving `:puzzle-ast-v1` (`BIP-059-CELL-SHADOW` D1)."
  [puzzle-source]
  (if-not (string? puzzle-source)
    {:ok? false :error :non-portable-puzzle-ast :detail :not-string}
    (let [lex (scan-non-portable-source-tokens puzzle-source)]
      (if-not (:ok? lex)
        lex
        (try
          (let [forms (edamame/parse-string-all puzzle-source {:all false :readers {} :dispatch {}})
                res (canonicalize-coll-strict forms canonicalize-node-strict)]
            (if (:ok? res) {:ok? true :ast [:puzzle-ast-v1 (:items res)]} res))
          (catch #?(:clj Throwable :cljs :default) _
            {:ok? false :error :non-portable-puzzle-ast :detail :parse-error}))))))

(defn puzzle-cid-strict
  "Computes canonical lowercase 64-char SHA-256 hex CID using strict cross-runtime AST validation."
  [puzzle-source]
  (let [ast-res (canonicalize-puzzle-ast-strict puzzle-source)]
    (if (:ok? ast-res)
      {:ok? true :cid (data/compute-cid (fressian/encode-canonical (:ast ast-res)))}
      ast-res)))

(defn- ast-canonicalize
  [puzzle-source]
  (platform/safe-try #(let [forms (edamame/parse-string-all (str puzzle-source) {:all true})]
                        [:puzzle-ast-v1 (mapv canonicalize-node forms)])))

(defn- ast-puzzle-cid
  [puzzle-source]
  (if (string? puzzle-source)
    (if-let [ast (ast-canonicalize puzzle-source)]
      (data/compute-cid (fressian/encode-canonical ast))
      (data/compute-cid (fressian/utf8->bytes (str/trim puzzle-source))))
    (data/compute-cid puzzle-source)))

(def ^:private metered-fn-macro
  (with-meta
    (fn [_&form _&env & decl]
      (let [has-name? (symbol? (first decl))
            fn-name (when has-name? (first decl))
            body (if has-name? (rest decl) decl)
            new-body (if (vector? (first body))
                       (list (concat [(first body)] ['(-bitecho-step! 1)] (rest body)))
                       (map #(concat [(first %)] ['(-bitecho-step! 1)] (rest %)) body))]
        (concat (if fn-name [(symbol "fn*") fn-name] [(symbol "fn*")]) new-body)))
    {:sci/macro true}))

(defn- build-puzzle-bindings
  [step! solution env-ctx max-bytes]
  (let [eid (schema/kget env-ctx :intent-id :escrow-id)
        to (schema/kget env-ctx :timeout-epoch :expires-epoch)
        norm-env (cond-> env-ctx
                   eid (assoc :intent-id eid :escrow-id eid)
                   to (assoc :timeout-epoch to :expires-epoch to))
        wrap-1 (fn [f] (fn [& args] (step! 1) (apply f args)))
        alloc (fn [f]
                (fn [& args]
                  (let [res (apply f args)
                        sz (cond (string? res) (count res) (coll? res) (count res) :else 1)]
                    (step! (max 1 sz))
                    (when (> sz max-bytes)
                      (throw (ex-info "Allocation limit exceeded" {:reason :puzzle-budget-exceeded :size sz})))
                    res)))
        coll (fn [f]
               (fn [cb & args]
                 (apply f (if (ifn? cb) (fn [& a] (step! 1) (apply cb a)) cb) args)))
        sha-fn (fn [x]
                 (step! 5)
                 (str/lower-case
                  (crypto/sha256-hex (cond (fressian/bytes? x) x
                                           (string? x) (fressian/utf8->bytes x)
                                           :else (fressian/encode-canonical x)))))
        sig-fn (fn [pubkey-hex msg-data sig-hex]
                 (step! 20)
                 (boolean (:ok? (principal/verify pubkey-hex msg-data sig-hex))))
        sla-verify-fn (fn [oracle-pubkey att]
                        (step! 25)
                        (platform/safe-try
                         #(let [pk (str (or (when (map? att) (:oracle-pubkey att)) oracle-pubkey))
                                att-ep (long (or (:epoch att) -1))
                                att-seq (long (or (:vault-seq att) -1))
                                score-bps (long (or (:score-bps att) -1))
                                sig (:signature att)
                                net-uri (str (:network-uri norm-env))
                                gen-cid (str (:network-genesis-cid norm-env))
                                vid (str (or (:vault-id att) (:vault-id norm-env)))
                                tuple (if (some? (:metric-id att))
                                        ["bitecho-sla-attestation-v1" net-uri gen-cid vid att-seq att-ep (str (:metric-id att)) score-bps]
                                        ["bitecho-sla-attestation-v1" net-uri gen-cid vid att-seq att-ep score-bps])]
                            (boolean (and (map? att) (= vid (str (:vault-id norm-env)))
                                          (= att-seq (long (or (:vault-seq norm-env) -2)))
                                          (<= 0 score-bps 10000) (string? sig)
                                          (:ok? (principal/verify pk (fressian/encode-canonical tuple) sig)))))
                         false))
        verdict-verify-fn (fn
                            ([verifier-pubkey sig-hex]
                             (step! 20)
                             (let [env-eid (:escrow-id norm-env)
                                   env-dh (or (:deliverable-hash norm-env) "")]
                               (if (or (not (string? env-eid)) (str/blank? env-eid))
                                 false
                                 (grant/verify-escrow-verdict-sig verifier-pubkey env-eid env-dh "PASS" sig-hex))))
                            ([verifier-pubkey verdict-or-opts sig-hex]
                             (step! 20)
                             (let [env-eid (:escrow-id norm-env)
                                   env-dh (or (:deliverable-hash norm-env) "")]
                               (cond
                                 (or (not (string? env-eid)) (str/blank? env-eid)) false
                                 (map? verdict-or-opts)
                                 (let [opt-eid (schema/kget verdict-or-opts :escrow-id :intent-id)
                                       opt-dh (:deliverable-hash verdict-or-opts)
                                       v (or (:verdict verdict-or-opts) "PASS")
                                       eid-ok? (if (some? opt-eid) (= (schema/normalize-hex opt-eid) (schema/normalize-hex env-eid)) true)
                                       dh-ok? (if (and (some? opt-dh) (schema/non-blank-str? env-dh))
                                                (= (schema/normalize-hex opt-dh) (schema/normalize-hex env-dh))
                                                true)]
                                   (boolean (and eid-ok? dh-ok? (grant/verify-escrow-verdict-sig verifier-pubkey env-eid env-dh v sig-hex))))
                                 :else (grant/verify-escrow-verdict-sig verifier-pubkey env-eid env-dh verdict-or-opts sig-hex))))
                            ([verifier-pubkey expected-eid verdict sig-hex]
                             (step! 20)
                             (let [env-eid (:escrow-id norm-env)
                                   env-dh (or (:deliverable-hash norm-env) "")]
                               (boolean (and (schema/non-blank-str? env-eid) (string? expected-eid)
                                             (= (schema/normalize-hex expected-eid) (schema/normalize-hex env-eid))
                                             (grant/verify-escrow-verdict-sig verifier-pubkey env-eid env-dh verdict sig-hex)))))
                            ([verifier-pubkey expected-eid expected-dh verdict sig-hex]
                             (step! 20)
                             (let [env-eid (:escrow-id norm-env)
                                   env-dh (or (:deliverable-hash norm-env) "")
                                   dh-match? (if (schema/non-blank-str? env-dh)
                                               (and (string? expected-dh) (= (schema/normalize-hex expected-dh) (schema/normalize-hex env-dh)))
                                               (= (or (schema/normalize-hex expected-dh) "") ""))]
                               (boolean (and (schema/non-blank-str? env-eid) (string? expected-eid)
                                             (= (schema/normalize-hex expected-eid) (schema/normalize-hex env-eid))
                                             dh-match?
                                             (grant/verify-escrow-verdict-sig verifier-pubkey env-eid env-dh verdict sig-hex))))))
        safe-range (fn [& args]
                     (let [n (case (count args)
                               1 (first args)
                               2 (- (second args) (first args))
                               3 (quot (- (second args) (first args)) (nth args 2))
                               0)]
                       (if (or (> (long n) 256) (< (long n) 0))
                         (throw (ex-info "Range size limit exceeded" {:reason :puzzle-budget-exceeded}))
                         (do (step! (inc (long n))) (apply range args)))))]
    (merge
     {'solution solution 'env norm-env 'escrow norm-env 'context norm-env
      '-bitecho-step! (fn [n] (step! (long n))) 'fn metered-fn-macro
      'sha256 sha-fn 'sha256-hex sha-fn 'verify-signature sig-fn 'verify-sig sig-fn
      'verify-sla-attestation sla-verify-fn 'verify-escrow-verdict verdict-verify-fn
      'verify-verdict verdict-verify-fn 'range safe-range}
     (into {} (map (fn [[k f]] [k (wrap-1 f)]))
           [['bytes= =] ['= =] ['not= not=] ['< <] ['<= <=] ['> >] ['>= >=]
            ['+ +] ['- -] ['* *] ['quot quot] ['mod mod] ['min min] ['max max] ['inc inc] ['dec dec]
            ['pos? pos?] ['zero? zero?] ['neg? neg?] ['even? even?] ['odd? odd?]
            ['true? true?] ['false? false?] ['nil? nil?] ['some? some?]
            ['number? number?] ['integer? integer?] ['string? string?] ['keyword? keyword?]
            ['map? map?] ['vector? vector?] ['set? set?] ['boolean boolean] ['not not]
            ['get get] ['get-in get-in] ['dissoc dissoc] ['select-keys select-keys]
            ['contains? contains?] ['keys keys] ['vals vals] ['count count] ['empty? empty?]
            ['seq seq] ['first first] ['second second] ['last last] ['rest rest] ['next next]
            ['nth nth] ['subvec subvec]])
     (into {} (map (fn [[k f]] [k (alloc f)]))
           [['assoc assoc] ['conj conj] ['into into] ['vec vec] ['set set]
            ['str str] ['subs subs] ['distinct distinct]])
     (into {} (map (fn [[k f]] [k (coll f)]))
           [['map map] ['mapv mapv] ['filter filter] ['filterv filterv]
            ['reduce reduce] ['every? every?] ['some some]]))))

(defn- to-cond-map
  [c]
  (cond
    (map? c) c
    (and (sequential? c) (contains? #{:release :refund} (first c)))
    (if (number? (second c))
      {:type (first c) :amount (second c) :receiver (nth c 2 nil)}
      {:type (first c) :receiver (second c) :amount (nth c 2 nil)})
    :else c))

(defn- normalize-conditions
  [res env-ctx]
  (let [vault-mode? (boolean (:vault-mode? env-ctx))]
    (cond
      (true? res)
      (if vault-mode?
        {:valid? false :error :vault-requires-explicit-conditions}
        {:valid? true :conditions [{:type :release :receiver (:receiver env-ctx) :amount (schema/long0 (:amount env-ctx))}]})

      (or (false? res) (nil? res))
      {:valid? false :error :puzzle-returned-false}

      (or (map? res) (vector? res) (seq? res))
      (let [raw-conds (cond (map? res) (or (:conditions res) [res])
                            (or (vector? res) (seq? res)) (vec res)
                            :else [res])
            conditions (mapv to-cond-map raw-conds)
            env-epoch (schema/long0 (:epoch env-ctx))
            env-amount (schema/long0 (:amount env-ctx))]
        (if-not (and (sequential? conditions) (seq conditions) (every? map? conditions))
          {:valid? false :error :invalid-puzzle-conditions}
          (loop [rem conditions out-conds []]
            (if (empty? rem)
              (if vault-mode?
                (let [total-out (reduce + 0 (map (comp long :amount) out-conds))]
                  (if (or (empty? out-conds) (not= total-out env-amount))
                    {:valid? false :error :vault-conservation-mismatch}
                    {:valid? true :conditions out-conds}))
                (let [final-outs (if (empty? out-conds)
                                   [{:type :release :receiver (:receiver env-ctx) :amount env-amount}]
                                   out-conds)
                      total-released (reduce + 0 (map (comp long :amount) final-outs))]
                  (if (> total-released env-amount)
                    {:valid? false :error :puzzle-overspend-violation}
                    (let [remainder (- env-amount total-released)]
                      {:valid? true
                       :conditions (cond-> final-outs
                                     (and (pos? remainder) (string? (:payer env-ctx)))
                                     (conj {:type :refund-remainder :receiver (:payer env-ctx) :amount remainder}))}))))
              (let [c (first rem)]
                (case (:type c)
                  (:assert-epoch-gte :assert-after-epoch)
                  (if (< env-epoch (long (or (:epoch c) (:min-epoch c) 0)))
                    {:valid? false :error :epoch-before-min}
                    (recur (rest rem) out-conds))

                  (:assert-epoch-lte :assert-before-epoch)
                  (if (> env-epoch (long (or (:epoch c) (:max-epoch c) max-safe-puzzle-int)))
                    {:valid? false :error :epoch-after-max}
                    (recur (rest rem) out-conds))

                  :assert-sig
                  (if-not (and (string? (:pubkey c)) (string? (:signature c))
                               (:ok? (principal/verify (:pubkey c) (schema/kget c :message :msg) (:signature c))))
                    {:valid? false :error :invalid-signature-condition}
                    (recur (rest rem) out-conds))

                  :assert-verdict
                  (let [env-eid (schema/kget env-ctx :escrow-id :intent-id)
                        env-dh (or (:deliverable-hash env-ctx) "")
                        opt-eid (schema/kget c :escrow-id :intent-id)
                        opt-dh (:deliverable-hash c)
                        exp-v (grant/normalize-verdict (or (:expected-verdict c) "PASS"))
                        sub-v (grant/normalize-verdict (if (contains? c :verdict) (:verdict c) exp-v))
                        eid-ok? (and (schema/non-blank-str? env-eid)
                                     (or (nil? opt-eid) (= (schema/normalize-hex opt-eid) (schema/normalize-hex env-eid))))
                        dh-ok? (or (nil? opt-dh) (str/blank? (str env-dh))
                                   (= (schema/normalize-hex opt-dh) (schema/normalize-hex env-dh)))]
                    (if-not (and eid-ok? dh-ok? (string? exp-v) (= exp-v sub-v)
                                 (grant/verify-escrow-verdict-sig (:pubkey c) env-eid env-dh exp-v (schema/kget c :signature :sig)))
                      {:valid? false :error :invalid-verdict-condition}
                      (recur (rest rem) out-conds)))

                  :assert-sha256
                  (let [raw-pre (schema/kget c :preimage :deliverable)
                        bs (cond (fressian/bytes? raw-pre) raw-pre
                                 (string? raw-pre) (fressian/utf8->bytes (str raw-pre))
                                 :else (fressian/encode-canonical raw-pre))]
                    (if (not= (str/lower-case (crypto/sha256-hex bs))
                              (str/lower-case (str (schema/kget c :hash :deliverable-hash))))
                      {:valid? false :error :hash-mismatch-condition}
                      (recur (rest rem) out-conds)))

                  :release
                  (let [recv (:receiver c)
                        amt (long (or (:amount c) (:value c) 0))]
                    (if-not (and (schema/non-blank-str? recv) (pos? amt))
                      {:valid? false :error :invalid-puzzle-conditions}
                      (recur (rest rem) (conj out-conds {:type :release :receiver recv :amount amt}))))

                  :allocate
                  (let [target-v (:target-vault-id c)
                        amt (long (or (:amount c) (:value c) 0))]
                    (cond
                      (not vault-mode?) {:valid? false :error :escrow-vault-condition-forbidden}
                      (not (and (schema/non-blank-str? target-v) (pos? amt))) {:valid? false :error :invalid-puzzle-conditions}
                      :else (recur (rest rem) (conj out-conds {:type :allocate :target-vault-id target-v :amount amt}))))

                  :relock
                  (let [amt (long (or (:amount c) (:value c) 0))
                        next-ph (:next-puzzle-hash c)]
                    (cond
                      (not vault-mode?) {:valid? false :error :escrow-vault-condition-forbidden}
                      (not (and (not (neg? amt)) (schema/non-blank-str? next-ph))) {:valid? false :error :invalid-puzzle-conditions}
                      :else (recur (rest rem) (conj out-conds {:type :relock :amount amt :next-puzzle-hash (schema/lower-trim next-ph)}))))

                  (:refund :refund-remainder)
                  (if vault-mode?
                    {:valid? false :error :vault-refund-forbidden}
                    (let [recv (or (:receiver c) (:payer env-ctx))
                          amt (long (or (:amount c) (:value c) 0))]
                      (if-not (and (schema/non-blank-str? recv) (pos? amt)
                                   (or (nil? (:payer env-ctx)) (= recv (:payer env-ctx))))
                        {:valid? false :error :invalid-puzzle-conditions}
                        (recur (rest rem) (conj out-conds {:type :refund :receiver recv :amount amt})))))

                  {:valid? false :error :invalid-puzzle-conditions}))))))

      :else {:valid? false :error :puzzle-returned-invalid-type})))

(def ^:private puzzle-denied-symbols
  ['loop 'recur 'while 'dotimes 'lazy-seq 'iterate 'repeat 'cycle
   'def 'defn 'defmacro 'eval 'load-string 'resolve 'requiring-resolve 'ns 'var
   'alter-var-root! 'future 'pcalls 'pmap 'agent 'atom 'ref
   'swap! 'reset! 'send 'send-off 'commute 'alter 'ref-set
   'volatile! 'vswap! 'vreset! 'rand 'rand-int 'rand-nth 'shuffle
   'slurp 'spit 'read-line 'pr 'prn 'print 'println])

(defn- run-metered-puzzle
  ([puzzle-source solution env-ctx] (run-metered-puzzle puzzle-source solution env-ctx nil))
  ([puzzle-source solution env-ctx opts]
   (let [max-steps (schema/long0 (:max-steps opts) schema/default-max-steps)
         max-bytes (schema/long0 (:max-bytes opts) schema/default-max-bytes)
         src-bytes (when (string? puzzle-source) (fressian/utf8->bytes puzzle-source))
         sol-bytes (platform/safe-try #(fressian/encode-canonical (or solution {})))]
     (cond
       (or (not (string? puzzle-source)) (nil? src-bytes) (> (fressian/count-bytes src-bytes) max-bytes)
           (nil? sol-bytes) (> (fressian/count-bytes sol-bytes) max-bytes))
       {:valid? false :error :puzzle-size-exceeded}

       (and (not (:strict-ast? opts)) (re-find #"(?:^|[(\s])fn\*(?:[)\s]|$)" puzzle-source))
       {:valid? false :error :puzzle-eval-error :message "fn* is not allowed"}

       (and (:strict-ast? opts) (not (:ok? (puzzle-cid-strict puzzle-source))))
       {:valid? false :error :non-portable-puzzle-ast :message "Puzzle failed strict portable AST validation"}

       (and (:puzzle-hash env-ctx)
            (let [computed (if (:strict-ast? opts) (:cid (puzzle-cid-strict puzzle-source)) (ast-puzzle-cid puzzle-source))]
              (not= computed (str/lower-case (:puzzle-hash env-ctx)))))
       {:valid? false :error :puzzle-hash-mismatch}

       :else
       (let [fuel-box (make-fuel-box)
             step! (fn [n]
                     (let [c (:steps (vswap! fuel-box update :steps + (long n)))]
                       (when (> c max-steps)
                         (throw (ex-info "Puzzle step budget exceeded" {:reason :puzzle-budget-exceeded :steps c})))))
             read-steps #(long (:steps (vswap! fuel-box identity)))
             sci-opts {:classes {}
                       :deny puzzle-denied-symbols
                       :bindings (build-puzzle-bindings step! solution env-ctx max-bytes)}]
         (try
           (let [ctx (sci/init sci-opts)
                 raw-res (sci/eval-string* ctx puzzle-source)
                 res (if (fn? raw-res) (raw-res (or env-ctx {}) (or solution {})) raw-res)]
             (assoc (normalize-conditions res env-ctx) :steps (read-steps)))
           (catch #?(:clj Throwable :cljs :default) e
             (let [d (ex-data e)
                   cause-d (when-let [c (ex-cause e)] (ex-data c))]
               (if (or (= :puzzle-budget-exceeded (:reason d))
                       (= :puzzle-budget-exceeded (:reason cause-d)))
                 {:valid? false :error :puzzle-budget-exceeded :steps (read-steps)}
                 {:valid? false :error :puzzle-eval-error :steps (read-steps) :message (schema/err-msg e)})))))))))

;; =============================================================================
;; 3. Isolated `#9` Fuel-Bounded Behavior-CID Executor & Deterministic Tx Replay
;; =============================================================================

(def forbidden-store-write-symbols
  "Symbol names representing host/store write capabilities forbidden inside unprivileged executor code."
  #{"spit" "swap!" "reset!" "atom" "alter-var-root!" "vswap!" "vreset!"
    "send" "send-off" "commute" "alter" "ref-set"
    "put-blob" "publish-pointer" "save-state!"})

(defn verify-behavior-cid
  "Verifies that `program` hashes to `expected-cid` (`#6`)."
  [expected-cid program]
  (let [exp (schema/normalize-cid64 expected-cid)
        actual (when (some? program)
                 (if (string? program) (ast-puzzle-cid program) (schema/compute-behavior-cid program)))]
    (if (and exp actual (= exp actual))
      {:ok? true :behavior-cid actual}
      {:ok? false :error :behavior-cid-mismatch :failure-type :behavior-cid-mismatch
       :expected exp :actual actual})))

(defn- find-forbidden-store-write-symbol
  [node]
  (cond
    (and (vector? node) (= :sym (first node)))
    (let [sym-name (nth node 2 nil)]
      (when (contains? forbidden-store-write-symbols sym-name) sym-name))
    (sequential? node) (some find-forbidden-store-write-symbol node)
    :else nil))

(defn- run-isolated-puzzle
  [req]
  (let [v (schema/validate-exec-request req)]
    (if-not (:ok? v)
      v
      (let [src (:behavior-source req)
            budget (long (:fuel-budget req))
            req-cid (:behavior-cid req)]
        (if-not (schema/non-blank-str? src)
          (schema/exec-error-outcome :missing-behavior-source req-cid budget 0 {})
          (let [actual-cid (ast-puzzle-cid src)
                cid-check (if req-cid (verify-behavior-cid req-cid src) {:ok? true :behavior-cid actual-cid})]
            (if-not (:ok? cid-check)
              (schema/exec-error-outcome :behavior-cid-mismatch req-cid budget 0
                                         {:expected (:expected cid-check) :actual (:actual cid-check)})
              (let [ast (ast-canonicalize src)
                    forbidden-sym (when ast (find-forbidden-store-write-symbol ast))]
                (if forbidden-sym
                  (schema/exec-error-outcome :store-write-denied actual-cid budget 0
                                             {:symbol forbidden-sym :detail (str "forbidden-store-write-symbol:" forbidden-sym)})
                  (let [res (run-metered-puzzle src (or (:message req) {}) (or (:env req) {}) {:max-steps budget})]
                    (if (:valid? res)
                      {:ok? true :status :ok :behavior-cid actual-cid :fuel-budget budget
                       :fuel-used (schema/long0 (:steps res) 1)
                       :proposal {:valid? true :conditions (vec (or (:conditions res) [])) :effects []}
                       :diagnostics []}
                      (let [raw-err (:error res)
                            mapped-err (case raw-err
                                         :puzzle-budget-exceeded :fuel-exhausted
                                         :puzzle-hash-mismatch :behavior-cid-mismatch
                                         (or raw-err :executor-failed))]
                        (schema/exec-error-outcome mapped-err actual-cid budget
                                                   (long (or (:steps res) (if (= :fuel-exhausted mapped-err) budget 1)))
                                                   (cond-> {:raw-error raw-err}
                                                     (:message res) (assoc :message (:message res))))))))))))))))

(defn- run-puzzle-via-boundary
  ([puzzle-source solution env-ctx] (run-puzzle-via-boundary puzzle-source solution env-ctx nil))
  ([puzzle-source solution env-ctx opts]
   (let [budget (long (or (:max-steps opts) (:fuel-budget opts) schema/default-max-steps))
         req (cond-> {:contract-version schema/executor-contract-version
                      :behavior-cid (or (when (:puzzle-hash env-ctx)
                                          (or (schema/normalize-cid64 (:puzzle-hash env-ctx)) (:puzzle-hash env-ctx)))
                                        (when (string? puzzle-source) (ast-puzzle-cid puzzle-source)))
                      :behavior-source puzzle-source
                      :state-ref nil
                      :message solution
                      :env (or env-ctx {})
                      :fuel-budget budget
                      :store-write-authority :none})
         out (run-isolated-puzzle req)]
     (if (:ok? out)
       {:valid? true :conditions (get-in out [:proposal :conditions] [])
        :steps (:fuel-used out) :behavior-cid (:behavior-cid out)}
       (cond-> {:valid? false :error (:error out) :failure-type (:failure-type out)
                :steps (:fuel-used out) :behavior-cid (:behavior-cid out)}
         (:message out) (assoc :message (:message out)))))))

(defn record-tx-trace
  "Executes `requests` sequentially through `exec-fn` and `schema/commit-executor-outcome`."
  [initial-state requests exec-fn]
  (let [{:keys [state txs]}
        (reduce (fn [{:keys [state txs idx]} req]
                  (let [outcome (exec-fn req)
                        committed (schema/commit-executor-outcome state outcome)
                        tx {:seq idx :request req
                            :outcome (select-keys outcome [:ok? :status :error :failure-type :behavior-cid :fuel-budget :fuel-used])
                            :committed? (:committed? committed)}]
                    {:state (:state committed) :txs (conj txs tx) :idx (inc idx)}))
                {:state initial-state :txs [] :idx 1}
                requests)]
    {:final-state state
     :trace {:contract-version schema/executor-contract-version
             :initial-state initial-state
             :txs txs
             :outcome-cid (schema/compute-behavior-cid (mapv :outcome txs))}}))

(defn replay-tx-trace
  "Replays a recorded tx trace from `:initial-state` through `exec-fn` fail-closed."
  [trace exec-fn]
  (let [replayed (record-tx-trace (:initial-state trace) (mapv :request (:txs trace)) exec-fn)
        expected-cid (:outcome-cid trace)
        actual-cid (get-in replayed [:trace :outcome-cid])
        verified? (and (string? expected-cid) (= expected-cid actual-cid)
                       (= (mapv :outcome (:txs trace)) (mapv :outcome (get-in replayed [:trace :txs]))))]
    (cond-> (assoc replayed :ok? verified? :trace-verified? verified?
                   :expected-outcome-cid expected-cid :replayed-outcome-cid actual-cid)
      (not verified?) (assoc :error :tx-trace-tampered :failure-type :tx-trace-tampered))))

;; =============================================================================
;; 4. Tiered Sandboxed SCI REPL Evaluator (`BIP-053` — Zero Wall-Clock Reads)
;; =============================================================================

(def ^:const max-repl-ast-nodes "Maximum AST node count for untrusted SCI REPL expressions." 512)

(def ^:private repl-core-denied-symbols
  '[loop recur while iterate repeat repeatedly cycle trampoline
    range dotimes doseq dorun doall lazy-seq for letfn
    reductions tree-seq eduction sequence realized?
    eval load-string load-file resolve requiring-resolve ns-resolve intern alter-var-root
    def defn defn- defmacro defonce fn fn* set! swap! reset! atom
    agent future pmap pcalls pvalues slurp spit
    re-find re-matches re-seq re-pattern apply comp partial memoize
    delay force bigint bigdec read-string read volatile! vswap!])

(def ^:private forbidden-repl-symbols
  (into #{'Thread 'System 'Runtime 'ProcessBuilder}
        repl-core-denied-symbols))

(defn- validate-repl-ast
  [form]
  (letfn [(walk-node [node cnt]
            (let [c1 (inc cnt)]
              (cond
                (> c1 max-repl-ast-nodes) {:ok? false :error :sci-eval-ast-limit}
                (symbol? node)
                (let [ns-part (namespace node)]
                  (if (or (contains? forbidden-repl-symbols node)
                          (contains? forbidden-repl-symbols (symbol (name node)))
                          (and ns-part (contains? forbidden-repl-symbols (symbol ns-part)))
                          (and ns-part (or (str/starts-with? ns-part "js") (str/starts-with? ns-part "java"))))
                    {:ok? false :error :sci-eval-forbidden-symbol :symbol (str node)}
                    {:ok? true :nodes c1}))
                (coll? node)
                (reduce (fn [acc elem]
                          (if-not (:ok? acc) (reduced acc) (walk-node elem (:nodes acc))))
                        {:ok? true :nodes c1} node)
                :else {:ok? true :nodes c1})))]
    (walk-node form 0)))

(defn- bound-host-string
  [s max-bytes]
  (let [txt (str s)
        cap (long (max 256 (min schema/max-sci-output-bytes (long (or max-bytes schema/max-sci-output-bytes)))))]
    (if (> (count txt) cap) (subs txt 0 cap) txt)))

(defn- build-repl-ns
  [tier snapshot host-ops fuel-box max-steps now-fn deadline-ms max-output-bytes]
  (let [rank (get schema/tier-rank tier 0)
        wrap (fn [f]
               (fn [& args]
                 (let [n (:steps (vswap! fuel-box update :steps inc))]
                   (when (> n max-steps)
                     (throw (ex-info "SCI REPL step limit exceeded" {:error :sci-eval-step-limit :steps n})))
                   (when (and now-fn deadline-ms (> (long (now-fn)) deadline-ms))
                     (throw (ex-info "SCI REPL deadline exceeded" {:error :sci-eval-timeout})))
                   (let [res (apply f args)]
                     (when (and now-fn deadline-ms (> (long (now-fn)) deadline-ms))
                       (throw (ex-info "SCI REPL deadline exceeded" {:error :sci-eval-timeout})))
                     res))))
        snap (schema/sanitize-repl-snapshot snapshot)
        ro-fns {'status #(get snap :status {})
                'peers #(get snap :peers {})
                'diagnostics #(get snap :diagnostics {})
                'epoch #(long (or (get snap :epoch) (get-in snap [:status :finalized-epoch]) 0))
                'subnets #(vec (get snap :subnets []))
                'version #(str (or (get snap :version) "unknown"))
                'help #(do {:tier tier
                            :ops (cond-> [:status :peers :diagnostics :epoch :subnets :version :help]
                                   (>= rank 2) (into [:webrtc-stats :transport-state :storage-meta :keybox-meta])
                                   (>= rank 3) (into [:host-metrics :service-status :log-tail])
                                   (>= rank 4) (into [:devops-admin]))})}
        browser-fns (when (>= rank 2)
                      {'webrtc-stats #(get snap :webrtc-stats {})
                       'transport-state #(get snap :transport-state {})
                       'storage-meta #(get snap :storage-meta {})
                       'keybox-meta #(get snap :keybox-meta {})})
        devops-ro-fns (when (>= rank 3)
                        {'host-metrics #(if-let [f (:host-metrics host-ops)]
                                          (schema/sanitize-repl-snapshot (f))
                                          (get snap :host-metrics {}))
                         'service-status (fn [svc]
                                           (if-not (contains? schema/allowed-devops-services svc)
                                             {:ok? false :error :devops-admin-service-not-allowed}
                                             (if-let [f (:service-status host-ops)]
                                               (schema/sanitize-repl-snapshot (f svc))
                                               {:ok? false :error :host-op-not-configured})))
                         'log-tail (let [tail (fn [n]
                                                (if-let [f (:log-tail host-ops)]
                                                  (schema/redact-string-secrets
                                                   (bound-host-string (f (schema/clamp-long n 1 200 50)) max-output-bytes))
                                                  ""))]
                                     (fn ([] (tail 50)) ([n] (tail n))))})
        devops-admin-fns (when (>= rank 4)
                           {'devops-admin (fn [op-map]
                                            (let [v (schema/validate-devops-admin-op op-map)]
                                              (if-not (:ok? v)
                                                v
                                                (if-let [f (:exec-devops-admin host-ops)]
                                                  (schema/sanitize-repl-snapshot (f v))
                                                  {:ok? false :error :devops-admin-executor-not-configured}))))})]
    (into {} (map (fn [[k f]] [k (wrap f)])) (merge ro-fns browser-fns devops-ro-fns devops-admin-fns))))

(defn- run-metered-repl
  [{:keys [expr tier snapshot host-ops bounds now-ms-fn]}]
  (let [now-fn (when (fn? now-ms-fn) now-ms-fn)
        t0 (if now-fn (long (now-fn)) 0)
        {:keys [max-eval-ms max-steps max-output-bytes]} (schema/clamp-eval-bounds bounds)]
    (cond
      (not (contains? schema/valid-sci-tiers tier)) {:ok? false :error :invalid-sci-tier :tier tier}
      (or (not (string? expr)) (str/blank? expr)) {:ok? false :error :missing-sci-expr}
      (> (fressian/utf8-byte-len expr) schema/max-sci-source-bytes)
      {:ok? false :error :sci-expr-too-large :max-bytes schema/max-sci-source-bytes}
      :else
      (let [parsed (try
                     (let [forms (edamame/parse-string-all expr)]
                       (if (= 1 (count forms))
                         {:ok? true :form (first forms)}
                         {:ok? false :error :sci-eval-multiple-forms}))
                     (catch #?(:clj Throwable :cljs :default) e
                       {:ok? false :error :sci-eval-parse-error
                        :detail (schema/sanitize-error-detail (schema/err-msg e))}))]
        (if-not (:ok? parsed)
          parsed
          (let [ast-chk (validate-repl-ast (:form parsed))]
            (if-not (:ok? ast-chk)
              ast-chk
              (let [fuel-box (make-fuel-box)
                    deadline-ms (when now-fn (+ t0 max-eval-ms))
                    repl-ns (build-repl-ns tier snapshot host-ops fuel-box max-steps now-fn deadline-ms max-output-bytes)
                    ctx (sci/init {:classes {}
                                   :namespaces {'bitecho.repl repl-ns 'repl repl-ns}
                                   :deny repl-core-denied-symbols})
                    elapsed #(if now-fn (max 0 (- (long (now-fn)) t0)) 0)]
                (try
                  (let [raw-val (sci/eval-form ctx (:form parsed))
                        _ (when (and now-fn deadline-ms (> (long (now-fn)) deadline-ms))
                            (throw (ex-info "SCI REPL deadline exceeded" {:error :sci-eval-timeout})))
                        clean-val (schema/sanitize-repl-snapshot raw-val)
                        printed (schema/redact-string-secrets (pr-str clean-val))
                        trunc? (> (fressian/utf8-byte-len printed) max-output-bytes)
                        final-str (if trunc? (subs printed 0 (min (count printed) max-output-bytes)) printed)]
                    {:ok? true
                     :result (if trunc? final-str clean-val)
                     :result-str final-str
                     :truncated? trunc?
                     :steps (:steps (vswap! fuel-box identity))
                     :duration-ms (elapsed)})
                  (catch #?(:clj Throwable :cljs :default) e
                    {:ok? false
                     :error (or (:error (ex-data e)) :sci-eval-runtime-error)
                     :detail (schema/sanitize-error-detail (schema/redact-string-secrets (schema/err-msg e)))
                     :steps (:steps (vswap! fuel-box identity))
                     :duration-ms (elapsed)}))))))))))

;; =============================================================================
;; 5. Safe Reader, Static Acyclic AST Validator & Metered Plugin Evaluator (`BIP-056`)
;; =============================================================================

(def ^:private max-plugin-source-bytes 65536)
(def ^:private max-plugin-ast-nodes 2048)

(def ^:private plugin-special-forms #{'defn 'if 'when 'cond 'case 'and 'or 'not 'let 'do})
(def ^:private higher-order-collection-ops #{'mapv 'filterv 'reduce})
(def ^:private allowed-core-symbols
  (set/union
   plugin-special-forms higher-order-collection-ops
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

(def ^:private reserved-binding-symbols
  (set/union plugin-special-forms higher-order-collection-ops allowed-core-symbols #{'& '__enter__ '__exit__}))

(defn- plugin-fail-diag
  [reason detail]
  {:ok? false :error reason :detail detail :diagnose (merge {:fx/type :fx/diagnose :reason reason} detail)})

(defn safe-read-forms
  "Reads EDN/Clojure forms using `edamame` with `#=`, regex literals, `#(...)`, and readers disabled."
  ([source-str] (safe-read-forms source-str max-plugin-source-bytes))
  ([source-str max-bytes]
   (cond
     (or (not (string? source-str)) (str/blank? source-str)) (plugin-fail-diag :plugin-empty-source {})
     (> (fressian/utf8-byte-len source-str) max-bytes) (plugin-fail-diag :plugin-source-too-large {:max-bytes max-bytes})
     :else
     (try
       {:ok? true :forms (vec (edamame/parse-string-all source-str {:read-eval false :regex false :fn false :readers {} :all false}))}
       (catch #?(:clj Throwable :cljs :default) e
         (plugin-fail-diag :plugin-reader-rejected {:message (schema/sanitize-error-detail (schema/err-msg e))}))))))

(defn- valid-binding-sym?
  [s]
  (and (symbol? s) (nil? (namespace s)) (not (contains? reserved-binding-symbols s))))

(defn- validate-binding-pattern
  [pat]
  (cond
    (valid-binding-sym? pat) {:ok? true :syms #{pat}}
    (vector? pat)
    (reduce (fn [acc elem]
              (if-not (:ok? acc)
                (reduced acc)
                (let [r (validate-binding-pattern elem)]
                  (if-not (:ok? r) (reduced r) {:ok? true :syms (into (:syms acc) (:syms r))}))))
            {:ok? true :syms #{}} pat)
    (map? pat)
    (reduce-kv (fn [acc k v]
                 (if-not (:ok? acc)
                   (reduced acc)
                   (cond
                     (and (= :keys k) (vector? v) (every? valid-binding-sym? v)) {:ok? true :syms (into (:syms acc) v)}
                     (and (= :as k) (valid-binding-sym? v)) {:ok? true :syms (conj (:syms acc) v)}
                     :else (reduced (plugin-fail-diag :plugin-invalid-binding-pattern
                                                      {:key (pr-str k) :detail "only-plain-keys-and-as-allowed"})))))
               {:ok? true :syms #{}} pat)
    :else (plugin-fail-diag :plugin-invalid-binding-pattern {:pattern (pr-str pat)})))

(declare validate-ast-form)

(defn- validate-ast-seq
  [elems locals defn-names init-nodes init-calls]
  (reduce (fn [acc elem]
            (if-not (:ok? acc)
              (reduced acc)
              (let [r (validate-ast-form elem locals defn-names (:nodes acc))]
                (if-not (:ok? r) (reduced r) {:ok? true :nodes (:nodes r) :calls (into (:calls acc) (:calls r))}))))
          {:ok? true :nodes init-nodes :calls init-calls} elems))

(defn- validate-ast-form
  [form locals defn-names node-count]
  (let [c1 (inc node-count)]
    (cond
      (> c1 max-plugin-ast-nodes) (plugin-fail-diag :plugin-ast-limit {:max-ast-nodes max-plugin-ast-nodes})
      (symbol? form)
      (let [ns-part (namespace form)]
        (cond
          (and ns-part (or (str/starts-with? ns-part "js") (str/starts-with? ns-part "java")))
          (plugin-fail-diag :plugin-forbidden-symbol {:symbol (str form)})
          (contains? locals form) {:ok? true :nodes c1 :calls #{}}
          :else (plugin-fail-diag :plugin-forbidden-symbol {:symbol (str form)})))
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
                (plugin-fail-diag :plugin-invalid-ast {:detail "invalid-let-bindings"})
                (let [b-res (reduce (fn [acc [lhs rhs]]
                                      (if-not (:ok? acc)
                                        (reduced acc)
                                        (let [pat-res (validate-binding-pattern lhs)]
                                          (if-not (:ok? pat-res)
                                            (reduced pat-res)
                                            (let [r (validate-ast-form rhs (:locals acc) defn-names (:nodes acc))]
                                              (if-not (:ok? r)
                                                (reduced r)
                                                {:ok? true :nodes (:nodes r)
                                                 :locals (into (:locals acc) (:syms pat-res))
                                                 :calls (into (:calls acc) (:calls r))}))))))
                                    {:ok? true :nodes c1 :locals locals :calls #{}}
                                    (partition 2 bindings))]
                  (if-not (:ok? b-res)
                    b-res
                    (validate-ast-seq body (:locals b-res) defn-names (:nodes b-res) (:calls b-res))))))

            (and (contains? higher-order-collection-ops head) (not (contains? locals head)))
            (let [fn-arg (first tail)
                  valid-ho? (and (symbol? fn-arg) (not (contains? locals fn-arg))
                                 (or (contains? defn-names fn-arg)
                                     (and (contains? allowed-core-symbols fn-arg)
                                          (not (contains? plugin-special-forms fn-arg))
                                          (not (contains? higher-order-collection-ops fn-arg)))))]
              (if-not valid-ho?
                (plugin-fail-diag :plugin-invalid-higher-order-fn {:op (str head) :fn-arg (pr-str fn-arg)})
                (validate-ast-seq (rest tail) locals defn-names (inc c1)
                                  (if (contains? defn-names fn-arg) #{fn-arg} #{}))))

            :else
            (let [head-ns (when (symbol? head) (namespace head))
                  js-java? (boolean (and head-ns (or (str/starts-with? head-ns "js") (str/starts-with? head-ns "java"))))
                  valid-sym? (and (symbol? head) (not js-java?) (not= 'defn head) (not (contains? locals head))
                                  (or (contains? defn-names head) (contains? allowed-core-symbols head)))
                  valid-kw? (keyword? head)]
              (cond
                (and (symbol? head) (not valid-sym?)) (plugin-fail-diag :plugin-forbidden-symbol {:symbol (str head)})
                (not (or valid-sym? valid-kw?)) (plugin-fail-diag :plugin-invalid-call-head {:head (pr-str head)})
                :else (validate-ast-seq tail locals defn-names (inc c1)
                                        (if (and valid-sym? (contains? defn-names head)) #{head} #{})))))))
      (map? form) (validate-ast-seq (mapcat identity form) locals defn-names c1 #{})
      (coll? form) (validate-ast-seq form locals defn-names c1 #{})
      :else {:ok? true :nodes c1 :calls #{}})))

(defn- check-acyclic-call-graph
  [call-graph]
  (letfn [(dfs [node visiting visited order]
            (cond
              (contains? visiting node) {:ok? false :cycle-node node}
              (contains? visited node) {:ok? true :visited visited :order order}
              :else
              (let [visiting' (conj visiting node)
                    res (reduce (fn [acc dep]
                                  (if-not (:ok? acc) (reduced acc) (dfs dep visiting' (:visited acc) (:order acc))))
                                {:ok? true :visited visited :order order}
                                (get call-graph node #{}))]
                (if-not (:ok? res)
                  res
                  {:ok? true :visited (conj (:visited res) node) :order (conj (:order res) node)}))))]
    (let [res (reduce (fn [acc n] (if-not (:ok? acc) (reduced acc) (dfs n #{} (:visited acc) (:order acc))))
                      {:ok? true :visited #{} :order []}
                      (vec (keys call-graph)))]
      (if (:ok? res)
        {:ok? true :topo-order (:order res)}
        (plugin-fail-diag :plugin-recursion-forbidden {:symbol (str (:cycle-node res))})))))

(defn validate-plugin-source
  "Validates plugin `.cljc` source fail-closed (safe reader, top-level `defn`s, allowlist, acyclic DAG)."
  ([source-str] (validate-plugin-source source-str nil))
  ([source-str handler-symbol]
   (let [read-res (safe-read-forms source-str max-plugin-source-bytes)]
     (if-not (:ok? read-res)
       read-res
       (let [forms (:forms read-res)]
         (if (empty? forms)
           (plugin-fail-diag :plugin-empty-source {})
           (let [parsed-defns
                 (reduce
                  (fn [acc f]
                    (if-not (:ok? acc)
                      (reduced acc)
                      (if-not (and (seq? f) (= 'defn (first f)) (>= (count f) 4))
                        (reduced (plugin-fail-diag :plugin-invalid-top-level-form {:detail "only-top-level-defn-allowed"}))
                        (let [fn-name (second f)
                              rest1 (nnext f)
                              [params body] (if (string? (first rest1)) [(second rest1) (nnext rest1)] [(first rest1) (next rest1)])]
                          (cond
                            (not (valid-binding-sym? fn-name))
                            (reduced (plugin-fail-diag :plugin-invalid-top-level-form {:detail "invalid-defn-name" :symbol (str fn-name)}))
                            (not (and (vector? params) (seq body)))
                            (reduced (plugin-fail-diag :plugin-invalid-top-level-form {:detail "invalid-defn-params-or-body"}))
                            (contains? (:names acc) fn-name)
                            (reduced (plugin-fail-diag :plugin-duplicate-defn {:symbol (str fn-name)}))
                            :else
                            {:ok? true :names (conj (:names acc) fn-name)
                             :defns (conj (:defns acc) {:name fn-name :params params :body body})})))))
                  {:ok? true :names #{} :defns []} forms)]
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
                              (let [body-res (validate-ast-seq body (:syms pat-res) defn-names (:nodes acc) #{})]
                                (if-not (:ok? body-res)
                                  (reduced body-res)
                                  {:ok? true :nodes (:nodes body-res)
                                   :graph (assoc (:graph acc) name (:calls body-res))}))))))
                      {:ok? true :nodes 0 :graph {}} (:defns parsed-defns))]
                 (if-not (:ok? ast-res)
                   ast-res
                   (let [dag-res (check-acyclic-call-graph (:graph ast-res))
                         req-sym (when (schema/non-blank-str? handler-symbol) (symbol handler-symbol))]
                     (cond
                       (not (:ok? dag-res)) dag-res
                       (and req-sym (not (contains? defn-names req-sym)))
                       (plugin-fail-diag :plugin-missing-handler {:handler-symbol handler-symbol})
                       :else
                       {:ok? true :defns (mapv :name (:defns parsed-defns))
                        :ast-nodes (:nodes ast-res) :topo-order (:topo-order dag-res)}))))))))))))

(def ^:private plugin-defense-in-depth-deny
  ['eval 'load-string 'load-file 'resolve 'requiring-resolve 'ns-resolve 'intern 'alter-var-root
   'apply 'comp 'partial 'memoize 'delay 'force 'future 'pmap 'pcalls 'pvalues
   'agent 'atom 'swap! 'reset! 'set! 'volatile! 'vswap! 'vreset!
   'loop 'recur 'while 'range 'repeat 'repeatedly 'iterate 'cycle 'trampoline
   'dotimes 'doseq 'dorun 'doall 'lazy-seq 'for 'letfn 'reductions 'tree-seq
   'eduction 'sequence 'bigint 'bigdec 're-find 're-matches 're-seq 're-pattern
   'clojure.string/replace 'clojure.string/replace-first
   'slurp 'spit 'read-string 'read 'prn 'println 'print])

(defn- wrap-plugin-defn-form
  [form]
  (let [fn-name (second form)
        rest1 (nnext form)
        [params body] (if (string? (first rest1)) [(second rest1) (nnext rest1)] [(first rest1) (next rest1)])]
    (list 'defn fn-name params
          (list '__enter__)
          (list 'try (cons 'do body) (list 'finally (list '__exit__))))))

(defn- build-plugin-metered-namespaces
  [meter now-fn]
  (let [now-val #(when now-fn (long (now-fn)))
        step-tick! (fn ([] (meter-step! meter 1 (now-val))) ([n] (meter-step! meter n (now-val))))
        alloc-val! (fn [v] (meter-alloc! meter (max 8 (fressian/utf8-byte-len (pr-str v)))) v)
        enter! (fn []
                 (step-tick! 1)
                 (let [st (vswap! (:state meter) update :depth inc)
                       max-d (get-in meter [:bounds :max-call-depth] schema/default-plugin-call-depth)]
                   (when (> (:depth st) max-d)
                     (vswap! (:state meter) update :depth dec)
                     (throw (ex-info "Plugin call depth exceeded"
                                     {:error :plugin-call-depth-limit :depth (:depth st) :max-call-depth max-d})))))
        exit! (fn [] (vswap! (:state meter) update :depth dec) nil)
        wrap-m (fn [f] (fn [& xs] (step-tick! 1) (apply f meter xs)))
        wrap-a (fn [f] (fn [& xs] (step-tick! 1) (alloc-val! (apply f xs))))
        wrap-s (fn [f] (fn [& xs] (step-tick! 1) (apply f xs)))
        m-into (fn [to from]
                 (step-tick! 1)
                 (reduce (fn [acc elem]
                           (step-tick! 1)
                           (meter-alloc! meter (max 8 (fressian/utf8-byte-len (pr-str elem))))
                           (conj acc elem))
                         to from))
        m-reduce (fn
                   ([f coll] (step-tick! 1) (if (empty? coll) (f) (metered-reduce meter f (first coll) (rest coll))))
                   ([f init coll] (step-tick! 1) (metered-reduce meter f init coll)))
        str-ns (merge (into {} (map (fn [[k f]] [k (wrap-a f)]))
                            [['lower-case str/lower-case] ['upper-case str/upper-case] ['trim str/trim]])
                      (into {} (map (fn [[k f]] [k (wrap-s f)]))
                            [['starts-with? str/starts-with?] ['ends-with? str/ends-with?] ['includes? str/includes?]])
                      {'split (wrap-m metered-split)})
        core-ns (merge str-ns
                       {'__enter__ enter! '__exit__ exit! 'reduce m-reduce 'into m-into 'vec #(m-into [] %)}
                       (into {} (map (fn [[k f]] [k (wrap-m f)]))
                             [['str metered-str] ['concat metered-concat] ['keys metered-keys]
                              ['vals metered-vals] ['mapv metered-mapv] ['filterv metered-filterv]])
                       (into {} (map (fn [[k f]] [k (wrap-a f)]))
                             [['assoc assoc] ['assoc-in assoc-in] ['conj conj] ['merge merge] ['subs subs]]))]
    {'clojure.core core-ns 'clojure.string str-ns}))

(defn- build-plugin-caps
  [{:keys [capabilities snapshot artifact-ro-fn operator-artifact-policy caller-authorized-subnets]}]
  (let [caps (set (or capabilities #{:cap/none}))]
    (cond-> {}
      (contains? caps :cap/snapshot-ro)
      (assoc :snapshot (schema/sanitize-plugin-snapshot (or snapshot {})))

      (and (contains? caps :cap/artifact-ro) (fn? artifact-ro-fn))
      (assoc :artifact-ro
             (fn [req]
               (let [scoped (schema/scope-artifact-ro-request operator-artifact-policy caller-authorized-subnets req)]
                 (if-not (:ok? scoped) scoped (artifact-ro-fn scoped))))))))

(defn eval-plugin-invocation
  "Evaluates a validated BIP-056 plugin `(handler-symbol ctx payload)` inside an isolated,
   synchronously metered SCI sandbox (zero wall-clock reads; optional injected `:now-ms-fn`)."
  [{:keys [source handler-symbol ctx payload bounds capabilities snapshot
           artifact-ro-fn operator-artifact-policy caller-authorized-subnets now-ms-fn]}]
  (let [now-fn (when (fn? now-ms-fn) now-ms-fn)
        t0 (if now-fn (long (now-fn)) 0)
        elapsed #(if now-fn (max 0 (- (long (now-fn)) t0)) 0)
        hsym (or handler-symbol "handle")
        val-res (validate-plugin-source source hsym)]
    (if-not (:ok? val-res)
      {:ok? false :error (:error val-res) :detail (:detail val-res) :steps 0 :alloc-bytes 0 :duration-ms (elapsed)}
      (let [eff-bounds (schema/clamp-plugin-bounds bounds)
            meter (cond-> (make-meter eff-bounds)
                    now-fn (assoc :deadline-ms (+ t0 (:max-eval-ms eff-bounds))))
            read-res (safe-read-forms source max-plugin-source-bytes)
            wrapped-forms (mapv wrap-plugin-defn-form (:forms read-res))
            caps-map (build-plugin-caps {:capabilities capabilities :snapshot snapshot
                                         :artifact-ro-fn artifact-ro-fn
                                         :operator-artifact-policy operator-artifact-policy
                                         :caller-authorized-subnets caller-authorized-subnets})
            sci-ctx (sci/init {:namespaces (build-plugin-metered-namespaces meter now-fn)
                               :deny plugin-defense-in-depth-deny
                               :classes {}})
            err-res (fn [err stats dur detail]
                      (cond-> {:ok? false :error err :steps (:steps stats)
                               :alloc-bytes (:alloc-bytes stats) :duration-ms dur}
                        detail (assoc :detail detail)))
            ex-err (fn [err e]
                     (err-res err (meter-stats meter) (elapsed)
                              (schema/sanitize-error-detail (schema/err-msg e))))]
        (try
          (doseq [f wrapped-forms] (sci/eval-form sci-ctx f))
          (let [handler-fn (sci/eval-form sci-ctx (symbol hsym))
                raw-res (handler-fn (assoc (or ctx {}) :caps caps-map) (or payload {}))
                stats (meter-stats meter)
                dur (elapsed)]
            (cond
              (not (map? raw-res)) (err-res :plugin-invalid-return stats dur nil)
              (not (true? (:ok? raw-res)))
              (err-res (if (keyword? (:error raw-res)) (:error raw-res) :plugin-exec-failed) stats dur nil)
              :else
              (let [san-data (schema/sanitize-repl-snapshot (or (:data raw-res) {}))]
                (if (> (fressian/utf8-byte-len (pr-str san-data)) (:max-output-bytes eff-bounds))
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

;; =============================================================================
;; 6. Zero-Mutable-Cell Registration into `bitecho.schema/dispatch-sci-op`
;; =============================================================================

(defmethod schema/dispatch-sci-op :canonicalize-puzzle-ast [_ [puzzle-source]] (ast-canonicalize puzzle-source))
(defmethod schema/dispatch-sci-op :puzzle-cid [_ [puzzle-source]] (ast-puzzle-cid puzzle-source))
(defmethod schema/dispatch-sci-op :puzzle-cid-strict [_ [puzzle-source]] (puzzle-cid-strict puzzle-source))
(defmethod schema/dispatch-sci-op :eval-puzzle [_ [src sol env opts]] (run-metered-puzzle src sol env opts))
(defmethod schema/dispatch-sci-op :eval-repl [_ [req]] (run-metered-repl req))
(defmethod schema/dispatch-sci-op :execute-sci-puzzle [_ [req]] (run-isolated-puzzle req))
(defmethod schema/dispatch-sci-op :eval-puzzle-via-boundary [_ [src sol env opts]] (run-puzzle-via-boundary src sol env opts))
