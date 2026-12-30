(ns bitecho.economy.puzzle
  "Deterministic ChiaLisp-Style Content-Addressed SCI Puzzle Evaluator for Bitecho.
   Pure Sans-IO smart contract verification for escrow and VOPR simulation.
   Sandboxed evaluation with zero host interop, strict step-bounded fuel,
   size limits, and tokenomic conservation."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            [edamame.core :as edamame]
            [sci.core :as sci]))

(def default-max-steps
  "Default step budget limit for pure SCI puzzle evaluation."
  10000)

(def default-max-bytes
  "Default byte limit for puzzle source and solution payloads."
  16384)

(defn- canonicalize-node
  "Recursively converts parsed AST node into a metadata-free, type-tagged canonical representation."
  [x]
  (cond
    (seq? x)
    [:list (mapv canonicalize-node x)]

    (vector? x)
    [:vec (mapv canonicalize-node x)]

    (set? x)
    [:set (vec (sort-by (fn [node] (basalt/bytes->hex (fressian/encode-canonical node)))
                        (mapv canonicalize-node x)))]

    (map? x)
    [:map (vec (sort-by (fn [[k-node _]] (basalt/bytes->hex (fressian/encode-canonical k-node)))
                        (map (fn [[k v]] [(canonicalize-node k) (canonicalize-node v)]) x)))]

    (symbol? x)
    [:sym (some-> (namespace x) str) (name x)]

    (keyword? x)
    [:kw (some-> (namespace x) str) (name x)]

    (integer? x)
    (long x)

    (string? x)
    (str x)

    :else
    x))

(def max-safe-puzzle-int
  "Maximum exact cross-runtime integer (`2^53 - 1`, BIP-058 §2 / BIP-059-CELL-SHADOW D1)."
  9007199254740991)

(def min-safe-puzzle-int
  "Minimum exact cross-runtime integer (`-(2^53 - 1)`, BIP-059-CELL-SHADOW D1)."
  -9007199254740991)

(defn- strip-strings-and-comments-for-scan
  "Portable `.cljc` scanner that replaces string literals and `;...` line comments
   with spaces so lexical non-portable token checks inspect code tokens only (never
   flagging `; fn*` comments or strings containing `1.0`). Returns `nil` on unterminated strings."
  [s]
  (let [n (count s)]
    (loop [i 0
           in-str? false
           esc? false
           in-comment? false
           out (transient [])]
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

            (= ch ";")
            (recur (inc i) false false true (conj! out " "))

            (= ch "\"")
            (recur (inc i) true false false (conj! out " "))

            :else
            (recur (inc i) false false false (conj! out ch))))))))

(defn- portable-numeric-token?
  "Returns true iff a code token starting with a digit or sign+digit is a strictly
   portable decimal safe integer in `[min-safe-puzzle-int, max-safe-puzzle-int]`
   (rejecting floats `1.0`/`1e5`, ratios `1/2`, hex/octal/radix, BigInt `N`, BigDec `M`)."
  [tok]
  (if-not (re-matches #"^[+-]?[0-9]+$" tok)
    false
    (let [digits (cond-> tok
                   (or (str/starts-with? tok "-") (str/starts-with? tok "+")) (subs 1)
                   true (str/replace #"^0+(?=[0-9])" ""))
          max-str "9007199254740991"
          len (count digits)
          max-len (count max-str)]
      (and (pos? len)
           (or (< len max-len)
               (and (= len max-len)
                    (<= (compare digits max-str) 0)))))))

(defn- scan-non-portable-source-tokens
  "Lexically rejects non-portable tokens outside strings/comments identically on JVM and CLJS:
   char literals (`\\a`), anonymous fn (`#(`), regex (`#\"`), reader macros (`#=`/`#'`/`#inst`),
   syntax-quote/deref (`` ` `` / `@`), floats (`1.0`/`1e5`), ratios (`1/2`), BigInt (`N`),
   and integers exceeding `±(2^53 - 1)`."
  [puzzle-source]
  (let [code (strip-strings-and-comments-for-scan puzzle-source)]
    (cond
      (nil? code)
      {:ok? false :error :non-portable-puzzle-ast :detail :unterminated-string}

      (str/includes? code "\\")
      {:ok? false :error :non-portable-puzzle-ast :detail :char-literal-forbidden}

      (re-find #"#[\(\"'=a-zA-Z_]|[`@~]" code)
      {:ok? false :error :non-portable-puzzle-ast :detail :reader-macro-forbidden}

      :else
      (let [tokens (remove str/blank? (str/split code #"[\s()\[\]{},]+"))]
        (if-let [bad-num (first (filter (fn [t]
                                          (and (re-find #"^[+-]?[0-9]" t)
                                               (not (portable-numeric-token? t))))
                                        tokens))]
          {:ok? false :error :non-portable-puzzle-ast :detail :non-portable-number :token bad-num}
          {:ok? true})))))

(defn- canonicalize-node-strict
  "Strict cross-runtime allowlist AST canonicalizer (BIP-059-CELL-SHADOW D1).
   Returns `{:ok? true :node ...}` or `{:ok? false :error :non-portable-puzzle-ast}`."
  [x]
  (cond
    (nil? x) {:ok? true :node nil}
    (boolean? x) {:ok? true :node x}
    (string? x) {:ok? true :node (str x)}
    (keyword? x) {:ok? true :node [:kw (some-> (namespace x) str) (name x)]}
    (symbol? x)
    (if (= "fn*" (name x))
      {:ok? false :error :non-portable-puzzle-ast :detail :fn-star-forbidden}
      {:ok? true :node [:sym (some-> (namespace x) str) (name x)]})

    (integer? x)
    (let [n (long x)]
      (if (and (>= n min-safe-puzzle-int) (<= n max-safe-puzzle-int))
        {:ok? true :node n}
        {:ok? false :error :non-portable-puzzle-ast :detail :int-out-of-safe-range}))

    (seq? x)
    (let [r (reduce (fn [acc item]
                      (if-not (:ok? acc)
                        (reduced acc)
                        (let [ri (canonicalize-node-strict item)]
                          (if (:ok? ri)
                            (update acc :items conj (:node ri))
                            (reduced ri)))))
                    {:ok? true :items []}
                    x)]
      (if (:ok? r) {:ok? true :node [:list (:items r)]} r))

    (vector? x)
    (let [r (reduce (fn [acc item]
                      (if-not (:ok? acc)
                        (reduced acc)
                        (let [ri (canonicalize-node-strict item)]
                          (if (:ok? ri)
                            (update acc :items conj (:node ri))
                            (reduced ri)))))
                    {:ok? true :items []}
                    x)]
      (if (:ok? r) {:ok? true :node [:vec (:items r)]} r))

    (set? x)
    (let [r (reduce (fn [acc item]
                      (if-not (:ok? acc)
                        (reduced acc)
                        (let [ri (canonicalize-node-strict item)]
                          (if (:ok? ri)
                            (update acc :items conj (:node ri))
                            (reduced ri)))))
                    {:ok? true :items []}
                    x)]
      (if (:ok? r)
        {:ok? true
         :node [:set (vec (sort-by (fn [node] (basalt/bytes->hex (fressian/encode-canonical node)))
                                   (:items r)))]}
        r))

    (map? x)
    (let [r (reduce (fn [acc [k v]]
                      (if-not (:ok? acc)
                        (reduced acc)
                        (let [rk (canonicalize-node-strict k)
                              rv (when (:ok? rk) (canonicalize-node-strict v))]
                          (if (and (:ok? rk) (:ok? rv))
                            (update acc :items conj [(:node rk) (:node rv)])
                            (reduced (if-not (:ok? rk) rk rv))))))
                    {:ok? true :items []}
                    x)]
      (if (:ok? r)
        {:ok? true
         :node [:map (vec (sort-by (fn [[k-node _]] (basalt/bytes->hex (fressian/encode-canonical k-node)))
                                   (:items r)))]}
        r))

    :else
    {:ok? false :error :non-portable-puzzle-ast :detail :unsupported-node}))

(defn canonicalize-puzzle-ast-strict
  "Strict fail-closed cross-runtime AST canonicalizer preserving the `:puzzle-ast-v1` tag
   for safe-subset puzzles (BIP-059-CELL-SHADOW D1). Never falls back to raw UTF-8."
  [puzzle-source]
  (if-not (string? puzzle-source)
    {:ok? false :error :non-portable-puzzle-ast :detail :not-string}
    (let [lex (scan-non-portable-source-tokens puzzle-source)]
      (if-not (:ok? lex)
        lex
        (try
          (let [forms (edamame/parse-string-all puzzle-source {:all false :readers {} :dispatch {}})
                res (reduce (fn [acc form]
                              (if-not (:ok? acc)
                                (reduced acc)
                                (let [rf (canonicalize-node-strict form)]
                                  (if (:ok? rf)
                                    (update acc :nodes conj (:node rf))
                                    (reduced rf)))))
                            {:ok? true :nodes []}
                            forms)]
            (if (:ok? res)
              {:ok? true :ast [:puzzle-ast-v1 (:nodes res)]}
              res))
          (catch #?(:clj Throwable :cljs :default) _
            {:ok? false :error :non-portable-puzzle-ast :detail :parse-error}))))))

(defn puzzle-cid-strict
  "Computes canonical lowercase 64-char SHA-256 hex CID using strict cross-runtime
   AST validation (BIP-059-CELL-SHADOW D1). Fails closed with `{:ok? false :error :non-portable-puzzle-ast}`
   on any parse error or non-portable literal (zero raw-UTF8 fallback)."
  [puzzle-source]
  (let [ast-res (canonicalize-puzzle-ast-strict puzzle-source)]
    (if (:ok? ast-res)
      {:ok? true :cid (data/compute-cid (fressian/encode-canonical (:ast ast-res)))}
      ast-res)))

(defn canonicalize-puzzle-ast
  "Parses puzzle-source string using edamame, strips comments, whitespace, and line/col metadata,
   and constructs a canonical tagged tree for deterministic content-addressing."
  [puzzle-source]
  (try
    (let [forms (edamame/parse-string-all (str puzzle-source) {:all true})]
      [:puzzle-ast-v1 (mapv canonicalize-node forms)])
    (catch #?(:clj Throwable :cljs :default) _
      nil)))

(defn puzzle-cid
  "Computes canonical lowercase 64-character SHA-256 hex CID for a puzzle source string
   using AST-level canonicalization (comments, whitespace, and metadata stripped)."
  [puzzle-source]
  (if (string? puzzle-source)
    (if-let [ast (canonicalize-puzzle-ast puzzle-source)]
      (data/compute-cid (fressian/encode-canonical ast))
      (data/compute-cid (fressian/utf8->bytes (str/trim puzzle-source))))
    (data/compute-cid puzzle-source)))

(def ^{:doc "Canonical source code of the standard HTLC puzzle."}
  standard-htlc-puzzle-source
  "(fn [env solution]
     (cond
       (= (:mode solution) :payer-authorized)
       [[:release (:amount env) (:receiver env)]]

       (and (= (:mode solution) :preimage)
            (some? (:deliverable-hash env))
            (some? (:preimage solution))
            (= (sha256-hex (:preimage solution)) (:deliverable-hash env)))
       [[:release (:amount env) (:receiver env)]]

       :else []))")

(def ^{:doc "Delayed canonical CID calculation for standard-htlc-puzzle-source."}
  standard-htlc-puzzle-cid
  (delay (puzzle-cid standard-htlc-puzzle-source)))

(defn standard-htlc-cid
  "Returns the canonical CID of the standard HTLC puzzle source."
  []
  @standard-htlc-puzzle-cid)

(defn bounty-claim-message
  "Constructs the canonical signing payload string for a 3-of-3 bounty settlement claim (`BIP-005` / `D31.5`)."
  [bounty-id bip-cid patch-cid builder-pubkey auditor-pubkey]
  (str "bitecho-bounty-claim-v1|"
       bounty-id "|"
       bip-cid "|"
       patch-cid "|"
       builder-pubkey "|"
       auditor-pubkey))

(def ^{:doc "Canonical ChiaLisp-style SCI puzzle source for 3-of-3 heterogeneous bounty settlement
             (maintainer + builder + auditor distinct signers, 85/15 net-pool split + protocol take,
             and post-timeout maintainer refund) (`BIP-005` / `D31.5`)."}
  canonical-bounty-puzzle-source
  "(fn [env solution]
     (let [mode (:mode solution)
           gross (:amount env)
           m-pk (or (:maintainer env) (:payer env))]
       (cond
         (= mode :settle)
         (let [b-pk (:builder solution)
               a-pk (:auditor solution)
               patch-cid (:patch-cid solution)
               claim-msg (str \"bitecho-bounty-claim-v1|\"
                              (:bounty-id env) \"|\"
                              (:bip-cid env) \"|\"
                              patch-cid \"|\"
                              b-pk \"|\"
                              a-pk)
               distinct-3? (and (string? m-pk) (string? b-pk) (string? a-pk)
                                (not= m-pk b-pk)
                                (not= m-pk a-pk)
                                (not= b-pk a-pk))
               sigs-ok? (and distinct-3?
                             (verify-sig m-pk claim-msg (:maintainer-sig solution))
                             (verify-sig b-pk claim-msg (:builder-sig solution))
                             (verify-sig a-pk claim-msg (:auditor-sig solution)))]
           (if sigs-ok?
             (let [take-bps (min 10000 (max 0 (:take-bps env 50)))
                   builder-bps (min 10000 (max 0 (:builder-bps env 8500)))
                   take-amt (if (pos? gross)
                              (min gross (max 1 (quot (* gross take-bps) 10000)))
                              0)
                   net-pool (- gross take-amt)
                   b-amt (quot (* net-pool builder-bps) 10000)
                   a-amt (- net-pool b-amt)]
               [[:release b-amt b-pk]
                [:release a-amt a-pk]])
             false))

         (= mode :refund)
         [{:type :assert-epoch-gte :epoch (:timeout-epoch env)}
          {:type :refund :receiver m-pk :amount gross}]

         :else false)))")

(def ^{:doc "Delayed canonical CID calculation for canonical-bounty-puzzle-source."}
  canonical-bounty-puzzle-cid
  (delay (puzzle-cid canonical-bounty-puzzle-source)))

(defn canonical-bounty-cid
  "Returns the canonical 64-char SHA-256 hex CID of `canonical-bounty-puzzle-source`."
  []
  @canonical-bounty-puzzle-cid)

(def ^:private metered-fn-macro
  (with-meta
    (fn [_&form _&env & decl]
      (let [has-name? (symbol? (first decl))
            fn-name (when has-name? (first decl))
            body (if has-name? (rest decl) decl)
            new-body (if (vector? (first body))
                       (let [params (first body) exprs (rest body)]
                         (list (concat [params] ['(-bitecho-step! 1)] exprs)))
                       (map (fn [arity]
                              (concat [(first arity)] ['(-bitecho-step! 1)] (rest arity)))
                            body))]
        (concat (if fn-name [(symbol "fn*") fn-name] [(symbol "fn*")]) new-body)))
    {:sci/macro true}))

(defn- wrap-alloc
  [step! max-bytes f]
  (fn [& args]
    (let [res (apply f args)
          sz (cond (string? res) (count res) (coll? res) (count res) :else 1)]
      (step! (max 1 sz))
      (when (> sz max-bytes)
        (throw (ex-info "Allocation limit exceeded" {:reason :puzzle-budget-exceeded :size sz})))
      res)))

(defn- wrap-coll
  [step! f]
  (fn [cb & args]
    (let [metered-cb (if (ifn? cb)
                       (fn [& a] (step! 1) (apply cb a))
                       cb)]
      (apply f metered-cb args))))

(defn- build-sandbox-bindings
  [step! solution env-ctx max-bytes]
  (let [eid (or (:intent-id env-ctx) (:escrow-id env-ctx))
        to (or (:timeout-epoch env-ctx) (:expires-epoch env-ctx))
        norm-env (cond-> env-ctx
                   eid (assoc :intent-id eid :escrow-id eid)
                   to (assoc :timeout-epoch to :expires-epoch to))
        wrap-1 (fn [f] (fn [& args] (step! 1) (apply f args)))
        alloc (fn [f] (wrap-alloc step! max-bytes f))
        coll (fn [f] (wrap-coll step! f))
        sha-fn (fn [x]
                 (step! 5)
                 (let [bs (cond
                            (fressian/bytes? x) x
                            (string? x) (fressian/utf8->bytes x)
                            :else (fressian/encode-canonical x))]
                   (str/lower-case (basalt/bytes->hex (crypto/sha256 bs)))))
        sig-fn (fn [pubkey-hex msg-data sig-hex]
                 (step! 20)
                 (try
                   (let [bs (cond
                              (fressian/bytes? msg-data) msg-data
                              (string? msg-data) (fressian/utf8->bytes msg-data)
                              :else (fressian/encode-canonical msg-data))]
                     (boolean (crypto/verify pubkey-hex bs sig-hex)))
                   (catch #?(:clj Throwable :cljs :default) _ false)))
        sla-verify-fn (fn [oracle-pubkey att]
                        (step! 25)
                        (try
                          (let [pk (str (or (when (map? att) (:oracle-pubkey att)) oracle-pubkey))
                                att-ep (long (or (:epoch att) -1))
                                att-seq (long (or (:vault-seq att) -1))
                                score-bps (long (or (:score-bps att) -1))
                                sig (:signature att)
                                net-uri (str (or (:network-uri norm-env) ""))
                                gen-cid (str (or (:network-genesis-cid norm-env) ""))
                                vid (str (or (:vault-id att) (:vault-id norm-env) ""))
                                tuple (if (some? (:metric-id att))
                                        ["bitecho-sla-attestation-v1" net-uri gen-cid vid att-seq att-ep (str (:metric-id att)) score-bps]
                                        ["bitecho-sla-attestation-v1" net-uri gen-cid vid att-seq att-ep score-bps])]
                            (boolean
                             (and (map? att)
                                  (= vid (str (or (:vault-id norm-env) "")))
                                  (= att-seq (long (or (:vault-seq norm-env) -2)))
                                  (<= 0 score-bps 10000)
                                  (string? sig)
                                  (crypto/verify-canonical pk (fressian/encode-canonical tuple) sig))))
                          (catch #?(:clj Throwable :cljs :default) _ false)))
        verdict-verify-fn (fn
                            ([verifier-pubkey sig-hex]
                             (step! 20)
                             (let [env-eid (:escrow-id norm-env)
                                   env-dh (or (:deliverable-hash norm-env) "")]
                               (if (or (not (string? env-eid)) (str/blank? env-eid))
                                 false
                                 (escrow/verify-escrow-verdict-sig verifier-pubkey env-eid env-dh "PASS" sig-hex))))
                            ([verifier-pubkey verdict-or-opts sig-hex]
                             (step! 20)
                             (let [env-eid (:escrow-id norm-env)
                                   env-dh (or (:deliverable-hash norm-env) "")]
                               (cond
                                 (or (not (string? env-eid)) (str/blank? env-eid))
                                 false

                                 (map? verdict-or-opts)
                                 (let [opt-eid (or (:escrow-id verdict-or-opts) (:intent-id verdict-or-opts))
                                       opt-dh (:deliverable-hash verdict-or-opts)
                                       v (or (:verdict verdict-or-opts) "PASS")
                                       eid-ok? (if (some? opt-eid)
                                                 (= (schema/normalize-hex opt-eid) (schema/normalize-hex env-eid))
                                                 true)
                                       dh-ok? (if (and (some? opt-dh) (string? env-dh) (not (str/blank? env-dh)))
                                                (= (schema/normalize-hex opt-dh) (schema/normalize-hex env-dh))
                                                true)]
                                   (boolean
                                    (and eid-ok?
                                         dh-ok?
                                         (escrow/verify-escrow-verdict-sig verifier-pubkey env-eid env-dh v sig-hex))))

                                 :else
                                 (escrow/verify-escrow-verdict-sig verifier-pubkey env-eid env-dh verdict-or-opts sig-hex))))
                            ([verifier-pubkey expected-eid verdict sig-hex]
                             (step! 20)
                             (let [env-eid (:escrow-id norm-env)
                                   env-dh (or (:deliverable-hash norm-env) "")]
                               (boolean
                                (and (string? env-eid) (not (str/blank? env-eid))
                                     (string? expected-eid)
                                     (= (schema/normalize-hex expected-eid) (schema/normalize-hex env-eid))
                                     (escrow/verify-escrow-verdict-sig verifier-pubkey env-eid env-dh verdict sig-hex)))))
                            ([verifier-pubkey expected-eid expected-dh verdict sig-hex]
                             (step! 20)
                             (let [env-eid (:escrow-id norm-env)
                                   env-dh (or (:deliverable-hash norm-env) "")
                                   dh-match? (if (schema/non-blank-str? env-dh)
                                               (and (string? expected-dh)
                                                    (= (schema/normalize-hex expected-dh) (schema/normalize-hex env-dh)))
                                               (= (or (schema/normalize-hex expected-dh) "") ""))]
                               (boolean
                                (and (string? env-eid) (not (str/blank? env-eid))
                                     (string? expected-eid)
                                     (= (schema/normalize-hex expected-eid) (schema/normalize-hex env-eid))
                                     dh-match?
                                     (escrow/verify-escrow-verdict-sig verifier-pubkey env-eid env-dh verdict sig-hex))))))
        safe-range (fn [& args]
                     (let [n (case (count args)
                               1 (first args)
                               2 (- (second args) (first args))
                               3 (quot (- (second args) (first args)) (nth args 2))
                               0)]
                       (if (or (> (long n) 256) (< (long n) 0))
                         (throw (ex-info "Range size limit exceeded" {:reason :puzzle-budget-exceeded}))
                         (do
                           (step! (inc (long n)))
                           (apply range args)))))]
    {'solution solution
     'env norm-env
     'escrow norm-env
     'context norm-env
     '-bitecho-step! (fn [n] (step! (long n)))
     'fn metered-fn-macro
     'sha256 sha-fn
     'sha256-hex sha-fn
     'verify-signature sig-fn
     'verify-sig sig-fn
     'verify-sla-attestation sla-verify-fn
     'verify-escrow-verdict verdict-verify-fn
     'verify-verdict verdict-verify-fn
     'bytes= (wrap-1 =)
     '= (wrap-1 =)
     'not= (wrap-1 not=)
     '< (wrap-1 <)
     '<= (wrap-1 <=)
     '> (wrap-1 >)
     '>= (wrap-1 >=)
     '+ (wrap-1 +)
     '- (wrap-1 -)
     '* (wrap-1 *)
     'quot (wrap-1 quot)
     'mod (wrap-1 mod)
     'min (wrap-1 min)
     'max (wrap-1 max)
     'inc (wrap-1 inc)
     'dec (wrap-1 dec)
     'pos? (wrap-1 pos?)
     'zero? (wrap-1 zero?)
     'neg? (wrap-1 neg?)
     'even? (wrap-1 even?)
     'odd? (wrap-1 odd?)
     'true? (wrap-1 true?)
     'false? (wrap-1 false?)
     'nil? (wrap-1 nil?)
     'some? (wrap-1 some?)
     'number? (wrap-1 number?)
     'integer? (wrap-1 integer?)
     'string? (wrap-1 string?)
     'keyword? (wrap-1 keyword?)
     'map? (wrap-1 map?)
     'vector? (wrap-1 vector?)
     'set? (wrap-1 set?)
     'boolean (wrap-1 boolean)
     'not (wrap-1 not)
     'get (wrap-1 get)
     'get-in (wrap-1 get-in)
     'assoc (alloc assoc)
     'dissoc (wrap-1 dissoc)
     'select-keys (wrap-1 select-keys)
     'contains? (wrap-1 contains?)
     'keys (wrap-1 keys)
     'vals (wrap-1 vals)
     'count (wrap-1 count)
     'empty? (wrap-1 empty?)
     'seq (wrap-1 seq)
     'first (wrap-1 first)
     'second (wrap-1 second)
     'last (wrap-1 last)
     'rest (wrap-1 rest)
     'next (wrap-1 next)
     'nth (wrap-1 nth)
     'conj (alloc conj)
     'into (alloc into)
     'vec (alloc vec)
     'set (alloc set)
     'subvec (wrap-1 subvec)
     'str (alloc str)
     'subs (alloc subs)
     'map (coll map)
     'mapv (coll mapv)
     'filter (coll filter)
     'filterv (coll filterv)
     'reduce (coll reduce)
     'every? (coll every?)
     'some (coll some)
     'distinct (alloc distinct)
     'range safe-range}))

(defn- to-cond-map
  "Coerces vector conditions like [:release amt rec] or [:release rec amt] into condition maps."
  [c]
  (cond
    (map? c) c
    (and (sequential? c) (= :release (first c)))
    (if (number? (second c))
      {:type :release :amount (second c) :receiver (nth c 2 nil)}
      {:type :release :receiver (second c) :amount (nth c 2 nil)})
    (and (sequential? c) (= :refund (first c)))
    (if (number? (second c))
      {:type :refund :amount (second c) :receiver (nth c 2 nil)}
      {:type :refund :receiver (second c) :amount (nth c 2 nil)})
    :else c))

(defn- normalize-conditions
  [res env-ctx]
  (let [vault-mode? (boolean (:vault-mode? env-ctx))]
    (cond
      (true? res)
      (if vault-mode?
        {:valid? false :error :vault-requires-explicit-conditions}
        {:valid? true
         :conditions [{:type :release :receiver (:receiver env-ctx) :amount (long (or (:amount env-ctx) 0))}]})

      (or (false? res) (nil? res))
      {:valid? false :error :puzzle-returned-false}

      (or (map? res) (vector? res) (seq? res))
      (let [raw-conds (cond (map? res) (or (:conditions res) [res])
                            (or (vector? res) (seq? res)) (vec res)
                            :else [res])
            conditions (mapv to-cond-map raw-conds)
            env-epoch (long (or (:epoch env-ctx) 0))
            env-amount (long (or (:amount env-ctx) 0))]
        (if-not (and (sequential? conditions) (seq conditions) (every? map? conditions))
          {:valid? false :error :invalid-puzzle-conditions}
          (loop [rem conditions
                 out-conds []]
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
                    (let [remainder (- env-amount total-released)
                          final-conditions (cond-> final-outs
                                             (and (pos? remainder) (string? (:payer env-ctx)))
                                             (conj {:type :refund-remainder
                                                    :receiver (:payer env-ctx)
                                                    :amount remainder}))]
                      {:valid? true :conditions final-conditions}))))
              (let [c (first rem)
                    c-type (:type c)]
                (case c-type
                  (:assert-epoch-gte :assert-after-epoch)
                  (let [min-ep (long (or (:epoch c) (:min-epoch c) 0))]
                    (if (< env-epoch min-ep)
                      {:valid? false :error :epoch-before-min}
                      (recur (rest rem) out-conds)))

                  (:assert-epoch-lte :assert-before-epoch)
                  (let [max-ep (long (or (:epoch c) (:max-epoch c) max-safe-puzzle-int))]
                    (if (> env-epoch max-ep)
                      {:valid? false :error :epoch-after-max}
                      (recur (rest rem) out-conds)))

                  :assert-sig
                  (let [pk (:pubkey c)
                        sig (:signature c)
                        raw-msg (or (:message c) (:msg c))
                        bs (cond
                             (fressian/bytes? raw-msg) raw-msg
                             (string? raw-msg) (fressian/utf8->bytes (str raw-msg))
                             :else (fressian/encode-canonical raw-msg))
                        valid-sig? (try
                                     (boolean (and (string? pk) (string? sig) (crypto/verify pk bs sig)))
                                     (catch #?(:clj Throwable :cljs :default) _ false))]
                    (if-not valid-sig?
                      {:valid? false :error :invalid-signature-condition}
                      (recur (rest rem) out-conds)))

                  :assert-verdict
                  (let [env-eid (or (:escrow-id env-ctx) (:intent-id env-ctx))
                        env-dh (or (:deliverable-hash env-ctx) "")
                        pk (:pubkey c)
                        sig (or (:signature c) (:sig c))
                        opt-eid (or (:escrow-id c) (:intent-id c))
                        opt-dh (:deliverable-hash c)
                        exp-v (escrow/normalize-verdict (or (:expected-verdict c) "PASS"))
                        sub-v (escrow/normalize-verdict (if (contains? c :verdict) (:verdict c) exp-v))
                        eid-ok? (and (string? env-eid)
                                     (not (str/blank? env-eid))
                                     (or (nil? opt-eid)
                                         (= (schema/normalize-hex opt-eid) (schema/normalize-hex env-eid))))
                        dh-ok? (or (nil? opt-dh)
                                   (str/blank? (str env-dh))
                                   (= (schema/normalize-hex opt-dh) (schema/normalize-hex env-dh)))
                        valid-verdict? (and eid-ok?
                                            dh-ok?
                                            (string? exp-v)
                                            (= exp-v sub-v)
                                            (escrow/verify-escrow-verdict-sig pk env-eid env-dh exp-v sig))]
                    (if-not valid-verdict?
                      {:valid? false :error :invalid-verdict-condition}
                      (recur (rest rem) out-conds)))

                  :assert-sha256
                  (let [raw-pre (or (:preimage c) (:deliverable c))
                        bs (cond
                             (fressian/bytes? raw-pre) raw-pre
                             (string? raw-pre) (fressian/utf8->bytes (str raw-pre))
                             :else (fressian/encode-canonical raw-pre))
                        computed (str/lower-case (basalt/bytes->hex (crypto/sha256 bs)))
                        expected (str/lower-case (str (or (:hash c) (:deliverable-hash c))))]
                    (if (not= computed expected)
                      {:valid? false :error :hash-mismatch-condition}
                      (recur (rest rem) out-conds)))

                  :release
                  (let [recv (:receiver c)
                        amt (long (or (:amount c) (:value c) 0))]
                    (if-not (and (string? recv) (not (str/blank? recv)) (pos? amt))
                      {:valid? false :error :invalid-puzzle-conditions}
                      (recur (rest rem) (conj out-conds {:type :release :receiver recv :amount amt}))))

                  :allocate
                  (let [target-v (:target-vault-id c)
                        amt (long (or (:amount c) (:value c) 0))]
                    (cond
                      (not vault-mode?)
                      {:valid? false :error :escrow-vault-condition-forbidden}

                      (not (and (string? target-v) (not (str/blank? target-v)) (pos? amt)))
                      {:valid? false :error :invalid-puzzle-conditions}

                      :else
                      (recur (rest rem) (conj out-conds {:type :allocate :target-vault-id target-v :amount amt}))))

                  :relock
                  (let [amt (long (or (:amount c) (:value c) 0))
                        next-ph (:next-puzzle-hash c)]
                    (cond
                      (not vault-mode?)
                      {:valid? false :error :escrow-vault-condition-forbidden}

                      (not (and (not (neg? amt))
                                (string? next-ph)
                                (not (str/blank? next-ph))))
                      {:valid? false :error :invalid-puzzle-conditions}

                      :else
                      (recur (rest rem) (conj out-conds {:type :relock :amount amt :next-puzzle-hash (str/lower-case (str/trim next-ph))}))))

                  (:refund :refund-remainder)
                  (if vault-mode?
                    {:valid? false :error :vault-refund-forbidden}
                    (let [recv (or (:receiver c) (:payer env-ctx))
                          amt (long (or (:amount c) (:value c) 0))]
                      (if-not (and (string? recv)
                                   (not (str/blank? recv))
                                   (pos? amt)
                                   (or (nil? (:payer env-ctx)) (= recv (:payer env-ctx))))
                        {:valid? false :error :invalid-puzzle-conditions}
                        (recur (rest rem) (conj out-conds {:type :refund :receiver recv :amount amt})))))

                  ;; Unrecognized condition type
                  {:valid? false :error :invalid-puzzle-conditions}))))))

      :else
      {:valid? false :error :puzzle-returned-invalid-type})))

(defn eval-puzzle
  "Evaluates a ChiaLisp-style SCI puzzle source against a solution in an env context.
   Enforces:
   - Size limits for puzzle source and solution
   - Content-address match against (:puzzle-hash env-ctx) when present
   - Step budget limit (max-steps)
   - Zero host interop sandbox (:classes {})
   - Condition validity and conservation (sum <= env amount, remainder auto-refunded)."
  ([puzzle-source solution env-ctx]
   (eval-puzzle puzzle-source solution env-ctx nil))
  ([puzzle-source solution env-ctx opts]
   (let [max-steps (long (or (:max-steps opts) default-max-steps))
         max-bytes (long (or (:max-bytes opts) default-max-bytes))
         src-bytes (when (string? puzzle-source) (fressian/utf8->bytes puzzle-source))
         sol-bytes (try (fressian/encode-canonical (or solution {}))
                        (catch #?(:clj Throwable :cljs :default) _ nil))]
     (cond
       (or (not (string? puzzle-source))
           (nil? src-bytes)
           (> (fressian/count-bytes src-bytes) max-bytes)
           (nil? sol-bytes)
           (> (fressian/count-bytes sol-bytes) max-bytes))
       {:valid? false :error :puzzle-size-exceeded}

       (and (not (:strict-ast? opts))
            (re-find #"(?:^|[(\s])fn\*(?:[)\s]|$)" puzzle-source))
       {:valid? false :error :puzzle-eval-error :message "fn* is not allowed"}

       (and (:strict-ast? opts)
            (not (:ok? (puzzle-cid-strict puzzle-source))))
       {:valid? false :error :non-portable-puzzle-ast :message "Puzzle failed strict portable AST validation"}

       (and (:puzzle-hash env-ctx)
            (let [computed (if (:strict-ast? opts)
                             (:cid (puzzle-cid-strict puzzle-source))
                             (puzzle-cid puzzle-source))]
              (not= computed (str/lower-case (:puzzle-hash env-ctx)))))
       {:valid? false :error :puzzle-hash-mismatch}

       :else
       (let [steps (volatile! 0)
             step! (fn [^long n]
                     (let [c (vswap! steps + n)]
                       (when (> c max-steps)
                         (throw (ex-info "Puzzle step budget exceeded"
                                         {:reason :puzzle-budget-exceeded :steps c})))))
             bindings (build-sandbox-bindings step! solution env-ctx max-bytes)
             sci-opts {:classes {}
                       :deny ['loop 'recur 'while 'dotimes 'lazy-seq 'iterate 'repeat 'cycle
                              'def 'defn 'defmacro 'eval 'load-string 'resolve 'ns 'var
                              'alter-var-root! 'future 'pcalls 'pmap 'agent 'atom 'ref
                              'swap! 'reset! 'send 'send-off 'commute 'alter 'ref-set
                              'volatile! 'vswap! 'vreset! 'rand 'rand-int 'rand-nth 'shuffle
                              'slurp 'spit 'read-line 'pr 'prn 'print 'println]
                       :bindings bindings}]
         (try
           (let [ctx (sci/init sci-opts)
                 raw-res (sci/eval-string* ctx puzzle-source)
                 res (if (fn? raw-res)
                       (raw-res (or env-ctx {}) (or solution {}))
                       raw-res)]
             (assoc (normalize-conditions res env-ctx) :steps (long @steps)))
           (catch #?(:clj Throwable :cljs :default) e
             (let [d (ex-data e)
                   cause-d (when-let [c #?(:clj (.getCause ^Throwable e) :cljs (.-cause e))]
                             (ex-data c))
                   budget-exceeded? (or (= :puzzle-budget-exceeded (:reason d))
                                        (= :puzzle-budget-exceeded (:reason cause-d)))]
               (if budget-exceeded?
                 {:valid? false :error :puzzle-budget-exceeded :steps (long @steps)}
                 {:valid? false :error :puzzle-eval-error
                  :steps (long @steps)
                  :message #?(:clj (.getMessage ^Throwable e) :cljs (str e))})))))))))

(defmethod puzzle-ops/dispatch-sci-op :canonicalize-puzzle-ast
  [_ [puzzle-source]]
  (canonicalize-puzzle-ast puzzle-source))

(defmethod puzzle-ops/dispatch-sci-op :puzzle-cid
  [_ [puzzle-source]]
  (puzzle-cid puzzle-source))

(defmethod puzzle-ops/dispatch-sci-op :puzzle-cid-strict
  [_ [puzzle-source]]
  (puzzle-cid-strict puzzle-source))

(defmethod puzzle-ops/dispatch-sci-op :eval-puzzle
  [_ [puzzle-source solution env-ctx opts]]
  (eval-puzzle puzzle-source solution env-ctx opts))
