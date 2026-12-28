(ns bitecho.economy.puzzle-ops
  "Zero-SCI Pure Sans-IO Puzzle Runtime Boundary (`FEAT-BROWSER-BUNDLE-SCI-SPLIT`).

   Holds puzzle constants, precomputed constant CIDs, fail-closed verb predicates,
   and an injectable dynamic runtime var (`*sci-runtime*`, 0 atoms) populated by
   `bitecho.economy.puzzle` when SCI + Edamame are loaded:
   - JVM (`:clj`): auto-resolves `bitecho.economy.puzzle` lazily on first call.
   - Node CLI / Tests: `node_main`, `full_node_main`, and test runners require
     `bitecho.economy.puzzle` eagerly at boot.
   - Browser (`bitecho.browser-main`): loads `dist/bitecho-sci.js` (`bitecho.browser-sci`)
     on demand only when a puzzle/SCI verb or escrow pre-evaluation executes, cutting
     `sci.core` + `edamame.core` out of initial `dist/bitecho-browser.js`."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.core.data :as data]
            [clojure.string :as str]))

(def default-max-steps
  "Default step budget limit for pure SCI puzzle evaluation."
  10000)

(def default-max-bytes
  "Default byte limit for puzzle source and solution payloads."
  16384)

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

(def ^{:doc "Precomputed canonical AST CID of `standard-htlc-puzzle-source`."}
  standard-htlc-cid-hex
  "d7cc160d960b9b63b3e2651dc4d8102d0277aa65d1deec681f9607aeb8559561")

(defn standard-htlc-cid
  "Returns the canonical CID of the standard HTLC puzzle source."
  []
  standard-htlc-cid-hex)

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

(def ^{:doc "Precomputed canonical AST CID of `canonical-bounty-puzzle-source`."}
  canonical-bounty-cid-hex
  "f577a80e3ba5c790abe6e8e9c921b34d97edaf5eb0ebb916a9acd38d2a3cba20")

(defn canonical-bounty-cid
  "Returns the canonical 64-char SHA-256 hex CID of `canonical-bounty-puzzle-source`."
  []
  canonical-bounty-cid-hex)

(defonce
  ^{:dynamic true
    :doc "Registered SCI/Edamame implementation map `{:canonicalize-puzzle-ast fn, :puzzle-cid fn, :eval-puzzle fn, :eval-repl fn}`."}
  *sci-runtime*
  nil)

(defn register-sci-runtime!
  "Registers the concrete SCI + Edamame evaluator ops into the pure boundary."
  [ops]
  (when (and (map? ops)
             (ifn? (:canonicalize-puzzle-ast ops))
             (ifn? (:puzzle-cid ops))
             (ifn? (:eval-puzzle ops)))
    #?(:clj (alter-var-root #'*sci-runtime* #(merge (or % {}) ops))
       :cljs (set! *sci-runtime* (merge (or *sci-runtime* {}) ops)))
    true))

(defn register-repl-runtime!
  "Registers the BIP-053 tiered SCI REPL evaluator into `*sci-runtime*` (0 atoms)."
  [eval-repl-fn]
  (when (ifn? eval-repl-fn)
    #?(:clj (alter-var-root #'*sci-runtime* assoc :eval-repl eval-repl-fn)
       :cljs (set! *sci-runtime* (assoc (or *sci-runtime* {}) :eval-repl eval-repl-fn)))
    true))

(def ^:dynamic *disable-auto-clj-sci*
  "Testing seam allowing callers to simulate an unloaded SCI runtime on JVM deterministically."
  false)

(defn- ensure-clj-sci!
  []
  #?(:clj
     (when (and (not *disable-auto-clj-sci*) (nil? (:eval-puzzle *sci-runtime*)))
       (try
         (requiring-resolve 'bitecho.economy.puzzle/eval-puzzle)
         (catch Throwable _ nil)))
     :cljs nil))

(defn- ensure-clj-repl!
  []
  #?(:clj
     (when (and (not *disable-auto-clj-sci*) (nil? (:eval-repl *sci-runtime*)))
       (try
         (requiring-resolve 'bitecho.transport.sci-repl/eval-repl)
         (catch Throwable _ nil)))
     :cljs nil))

(defn repl-loaded?
  "Returns true iff the BIP-053 SCI REPL runtime is loaded and registered."
  []
  (ensure-clj-repl!)
  (ifn? (:eval-repl *sci-runtime*)))

(defn eval-repl
  "Delegates BIP-053 tiered SCI REPL evaluation to the registered lazy SCI REPL runtime,
   failing closed with `{:ok? false :error :sci-runtime-not-loaded}` when unloaded."
  [req]
  (ensure-clj-repl!)
  (if-let [f (:eval-repl *sci-runtime*)]
    (f req)
    {:ok? false
     :error :sci-runtime-not-loaded}))

(defn sci-loaded?
  "Returns true iff the SCI + Edamame runtime is loaded and registered."
  []
  (ensure-clj-sci!)
  (let [rt *sci-runtime*]
    (boolean (and (map? rt)
                  (ifn? (:canonicalize-puzzle-ast rt))
                  (ifn? (:puzzle-cid rt))
                  (ifn? (:eval-puzzle rt))))))

(defn canonicalize-puzzle-ast
  "Delegates AST canonicalization to registered Edamame ops; returns nil if unloaded."
  [puzzle-source]
  (ensure-clj-sci!)
  (when-let [f (:canonicalize-puzzle-ast *sci-runtime*)]
    (f puzzle-source)))

(defn try-puzzle-cid
  "Non-throwing SCI-safe CID resolver (BIP-059-CELL-SHADOW FM-3):
   - Fast-paths known precomputed canonical puzzle sources without touching `*sci-runtime*`.
   - Delegates custom string sources to registered `:puzzle-cid-strict` (when `:strict? true`)
     or `:puzzle-cid`, returning `{:ok? false :error :sci-runtime-not-loaded}` when unloaded
     (never throwing in SCI-free browser base bundles)."
  ([puzzle-source]
   (try-puzzle-cid puzzle-source nil))
  ([puzzle-source {:keys [strict?]}]
   (cond
     (not (string? puzzle-source))
     {:ok? true :cid (data/compute-cid puzzle-source)}

     (= puzzle-source standard-htlc-puzzle-source)
     {:ok? true :cid standard-htlc-cid-hex :precomputed? true}

     (= puzzle-source canonical-bounty-puzzle-source)
     {:ok? true :cid canonical-bounty-cid-hex :precomputed? true}

     :else
     (do
       (ensure-clj-sci!)
       (let [rt *sci-runtime*]
         (if strict?
           (if-let [f (:puzzle-cid-strict rt)]
             (f puzzle-source)
             {:ok? false :error :sci-runtime-not-loaded})
           (if-let [f (:puzzle-cid rt)]
             {:ok? true :cid (f puzzle-source)}
             {:ok? false :error :sci-runtime-not-loaded})))))))

(defn puzzle-cid
  "Computes canonical lowercase 64-character SHA-256 hex CID for a puzzle source.
   Non-string payloads compute directly via `data/compute-cid`; string sources require
   registered Edamame ops and fail closed with `:sci-runtime-not-loaded` if absent."
  [puzzle-source]
  (if (string? puzzle-source)
    (do
      (ensure-clj-sci!)
      (if-let [f (:puzzle-cid *sci-runtime*)]
        (f puzzle-source)
        (throw (ex-info "SCI/Edamame puzzle runtime not loaded"
                        {:reason :sci-runtime-not-loaded}))))
    (data/compute-cid puzzle-source)))

(defn eval-puzzle
  "Evaluates a ChiaLisp-style SCI puzzle cleanly through the registered SCI ops,
   failing closed with `{:valid? false :error :sci-runtime-not-loaded}` when unloaded."
  ([puzzle-source solution env-ctx]
   (eval-puzzle puzzle-source solution env-ctx nil))
  ([puzzle-source solution env-ctx opts]
   (ensure-clj-sci!)
   (if-let [f (:eval-puzzle *sci-runtime*)]
     (f puzzle-source solution env-ctx opts)
     {:valid? false
      :error :sci-runtime-not-loaded
      :conditions []
      :steps 0
      :message "SCI/Edamame puzzle runtime not loaded"})))

(def sci-direct-verbs
  "CLI/MCP verbs that always require the SCI/Edamame runtime."
  #{"puzzle-eval" "puzzle-hash" "settle" "settle-intent" "release-intent" "spend"})

(defn- non-blank-arg?
  [cmd-map & ks]
  (and (map? cmd-map)
       (boolean
        (some (fn [k]
                (let [v (get cmd-map k)]
                  (and (some? v) (not (str/blank? (str v))))))
              ks))))

(defn command-requires-sci?
  "Pure predicate returning true iff `verb` + `params-clj` may invoke SCI/Edamame
   (`puzzle-eval`, `puzzle-hash`, escrow release/spend/settle pre-validation, or
   `lock-intent`/`lock` with an explicit `puzzle_source`)."
  [verb params-clj]
  (let [v (some-> verb str str/trim str/lower-case)]
    (cond
      (contains? sci-direct-verbs v)
      true

      (contains? #{"lock" "lock-intent"} v)
      (non-blank-arg? params-clj "puzzle_source" "puzzle-source" :puzzle_source :puzzle-source)

      (contains? #{"refund" "refund-intent"} v)
      (non-blank-arg? params-clj "puzzle_source" "puzzle-source" :puzzle_source :puzzle-source)

      :else false)))
