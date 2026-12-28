(ns bitecho.economy.escrow
  "Pure Sans-IO Escrow & Hash-Lock Settlement Primitives for Bitecho.
   Portable across Clojure (JVM) and ClojureScript (Node/Browser).
   Enforces single-currency ($ECHO) verified-outcome escrow lifecycle:
   :lock-intent -> :release-intent (preimage or payer signature) or :refund-intent (timeout).
   Guarantees mandatory tau = 0.5% protocol settlement take burned on verified release."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.puzzle-ops :as puzzle]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]))

(defn valid-deliverable-hash?
  "Returns true if s is a valid 64-character hex string representing a SHA-256 commitment."
  [s]
  (boolean
   (and (string? s)
        (re-matches #"(?i)[0-9a-f]{64}" (str/trim s)))))

(defn normalize-hex
  "Trims and lower-cases a hex string."
  [s]
  (cond
    (string? s) (str/lower-case (str/trim s))
    (fressian/bytes? s) (str/lower-case (basalt/bytes->hex s))
    :else nil))

(defn normalize-party
  "Normalizes a public key party identifier (string hex or byte array) to lower-case hex string."
  [p]
  (cond
    (string? p) (str/lower-case (str/trim p))
    (fressian/bytes? p) (str/lower-case (basalt/bytes->hex p))
    :else nil))

(defn canonical-escrow-id-str
  "Formats canonical string for escrow identification, optionally scoped to network-uri."
  ([payer receiver amount deliverable-hash created-epoch expires-epoch nonce]
   (canonical-escrow-id-str payer receiver amount deliverable-hash created-epoch expires-epoch nonce nil))
  ([payer receiver amount deliverable-hash created-epoch expires-epoch nonce network-uri]
   (str "bitecho-escrow-v1|"
        (when (and (string? network-uri) (not (str/blank? network-uri)))
          (str (str/trim network-uri) "|"))
        (normalize-party payer) "|"
        (normalize-party receiver) "|"
        (long (if (integer? amount) amount (or amount 0))) "|"
        (normalize-hex deliverable-hash) "|"
        (long (if (integer? created-epoch) created-epoch (or created-epoch 0))) "|"
        (long (if (integer? expires-epoch) expires-epoch (or expires-epoch 0))) "|"
        (or nonce "0"))))

(defn compute-escrow-id
  "Computes deterministic 64-character SHA-256 hex escrow-id from escrow parameters."
  ([m]
   (compute-escrow-id (or (:payer m) (get m "payer"))
                      (or (:receiver m) (get m "receiver") (:recipient m) (get m "recipient"))
                      (or (:amount m) (get m "amount"))
                      (or (:deliverable-hash m) (:puzzle-hash m)
                          (get m "deliverable_hash") (get m "puzzle_hash")
                          (get m "deliverable-hash") (get m "puzzle-hash"))
                      (or (:created-epoch m) (get m "created_epoch") (get m "created-epoch") 0)
                      (or (:expires-epoch m) (get m "expires_epoch") (get m "expires-epoch"))
                      (or (:nonce m) (get m "nonce") "0")
                      (or (:network-uri m) (get m "network_uri") (get m "network-uri"))))
  ([payer receiver amount deliverable-hash created-epoch expires-epoch nonce]
   (compute-escrow-id payer receiver amount deliverable-hash created-epoch expires-epoch nonce nil))
  ([payer receiver amount deliverable-hash created-epoch expires-epoch nonce network-uri]
   (let [s (canonical-escrow-id-str payer receiver amount deliverable-hash created-epoch expires-epoch nonce network-uri)
         b (fressian/utf8->bytes s)]
     (basalt/bytes->hex (crypto/sha256 b)))))

(defn normalize-verdict
  "Normalizes an escrow verdict keyword or string (`:pass` / \"PASS\" -> \"PASS\",
   `:fail` / \"FAIL\" -> \"FAIL\"), returning nil on blank, whitespace-containing,
   or delimiter-unsafe inputs (`|`, CR, LF)."
  [verdict]
  (let [raw (cond
              (keyword? verdict) (name verdict)
              (string? verdict) verdict
              :else nil)]
    (when (string? raw)
      (let [trimmed (str/trim raw)]
        (when (and (not (str/blank? trimmed))
                   (not (re-find #"[\|\r\n\s]" trimmed)))
          (str/upper-case trimmed))))))

(defn- normalize-verdict-id-component
  [v allow-blank?]
  (let [norm (normalize-hex v)]
    (cond
      (or (nil? norm) (str/blank? norm))
      (when allow-blank? "")

      (re-find #"[\|\r\n\s]" norm)
      nil

      :else
      norm)))

(defn canonical-escrow-verdict-str
  "Formats canonical domain-separated escrow verdict string binding `escrow-id`,
   optional `deliverable-hash`, and normalized verdict:
   `bitecho-escrow-verdict-v1|<escrow-id>|<deliverable-hash>|<VERDICT>`.
   Fails closed (returns nil) on blank escrow-id/verdict or delimiter smuggling."
  ([escrow-id verdict]
   (canonical-escrow-verdict-str escrow-id "" verdict))
  ([escrow-id deliverable-hash verdict]
   (let [eid (normalize-verdict-id-component escrow-id false)
         dh (normalize-verdict-id-component deliverable-hash true)
         v (normalize-verdict verdict)]
     (when (and (string? eid) (string? dh) (string? v))
       (str "bitecho-escrow-verdict-v1|" eid "|" dh "|" v)))))

(defn sign-escrow-verdict
  "Signs canonical escrow-bound verdict payload (`canonical-escrow-verdict-str`) with
   verifier private key bytes/hex. Returns lowercase hex signature string, or nil
   if inputs are invalid (never signing blank or delimiter-unsafe escrow IDs)."
  ([privkey-bytes escrow-id verdict]
   (sign-escrow-verdict privkey-bytes escrow-id "" verdict))
  ([privkey-bytes escrow-id deliverable-hash verdict]
   (when-let [s (canonical-escrow-verdict-str escrow-id deliverable-hash verdict)]
     (when (or (fressian/bytes? privkey-bytes)
               (and (string? privkey-bytes) (not (str/blank? privkey-bytes))))
       (try
         (let [b (fressian/utf8->bytes s)
               sk (if (string? privkey-bytes)
                    (basalt/hex->bytes (str/trim privkey-bytes))
                    privkey-bytes)
               sig (crypto/sign sk b)]
           (if (string? sig)
             (str/lower-case sig)
             (str/lower-case (basalt/bytes->hex sig))))
         (catch #?(:clj Exception :cljs :default) _ nil))))))

(defn verify-escrow-verdict-sig
  "Verifies a verifier signature strictly against the canonical `escrow-id`-bound
   verdict string (`canonical-escrow-verdict-str`). Fails closed (false) on blank
   `escrow-id`, delimiter injection, bare \"PASS\" signatures, deliverable mismatch,
   verdict mismatch, or invalid key/signature bytes."
  ([verifier-pubkey-hex escrow-id verdict sig-hex]
   (verify-escrow-verdict-sig verifier-pubkey-hex escrow-id "" verdict sig-hex))
  ([verifier-pubkey-hex escrow-id deliverable-hash verdict sig-hex]
   (try
     (let [pk (normalize-hex verifier-pubkey-hex)
           sig (normalize-hex sig-hex)
           s (canonical-escrow-verdict-str escrow-id deliverable-hash verdict)]
       (boolean
        (and (string? pk) (not (str/blank? pk))
             (string? sig) (not (str/blank? sig))
             (string? s)
             (crypto/verify pk (fressian/utf8->bytes s) sig))))
     (catch #?(:clj Exception :cljs :default) _ false))))

(defn canonical-escrow-release-str
  "Formats canonical outcome attestation string for payer Ed25519 release signature."
  [escrow-id deliverable-hash]
  (str "bitecho-escrow-release-v1|"
       (normalize-hex escrow-id) "|"
       (normalize-hex deliverable-hash)))

(defn sign-escrow-release
  "Signs canonical outcome release string using payer's private key bytes. Returns hex string."
  [privkey-bytes escrow-id deliverable-hash]
  (let [s (canonical-escrow-release-str escrow-id deliverable-hash)
        b (fressian/utf8->bytes s)
        sig (crypto/sign (if (string? privkey-bytes) (basalt/hex->bytes privkey-bytes) privkey-bytes) b)]
    (if (string? sig) sig (basalt/bytes->hex sig))))

(defn verify-escrow-release-sig
  "Verifies payer's Ed25519 signature over canonical outcome release string.
   Supports shell-boundary pre-verification."
  [payer-pubkey escrow-id deliverable-hash sig-bytes-or-hex]
  (try
    (let [pub-bytes (cond
                      (fressian/bytes? payer-pubkey) payer-pubkey
                      (string? payer-pubkey) (basalt/hex->bytes payer-pubkey)
                      :else nil)
          sig-bytes (cond
                      (fressian/bytes? sig-bytes-or-hex) sig-bytes-or-hex
                      (string? sig-bytes-or-hex) (basalt/hex->bytes sig-bytes-or-hex)
                      :else nil)
          s (canonical-escrow-release-str escrow-id deliverable-hash)
          msg-bytes (fressian/utf8->bytes s)]
      (boolean
       (and pub-bytes sig-bytes
            (crypto/verify pub-bytes msg-bytes sig-bytes))))
    (catch #?(:clj Exception :cljs :default) _ false)))

(defn verify-deliverable-preimage
  "Verifies whether SHA-256(preimage) equals deliverable-hash."
  [preimage deliverable-hash]
  (try
    (and (string? preimage)
         (valid-deliverable-hash? deliverable-hash)
         (let [b (fressian/utf8->bytes preimage)
               h (basalt/bytes->hex (crypto/sha256 b))]
           (= (normalize-hex h) (normalize-hex deliverable-hash))))
    (catch #?(:clj Exception :cljs :default) _ false)))

(defn calculate-escrow-settlement-take
  "Computes mandatory tau = 0.5% protocol settlement take via (burn/calculate-settlement-take amount take-bps)
   with take-bps = (max 1 configured-bps) and minimum 1 unit burned for positive amounts."
  ([amount]
   (calculate-escrow-settlement-take amount burn/default-settlement-take-bps))
  ([amount configured-bps]
   (let [amt (long (or amount 0))
         take-bps (max 1 (long (or configured-bps burn/default-settlement-take-bps)))
         calc-take (burn/calculate-settlement-take amt take-bps)]
     (if (pos? amt)
       (max 1 calc-take)
       0))))

(defn- mul-div-quot-rem
  "Exact overflow-safe `[quot-long rem-bigint]` for non-negative `a * b / d` across JVM and CLJS
   (BIP-059-CELL-SHADOW D2: prevents overflow at BIP-058 `4.2e15` sub-unit scale)."
  [a b d]
  #?(:clj (let [prod (* (bigint a) (bigint b))
                bd (bigint d)]
            [(long (quot prod bd)) (rem prod bd)])
     :cljs (let [ba (js/BigInt (js/Math.trunc a))
                 bb (js/BigInt (js/Math.trunc b))
                 bd (js/BigInt (js/Math.trunc d))
                 prod (js* "(~{} * ~{})" ba bb)
                 q (js* "~{} / ~{}" prod bd)
                 r (js* "~{} % ~{}" prod bd)]
             [(js/Number q) r])))

(defn- compare-bigint-desc
  [r1 r2]
  #?(:clj (compare r2 r1)
     :cljs (cond
             (js* "~{} > ~{}" r2 r1) 1
             (js* "~{} < ~{}" r2 r1) -1
             :else 0)))

(defn apportion-settlement-take
  "Applies Hamilton largest-remainder apportionment across a sequence of `:release`
   conditions using a single aggregate `calculate-escrow-settlement-take` on the total
   gross release amount (BIP-026 §1.3 P3.1, B5; overflow-safe up to BIP-058 `4.2e15`).
   Guarantees for every output i:
   - 0 <= take_i <= amount_i
   - net_i = amount_i - take_i >= 0
   - sum(take_i) == total-take
   - sum(net_i) + total-take == total-release-gross
   Deterministic tie-breaking by condition index."
  ([release-conditions]
   (apportion-settlement-take release-conditions burn/default-settlement-take-bps))
  ([release-conditions configured-bps]
   (let [conds (vec (or release-conditions []))
         total-gross (reduce + 0 (map (comp long #(or (:amount %) 0)) conds))]
     (if (or (empty? conds) (<= total-gross 0))
       (mapv (fn [c] (assoc c :take 0 :net (long (or (:amount c) 0)))) conds)
       (let [total-take (calculate-escrow-settlement-take total-gross configured-bps)
             indexed (mapv (fn [idx c]
                             (let [amt (long (or (:amount c) 0))
                                   [base rem-num] (mul-div-quot-rem amt total-take total-gross)]
                               {:idx idx :cond c :amount amt :base base :rem rem-num}))
                           (range (count conds))
                           conds)
             base-sum (reduce + 0 (map :base indexed))
             rem-units (- total-take base-sum)
             final-items (loop [items (mapv (fn [item] (assoc item :take (:base item))) indexed)
                                remaining (long (max 0 rem-units))]
                           (if (<= remaining 0)
                             items
                             (let [eligible (->> items
                                                 (filter #(< (:take %) (:amount %)))
                                                 (sort (fn [a b]
                                                         (let [c (compare-bigint-desc (:rem a) (:rem b))]
                                                           (if (zero? c)
                                                             (compare (:idx a) (:idx b))
                                                             c)))))
                                   bump-idxs (set (map :idx (take remaining eligible)))]
                               (if (empty? bump-idxs)
                                 items
                                 (recur (mapv (fn [item]
                                                (if (contains? bump-idxs (:idx item))
                                                  (update item :take inc)
                                                  item))
                                              items)
                                        (- remaining (count bump-idxs)))))))]
         (mapv (fn [{:keys [cond amount take]}]
                 (let [n (- amount take)]
                   (assoc cond :take take :net n)))
               final-items))))))

;; =============================================================================
;; HIVE-BIP-004: Generalized Bounty SCI Predicate Bridge
;; =============================================================================

(defn- normalize-required-key
  [k]
  (cond
    (keyword? k) k
    (and (string? k) (not (str/blank? k)))
    (let [clean (str/replace (str/trim k) #"^:+" "")
          idx-slash (str/index-of clean "/")]
      (if (and idx-slash (pos? idx-slash) (< (inc idx-slash) (count clean)))
        (keyword (subs clean 0 idx-slash) (subs clean (inc idx-slash)))
        (keyword clean)))
    :else nil))

(defn- parse-decimal-long
  [s]
  (when (and (string? s) (re-matches #"\d+" s))
    #?(:clj (Long/parseLong s)
       :cljs (js/parseInt s 10))))

(defn- extract-embedded-take-bps
  [predicate-src]
  (when (string? predicate-src)
    (when-let [[_ bps-s] (re-find #"expected-take-bps\s+(\d+)" predicate-src)]
      (parse-decimal-long bps-s))))

(defn- sha256-utf8-hex
  [s]
  (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes s)))))

(defn bounty->escrow-predicate-spec
  "Projects a HIVE-BIP-004 generalized bounty map
   `{:bounty/id :bounty/requester :bounty/demand-query :bounty/deliverable-pred :bounty/escrow}`
   into the spec map accepted by `build-bounty-escrow-predicate`."
  [bounty]
  (let [b (or bounty {})
        dpred (or (:bounty/deliverable-pred b) {})
        esc (or (:bounty/escrow b) {})]
    {:bounty-id (or (:bounty/id b) (:bounty-id b))
     :claimant-pubkey (or (:claimant-pubkey esc) (:claimant esc) (:receiver esc) (:claimant-pubkey b))
     :required-keys (or (:required-keys dpred) (:required-keys b) [])
     :min-traces (if (contains? dpred :min-traces)
                   (:min-traces dpred)
                   (if (contains? b :min-traces) (:min-traces b) 1))
     :expires-epoch (or (:expires-epoch esc) (:timeout-epoch esc) (:expires-epoch b))
     :take-bps (if (contains? esc :take-bps)
                 (:take-bps esc)
                 (or (:take-bps b) burn/default-settlement-take-bps))}))

(defn build-bounty-escrow-predicate
  "Builds a canonical, deterministic SCI escrow predicate source string (plus SHA-256 hex hash
   and AST `puzzle-cid`) for a HIVE-BIP-004 generalized bounty without changing validator protocol.
   Verifies inside Bitecho's sandboxed SCI evaluator:
   1. `claimant-pubkey` matches the spender/claimant,
   2. `current-epoch < expires-epoch`,
   3. deliverable map is non-empty and contains all `required-keys` (non-nil, non-blank),
   4. `traces` is a sequential collection of maps with `(>= (count traces) min-traces)` and
      every trace's `:trace/actor-pubkey` matches `claimant-pubkey`,
   5. deliverable `:trace-head-hash` matches a trace's `:trace/deliverable-cid` when present."
  [{:keys [bounty-id claimant-pubkey required-keys min-traces expires-epoch take-bps]}]
  (let [bid (when (string? bounty-id) (str/trim bounty-id))
        norm-claimant (normalize-party claimant-pubkey)
        raw-req-keys (or required-keys [])
        req-keys-valid? (and (or (sequential? raw-req-keys) (set? raw-req-keys))
                             (every? some? (map normalize-required-key raw-req-keys)))
        norm-req-keys (when req-keys-valid?
                        (->> raw-req-keys
                             (map normalize-required-key)
                             distinct
                             (sort-by pr-str)
                             vec))
        eff-min-traces (if (nil? min-traces) 1 min-traces)
        eff-take-bps (if (nil? take-bps) burn/default-settlement-take-bps take-bps)]
    (if-not (and (string? bid) (not (str/blank? bid))
                 (string? norm-claimant) (not (str/blank? norm-claimant))
                 req-keys-valid?
                 (integer? eff-min-traces) (pos? eff-min-traces)
                 (integer? expires-epoch) (pos? expires-epoch)
                 (integer? eff-take-bps) (<= 0 eff-take-bps burn/max-settlement-take-bps))
      {:ok? false
       :error :invalid-bounty-predicate-spec
       :diagnostics [{:fx/type :fx/diagnose
                      :code :invalid-bounty-predicate-spec
                      :count 1
                      :detail {:bounty-id bid
                               :claimant-pubkey norm-claimant
                               :expires-epoch expires-epoch
                               :min-traces eff-min-traces
                               :take-bps eff-take-bps}}]}
      (let [pred-src
            (str "(fn [env solution]\n"
                 "  (let [expected-bounty-id " (pr-str bid) "\n"
                 "        expected-claimant " (pr-str norm-claimant) "\n"
                 "        required-keys " (pr-str norm-req-keys) "\n"
                 "        expected-min-traces " (long eff-min-traces) "\n"
                 "        expected-expires " (long expires-epoch) "\n"
                 "        expected-take-bps " (long eff-take-bps) "\n"
                 "        claimant (or (:claimant-pubkey env) (:receiver env))\n"
                 "        current-epoch (:epoch env)\n"
                 "        gross (:amount env)\n"
                 "        deliverable (:deliverable solution)\n"
                 "        traces (:traces solution)\n"
                 "        non-blank-val? (fn [v]\n"
                 "                         (cond\n"
                 "                           (or (nil? v) (false? v)) false\n"
                 "                           (string? v) (boolean\n"
                 "                                        (some (fn [ch]\n"
                 "                                                (and (not= ch \\space)\n"
                 "                                                     (not= ch \\tab)\n"
                 "                                                     (not= ch \\newline)\n"
                 "                                                     (not= ch \\return)))\n"
                 "                                              v))\n"
                 "                           :else true))\n"
                 "        bounty-ok? (and (contains? env :bounty-id)\n"
                 "                        (= (:bounty-id env) expected-bounty-id))\n"
                 "        take-bps-ok? (and (contains? env :take-bps)\n"
                 "                          (= (:take-bps env) expected-take-bps))\n"
                 "        claimant-ok? (and (string? claimant)\n"
                 "                          (= claimant expected-claimant))\n"
                 "        epoch-ok? (and (integer? current-epoch)\n"
                 "                       (< current-epoch expected-expires))\n"
                 "        deliverable-ok? (and (map? deliverable)\n"
                 "                             (not (empty? deliverable))\n"
                 "                             (every? (fn [k]\n"
                 "                                       (and (contains? deliverable k)\n"
                 "                                            (non-blank-val? (get deliverable k))))\n"
                 "                                     required-keys))\n"
                 "        traces-seq? (or (vector? traces) (seq? traces))\n"
                 "        traces-ok? (and traces-seq?\n"
                 "                        (>= (count traces) expected-min-traces)\n"
                 "                        (every? (fn [t]\n"
                 "                                  (and (map? t)\n"
                 "                                       (string? (get t :trace/actor-pubkey))\n"
                 "                                       (= (get t :trace/actor-pubkey) expected-claimant)))\n"
                 "                                traces))\n"
                 "        head-hash (when (map? deliverable) (get deliverable :trace-head-hash))\n"
                 "        head-hash-ok? (if (and (map? deliverable) (contains? deliverable :trace-head-hash))\n"
                 "                        (and (string? head-hash)\n"
                 "                             (non-blank-val? head-hash)\n"
                 "                             (boolean\n"
                 "                              (some (fn [t]\n"
                 "                                      (and (map? t)\n"
                 "                                           (= (get t :trace/deliverable-cid) head-hash)))\n"
                 "                                    traces)))\n"
                 "                        true)]\n"
                 "    (if (and (integer? gross)\n"
                 "             (pos? gross)\n"
                 "             bounty-ok?\n"
                 "             take-bps-ok?\n"
                 "             claimant-ok?\n"
                 "             epoch-ok?\n"
                 "             deliverable-ok?\n"
                 "             traces-ok?\n"
                 "             head-hash-ok?)\n"
                 "      [[:release gross expected-claimant]]\n"
                 "      false)))")
            sha256-hex (sha256-utf8-hex pred-src)]
        (if-not (puzzle/sci-loaded?)
          {:ok? false
           :error :sci-runtime-not-loaded
           :diagnostics [{:fx/type :fx/diagnose :code :sci-runtime-not-loaded :count 1 :detail {:bounty-id bid}}]}
          {:ok? true
           :predicate-src pred-src
           :predicate-sha256 sha256-hex
           :puzzle-cid (puzzle/puzzle-cid pred-src)
           :spec {:bounty-id bid
                  :claimant-pubkey norm-claimant
                  :required-keys norm-req-keys
                  :min-traces (long eff-min-traces)
                  :expires-epoch (long expires-epoch)
                  :take-bps (long eff-take-bps)}
           :diagnostics []})))))

(defn normalize-traces-for-eval
  "Normalizes generalized bounty trace entries across keyword and JSON string keys and
   lowercases/trims `:trace/actor-pubkey` via `normalize-party`."
  [traces]
  (if (or (vector? traces) (seq? traces))
    (mapv (fn [t]
            (if (map? t)
              (let [raw-id (or (:trace/id t) (get t "trace/id") (:id t) (get t "id"))
                    raw-actor (or (:trace/actor-pubkey t)
                                  (get t "trace/actor-pubkey")
                                  (get t "trace/actor_pubkey")
                                  (:actor-pubkey t)
                                  (get t "actor_pubkey")
                                  (get t "actor-pubkey"))
                    raw-dcid (or (:trace/deliverable-cid t)
                                 (get t "trace/deliverable-cid")
                                 (get t "trace/deliverable_cid")
                                 (:deliverable-cid t)
                                 (get t "deliverable_cid")
                                 (get t "deliverable-cid"))
                    norm-actor (normalize-party raw-actor)]
                (cond-> t
                  (and (some? raw-id) (nil? (:trace/id t)))
                  (assoc :trace/id raw-id)
                  norm-actor
                  (assoc :trace/actor-pubkey norm-actor)
                  (and (some? raw-dcid) (nil? (:trace/deliverable-cid t)))
                  (assoc :trace/deliverable-cid raw-dcid)))
              t))
          traces)
    traces))

(defn- settlement-failure
  [err-kw detail]
  {:ok? false
   :valid? false
   :error err-kw
   :payout-ech 0
   :take-burned-ech 0
   :diagnostics [{:fx/type :fx/diagnose
                  :code err-kw
                  :count 1
                  :detail detail}]})

(defn eval-bounty-escrow-settlement
  "Evaluates a generalized bounty SCI predicate via Bitecho's sandboxed SCI evaluator
   (`bitecho.economy.puzzle/eval-puzzle`), computing exact integer-floor `payout-ech` +
   `take-burned-ech` conservation (`payout-ech + take-burned-ech == amount-ech`) and failing
   closed with counted `:diagnose` on rejection, expiry, hash mismatch, or invalid inputs."
  [predicate-src ctx]
  (let [src (if (map? predicate-src) (:predicate-src predicate-src) predicate-src)
        c (or ctx {})
        amount-ech (if (contains? c :amount-ech) (:amount-ech c) (:amount c))
        current-epoch (if (contains? c :current-epoch) (:current-epoch c) (:epoch c))
        norm-claimant (normalize-party (or (:claimant-pubkey c) (:claimant c) (:spender c) (:receiver c)))
        expected-sha (some-> (:expected-sha256 c) normalize-hex)
        embedded-bps (extract-embedded-take-bps src)
        min-take-bps (:min-take-bps c)
        missing-required-take-bps? (and (true? (:require-take-bps? c))
                                        (not (contains? c :take-bps)))
        eff-take-bps (cond
                       (contains? c :take-bps) (:take-bps c)
                       (some? embedded-bps) embedded-bps
                       :else burn/default-settlement-take-bps)]
    (cond
      (or (not (string? src)) (str/blank? src))
      (settlement-failure :invalid-predicate-source {:predicate-src src})

      (or (not (integer? amount-ech)) (not (pos? amount-ech)))
      (settlement-failure :invalid-escrow-amount {:amount-ech amount-ech})

      (not (integer? current-epoch))
      (settlement-failure :invalid-current-epoch {:current-epoch current-epoch})

      (or missing-required-take-bps?
          (not (integer? eff-take-bps))
          (< eff-take-bps 0)
          (> eff-take-bps burn/max-settlement-take-bps)
          (and (integer? min-take-bps) (< (long eff-take-bps) (long min-take-bps))))
      (settlement-failure :invalid-take-bps {:take-bps eff-take-bps
                                             :min-take-bps min-take-bps
                                             :max-take-bps burn/max-settlement-take-bps})

      :else
      (let [actual-sha (sha256-utf8-hex src)]
        (if (and (some? expected-sha) (not= actual-sha expected-sha))
          (settlement-failure :predicate-sha256-mismatch
                              {:expected expected-sha :actual actual-sha})
          (let [eid (or (:escrow-id c) (:intent-id c))
                dhash (:deliverable-hash c)
                env-ctx (cond-> {:amount (long amount-ech)
                                 :epoch (long current-epoch)
                                 :claimant-pubkey norm-claimant
                                 :receiver norm-claimant
                                 :take-bps (long eff-take-bps)}
                          (and (string? eid) (not (str/blank? eid)))
                          (assoc :escrow-id eid :intent-id eid)
                          (and (string? dhash) (not (str/blank? dhash)))
                          (assoc :deliverable-hash dhash)
                          (contains? c :bounty-id) (assoc :bounty-id (:bounty-id c))
                          (some? (:puzzle-hash c)) (assoc :puzzle-hash (:puzzle-hash c)))
                sol-base (when (map? (:solution c)) (:solution c))
                solution (cond-> (or sol-base {})
                           (or (contains? c :deliverable) (not (contains? sol-base :deliverable)))
                           (assoc :deliverable (:deliverable c))
                           (or (contains? c :traces) (contains? sol-base :traces))
                           (assoc :traces (normalize-traces-for-eval (if (contains? c :traces) (:traces c) (:traces sol-base)))))
                eval-res (puzzle/eval-puzzle src solution env-ctx (:eval-opts c))]
            (if-not (:valid? eval-res)
              (settlement-failure (or (:error eval-res) :bounty-predicate-rejected)
                                  {:steps (:steps eval-res)
                                   :message (:message eval-res)})
              (let [gross (long amount-ech)
                    conds (vec (or (:conditions eval-res) []))
                    valid-conds? (and (= 1 (count conds))
                                      (let [c0 (first conds)]
                                        (or (= c0 [:release gross norm-claimant])
                                            (and (map? c0)
                                                 (= :release (or (:type c0) (:op c0)))
                                                 (= gross (long (or (:amount c0) -1)))
                                                 (= norm-claimant (normalize-party (or (:receiver c0) (:target c0))))))))]
                (if-not valid-conds?
                  (settlement-failure :invalid-settlement-conditions
                                      {:expected [[:release gross norm-claimant]]
                                       :actual conds})
                  (let [bps (long eff-take-bps)
                        take-burned-ech (burn/calculate-settlement-take gross bps)
                        payout-ech (- gross take-burned-ech)]
                    {:ok? true
                     :valid? true
                     :claimant-pubkey norm-claimant
                     :amount-ech gross
                     :take-bps bps
                     :payout-ech payout-ech
                     :take-burned-ech take-burned-ech
                     :conditions conds
                     :steps (:steps eval-res)
                     :predicate-sha256 actual-sha
                     :puzzle-cid (puzzle/puzzle-cid src)
                     :diagnostics []}))))))))))
