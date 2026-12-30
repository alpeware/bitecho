(ns bitecho.economy.cell-shadow
  "BIP-059-CELL-SHADOW: Pure Sans-IO Read-Only Shadow Cell Ledger & Genesis Lift Engine.
   Conforms strictly to AGENTS.md Rules 1, 2, 4, 5 & BIP-059 §2/§4/§7:
   - `0` atoms, `0` wall-clock calls, `0` I/O, `0` `pr-str` hashing, `0` direct `:diagnostics` updates.
   - Emits canonical `bitecho.fx` (`:fx/type :fx/diagnose`) effects exclusively (`DIAG_SITES +0`).
   - Requires `bitecho.economy.puzzle-ops` ONLY (NEVER `economy.puzzle`, `sci.core`, or `edamame.core`)
     so `dist/bitecho-browser.js` remains 100% SCI-free (`FEAT-BROWSER-BUNDLE-SCI-SPLIT`).
   - Mirrors all 5 legacy locked-value ledgers (`:escrow`, `:bounty-escrow`, `:vault`, `:htlc`,
     `:voucher-channel`) with domain-separated `cell-id`s, monotonic `:shadow-rev`, multi-asset
     `[origin-kind asset-id]` totals, O(1) `:voucher-channel` cardinality (`25/0` burn floor,
     gross delta `d`), custody-burn isolation (`BIP-026 B2`), bounded pruning (`>= 168` epoch
     replay safety), and non-blocking saturation latching in `:shadow-read-only`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

;; =============================================================================
;; Constants & Bounds
;; =============================================================================

(def valid-modes
  "Ratified 4-state default-OFF Cell-Shadow lifecycle modes."
  #{:disabled :shadow-read-only :genesis-reserved :active-cutover})

(def valid-origin-kinds
  "Closed set of 5 legacy locked-value ledger kinds mirrored into Cell-Shadow."
  #{:escrow :bounty-escrow :vault :htlc :voucher-channel})

(def valid-custody-buckets
  "Permitted custody bucket tags (nil = commercial)."
  #{nil :bootstrap :team :partners :ecosystem})

(def max-safe-int
  "Maximum exact cross-runtime integer (`2^53 - 1`, BIP-058 §2)."
  9007199254740991)

(def default-max-active-cells-per-principal
  "Default per-owner active cell cap (`64`)."
  64)

(def default-max-active-cells-global
  "Default global active cell cap (`16384`)."
  16384)

(def default-max-nullifiers
  "Default hard cap on retained nullifiers (`10000`)."
  10000)

(def default-max-settled-cells
  "Default hard cap on retained settled cell tombstones (`10000`)."
  10000)

(def default-cell-horizon-epochs
  "Default settled cell retention horizon (`168` epochs, matching `:max-escrow-horizon`)."
  168)

(def default-nullifier-retain-epochs
  "Default minimum nullifier retention floor (`max(72, 168) = 168` epochs)."
  168)

(def default-max-meta-keys
  "Hard bound on `:meta` map entries per Cell (`8` scalar keys)."
  8)

;; =============================================================================
;; Pure Canonical Diagnostics & Validation Helpers
;; =============================================================================

(defn- valid-hex-64?
  [s]
  (boolean (and (string? s) (re-matches #"(?i)[0-9a-f]{64}" (str/trim s)))))

(defn- normalize-hex-64
  [s]
  (when (valid-hex-64? s)
    (str/lower-case (str/trim s))))

(defn- safe-nonneg-int?
  [x]
  (boolean (and (integer? x)
                (>= (long x) 0)
                (<= (long x) max-safe-int))))

(defn- voucher-burn-floor-met?
  "Overflow-free cross-runtime exact 25/0 voucher burn floor check (`4 * burn >= gross`),
   safe up to BIP-058 `4.2e15` sub-units (`MAX_SAFE_INTEGER`)."
  [burn gross]
  #?(:clj (>= (* 4N (bigint burn)) (bigint gross))
     :cljs (>= (* (js/BigInt 4) (js/BigInt burn)) (js/BigInt gross))))

(defn- valid-scalar-meta-val?
  [v]
  (or (nil? v) (boolean? v) (keyword? v)
      (and (integer? v) (<= (- max-safe-int) (long v) max-safe-int))
      (and (string? v) (<= (count v) 128))))

(defn- non-blank?
  [s]
  (schema/non-blank-str? s))

(defn- assoc-some
  [m & kvs]
  (reduce (fn [a [k v]] (if (some? v) (assoc a k v) a)) m (partition 2 kvs)))

(defn- cfg-val
  [st opts k d]
  (or (get opts k) (get st k) (get-in st [:config k]) d))

(defn- net-opts
  [st opts mode]
  (merge {:mode mode
          :network-uri (cfg-val st opts :network-uri "devnet.bitecho.org")
          :network-genesis-cid (cfg-val st opts :network-genesis-cid "")}
         (when (map? opts) opts)))

(defn- valid-meta-map?
  [m]
  (and (map? m)
       (<= (count m) default-max-meta-keys)
       (every? (fn [[k v]] (and (keyword? k) (valid-scalar-meta-val? v))) m)))

(defn- normalize-owner-multisig
  [ms]
  (when (map? ms)
    (let [{:keys [threshold pubkeys]} ms]
      (when (and (integer? threshold) (sequential? pubkeys))
        {:threshold (long threshold)
         :pubkeys (mapv #(if (string? %) (str/lower-case (str/trim %)) %) pubkeys)}))))

(defn valid-owner-multisig?
  "Bounded validation for optional top-level `:vault` Cell `:owner-multisig`."
  [ms]
  (boolean
   (and (map? ms)
        (let [{:keys [threshold pubkeys]} ms]
          (and (integer? threshold) (<= 1 (long threshold) 16)
               (vector? pubkeys) (<= 1 (count pubkeys) 16) (<= (long threshold) (count pubkeys))
               (every? #(and (non-blank? %) (<= (count %) 128)) pubkeys))))))

(defn- sha256-canonical-hex
  [v]
  (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/encode-canonical v)))))

;; =============================================================================
;; Deterministic Domain-Separated Cell IDs & Nullifiers
;; =============================================================================

(defn cell-id-tuple
  "Returns the domain-separated canonical tuple for a Cell ID:
   `[\"bitecho-cell-id-v1\" network-uri network-genesis-cid origin-kind-name origin-id shadow-rev]`."
  [{:keys [network-uri network-genesis-cid origin-kind origin-id shadow-rev]}]
  ["bitecho-cell-id-v1"
   (str (or network-uri ""))
   (str/lower-case (str (or network-genesis-cid "")))
   (name origin-kind)
   origin-id
   (long (or shadow-rev 0))])

(defn derive-cell-id
  "Computes deterministic 64-char lowercase hex Cell ID from canonical Fressian tuple."
  [params]
  (sha256-canonical-hex (cell-id-tuple params)))

(defn cell-nullifier-tuple
  "Returns the domain-separated canonical tuple for a consumed Cell nullifier:
   `[\"bitecho-cell-nullifier-v1\" network-uri network-genesis-cid cell-id spend-kind-name spent-epoch]`."
  [{:keys [network-uri network-genesis-cid cell-id spend-kind spent-epoch]}]
  ["bitecho-cell-nullifier-v1"
   (str (or network-uri ""))
   (str/lower-case (str (or network-genesis-cid "")))
   (str/lower-case (str cell-id))
   (name spend-kind)
   (long (or spent-epoch 0))])

(defn derive-nullifier
  "Computes deterministic 64-char lowercase hex nullifier for a consumed Cell."
  [params]
  (sha256-canonical-hex (cell-nullifier-tuple params)))

;; =============================================================================
;; Lifecycle & Mode Config Validation
;; =============================================================================

(def ^:private diag-counter-keys
  {:cell-shadow-divergence :divergence-count
   :cell-shadow-conservation-mismatch :conservation-error-count
   :cell-shadow-puzzle-cid-drift :puzzle-cid-drift-count
   :cell-shadow-mirror-error :mirror-error-count})

(defn- sh-long
  [m k d]
  (long (or (get m k) d)))

(defn- nil->0
  [x]
  (if (nil? x) 0 x))

(defn- cell-id-for
  [sh ok oid rev]
  (derive-cell-id (assoc (select-keys sh [:network-uri :network-genesis-cid])
                         :origin-kind ok :origin-id oid :shadow-rev rev)))

(defn init-shadow-state
  "Initializes an ephemeral `[:cell-shadow]` state slice (`0` atoms, `0` I/O)."
  ([] (init-shadow-state {}))
  ([opts]
   (merge
    {:schema-version 1
     :mode (if (contains? valid-modes (:mode opts)) (:mode opts) :shadow-read-only)
     :network-uri (str (or (:network-uri opts) "devnet.bitecho.org"))
     :network-genesis-cid (str/lower-case (str (or (:network-genesis-cid opts) "")))
     :healthy? true :cells {} :by-origin {} :rev-by-origin {} :settled-cells {} :nullifiers {}
     :totals-by-origin {}
     :totals-by-custody {:bootstrap 0 :team 0 :partners 0 :ecosystem 0 :commercial 0}
     :burn-totals {:commercial-burn 0 :custody-burn 0 :sunset-burn 0}
     :divergence-count 0 :conservation-error-count 0 :puzzle-cid-drift-count 0 :mirror-error-count 0
     :last-verified-epoch -1}
    (into {} (map (fn [[k d]] [k (sh-long opts k d)]))
          [[:max-active-cells-per-principal default-max-active-cells-per-principal]
           [:max-active-cells-global default-max-active-cells-global]
           [:max-nullifiers default-max-nullifiers]
           [:max-settled-cells default-max-settled-cells]
           [:cell-horizon-epochs default-cell-horizon-epochs]
           [:nullifier-retain-epochs default-nullifier-retain-epochs]]))))

;; =============================================================================
;; Internal Accounting Helpers
;; =============================================================================

(defn- latch-diag
  [sh code detail]
  (let [ck (get diag-counter-keys code)
        sh' (cond-> (assoc sh :healthy? false) ck (update ck (fnil inc 0)))]
    [sh' [(fx/diag-fx code detail)]]))

(defn- active-count-for-owner
  [sh owner]
  (reduce-kv (fn [acc _ c]
               (if (= owner (:owner c)) (inc acc) acc))
             0
             (:cells sh)))

(defn- add-cell-totals
  [sh cell delta]
  (let [ok (:origin-kind cell)
        asset (:asset-id cell)
        cust (or (:custody-bucket cell) :commercial)]
    (cond-> (update-in sh [:totals-by-origin [ok asset]] (fnil + 0) delta)
      (= :ECHO asset)
      (update-in [:totals-by-custody cust] (fnil + 0) delta))))

(defn- resolve-puzzle-cid
  [{:keys [puzzle-cid puzzle-source]}]
  (cond
    (valid-hex-64? puzzle-cid) {:ok? true :cid (normalize-hex-64 puzzle-cid)}
    (string? puzzle-source) (puzzle-ops/try-puzzle-cid puzzle-source {:strict? true})
    :else {:ok? false :error :cell-missing-puzzle-cid}))

(defn- evict-oldest
  [m limit key-fn]
  (let [n (count m)
        drop-n (if (pos? limit) (max 0 (inc (- n limit))) n)]
    (if (zero? drop-n)
      [m []]
      (let [vs (mapv first (take drop-n (sort-by key-fn m)))]
        [(apply dissoc m vs) vs]))))

(defn- record-consumed-cell
  "Moves `old-cell` out of `:cells`, inserts its nullifier & settled tombstone respecting caps.
   In `:active-cutover`, cap saturation on `:settled-cells` or `:nullifiers` NEVER blocks `consume`
   (pruning expired/oldest entries with counted `:fx/diagnose`)."
  [sh old-cell spend-kind spent-ep]
  (let [cid (:cell-id old-cell)
        ep (long spent-ep)
        nf (derive-nullifier {:network-uri (:network-uri sh) :network-genesis-cid (:network-genesis-cid sh)
                              :cell-id cid :spend-kind spend-kind :spent-epoch ep})
        nf-map (:nullifiers sh)
        sc-map (:settled-cells sh)
        max-nf (sh-long sh :max-nullifiers default-max-nullifiers)
        max-sc (sh-long sh :max-settled-cells default-max-settled-cells)
        retain (sh-long sh :nullifier-retain-epochs default-nullifier-retain-epochs)
        cut? (= :active-cutover (:mode sh))]
    (cond
      (contains? nf-map nf)
      (let [[sh' fx'] (latch-diag sh :cell-double-spend-nullifier {:cell-id cid :nullifier nf})]
        {:ok? false :state sh' :effects fx'})

      (and (not cut?) (>= (count nf-map) max-nf)
           (every? #(< (- ep (long (val %))) retain) nf-map))
      (let [[sh' fx'] (latch-diag sh :cell-nullifier-window-saturated
                                  {:nullifier-count (count nf-map) :max-nullifiers max-nf :epoch ep})]
        {:ok? true :saturated? true :state sh' :effects fx' :nullifier nf})

      :else
      (let [[nf-base nf-fx]
            (if (and cut? (>= (count nf-map) max-nf))
              (let [pruned (into {} (filter #(< (- ep (long (val %))) retain)) nf-map)]
                (if (< (count pruned) max-nf)
                  [pruned []]
                  (let [[nf' vs] (evict-oldest pruned max-nf (fn [[k e]] [(long e) (str k)]))]
                    [nf' (if (seq vs) [(fx/diag-fx :cell-nullifier-evicted :warn {:evicted-count (count vs) :max-nullifiers max-nf :epoch ep})] [])])))
              [nf-map []])
            consumed (assoc old-cell :status (get {:release :released :refund :refunded :claim :claimed :sunset-burn :sunset-burned} spend-kind :spent)
                            :nullifier nf :spent-epoch ep)
            sc-sat? (>= (count sc-map) max-sc)
            [sc-next sc-fx]
            (cond
              (not sc-sat?) [(assoc sc-map cid consumed) []]
              cut? (let [[sc' vs] (evict-oldest sc-map max-sc (fn [[id c]] [(sh-long c :spent-epoch 0) (str id)]))]
                     [(if (pos? max-sc) (assoc sc' cid consumed) sc')
                      [(fx/diag-fx :cell-settled-history-evicted :warn
                                   {:evicted-cell-id (first vs) :evicted-count (count vs) :settled-count (count sc-map) :max-settled-cells max-sc})]])
              :else [sc-map []])
            sh1 (-> sh (update :cells dissoc cid) (update :by-origin dissoc [(:origin-kind old-cell) (:origin-id old-cell)])
                    (add-cell-totals old-cell (- (long (:amount old-cell))))
                    (assoc :nullifiers (if (and cut? (<= max-nf 0)) nf-base (assoc nf-base nf ep)) :settled-cells sc-next))
            fx-all (into nf-fx sc-fx)]
        (if (and sc-sat? (not cut?))
          (let [[sh2 fx2] (latch-diag sh1 :cell-settled-cap-exceeded {:settled-count (count sc-map) :max-settled-cells max-sc})]
            {:ok? true :saturated? true :state sh2 :effects (into fx-all fx2) :nullifier nf})
          {:ok? true :state sh1 :effects fx-all :nullifier nf})))))

(defn- record-burn-totals
  [sh old-cell spend-kind burn-amt]
  (let [b (long (or burn-amt 0))]
    (if (<= b 0)
      sh
      (update-in sh [:burn-totals (cond (= :sunset-burn spend-kind) :sunset-burn
                                        (some? (:custody-bucket old-cell)) :custody-burn
                                        :else :commercial-burn)]
                 (fnil + 0) b))))

;; =============================================================================
;; Core Shadow Transition Reducer (O(1) per touched entity)
;; =============================================================================

(defn- apply-lock-op
  [sh {:keys [origin-kind origin-id owner amount asset-id custody-bucket
              seq epoch expires-epoch chartered? meta owner-multisig] :as op-map}]
  (let [eff-asset (schema/normalize-asset-id (if (some? asset-id) asset-id :ECHO))
        eff-meta (or meta {})
        eff-owner (or owner "")
        p-res (resolve-puzzle-cid op-map)
        max-per-owner (sh-long sh :max-active-cells-per-principal default-max-active-cells-per-principal)
        max-global (sh-long sh :max-active-cells-global default-max-active-cells-global)
        od {:origin-kind origin-kind :origin-id origin-id}
        ld #(latch-diag sh %1 %2)]
    (cond
      (not (contains? valid-origin-kinds origin-kind)) (ld :cell-invalid-origin-kind {:origin-kind origin-kind})
      (not (non-blank? origin-id)) (ld :cell-invalid-origin-id od)
      (not (and (not= :none eff-asset) (schema/valid-asset-id? eff-asset))) (ld :cell-invalid-asset-id {:asset-id asset-id})
      (not (and (safe-nonneg-int? amount) (pos? (long amount)))) (ld :cell-invalid-amount {:amount amount})
      (not (contains? valid-custody-buckets custody-bucket)) (ld :cell-invalid-custody-bucket {:custody-bucket custody-bucket})
      (not (valid-meta-map? eff-meta)) (ld :cell-meta-bound-exceeded {:meta-keys (when (map? eff-meta) (count eff-meta))})
      (and (some? owner-multisig) (or (not= :vault origin-kind) (not (valid-owner-multisig? owner-multisig))))
      (ld :cell-invalid-owner-multisig od)
      (not (:ok? p-res))
      (ld (if (= :sci-runtime-not-loaded (:error p-res)) :cell-shadow-sci-unloaded :cell-shadow-puzzle-cid-drift)
          (assoc od :error (:error p-res)))
      (contains? (:by-origin sh) [origin-kind origin-id]) (ld :cell-origin-already-live od)
      (or (>= (count (:cells sh)) max-global)
          (and (non-blank? eff-owner) (>= (active-count-for-owner sh eff-owner) max-per-owner)))
      (ld :cell-active-cap-exceeded (assoc od :owner eff-owner :active-global (count (:cells sh)) :max-global max-global))
      :else
      (let [okey [origin-kind origin-id]
            rev (if (contains? (:rev-by-origin sh) okey) (inc (long (get-in sh [:rev-by-origin okey]))) 0)
            cid (cell-id-for sh origin-kind origin-id rev)
            cell (cond-> {:entity/type :economy/cell :cell-id cid :origin-kind origin-kind :origin-id origin-id
                          :owner eff-owner :amount (long amount) :asset-id eff-asset :puzzle-cid (:cid p-res)
                          :custody-bucket custody-bucket :seq (long (or seq 1)) :shadow-rev rev
                          :epoch (long (or epoch 0)) :expires-epoch (when (some? expires-epoch) (long expires-epoch))
                          :status :live :nullifier nil :spent-epoch nil :chartered? (boolean chartered?) :meta eff-meta}
                   (some? owner-multisig) (assoc :owner-multisig owner-multisig))]
        [(-> sh (assoc-in [:cells cid] cell) (assoc-in [:by-origin okey] cid)
             (assoc-in [:rev-by-origin okey] rev) (add-cell-totals cell (long amount)))
         []]))))

(defn- apply-consume-op
  [sh {:keys [origin-kind origin-id spend-kind released-net burn-amount epoch]}]
  (let [okey [origin-kind origin-id]
        cid (get-in sh [:by-origin okey])
        old-cell (when cid (get-in sh [:cells cid]))
        net-raw (nil->0 released-net)
        burn-raw (nil->0 burn-amount)
        od {:origin-kind origin-kind :origin-id origin-id}]
    (cond
      (not (non-blank? origin-id)) (latch-diag sh :cell-invalid-origin-id od)
      (nil? old-cell) (latch-diag sh :cell-shadow-divergence (assoc od :reason :missing-live-cell))
      (and (= :vault origin-kind) (= :refund spend-kind)) (latch-diag sh :cell-vault-refund-forbidden {:origin-id origin-id})
      (or (not (safe-nonneg-int? net-raw)) (not (safe-nonneg-int? burn-raw)))
      (latch-diag sh :cell-invalid-amount (assoc od :released-net released-net :burn-amount burn-amount))
      :else
      (let [in-amt (long (:amount old-cell)) net-amt (long net-raw) b-amt (long burn-raw)]
        (if (not= in-amt (+ net-amt b-amt))
          (latch-diag sh :cell-shadow-conservation-mismatch (assoc od :in in-amt :net net-amt :burn b-amt))
          (let [cres (record-consumed-cell sh old-cell (or spend-kind :release) (long (or epoch 0)))]
            (if (or (:saturated? cres) (not (:ok? cres)))
              [(:state cres) (:effects cres)]
              [(record-burn-totals (:state cres) old-cell spend-kind b-amt) (:effects cres)])))))))

(defn- apply-relock-op
  [sh {:keys [origin-kind origin-id spend-kind new-amount released-net burn-amount
              gross-delta validator-credit seq epoch next-puzzle-cid owner-multisig]}]
  (let [okey [origin-kind origin-id]
        cid (get-in sh [:by-origin okey])
        old-cell (when cid (get-in sh [:cells cid]))
        net-raw (nil->0 released-net)
        burn-raw (nil->0 burn-amount)
        vcred-raw (nil->0 validator-credit)
        od {:origin-kind origin-kind :origin-id origin-id}
        ld #(latch-diag sh %1 %2)]
    (cond
      (not (non-blank? origin-id)) (ld :cell-invalid-origin-id od)
      (nil? old-cell) (ld :cell-shadow-divergence (assoc od :reason :missing-live-cell))
      (or (not (safe-nonneg-int? new-amount)) (not (safe-nonneg-int? net-raw))
          (not (safe-nonneg-int? burn-raw)) (not (safe-nonneg-int? vcred-raw))
          (and (some? gross-delta) (not (safe-nonneg-int? gross-delta))))
      (ld :cell-invalid-amount {:new-amount new-amount :released-net released-net :burn-amount burn-amount
                                :gross-delta gross-delta :validator-credit validator-credit})
      (and (some? next-puzzle-cid) (nil? (normalize-hex-64 next-puzzle-cid)))
      (ld :cell-shadow-puzzle-cid-drift (assoc od :next-puzzle-cid next-puzzle-cid))
      (and (some? owner-multisig) (or (not= :vault origin-kind) (not (valid-owner-multisig? owner-multisig))))
      (ld :cell-invalid-owner-multisig od)
      (and (= :voucher-channel origin-kind) (= :voucher-settle spend-kind)
           (let [net-amt (long net-raw) b-amt (long burn-raw)
                 eff-gross (if (some? gross-delta) (long gross-delta) (+ net-amt b-amt))]
             (or (pos? (long vcred-raw)) (not= eff-gross (+ net-amt b-amt)) (not (voucher-burn-floor-met? b-amt eff-gross)))))
      (ld :cell-voucher-burn-floor-violated {:origin-id origin-id :gross-delta gross-delta :burn burn-amount :validator-credit validator-credit})
      :else
      (let [in-amt (long (:amount old-cell)) out-amt (long new-amount) net-amt (long net-raw) b-amt (long burn-raw)]
        (if (not= in-amt (+ out-amt net-amt b-amt))
          (ld :cell-shadow-conservation-mismatch (assoc od :in in-amt :out out-amt :net net-amt :burn b-amt))
          (let [cres (record-consumed-cell sh old-cell (or spend-kind :spend) (long (or epoch 0)))]
            (if (or (:saturated? cres) (not (:ok? cres)))
              [(:state cres) (:effects cres)]
              (let [sh1 (record-burn-totals (:state cres) old-cell spend-kind b-amt)]
                (if (zero? out-amt)
                  [sh1 (:effects cres)]
                  (let [next-rev (inc (long (get-in sh1 [:rev-by-origin okey] (:shadow-rev old-cell))))
                        next-cid (cell-id-for sh1 origin-kind origin-id next-rev)
                        new-cell (cond-> (assoc old-cell :cell-id next-cid :amount out-amt
                                                :puzzle-cid (if (some? next-puzzle-cid) (normalize-hex-64 next-puzzle-cid) (:puzzle-cid old-cell))
                                                :seq (long (if (some? seq) seq (:seq old-cell))) :shadow-rev next-rev
                                                :epoch (long (or epoch (:epoch old-cell))) :status :live :nullifier nil :spent-epoch nil)
                                   (some? owner-multisig) (assoc :owner-multisig owner-multisig))]
                    [(-> sh1 (assoc-in [:cells next-cid] new-cell) (assoc-in [:by-origin okey] next-cid)
                         (assoc-in [:rev-by-origin okey] next-rev) (add-cell-totals new-cell out-amt))
                     (:effects cres)]))))))))))

(defn apply-shadow-op
  "Pure O(1) Cell-Shadow transition observer with total error containment (never throws).
   Supported `:op` values: `:lock`, `:consume`, `:relock`.
   Returns `[shadow-st' fx-vec]` where every effect is a canonical `bitecho.fx` map."
  [sh op-map]
  (try
    (case (:op op-map)
      :lock (apply-lock-op sh op-map)
      :consume (apply-consume-op sh op-map)
      :relock (apply-relock-op sh op-map)
      (latch-diag sh :cell-shadow-mirror-error {:unknown-op (:op op-map)}))
    (catch #?(:clj Throwable :cljs :default) e
      (latch-diag sh :cell-shadow-mirror-error {:message #?(:clj (.getMessage ^Throwable e) :cljs (str e))}))))

(defn apply-bootstrap-sunset-shadow
  "Mirrors `circles.vault/apply-bootstrap-sunset`: consumes every `:live` Cell with
   `:custody-bucket :bootstrap` into `:sunset-burn`, preserving `INV-C1` and advancing `:rev-by-origin`."
  [sh current-epoch]
  (reduce
   (fn [[acc-sh acc-fx] c]
     (if (and (= :live (:status c)) (= :bootstrap (:custody-bucket c)))
       (let [cres (record-consumed-cell acc-sh c :sunset-burn (long current-epoch))]
         [(if (:ok? cres)
            (-> (record-burn-totals (:state cres) c :sunset-burn (:amount c))
                (update-in [:rev-by-origin [(:origin-kind c) (:origin-id c)]] (fnil inc 0)))
            (:state cres))
          (into acc-fx (:effects cres))])
       [acc-sh acc-fx]))
   [sh []]
   (vals (:cells sh))))

;; =============================================================================
;; Bounded Pruning & Parity Verification
;; =============================================================================

(defn prune-shadow-state
  "Prunes settled cells older than `:cell-horizon-epochs` (`168`) and nullifiers older
   than `:nullifier-retain-epochs` (`>= max(72, 168)`). NEVER prunes `:live` cells."
  [sh current-epoch]
  (let [cur-ep (long (or current-epoch 0))
        c-hor (sh-long sh :cell-horizon-epochs default-cell-horizon-epochs)
        n-ret (max default-nullifier-retain-epochs (sh-long sh :nullifier-retain-epochs default-nullifier-retain-epochs))]
    (assoc sh
           :settled-cells (into {} (filter #(< (- cur-ep (sh-long (val %) :spent-epoch cur-ep)) c-hor)) (:settled-cells sh))
           :nullifiers (into {} (filter #(< (- cur-ep (long (val %))) n-ret)) (:nullifiers sh)))))

(def ^:private mirrored-origin-kinds
  [:escrow :bounty-escrow :vault :htlc :voucher-channel])

(def ^:private legacy-default-puzzle-cids
  (into {} (map (fn [ok] [ok (sha256-canonical-hex ["bitecho-legacy-lock-puzzle-v1" (name ok)])])) valid-origin-kinds))

(defn- sanitize-meta-map
  [m]
  (into {}
        (comp (keep (fn [[k v]]
                      (when (and (keyword? k) (some? v))
                        (let [sv (cond
                                   (or (boolean? v) (keyword? v)) v
                                   (integer? v) (when (<= (- max-safe-int) (long v) max-safe-int) (long v))
                                   (string? v) (when (<= (count v) 128) v)
                                   :else nil)]
                          (when (some? sv) [k sv])))))
              (take default-max-meta-keys))
        m))

;; =============================================================================
;; Genesis Lift (Re-Derives IDs & Nullifiers Under New Genesis CID With Rev Continuity)
;; =============================================================================

(defn lift-shadow-to-genesis-cells
  "BIP-059-CELL-SHADOW M2 / Gate G-C2a (`GC2A-2`): Re-derives all live Cell IDs under
   `(new-network-uri, new-genesis-cid)` while preserving exact `:rev-by-origin` continuity
   (never copying pre-genesis IDs verbatim). When `:pre-reset-epoch` is provided, rebases
   `:epoch` -> `0` and `:expires-epoch` -> `(max 0 (- expires-epoch pre-reset-epoch))`.
   Fails closed if `sh` is unhealthy or has non-zero divergence/conservation errors."
  [sh {:keys [network-uri network-genesis-cid pre-reset-epoch]}]
  (let [n-uri (str (or network-uri (:network-uri sh)))
        n-gen (str/lower-case (str (or network-genesis-cid "")))
        rebase? (integer? pre-reset-epoch)
        pre-ep (when rebase? (long pre-reset-epoch))
        fail (fn [err detail] {:ok? false :error err :effects [(fx/diag-fx err detail)]})]
    (cond
      (not (true? (:healthy? sh)))
      (fail :cell-cutover-lift-aborted {:reason :shadow-unhealthy})

      (or (pos? (sh-long sh :divergence-count 0)) (pos? (sh-long sh :conservation-error-count 0)))
      (fail :cell-cutover-lift-aborted {:divergence-count (:divergence-count sh)
                                        :conservation-error-count (:conservation-error-count sh)})

      (not (valid-hex-64? n-gen))
      (fail :cell-cutover-invalid-genesis-cid {:network-genesis-cid n-gen})

      :else
      (let [[cells' by-origin']
            (reduce-kv
             (fn [[cm bm] _ c]
               (let [new-id (derive-cell-id (assoc (select-keys c [:origin-kind :origin-id :shadow-rev])
                                                   :network-uri n-uri :network-genesis-cid n-gen))
                     c' (cond-> (assoc c :cell-id new-id)
                          rebase? (assoc :epoch 0
                                         :expires-epoch (when-let [ex (:expires-epoch c)]
                                                          (let [e (long ex)] (if (< e pre-ep) 0 (max 1 (- e pre-ep)))))))]
                 [(assoc cm new-id c') (assoc bm [(:origin-kind c) (:origin-id c)] new-id)]))
             [{} {}]
             (:cells sh))]
        {:ok? true :network-uri n-uri :network-genesis-cid n-gen :cells cells' :by-origin by-origin'
         :rev-by-origin (or (:rev-by-origin sh) {}) :nullifiers {} :effects []}))))

;; =============================================================================
;; Gate G-C2a / G-C2b-2: Consensus Cell Rehydration & /statusz
;; =============================================================================

(defn- err-msg-str [e] #?(:clj (.getMessage ^Throwable e) :cljs (str e)))

(def ^:private held-cell-shadow-modes #{})

(defn- normalize-cell-shadow-mode
  [raw]
  (let [s (cond (keyword? raw) (name raw) (string? raw) (str/lower-case (str/trim raw)))]
    (when (and s (not (str/blank? s))) (keyword s))))

(defn parse-cell-shadow-flags
  "Pure Gate G-C2a / BIP-065 Wave 2A strict CLI parser for `--cell-shadow-mode` (`disabled` |
   `shadow-read-only` | `genesis-reserved` | `active-cutover`, default `:active-cutover`). Fails closed on unknown values."
  [args]
  (let [argv (vec (or args []))
        n (count argv)]
    (loop [i 0 acc {:ok? true :cell-shadow-mode :active-cutover}]
      (if (>= i n)
        acc
        (let [tok (str (nth argv i))
              eq? (str/starts-with? tok "--cell-shadow-mode=")
              sp? (= tok "--cell-shadow-mode")]
          (if-not (or eq? sp?)
            (recur (inc i) acc)
            (if (and sp? (>= (inc i) n))
              {:ok? false :error :invalid-cell-shadow-flag :flag tok :value nil}
              (let [raw (if eq? (subs tok 19) (str (nth argv (inc i))))
                    kw (normalize-cell-shadow-mode raw)]
                (cond
                  (held-cell-shadow-modes kw) {:ok? false :error :cell-shadow-mode-held :flag "--cell-shadow-mode" :value raw}
                  (valid-modes kw) (recur (if eq? (inc i) (+ i 2)) (assoc acc :cell-shadow-mode kw))
                  :else {:ok? false :error :invalid-cell-shadow-flag :flag "--cell-shadow-mode" :value raw})))))))))

(defn resolve-effective-cell-shadow-policy
  "Pure Gate G-C2a / BIP-065 Wave 2A resolver uniting CLI `--cell-shadow-mode` with optional `:domains :cell-shadow`
   config-pointer override (`CLI > config-pointer-override > :active-cutover`). Fails closed on invalid
   or held modes in any layer (never masked by `:disabled`)."
  [cli-flags {:keys [explicit-cli-keys config-pointer-override]}]
  (let [has-base? (and (map? cli-flags) (contains? cli-flags :cell-shadow-mode) (some? (:cell-shadow-mode cli-flags)))
        base-raw (when has-base? (:cell-shadow-mode cli-flags))
        base-mode (if has-base? (normalize-cell-shadow-mode base-raw) :active-cutover)
        exp-set (set (or explicit-cli-keys #{}))
        ovr (when (map? config-pointer-override) config-pointer-override)
        has-ovr? (and ovr (contains? ovr :cell-shadow-mode) (some? (:cell-shadow-mode ovr)))
        ovr-raw (when has-ovr? (:cell-shadow-mode ovr))
        ovr-kw (when has-ovr? (normalize-cell-shadow-mode ovr-raw))
        eff-raw (if (and ovr (contains? ovr :cell-shadow-mode) (not (exp-set :cell-shadow-mode)))
                  (:cell-shadow-mode ovr) base-mode)
        eff-kw (if (nil? eff-raw) :active-cutover (normalize-cell-shadow-mode eff-raw))]
    (cond
      (and (map? cli-flags) (false? (:ok? cli-flags))) cli-flags
      (held-cell-shadow-modes base-mode) {:ok? false :error :cell-shadow-mode-held :cell-shadow-mode :disabled :requested base-mode}
      (held-cell-shadow-modes ovr-kw) {:ok? false :error :cell-shadow-mode-held :cell-shadow-mode :disabled :requested ovr-kw}
      (held-cell-shadow-modes eff-kw) {:ok? false :error :cell-shadow-mode-held :cell-shadow-mode :disabled :requested eff-kw}
      (and has-base? (not (valid-modes base-mode))) {:ok? false :error :invalid-cell-shadow-config-override :cell-shadow-mode :disabled :value base-raw}
      (and has-ovr? (not (valid-modes ovr-kw))) {:ok? false :error :invalid-cell-shadow-config-override :cell-shadow-mode :disabled :value ovr-raw}
      (valid-modes eff-kw) {:ok? true :cell-shadow-mode eff-kw}
      :else {:ok? false :error :invalid-cell-shadow-config-override :cell-shadow-mode :disabled :value eff-raw})))

(defn resolve-config-cell-shadow-policy
  "Single-authority Wave 50 config resolver (`CLI > :domains :cell-shadow / :cell-shadow > :disabled`).
   Fails closed with `:cell-shadow-mode-held` if ANY config layer requests a held mode."
  [config]
  (let [c (if (map? config) config {})
        a (when (map? (:cell-shadow c)) (:cell-shadow c))
        b (when (map? (get-in c [:domains :cell-shadow])) (get-in c [:domains :cell-shadow]))
        a-pol (when a (resolve-effective-cell-shadow-policy nil {:config-pointer-override a}))]
    (if (and a-pol (not (:ok? a-pol)))
      a-pol
      (resolve-effective-cell-shadow-policy
       (select-keys c [:cell-shadow-mode])
       {:explicit-cli-keys (:explicit-cli-keys c) :config-pointer-override (merge a b)}))))

(defn consensus-requires-cutover?
  "Returns true iff consensus/snapshot state carries Schema v3+, immutable genesis cutover marker,
   or non-empty Cell tables."
  [state]
  (boolean (and (map? state)
                (or (account/cell-cutover-genesis? state)
                    (seq (:cells state))
                    (seq (:rev-by-origin state))
                    (seq (:cell-nullifiers state))))))

(defn rehydrate-shadow-from-consensus-cells
  "Gate G-C2a / G-C2b-2 / P5-B: Purely reconstructs `:cell-shadow` ephemeral working indexes
   (`:by-origin`, `:totals-by-origin`, `:totals-by-custody`, `:burn-totals`, `:nullifiers`,
   `:rev-by-origin`, `:mode`) directly from persisted consensus `[:cells]`, `[:cell-nullifiers]`,
   and `[:rev-by-origin]`, without duplicating `:cells` (single-authority `(:cells state)`).
   Returns `[shadow-st fx-vec]`."
  ([state] (rehydrate-shadow-from-consensus-cells state nil))
  ([state opts]
   (try
     (let [mode (or (:mode opts)
                    (let [m (account/resolve-cell-mode state)]
                      (if (and (= :disabled m) (consensus-requires-cutover? state))
                        :active-cutover
                        m)))
           sh0 (-> (init-shadow-state (net-opts state opts mode))
                   (dissoc :cells)
                   (assoc :nullifiers (into {} (map (fn [[k v]] [(str k) (long (or v 0))])) (:cell-nullifiers state))
                          :rev-by-origin (into {} (map (fn [[k v]] [k (long (or v 0))])) (:rev-by-origin state))
                          :burn-totals (or (get-in state [:cell-shadow :burn-totals])
                                           {:commercial-burn 0 :custody-burn 0 :sunset-burn 0})))
           cells-in (:cells state)
           [sh1 fx1]
           (reduce
            (fn [[s fx] cid]
              (let [c (get cells-in cid)
                    m? (map? c)
                    {:keys [origin-kind origin-id amount asset-id owner-multisig]} (when m? c)
                    asset (when m? (schema/normalize-asset-id (or asset-id :ECHO)))
                    okey [origin-kind origin-id]
                    err-fn (fn [code d] (let [[s' f'] (latch-diag s code d)] [s' (into fx f')]))]
                (cond
                  (or (not m?) (not= cid (:cell-id c)) (not= :live (:status c))
                      (not (contains? valid-origin-kinds origin-kind)) (not (non-blank? origin-id))
                      (not (safe-nonneg-int? amount)) (not (and (not= :none asset) (schema/valid-asset-id? asset)))
                      (and (some? owner-multisig) (or (not= :vault origin-kind) (not (valid-owner-multisig? owner-multisig)))))
                  (err-fn :cell-shadow-mirror-error {:stage :rehydrate :cell-id cid})

                  (contains? (:by-origin s) okey)
                  (err-fn :cell-origin-already-live {:origin-kind origin-kind :origin-id origin-id :cell-id cid})

                  :else
                  (let [c' (assoc c :amount (long amount) :asset-id asset)
                        rev (max (long (get-in s [:rev-by-origin okey] 0)) (long (or (:shadow-rev c') 0)))]
                    [(-> s (assoc-in [:by-origin okey] cid)
                         (assoc-in [:rev-by-origin okey] rev) (add-cell-totals c' (long amount)))
                     fx]))))
            [sh0 []]
            (sort-by str (keys cells-in)))]
       [(assoc sh1 :last-verified-epoch (long (or (:epoch state) (:last-verified-epoch sh1) -1))) fx1])
     (catch #?(:clj Throwable :cljs :default) e
       (latch-diag (dissoc (init-shadow-state opts) :cells) :cell-shadow-mirror-error {:stage :rehydrate :message (err-msg-str e)})))))

(defn shadow-status-summary
  "Wave 50 / Gate G-C2a / P5-B: Pure JSON-safe `/statusz` summary map for `\"cell_shadow\"`.
   Optional 3rd `cells` arg reads live cell count directly from consensus `(:cells state)`."
  ([sh] (shadow-status-summary sh (or (:mode sh) :disabled) nil))
  ([sh mode] (shadow-status-summary sh mode nil))
  ([sh mode cells]
   (let [eff (if (contains? valid-modes mode) mode :disabled)
         s (when (and (not= :disabled eff) (map? sh)) sh)
         live-cnt (if s (count (or (when (map? cells) cells) (:cells s) (:by-origin s))) 0)
         l0 #(long (or % 0))
         tbo (:totals-by-origin s)
         km (fn [m ks] (into {} (map (fn [k] [(str/replace (name k) "-" "_") (l0 (get m k))])) ks))]
     (merge
      {"mode" (name eff) "healthy" (if s (boolean (:healthy? s)) true)
       "active_cells" live-cnt "settled_cells" (count (:settled-cells s)) "nullifiers" (count (:nullifiers s))
       "totals_by_origin" (into {} (map (fn [k] [(str/replace (name k) "-" "_") (l0 (get tbo [k :ECHO]))])) mirrored-origin-kinds)
       "totals_by_custody" (km (:totals-by-custody s) [:bootstrap :team :partners :ecosystem :commercial])
       "burn_totals" (km (:burn-totals s) [:commercial-burn :custody-burn :sunset-burn])
       "last_verified_epoch" (long (or (:last-verified-epoch s) -1))}
      (km s [:divergence-count :conservation-error-count :puzzle-cid-drift-count :mirror-error-count])))))

;; =============================================================================
;; Gate G-C2b-1: Pure Cell Query & Projection Helpers
;; =============================================================================

(defn- cells-of [s] (or (:cells s) (get-in s [:cell-shadow :cells]) {}))
(defn- live-kind? [c ok] (and (map? c) (= :live (:status c)) (= ok (:origin-kind c))))

(defn cell-by-origin
  "Returns the `:live` Cell for `[origin-kind origin-id]` from `state-or-sh`, or nil."
  [s ok oid]
  (when (and (map? s) (some? oid))
    (let [id (str oid)
          cs (or (:cells s) (get-in s [:cell-shadow :cells]) {})
          bo (or (:by-origin s) (get-in s [:cell-shadow :by-origin]))
          hit (when (map? bo) (get cs (get bo [ok id])))
          live? #(and (map? %) (= :live (:status %)) (= ok (:origin-kind %)) (= id (:origin-id %)))]
      (if (live? hit) hit (some #(when (live? %) %) (vals cs))))))

(defn live-origin-ids
  "Returns the set of `:live` `:origin-id` strings for `origin-kind` in `state-or-sh`."
  [s ok]
  (reduce-kv (fn [a _ c] (if (live-kind? c ok) (conj a (:origin-id c)) a)) #{} (cells-of s)))

(defn project-escrow-from-cell
  "Projects a legacy `:escrow` map from a `:escrow` Cell."
  [c]
  (when (and (map? c) (= :escrow (:origin-kind c)))
    (let [m (or (:meta c) {}) p (:puzzle-cid c)]
      (assoc-some {:escrow-id (:origin-id c) :payer (:owner c) :receiver (:receiver m)
                   :amount (long (or (:amount c) 0)) :deliverable-hash (:deliverable-hash m)
                   :puzzle-hash (when (and (string? p) (not= p (legacy-default-puzzle-cids :escrow))) p)
                   :created-epoch (long (or (:epoch c) 0)) :expires-epoch (:expires-epoch c)
                   :status (if (= :live (:status c)) :locked (:status c))}
                  :bounty-id (:bounty-id m) :take-bps (:take-bps m)))))

(defn- project-all-kind
  [s ok proj]
  (reduce-kv (fn [a _ c] (if (live-kind? c ok) (assoc a (:origin-id c) (proj c)) a)) {} (cells-of s)))

(defn project-escrows-from-cells
  "Projects `{escrow-id escrow-map}` for all `:live` `:escrow` Cells in `state-or-sh`."
  [s]
  (project-all-kind s :escrow project-escrow-from-cell))

(defn project-vault-from-cell
  "Projects a legacy `:vault` map from a `:vault` Cell."
  [c]
  (when (and (map? c) (= :vault (:origin-kind c)))
    (let [m (or (:meta c) {})
          payer (:payer m)
          owner (when (non-blank? (:owner c)) (:owner c))
          owner-pid (when (and owner (or (str/starts-with? (str/lower-case owner) "echp1")
                                         (and (nil? payer) (not= owner (:entity-uri m)))
                                         (and (some? payer) (not= owner payer))))
                      owner)]
      (assoc-some {:vault-id (:origin-id c) :balance (long (or (:amount c) 0))
                   :vault-seq (long (or (:seq c) 1)) :puzzle-hash (:puzzle-cid c) :puzzle-cid (:puzzle-cid c)
                   :created-epoch (long (or (:epoch c) 0)) :status (if (= :live (:status c)) :active (:status c))}
                  :custody-bucket (or (:custody-bucket c) (:custody-bucket m))
                  :entity-uri (:entity-uri m) :threshold (:threshold m) :payer payer
                  :owner-principal-id owner-pid :owner-multisig (:owner-multisig c)
                  :expires-epoch (:expires-epoch c) :chartered? (when (true? (:chartered? c)) true)))))

(defn project-bounty-escrow-from-cell
  "Projects a legacy `:bounty-escrow` map from a `:bounty-escrow` Cell."
  [c]
  (when (and (map? c) (= :bounty-escrow (:origin-kind c)))
    (let [m (or (:meta c) {})
          gross (long (or (:gross-amount m) (:amount c) 0))
          tbps (long (or (:take-bps m) 50))
          bbps (long (or (:builder-bps m) 8450))
          pt (quot (* gross tbps) 10000)
          bn (quot (* gross bbps) 10000)]
      (assoc-some {:bounty-id (:origin-id c) :maintainer-pubkey (:owner c)
                   :subnet-id (or (:subnet-id m) "global") :gross-amount gross
                   :take-bps tbps :builder-bps bbps :protocol-take pt :builder-net bn
                   :auditor-net (- gross (+ pt bn)) :created-epoch (long (or (:epoch c) 0))
                   :status (if (= :live (:status c)) :locked (:status c))}
                  :target-bip-cid (:target-bip-cid m) :solver (:solver m)))))

(defn project-htlc-from-cell
  "Projects a legacy `:bridge/htlc` map from an `:htlc` Cell."
  [c]
  (when (and (map? c) (= :htlc (:origin-kind c)))
    (let [m (or (:meta c) {})]
      {:entity/type :bridge/htlc :htlc-id (:origin-id c) :sender (:owner c)
       :receiver (:receiver m) :asset-id (or (:asset-id c) :ECHO) :amount (long (or (:amount c) 0))
       :hashlock (:hashlock m) :timelock-epoch (:expires-epoch c)
       :pair-role (or (:pair-role m) :initiator) :status (if (= :live (:status c)) :locked (:status c))})))

(defn project-voucher-channel-from-cell
  "Projects a legacy rollup escrow channel map from a `:voucher-channel` Cell."
  [c]
  (when (and (map? c) (= :voucher-channel (:origin-kind c)))
    (let [m (or (:meta c) {}) rem-a (long (or (:amount c) 0)) cap (long (or (:cap m) rem-a))
          base {:dac-id (:origin-id c) :payer (:owner c) :operator (:operator m)
                :subnet-id (:subnet-id m) :asset-id (or (:asset-id c) :ECHO)
                :cap cap :spent (max 0 (- cap rem-a)) :expiry-epoch (:expires-epoch c)
                :settlement-grace-epochs (long (or (:settlement-grace-epochs m) 2))
                :refunded? (not= :live (:status c))}]
      (if-some [gc (:genesis-cid m)] (assoc base :genesis-cid gc) base))))

;; =============================================================================
;; Gate G-C2b-2: Direct Consensus-Cell Reducers (Zero Legacy Map Writes)
;; =============================================================================

(defn live-origin-count
  "Returns the count of `:live` Cells for `origin-kind` in `state`."
  [st ok]
  (reduce-kv (fn [n _ c] (if (live-kind? c ok) (inc n) n)) 0 (cells-of st)))

(defn project-htlcs-from-cells
  "Projects `{htlc-id htlc-map}` for all `:live` `:htlc` Cells in `state`."
  [st]
  (project-all-kind st :htlc project-htlc-from-cell))

(defn- legacy-map-for
  [st ok]
  (when (and (account/unset-cell-mode? st) (account/has-legacy-locked-maps? st))
    (if (= :htlc ok)
      (or (get-in st [:durable :bridge/htlc :htlcs]) (:htlcs st))
      (get st ({:escrow :escrows :vault :vaults :bounty-escrow :bounty-escrows} ok)))))

(defn- get-projected
  [st ok id proj]
  (or (some-> (cell-by-origin st ok id) proj)
      (get (legacy-map-for st ok) id)))

(defn get-escrow "P5-B canonical read projection for `:escrow`." [st eid] (get-projected st :escrow eid project-escrow-from-cell))
(defn get-vault "P5-B canonical read projection for `:vault`." [st vid] (get-projected st :vault vid project-vault-from-cell))
(defn get-bounty "P5-B canonical read projection for `:bounty-escrow`." [st bid] (get-projected st :bounty-escrow bid project-bounty-escrow-from-cell))
(defn get-htlc "P5-B canonical read projection for `:bridge/htlc`." [st hid] (get-projected st :htlc hid project-htlc-from-cell))
(defn all-escrows "P5-B canonical read projection: returns `{escrow-id escrow}`." [st] (or (legacy-map-for st :escrow) (project-escrows-from-cells st)))
(defn all-vaults "BIP-065 Wave 2A canonical read projection: returns `{vault-id vault}`." [st] (or (legacy-map-for st :vault) (project-all-kind st :vault project-vault-from-cell)))
(defn all-htlcs "P5-B canonical read projection: returns `{htlc-id htlc}`." [st] (or (legacy-map-for st :htlc) (project-htlcs-from-cells st)))

(defn- st->sh
  [st]
  (let [cs (or (:cells st) {})
        nfs (or (:cell-nullifiers st) {})
        revs (or (:rev-by-origin st) {})
        base (or (:cell-shadow st) (init-shadow-state (net-opts st nil :active-cutover)))
        bo (if (and (map? (:cell-shadow st)) (= (count cs) (count (:by-origin base))))
             (:by-origin base)
             (into {} (map (fn [[cid c]] [[(:origin-kind c) (:origin-id c)] cid])) cs))]
    (assoc base :mode :active-cutover :cells cs :by-origin bo :nullifiers nfs :rev-by-origin revs)))

(defn- commit-sh
  [st sh']
  (cond-> (assoc st :cells (:cells sh') :cell-nullifiers (:nullifiers sh') :rev-by-origin (:rev-by-origin sh'))
    (map? (:cell-shadow st)) (assoc :cell-shadow (dissoc sh' :cells))))

(defn- fail-cell [code detail] {:ok? false :error code :effects [(fx/diag-fx code detail)]})

(defn direct-lock-cell
  "Pure G-C2b-2 direct Cell lock reducer: inserts a `:live` Cell into `[:cells]` and bumps `[:rev-by-origin]`."
  [st {:keys [origin-kind origin-id puzzle-cid meta owner-multisig] :as op}]
  (let [sh0 (st->sh st)
        oid (str origin-id)
        eff-p (or (normalize-hex-64 puzzle-cid)
                  (if (= :htlc origin-kind) puzzle-ops/standard-htlc-cid-hex (legacy-default-puzzle-cids origin-kind)))
        [sh' fx] (apply-lock-op sh0 (assoc op :origin-id oid :puzzle-cid eff-p
                                           :meta (sanitize-meta-map (or meta {}))
                                           :owner-multisig (when (map? owner-multisig) (normalize-owner-multisig owner-multisig))))]
    (if (seq fx)
      {:ok? false :error (:code (first fx)) :effects fx}
      {:ok? true :state (commit-sh st sh') :cell (get-in sh' [:cells (get-in sh' [:by-origin [origin-kind oid]])])})))

(defn direct-consume-cell
  "Pure G-C2b-2 direct Cell consume reducer: removes the `:live` Cell and records its nullifier."
  [st {:keys [origin-kind origin-id spend-kind epoch]}]
  (let [sh0 (st->sh st)
        oid (str origin-id)
        old-c (cell-by-origin sh0 origin-kind oid)
        ep (long (or epoch (:epoch st) 0))]
    (if-not old-c
      (fail-cell :cell-not-found {:origin-kind origin-kind :origin-id oid})
      (let [cres (record-consumed-cell sh0 old-c (or spend-kind :release) ep)]
        (if-not (:ok? cres)
          {:ok? false :error (:code (first (:effects cres))) :effects (:effects cres)}
          {:ok? true :state (commit-sh st (:state cres)) :cell old-c :nullifier (:nullifier cres)
           :effects (vec (or (:effects cres) []))})))))

(defn direct-relock-cell
  "Pure G-C2b-2 direct Cell relock reducer: consumes old Cell and (when `new-amount > 0`) mints successor."
  [st {:keys [origin-kind origin-id spend-kind new-amount seq epoch next-puzzle-cid owner-multisig meta]}]
  (let [cres (direct-consume-cell st {:origin-kind origin-kind :origin-id origin-id :spend-kind (or spend-kind :spend) :epoch epoch})]
    (if-not (:ok? cres)
      cres
      (let [old-c (:cell cres) out-amt (long (or new-amount 0))]
        (if (zero? out-amt)
          (assoc cres :cell nil)
          (let [lres (direct-lock-cell
                      (:state cres)
                      {:origin-kind origin-kind :origin-id origin-id :owner (:owner old-c) :amount out-amt
                       :asset-id (:asset-id old-c) :custody-bucket (:custody-bucket old-c)
                       :seq (long (or seq (:seq old-c) 1)) :epoch (long (or epoch (:epoch old-c) 0))
                       :expires-epoch (:expires-epoch old-c) :chartered? (boolean (:chartered? old-c))
                       :puzzle-cid (or (normalize-hex-64 next-puzzle-cid) (:puzzle-cid old-c))
                       :owner-multisig (or owner-multisig (:owner-multisig old-c)) :meta (or meta (:meta old-c))})]
            (if (:ok? lres) (assoc lres :nullifier (:nullifier cres)) lres)))))))

(defn direct-credit-cell
  "Pure G-C2b-2 helper adding `delta` to an existing `:live` Cell."
  [st {:keys [origin-kind origin-id delta epoch]}]
  (if-let [old-c (cell-by-origin st origin-kind origin-id)]
    (direct-relock-cell st {:origin-kind origin-kind :origin-id origin-id :spend-kind :spend
                            :new-amount (+ (long (:amount old-c)) (long delta)) :epoch (long (or epoch (:epoch st) 0))})
    (fail-cell :cell-not-found {:origin-kind origin-kind :origin-id origin-id})))

(defn direct-sunset-bootstrap-cells
  "Pure G-C2b-2 bootstrap sunset reducer: consumes all `:live` `:vault` Cells with `:custody-bucket :bootstrap`.
   Atomic on `:error`-severity failure: returns `{:ok? false :error ... :state st :burned 0 :effects fx}`."
  [st current-epoch]
  (let [sh0 (st->sh st)
        [sh' fx] (apply-bootstrap-sunset-shadow sh0 (long current-epoch))
        err-fx (some #(when (= :error (:severity %)) %) fx)]
    (if err-fx
      {:ok? false :error (or (:code err-fx) :cell-consume-failed) :state st :burned 0
       :effects (conj (vec fx) (fx/diag-fx :cell-consume-failed {:stage :bootstrap-sunset :error (:code err-fx)}))}
      {:ok? true :state (commit-sh st sh')
       :burned (- (long (get-in sh' [:burn-totals :sunset-burn] 0)) (long (get-in sh0 [:burn-totals :sunset-burn] 0)))
       :effects (vec fx)})))

(defn prune-cell-nullifiers
  "Prunes `:cell-nullifiers` older than `default-nullifier-retain-epochs` (`168`)."
  [st current-epoch]
  (let [cur-ep (long (or current-epoch 0))
        nfs' (into {} (filter (fn [[_ ep]] (< (- cur-ep (long ep)) default-nullifier-retain-epochs))) (:cell-nullifiers st))]
    (cond-> (assoc st :cell-nullifiers nfs')
      (map? (:cell-shadow st)) (assoc-in [:cell-shadow :nullifiers] nfs'))))
